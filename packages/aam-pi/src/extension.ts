// AAM for pi — a pi extension. Load it with `pi -e <path>/src/extension.ts`, or as a pi package.
//
// How it works (docs/aam-plugin.md §5, pi extensions docs):
//   input            judge the typed prompt; a rejected prompt is swallowed (`handled`) and the user
//                    is told in the UI. It never enters the transcript and never reaches the model.
//   context          before every LLM call, judge/obfuscate/forward a copy of the transcript. The
//                    stored transcript keeps the original text; only what is sent is rewritten. A
//                    rejection here aborts the turn (the model is not called).
//   message_end      restore placeholders in the finished assistant message — text and tool-call
//                    arguments — in place, before pi runs the tools. The transcript therefore holds
//                    restored text, which `context` forwards back to placeholders on the next call
//                    (forward(restore(x)) == x keeps provider prompt caches warm).
//   tool_call        a call that would write a placeholder AAM keeps back, or a `[REDACTED]` AAM made,
//                    into a file or a command is blocked, with a reason the model can act on
//                    (safe-writes.ts).
//   before_agent_start   system prompt: forward only (judged only with judge_system).
//   context_with_system  system messages (hidden from `context`): prompt and sections forward only;
//                    tool declarations per judge_tools — MCP tools' descriptions are documents.
//   session_before_compact, session_before_tree   compaction and /tree branch summaries call the
//                    model outside `context`. AAM runs pi's own summarizer itself on transformed
//                    input (through pi's model registry, with pi's retry settings) and returns the
//                    summary restored, so the stored summary holds no placeholders that a later
//                    session would misread. pi's summarizers come from the running pi
//                    (pi-summarizers.ts). A failure cancels and the notice says why.
//
// Restore only what AAM sent (§4.5): each LLM call is one `aam.request()` — `context` starts it,
// `context_with_system` adds the system messages, and `message_end` restores the reply with the
// placeholders that call emitted, plus those the run's system prompt (`before_agent_start`, sent
// with every call of the run) emitted. pi re-sends the transcript, so earlier turns restore; a
// placeholder the user only typed never does. Summaries are their own requests. Taint
// (`restore.taint`, default on): an injection signal in a tool result or a judged MCP tool
// declaration keeps SECRET placeholders out of tool-call arguments for the rest of the session.
// Taint does not stop an agent with a shell.
//
// Limits (also in README): while a reply streams, the TUI shows placeholders; they are restored
// when the message ends. Pi's own session file stores the restored text, exactly as the user's own
// prompts are stored — AAM itself writes no text to disk: it keeps fingerprints of what it judged,
// per pi session, so a resume doesn't judge it again (`/aam` shows how many).
//
// Judgment memory (docs/aam-plugin.md §6; on by default for pi, `judgment_memory` in the config):
// at `session_start` (startup, resume, fork, new, reload) the session's store is opened in quis's
// folder, as integration `pi`, one conversation per `sessionManager.getSessionId()` (a session with
// no file, `--no-session`, is never remembered; a session whose header names a parent, a fork
// resumed too, reads its ancestors' and copies what it finds into its own), and loaded within 2 s.
// What it remembers is not judged again (locally, or on the hosted gate under its judging version);
// what is judged anew is appended off the hot path. Keyed fingerprints and outcomes only, never
// text, a map or an original. The key: pi runs `quis memory integration-key` once per pi process,
// at the first session start (again only if opening the store failed), and once more for each
// subagent, which loads this extension anew (in pi's process or its runner): the first safe quis
// from its install places or a safe PATH folder, if its bytes speak aam-jm-key/1 (quis keeps the key
// in the login Keychain only when that needs no dialog); else pi's own 0600 `pi.key`.
// Node never runs `security`. `/aam forget` deletes every pi session's fingerprints.
//
// Hybrid mode (docs/aam-plugin.md §1; `remote.url`): every judged text is judged locally, then
// its locally cleaned text goes to the hosted gate with `target_model` from pi's current model
// (`provider/id`), and the stricter verdict wins. Each event that judges walks its messages twice
// (`request.gather`), so its new texts go in one call. pi shows the system messages only in
// `context_with_system`, a second event, but their merged judgments are cached by digest for the
// session: an LLM call makes one hosted call, and a second only when its system messages (prompt,
// sections, tool declarations) are new. The key is the variable `remote.api_key_env` names;
// without one, every send is blocked (a config problem).
//
// A team (src/team.ts): the local quis says whether this computer is in one and what that asks for. The
// stricter of it and the person's own settings holds in every session of this pi, the team's own words
// included; a change is here within five minutes. While quis can't say what holds in a team, nothing is sent.
//
// Subagents (src/subagents.ts; `subagents`): pi-subagents starts its children without this
// extension, so at every session start AAM registers its subagent entry (`subagent.js`, this
// extension in its subagent role) with pi-subagents for the session: every child loads it, nested
// ones too, and a runner that can't load it is refused. When that fails, pi-subagents' launch tools
// are blocked. In the subagent role (`role: 'subagent'`) it judges as here, registers and blocks
// nothing, and a child it can't protect (an invalid configuration) refuses to start.

import {
  Aam,
  ConfigError,
  EngineUnavailable,
  MAX_RESERVED,
  WITHHELD_TEXT,
  configErrorText,
  inForce,
  ownSettings,
  placeholderWords,
  resolveConfig,
  targetModel,
  type AamConfig,
  type AamRequest,
  type Count,
  type Engine,
  type FailMode,
  type Hybrid,
  type ReplyRestore,
  type Verdict,
  type JudgeRequest,
} from '@archangelmichael/aam';
import type {
  ActivityRecorder,
  Conversation,
  JudgmentMemory,
  Note,
  StoppedWhy,
} from '@archangelmichael/aam/node';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  loadPiSummarizers,
  type BranchSummaryResult,
  type CompactionResult,
  type PiLocator,
  type PiSummarizers,
  type RetryCallbacks,
  type RetryPolicy,
} from './pi-summarizers.js';
import { Guard, type AskCtx, type CallEvent, type CallOfReply } from './guard.js';
import {
  FILE_READERS,
  Marks,
  callKind,
  earlierNotice,
  earlierRefusal,
  markNotice,
  markRefusal,
  placeholderNotice,
  placeholderRefusal,
  readTarget,
  readTexts,
  refusedNames,
  unclearNotice,
  unclearRefusal,
  targetPath,
  writesWhole,
  writtenTexts,
  mapStrings,
  type Place,
  type Why,
} from './safe-writes.js';
import {
  TEAM_START_WAIT_MS,
  UNKNOWN_REASON,
  teamOfThisProcess,
  type PiTeamOptions,
} from './team.js';
import { SHIELD, StatusTracker, breakdown, flaggedCount, statusText } from './status.js';
import {
  ProtectedRuns,
  SubagentProtection,
  couldStart,
  createsSchedule,
  defaultLocate,
  runsReplysScript,
  subagentSessions,
  type PiSubagentsOptions,
} from './subagents.js';
import {
  callId,
  restoreAssistantMessage,
  transformContext,
  transformEntries,
  transformSystemMessages,
  withholdAll,
  withholdSystemMessages,
  type PiEntry,
  type PiMessage,
} from './transform.js';

// The slice of pi's ExtensionAPI this extension uses (structural, so the package needs no pi import).
interface Ui {
  notify(message: string, type?: 'info' | 'warning' | 'error'): void;
  setStatus(key: string, text: string | undefined): void;
  /** pi's selector: the option picked, undefined when it was closed or aborted. */
  select?: AskCtx['ui']['select'];
}
/** The slice of pi's `ReadonlySessionManager` (pi 1.5.2) judgment memory reads. */
interface SessionManagerSlice {
  getSessionId?(): string;
  /** Undefined for a session with no file (`--no-session`, `SessionManager.inMemory`). */
  getSessionFile?(): string | undefined;
  /** The header; a fork's `parentSession` is the parent's session file. */
  getHeader?(): { parentSession?: string } | null;
}
interface Ctx {
  hasUI?: boolean;
  /** `tui`, `rpc`, `json` or `print`; absent from an older pi. */
  mode?: unknown;
  ui: Ui;
  model?: unknown;
  sessionManager?: SessionManagerSlice;
  /** pi's working directory: what a tool call's relative path starts from. */
  cwd?: string;
  /** The turn's abort signal, while there is one. */
  signal?: AbortSignal;
  thinkingLevel?: unknown;
  modelRegistry?: { streamSimple(model: unknown, context: unknown, options?: unknown): unknown };
  abort?(): void;
}
// Each handler declares the event shape pi sends for its event name. A method-style signature
// keeps the parameter bivariant, so those handlers fit without an `any`.
type PiHandler = { handle(event: unknown, ctx: Ctx): unknown }['handle'];
export interface PiAPI {
  on(event: string, handler: PiHandler): unknown;
  /** pi's effective settings (pi 1.5.2); the summaries read their retry settings from it. */
  getSettings?(): unknown;
  /** Every configured tool with its `sourceInfo` (pi 1.7.0); finds the pi-subagents pi loaded. */
  getAllTools?(): unknown;
  /** The session's slash commands with their `sourceInfo` (pi 1.7.0); the same. */
  getCommands?(): unknown;
  registerCommand(
    name: string,
    options: { description?: string; handler: (args: string, ctx: Ctx) => Promise<void> },
  ): void;
}

type StreamFn = (model: unknown, context: unknown, options?: unknown) => unknown;

export type { BranchSummaryResult, CompactionResult, PiLocator, PiSummarizers, RetryPolicy };

export interface AamPiOptions {
  /** Defaults to the bundled gate-core wasm engine. */
  engine?: Engine;
  /** Defaults to `~/.config/quis/config.yaml` + `QUIS_*` env. */
  config?: AamConfig;
  /** Largest segment judged (UTF-8 bytes, §6); larger ones are rejected/withheld. Default 1 MiB. */
  maxSegmentBytes?: number;
  /** Defaults to pi's own `compact` / `generateBranchSummary` (tests inject fakes). */
  summarizers?: PiSummarizers;
  /** Where pi's summarizers are looked for (defaults to the running process; tests pass fake installs). */
  piLocator?: PiLocator;
  /** Hybrid mode's hosted gate; defaults to `attachHybrid` when the config sets `remote.url`. */
  hybrid?: Hybrid;
  /** Keep the account's terms synced after the first sync (default true). */
  keepSynced?: boolean;
  /**
   * Judgment memory (§6). Unset: on when the extension loads its own engine and config (pi's own
   * load) and `judgment_memory.enabled` isn't false; a caller that passes its own engine or config
   * opts in here. `false`: off.
   */
  memory?: PiMemoryOptions | false;
  /**
   * What AAM counts about its own work on this machine (counts and types only, for `quis activity`
   * and the desktop app). Unset: on when the extension loads its own engine and config and
   * `activity.local` isn't false; a caller that passes its own opts in here, with the folder.
   * `false`: off.
   */
  activity?: { dir: string } | false;
  /**
   * The team this computer follows, as the local quis says it. Unset: on when the extension loads its own
   * engine and config; a caller that passes its own opts in here. `false`: off (no team is followed).
   */
  team?: PiTeamOptions | false;
  /**
   * Subagents started from this session (pi-subagents): AAM registers its subagent entry for the
   * session so that every child loads it. Unset: on for pi's own load; a caller that passes its own
   * engine or config opts in here (naming its own child file), and until it does, pi-subagents'
   * launch tools are blocked. `false`: off (nothing registered, nothing blocked).
   */
  subagents?: PiSubagentsOptions | false;
  /**
   * `subagent`: this is the extension pi-subagents loads in a child (`subagent.js`). It judges as a
   * session does, registers and blocks nothing (a nested child inherits the requirement), and
   * refuses to start a child it can't protect. Default `session`.
   */
  role?: 'session' | 'subagent';
}

/** The file pi-subagents loads in every child of a protected session: this package's `subagent.js`. */
export const SUBAGENT_EXTENSION = (() => {
  const here = fileURLToPath(import.meta.url);
  return join(dirname(here), `subagent${extname(here)}`);
})();

export interface PiMemoryOptions {
  /** The store's directory (default: `judgment_memory.dir`, else quis's default under `HOME`). */
  dir?: string;
  /**
   * The quis to ask for the key: a path; null never asks (pi's own 0600 `pi.key` serves). Default:
   * the first safe quis in its install places, then in a safe `PATH` folder, run only if its bytes
   * speak aam-jm-key/1 (never under vitest).
   */
  quis?: string | null;
  /** The engine's build, for an engine the extension didn't load itself (tests). */
  engineBuild?: string;
  /** How long `session_start` waits for the store to load (default 2 s; later, it attaches when ready). */
  loadWaitMs?: number;
}

/** How long `session_start` waits for the session's judgment memory before going on without it. */
export const MEMORY_LOAD_WAIT_MS = 2_000;
/** How long `session_shutdown` waits for the last records to be written. */
export const MEMORY_FLUSH_WAIT_MS = 1_000;
/** How long `session_shutdown` waits for the last counts to be written. */
export const ACTIVITY_FLUSH_WAIT_MS = 200;
/** The integration name of pi's conversations in the store (`pi-<hmac>.jm`). */
export const PI_INTEGRATION = 'pi';

/** `target_model` for pi's current model (`{ provider, id }`), normalised; null if it has none. */
export function piTargetModel(model: unknown): string | null {
  const m = model as { provider?: unknown; id?: unknown } | undefined;
  return typeof m?.provider === 'string' && typeof m.id === 'string'
    ? targetModel(m.provider, m.id)
    : null;
}

const record = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};
const count = (value: unknown): number | undefined =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;

/**
 * What pi's own summaries get from its settings (pi 1.5.2 `SettingsManager`): the summary retry
 * policy (`retry`, with pi's defaults: on, 3 retries, 2 s base, 60 s cap), the provider request's
 * retries and timeout (`retry.provider`, `httpIdleTimeoutMs`, as pi's session stream function adds
 * them) and the branch summary's token reserve. Without `getSettings` (an older pi), pi's defaults.
 */
export function summarySettings(settings: unknown): {
  retry: RetryPolicy;
  request: { timeoutMs?: number; maxRetries?: number; maxRetryDelayMs: number };
  branchReserveTokens: number;
} {
  const s = record(settings);
  const retry = record(s.retry);
  const provider = record(retry.provider);
  const idle =
    s.httpIdleTimeoutMs === 'disabled'
      ? 0
      : count(
          typeof s.httpIdleTimeoutMs === 'string' && /^\d+$/.test(s.httpIdleTimeoutMs.trim())
            ? Number(s.httpIdleTimeoutMs.trim())
            : s.httpIdleTimeoutMs,
        );
  const timeoutMs = count(provider.timeoutMs) ?? (idle === 0 ? 2147483647 : (idle ?? 300_000));
  const maxRetries = count(provider.maxRetries);
  return {
    retry: {
      enabled: typeof retry.enabled === 'boolean' ? retry.enabled : true,
      maxRetries: count(retry.maxRetries) ?? 3,
      baseDelayMs: count(retry.baseDelayMs) ?? 2000,
      maxAgentDelayMs: count(retry.maxAgentDelayMs) ?? 60_000,
    },
    request: {
      timeoutMs,
      ...(maxRetries === undefined ? {} : { maxRetries }),
      maxRetryDelayMs: count(provider.maxRetryDelayMs) ?? 60_000,
    },
    branchReserveTokens: count(record(s.branchSummary).reserveTokens) ?? 16384,
  };
}

/**
 * Why a summary failed, in a few words for the notice: the error's first line, without control
 * characters, at most 120 characters. pi's summarizers throw the provider's error message
 * (`Summarization failed: …`); only judged text was sent, so an echo of the request holds
 * placeholders at most.
 */
export function failureReason(error: unknown): string {
  const text = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  const line = (text.split(/\r?\n/, 1)[0] ?? '')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (line === '') return 'unknown error';
  return line.length > 120 ? `${line.slice(0, 119)}…` : line;
}

class UnavailableEngine implements Engine {
  readonly name = 'unavailable';
  // `async` on purpose: a throw inside becomes a rejection, as the interface promises.
  // oxlint-disable-next-line typescript/require-await
  async judge(_request: JudgeRequest): Promise<Verdict> {
    throw new EngineUnavailable('engine unavailable');
  }
}

interface Defaults {
  engine: Engine;
  config: AamConfig;
  /** Non-empty when the configuration is invalid: AAM then blocks every send (fail closed). */
  configProblems: readonly string[];
  hybrid: Hybrid | undefined;
  /** Whether the extension loaded both the engine and the config itself (pi's own load). */
  own: boolean;
}

async function loadDefaults(options: AamPiOptions): Promise<Defaults> {
  const node = await import('@archangelmichael/aam/node');
  let config = options.config;
  let configProblems: readonly string[] = [];
  if (!config) {
    try {
      config = await node.loadConfig();
    } catch (e) {
      // Never run on defaults instead of the user's config (their custom terms would be ignored).
      configProblems =
        e instanceof ConfigError ? e.problems : ['the configuration could not be loaded'];
      config = resolveConfig();
    }
  }
  let engine = options.engine;
  if (!engine) {
    try {
      engine = await node.loadEngine();
    } catch {
      engine = new UnavailableEngine(); // no text can cause that, so fail_mode decides (closed by default)
    }
  }
  let hybrid = options.hybrid;
  if (!hybrid && configProblems.length === 0 && config.remote.url !== null) {
    // The key from the environment pi runs in; the first sync before anything is judged.
    const attached = await node.attachHybrid(config, {
      env: process.env,
      keepSynced: options.keepSynced,
    });
    hybrid = attached.hybrid;
    configProblems = attached.problems;
  }
  return {
    engine,
    config,
    configProblems,
    hybrid,
    own: options.engine === undefined && options.config === undefined,
  };
}

/** How many ancestors of a fork (parent, grandparent, …) its judgment memory reads at most. */
export const MAX_ANCESTORS = 8;

/**
 * A pi session file's header line (`{"type":"session","id":…,"parentSession"?:…}`): its id and its
 * parent's file, reading at most 64 KiB of its first line and nothing else; undefined when it isn't
 * one.
 */
async function sessionHeaderOf(
  file: string | undefined,
): Promise<{ id: string; parentSession: string | undefined } | undefined> {
  if (typeof file !== 'string' || file === '') return undefined;
  const { open } = await import('node:fs/promises');
  try {
    const fh = await open(file, 'r');
    try {
      const buf = Buffer.alloc(64 * 1024);
      const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
      const text = buf.subarray(0, bytesRead).toString('utf8');
      const nl = text.indexOf('\n');
      const header = JSON.parse(nl < 0 ? text : text.slice(0, nl)) as {
        type?: unknown;
        id?: unknown;
        parentSession?: unknown;
      };
      if (header.type !== 'session' || typeof header.id !== 'string' || header.id === '')
        return undefined;
      return {
        id: header.id,
        parentSession: typeof header.parentSession === 'string' ? header.parentSession : undefined,
      };
    } finally {
      await fh.close();
    }
  } catch {
    return undefined;
  }
}

/**
 * The session ids of a session's ancestors, nearest first: its header's `parentSession` (pi keeps
 * it for good, so a resumed fork has it too), then each parent file's own, at most `MAX_ANCESTORS`,
 * stopping at a loop.
 */
async function ancestorsOf(first: string | undefined, own: string): Promise<string[]> {
  const ids: string[] = [];
  const seen = new Set([own]);
  let file = first;
  for (let i = 0; i < MAX_ANCESTORS && file !== undefined; i++) {
    const header = await sessionHeaderOf(file);
    if (header === undefined || seen.has(header.id)) break;
    seen.add(header.id);
    ids.push(header.id);
    file = header.parentSession;
  }
  return ids;
}

/**
 * The store's directory for pi: `judgment_memory.dir` (`QUIS_JUDGMENT_MEMORY_DIR` wins) of the
 * configuration (the user's file when none is given; its defaults when it can't be read), else
 * quis's default under `HOME`.
 */
async function piMemoryDir(config?: AamConfig): Promise<string | undefined> {
  const node = await import('@archangelmichael/aam/node');
  let c = config;
  if (c === undefined) {
    try {
      c = await node.loadConfig();
    } catch {
      const env = process.env.QUIS_JUDGMENT_MEMORY_DIR;
      if (env !== undefined && env.startsWith('/')) return env;
    }
  }
  return c?.judgmentMemory?.dir ?? node.defaultMemoryDir();
}

/** Resolve within `ms` (true) or not (false); `work` goes on either way. */
function within(work: Promise<unknown>, ms: number): Promise<boolean> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), ms);
    timer.unref?.();
    void work.then(
      () => {
        clearTimeout(timer);
        resolve(true);
      },
      () => {
        clearTimeout(timer);
        resolve(false);
      },
    );
  });
}

/**
 * Delete every pi session's judgment memory (`pi-*.jm`, their lock and temporary files) from the
 * store in `dir` (default: the configured one, `judgment_memory.dir` / `QUIS_JUDGMENT_MEMORY_DIR`,
 * else quis's default under `HOME`), whether memory is on or off; the key and other integrations'
 * files stay, as `quis setup … --undo` does for its own. Returns the conversations deleted and what
 * couldn't be.
 */
export async function forgetPiMemory(
  dir?: string,
): Promise<{ conversations: number; failed: number }> {
  const node = await import('@archangelmichael/aam/node');
  const where = dir ?? (await piMemoryDir());
  if (where === undefined) return { conversations: 0, failed: 0 };
  const r = await node.clearIntegration(where, PI_INTEGRATION);
  return { conversations: r.conversations, failed: r.failed };
}

export function createAamExtension(options: AamPiOptions = {}) {
  return async function aamExtension(pi: PiAPI): Promise<void> {
    // A marker inherited from another process names that process, never this one's calls.
    protectedWindow.close();
    const { engine, config, configProblems, hybrid, own } = await loadDefaults(options);
    // With an invalid configuration every send is blocked anyway.
    const team =
      options.team === false || (options.team === undefined && !own) || configProblems.length > 0
        ? undefined
        : teamOfThisProcess(options.team ?? {});
    const teamRules = team && (await import('@archangelmichael/aam/node')).teamInForce;
    const activity = await activitySetup(options, { config, configProblems, own }, () =>
      aam === undefined ? config.failMode : aam.failMode,
    );
    const create = () =>
      new Aam({
        engine,
        config,
        configProblems,
        hybrid,
        maxSegmentBytes: options.maxSegmentBytes,
        count: activity?.count,
      });
    const memory = await memorySetup(options, { engine, config, configProblems, own });
    const asSubagent = options.role === 'subagent';
    const subagents = asSubagent
      ? undefined
      : new SubagentProtection(
          options.subagents,
          { extension: SUBAGENT_EXTENSION, locate: defaultLocate(import.meta.url) },
          own || options.subagents !== undefined,
        );
    const sessionIdOf = (ctx: Ctx | undefined): string | undefined => {
      try {
        const id = ctx?.sessionManager?.getSessionId?.();
        return typeof id === 'string' && id !== '' ? id : undefined;
      } catch {
        return undefined;
      }
    };
    /** The session this copy protects in its subagent role (`subagentSessions`). */
    let subagentSession: string | undefined;
    /**
     * A session-role copy stands aside in a session a subagent-role copy protects: the child of a
     * protected session with aam-pi also installed as a pi package (a background child loads it as
     * an ambient extension). One instance judges; this one judges, restores and guards nothing.
     * Checked at every event, since the two copies may start in either order.
     */
    let standingAside = false;
    const aside = (ctx: Ctx | undefined): boolean => {
      if (asSubagent) return false;
      const id = sessionIdOf(ctx);
      const now = id !== undefined && subagentSessions().has(id);
      if (now && !standingAside) {
        subagents?.stop();
        unfollow();
        aam.useMemory(undefined);
        void closeConversation();
        memoryOff = 'this copy stands aside: the subagent entry protects this session';
        protectedWindow.close();
      }
      standingAside = now;
      return now;
    };
    /** `pi.on` for a handler that does nothing while this copy stands aside (`aside`). */
    const on = (event: string, handler: PiHandler, asideResult?: unknown) =>
      pi.on(event, (e: unknown, ctx: Ctx) => (aside(ctx) ? asideResult : handler(e, ctx)));
    /** One request for the current model (`target_model` in hybrid mode). */
    const requestFor = (ctx: Ctx | undefined) =>
      aam.request({ targetModel: piTargetModel(ctx?.model) });
    let aam = create();
    let tracker = new StatusTracker();
    /** The LLM call in flight: what `context` and `context_with_system` emitted into it. */
    let call: AamRequest | undefined;
    /** What the run's system prompt emitted (`before_agent_start`); it goes out with every call of the run. */
    let runSystem: ReadonlySet<string> = new Set();
    /** The summaries AAM last handed pi, to tell whether pi stored them (see `session_compact`). */
    let wrote: { compaction?: string; branch?: string } = {};
    /** The last reply's restore, for the tool calls pi makes from it (`tool_call`). */
    let replied: { restore: ReplyRestore; schedule: boolean } | undefined;
    /** Placeholder-shaped words files hold as their own text, as the tools that read files showed them. */
    const ownWords = new Set<string>();
    /** Placeholders an earlier refusal names: from before the session was continued, unless live. */
    let refused = new Set<string>();
    /** Where AAM wrote `[REDACTED]` in what the model read. */
    let marks = new Marks();
    /** What the person was told of refused calls (once each a session). */
    const told = new Set<string>();
    /** The children of a protected child inherit what it had to load. */
    const childrenAreProtected = () => (subagents ? subagents.protecting : asSubagent);
    /** The runs whose children are known to load AAM. */
    const runs = new ProtectedRuns();
    /** Before a real secret leaves (src/guard.ts). */
    const guard = new Guard({
      mode: config.egressGuard ?? 'ask',
      subagent: asSubagent,
      isPis: (tool) => builtinTool(pi, tool),
      isGuardedElsewhere: async (tool, input, holds) =>
        childrenAreProtected() && (await runs.handsOver(pi, tool, input, holds)),
      isSecret: (name) => aam.session.categoriesOf(name).includes('SECRET'),
      hide: (text, names) => aam.restoreFor(names).hide(text),
      look: (command) => engine.look?.(command),
      carries: (command, folder) => engine.carries?.(command, folder),
      secretNames: (names, without) => engine.secretNames?.(names, without) ?? [],
      // By the engine here, whatever hybrid mode sends of the conversation. One it fails on counts.
      holdsSecret: async (text) => {
        const { customTerms } = config;
        try {
          const { obfuscationMap, members } = await engine.judge({
            text,
            policy: 'aam.document',
            customTerms,
          });
          return Object.keys(obfuscationMap ?? {}).some(
            (name) => /^SECRET_\d+$/.test(name) || members?.[name]?.includes('SECRET') === true,
          );
        } catch {
          return true;
        }
      },
      // Not one that is a plain word or a short number: that stands in many scripts.
      secretsIn: (text) => {
        const names = new Set<string>();
        aam.session.forward(text, names);
        return [...names].filter((name) => aam.session.categoriesOf(name).includes('SECRET'));
      },
    });
    const forget = () => {
      call = undefined;
      runSystem = new Set();
      wrote = {};
      replied = undefined;
      ownWords.clear();
      refused = new Set();
      marks = new Marks();
      told.clear();
      guard.forget();
      runs.clear();
    };

    const tell = (ctx: Ctx, text: string, type: 'info' | 'warning' | 'error') => {
      if (ctx.hasUI) ctx.ui.notify(text, type);
      else process.stderr.write(`${text}\n`);
    };
    /** What the status bar shows now (src/status.ts); `/aam` explains it. */
    const state = () => {
      const stats = aam.stats();
      const problem = tracker.problem(stats, {
        config: aam.configProblems.length > 0,
        terms: aam.hybrid?.snapshot().problem != null,
        team: heldBack() !== undefined,
      });
      return {
        // A remembered judgment counts as judged: it is the same judgment, not made again.
        judged: stats.judged + stats.rememberedLocal,
        flagged: flaggedCount(stats),
        problem,
        sent: problem === 'terms' ? aam.failMode === 'open' : tracker.sent,
        why: heldBack(),
      };
    };
    const status = (ctx: Ctx) =>
      ctx.ui?.setStatus('aam', ctx.hasUI ? statusText(state()) : undefined);
    /** The same, outside pi's own events: a session that is gone has no status any more. */
    const refresh = (ctx: Ctx) => {
      try {
        status(ctx);
      } catch {
        // replaced
      }
    };

    /** Whether `aam` keeps a team's guardrails in place of the configuration's own settings. */
    let inTeam = false;
    /** Whether the counts say that nothing can be checked because of the team. */
    let countedAsHeld = false;
    let unfollow = () => {};
    /** Why nothing may be sent now, by the team; undefined: it may. */
    const heldBack = (): string | undefined => {
      const now = team?.standing();
      if (now?.is === 'refused') return now.reason;
      return now?.is === 'unknown' && config.failMode === 'closed' ? UNKNOWN_REASON : undefined;
    };
    /** Put what quis said last in force: the next request judges by it, whole. */
    const keepTeam = () => {
      const now = team?.standing();
      if (now?.is === 'followed') {
        aam.applyTeam(teamRules!(now.rules, config));
        inTeam = true;
      } else if (now?.is === 'alone' && inTeam) {
        aam.applyTeam(inForce(null, ownSettings(config)));
        inTeam = false;
      }
      const held = heldBack() !== undefined;
      if (held !== countedAsHeld)
        activity?.note(held ? { what: 'failing', why: 'team' } : { what: 'recovered' });
      countedAsHeld = held;
    };
    /** Before a send: what the team asks is known, or the reason why nothing is sent. */
    const heldForTeam = async (): Promise<string | undefined> => {
      if (team === undefined) return undefined;
      await team.settled(config.failMode);
      keepTeam();
      return heldBack();
    };
    /** A person reads what is shown here: a terminal, not a program, a file or an agent. */
    const isRead = (ctx: Ctx) => (ctx.mode === undefined ? ctx.hasUI === true : ctx.mode === 'tui');

    /** The session's judgment memory, once opened and loaded (with what `/aam` says of it). */
    let conversation: Conversation | undefined;
    /** Why this session has no judgment memory, when it has none. */
    let memoryOff: string | undefined = memory.off;
    /** Each session start and end moves it: a store that finishes loading later attaches only to its own. */
    let generation = 0;
    const closeConversation = async () => {
      const last = conversation;
      conversation = undefined;
      if (last) await within(last.flush(), MEMORY_FLUSH_WAIT_MS);
    };

    // A new, resumed or forked pi session is a new conversation: forget every placeholder. Its
    // judgment memory (the same session's, resumed) is loaded before anything is judged.
    pi.on('session_start', async (event: { reason?: unknown } | undefined, ctx: Ctx) => {
      protectedWindow.close();
      const started = ++generation;
      await closeConversation();
      unfollow();
      const mine = create();
      aam = mine;
      inTeam = false;
      tracker = new StatusTracker();
      forget();
      if (aside(ctx)) return; // another copy (the subagent entry) protects this session
      if (asSubagent && configProblems.length > 0)
        // pi-subagents refuses the launch with this, before the child's first prompt.
        throw new Error(
          `Archangel Michael refused to start this subagent: it can't protect it. Problems: ${configProblems.join('; ')}. Fix these settings and try again.`,
        );
      if (asSubagent) {
        // A session-role copy in this child stands aside for it (`aside`).
        const id = sessionIdOf(ctx);
        if (subagentSession !== undefined && subagentSession !== id)
          subagentSessions().delete(subagentSession);
        subagentSession = id;
        if (id !== undefined) subagentSessions().add(id);
      }
      activity?.begin();
      countedAsHeld = false;
      let asked: Promise<void> | undefined;
      if (team !== undefined) {
        const current = () => aam === mine && generation === started;
        unfollow = team.follow(() => {
          if (!current()) return;
          keepTeam();
          refresh(ctx);
        });
        if (asSubagent) {
          // It has what its parent has: quis is asked only where nobody in this process did.
          const reason = await heldForTeam();
          if (reason !== undefined) {
            unfollow();
            throw new Error(`Archangel Michael refused to start this subagent. ${reason}`);
          }
        } else {
          keepTeam();
          asked = team.ask().then(() => {
            if (!current() || !isRead(ctx)) return;
            for (const { id, text } of team.toSay()) {
              tell(ctx, text, 'info');
              void team.told(id);
            }
          });
          asked.catch(() => {}); // a session that is gone shows nothing
        }
      }
      if (configProblems.length > 0) tell(ctx, configErrorText(configProblems), 'error');
      if (subagents) {
        const notice = await subagents.start(pi, sessionIdOf(ctx));
        if (notice !== undefined) tell(ctx, notice, 'error');
      }
      memoryOff = memory.off;
      if (memory.open !== undefined) {
        const sm = ctx.sessionManager;
        let id: string | undefined;
        let file: string | undefined;
        try {
          id = sm?.getSessionId?.();
          file = sm?.getSessionFile?.();
        } catch {
          id = undefined;
        }
        if (typeof id !== 'string' || id === '') memoryOff = 'pi gave no session id';
        else if (typeof file !== 'string' || file === '')
          memoryOff = 'this pi session has no file (nothing can resume it)';
        else {
          const sessionId = id;
          const ready = (async () => {
            const store = await memory.open!();
            // Whatever the reason (a fork, or a fork resumed later): its ancestors' judgments too.
            let parentFile: string | undefined;
            try {
              parentFile = sm?.getHeader?.()?.parentSession;
            } catch {
              parentFile = undefined;
            }
            const parents = await ancestorsOf(parentFile, sessionId);
            const c = store.conversation(PI_INTEGRATION, sessionId, parents);
            await c.load();
            return c;
          })();
          const attach = (c: Conversation) => {
            if (aam !== mine || generation !== started) return; // the session ended or another began
            conversation = c;
            mine.useMemory(c);
            status(ctx);
          };
          ready.then(attach, (e: unknown) => {
            if (aam === mine && generation === started) memoryOff = memoryWhy(e);
          });
          await within(
            ready,
            options.memory
              ? (options.memory.loadWaitMs ?? MEMORY_LOAD_WAIT_MS)
              : MEMORY_LOAD_WAIT_MS,
          );
        }
      }
      if (team !== undefined && asked !== undefined && (await team.mayBeInOne()))
        await within(asked, TEAM_START_WAIT_MS);
      status(ctx);
    });
    pi.on('session_shutdown', async () => {
      protectedWindow.close();
      subagents?.stop();
      unfollow();
      if (subagentSession !== undefined) subagentSessions().delete(subagentSession);
      subagentSession = undefined;
      generation += 1;
      aam.useMemory(undefined);
      memoryOff ??= 'the pi session ended';
      await closeConversation();
      aam.clear(); // the session and the judgment cache
      forget();
      if (activity) await within(activity.end(), ACTIVITY_FLUSH_WAIT_MS);
    });

    // What starts a child runs only in a session whose children load AAM (src/subagents.ts).
    on('tool_call', async (event: { toolName?: unknown }, ctx: Ctx) => {
      if (!subagents || typeof event?.toolName !== 'string') return undefined;
      if (subagents.covers(sessionIdOf(ctx)) || !(await couldStart(pi, event.toolName)))
        return undefined;
      if (await subagents.ensure(pi, sessionIdOf(ctx))) return undefined;
      activity?.note({ what: 'stopped', call: 'other', why: 'not_judged' });
      return { block: true, reason: subagents.blockReason() };
    });

    // A call that would write AAM's own text into a file or a command (safe-writes.ts). Here, not at
    // `message_end`: the file is read just before the tool writes it, and a call another tool makes
    // (code mode's) comes here only.
    on('tool_call', async (event: Partial<CallEvent> | undefined, ctx: Ctx) => {
      const tool = event?.toolName;
      const input = record(event?.input);
      if (replied === undefined || typeof tool !== 'string') return undefined;
      const { restore, schedule } = replied;
      const refuse = (kind: keyof typeof STOPPED, notice: string, reason: string) => {
        activity?.note({ what: 'stopped', call: callKind(tool), why: STOPPED[kind] });
        if (!told.has(kind)) tell(ctx, notice, 'warning');
        told.add(kind);
        return { block: true, reason };
      };
      const texts = writtenTexts(tool, input);
      const kept = new Map<string, Why>();
      for (const text of texts)
        for (const [name, kind] of restore.placeholders(text)) {
          const why = kind ?? (schedule ? 'schedule' : undefined);
          if (why !== undefined) kept.set(name, why);
        }
      // Those from before the session was continued: AAM has no value for them.
      const earlier = new Set<string>();
      for (const text of texts) placeholderWords(text, earlier);
      for (const name of earlier) if (!refused.has(name) || restore.has(name)) earlier.delete(name);
      // As the model wrote it: with the placeholders, which the marks and names were read beside.
      const written = new Map(texts.map((text) => [text, aam.session.withEveryName(text)]));
      const isPath = (text: string): boolean => text === input.path;
      const issued = new Set<string>();
      for (const [text, as] of written)
        if (!isPath(text)) for (const name of restore.placeholders(as).keys()) issued.add(name);
      const held = new Set<string>();
      const fileWords = new Set<string>();
      let fileHolds = new Set<string>();
      const asksFile =
        kept.size > 0 || earlier.size > 0 || [...issued].some((name) => ownWords.has(name));
      const path = asksFile ? targetPath(tool, input, ctx.cwd) : undefined;
      const file = path === undefined ? undefined : await readTarget(path);
      if (file !== undefined) {
        placeholderWords(file, fileWords);
        // Only for the names it decides about.
        const asked = [...issued].filter((n) => kept.has(n) || ownWords.has(n) || fileWords.has(n));
        fileHolds = restore.heldBy(file, asked);
        // A secret goes back into the file that holds it already, which adds nothing to it, so that
        // a tainted session can still edit that file: pi's own tool, and a path without the name.
        const inPath = restore.placeholders(String(input.path));
        if (builtinTool(pi, tool))
          for (const [name, why] of kept)
            if (why === 'taint' && !inPath.has(name) && fileHolds.has(name)) held.add(name);
        for (const name of held) kept.delete(name);
      }
      for (const name of [...fileWords, ...ownWords]) earlier.delete(name);
      // The names that are a text's own word too: at each place, the words beside it say which is
      // meant, else the file the call writes, if it holds only one of the two.
      const twofold = new Set(
        [...issued].filter((name) => ownWords.has(name) || fileWords.has(name)),
      );
      // `stays`: a value AAM keeps out of tool calls stood there as the call came, so AAM put it there
      // neither now nor before: there is nothing to tell.
      const placesIn = (text: string, as: string): (Place & { stays: boolean })[] => {
        if (twofold.size === 0) return [];
        const stood = aam.restoreFor(twofold).standsAsValue(text);
        const kinds = restore.placeholders(as);
        return marks.places(as, twofold, writesWhole(tool)).map((place) => {
          const { name } = place;
          const stays = stood.get(name)?.shift() === true && kinds.get(name) !== undefined;
          const word = fileWords.has(name);
          if (stays) return { ...place, stands: 'value', stays };
          if (place.stands !== 'unclear' || word === fileHolds.has(name))
            return { ...place, stays };
          return { ...place, stands: word ? 'own' : 'value', stays };
        });
      };
      const meant = new Set<string>();
      const unclear = new Set<string>();
      for (const [text, as] of written)
        if (!isPath(text))
          for (const { name, stands, stays } of placesIn(text, as)) {
            if (stands === 'value' && !stays) meant.add(name);
            // Kept back or not: a wrong guess writes a value where the word stood, or the word where
            // the value did.
            if (stands === 'unclear') unclear.add(name);
          }
      for (const name of twofold) if (!meant.has(name)) kept.delete(name);
      // The one with a way out first.
      if (earlier.size > 0)
        return refuse('earlier', earlierNotice([...earlier]), earlierRefusal(tool, [...earlier]));
      if (kept.size > 0)
        return refuse('placeholder', placeholderNotice(kept), placeholderRefusal(tool, kept));
      if (unclear.size > 0)
        return refuse('unclear', unclearNotice([...unclear]), unclearRefusal(tool, [...unclear]));
      if ([...written.values()].some((as) => marks.holdsOurs(as, writesWhole(tool))))
        return refuse('mark', markNotice(), markRefusal(tool));
      // pi runs the tool with this very object; the transcript keeps the placeholder.
      if (held.size > 0 && twofold.size === 0)
        Object.assign(input, restore.toolJsonOnly(input, held));
      if (twofold.size > 0)
        Object.assign(
          input,
          mapStrings(input, (text) => {
            const as = written.get(text);
            if (as === undefined || isPath(text)) return text;
            // Each value back in, whatever keeps it out of tool calls (what AAM keeps back was refused
            // above, or is held), but for the places where the name is a text's own word.
            const here = new Set<string>();
            placeholderWords(as, here);
            const stood = aam.restoreFor(here).standsAsValue(text);
            const goesIn = (name: string): boolean =>
              held.has(name) || stood.get(name)?.includes(true) === true;
            const rest = aam.restoreFor([...here].filter((n) => !twofold.has(n) && goesIn(n)));
            const both = aam.restoreFor(twofold);
            let out = '';
            let from = 0;
            for (const { at, name, stands } of placesIn(text, as)) {
              out += rest.text(as.slice(from, at)) + (stands === 'value' ? both.text(name) : name);
              from = at + name.length;
            }
            out += rest.text(as.slice(from));
            return out;
          }),
        );
      if (twofold.size > 0 && builtinTool(pi, tool))
        guard.tookOut(event?.toolCallId, new Set([...twofold].filter((name) => !meant.has(name))));
      return undefined;
    });

    // The last look before pi runs a call, after the refusals above and at what they left of it: a real
    // password or key that can leave this computer in it waits for the person's yes.
    on('tool_call', async (event: Partial<CallEvent> | undefined, ctx: Ctx) => {
      const tool = event?.toolName;
      if (typeof tool !== 'string') return undefined;
      const refused = await guard.check({ ...event, toolName: tool, input: event?.input }, ctx);
      if (refused === undefined) return undefined;
      activity?.note({ what: 'stopped', call: callKind(tool), why: 'secret' });
      const { reason, notice } = refused;
      if (notice !== undefined && !told.has('unasked')) {
        tell(ctx, notice, 'warning');
        told.add('unasked');
      }
      return { block: true, reason };
    });
    on('tool_result', (event: { toolName?: unknown; details?: unknown; isError?: unknown }) => {
      if (typeof event?.toolName === 'string' && event.isError !== true && childrenAreProtected())
        runs.note(event.toolName, event.details);
    });
    on('tool_result', (event: { toolName?: unknown; content?: unknown }) => {
      if (typeof event?.toolName !== 'string' || !FILE_READERS.has(event.toolName))
        return undefined;
      if (!Array.isArray(event.content)) return undefined;
      const words = new Set<string>();
      for (const block of event.content) {
        const { text } = record(block);
        if (typeof text === 'string') placeholderWords(text, words);
      }
      for (const word of words) if (ownWords.size < MAX_RESERVED) ownWords.add(word);
      return undefined;
    });

    on(
      'input',
      async (event: { text: string; source?: unknown }, ctx: Ctx) => {
        if (event.text.trim() === '') return { action: 'continue' };
        const held = await heldForTeam();
        if (held !== undefined) {
          status(ctx);
          activity?.note({ what: 'blocked', why: 'not_judged' });
          tell(ctx, `${NEVER_SENT}\n${held}`, 'error');
          return { action: 'handled' };
        }
        const result = await requestFor(ctx).user(event.text, { newest: true });
        status(ctx);
        if (result.kind === 'rejected') {
          tell(ctx, result.reply, 'error');
          return { action: 'handled' };
        }
        // Typed here or to an RPC host; `extension` is another extension's word, or an agent's.
        if (event.source === 'interactive' || event.source === 'rpc') guard.personWrote();
        return { action: 'continue' };
      },
      { action: 'continue' },
    );

    on('context', async (event: { messages: PiMessage[] }, ctx: Ctx) => {
      // A throwing `context` handler is ignored by pi and the transcript would go out unjudged.
      // A rejection here (a prompt template or an extension message that `input` never saw) aborts
      // the turn, so pi does not call the model at all; the withheld copy is the backstop.
      protectedWindow.close();
      call = undefined;
      const held = await heldForTeam();
      if (held !== undefined) {
        status(ctx);
        tell(ctx, `${NEVER_SENT}\n${held}`, 'error');
        ctx.abort?.();
        return { messages: withholdAll(event.messages) };
      }
      call = requestFor(ctx);
      try {
        await call.gather((r) => transformContext(r, event.messages));
        const { messages, rejected } = await transformContext(call, event.messages);
        refused = refusedNames(event.messages);
        const { emitted } = call;
        const names = {
          has: (name: string) => emitted.has(name),
          restore: (text: string, but: string) =>
            aam.restoreFor([...emitted].filter((name) => name !== but)).text(text),
        };
        for (const [given, sent, showsFiles] of readTexts(event.messages, messages)) {
          marks.note(given, sent, () => aam.restoreFor(emitted).text(sent));
          marks.noteNames(given, sent, names, showsFiles);
        }
        if (rejected) {
          tell(ctx, rejected.reply, 'error');
          ctx.abort?.();
        } else {
          // The call goes out judged: its Claude Code (pi's Claude connection) may stand aside.
          protectedWindow.open();
        }
        status(ctx);
        return { messages };
      } catch {
        ctx.abort?.();
        return { messages: withholdAll(event.messages) };
      }
    });

    // pi's `context` event hides system messages; the prompt and the tool declarations (judge_tools,
    // §5: MCP tool descriptions are documents) are only visible here.
    on('context_with_system', async (event: { messages: PiMessage[] }, ctx: Ctx) => {
      if (heldBack() !== undefined) {
        ctx.abort?.();
        return { messages: withholdSystemMessages(event.messages) };
      }
      try {
        call ??= requestFor(ctx);
        const request = call;
        // The system messages reserve their literals for the session; a name this call already
        // emitted that one holds literally is no longer restored in its reply.
        await request.gather((r) => transformSystemMessages(r, event.messages));
        const messages = await transformSystemMessages(request, event.messages);
        status(ctx); // new system messages may have gone to the hosted gate
        return { messages };
      } catch {
        ctx.abort?.();
        return { messages: withholdSystemMessages(event.messages) };
      }
    });

    on('message_end', (event: { message: PiMessage }, ctx: Ctx) => {
      if (event.message?.role !== 'assistant') return undefined;
      protectedWindow.close();
      // The reply ends the call: a later assistant message that no `context` judged (an extension's,
      // say) emitted nothing, so nothing is restored in it — not even the run's system prompt.
      const answered = call;
      call = undefined;
      replied = undefined;
      guard.reply([]);
      if (!answered) return undefined;
      const restore = aam.restoreFor([...answered.emitted, ...runSystem]);
      const schedule = repliesWithSchedule(event.message);
      replied = { restore, schedule };
      const restored = restoreAssistantMessage(restore, event.message);
      if (restored && schedule) {
        // pi-subagents writes a schedule (its task, its script in this reply) into the project
        // folder, where it can be committed, and runs it later: it keeps the placeholders.
        tell(
          ctx,
          'Archangel Michael kept the placeholders in this schedule and in this reply: pi-subagents writes a schedule into the project folder (.pi/subagents/schedules/), where it can be committed. When it runs, the scheduled child sees the placeholders, not the values; give it secrets another way (an environment variable, a file outside the project).',
          'warning',
        );
        return undefined;
      }
      if (restored) guard.reply(callsOf(event.message, restore));
      return restored ? { message: restored } : undefined;
    });

    // Every other end of the call closes the window too: pi ends the turn and the run after an error
    // or an abort, and tools (a foreground subagent among them) run only after the reply.
    for (const end of ['turn_end', 'agent_end', 'tool_execution_start']) {
      pi.on(end, () => {
        protectedWindow.close();
      });
    }

    on('before_agent_start', async (event: { systemPrompt: string }, ctx: Ctx) => {
      try {
        if ((await heldForTeam()) !== undefined) return undefined; // `context` stops the call
        const request = requestFor(ctx);
        const systemPrompt = await request.system(event.systemPrompt);
        runSystem = request.emitted;
        return systemPrompt === event.systemPrompt ? undefined : { systemPrompt };
      } catch {
        return undefined;
      }
    });

    // Summaries: judge everything first; a text refused because it could not be judged cancels
    // (nothing is sent).
    const judgeForSummary = async <T>(
      what: string,
      ctx: Ctx,
      request: AamRequest,
      transform: (r: AamRequest) => Promise<T>,
    ): Promise<T | undefined> => {
      const held = await heldForTeam();
      if (held !== undefined) {
        tell(ctx, `Archangel Michael cancelled the ${what}. Nothing was sent.\n${held}`, 'error');
        return undefined;
      }
      const refused = () => {
        const s = aam.stats();
        return s.engineErrors - s.engineErrorsSent + (s.hostedErrors - s.hostedErrorsSent);
      };
      const before = refused();
      try {
        await request.gather(transform);
        const out = await transform(request);
        status(ctx);
        if (refused() === before) return out;
      } catch {
        // fall through: cancel
      }
      tell(
        ctx,
        `Archangel Michael could not judge the ${what} input, so the ${what} was cancelled. Nothing was sent.`,
        'error',
      );
      return undefined;
    };
    /**
     * Custom summary instructions (`/compact <text>`, RPC `compact`, /tree's custom prompt) never
     * pass `input`: pi handles them itself and appends them to the summarizer's prompt. They are
     * judged as the newest typed text of the summary's request (so a rejection cancels it), and the
     * summary restores the placeholders they emitted, as it does for the rest of its input.
     */
    const judgeInstructions = async (
      r: AamRequest,
      text: string | undefined,
    ): Promise<
      { kind: 'text'; text: string | undefined } | { kind: 'rejected'; reply: string }
    > => {
      if (text === undefined || text === '') return { kind: 'text', text };
      const result = await r.user(text, { newest: true });
      return result.kind === 'rejected' ? { kind: 'rejected', reply: result.reply } : result;
    };
    /** pi's summarizers, loaded once from the running pi (a failed load is tried again next time). */
    let loading: Promise<PiSummarizers> | undefined;
    const summarizers = (): Promise<PiSummarizers> => {
      if (options.summarizers) return Promise.resolve(options.summarizers);
      loading ??= loadPiSummarizers(options.piLocator).then(
        (loaded) => loaded.summarizers,
        (e: unknown) => {
          loading = undefined;
          throw e;
        },
      );
      return loading;
    };
    /** What the summary call needs from pi, as pi's own summary path passes it. */
    const summaryCall = (ctx: Ctx) => {
      const registry = ctx.modelRegistry;
      if (!ctx.model) throw new Error('no model is selected');
      if (!registry) throw new Error('pi gave no model registry');
      let settings: unknown;
      try {
        settings = pi.getSettings?.();
      } catch {
        settings = undefined; // pi's defaults
      }
      const { retry, request, branchReserveTokens } = summarySettings(settings);
      // Through the registry, auth is resolved at request time and a virtual model is routed (pi's
      // ModelRuntime.streamSimple); the provider retries and timeout are those pi's session adds.
      const streamFn: StreamFn = (model, context, opts) => {
        const merged: Record<string, unknown> = { ...record(opts) };
        for (const [k, v] of Object.entries(request)) merged[k] ??= v; // the caller's own win
        return registry.streamSimple(model, context, merged);
      };
      const callbacks: RetryCallbacks = {
        onRetryScheduled: (attempt, maxAttempts) => {
          if (ctx.hasUI)
            ctx.ui?.setStatus('aam', `${SHIELD} summary retry ${attempt}/${maxAttempts}`);
        },
        onRetryFinished: () => status(ctx),
      };
      return { model: ctx.model, streamFn, retry, callbacks, branchReserveTokens };
    };

    on(
      'session_before_compact',
      async (
        event: {
          preparation: Record<string, unknown> & {
            messagesToSummarize: PiMessage[];
            turnPrefixMessages: PiMessage[];
            previousSummary?: string;
          };
          customInstructions?: string;
          signal?: AbortSignal;
        },
        ctx: Ctx,
      ) => {
        const p = event.preparation;
        const request = requestFor(ctx); // the summarizer's call
        const judged = await judgeForSummary('compaction', ctx, request, async (r) => ({
          preparation: {
            ...p,
            messagesToSummarize: (
              await transformContext(r, p.messagesToSummarize, { summary: true })
            ).messages,
            turnPrefixMessages: (await transformContext(r, p.turnPrefixMessages, { summary: true }))
              .messages,
            previousSummary:
              typeof p.previousSummary === 'string'
                ? await r.document(p.previousSummary, { context: true })
                : p.previousSummary,
          },
          instructions: await judgeInstructions(r, event.customInstructions),
        }));
        if (!judged || judged.instructions.kind === 'rejected') {
          if (judged?.instructions.kind === 'rejected')
            tell(ctx, judged.instructions.reply, 'error');
          // Belt and braces: should pi summarize anyway, it reads withheld copies.
          p.messagesToSummarize = withholdAll(p.messagesToSummarize);
          p.turnPrefixMessages = withholdAll(p.turnPrefixMessages);
          if (typeof p.previousSummary === 'string') p.previousSummary = WITHHELD_TEXT;
          return { cancel: true };
        }
        const transformed = judged.preparation;
        const instructions = judged.instructions.text;
        // Assign new arrays (the originals may be live transcript objects), then summarize ourselves.
        p.messagesToSummarize = transformed.messagesToSummarize;
        p.turnPrefixMessages = transformed.turnPrefixMessages;
        p.previousSummary = transformed.previousSummary;
        try {
          const call = summaryCall(ctx);
          const s = await summarizers();
          const result = await protectedWindow.around(() =>
            s.compact(
              transformed,
              call.model,
              undefined, // auth: resolved by the registry at request time
              undefined,
              instructions, // judged; nothing is restored into them
              event.signal,
              ctx.thinkingLevel,
              call.streamFn,
              undefined,
              call.retry,
              call.callbacks,
            ),
          );
          if (event.signal?.aborted) return { cancel: true };
          const summary = request.restore().text(result.summary);
          wrote.compaction = summary;
          return { compaction: { ...result, summary } };
        } catch (e) {
          // No fallback to pi's own summary of the judged copy: it would store placeholders, and a
          // later session numbers new placeholders without skipping those (test/numbering.test.ts).
          if (!event.signal?.aborted)
            tell(
              ctx,
              `Archangel Michael: the compaction summary failed (${failureReason(e)}), so compaction was cancelled.`,
              'error',
            );
          return { cancel: true };
        }
      },
    );

    on(
      'session_before_tree',
      async (
        event: {
          preparation: {
            entriesToSummarize: PiEntry[];
            userWantsSummary: boolean;
            customInstructions?: string;
            replaceInstructions?: boolean;
          };
          signal: AbortSignal;
        },
        ctx: Ctx,
      ) => {
        const p = event.preparation;
        if (!p.userWantsSummary || p.entriesToSummarize.length === 0) return undefined;
        const request = requestFor(ctx); // the summarizer's call
        const judged = await judgeForSummary('branch summary', ctx, request, async (r) => ({
          entries: await transformEntries(r, p.entriesToSummarize),
          instructions: await judgeInstructions(r, p.customInstructions),
        }));
        if (!judged) return { cancel: true };
        if (judged.instructions.kind === 'rejected') {
          tell(ctx, judged.instructions.reply, 'error');
          return { cancel: true };
        }
        const { entries } = judged;
        const instructions = judged.instructions.text;
        // pi summarizes the very array the preparation points to: swap in the copies (the entries
        // themselves are live session objects and are not mutated).
        p.entriesToSummarize.splice(0, p.entriesToSummarize.length, ...entries);
        try {
          const call = summaryCall(ctx);
          const s = await summarizers();
          const result = await protectedWindow.around(() =>
            s.generateBranchSummary(entries, {
              model: call.model,
              signal: event.signal,
              customInstructions: instructions, // judged; nothing is restored into them
              replaceInstructions: p.replaceInstructions,
              thinkingLevel: ctx.thinkingLevel,
              reserveTokens: call.branchReserveTokens,
              streamFn: call.streamFn,
              retry: call.retry,
              callbacks: call.callbacks,
            }),
          );
          if (result.aborted || event.signal.aborted) return { cancel: true };
          if (result.error !== undefined) throw new Error(result.error);
          if (typeof result.summary !== 'string') throw new Error('pi returned no summary');
          const summary = request.restore().text(result.summary);
          wrote.branch = summary;
          return {
            summary: {
              summary,
              details: {
                readFiles: result.readFiles ?? [],
                modifiedFiles: result.modifiedFiles ?? [],
              },
              ...(result.usage === undefined ? {} : { usage: result.usage }),
            },
          };
        } catch (e) {
          // As for compaction: cancel rather than let pi store a summary with placeholders.
          if (!event.signal.aborted)
            tell(
              ctx,
              `Archangel Michael: the branch summary failed (${failureReason(e)}), so navigation was cancelled.`,
              'error',
            );
          return { cancel: true };
        }
      },
    );

    // pi keeps only the last handler's result: an extension loaded after AAM that returns anything
    // but a cancel makes pi drop AAM's summary and summarize itself, with the custom instructions as
    // typed (pi reads its own copy) and a stored summary that keeps placeholders. AAM can't prevent
    // that; it says so once the summary is stored, when that summary isn't the one AAM wrote.
    const overridden = (what: string, ctx: Ctx) =>
      tell(
        ctx,
        `Archangel Michael: another extension or pi itself wrote this ${what}, not Archangel Michael, so its custom instructions were not judged and it may hold placeholders. Archangel Michael must be the last extension to answer the ${what}.`,
        'warning',
      );
    on(
      'session_compact',
      (event: { compactionEntry?: { summary?: unknown }; fromExtension?: boolean }, ctx: Ctx) => {
        const ours = wrote.compaction;
        wrote.compaction = undefined;
        if (
          ours !== undefined &&
          event.fromExtension === true &&
          event.compactionEntry?.summary === ours
        )
          return;
        overridden('compaction summary', ctx);
      },
    );
    // What the person allowed, they allowed where they were in the conversation.
    on('session_tree', () => guard.forgetAnswers());
    on(
      'session_tree',
      (event: { summaryEntry?: { summary?: unknown }; fromExtension?: boolean }, ctx: Ctx) => {
        const ours = wrote.branch;
        wrote.branch = undefined;
        if (event.summaryEntry === undefined) return; // navigated without a summary
        if (
          ours !== undefined &&
          event.fromExtension === true &&
          event.summaryEntry.summary === ours
        )
          return;
        overridden('branch summary', ctx);
      },
    );

    /** `/aam`'s lines on judgment memory (counts only). */
    const memoryLines = (): string[] => {
      const c = conversation;
      if (c === undefined || aam.memory === undefined)
        return [`Judgment memory: off${memoryOff === undefined ? '' : ` (${memoryOff})`}`];
      const st = c.stats();
      const m = c.memory;
      const key =
        m.keyVia === 'quis'
          ? m.keyPlace === 'keychain'
            ? 'the key in the login Keychain (through quis)'
            : 'the key in quis’s key file (mode 600)'
          : `the key in pi’s key file (mode 600${m.keyWhy === undefined ? '' : `: ${m.keyWhy}`})${m.keyMade ? ', made at this start' : ''}`;
      return [
        `Judgment memory: on for this pi session: ${st.loaded} records loaded, ${aam.stats().remembered} remembered, ${st.written} written${st.skipped > 0 ? `, ${st.skipped} appends skipped` : ''}`,
        `  fingerprints and outcomes only, never text; in ${m.dir}; ${key}. /aam forget deletes every pi session's.`,
      ];
    };

    // The status bar is one short word; this is the breakdown behind it (counts only).
    pi.registerCommand('aam', {
      description:
        'Archangel Michael: what the 🛡 status means, and the counts behind it (/aam forget: delete what pi remembers)',
      handler: async (args, ctx) => {
        if (aside(ctx)) {
          ctx.ui.notify(
            'Archangel Michael: this copy (loaded as an installed pi package) stands aside in this session; the subagent entry pi-subagents loaded protects it.',
            'info',
          );
          return;
        }
        if (args.trim() === 'forget') {
          const dir = memory.dir;
          aam.useMemory(undefined);
          // What this session judged but hadn't written yet goes too, and nothing more is remembered.
          conversation?.discard();
          conversation = undefined;
          generation += 1;
          memoryOff = 'forgotten with /aam forget; the next pi session remembers again';
          if (dir === undefined) {
            ctx.ui.notify('Archangel Michael keeps no judgment memory here.', 'info');
            return;
          }
          const r = await forgetPiMemory(dir);
          ctx.ui.notify(
            `Archangel Michael deleted the judgment memory of ${r.conversations} pi session${r.conversations === 1 ? '' : 's'} (fingerprints only; the key stays)${r.failed > 0 ? `; ${r.failed} entr${r.failed === 1 ? 'y' : 'ies'} could not be deleted` : ''}.`,
            r.failed > 0 ? 'warning' : 'info',
          );
          return;
        }
        const subagentLine = subagents
          ? subagents.line()
          : 'Subagent: this session is a subagent of a protected pi session (pi-subagents loaded Archangel Michael in it)';
        ctx.ui.notify(
          [
            breakdown(state(), aam.summary()),
            ...memoryLines(),
            ...(team ? [team.line()] : []),
            ...[guard.line()].filter((line) => line !== undefined),
            subagentLine,
          ].join('\n'),
          'info',
        );
      },
    });
  };
}

/** The first line of a refused prompt's notice (`rejectionText`). */
const NEVER_SENT = 'Archangel Michael blocked this prompt. It never reached the model.';

/** Why a call was refused, as it is counted. */
const STOPPED = {
  placeholder: 'kept_back',
  earlier: 'earlier_session',
  mark: 'mark',
  unclear: 'own_word',
} as const satisfies Record<string, StoppedWhy>;

/** This copy's part of what the process counts (`activity-node.ts`), as one conversation of it. */
interface Activity {
  /** What each `Aam` tells. */
  count: (count: Count) => void;
  /** A session begins: from here the process shows as one that is protected. */
  begin: () => void;
  note: (note: Note) => void;
  /** The session is over: what it counted is written. */
  end: () => Promise<void>;
}

/**
 * Whether this extension counts, and where; undefined when it doesn't. Then what is over goes here, as
 * it does at every start, and all of it when the config turns counting off. `QUIS_ACTIVITY=0` speaks for
 * this pi alone: what others counted stays.
 */
async function activitySetup(
  options: AamPiOptions,
  d: { config: AamConfig; configProblems: readonly string[]; own: boolean },
  failMode: () => FailMode,
): Promise<Activity | undefined> {
  const o = options.activity;
  if (o === false || (o === undefined && !d.own)) return undefined;
  const node = await import('@archangelmichael/aam/node');
  const dir = o?.dir ?? node.activityPlace();
  if (dir === undefined) return undefined;
  const off = d.config.activity?.local === false;
  if (off || (o === undefined && node.activitySwitchedOff())) {
    await within(node.tidyActivity(dir, off), ACTIVITY_FLUSH_WAIT_MS);
    return undefined;
  }
  const broken = d.configProblems.length > 0;
  if (broken && o === undefined) {
    // A configuration that can't be used may still say that nothing is counted.
    const path = process.env.QUIS_CONFIG || node.defaultConfigPath();
    if (await node.brokenConfigTurnsOff(path)) {
      await within(node.tidyActivity(dir), ACTIVITY_FLUSH_WAIT_MS);
      return undefined;
    }
  }
  let recorder: ActivityRecorder | undefined;
  let conversation = 0;
  const notes = (list: readonly Note[]) => recorder?.note(conversation, 'pi', list);
  return {
    count: (count) => notes(node.notesOf(count, failMode() === 'open' ? 'pass' : 'refused')),
    begin: () => {
      recorder = node.activityRecorder(dir, 'pi');
      conversation ||= recorder.conversation();
      notes([{ what: 'new_conversation' }]);
      if (broken) notes([{ what: 'failing', why: 'config' }]);
    },
    note: (note) => notes([note]),
    end: async () => {
      notes([{ what: 'new_conversation' }]);
      await recorder?.flush();
    },
  };
}

/** Why the memory couldn't be opened, in words (a `MemoryError`'s message never holds a path or a key). */
function memoryWhy(e: unknown): string {
  return e instanceof Error && e.name === 'MemoryError' ? e.message : 'it could not be opened';
}

/**
 * Whether this extension keeps judgment memory, and how to open its store (once per process): on
 * by default for pi's own load, off for a caller that passed its own engine or config unless it
 * opts in, off with `judgment_memory.enabled: false`, an invalid config, no directory, or an engine
 * with no build id.
 */
async function memorySetup(
  options: AamPiOptions,
  d: { engine: Engine; config: AamConfig; configProblems: readonly string[]; own: boolean },
): Promise<{ open?: () => Promise<JudgmentMemory>; off?: string; dir?: string }> {
  const o = options.memory;
  const settings = d.config.judgmentMemory ?? {
    enabled: null,
    dir: null,
    ttlDays: 30,
    maxBytes: 256 << 20,
  };
  const node = await import('@archangelmichael/aam/node');
  // The directory, whether memory is on or off: `/aam forget` deletes what earlier sessions kept.
  const dir = (o === false ? undefined : o?.dir) ?? settings.dir ?? node.defaultMemoryDir();
  if (o === false) return { off: 'turned off by the extension’s caller', dir };
  if (o === undefined && !d.own) return { off: 'not asked for by the extension’s caller', dir };
  if (d.configProblems.length > 0) return { off: 'the configuration is invalid', dir };
  if (settings.enabled === false) return { off: 'judgment_memory.enabled is false', dir };
  if (dir === undefined)
    return { off: 'there is no home directory to keep it in; set judgment_memory.dir' };
  const engineBuild = o?.engineBuild ?? node.engineBuildOf(d.engine);
  if (engineBuild === undefined) return { off: 'the engine has no build id', dir };
  let opening: Promise<JudgmentMemory> | undefined;
  const open = () => {
    opening ??= node.JudgmentMemory.open({
      dir,
      key: { quis: o?.quis },
      ttlDays: settings.ttlDays,
      maxBytes: settings.maxBytes,
      engineBuild,
      settings: {
        policies: d.config.policies,
        customTerms: d.config.customTerms,
        names: d.config.names,
      },
    });
    // A failed open is tried again at the next session start.
    opening.catch(() => {
      opening = undefined;
    });
    return opening;
  };
  return { open, dir };
}

/** Whether `name` is pi's own tool, on this machine: an extension may put another in its place (ssh). */
function builtinTool(pi: PiAPI, name: string): boolean {
  try {
    const tools = pi.getAllTools?.();
    if (!Array.isArray(tools)) return false;
    const tool = tools.map(record).find((t) => t.name === name);
    return record(record(tool).sourceInfo).source === 'builtin';
  } catch {
    return false;
  }
}

/** What went into each tool call of a reply. */
function callsOf(message: PiMessage, restore: ReplyRestore): CallOfReply[] {
  if (!Array.isArray(message.content)) return [];
  const text = message.content
    .map((b) => (b.type === 'text' && typeof b.text === 'string' ? b.text : ''))
    .join('\n');
  return message.content
    .filter((b) => b.type === 'toolCall')
    .map((b) => {
      const id = callId(b);
      const names = restore.putInto(id);
      const goesOn = typeof b.name === 'string' && b.name.startsWith('subagent');
      if (!runsReplysScript(b.name, record(b.arguments))) return { id, names, goesOn };
      // Its script gets the values with the reply's text.
      const inScript = restore.placeholders(text).keys();
      return { id, names: new Set([...names, ...inScript]), script: text, goesOn };
    });
}

/** Whether a reply makes pi-subagents write a schedule into the project folder. */
const repliesWithSchedule = (message: PiMessage): boolean =>
  Array.isArray(message.content) &&
  message.content.some((b) => {
    const { type, name, arguments: args } = record(b);
    return type === 'toolCall' && createsSchedule(name, record(args));
  });

/** The variable the quis plugin for Claude Code reads (docs/aam-plugin.md §8.1). */
const PROTECTED_BY = 'AAM_PROTECTED_BY';

/**
 * `AAM_PROTECTED_BY=aam-pi:<this pid>`, set only while a model call that AAM judged is in flight:
 * this session's own turn (from the end of `context` to the reply's `message_end`) and AAM's own
 * summaries. pi's Claude connection starts its Claude Code during that call, so that Claude Code
 * inherits the marker, and the quis plugin stands aside there instead of judging the same text
 * twice. The plugin also checks that the marker's pid is its Claude Code's parent and that the
 * entrypoint is the Agent SDK's, so a program or a `claude` typed into pi's shell that inherits it
 * stays judged. A subagent's own AAM (src/subagents.ts) opens the window for its own judged calls:
 * in pi's process for a foreground child, in its runner for a background one. The marker is one
 * variable per process, so a foreground child's call that ends while this session's call is in
 * flight closes it early: that call's Claude Code may then be judged by the plugin too (twice, never
 * unjudged). Every end of the call closes it: the reply, an error or abort (pi then ends the
 * message, the turn and the run), a tool starting, the session ending.
 */
const protectedWindow = {
  open(): void {
    process.env[PROTECTED_BY] = `aam-pi:${process.pid}`;
  },
  close(): void {
    delete process.env[PROTECTED_BY];
  },
  async around<T>(work: () => Promise<T>): Promise<T> {
    protectedWindow.open();
    try {
      return await work();
    } finally {
      protectedWindow.close();
    }
  },
};

export default createAamExtension();
