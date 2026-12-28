// Subagents started from a protected pi session are protected too (pi-subagents 0.90.0).
//
// pi-subagents starts its children without the parent's extensions: a foreground child is a session
// inside the parent pi built with `noExtensions`, a background child runs in a detached runner that
// loads at most pi's installed packages, never one pi was started with (`pi -e`). Its host API,
// `registerRequiredChildExtensions` (`pi-subagents/required-child-extensions`), names extension files
// every native child of one parent session loads, whatever its agent's `extensions` say. The
// registry is process-wide (`globalThis[Symbol.for("pi-subagents.required-child-extensions.v1")]`),
// keyed by the parent's `sessionManager.getSessionId()`, so any copy of the API registers for the
// copy pi loaded. What pi-subagents does with it:
//   - a required file that fails to load, or whose handler throws at `session_start`, rejects the
//     launch before the child's first prompt (`Required child extension failed …`);
//   - `requireForAllRunners: true` refuses a launch on a runner that can't load it (an external CLI
//     such as `claude-code`, an external job, another machine) before anything starts, and keeps the
//     requirement with the run (nested, resumed, recovered, workflow and appended children), even
//     after the registration is disposed;
//   - a nested child inherits the requirement from its parent child's runtime, not the registry.
//
// aam-pi registers its subagent entry (`subagent.js`, the default extension in its subagent role)
// for its session at every session start, and disposes it when the session ends. When it can't, it
// blocks every tool of pi-subagents but those known to start nothing (`STARTS_NOTHING`), so no child runs
// unprotected through one, a tool that a later version adds included. pi-subagents' slash commands (`/run`,
// `/prompt-workflow`, `/subagents-refine`), schedules and RPC launches don't pass `tool_call`; after a
// failed registration they would start children unprotected, which the notice and `/aam` say.
//
// While the children are protected, a call that hands a secret to them and to nobody else asks nobody
// (`ProtectedRuns`; src/guard.ts asks before every other one).
//
// One snapshot per session: pi-subagents' API refuses a second host, and billion-context writes its
// own entry straight into the map, first wins. When another host's snapshot is already there, aam-pi
// composes (`#compose`): its entries verbatim, then aam-pi's. When aam-pi is first, a first-wins host
// finds it and yields, so its children lose that host's extension (billion-context 0.1.216 logs it).

import { readFile, realpath, stat } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join, parse } from 'node:path';
import { pathToFileURL } from 'node:url';

/** pi-subagents' registration input (`RegisterRequiredChildExtensionsInput`, 0.90.0). */
export interface RequiredChildExtensionsInput {
  sessionId: string;
  extensions: { id: string; path: string }[];
  requireForAllRunners?: boolean;
}
export type RegisterRequiredChildExtensions = (input: RequiredChildExtensionsInput) => {
  dispose(): void;
};

/** Where pi-subagents' registration is: found, not there at all, or there but unusable (why). */
export type LocatedRegistration =
  | { kind: 'found'; register: RegisterRequiredChildExtensions }
  | { kind: 'absent' }
  | { kind: 'unusable'; why: string };

export interface PiSubagentsOptions {
  /**
   * The extension file pi-subagents loads in every child of this session (default: this package's
   * `subagent.js`, the default extension in its subagent role). A caller that builds the extension
   * with options of its own names a file that builds it with the same ones.
   */
  extension?: string;
  /** Finds pi-subagents' registration (default: the pi-subagents pi loaded; tests pass their own). */
  locate?: (pi: PiDiscovery) => Promise<LocatedRegistration>;
}

/** The slice of pi's ExtensionAPI (pi 1.7.0) that shows which extension registered a tool or command. */
export interface PiDiscovery {
  getAllTools?(): unknown;
  getCommands?(): unknown;
}

/** The id pi-subagents shows in its launch evidence for aam-pi's entry. */
export const SUBAGENT_EXTENSION_ID = 'archangel-michael';
/** pi-subagents' launch tools, by name: another extension's `subagent` is blocked too (`defaultLocate`). */
export const LAUNCH_TOOLS: ReadonlySet<string> = new Set([
  'subagent',
  'subagent_launch',
  'subagent_workflow',
]);
/**
 * Those of pi-subagents' tools that start no child, wake none and ask no model, each read in its source
 * (0.91.0). Every other tool of its is blocked while this session's children can't be protected: launches,
 * `subagent_resume` and `subagent_steer` (which starts a new child where the run is over),
 * `subagent_schedule`, `subagent_refine` (a reviewer), `subagent_project` (another pi),
 * `subagent_watchdog` (a model call of its own), and what a later version adds.
 */
export const STARTS_NOTHING: ReadonlySet<string> = new Set([
  'subagent_agents', // lists agents
  'subagent_status', // shows runs and children's questions
  'subagent_wait',
  'subagent_stop',
  'subagent_reply', // a file that the child which asked waits for
  'subagent_dismiss', // closes panes that are over
  'subagent_worktree', // removes git worktrees
  'subagent_lane', // reads and notes a merge in a manifest
  'subagent_mission', // notes on a goal
  'subagent_inspector', // a pane that shows a run
  'subagent_child_command', // the state of a child's command, or its end
  'subagent_spawn_budget', // asks the person for a higher limit
  'subagent_agent_edit', // writes agent files
  'contact_supervisor',
  // What a child gets.
  'structured_output',
  'subagent_command', // a shell command, not a child
  'watchdog_diff',
]);
/** pi-subagents' own command names (any one shows where its package is). */
const PI_SUBAGENTS_COMMANDS = new Set(['run', 'subagents', 'subagents-doctor', 'subagents-status']);
const PACKAGE = 'pi-subagents';
const API = './required-child-extensions';
/**
 * The oldest pi-subagents aam-pi trusts: from 0.82.0 a required extension that pi didn't load at all
 * (or loaded under another spelling of its path) stops the launch; before, the child started
 * without it and nobody was told.
 */
export const MIN_PI_SUBAGENTS = '0.82.0';
/**
 * pi-subagents' commands that start a child (0.90.0), which no tool call guards: `/subagents-refine`
 * launches a proposal child through the same slash path as `/run`.
 */
export const OPEN_LAUNCHERS = '/run, /prompt-workflow, /subagents-refine';

/** Whether a version string (`x.y.z…`) is at least `min`; false when it isn't one. */
export function atLeast(version: unknown, min: string): boolean {
  const parse = (v: string) => /^(\d+)\.(\d+)\.(\d+)/.exec(v)?.slice(1).map(Number);
  const a = typeof version === 'string' ? parse(version) : undefined;
  const b = parse(min)!;
  if (a === undefined) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return true;
}

/** Why a pi-subagents package can't be trusted to load aam-pi in every child, if it can't. */
function tooOld(manifest: Record<string, unknown>): string | undefined {
  if (atLeast(manifest.version, MIN_PI_SUBAGENTS)) return undefined;
  const v =
    typeof manifest.version === 'string' ? ` ${manifest.version}` : ' of an unknown version';
  return `pi-subagents${v} is older than ${MIN_PI_SUBAGENTS}, which a child could start without Archangel Michael under; update pi-subagents`;
}

const record = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};

/** A short, single-line reason (an error's first line, at most 200 characters). */
export function reasonOf(error: unknown): string {
  const text = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  const line = (text.split(/\r?\n/, 1)[0] ?? '')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (line === '') return 'unknown error';
  return line.length > 200 ? `${line.slice(0, 199)}…` : line;
}

/** The nearest package.json above `file` (at most 32 levels): its directory and contents. */
async function packageOf(
  file: string,
): Promise<{ root: string; manifest: Record<string, unknown> } | undefined> {
  let dir = dirname(file);
  for (let i = 0; i < 32; i++) {
    try {
      const manifest = record(JSON.parse(await readFile(join(dir, 'package.json'), 'utf8')));
      return { root: dir, manifest };
    } catch {
      // not here (or not JSON): go up
    }
    const up = dirname(dir);
    if (up === dir || dir === parse(dir).root) return undefined;
    dir = up;
  }
  return undefined;
}

/** The file a package's `exports["./required-child-extensions"]` names, relative to its root. */
function apiTarget(manifest: Record<string, unknown>): string | undefined {
  const entry = record(manifest.exports)[API];
  if (typeof entry === 'string') return entry;
  const e = record(entry);
  for (const condition of ['import', 'node', 'default']) {
    const target = e[condition];
    if (typeof target === 'string') return target;
  }
  return undefined;
}

async function importRegister(file: string): Promise<LocatedRegistration> {
  try {
    const mod = record(await import(pathToFileURL(file).href));
    const register = mod.registerRequiredChildExtensions;
    if (typeof register !== 'function')
      return { kind: 'unusable', why: 'pi-subagents has no registerRequiredChildExtensions' };
    return { kind: 'found', register: register as RegisterRequiredChildExtensions };
  } catch (e) {
    return { kind: 'unusable', why: `pi-subagents' registration API didn't load (${reasonOf(e)})` };
  }
}

/** The `sourceInfo.path`s of pi's launch tools and of pi-subagents' commands, as pi reports them. */
function sources(pi: PiDiscovery): { tools: string[]; commands: string[] } {
  const pathOf = (entry: unknown) => {
    const p = record(record(entry).sourceInfo).path;
    return typeof p === 'string' && p.startsWith('/') ? p : undefined;
  };
  const list = (get: (() => unknown) | undefined): unknown[] => {
    try {
      const value = get?.();
      return Array.isArray(value) ? value : [];
    } catch {
      return [];
    }
  };
  const tools = list(pi.getAllTools?.bind(pi))
    .filter((t) => LAUNCH_TOOLS.has(record(t).name as string))
    .map(pathOf);
  const commands = list(pi.getCommands?.bind(pi))
    .filter((c) => PI_SUBAGENTS_COMMANDS.has(record(c).name as string))
    .map(pathOf);
  const defined = (xs: (string | undefined)[]) => [...new Set(xs.filter((x) => x !== undefined))];
  return { tools: defined(tools), commands: defined(commands) };
}

/**
 * Find pi-subagents' registration: first in the package pi loaded it from (the package that holds the
 * source file of its `subagent` tool, or of its commands), then `pi-subagents/required-child-extensions`
 * resolved from this package (a pi package install next to it). Nothing is fetched and nothing is
 * looked up from the working directory. A launch tool from an extension that isn't pi-subagents is
 * unusable: aam-pi can't make that extension's children load it.
 */
export function defaultLocate(from: string): (pi: PiDiscovery) => Promise<LocatedRegistration> {
  return async (pi) => {
    const { tools, commands } = sources(pi);
    for (const source of [...tools, ...commands]) {
      let real: string;
      try {
        real = await realpath(source);
      } catch {
        real = source;
      }
      const pkg = await packageOf(real);
      if (pkg?.manifest.name !== PACKAGE) {
        if (tools.includes(source))
          return {
            kind: 'unusable',
            why: 'the subagent tool comes from an extension that is not pi-subagents',
          };
        continue;
      }
      const version = typeof pkg.manifest.version === 'string' ? ` ${pkg.manifest.version}` : '';
      const old = tooOld(pkg.manifest);
      if (old !== undefined) return { kind: 'unusable', why: old };
      const target = apiTarget(pkg.manifest);
      if (target === undefined)
        return {
          kind: 'unusable',
          why: `pi-subagents${version} has no registration API (0.82.0 has it)`,
        };
      return importRegister(join(pkg.root, target));
    }
    try {
      const file = createRequire(from).resolve(`${PACKAGE}/required-child-extensions`);
      const pkg = await packageOf(await realpath(file));
      const old =
        pkg?.manifest.name === PACKAGE
          ? tooOld(pkg.manifest)
          : 'pi-subagents of an unknown version';
      if (old !== undefined) return { kind: 'unusable', why: old };
      return await importRegister(file);
    } catch {
      return tools.length > 0
        ? { kind: 'unusable', why: "pi-subagents' registration API wasn't found" }
        : { kind: 'absent' };
    }
  };
}

/** Whose tool a name is: pi-subagents' own, another's, or not known (an older pi). */
type Origin = 'theirs' | 'other' | 'unknown';

/** Which package a tool's source file belongs to doesn't change while pi runs. */
const packages = new Map<string, string | undefined>();

async function originOf(pi: PiDiscovery, name: string): Promise<Origin> {
  let all: unknown;
  try {
    all = pi.getAllTools?.();
  } catch {
    return 'unknown';
  }
  const tool = Array.isArray(all) ? all.map(record).find((t) => t.name === name) : undefined;
  const { path } = record(tool?.sourceInfo);
  if (typeof path !== 'string') return 'unknown';
  // What pi-subagents gives a child from inside its own program: no extension that is loaded from a file
  // has such a name.
  if (path.startsWith(`<inline:${PACKAGE}:`)) return 'theirs';
  if (!path.startsWith('/')) return 'other';
  if (!packages.has(path)) {
    const manifest = (await packageOf(await realpath(path).catch(() => path)))?.manifest;
    packages.set(path, typeof manifest?.name === 'string' ? manifest.name : undefined);
  }
  return packages.get(path) === PACKAGE ? 'theirs' : 'other';
}

/**
 * Whether a call of `name` could start a child: pi-subagents' launch tools by name, whoever registered them,
 * and every other tool of its but those of `STARTS_NOTHING`, so that one it adds later is taken for one that
 * does. Where pi doesn't say whose a tool is, its name says so.
 */
export async function couldStart(pi: PiDiscovery, name: string): Promise<boolean> {
  if (LAUNCH_TOOLS.has(name)) return true;
  if (STARTS_NOTHING.has(name)) return false;
  const origin = await originOf(pi, name);
  return origin === 'theirs' || (origin === 'unknown' && name.startsWith('subagent_'));
}

/** pi-subagents' tools that hand a text to new children, which load AAM. */
const NEW_CHILD: ReadonlySet<string> = new Set([
  'subagent',
  'subagent_launch',
  'subagent_workflow',
]);
/** Those that hand one to a run by its id; `steer` too starts a new child where the run is over. */
const RUNNING_CHILD: ReadonlySet<string> = new Set(['subagent_steer', 'subagent_resume']);
/** The shortest beginning of a run's id that pi-subagents gives out. */
const RUN_ID_START = 8;

/** Whether a call asks pi-subagents to put the child's session on the web (`gh gist create`). */
const shares = (input: unknown): boolean => /\bshare\b/.test(JSON.stringify(input) ?? '');

/**
 * The runs that this session started while its children were protected. pi-subagents keeps what a run must
 * load with the run, for its resumes too; a run of another session, or of a pi without AAM, may have none of
 * it, and is found by its id all the same.
 */
export class ProtectedRuns {
  readonly #ids = new Set<string>();

  /** A tool's result (`tool_result`), while the children are protected: the run it started, if it did. */
  note(name: string, details: unknown): void {
    if (!NEW_CHILD.has(name) && name !== 'subagent_resume') return;
    const { asyncId, runId } = record(details);
    for (const id of [asyncId, runId])
      if (typeof id === 'string' && id.length >= RUN_ID_START) this.#ids.add(id);
  }

  clear(): void {
    this.#ids.clear();
  }

  /**
   * Whether this call, in a session whose children are protected, hands its secrets to children of its and
   * to nobody else. `holds`: whether a text of the call has a secret in it.
   */
  async handsOver(
    pi: PiDiscovery,
    name: string,
    input: unknown,
    holds: (text: string) => boolean,
  ): Promise<boolean> {
    const { action, id, runId, resume } = record(input);
    // Before 0.91 one tool did it all, told apart by `action`.
    const continues =
      RUNNING_CHILD.has(name) ||
      (name === 'subagent' && RUNNING_CHILD.has(`subagent_${String(action)}`));
    if (!continues && (!NEW_CHILD.has(name) || action !== undefined)) return false;
    if (shares(input) || holdsAny(besideTheTask(name, input), holds)) return false;
    if ((await originOf(pi, name)) !== 'theirs') return false;
    // A script can have pi-subagents run a command here (`gate`). It says so through this tool before each
    // child, in a session that has it.
    if (name === 'subagent_workflow') return (await originOf(pi, 'subagent_launch')) === 'theirs';
    const run = continues ? (id ?? runId) : resume;
    if (run === undefined) return !continues;
    if (typeof run !== 'string' || run.length < RUN_ID_START) return false;
    return [...this.#ids].some((known) => known.startsWith(run));
  }
}

/** The texts of a call that only the children it starts get. */
const FOR_THE_CHILD: ReadonlySet<string> = new Set(['task', 'message']);
const FOR_THE_CHILDREN: ReadonlySet<string> = new Set(['script', 'args']);

/** A call without those. */
function besideTheTask(name: string, input: unknown): unknown {
  const without = (value: unknown, keys: ReadonlySet<string>) =>
    Object.fromEntries(Object.entries(record(value)).filter(([key]) => !keys.has(key)));
  if (name === 'subagent_workflow') return without(input, FOR_THE_CHILDREN);
  const rest = without(input, FOR_THE_CHILD);
  return Array.isArray(rest.tasks)
    ? { ...rest, tasks: rest.tasks.map((task) => without(task, FOR_THE_CHILD)) }
    : rest;
}

/** Whether `holds` says so of any string or key in `value`. */
function holdsAny(value: unknown, holds: (text: string) => boolean): boolean {
  if (typeof value === 'string') return holds(value);
  if (value === null || typeof value !== 'object') return false;
  return Object.entries(value).some(([k, v]) => holds(k) || holdsAny(v, holds));
}

/** Whether a call runs the workflow script that stands in the text of its own reply. */
export function runsReplysScript(name: unknown, args: Record<string, unknown>): boolean {
  if (name === 'subagent') return args.workflow === true;
  return name === 'subagent_workflow' && !(args.script ?? args.file ?? args.name);
}

/** Whether a reply's tool call makes pi-subagents write a schedule. */
export function createsSchedule(name: unknown, args: Record<string, unknown>): boolean {
  if (name === 'subagent_schedule') return args.op === 'create';
  const nested = record(args.options).action;
  return name === 'subagent' && (args.action === 'schedule.create' || nested === 'schedule.create');
}

/**
 * pi-subagents' registry (0.90.0, `src/shared/required-child-extensions.js`): one frozen snapshot per
 * parent session id, process-wide. Read here only to compose with another host's entry (below).
 */
const REGISTRY = Symbol.for('pi-subagents.required-child-extensions.v1');
function registryMap(): Map<string, unknown> | undefined {
  const r = (globalThis as Record<symbol, unknown>)[REGISTRY] as
    { version?: unknown; bySession?: unknown } | undefined;
  return r && r.version === 1 && r.bySession instanceof Map
    ? (r.bySession as Map<string, unknown>)
    : undefined;
}
type Entry = Readonly<{ id: string; path: string; requireForAllRunners?: true }>;
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_ENTRIES = 32;
/** A snapshot as pi-subagents keeps it (frozen entries of id and absolute path), else undefined. */
function entriesOf(value: unknown): readonly Entry[] | undefined {
  if (!Array.isArray(value) || value.length > MAX_ENTRIES) return undefined;
  for (const e of value as unknown[]) {
    const r = record(e);
    if (typeof r.id !== 'string' || !ID_PATTERN.test(r.id)) return undefined;
    if (typeof r.path !== 'string' || !r.path.startsWith('/')) return undefined;
    if (r.requireForAllRunners !== undefined && r.requireForAllRunners !== true) return undefined;
  }
  return value as readonly Entry[];
}

/**
 * The sessions a subagent-role aam-pi protects in this process (`subagent.js` adds its session at
 * start): a session-role copy loaded in the same child (aam-pi installed as a pi package, which a
 * background child loads as an ambient extension) stands aside for them, so one instance judges.
 */
const SUBAGENT_SESSIONS = Symbol.for('archangel-michael.aam-pi.subagent-sessions.v1');
export function subagentSessions(): Set<string> {
  const root = globalThis as Record<symbol, unknown>;
  const existing = root[SUBAGENT_SESSIONS];
  if (existing instanceof Set) return existing as Set<string>;
  const created = new Set<string>();
  root[SUBAGENT_SESSIONS] = created;
  return created;
}

/** Earlier registrations of this process's aam-pi instances, by session id (a `/reload` leaves one). */
const OWN = Symbol.for('archangel-michael.aam-pi.subagent-registrations.v1');
function own(): Map<string, { dispose(): void }> {
  const root = globalThis as Record<symbol, unknown>;
  const existing = root[OWN];
  if (existing instanceof Map) return existing as Map<string, { dispose(): void }>;
  const created = new Map<string, { dispose(): void }>();
  root[OWN] = created;
  return created;
}

type State =
  | { kind: 'registered'; sessionId: string }
  | { kind: 'absent' }
  | { kind: 'failed'; why: string }
  | { kind: 'not-asked' }
  | { kind: 'off' };

/**
 * One parent session's registration with pi-subagents. `start` at every session start (it drops the
 * previous one), `stop` at its end; `ensure` before a launch tool runs (it registers once more if the
 * first attempt found nothing, e.g. a tool registered after the session started).
 */
export class SubagentProtection {
  #state: State;
  #handle: { sessionId: string; dispose(): void } | undefined;
  readonly #extension: string;
  readonly #locate: ((pi: PiDiscovery) => Promise<LocatedRegistration>) | undefined;

  constructor(
    options: PiSubagentsOptions | false | undefined,
    defaults: { extension: string; locate: (pi: PiDiscovery) => Promise<LocatedRegistration> },
    asked: boolean,
  ) {
    this.#extension = (options ? options.extension : undefined) ?? defaults.extension;
    this.#locate = options === false ? undefined : (options?.locate ?? defaults.locate);
    this.#state =
      options === false ? { kind: 'off' } : asked ? { kind: 'absent' } : { kind: 'not-asked' };
  }

  /** Register for this session; the notice to show when its children can't be protected. */
  async start(pi: PiDiscovery, sessionId: string | undefined): Promise<string | undefined> {
    this.stop();
    if (this.#state.kind === 'off') return undefined;
    if (this.#state.kind !== 'not-asked') await this.#register(pi, sessionId);
    const s = this.#state as State;
    return s.kind === 'failed' || s.kind === 'not-asked'
      ? `Archangel Michael can’t protect this session’s subagents: ${this.#why()}. It blocks pi-subagents’ tools that can start one; its commands (${OPEN_LAUNCHERS}), scheduled runs and RPC launches would start children unprotected.`
      : undefined;
  }

  /** Whether a launch may go ahead: registered (or off); else it tries to register once more. */
  async ensure(pi: PiDiscovery, sessionId: string | undefined): Promise<boolean> {
    if (this.covers(sessionId)) return true;
    if (this.#state.kind === 'not-asked') return false;
    this.stop();
    await this.#register(pi, sessionId);
    return this.#state.kind === 'registered';
  }

  /** Whether a launch from this session needs nothing more: it is registered, or protection is off. */
  covers(sessionId: string | undefined): boolean {
    const s = this.#state;
    return s.kind === 'off' || (s.kind === 'registered' && s.sessionId === sessionId);
  }

  /** Whether this session's children load AAM. */
  get protecting(): boolean {
    return this.#state.kind === 'registered';
  }

  /** Drop this session's registration (pi-subagents keeps it for runs already launched). */
  stop(): void {
    const h = this.#handle;
    this.#handle = undefined;
    if (h) {
      try {
        h.dispose();
      } catch {
        // pi-subagents' dispose is idempotent and doesn't throw; nothing to undo either way
      }
      if (own().get(h.sessionId) === h) own().delete(h.sessionId);
    }
    if (this.#state.kind === 'registered') this.#state = { kind: 'absent' };
  }

  async #register(pi: PiDiscovery, sessionId: string | undefined): Promise<void> {
    if (sessionId === undefined || sessionId === '') {
      this.#state = { kind: 'failed', why: 'pi gave no session id to register the children under' };
      return;
    }
    let located: LocatedRegistration;
    try {
      located = await this.#locate!(pi);
    } catch (e) {
      located = { kind: 'unusable', why: reasonOf(e) };
    }
    if (located.kind === 'absent') {
      this.#state = { kind: 'absent' };
      return;
    }
    if (located.kind === 'unusable') {
      this.#state = { kind: 'failed', why: located.why };
      return;
    }
    // An earlier aam-pi of this process (before a /reload) may still hold this session's.
    own().get(sessionId)?.dispose();
    own().delete(sessionId);
    // Another host already holds the session's one snapshot (billion-context writes its own entry
    // into pi-subagents' map, first wins): compose rather than be refused.
    const existing = registryMap()?.get(sessionId);
    if (existing !== undefined) {
      await this.#compose(sessionId, existing);
      return;
    }
    try {
      const registration = located.register({
        sessionId,
        extensions: [{ id: SUBAGENT_EXTENSION_ID, path: this.#extension }],
        requireForAllRunners: true,
      });
      const handle = { sessionId, dispose: () => registration.dispose() };
      this.#handle = handle;
      own().set(sessionId, handle);
      this.#state = { kind: 'registered', sessionId };
    } catch (e) {
      this.#state = {
        kind: 'failed',
        why: `pi-subagents refused the registration (${reasonOf(e)})`,
      };
    }
  }

  /**
   * Replace another host's snapshot for the session with one that holds its entries verbatim, then
   * aam-pi's (every runner). This touches pi-subagents' internal map, as billion-context does: its
   * API allows one host per session. On stop the replaced snapshot goes back if the map still holds
   * aam-pi's. A snapshot that already names aam-pi's entry (another aam-pi copy) is left alone.
   */
  async #compose(sessionId: string, existing: unknown): Promise<void> {
    const map = registryMap()!;
    const theirs = entriesOf(existing);
    if (theirs === undefined) {
      this.#state = {
        kind: 'failed',
        why: 'another host’s entry for this session isn’t one pi-subagents keeps',
      };
      return;
    }
    let path: string;
    try {
      path = await realpath(this.#extension);
      if (!(await stat(path)).isFile()) throw new Error('not a file');
    } catch (e) {
      this.#state = {
        kind: 'failed',
        why: `the subagent entry is not an importable file (${reasonOf(e)})`,
      };
      return;
    }
    if (theirs.some((e) => e.id === SUBAGENT_EXTENSION_ID || e.path === path)) {
      this.#state = { kind: 'registered', sessionId }; // another aam-pi's entry protects it
      return;
    }
    if (theirs.length >= MAX_ENTRIES) {
      this.#state = {
        kind: 'failed',
        why: 'the session already holds as many required extensions as pi-subagents allows',
      };
      return;
    }
    const mine: Entry = Object.freeze({
      id: SUBAGENT_EXTENSION_ID,
      path,
      requireForAllRunners: true,
    });
    const composed = Object.freeze([...theirs, mine]);
    map.set(sessionId, composed);
    const handle = {
      sessionId,
      dispose: () => {
        if (map.get(sessionId) === composed) map.set(sessionId, existing);
      },
    };
    this.#handle = handle;
    own().set(sessionId, handle);
    this.#state = { kind: 'registered', sessionId };
  }

  /** Why a launch is blocked (only asked when `ensure` said no). */
  blockReason(): string {
    return `Archangel Michael blocked this subagent launch: the subagent would run unprotected (${this.#why()}). Fix that and restart pi, or run the work in this session.`;
  }

  #why(): string {
    const s = this.#state;
    switch (s.kind) {
      case 'failed':
        return s.why;
      case 'not-asked':
        return 'this Archangel Michael was built without subagent protection: createAamExtension’s subagents option';
      case 'absent':
        return "pi-subagents' registration API wasn't found";
      default:
        return 'unknown';
    }
  }

  /** `/aam`'s line. */
  line(): string {
    const s = this.#state;
    switch (s.kind) {
      case 'registered':
        return 'Subagents: protected (pi-subagents loads Archangel Michael in every child of this session, nested ones too; runners that can’t load it, such as external CLIs or other machines, are refused). A child’s placeholders stay literal here.';
      case 'off':
        return 'Subagents: not protected by Archangel Michael (turned off by the extension’s caller)';
      case 'absent':
        return 'Subagents: pi-subagents isn’t loaded; a tool that starts one would be blocked';
      default:
        return `Subagents: not protected (${this.#why()}); pi-subagents’ tools that can start one are blocked, its commands (${OPEN_LAUNCHERS}), scheduled runs and RPC launches are not`;
    }
  }
}
