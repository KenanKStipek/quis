// The request pipeline (docs/aam-plugin.md §5), per content segment. Integrations (AI SDK, pi,
// browser) walk their own payload formats and hand each segment to `Aam` with its role; this
// class owns judging, the session namespace, the judgment cache, rejection and fail mode.
//
// Hybrid mode (§1; `hybrid`): each segment is judged locally, then its locally cleaned text goes
// on to the hosted gate and the stricter verdict wins (hosted.ts). An integration walks each
// request twice, as aam-core's gather pass does: `request.gather(walk)` judges every segment
// locally and sends the new cleaned texts in one call, then `walk(request)` is the pass whose text
// goes out. Merged judgments are cached per session; a hosted failure is never cached.
//
// A new placeholder never takes a name already in the request (decided 2026-11-16): every text a
// request is handed reserves its placeholder-shaped words (`placeholderWords`), and the session
// numbers a new original past them (`Session.absorb`). The gather pass reserves every text before
// anything is numbered, in every mode; without it each segment reserves its own text as it goes.
//
// The judgment cache (judgment-cache.ts): text already judged under the same rules is never judged
// again. One least-recently-used cache per `Aam`, within `cacheBytes`, keyed by the text's SHA-256
// digest under everything else that decides the judgment (the policy id and version; in hybrid
// mode the synced terms' revision, and for a merged judgment the target model). It keeps no text:
// nothing for a judgment that left its text unchanged, the changed middle otherwise.
//
// Judgment memory (judgment-memory.ts, docs/aam-plugin.md §6), when an integration attaches one
// (`memory`): across restarts too, text already judged under the same rules is never judged again.
// As aam-core's pipeline: a local judgment is looked up after the cache misses, before the engine,
// and one that needs no map is remembered after it; in hybrid mode a merged judgment's hosted part
// is looked up under the gate's judging version after the local judgment, before the text is sent,
// and remembered after the call. A remembered judgment fills the cache. Nothing with a map is ever
// remembered: such a text is judged again locally, its map rebuilt in memory, and renamed per request
// as a fresh one (`Session.absorb`). Lookups are synchronous; writes are the store's, off this path.
//
// RADIOACTIVE: segments, originals and maps are in memory only. Nothing here logs; `stats()` and
// `summary()` carry counts, signal names and placeholder categories — never values (§6).

import type { AamConfig, FailMode, JudgeTools } from './config.js';
import {
  DEFAULT_CONFIG,
  HYBRID_POLICIES,
  TERM_EXPANDS_PROBLEM,
  termExpandsTooFar,
} from './config.js';
import { INJECTED_CONTEXT } from './content.js';
import { OWN_WORD, cutFrom, type Count, type CountPlace } from './count.js';
import {
  ENGINE_ERROR_SIGNAL,
  EngineError,
  EngineUnavailable,
  MAX_TERM_CATEGORY_BYTES,
  utf8Bytes,
  wellFormed,
  type CustomTerm,
  type Engine,
  type Verdict,
} from './engine.js';
import { beyondOwn, members, ownWords } from './members.js';
import {
  decidingFailure,
  HOSTED_ADVICE,
  isHostedSignal,
  judgeHostedCounted,
  mergeTerms,
  openPasses,
  type HostedErrorSignal,
  type HostedJudgment,
  type Hybrid,
  type JudgingVersions,
  type LocalJudgment,
  type PartlyJudged,
  type TermsSnapshot,
} from './hosted.js';
import {
  ENTRY_BYTES,
  JudgmentCache,
  type CacheBudget,
  delta,
  deltaBytes,
  digest,
  rebuild,
  type Delta,
} from './judgment-cache.js';
import type { ConversationMemory, LocalContext, LocalSettings } from './judgment-memory.js';
import type { Members } from './members.js';
import { ReplyRestore, isInjectionSignal } from './restore.js';
import {
  MAX_RESERVED,
  PLACEHOLDERS_EXHAUSTED_SIGNAL,
  PLACEHOLDER_LITERALS_SIGNAL,
  PlaceholdersExhausted,
  Session,
  isPlaceholder,
  placeholderWords,
  type Created,
} from './session.js';
import { foundIn, valuesOnly } from './call-values.js';
import { mapStrings, mapStringsInOrder, type Beside } from './scan.js';
import { WrittenCalls, core, replaced, type Placed } from './written.js';
import { PII_KINDS, type InForce } from './team.js';

export const WITHHELD_TEXT = '[withheld by Archangel Michael]';

/** The last line of the rejection reply when the session's placeholder numbers are used up. */
export const PLACEHOLDERS_EXHAUSTED_ADVICE =
  'This session has used up its placeholder numbers: start a new session and try again.';

/**
 * The synthesized reply for a rejected prompt (§5). When hosted judging failed (hybrid mode, a
 * `hosted.*` signal) the last line says why and what to do instead of "Edit the prompt and try
 * again." — the prompt is not at fault — and so it does when the session's placeholder numbers are
 * used up (`PLACEHOLDERS_EXHAUSTED_SIGNAL`). A rejection that names nothing says `engine.error`.
 */
export function rejectionText(signals: readonly string[]): string {
  const hosted = signals.find(isHostedSignal);
  return [
    'Archangel Michael blocked this prompt. It never reached the model.',
    `Signals: ${signals.join(', ') || ENGINE_ERROR_SIGNAL}`,
    hosted !== undefined
      ? HOSTED_ADVICE[hosted]
      : signals.includes(PLACEHOLDERS_EXHAUSTED_SIGNAL)
        ? PLACEHOLDERS_EXHAUSTED_ADVICE
        : 'Edit the prompt and try again.',
  ].join('\n');
}

/**
 * The reply when the configuration is invalid (§6, verbatim in every language): every send is
 * blocked until it is fixed. Problems name fields, rules and line numbers only.
 */
export function configErrorText(problems: readonly string[]): string {
  return [
    'Archangel Michael blocked this prompt. It never reached the model.',
    'Signals: config.invalid',
    `Problems: ${problems.join('; ')}`,
    'Fix these settings and try again.',
  ].join('\n');
}

export const CONFIG_INVALID_SIGNAL = 'config.invalid';
export const SEGMENT_TOO_LARGE_SIGNAL = 'aam.segment_too_large';

/** Default `maxSegmentBytes` (UTF-8): larger segments are rejected or withheld, never judged. */
export const DEFAULT_MAX_SEGMENT_BYTES = 1024 * 1024;

const utf8 = new TextEncoder();

/** UTF-8 length, without encoding when the answer is clear from the UTF-16 length. */
function overLimit(text: string, max: number): boolean {
  if (text.length > max) return true; // every UTF-16 unit is at least one UTF-8 byte
  if (text.length * 3 <= max) return false; // and at most three
  return utf8.encode(text).length > max;
}

export type SegmentRole = 'user' | 'document' | 'system';

export type SegmentResult =
  { kind: 'text'; text: string } | { kind: 'rejected'; signals: string[]; reply: string };

export interface AamStats {
  judged: number;
  cacheHits: number;
  byAction: Record<string, number>;
  /** Signal name → times seen across judged segments. */
  signals: Record<string, number>;
  /** Texts the engine failed on, or that found no engine. */
  engineErrors: number;
  /** Of those, the ones sent all the same: no engine (`EngineUnavailable`), and `fail_mode: open`. */
  engineErrorsSent: number;
  /** Segments replaced with the withheld marker. */
  withheld: number;
  /** Segments over `maxSegmentBytes` (rejected or withheld, never judged). */
  tooLarge: number;
  /** Hybrid mode: segments judged on the hosted gate (re-sent ones come from the cache). */
  hostedJudged: number;
  /** Hybrid mode: calls to the hosted gate. */
  hostedCalls: number;
  /** Hybrid mode: segments the hosted gate gave no usable verdict on. */
  hostedErrors: number;
  /** Of those, the ones sent by the local verdict: `fail_mode: open`, and `openPasses`. */
  hostedErrorsSent: number;
  /**
   * Hybrid mode: segments the local engine allowed (counted under `byAction.allow`) whose merged
   * hosted verdict changed or stopped them (a rule pack's censor or reject). Not in `summary()`.
   */
  hostedFlagged: number;
  /**
   * Hybrid mode: hosted calls (one per request with something new to judge) that needed a retry
   * after a transient refusal (a rate limit, 503, a reset connection)…
   */
  hostedCallsRetried: number;
  /** …and the retries they made, each re-sent attempt once. */
  hostedRetries: number;
  /** Hybrid mode: time spent waiting for the hosted gate, in milliseconds. */
  hostedMs: number;
  /**
   * Judgment memory: distinct texts per request whose judgment (local, or the hosted part) came from
   * the conversation's memory instead of being judged again (aam-core's `remembered`).
   */
  remembered: number;
  /**
   * Of those, the texts whose local judgment came from memory in place of the engine's (pi's
   * status counts them as judged)…
   */
  rememberedLocal: number;
  /** …and of these, the ones it changed or stopped (an action other than allow). */
  rememberedFlagged: number;
  /**
   * Hybrid mode, `fail_mode: open`: requests judged while the account's terms were not synced
   * (the terms in force applied).
   */
  hostedUnsynced: number;
}

interface Outcome {
  rejected: boolean;
  signals: string[];
  /** Session-renamed text before forward mapping; null when rejected. */
  text: string | null;
  /**
   * The session placeholders the renaming put into `text`. Kept with a cached judgment: a re-sent
   * segment emits them again without being absorbed again.
   */
  emitted: readonly string[];
}

/** Where a segment's emitted placeholders go: a request's set, or nowhere (untracked calls). */
type Emitted = Set<string> | undefined;

/** What a judged segment is: it decides the policy, and whether the engine reads a page. */
type Role = LocalContext['role'];

/** A local judgment queued for the hosted gate, under the key of its merged judgment. */
interface Queued {
  key: string;
  /** The text judged (the cache keeps the merged output as a delta from it). */
  text: string;
  local: LocalJudgment;
  role: Role;
  place: CountPlace;
}

/**
 * A judgment as the cache keeps it: every output as a `Delta` from the text it was judged on,
 * which the lookup has in hand. An `Outcome` (local mode) or a `LocalJudgment` (hybrid mode).
 */
type Stored =
  | {
      readonly kind: 'outcome';
      readonly rejected: boolean;
      readonly signals: readonly string[];
      readonly text: Delta;
      readonly emitted: readonly string[];
    }
  | {
      readonly kind: 'judgment';
      readonly action: LocalJudgment['action'];
      readonly signals: readonly string[];
      readonly output: Delta;
      readonly map: Readonly<Record<string, string>>;
      readonly members: Members | undefined;
      readonly ownWords: readonly string[] | undefined;
    };

const NONE: readonly string[] = [];
const NO_MAP: Readonly<Record<string, string>> = {};

/** `outcome` (judged on `text`) as the cache keeps it. */
function storeOutcome(text: string, outcome: Outcome): Stored {
  return {
    kind: 'outcome',
    rejected: outcome.rejected,
    signals: outcome.signals.length === 0 ? NONE : outcome.signals,
    text: outcome.text === null ? undefined : delta(text, outcome.text),
    emitted: outcome.emitted.length === 0 ? NONE : outcome.emitted,
  };
}

/** `j` (judged on `text`) as the cache keeps it. */
function storeJudgment(text: string, j: LocalJudgment): Stored {
  return {
    kind: 'judgment',
    action: j.action,
    signals: j.signals.length === 0 ? NONE : j.signals,
    output: j.output === '' ? { head: 0, tail: 0, middle: '' } : delta(text, j.output),
    map: Object.keys(j.map).length === 0 ? NO_MAP : j.map,
    members: j.members,
    ownWords: j.ownWords,
  };
}

/** A cached outcome, rebuilt for `text`. */
function outcomeOf(text: string, s: Stored & { kind: 'outcome' }): Outcome {
  return {
    rejected: s.rejected,
    signals: [...s.signals],
    text: s.rejected ? null : rebuild(text, s.text),
    emitted: s.emitted,
  };
}

/** A cached judgment, rebuilt for `text`. */
function judgmentOf(text: string, s: Stored & { kind: 'judgment' }): LocalJudgment {
  const j: LocalJudgment = {
    action: s.action,
    signals: [...s.signals],
    output: rebuild(text, s.output),
    map: s.map === NO_MAP ? {} : s.map,
  };
  if (s.members !== undefined) j.members = s.members;
  if (s.ownWords !== undefined) j.ownWords = s.ownWords;
  return j;
}

/** What a stored judgment costs the cache's budget (strings as UTF-16). */
function storedBytes(s: Stored): number {
  let n = ENTRY_BYTES + deltaBytes(s.kind === 'outcome' ? s.text : s.output);
  for (const sig of s.signals) n += 16 + sig.length * 2;
  if (s.kind === 'outcome') for (const e of s.emitted) n += 16 + e.length * 2;
  else {
    for (const [k, v] of Object.entries(s.map)) n += 32 + (k.length + v.length) * 2;
    if (s.members !== undefined)
      for (const [k, v] of Object.entries(s.members))
        n += 32 + k.length * 2 + v.reduce((a, c) => a + 16 + c.length * 2, 0);
    for (const name of s.ownWords ?? []) n += 16 + name.length * 2;
  }
  return n;
}

/**
 * What a request judges by: the configuration's part of it, or a team's guardrails with the person's
 * own settings (`Aam.applyTeam`). Never changed, only replaced: a request takes it once, as it starts,
 * so no request is judged half by the old rules.
 */
interface Rules {
  /** Counts the changes of what judges a text: a part of every cache key. */
  readonly rev: number;
  readonly failMode: FailMode;
  readonly judgeTools: JudgeTools;
  /** What decides a local judgment; `signalsOff` is always there. */
  readonly settings: LocalSettings & { readonly signalsOff: readonly string[] };
  /** Whether `settings` stand in place of the configuration's (judgment memory's vector names them). */
  readonly inPlace: boolean;
}

/** One request's hybrid state (aam-core's `RequestCtx` in hybrid mode). */
interface HybridCtx {
  /** The rules this request judges by. */
  readonly rules: Rules;
  /** The model the request is headed to (`targetModel`), or null: the gate's general pack. */
  readonly targetModel: string | null;
  /** The synced terms this request judges with, taken once at its start. */
  readonly snapshot: TermsSnapshot;
  /**
   * The hosted gate's judging versions this request keys merged judgments by, taken once at its
   * start (`Hybrid.judgingVersions`): what its verdicts carry applies from the next request.
   */
  readonly judging: JudgingVersions;
  /** Local judgments the gather pass queued for the hosted gate. */
  readonly queued: Queued[];
  /** Segments the hosted gate failed on in this request: never cached across requests. */
  readonly failed: Map<string, PartlyJudged>;
  /** The keys in `queued`. */
  readonly queuedKeys: Set<string>;
  /**
   * This request's judgments, local and merged, by key: its passes judge each text once even
   * when the cache is too small to keep them all from the gather pass to the pass that goes out.
   */
  readonly pinned: Map<string, LocalJudgment>;
  /** Each text's digest, computed once per request. */
  readonly digests: Map<string, string>;
  /** Whether the gather pass ran. */
  gathered: boolean;
  /** Judgment memory: the gate's judging version per (policy, target) this request looked up under. */
  readonly memoryVersions: Map<string, string | null>;
  /** Judgment memory: the digests of the texts this request counted as remembered. */
  readonly remembered: Set<string>;
  /** Judgment memory: the keys of the local judgments this request took from memory. */
  readonly rememberedLocal: Set<string>;
}

/** `text`'s digest, taken once a request. */
function digestIn(h: HybridCtx, text: string): string {
  let d = h.digests.get(text);
  if (d === undefined) {
    d = digest([text]);
    h.digests.set(text, d);
  }
  return d;
}

/**
 * How one request reserves (`Session.reserve`): every placeholder-shaped word of every text the
 * request is handed is reserved for the session, so no new original is numbered at or below it.
 */
interface Reservation {
  /** Whether a pre-scan (`gather`) reserved every text of the request before any was judged. */
  prescanned: boolean;
  /**
   * The request's emitted names (undefined for an untracked call): one that a text reserved after
   * it was emitted holds literally is taken out of it (`RequestEmitted.exclude`), never restored.
   */
  readonly emitted: RequestEmitted | undefined;
}

/** What a segment is judged in: where its placeholders go, and its request's hybrid state. */
interface Ctx {
  rules: Rules;
  emitted: Emitted;
  hybrid: HybridCtx | undefined;
  /** The gather pass: judge locally and queue; return the text unchanged, change nothing else. */
  gathering: boolean;
  reserve: Reservation;
}

/** One request's emitted placeholders; closed (emptied, and deaf to further adds) when it is rejected. */
class RequestEmitted extends Set<string> {
  #closed = false;
  /** Names a later text of the request holds literally: never emitted (restored) by it. */
  readonly #excluded = new Set<string>();
  override add(placeholder: string): this {
    if (!this.#closed && !this.#excluded.has(placeholder)) super.add(placeholder);
    return this;
  }
  exclude(placeholder: string): void {
    this.#excluded.add(placeholder);
    this.delete(placeholder);
  }
  close(): void {
    this.#closed = true;
    this.clear();
  }
}

/**
 * One outgoing model request (§4.5): the segment methods of `Aam`, recording every placeholder
 * they emit by substitution — absorb renaming and forward mapping — into `emitted`. Use one per
 * request, for the pass whose text actually goes out, and restore the reply with `restore()`.
 */
export interface AamRequest {
  /** Placeholders this request emitted. Names only, never originals. Empty once its newest user turn is rejected. */
  readonly emitted: ReadonlySet<string>;
  /**
   * The pre-scan: run `walk` over a gathering view of this request — its segment methods reserve
   * the placeholder-shaped words of their text (a new placeholder never takes one, `Session.absorb`)
   * and return their input unchanged, emitting and rejecting nothing. In hybrid mode they also judge
   * locally and queue each new cleaned text for the hosted gate, and the queue then goes to the
   * hosted gate in one call. Then walk this request itself; that pass is what goes out. Without it,
   * each segment reserves its own text as it is judged, so a literal only a later segment holds is
   * not reserved for an earlier one. A name this request already emitted that a gathered text holds
   * literally (a second walk, as pi's system messages) is taken out of `emitted`.
   */
  gather(walk: (request: AamRequest) => Promise<unknown>): Promise<void>;
  user(text: string, options?: { newest?: boolean }): Promise<SegmentResult>;
  /** `context`: the client put it there (a tool's definition), not a tool's result; it is counted so. */
  document(text: string, options?: { context?: boolean }): Promise<string>;
  /** What a tool known to fetch or search the web brought back: a document whose HTML comments are all censored. */
  page(text: string): Promise<string>;
  system(text: string): Promise<string>;
  /**
   * A mid-conversation `role: "system"` message (Anthropic): judged as a document whatever
   * `judge_system` says — censored, never rejected — and it never taints (decided 2026-10-07).
   */
  systemMessage(text: string): Promise<string>;
  /** The assistant's own words in the history: forward only, simple values (a PIN) included. */
  history(text: string): string;
  /**
   * The arguments of one of its tool calls (a file it wrote, a command), a JSON value, as the client
   * sends them: with the values that were restored into them. The model gets back what it wrote, found
   * by each string (`ReplyRestore.toolJson`, `toolArgs`) and, where two calls wrote one string in two
   * ways, by the call's `id`. In a string nobody remembers (after a restart, or when the client changed
   * it), the local engine hides the values it finds, as in a document, and known originals are hidden,
   * of the simple ones (a PIN) a number wherever it stands and a word where a word names it. An attack
   * phrase stays: the model wrote it.
   */
  historyCall<T>(input: T, id?: string): Promise<T>;
  /** Whether a tool definition is judged (`judge_tools`, §5); judged descriptions go to `document`. */
  judgesTool(isMcp: boolean): boolean;
  /**
   * A text that goes out with this request (or that the model sees) but that no segment method is
   * handed — a thinking block, a reply restored elsewhere: its placeholder-shaped words are reserved
   * for the session as a segment's are (in the pre-scan, or as it goes without one), so no new
   * placeholder takes one. Changes nothing else.
   */
  reserve(text: string): void;
  /** The restore for this request's reply: only the placeholders it emitted, taint applied. */
  restore(): ReplyRestore;
}

export interface AamOptions {
  engine: Engine;
  /**
   * Who counts what this `Aam` does (`count.ts`): called as each thing happens, with numbers,
   * categories and signal names only. The status line then says that AAM keeps counts.
   */
  count?: (count: Count) => void;
  config?: AamConfig;
  session?: Session;
  /**
   * Problems from loading the configuration. When non-empty, AAM fails closed whatever the
   * configured fail mode: nothing is judged, the newest user turn is rejected with
   * `configErrorText`, and every other segment is withheld.
   */
  configProblems?: readonly string[];
  /**
   * The integration's `max_segment_bytes` (§6; not a §7 config key). A judged segment larger than
   * this (UTF-8) fails closed whatever the fail mode: the newest user turn is rejected and anything
   * else withheld, with signal `aam.segment_too_large`; it is never judged. Default 1 MiB (aam-plugin §6, as in Rust and Python).
   */
  maxSegmentBytes?: number;
  /**
   * Hybrid mode (§1): the hosted gate and the account's synced terms (`attachHybrid` /
   * `loadAam` in `@archangelmichael/aam/node`), shared by every session of one configuration. Both
   * policies must be `aam.user` or `aam.document`, else every send is blocked (a config problem).
   */
  hybrid?: Hybrid;
  /**
   * The most memory, roughly in bytes, the judgment cache may hold: past it, the least recently
   * used judgments go first. Each costs `ENTRY_BYTES` (288) plus what its output changed and, in
   * hybrid mode, its originals (strings counted as UTF-16). Default 32 MiB, as in Rust and Python.
   */
  cacheBytes?: number;
  /**
   * A budget this `Aam`'s judgment cache shares with others (`sessionStore` in
   * `@archangelmichael/aam-ai-sdk` gives every session one): past it, the least recently used
   * caches' oldest judgments go first.
   */
  cacheBudget?: CacheBudget;
  /**
   * The conversation's judgment memory (`JudgmentMemory.conversation` in
   * `@archangelmichael/aam/node`), loaded: what it remembers is not judged again, and what is judged
   * anew is remembered. Also attachable later (`useMemory`).
   */
  memory?: ConversationMemory;
}

/**
 * The judgment cache's default byte budget, as Rust's `DEFAULT_CACHE_BYTES` and Python's
 * `CACHE_BYTES`: sized for a 20 MB session. It holds about 116,000 judgments that changed nothing;
 * hybrid mode keeps two per text (local and merged), so 58,000 texts, a 20 MB session whose texts
 * average 360 bytes or more — fewer as judgments change more. The budget is the bound on what the
 * cache holds; past it, the least recently used judgments go first.
 */
export const DEFAULT_CACHE_BYTES = 32 * 1024 * 1024;

/** The most cuts told apart in a session; past it the count starts over. */
const MAX_COUNTED_CUTS = 50_000;

/** A configured hosted gate this Aam was not given: never silently judged locally only. */
export const NO_HOSTED_GATE_PROBLEM =
  'remote.url is set, but no hosted gate is attached: load AAM with loadAam() from @archangelmichael/aam/node, or unset remote.url to judge locally only';

/**
 * What stands for the `k`th known word of a tool call's string while the engine looks for what a word
 * names: a password by its look, but one that nothing gives away where no word names it. Each is
 * another one, since the engine hides the repeats of a password.
 */
const standIn = (k: number): string => `Tiger${1001 + k}`;

/**
 * The longest string that is read with what stands beside it, in bytes: some login tokens and client
 * secrets have over a thousand.
 */
const ONE_PIECE = 4096;

/**
 * What is read before and behind `text` for what stands beside it and may name it, if `text` is one
 * piece that JSON writes as it is.
 */
function around(text: string, beside: Beside | undefined): [string, string] {
  if (beside === undefined || /[\u0000-\u001f"\\]/.test(text) || utf8Bytes(text) > ONE_PIECE)
    return ['', ''];
  return 'key' in beside ? [`{${JSON.stringify(beside.key)}:"`, '"}'] : [`${beside.words} `, ''];
}

/**
 * A place in the string the engine read, in `text`: that string began `before` code units earlier, and
 * stand-ins stood for `words`. A sign the engine took for a part of a known word (`PASSWORD=sunflower,`)
 * is none. Undefined: beside `text`.
 */
function inText(
  start: number,
  end: number,
  before: number,
  text: string,
  words: readonly Placed[],
): [number, number] | undefined {
  const of = (at: number, isEnd: boolean): number => {
    let [asked, own] = [0, 0]; // where the text behind the last word begins, in both
    for (const [k, word] of words.entries()) {
      const from = asked + word.at - own;
      if (at < from || (isEnd && at === from)) break;
      [asked, own] = [from + standIn(k).length, word.at + word.length];
      if (at < asked) return isEnd ? own : word.at;
    }
    return Math.min(own + at - asked, text.length);
  };
  const [from, to] = [of(Math.max(0, start - before), false), of(Math.max(0, end - before), true)];
  if (from >= to) return undefined;
  const word = words.find((w) => from <= w.at && w.at + w.length <= to);
  if (word === undefined) return [from, to];
  const wordEnd = word.at + word.length;
  return /[\p{L}\p{N}]/u.test(text.slice(from, word.at) + text.slice(wordEnd, to))
    ? [from, to]
    : [word.at, wordEnd];
}

export class Aam {
  readonly engine: Engine;
  /**
   * The configuration this `Aam` was made with. A team's guardrails can put other values in place of
   * its policies, custom terms, `names`, `failMode` and `judgeTools` while it runs (`applyTeam`): ask
   * `failMode` and `judgesTool` here for those.
   */
  readonly config: AamConfig;
  readonly session: Session;
  readonly configProblems: readonly string[];
  readonly maxSegmentBytes: number;
  readonly hybrid: Hybrid | undefined;
  /**
   * The judgment cache: local mode's outcomes; in hybrid mode the local judgments and the merged
   * ones. Keyed by `#key`.
   */
  readonly #cache: JudgmentCache<Stored>;
  /** Each distinct judgment context (`#key`) → its number, never reused. */
  readonly #contexts = new Map<string, number>();
  #nextContext = 0;
  /** Policy id → the policy version the cached judgments were made under. */
  readonly #versions = new Map<string, string>();
  readonly #stats: AamStats = {
    judged: 0,
    cacheHits: 0,
    byAction: {},
    signals: {},
    engineErrors: 0,
    engineErrorsSent: 0,
    withheld: 0,
    tooLarge: 0,
    hostedJudged: 0,
    hostedCalls: 0,
    hostedErrors: 0,
    hostedErrorsSent: 0,
    hostedFlagged: 0,
    hostedCallsRetried: 0,
    hostedRetries: 0,
    hostedMs: 0,
    hostedUnsynced: 0,
    remembered: 0,
    rememberedLocal: 0,
    rememberedFlagged: 0,
  };
  #rules: Rules;
  #tainted = false;
  /** What the model wrote in its tool calls (`historyCall`). */
  readonly #written = new WrittenCalls();
  /** The digest of a text the hosted gate failed on, while no text got a verdict since. */
  #gateFailedOn: string | undefined;
  #memory: ConversationMemory | undefined;
  readonly #counter: ((count: Count) => void) | undefined;
  /** Digests of the texts whose cut was counted: judged again, they count once. */
  readonly #cuts = new Set<string>();
  /** Whether the overflow of the reserved numbers was counted. */
  #literalsCounted = false;

  constructor(options: AamOptions) {
    this.engine = options.engine;
    this.config = options.config ?? { ...DEFAULT_CONFIG, customTerms: [] };
    this.session = options.session ?? new Session();
    this.hybrid = options.hybrid;
    const problems = [...(options.configProblems ?? [])];
    if (this.hybrid) {
      // Hybrid mode sends the local output on: a policy that only reports sensitive data would
      // let it leave the machine (as resolveConfig says for a set remote.url).
      for (const [setting, id] of [
        ['policies.user', this.config.policies.user],
        ['policies.document', this.config.policies.document],
      ]) {
        const problem = `remote.url is set, but ${setting} is a policy that masks nothing, so private values would leave this computer: use aam.user or aam.document`;
        if (!HYBRID_POLICIES.includes(id) && !problems.includes(problem)) problems.push(problem);
      }
    } else if (this.config.remote?.url != null && problems.length === 0) {
      problems.push(NO_HOSTED_GATE_PROBLEM);
    }
    // A config built in code keeps gate-core's term limit too (`resolveConfig` checks a parsed one):
    // a longer category's names could not be told from a planted word, which the session ignores.
    this.config.customTerms.forEach((t, i) => {
      const problem = `custom_terms[${i}].category is over ${MAX_TERM_CATEGORY_BYTES} bytes`;
      if (utf8Bytes(t.category) > MAX_TERM_CATEGORY_BYTES && !problems.includes(problem))
        problems.push(problem);
      // ...and the cap every port keeps on a term's normalised form (gate-core's).
      const expands = `custom_terms[${i}].value ${TERM_EXPANDS_PROBLEM}`;
      if (termExpandsTooFar(t.value) && !problems.includes(expands)) problems.push(expands);
    });
    this.configProblems = Object.freeze(problems);
    this.maxSegmentBytes = options.maxSegmentBytes ?? DEFAULT_MAX_SEGMENT_BYTES;
    this.#cache = new JudgmentCache(
      options.cacheBytes ?? DEFAULT_CACHE_BYTES,
      storedBytes,
      options.cacheBudget,
    );
    this.#memory = options.memory;
    this.#counter = options.count;
    this.#rules = {
      rev: 0,
      failMode: this.config.failMode,
      judgeTools: this.config.judgeTools,
      settings: {
        policies: this.config.policies,
        customTerms: this.config.customTerms,
        names: this.config.names === true,
        signalsOff: [],
      },
      inPlace: false,
    };
  }

  /**
   * Put `rules` in force (`inForce` in team.ts): the next request judges by them, whole; one under way
   * ends as it began. They stand in place of the configuration's settings, so the same call follows a
   * change of the team's, and `inForce(null, …)` ends it. Placeholders already given stay, with their
   * numbers. In hybrid mode every kind of PII stays masked, whatever `rules` say.
   *
   * Returns whether texts are judged by other rules than before: those already judged are then judged
   * again, and only then. Throws, and changes nothing, for a word whose category is over 256 bytes.
   */
  applyTeam(rules: Omit<InForce, 'off'>): boolean {
    if (rules.words.some((t) => utf8Bytes(t.category) > MAX_TERM_CATEGORY_BYTES))
      throw new EngineError(`a custom term category is over ${MAX_TERM_CATEGORY_BYTES} bytes`);
    const settings = {
      policies: { user: rules.policies.user, document: rules.policies.document },
      customTerms: rules.words.map((t) => ({ value: t.value, category: t.category })),
      names: rules.names,
      signalsOff:
        this.hybrid === undefined
          ? PII_KINDS.flatMap((k) => k.signals).filter((s) => rules.signalsOff.includes(s))
          : [],
    };
    const now = this.#rules;
    const changed = !sameSettings(settings, now.settings);
    this.#rules = {
      rev: changed ? now.rev + 1 : now.rev,
      failMode: rules.failMode,
      judgeTools: rules.judgeTools,
      settings: changed ? settings : now.settings,
      inPlace: changed || now.inPlace,
    };
    return changed;
  }

  /** `failMode` as it is in force now (`applyTeam`). A request takes it once, as it starts. */
  get failMode(): FailMode {
    return this.#rules.failMode;
  }

  /** Count `judgment` of the text `d` is the digest of as an attack that was cut, if it was one, once a session. */
  #countCut(judgment: LocalJudgment, role: Role, d: string, place: CountPlace): void {
    if (this.#counter === undefined || !cutFrom(judgment, role)) return;
    if (this.#cuts.has(d)) return;
    if (this.#cuts.size >= MAX_COUNTED_CUTS) this.#cuts.clear();
    this.#cuts.add(d);
    this.#counter({ what: 'cut', place, signals: judgment.signals });
  }

  /** Attach the conversation's judgment memory (one that finished loading after this `Aam` began). */
  useMemory(memory: ConversationMemory | undefined): void {
    this.#memory = memory;
  }

  /** The conversation's judgment memory, if one is attached. */
  get memory(): ConversationMemory | undefined {
    return this.#memory;
  }

  /** Store a judgment of `text` (past the budget, the least recently used ones go first). */
  #remember(key: string, stored: Stored): void {
    this.#cache.set(key, stored);
  }

  #dropCaches(): void {
    this.#cache.clear();
    this.#contexts.clear();
  }

  /**
   * A cache key: the number of the judgment's context — `kind` and every other field that decides
   * it, which a new number stands for — and the text's SHA-256 digest `d`. A number is never reused, so a judgment a request pinned under an older context never
   * answers for a newer one.
   */
  #key(context: readonly (string | number | null)[], d: string): string {
    const name = JSON.stringify(context);
    let n = this.#contexts.get(name);
    if (n === undefined) {
      n = this.#nextContext++;
      this.#contexts.set(name, n);
    }
    return `${n}:${d}`;
  }

  /** What the cache holds (counts and bytes only), for tests and the memory bound. */
  cacheUsage(): { entries: number; bytes: number; budget: number } {
    return { entries: this.#cache.size, bytes: this.#cache.bytes, budget: this.#cache.budget };
  }

  /** What the memory of the model's tool calls holds (counts and bytes only), as `cacheUsage`. */
  writtenUsage(): { strings: number; bytes: number; budget: number } {
    return this.#written.usage();
  }

  /** A fresh hybrid state for one request (undefined without hybrid mode). */
  #hybridCtx(rules: Rules, targetModel: string | null, counted = false): HybridCtx | undefined {
    if (!this.hybrid) return undefined;
    const snapshot = this.hybrid.snapshot();
    // Open judging goes on through a sync problem, with the terms in force: counted per request.
    if (counted && snapshot.problem !== null && rules.failMode === 'open')
      this.#stats.hostedUnsynced += 1;
    return {
      rules,
      targetModel,
      snapshot,
      judging: this.hybrid.judgingVersions(),
      queued: [],
      failed: new Map(),
      queuedKeys: new Set(),
      pinned: new Map(),
      digests: new Map(),
      gathered: false,
      memoryVersions: new Map(),
      remembered: new Set(),
      rememberedLocal: new Set(),
    };
  }

  /** The context of a call outside any request (untracked). */
  #untracked(): Ctx {
    this.#cache.begin();
    const rules = this.#rules;
    return {
      rules,
      emitted: undefined,
      hybrid: this.#hybridCtx(rules, null),
      gathering: false,
      reserve: { prescanned: false, emitted: undefined },
    };
  }

  /**
   * Text the user typed. Only the newest user turn may be rejected; an older turn that would be
   * (or was, earlier) is withheld so one bad prompt cannot poison the conversation.
   */
  async user(text: string, options: { newest?: boolean } = {}): Promise<SegmentResult> {
    const ctx = this.#untracked();
    this.#reserve(ctx, text);
    return this.#user(text, options, ctx);
  }

  async #user(text: string, options: { newest?: boolean }, ctx: Ctx): Promise<SegmentResult> {
    // Context a tool injected ahead of what the user typed is a document (§5): it is censored,
    // never the reason a turn is rejected. A user who types such a block only downgrades their own text.
    const injected = this.#tooLarge(text) ? undefined : INJECTED_CONTEXT.exec(text)?.[0];
    if (injected) {
      const context = await this.#document(injected, ctx, true, 'document', 'context');
      const rest = text.slice(injected.length);
      if (rest === '') return { kind: 'text', text: context };
      const typed = await this.#typed(rest, options, ctx);
      return typed.kind === 'rejected' ? typed : { kind: 'text', text: context + typed.text };
    }
    return this.#typed(text, options, ctx);
  }

  async #typed(text: string, options: { newest?: boolean }, ctx: Ctx): Promise<SegmentResult> {
    if (ctx.gathering) {
      await this.#gather(text, 'user', ctx.hybrid, 'prompt');
      return { kind: 'text', text };
    }
    const outcome = await this.#judge(text, 'user', ctx, 'prompt');
    if (outcome.rejected) {
      if (options.newest) {
        this.#counter?.({ what: 'blocked', signals: outcome.signals });
        const reply =
          this.configProblems.length > 0
            ? configErrorText(this.configProblems)
            : rejectionText(outcome.signals);
        return { kind: 'rejected', signals: outcome.signals, reply };
      }
      return this.#withheld();
    }
    return { kind: 'text', text: this.#emit(outcome, ctx.emitted) };
  }

  /**
   * Tool results, file reads, attached documents, and tool definitions judged under `judge_tools`.
   * Never rejects; censors. An injection signal here taints the session (§4.5).
   */
  async document(text: string): Promise<string> {
    const ctx = this.#untracked();
    this.#reserve(ctx, text);
    return this.#document(text, ctx, true);
  }

  /**
   * What a tool known to fetch or search the web brought back: a document (§5) whose HTML comments
   * are all censored, since a person reading the page sees none.
   */
  async page(text: string): Promise<string> {
    const ctx = this.#untracked();
    this.#reserve(ctx, text);
    return this.#document(text, ctx, true, 'page');
  }

  async #document(
    text: string,
    ctx: Ctx,
    mayTaint: boolean,
    role: Role = 'document',
    place: CountPlace = 'tool_result',
  ): Promise<string> {
    if (ctx.gathering) {
      await this.#gather(text, role, ctx.hybrid, place);
      return text;
    }
    const outcome = await this.#judge(text, role, ctx, place);
    if (
      mayTaint &&
      this.config.restore?.taint !== false &&
      outcome.signals.some(isInjectionSignal)
    ) {
      if (!this.#tainted) this.#counter?.({ what: 'held_back', signals: outcome.signals });
      this.#tainted = true;
    }
    return outcome.rejected ? this.#withheld().text : this.#emit(outcome, ctx.emitted);
  }

  /** System prompt: forward only unless `judge_system` is set (then a document that does not taint). */
  async system(text: string): Promise<string> {
    const ctx = this.#untracked();
    this.#reserve(ctx, text);
    return this.#system(text, ctx);
  }

  async #system(text: string, ctx: Ctx): Promise<string> {
    if (!this.config.judgeSystem)
      return ctx.gathering ? text : this.session.forward(text, ctx.emitted);
    return this.#document(text, ctx, false, 'document', 'system');
  }

  /**
   * A mid-conversation `role: "system"` message (Anthropic): a document whatever `judge_system`
   * says — clients relay harness notes and user input typed mid-loop this way, so it is not
   * vendor-only text — that never taints (decided 2026-10-07).
   */
  async systemMessage(text: string): Promise<string> {
    const ctx = this.#untracked();
    this.#reserve(ctx, text);
    return this.#document(text, ctx, false, 'document', 'system');
  }

  /** The renamed text of an allowed segment, forward-mapped; records what both steps emitted. */
  #emit(outcome: Outcome, emitted: Emitted): string {
    if (emitted) for (const placeholder of outcome.emitted) emitted.add(placeholder);
    return this.session.forward(outcome.text!, emitted);
  }

  /**
   * Whether an injection signal in a judged document has tainted this session (§4.5): from then on
   * no SECRET placeholder is restored into tool-call arguments. Prose restore continues. Taint does
   * not stop an agent with a shell (§5, §6).
   */
  get tainted(): boolean {
    return this.#tainted;
  }

  /**
   * Whether a placeholder-shaped word this session saw could not be recorded in its reserved numbers
   * (`PLACEHOLDER_LITERALS_SIGNAL`, past `MAX_RESERVED`): from then on no placeholder of any category
   * is restored into tool-call arguments. `restore.taint` does not switch it off.
   */
  get literalsTainted(): boolean {
    return this.session.literalsTainted;
  }

  /**
   * Start one outgoing model request: its segments record what they emit (see `AamRequest`).
   * `targetModel`: in hybrid mode, the model the request is headed to, normalised
   * (`targetModel(provider, model)` in hosted.ts); null or absent, the gate's general pack.
   */
  request(options: { targetModel?: string | null } = {}): AamRequest {
    this.#cache.begin(); // what earlier requests used may be evicted again
    const emitted = new RequestEmitted();
    const rules = this.#rules;
    const hybrid = this.#hybridCtx(rules, options.targetModel ?? null, true);
    const reservation: Reservation = { prescanned: false, emitted };
    const real = this.#view({ rules, emitted, hybrid, gathering: false, reserve: reservation });
    const gathering = this.#view({
      rules,
      emitted: undefined,
      hybrid,
      gathering: true,
      reserve: reservation,
    });
    real.gather = async (walk) => {
      if (this.configProblems.length > 0) return;
      await walk(gathering);
      reservation.prescanned = true;
      if (!hybrid) return;
      hybrid.gathered = true;
      await this.#flush(hybrid);
    };
    return real;
  }

  /** The segment methods of one request, in `ctx`. */
  #view(ctx: Ctx): AamRequest {
    const emitted = ctx.emitted ?? new Set<string>();
    return {
      emitted,
      gather: async () => {},
      user: async (text, options = {}) => {
        this.#reserve(ctx, text);
        const result = await this.#user(text, options, ctx);
        // A rejected request never reaches the model, so it emitted nothing (§4.5): what its other
        // segments emitted is dropped, and nothing they emit afterwards (or concurrently) counts.
        if (result.kind === 'rejected' && emitted instanceof RequestEmitted) emitted.close();
        return result;
      },
      document: (text, options = {}) => {
        this.#reserve(ctx, text);
        const place = options.context === true ? 'context' : 'tool_result';
        return this.#document(text, ctx, true, 'document', place);
      },
      page: (text) => {
        this.#reserve(ctx, text);
        return this.#document(text, ctx, true, 'page');
      },
      system: (text) => {
        this.#reserve(ctx, text);
        return this.#system(text, ctx);
      },
      systemMessage: (text) => {
        this.#reserve(ctx, text);
        return this.#document(text, ctx, false, 'document', 'system');
      },
      judgesTool: (isMcp) => judgesTool(ctx.rules, isMcp),
      reserve: (text) => this.#reserve(ctx, text),
      history: (text) => {
        this.#reserve(ctx, text);
        return ctx.gathering ? text : this.session.withEveryName(text, ctx.emitted);
      },
      historyCall: (input, id = '') => this.#historyCall(input, id, ctx),
      restore: () => this.restoreFor(ctx.emitted ?? []),
      toJSON: () => ({ emitted: emitted.size }),
      [Symbol.for('nodejs.util.inspect.custom')]: () => `[AamRequest ${emitted.size} emitted]`,
    } as AamRequest;
  }

  /**
   * The restore for a set of placeholders the plugin emitted into the traffic being answered —
   * a request's `emitted`, or the browser's conversation record (§4.5). Never the whole session.
   */
  restoreFor(placeholders: Iterable<string>): ReplyRestore {
    const { toolCalls, categories } = this.config.restore ?? DEFAULT_CONFIG.restore;
    return new ReplyRestore(this.session.restoreDict(placeholders), {
      tainted: this.#tainted,
      literalsTainted: this.session.literalsTainted,
      toolCalls,
      categories,
      categoriesOf: (placeholder) => this.session.categoriesOf(placeholder),
      written: this.#written,
    });
  }

  async #historyCall<T>(input: T, id: string, ctx: Ctx): Promise<T> {
    mapStrings(input, (text) => {
      this.#reserve(ctx, text);
      return text;
    });
    if (ctx.gathering) return input;
    const emitted = ctx.emitted ?? new Set<string>();
    return (await mapStringsInOrder(input, (text, beside) => {
      const written = this.#written.recall(id, text, (name) => this.session.hasPlaceholder(name));
      if (written === undefined)
        return this.#hideValues(text, beside, emitted, ctx.rules, ctx.hybrid);
      for (const name of written.names) emitted.add(name);
      return this.session.forward(written.text, emitted);
    })) as T;
  }

  /**
   * A string of a tool call that nobody remembers, with its values hidden: what the local engine finds
   * in it, registered as a document's are, and what the session knows. A known word (`sunflower`) is
   * hidden where a word names it: `password: sunflower`, `curl -u admin:sunflower`. The engine takes a
   * plain word for one of the text, so it reads the string with a password that is none in the place of
   * each (`standIn`). A string in one piece is read with what stands `beside` it and may name it:
   * `{"password": "Winter-2026!"}`, `curl -u jane:…`.
   */
  async #hideValues(
    text: string,
    beside: Beside | undefined,
    emitted: Set<string>,
    rules: Rules,
    h: HybridCtx | undefined,
  ): Promise<string> {
    const [first, last] = core(text);
    if (first === last) return text;
    const words = this.session.wordsIn(text);
    let asked = wellFormed(
      replaced(
        text,
        words.map((place, k) => ({ ...place, name: standIn(k) })),
      ),
    );
    const [before, after] = around(asked, beside);
    asked = `${before}${asked}${after}`;
    const j = await this.#judgeCall(asked, rules, h);
    // Not judged (too large, or the engine failed on it): never sent unread.
    if (j === null) return this.#withheld().text;
    const places: Placed[] = [];
    const map: Record<string, string> = {};
    const found = foundIn(asked, j);
    // Nobody can say where the values stand: never sent unread.
    if (found === undefined) return this.#withheld().text;
    for (const { start, end, placeholder } of found) {
      const place = inText(start, end, before.length, text, words);
      if (place === undefined) continue; // in what stands beside the text and was read with it
      map[placeholder] = text.slice(...place);
      places.push({ at: place[0], length: place[1] - place[0], name: '' });
    }
    if (places.length === 0) return this.session.forwardCall(text, emitted);
    const terms = [rules.settings.customTerms, h?.snapshot.synced ?? []];
    try {
      const isTerm = (original: string) => terms.some((l) => l.some((t) => t.value === original));
      const order = Object.keys(map).join(' ');
      this.session.absorb(order, map, undefined, j.members, undefined, isTerm);
    } catch (error) {
      if (!(error instanceof PlaceholdersExhausted)) throw error;
      return this.#withheld().text;
    }
    const named = places.map((p) => ({
      ...p,
      name: this.session.nameOf(text.slice(p.at, p.at + p.length))!,
    }));
    for (const { name } of named) emitted.add(name);
    return this.session.forwardCall(replaced(text, named), emitted);
  }

  /**
   * The values in a string of a tool call, as the local engine finds them in a document
   * (`valuesOnly`): judged once, then from the cache, and across restarts from the judgment memory,
   * which holds the ones without a value. Never the hosted gate's: the text is the model's own, what
   * the gate adds is about attacks, and the account's terms are here already. Null: none to go by.
   */
  async #judgeCall(
    text: string,
    rules: Rules,
    h: HybridCtx | undefined,
  ): Promise<LocalJudgment | null> {
    if (this.configProblems.length > 0 || this.#tooLarge(text)) return null;
    const policy = policyOf(rules, 'call');
    const d = digest([text]);
    const key = (version: string) =>
      this.#key(['call', policy, version, rules.rev, h?.snapshot.rev ?? null], d);
    const cached = this.#cache.get(key(this.#versions.get(policy) ?? ''));
    if (cached?.kind === 'judgment') return judgmentOf(text, cached);
    const terms = mergeTerms(rules.settings.customTerms, h?.snapshot.synced ?? []);
    const context = localContext(rules, 'call', h?.snapshot.synced ?? null);
    const remembered = await this.#rememberedLocal(text, rules, context, terms);
    if (remembered !== null) {
      this.#remember(key(remembered.version), storeJudgment(text, remembered.judgment));
      return remembered.judgment;
    }
    try {
      const verdict = await this.#engineVerdict(text, 'call', rules, terms);
      const j = valuesOnly(
        verdict,
        text,
        terms,
        HYBRID_POLICIES.includes(policy),
        rules.settings.signalsOff,
      );
      this.#seeVersion(policy, verdict.policyVersion);
      this.#memory?.rememberLocal(context, verdict.policyVersion, text, j);
      this.#remember(key(verdict.policyVersion), storeJudgment(text, j));
      return j;
    } catch (error) {
      // Without an engine to ask, `open` sends it, as every other text.
      return error instanceof EngineUnavailable && rules.failMode === 'open'
        ? { action: 'allow', signals: [], output: text, map: {} }
        : null;
    }
  }

  /**
   * Whether a tool definition is judged (§5, `judge_tools`): under `mcp` (default) only tools
   * identifiable as MCP; their descriptions are documents (censored, never rejected). Others are
   * forwarded byte-identical, like the vendor's own system prompt.
   */
  judgesTool(isMcp: boolean): boolean {
    return judgesTool(this.#rules, isMcp);
  }

  /** The assistant's own words in history: forward only. Untracked; see `request()`. */
  history(text: string): string {
    return this.session.withEveryName(text);
  }

  stats(): AamStats {
    return {
      ...this.#stats,
      byAction: { ...this.#stats.byAction },
      signals: { ...this.#stats.signals },
      hostedMs: Math.round(this.#stats.hostedMs),
    };
  }

  /**
   * Count-only status line (§6), e.g. `judged 3 prompts · 2 obfuscated (EMAIL ×1, SECRET ×1) · AAM
   * writes nothing to disk`. Not "nothing written to disk": the host tool (pi's session file, a
   * browser's page state) may well store the restored text.
   */
  summary(): string {
    const s = this.#stats;
    const parts = [`judged ${s.judged} prompt${s.judged === 1 ? '' : 's'}`];
    const counts = this.session.counts();
    const cats = Object.entries(counts.byCategory).sort(([a], [b]) => (a < b ? -1 : 1));
    if (counts.placeholders > 0) {
      parts.push(
        `${counts.placeholders} obfuscated (${cats.map(([c, n]) => `${c} ×${n}`).join(', ')})`,
      );
    }
    for (const action of ['reject', 'censor', 'redact']) {
      const n = s.byAction[action];
      if (n)
        parts.push(
          `${n} ${action === 'reject' ? 'rejected' : action === 'censor' ? 'censored' : 'redacted'}`,
        );
    }
    if (s.tooLarge > 0) parts.push(`${s.tooLarge} too large to judge`);
    if (this.session.literalsTainted)
      parts.push(
        `past ${MAX_RESERVED} placeholder-shaped literals, tool calls got placeholders, not values (${PLACEHOLDER_LITERALS_SIGNAL})`,
      );
    if (s.engineErrors > 0)
      parts.push(`${s.engineErrors} engine error${s.engineErrors === 1 ? '' : 's'}`);
    if (s.hostedErrors > 0)
      parts.push(`${s.hostedErrors} hosted error${s.hostedErrors === 1 ? '' : 's'}`);
    if (s.hostedCallsRetried > 0)
      parts.push(
        `${s.hostedCallsRetried} hosted call${s.hostedCallsRetried === 1 ? '' : 's'} retried (${s.hostedRetries} retr${s.hostedRetries === 1 ? 'y' : 'ies'})`,
      );
    if (s.hostedUnsynced > 0)
      parts.push(
        `${s.hostedUnsynced} request${s.hostedUnsynced === 1 ? '' : 's'} judged without the account's synced terms`,
      );
    if (s.hostedCalls > 0)
      parts.push(
        `${s.hostedJudged} judged on the hosted gate in ${s.hostedCalls} call${s.hostedCalls === 1 ? '' : 's'} (${Math.round(s.hostedMs)} ms waiting)`,
      );
    if (this.#memory !== undefined && s.remembered > 0)
      parts.push(`${s.remembered} remembered (not judged again)`);
    const kept = [
      ...(this.#memory === undefined ? [] : ['fingerprints of what it judged']),
      ...(this.#counter === undefined ? [] : ['counts of what it did']),
    ];
    parts.push(
      kept.length === 0
        ? 'AAM writes nothing to disk'
        : `AAM keeps no text on disk (only ${kept.join(' and ')})`,
    );
    return parts.join(' · ');
  }

  /**
   * Forget the session (every placeholder and original) and the judgment cache — e.g. when the
   * user clears the conversation. Counts in `stats()` are kept; they hold no values.
   */
  clear(): void {
    this.#tainted = false;
    this.#gateFailedOn = undefined;
    this.#cuts.clear();
    this.#literalsCounted = false;
    this.session.clear();
    this.#written.clear();
    this.#dropCaches();
    this.#versions.clear();
  }

  /** Console and JSON views show counts only: the config holds custom terms, the cache holds text. */
  toJSON(): AamStats {
    return this.stats();
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `[Aam ${this.summary()}]`;
  }

  /**
   * Reserve `text`'s placeholder words for the session (`Session.reserve`), unless the request's
   * pre-scan already did. In a pre-scan, a name the request already emitted (a second walk of it, as
   * pi's system messages) that the text holds literally is taken out of its emitted set.
   */
  #reserve(ctx: Ctx, text: string): void {
    if (!ctx.gathering && ctx.reserve.prescanned) return;
    const words = new Set<string>();
    placeholderWords(text, words);
    if (words.size === 0) return;
    this.session.reserveWords(words);
    this.#countLiterals();
    const emitted = ctx.reserve.emitted;
    if (ctx.gathering && emitted !== undefined)
      for (const word of words) if (emitted.has(word)) emitted.exclude(word);
  }

  /** Say once that the reserved numbers overflowed: no value goes into a tool call from here on. */
  #countLiterals(): void {
    if (this.#literalsCounted || !this.session.literalsTainted) return;
    this.#literalsCounted = true;
    this.#counter?.({ what: 'held_back', signals: null });
  }

  #withheld(): { kind: 'text'; text: string } {
    this.#stats.withheld += 1;
    return { kind: 'text', text: WITHHELD_TEXT };
  }

  #tooLarge(text: string): boolean {
    return overLimit(text, this.maxSegmentBytes);
  }

  async #judge(text: string, role: Role, ctx: Ctx, place: CountPlace): Promise<Outcome> {
    if (this.configProblems.length > 0) {
      this.#stats.engineErrors += 1;
      return { rejected: true, signals: [CONFIG_INVALID_SIGNAL], text: null, emitted: [] };
    }
    // Before the cache and the engine, and regardless of fail mode: padding a prompt past the limit
    // must not get it through unjudged.
    if (this.#tooLarge(text)) {
      this.#stats.tooLarge += 1;
      return { rejected: true, signals: [SEGMENT_TOO_LARGE_SIGNAL], text: null, emitted: [] };
    }
    if (ctx.hybrid) return this.#judgeHybrid(text, role, ctx.hybrid, place);
    const { rules } = ctx;
    const policy = policyOf(rules, role);
    // Keyed by (role, policy id, policy version, the rules' revision, text) — §5; the version is the one
    // last seen for the id.
    const textDigest = digest([text]);
    const key = (version: string) =>
      this.#key(['local', role, policy, version, rules.rev], textDigest);
    const cached = this.#cache.get(key(this.#versions.get(policy) ?? ''));
    if (cached?.kind === 'outcome') {
      this.#stats.cacheHits += 1;
      return outcomeOf(text, cached);
    }
    const terms = rules.settings.customTerms;
    const memoryContext = localContext(rules, role, null);
    const remembered = await this.#rememberedLocal(text, rules, memoryContext, terms);
    if (remembered !== null) {
      const outcome = this.#absorb(remembered.judgment, place, rules);
      this.#remember(key(remembered.version), storeOutcome(text, outcome));
      this.#countRemembered(text, remembered.judgment.action, undefined);
      return outcome;
    }
    let verdict: Verdict;
    let outcome: Outcome;
    let local: LocalJudgment;
    try {
      verdict = await this.#engineVerdict(text, role, rules, terms);
      // Absorbing can also fail (a malformed map from the engine): that is an engine error too.
      local = localJudgment(verdict, text, terms, rules);
      outcome = this.#absorb(local, place, rules);
    } catch (error) {
      return this.#engineFailed(error, text, rules); // not cached: the next attempt may succeed
    }
    this.#counter?.({ what: 'judged', n: 1, hosted: 0 });
    this.#countCut(local, role, textDigest, place);
    this.#seeVersion(policy, verdict.policyVersion);
    // Remembered across restarts when it needs no map (judgment-memory.ts `localOutcome`).
    this.#memory?.rememberLocal(memoryContext, verdict.policyVersion, text, local);
    // A refusal for used-up numbers is the session's state, not the text's judgment: not cached.
    if (outcome.signals.includes(PLACEHOLDERS_EXHAUSTED_SIGNAL)) return outcome;
    this.#remember(key(verdict.policyVersion), storeOutcome(text, outcome));
    this.#count(verdict.action, outcome.signals);
    return outcome;
  }

  /**
   * A text without a judgment: refused whatever `failMode` says, since the engine failed on it and
   * would again. Only where there is no engine to ask does `open` send it.
   */
  #engineFailed(error: unknown, text: string, rules: Rules): Outcome {
    this.#stats.engineErrors += 1;
    if (error instanceof EngineUnavailable && rules.failMode === 'open') {
      this.#stats.engineErrorsSent += 1;
      return { rejected: false, signals: [], text, emitted: [] };
    }
    return { rejected: true, signals: [ENGINE_ERROR_SIGNAL], text: null, emitted: [] };
  }

  /** The engine's verdict on `text` as its role. */
  #engineVerdict(
    text: string,
    role: Role,
    rules: Rules,
    customTerms: readonly CustomTerm[],
  ): Promise<Verdict> {
    const { names, signalsOff } = rules.settings;
    return this.engine.judge({
      text,
      policy: policyOf(rules, role),
      customTerms,
      names,
      page: role === 'page',
      ...(signalsOff.length > 0 ? { signalsOff } : {}),
    });
  }

  /**
   * The policy version judgment memory keys `policy`'s local records by: the one last seen, else the
   * engine's, from one empty probe judgment with the terms in force (not counted). Null when the
   * engine can't say: then nothing is remembered or looked up.
   */
  async #memoryVersion(
    policy: string,
    names: boolean,
    terms: readonly CustomTerm[],
  ): Promise<string | null> {
    const seen = this.#versions.get(policy);
    if (seen !== undefined) return seen;
    try {
      const probe = await this.engine.judge({
        text: '',
        policy,
        customTerms: terms,
        names,
      });
      this.#seeVersion(policy, probe.policyVersion);
      return probe.policyVersion;
    } catch {
      return null;
    }
  }

  /** The local judgment judgment memory holds for `text`, if any (then it is not judged again). */
  async #rememberedLocal(
    text: string,
    rules: Rules,
    context: LocalContext,
    terms: readonly CustomTerm[],
  ): Promise<{ judgment: LocalJudgment; version: string } | null> {
    const memory = this.#memory;
    if (memory === undefined) return null;
    const version = await this.#memoryVersion(context.policyId, rules.settings.names, terms);
    if (version === null) return null;
    const judgment = memory.local(context, version, text);
    return judgment === null ? null : { judgment, version };
  }

  /**
   * Count `text` as remembered, once per request (`h`; outside one, each time): `localAction` when
   * its local judgment came from memory (pi's status counts it as judged), undefined when only the
   * hosted part did.
   */
  #countRemembered(text: string, localAction: string | undefined, h: HybridCtx | undefined): void {
    if (localAction !== undefined) {
      this.#stats.rememberedLocal += 1;
      this.#counter?.({ what: 'judged', n: 1, hosted: 0 });
      if (localAction !== 'allow') this.#stats.rememberedFlagged += 1;
    }
    if (h !== undefined) {
      const d = digestIn(h, text);
      if (h.remembered.has(d)) return;
      h.remembered.add(d);
    }
    this.#stats.remembered += 1;
  }

  /**
   * Whether judgment memory holds the hosted part of `text`'s merged judgment, on `local`'s cleaned
   * text under the gate's current judging version: then it is pinned for this request, cached under
   * that version, and the text is not sent. Never without a version the gate named.
   */
  async #rememberedMerged(
    text: string,
    role: Role,
    h: HybridCtx,
    local: LocalJudgment,
    localRemembered: boolean,
  ): Promise<boolean> {
    const memory = this.#memory;
    if (memory === undefined || !this.hybrid) return false;
    const policy = policyOf(h.rules, role);
    const pair = JSON.stringify([policy, h.targetModel]);
    let version = h.memoryVersions.get(pair);
    if (version === undefined) {
      version = await this.hybrid.memoryJudgingVersion(policy, h.targetModel);
      h.memoryVersions.set(pair, version);
    }
    if (version === null) return false;
    const merged = memory.merged(version, policy, h.targetModel, local);
    if (merged === null) return false;
    this.#remember(
      this.#hybridKey(role, h, text, h.targetModel, version),
      storeJudgment(text, merged),
    );
    h.pinned.set(this.#hybridKey(role, h, text, h.targetModel), merged);
    if (local.action === 'allow' && merged.action !== 'allow') this.#stats.hostedFlagged += 1;
    // Its local judgment was counted where it was made (the engine's, or memory's).
    if (!localRemembered) this.#countRemembered(text, undefined, h);
    return true;
  }

  /** The policy version a verdict was made under: a new one drops every cached judgment. */
  #seeVersion(policy: string, version: string): void {
    const seen = this.#versions.get(policy);
    if (seen !== version) {
      if (seen !== undefined) {
        // judged under an older policy version
        this.#dropCaches();
      }
      this.#versions.set(policy, version);
    }
  }

  #count(action: string, signals: readonly string[]): void {
    this.#stats.judged += 1;
    this.#stats.byAction[action] = (this.#stats.byAction[action] ?? 0) + 1;
    for (const name of signals) this.#stats.signals[name] = (this.#stats.signals[name] ?? 0) + 1;
  }

  /**
   * Hybrid mode: the key of a local judgment — (role, policy id, policy version, synced terms' revision,
   * text) — and with `target` that of its merged one, which the target model and the hosted gate's
   * judging version decide too: the request's (`HybridCtx.judging`), or `judging` when given (the
   * version a new merged judgment's verdicts carry).
   */
  #hybridKey(
    role: Role,
    h: HybridCtx,
    text: string,
    target?: string | null,
    judging?: string | null,
  ): string {
    const policy = policyOf(h.rules, role);
    const version = this.#versions.get(policy) ?? '';
    const context =
      target === undefined
        ? ['hybrid-local', role, policy, version, h.rules.rev, h.snapshot.rev]
        : [
            'merged',
            role,
            policy,
            version,
            h.rules.rev,
            h.snapshot.rev,
            target,
            judging === undefined ? h.judging.keyPart(policy, target) : judging,
          ];
    return this.#key(context, digestIn(h, text));
  }

  /**
   * Step `local_judge` in hybrid mode: the local judgment, from the cache or the engine (with the
   * file's custom terms and the account's synced ones). Throws on an engine error, uncached.
   */
  async #localJudge(
    text: string,
    role: Role,
    h: HybridCtx,
    countHit: boolean,
    place: CountPlace,
  ): Promise<LocalJudgment> {
    const { rules } = h;
    const policy = policyOf(rules, role);
    const key = this.#hybridKey(role, h, text);
    const pinned = h.pinned.get(key);
    if (pinned) return pinned; // judged earlier in this request (and counted there)
    const cached = this.#cache.get(key);
    if (cached?.kind === 'judgment') {
      if (countHit) this.#stats.cacheHits += 1;
      const local = judgmentOf(text, cached);
      h.pinned.set(key, local);
      return local;
    }
    const customTerms = mergeTerms(rules.settings.customTerms, h.snapshot.synced);
    const memoryContext = localContext(rules, role, h.snapshot.synced);
    const remembered = await this.#rememberedLocal(text, rules, memoryContext, customTerms);
    if (remembered !== null) {
      const local = remembered.judgment;
      const judged = this.#hybridKey(role, h, text);
      if (!this.#needsHosted(local, h)) this.#remember(judged, storeJudgment(text, local));
      h.pinned.set(judged, local);
      h.rememberedLocal.add(judged);
      this.#countRemembered(text, local.action, h);
      return local;
    }
    const verdict = await this.#engineVerdict(text, role, rules, customTerms);
    const local = localJudgment(verdict, text, customTerms, rules);
    this.#seeVersion(policy, verdict.policyVersion);
    this.#memory?.rememberLocal(memoryContext, verdict.policyVersion, text, local);
    const judged = this.#hybridKey(role, h, text);
    // A judgment that goes on to the hosted gate is kept as the merged one only (looked up first).
    if (!this.#needsHosted(local, h)) this.#remember(judged, storeJudgment(text, local));
    h.pinned.set(judged, local);
    this.#count(verdict.action, local.signals);
    this.#counter?.({ what: 'judged', n: 1, hosted: 0 });
    this.#countCut(local, role, digestIn(h, text), place);
    return local;
  }

  /**
   * Whether a local judgment goes on to the hosted gate: it sends something, and the terms are
   * synced — or not, under `fail_mode: open`, which judges with the terms in force.
   */
  #needsHosted(local: LocalJudgment, h: HybridCtx): boolean {
    return (
      local.action !== 'reject' &&
      local.output !== '' &&
      (h.snapshot.problem === null || h.rules.failMode === 'open')
    );
  }

  /** The gather pass: judge locally, queue a new cleaned text for the hosted gate. */
  async #gather(
    text: string,
    role: Role,
    h: HybridCtx | undefined,
    place: CountPlace,
  ): Promise<void> {
    if (!h || this.configProblems.length > 0 || this.#tooLarge(text)) return;
    if (this.#merged(text, role, h, true) !== undefined) return;
    let local: LocalJudgment;
    try {
      local = await this.#localJudge(text, role, h, true, place);
    } catch {
      return; // the real pass judges it again, and counts the error
    }
    if (!this.#needsHosted(local, h)) return;
    // After the local judgment: the policy version it saw is part of the key.
    const key = this.#hybridKey(role, h, text, h.targetModel);
    if (h.queuedKeys.has(key) || h.failed.has(key)) return;
    const fromMemory = h.rememberedLocal.has(this.#hybridKey(role, h, text));
    if (await this.#rememberedMerged(text, role, h, local, fromMemory)) return;
    h.queuedKeys.add(key);
    h.queued.push({ key, text, local, role, place });
  }

  /**
   * The merged judgment of `text` for this request's target model: pinned, or from the cache. One
   * exists only for a text whose local judgment (under the same policy version and terms) went on
   * to the hosted gate, so a hit needs no local judgment.
   */
  #merged(text: string, role: Role, h: HybridCtx, countHit: boolean): LocalJudgment | undefined {
    const key = this.#hybridKey(role, h, text, h.targetModel);
    const pinned = h.pinned.get(key);
    if (pinned) return pinned;
    const cached = this.#cache.get(key);
    if (cached?.kind !== 'judgment') return undefined;
    if (countHit) this.#stats.cacheHits += 1;
    const merged = judgmentOf(text, cached);
    h.pinned.set(key, merged);
    return merged;
  }

  /** Send the queued cleaned texts to the hosted gate in one call; cache the merged judgments. */
  async #flush(h: HybridCtx): Promise<void> {
    const queued = h.queued.splice(0);
    h.queuedKeys.clear();
    if (queued.length === 0 || !this.hybrid) return;
    const started = performance.now();
    const { results, retries } = await judgeHostedCounted(
      this.hybrid.gate,
      queued.map((q) => ({ local: q.local, policyId: policyOf(h.rules, q.role) })),
      h.targetModel,
    );
    this.#stats.hostedCalls += 1;
    if (retries > 0) this.#stats.hostedCallsRetried += 1;
    this.#stats.hostedRetries += retries;
    this.#stats.hostedJudged += queued.length;
    this.#stats.hostedMs += performance.now() - started;
    // Every version the call's verdicts carry is noted before any answer is kept, so a version-less
    // answer is never kept from a call that shows the gate sends versions, whatever the order.
    queued.forEach((q, i) => {
      const r = results[i];
      if ('judgment' in r && typeof r.judgingVersion === 'string')
        this.hybrid?.noteJudgingVersion(policyOf(h.rules, q.role), h.targetModel, r.judgingVersion);
    });
    // A reject that stands for the gate's own engine failing on the text is no sign that it judges.
    const failure = (r: HostedJudgment): HostedErrorSignal | undefined => {
      if (!('judgment' in r)) return r.error;
      return r.judgment.signals.includes(ENGINE_ERROR_SIGNAL) ? 'hosted.invalid' : undefined;
    };
    const hosted = results.filter((r) => failure(r) === undefined).length;
    if (hosted > 0) this.#counter?.({ what: 'judged', n: 0, hosted });
    const failed = this.#judgingFails(
      results.flatMap((r, i): [string, HostedErrorSignal][] => {
        const error = failure(r);
        return error === undefined ? [] : [[digestIn(h, queued[i].text), error]];
      }),
      hosted > 0,
    );
    if (failed !== undefined || hosted > 0)
      this.#counter?.({ what: 'gate', failed: failed ?? null });
    queued.forEach((q, i) => {
      const r = results[i];
      if ('judgment' in r) {
        this.#countCut(r.judgment, q.role, digestIn(h, q.text), q.place);
        // Kept under the judging version its verdicts carry (the next request keys by it); not at
        // all when they differ, or carry none from a gate that sends versions (an answer that was
        // never judged under its rules); pinned for this request under the key it looked up.
        const unjudged = r.judgingVersion === null && this.hybrid?.versioned === true;
        if (r.judgingVersion !== undefined && !unjudged) {
          this.hybrid?.noteJudgingVersion(
            policyOf(h.rules, q.role),
            h.targetModel,
            r.judgingVersion,
          );
          this.#remember(
            this.#hybridKey(q.role, h, q.text, h.targetModel, r.judgingVersion),
            storeJudgment(q.text, r.judgment),
          );
        }
        // Remembered across restarts only under a version the gate named.
        if (typeof r.judgingVersion === 'string')
          this.#memory?.rememberMerged(
            r.judgingVersion,
            policyOf(h.rules, q.role),
            h.targetModel,
            q.local,
            r.judgment,
            r.hosted,
          );
        h.pinned.set(q.key, r.judgment);
        if (q.local.action === 'allow' && r.judgment.action !== 'allow')
          this.#stats.hostedFlagged += 1;
      } else {
        this.#stats.hostedErrors += 1;
        if (h.rules.failMode === 'open' && r.open) {
          this.#stats.hostedErrorsSent += 1;
          this.#countCut(r.open, q.role, digestIn(h, q.text), q.place);
        }
        h.failed.set(q.key, r);
      }
    });
  }

  /**
   * Whether judging on the hosted gate fails, by a call's failures (each with its text's digest), for
   * the counts: the failure that decides (`decidingFailure`). One that a text may have caused is that
   * text's own where the gate gave another its verdict (`judged`); and where the gate failed on the
   * only one, until it fails on a second. As aam-core's `judging_fails`.
   */
  #judgingFails(
    failures: readonly [digest: string, error: HostedErrorSignal][],
    judged: boolean,
  ): HostedErrorSignal | undefined {
    const errors = failures.map(([, error]) => error);
    if (judged) {
      this.#gateFailedOn = undefined;
      return decidingFailure(errors.filter(openPasses));
    }
    let onEveryText = false;
    for (const [text, error] of failures)
      if (error === 'hosted.invalid') {
        this.#gateFailedOn ??= text;
        onEveryText ||= this.#gateFailedOn !== text;
      }
    return decidingFailure(errors.filter((e) => onEveryText || e !== 'hosted.invalid'));
  }

  /**
   * The judgment a segment is sent by in hybrid mode: the local one, merged with the hosted
   * gate's. A hosted failure (or terms not synced) rejects with its `hosted.*` signal; under
   * `fail_mode: open` the local judgment stands after one no text can cause (`openPasses`), with
   * what the gate asked for in the parts it answered (`PartlyJudged`) — never the raw text.
   */
  async #judgeHybrid(text: string, role: Role, h: HybridCtx, place: CountPlace): Promise<Outcome> {
    const open = h.rules.failMode === 'open';
    // After a gather pass, the hit was counted there.
    let merged = this.#merged(text, role, h, !h.gathered);
    if (merged) {
      // Closed sends nothing while the account's terms are not synced.
      if (h.snapshot.problem !== null && !open) return this.#unsynced(h.snapshot.problem);
      if (merged.action === 'reject')
        return { rejected: true, signals: merged.signals, text: null, emitted: [] };
      return this.#absorbJudgment(merged, place, h.rules, h.snapshot.synced);
    }
    let local: LocalJudgment;
    try {
      // After a gather pass, the hit was counted there.
      local = await this.#localJudge(text, role, h, !h.gathered, place);
    } catch (error) {
      return this.#engineFailed(error, text, h.rules); // never sent to the hosted gate
    }
    if (local.action === 'reject')
      return { rejected: true, signals: local.signals, text: null, emitted: [] };
    if (local.output === '') return this.#absorbJudgment(local, place, h.rules, h.snapshot.synced);
    // Closed sends nothing while the account's terms are not synced; open judges on the hosted
    // gate with the terms in force.
    if (h.snapshot.problem !== null && !open) return this.#unsynced(h.snapshot.problem);
    // After the local judgment: the policy version it saw is part of the key.
    const key = this.#hybridKey(role, h, text, h.targetModel);
    const fromMemory = h.rememberedLocal.has(this.#hybridKey(role, h, text));
    if (!h.failed.has(key) && (await this.#rememberedMerged(text, role, h, local, fromMemory)))
      merged = h.pinned.get(key);
    else if (!h.failed.has(key)) {
      // Not gathered (no gather pass): judge it alone, now.
      h.queued.push({ key, text, local, role, place });
      await this.#flush(h);
      merged = h.pinned.get(key);
    }
    if (merged) {
      if (merged.action === 'reject')
        return { rejected: true, signals: merged.signals, text: null, emitted: [] };
      return this.#absorbJudgment(merged, place, h.rules, h.snapshot.synced);
    }
    const failed = h.failed.get(key);
    // Not kept: the next request asks again.
    if (open && failed?.open)
      return this.#absorbJudgment(failed.open, place, h.rules, h.snapshot.synced);
    const signals = [failed?.error ?? 'hosted.invalid'];
    return { rejected: true, signals, text: null, emitted: [] };
  }

  /** Closed: nothing is sent while the account's terms are not synced (`problem`: why). */
  #unsynced(problem: HostedErrorSignal): Outcome {
    this.#counter?.({ what: 'gate', failed: problem });
    return { rejected: true, signals: [problem], text: null, emitted: [] };
  }

  /**
   * A judgment folded into the session: its output renamed into the session's placeholders. A
   * category whose numbers are used up refuses the segment (`PLACEHOLDERS_EXHAUSTED_SIGNAL`) whatever
   * `fail_mode` says: never an engine error, never a raw send. `synced`: the account's terms, in
   * hybrid mode; a term is remembered however simple it is.
   */
  #absorbJudgment(
    j: LocalJudgment,
    place: CountPlace,
    rules: Rules,
    synced: readonly CustomTerm[] = [],
  ): Outcome {
    const emitted = new Set<string>();
    const created: Created[] = [];
    let text = j.output;
    try {
      if (Object.keys(j.map).length > 0)
        text = this.session.absorb(j.output, j.map, emitted, j.members, created, (original) =>
          [rules.settings.customTerms, synced].some((terms) =>
            terms.some((t) => t.value === original),
          ),
        );
    } catch (error) {
      if (!(error instanceof PlaceholdersExhausted)) throw error;
      return { rejected: true, signals: [PLACEHOLDERS_EXHAUSTED_SIGNAL], text: null, emitted: [] };
    }
    if (this.#counter !== undefined) {
      // A large result holds thousands of a few categories: added up first.
      const n = new Map<string, number>();
      const own = new Set(j.ownWords);
      for (const { placeholder, category } of created) {
        const counted = own.has(placeholder) ? OWN_WORD : category;
        n.set(counted, (n.get(counted) ?? 0) + 1);
      }
      for (const [category, count] of n)
        this.#counter({ what: 'masked', place, category, n: count });
    }
    this.#countLiterals();
    return { rejected: false, signals: j.signals, text, emitted: [...emitted] };
  }

  /**
   * A local judgment folded in (`localJudgment` checked the verdict it came from): malformed or
   * inconsistent engine output (§5) throws there, which `#judge` turns into an engine error:
   * a map key that is not placeholder-shaped, an empty original, or a missing `output_prompt` on any
   * verdict but `reject`. The map is checked whole before the session changes.
   *
   * Every other verdict forwards `output_prompt` (§4.5), a clean `allow` included: it is the prompt as
   * sent with only enforced spans replaced and smuggling-capable invisibles removed, so a clean prompt
   * goes out byte for byte and re-sent history stays byte-identical for provider prompt caches.
   */
  #absorb(local: LocalJudgment, place: CountPlace, rules: Rules): Outcome {
    if (local.action === 'reject')
      return { rejected: true, signals: local.signals, text: null, emitted: [] };
    return this.#absorbJudgment(local, place, rules);
  }
}

/** The policy a role is judged with, on the hosted gate too: a page's is the document policy. */
function policyOf(rules: Rules, role: Role): string {
  const { user, document } = rules.settings.policies;
  return role === 'user' ? user : document;
}

function judgesTool(rules: Rules, isMcp: boolean): boolean {
  return rules.judgeTools === 'all' || (rules.judgeTools === 'mcp' && isMcp);
}

/** What judgment memory keys a local judgment by, beside the text. */
function localContext(rules: Rules, role: Role, synced: LocalContext['synced']): LocalContext {
  const context = { role, policyId: policyOf(rules, role), synced };
  return rules.inPlace ? { ...context, settings: rules.settings } : context;
}

function sameSettings(a: Rules['settings'], b: Rules['settings']): boolean {
  const same = (x: readonly string[], y: readonly string[]) =>
    x.length === y.length && x.every((s, i) => s === y[i]);
  const words = (s: Rules['settings']) => s.customTerms.flatMap((t) => [t.value, t.category]);
  return (
    a.policies.user === b.policies.user &&
    a.policies.document === b.policies.document &&
    a.names === b.names &&
    same(a.signalsOff, b.signalsOff) &&
    same(words(a), words(b))
  );
}

/**
 * A verdict on `text` (judged with `terms` by `rules`) as the pipeline uses it, checked (see `Aam#absorb`):
 * malformed or inconsistent engine output throws an `EngineError`. A reject has an empty output.
 * Each map entry carries its member categories (§4.5), as the engine reports them.
 */
function localJudgment(
  verdict: Verdict,
  text: string,
  terms: readonly CustomTerm[],
  rules: Rules,
): LocalJudgment {
  // What is off was left alone: it is no reason for anything that is said or counted.
  const on = verdict.signals.filter((s) => !rules.settings.signalsOff.includes(s.name));
  const signals = on.map((s) => s.name);
  if (verdict.action === 'reject') return { action: 'reject', signals, output: '', map: {} };
  if (typeof verdict.outputPrompt !== 'string')
    throw new EngineError('verdict without output_prompt');
  const map = verdict.obfuscationMap ?? {};
  for (const [placeholder, value] of Object.entries(map)) {
    if (!isPlaceholder(placeholder) || typeof value !== 'string' || value === '')
      throw new EngineError('malformed obfuscation map');
  }
  const local: LocalJudgment = {
    action: verdict.action,
    signals,
    output: verdict.outputPrompt,
    map,
  };
  // The engine reports each placeholder's members; an engine that doesn't keeps the derivation.
  const found =
    verdict.members !== undefined
      ? beyondOwn(verdict.members)
      : members(text, verdict.signals, map, terms);
  if (Object.keys(found).length > 0) local.members = found;
  const own = ownWords(text, on, map);
  if (own.length > 0) local.ownWords = own;
  return local;
}
