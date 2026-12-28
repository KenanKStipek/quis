// Judgment memory's record format (docs/aam-plugin.md §6, conformance/aam/judgment_memory.json): the
// outcome of a judgment without text, its value's bytes, the spans it replaces (UTF-8 byte offsets),
// the framing on disk, and the merge of a remembered hosted part onto a local judgment. A port of
// aam-core's `memory::format` and the outcome functions of `memory` (mod.rs), function for
// function, so a TypeScript store reads and writes what quis does. Pure: no I/O, no Node built-ins
// (the keys, the files and the directory are `memory-node.ts`, in `@archangelmichael/aam/node`).
//
// - A value is `kind:u8 | action:u8 | count:u8 | (len:u8 | name)* | count:u16 | (start:u32 |
//   end:u32 | marker:u8)*`, big-endian.
// - A record is `len:u16 | fingerprint:32 | nonce:12 | sealed`, `len` counting the bytes after it.
//
// Never text, a map or an original: an outcome is unchanged, edited (spans replaced by `[REDACTED]`
// or removed) or rejected, with signal names. A judgment whose output carries a placeholder is not
// described (it needs its map) and is judged again.

import type { Action } from './engine.js';
import { CENSOR_MARKER, mostSevere, type LocalJudgment } from './hosted.js';
import type { Members } from './members.js';
import { eachWordAmong } from './escapes.js';

export const FORMAT = 'aam-jm/1';
export const LOCAL_DOMAIN = 'aam-jm/1 local';
export const HOSTED_DOMAIN = 'aam-jm/1 hosted';
export const CONVERSATION_DOMAIN = 'aam-jm/1 conversation';
export const SEAL_INFO = 'aam-jm/1 seal';

/**
 * The merge rules the hosted key names: SHA-256 over "aam-jm/1 merge rules\n" and the canonical JSON
 * of hybrid.json's chunk, probe and merge cases (reference.py `jm_merge_rules`; the conformance test
 * checks it against judgment_memory.json's `merge_rules`, as aam-core's `MERGE_RULES` is checked).
 */
export const MERGE_RULES = '949669b4142665dc545a05cd746ae3418b5dec883de93700901b183b94797172';

/** The bytes before the sealed value: `len`, the fingerprint and the nonce. */
export const RECORD_HEAD = 2 + 32 + 12;
/** ChaCha20-Poly1305's tag. */
export const TAG = 16;
/** The largest value a record can seal (its `len` is a u16). */
export const MAX_VALUE = 0xffff - (32 + 12) - TAG;
/** Most signal names one value carries. */
export const MAX_SIGNALS = 64;
/** The longest signal name a value carries. */
export const MAX_SIGNAL_BYTES = 128;

export type MemoryKind = 'local' | 'hosted';
/** What a span becomes: 0 removed (a redaction, removed invisibles), 1 the censor marker. */
export type Marker = 0 | 1;

/** A span of the text, in UTF-8 byte offsets, replaced by its marker. */
export interface Span {
  start: number;
  end: number;
  marker: Marker;
}

/** An outcome without text. Unchanged: no spans and not a reject. Rejected: a reject, no spans. */
export interface MemoryOutcome {
  kind: MemoryKind;
  action: Action;
  signals: string[];
  spans: Span[];
}

/** The hosted gate's part of a merged judgment (aam-core's `HostedPart`): its action and signal names. */
export interface HostedPart {
  action: Action;
  signals: string[];
}

const ACTIONS: readonly Action[] = ['allow', 'censor', 'obfuscate', 'redact', 'reject'];
const KIND_BYTE: Readonly<Record<MemoryKind, number>> = { local: 1, hosted: 2 };
const FAILURE_PREFIXES = ['hosted', 'engine', 'config', 'aam'];
const utf8 = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Whether a signal name may be stored: lowercase dotted words (`[a-z0-9_]+(\.[a-z0-9_]+){1,7}`), at
 * most `MAX_SIGNAL_BYTES`, and never one of AAM's own failure signals (`hosted.*`, `engine.*`,
 * `config.*`, `aam.*`): a failure is never stored. A name is never text.
 */
export function memorySignalOk(name: string): boolean {
  const parts = name.split('.');
  return (
    parts.length >= 2 &&
    parts.length <= 8 &&
    name.length <= MAX_SIGNAL_BYTES &&
    parts.every((p) => /^[a-z0-9_]+$/.test(p)) &&
    !FAILURE_PREFIXES.includes(parts[0])
  );
}

/** Spans in order, each non-empty, none overlapping (two may touch). */
function spansOrdered(spans: readonly Span[]): boolean {
  let last = 0;
  for (const s of spans) {
    if (!(s.start >= last && s.end > s.start)) return false;
    last = s.end;
  }
  return true;
}

const u32 = (n: number) => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;

/**
 * The value's bytes, or null when it can't be stored (a signal that may not be, too many signals or
 * spans, a reject with spans, spans out of order, or too large).
 */
export function encodeOutcome(o: MemoryOutcome): Uint8Array | null {
  const action = ACTIONS.indexOf(o.action);
  if (
    action < 0 ||
    !(o.kind in KIND_BYTE) ||
    o.signals.length > MAX_SIGNALS ||
    !o.signals.every(memorySignalOk) ||
    o.spans.length > 0xffff ||
    (o.action === 'reject' && o.spans.length > 0) ||
    !o.spans.every((s) => u32(s.start) && u32(s.end) && (s.marker === 0 || s.marker === 1)) ||
    !spansOrdered(o.spans)
  )
    return null;
  const size = 5 + o.signals.reduce((n, s) => n + 1 + s.length, 0) + 9 * o.spans.length;
  if (size > MAX_VALUE) return null;
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  let at = 0;
  out[at++] = KIND_BYTE[o.kind];
  out[at++] = action;
  out[at++] = o.signals.length;
  for (const s of o.signals) {
    out[at++] = s.length;
    out.set(utf8.encode(s), at); // ASCII (memorySignalOk)
    at += s.length;
  }
  view.setUint16(at, o.spans.length);
  at += 2;
  for (const s of o.spans) {
    view.setUint32(at, s.start);
    view.setUint32(at + 4, s.end);
    out[at + 8] = s.marker;
    at += 9;
  }
  return out;
}

/** A value read back: every rule `encodeOutcome` keeps, checked again, and nothing left over. */
export function decodeOutcome(bytes: Uint8Array): MemoryOutcome | null {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 0;
  const take = (n: number): number | null => {
    if (at + n > bytes.length) return null;
    const was = at;
    at += n;
    return was;
  };
  let p = take(1);
  if (p === null) return null;
  const kind: MemoryKind | null = bytes[p] === 1 ? 'local' : bytes[p] === 2 ? 'hosted' : null;
  if (kind === null) return null;
  if ((p = take(1)) === null) return null;
  const action = ACTIONS[bytes[p]];
  if (action === undefined) return null;
  if ((p = take(1)) === null) return null;
  const count = bytes[p];
  if (count > MAX_SIGNALS) return null;
  const signals: string[] = [];
  for (let i = 0; i < count; i++) {
    if ((p = take(1)) === null) return null;
    const len = bytes[p];
    if ((p = take(len)) === null) return null;
    let name: string;
    try {
      name = utf8Decoder.decode(bytes.subarray(p, p + len));
    } catch {
      return null;
    }
    if (!memorySignalOk(name)) return null;
    signals.push(name);
  }
  if ((p = take(2)) === null) return null;
  const n = view.getUint16(p);
  const spans: Span[] = [];
  for (let i = 0; i < n; i++) {
    if ((p = take(9)) === null) return null;
    const marker = bytes[p + 8];
    if (marker !== 0 && marker !== 1) return null;
    spans.push({ start: view.getUint32(p), end: view.getUint32(p + 4), marker });
  }
  if (at !== bytes.length || (action === 'reject' && spans.length > 0) || !spansOrdered(spans))
    return null;
  return { kind, action, signals, spans };
}

/** Whether byte `i` of UTF-8 `b` starts a character (or is the end). */
const boundary = (b: Uint8Array, i: number) =>
  i === b.length || (i < b.length && (b[i] & 0xc0) !== 0x80);

const MARKER_TEXT: Readonly<Record<Marker, Uint8Array>> = {
  0: new Uint8Array(0),
  1: utf8.encode(CENSOR_MARKER),
};

function applyBytes(b: Uint8Array, spans: readonly Span[]): Uint8Array | null {
  if (!spansOrdered(spans)) return null;
  const parts: Uint8Array[] = [];
  let at = 0;
  for (const s of spans) {
    if (s.end > b.length || !boundary(b, s.start) || !boundary(b, s.end)) return null;
    parts.push(b.subarray(at, s.start), MARKER_TEXT[s.marker]);
    at = s.end;
  }
  parts.push(b.subarray(at));
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/**
 * `text` with each span replaced by its marker; null when a span is out of the text or not on
 * character boundaries. `text` is well-formed (its UTF-8 is it).
 */
export function applySpans(text: string, spans: readonly Span[]): string | null {
  const out = applyBytes(utf8.encode(text), spans);
  return out === null ? null : utf8Decoder.decode(out);
}

const startsWith = (b: Uint8Array, at: number, p: Uint8Array) => {
  if (at < 0 || at + p.length > b.length) return false;
  for (let k = 0; k < p.length; k++) if (b[at + k] !== p[k]) return false;
  return true;
};

/** The byte length of the UTF-8 character starting at `i` (a lead byte). */
function charLen(lead: number): number {
  return lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
}

/**
 * Spans that turn `text` into `output`, when `output` is `text` with spans replaced by markers; null
 * otherwise, or past a work bound (a few passes over both). Any spans that rebuild `output` exactly
 * serve: the result is checked by `applySpans` before it is given (aam-core's `spans_of`).
 */
export function spansOf(text: string, output: string): Span[] | null {
  if (text === output) return [];
  const marker = MARKER_TEXT[1];
  const t = utf8.encode(text);
  const o = utf8.encode(output);
  let i = 0;
  let j = 0;
  let copied = 0;
  const spans: Span[] = [];
  const budget = 4 * (t.length + o.length) + 1024;
  let work = 0;
  const nextBoundary = (at: number): number | null => (at < t.length ? at + charLen(t[at]) : null);
  // Where byte `v` next stands in the text at a character boundary, from `from`.
  const find = (from: number, v: number): number | null => {
    for (let at = from; at < t.length; at++) if (t[at] === v && boundary(t, at)) return at;
    return null;
  };
  while (i < t.length || j < o.length) {
    if (++work > budget) return null;
    if (i < t.length && j < o.length && t[i] === o[j]) {
      i++;
      j++;
      copied++;
      continue;
    }
    // A marker that starts within what was just copied (a censored span that begins with the
    // marker's own first bytes): back up to it.
    const upto = Math.min(marker.length, copied + 1);
    for (let k = 1; k < upto; k++) {
      if (startsWith(o, j - k, marker) && boundary(t, i - k)) {
        i -= k;
        j -= k;
        break;
      }
    }
    if (!boundary(t, i)) return null;
    const censored = startsWith(o, j, marker);
    const nextJ = censored ? j + marker.length : j;
    let end: number | null;
    if (censored && startsWith(o, nextJ, marker)) {
      // Another marker follows at once: this one covers one character.
      end = nextBoundary(i);
    } else {
      // A censored span covers at least one character; the text resumes where the output's next
      // byte stands.
      const from = censored ? nextBoundary(i) : i;
      if (from === null) return null;
      end = nextJ >= o.length ? t.length : find(from, o[nextJ]);
    }
    if (end === null || end <= i) return null;
    work += end - i;
    const kind: Marker = censored ? 1 : 0;
    const last = spans[spans.length - 1];
    // A removal right after a removal extends it.
    if (last !== undefined && last.end === i && kind === 0 && last.marker === 0) last.end = end;
    else spans.push({ start: i, end, marker: kind });
    i = end;
    j = nextJ;
    copied = 0;
  }
  const rebuilt = applyBytes(t, spans);
  if (rebuilt === null || rebuilt.length !== o.length) return null;
  for (let k = 0; k < o.length; k++) if (rebuilt[k] !== o[k]) return null;
  return spans;
}

/** One framed record as read from a file, still sealed. */
export interface Framed {
  fingerprint: Uint8Array;
  nonce: Uint8Array;
  sealed: Uint8Array;
}

/**
 * How a file's bytes split into records: the records whole, and whether the bytes end in a torn
 * record (a length past the end, or one too short to hold a record).
 */
export function splitRecords(bytes: Uint8Array): { records: Framed[]; torn: boolean } {
  const records: Framed[] = [];
  let at = 0;
  while (at < bytes.length) {
    if (at + 2 > bytes.length) return { records, torn: true };
    const len = (bytes[at] << 8) | bytes[at + 1];
    if (at + 2 + len > bytes.length || len < 32 + 12 + TAG) return { records, torn: true };
    const body = bytes.subarray(at + 2, at + 2 + len);
    records.push({
      fingerprint: body.subarray(0, 32),
      nonce: body.subarray(32, 44),
      sealed: body.subarray(44),
    });
    at += 2 + len;
  }
  return { records, torn: false };
}

const empty = (m: Readonly<Record<string, unknown>> | undefined) =>
  m === undefined || Object.keys(m).length === 0;

function sameMap(
  a: Readonly<Record<string, string>>,
  b: Readonly<Record<string, string>>,
): boolean {
  const ka = Object.keys(a);
  return (
    ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && a[k] === b[k])
  );
}

function sameMembers(a: Members | undefined, b: Members | undefined): boolean {
  if (empty(a) && empty(b)) return true;
  if (a === undefined || b === undefined) return false;
  const ka = Object.keys(a);
  return (
    ka.length === Object.keys(b).length &&
    ka.every(
      (k) =>
        Object.hasOwn(b, k) && a[k].length === b[k].length && a[k].every((c, i) => c === b[k][i]),
    )
  );
}

/**
 * A local judgment of `text` as a value, when it needs no map: no placeholder map or members, and an
 * output that is the text with spans replaced by markers (or a reject). Null otherwise: it is judged
 * again.
 */
export function localOutcome(text: string, j: LocalJudgment): MemoryOutcome | null {
  if (!empty(j.map) || !empty(j.members)) return null;
  let spans: Span[] | null;
  if (j.action === 'reject') {
    if (j.output !== '') return null;
    spans = [];
  } else spans = spansOf(text, j.output);
  if (spans === null) return null;
  const outcome: MemoryOutcome = {
    kind: 'local',
    action: j.action,
    signals: [...j.signals],
    spans,
  };
  return encodeOutcome(outcome) === null ? null : outcome;
}

/** The local judgment a value describes (no map), or null. */
export function localJudgmentOf(text: string, o: MemoryOutcome): LocalJudgment | null {
  if (o.kind !== 'local') return null;
  const output = o.action === 'reject' ? '' : applySpans(text, o.spans);
  if (output === null) return null;
  return { action: o.action, signals: [...o.signals], output, map: {} };
}

/**
 * The merge's own checks against the local placeholders, run again on what a hosted value rebuilds:
 * no span starts or ends strictly inside a local placeholder of the cleaned text, and the output
 * holds no more copies of a local placeholder than the cleaned text, so a value never relabels one.
 */
function respectsPlaceholders(
  local: LocalJudgment,
  spans: readonly Span[],
  output: string,
): boolean {
  const map = local.map;
  if (empty(map)) return true;
  const isLocal = (w: string) => Object.hasOwn(map, w);
  // Where they stand, in UTF-8 bytes.
  const runs: (readonly [number, number])[] = [];
  let [read, byte] = [0, 0];
  eachWordAmong(local.output, isLocal, (at, word) => {
    byte += utf8.encode(local.output.slice(read, at)).length;
    runs.push([byte, byte + word.length]); // a placeholder is ASCII
    byte += word.length;
    read = at + word.length;
  });
  const inside = (x: number) => runs.some(([a, b]) => a < x && x < b);
  if (spans.some((s) => inside(s.start) || inside(s.end))) return false;
  const count = (text: string) => {
    const n = new Map<string, number>();
    eachWordAmong(text, isLocal, (_, word) => n.set(word, (n.get(word) ?? 0) + 1));
    return n;
  };
  const before = count(local.output);
  for (const [k, n] of count(output)) if (n > (before.get(k) ?? 0)) return false;
  return true;
}

/**
 * The merged judgment a hosted value describes, on `local` (the local judgment of a text whose
 * cleaned text the value was made for): the stricter action wins, the hosted signal names are added
 * after the local ones (each once), the output is the cleaned text with the hosted spans replaced,
 * and the map is the local one. Null for a value of another kind, or one the merge's checks refuse.
 */
export function mergedJudgment(local: LocalJudgment, o: MemoryOutcome): LocalJudgment | null {
  if (o.kind !== 'hosted' || local.action === 'reject') return null;
  const action = mostSevere(local.action, o.action);
  const signals = [...local.signals];
  for (const s of o.signals) if (!signals.includes(s)) signals.push(s);
  const output = action === 'reject' ? '' : applySpans(local.output, o.spans);
  if (output === null || !respectsPlaceholders(local, o.spans, output)) return null;
  const merged: LocalJudgment = { action, signals, output, map: { ...local.map } };
  if (local.members !== undefined) merged.members = local.members;
  if (local.ownWords !== undefined) merged.ownWords = local.ownWords;
  return merged;
}

/**
 * The hosted part of `merged` as a value, when it needs no map of its own: the merged map and
 * members are the local ones, and the merged output is the local output with spans replaced by
 * markers (or a reject). It holds the hosted gate's action and signal names (`part`), and what it
 * rebuilds must be `merged` itself.
 */
export function hostedOutcome(
  local: LocalJudgment,
  merged: LocalJudgment,
  part: HostedPart,
): MemoryOutcome | null {
  if (
    !sameMap(merged.map, local.map) ||
    !sameMembers(merged.members, local.members) ||
    local.action === 'reject' ||
    local.output === ''
  )
    return null;
  let spans: Span[] | null;
  if (merged.action === 'reject') {
    if (merged.output !== '') return null;
    spans = [];
  } else spans = spansOf(local.output, merged.output);
  if (spans === null) return null;
  const outcome: MemoryOutcome = {
    kind: 'hosted',
    action: part.action,
    signals: [...part.signals],
    spans,
  };
  const rebuilt = mergedJudgment(local, outcome);
  const same =
    rebuilt !== null &&
    rebuilt.action === merged.action &&
    rebuilt.output === merged.output &&
    rebuilt.signals.length === merged.signals.length &&
    rebuilt.signals.every((s, i) => s === merged.signals[i]);
  return same && encodeOutcome(outcome) !== null ? outcome : null;
}

/**
 * What the pipeline (`Aam`) asks of one conversation's judgment memory. The Node store
 * (`memory-node.ts`) implements it; lookups are synchronous (an HMAC and an in-memory index), and
 * what is remembered is written later, off the hot path. `vector` is the request's local version
 * context; `text` is the judged text (never kept).
 */
export interface ConversationMemory {
  /** The local judgment remembered for `text` under the vector of `context`, policy and version. */
  local(context: LocalContext, policyVersion: string, text: string): LocalJudgment | null;
  /** Remember a local judgment of `text`, if it needs no map. Returns whether it was kept. */
  rememberLocal(
    context: LocalContext,
    policyVersion: string,
    text: string,
    judgment: LocalJudgment,
  ): boolean;
  /** The merged judgment remembered for `local`'s cleaned text under `judgingVersion`. */
  merged(
    judgingVersion: string,
    policyId: string,
    targetModel: string | null,
    local: LocalJudgment,
  ): LocalJudgment | null;
  /** Remember the hosted part of `merged` (from `local` and the gate's `part`), if it needs no map. */
  rememberMerged(
    judgingVersion: string,
    policyId: string,
    targetModel: string | null,
    local: LocalJudgment,
    merged: LocalJudgment,
    part: HostedPart,
  ): boolean;
}

/**
 * What decides a local judgment beside the text, the policy version and what the memory itself
 * fixes (the engine's build, the client's, the configuration): the role, the policy id, and in
 * hybrid mode the account's synced terms (their content, by identity of the list).
 */
export interface LocalContext {
  /** `call`: a string of the assistant's own tool call, read for its values alone. */
  role: 'user' | 'document' | 'page' | 'call';
  policyId: string;
  /** The account's synced terms in force (hybrid mode), or null without policy sync. */
  synced: readonly { value: string; category: string }[] | null;
  /**
   * What is in force in place of the settings the memory was opened with (`Aam.applyTeam`); absent:
   * those are. Compared by content.
   */
  settings?: LocalSettings;
}

/** The settings a local judgment depends on beside the policy and the text. */
export interface LocalSettings {
  readonly policies: { readonly user: string; readonly document: string };
  readonly customTerms: readonly { value: string; category: string }[];
  readonly names: boolean;
  /** The signals that are found and left alone (`JudgeRequest.signalsOff`); absent: none. */
  readonly signalsOff?: readonly string[];
}

/** Whether `text` may be remembered at all: its UTF-8 is it (no lone surrogate). */
export function rememberable(text: string): boolean {
  const s = text as string & { isWellFormed?: () => boolean };
  return typeof s.isWellFormed === 'function'
    ? s.isWellFormed()
    : !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(text);
}
