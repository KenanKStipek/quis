// Hybrid mode (docs/aam-plugin.md §1): the hosted gate as a second judge after the local one. Pure,
// like the rest of the core entry point: the `HostedGate` interface is the seam, and
// `@archangelmichael/aam/node` implements it over HTTP (`HttpHostedGate`). The same five steps as aam-core
// (apps/aam/aam-core/src/hosted.rs), with plain data in and out:
//
//   local_judge     Engine.judge (the local verdict: action, signals, cleaned output, per-request map)
//   remote_judge    remoteJudge — every piece of every cleaned text in one call
//   merge_verdicts  mergeVerdicts — the stricter action wins; signals accumulate
//   apply           apply — the hosted spans over the cleaned text, checked (merge = the two together)
//   restore         unchanged and local: Session.restoreDict + ReplyRestore
//
// What leaves the machine is only the locally cleaned text — the local engine's output, with its
// placeholders in place — with the role's built-in policy id and `target_model`. Never an
// original, never a map, never a custom term's value. `conformance/aam/hybrid.json` is the
// executable form of everything here.
//
// RADIOACTIVE: a merged judgment's map holds originals. Nothing here logs.

import { ENGINE_ERROR_SIGNAL, type Action, type CustomTerm } from './engine.js';
import { members, ownWords, type Members } from './members.js';
import { eachWord, eachWordAmong } from './escapes.js';
import { REMOVED_BEFORE_MATCHING } from './invisibles.js';
import { isPlaceholder, placeholderParts } from './session.js';

/** One text for the hosted gate: locally cleaned. */
export interface HostedItem {
  prompt: string;
  policyId: string;
  /** The model the request is headed to (`targetModel`), or null: the gate's general pack. */
  targetModel: string | null;
}

/** A signal of a hosted verdict: its name and UTF-8 byte span into the text sent. */
export interface HostedSignal {
  name: string;
  span: [number, number] | null;
}

/** The hosted gate's verdict on one item, as `/v1/process` returns it (`ProcessResult`). */
export interface HostedVerdict {
  action: Action;
  signals: HostedSignal[];
  /** Null only on reject. */
  outputPrompt: string | null;
  /** Placeholder → text of the cleaned text it replaced; never an original of the user's. */
  map: Record<string, string>;
  policyId: string;
  policyVersion: string;
  termsVersion: number;
  /** The model-specific rule pack that ran (`ProcessResult.rule_pack`). */
  rulePack: { id: string; version: string } | null;
  /**
   * Everything that can change the gate's verdict for the account, policy and target model, as one
   * opaque value (`ProcessResult.judging_version`, read by `judgingVersionOf`); null or absent
   * from a gate without it.
   */
  judgingVersion?: string | null;
}

/** The contract's form of a judging version (`JudgingVersionValue`). */
const JUDGING_VERSION = /^[A-Za-z0-9._:-]{1,128}$/;

/**
 * A result's `judging_version` as the clients read it: the value when it is a string of the
 * contract's form, else null (absent, null, another type, or not of the form). Never makes the
 * result invalid: a value the client can't use is a version it doesn't know, as from a gate
 * without the field. As aam-core's and Python's (hybrid.json `judging_version_cases`).
 */
export function judgingVersionOf(value: unknown): string | null {
  return typeof value === 'string' && JUDGING_VERSION.test(value) ? value : null;
}

/** Why the hosted gate gave no usable verdict: a signal name, never text. */
export const HOSTED_SIGNALS = [
  'hosted.timeout',
  'hosted.unreachable',
  'hosted.unauthorized',
  'hosted.paused',
  'hosted.rate_limited',
  'hosted.unavailable',
  'hosted.too_large',
  'hosted.refused',
  'hosted.invalid',
  'hosted.sync_forbidden',
  'hosted.sync_unavailable',
  // 402 `plan_required` (no plan and no trial), and a 403 the gate did not write.
  'hosted.no_plan',
  'hosted.blocked',
] as const;

export type HostedErrorSignal = (typeof HOSTED_SIGNALS)[number];

export function isHostedSignal(name: string): name is HostedErrorSignal {
  return (HOSTED_SIGNALS as readonly string[]).includes(name);
}

const OPEN_PASSES: ReadonlySet<string> = new Set<HostedErrorSignal>([
  'hosted.timeout',
  'hosted.unreachable',
  'hosted.unavailable',
  'hosted.rate_limited',
  'hosted.paused',
  'hosted.no_plan',
  'hosted.unauthorized',
  'hosted.sync_forbidden',
  'hosted.sync_unavailable',
]);

/**
 * Whether `failMode: 'open'` sends the local verdict after a failure with this signal: only one a
 * text can't cause (a gate that is out of reach or too slow, a rate limit, a plan, a key, terms that
 * aren't synced). After any other the text is refused, as under closed: the gate failed on it or
 * gave no answer that fits it, it is over the gate's limit, or something refused the request,
 * perhaps for the text in it. As aam-core's `HostedError::open_passes` (hybrid.json `open_cases`).
 */
export function openPasses(signal: string): boolean {
  return OPEN_PASSES.has(signal);
}

/** One item's answer: a verdict, or why there is none. */
export type HostedResult = { verdict: HostedVerdict } | { error: HostedErrorSignal };

/**
 * The hosted gate, as hybrid mode sees it. One result per item, in order; an answer of another
 * length, or a rejected promise, is an invalid answer for every item.
 */
export interface HostedGate {
  judge(items: readonly HostedItem[]): Promise<HostedResult[]>;
  /**
   * `judge`, and how many times the gate was asked again after a transient refusal
   * (`withRetries`), for the summaries. A gate without it never retries.
   */
  judgeCounted?(
    items: readonly HostedItem[],
  ): Promise<{ results: HostedResult[]; retries: number }>;
  /**
   * `GET /v1/judging-version` for judgment memory: one attempt, within `JUDGING_VERSION_TIMEOUT_MS`
   * (or the gate's own timeout when shorter), never retried; it throws when there is no answer. A
   * gate without it never has a remembered hosted judgment used before a verdict names its version.
   */
  fetchJudgingVersionOnce?(
    policyId: string,
    targetModel: string | null,
    etag: string | null,
  ): Promise<JudgingVersionFetch>;
}

/**
 * `GET /v1/judging-version`'s answer: the value and its `ETag`, or 304 (the ETag sent still holds).
 */
export type JudgingVersionFetch =
  { notModified: true } | { notModified: false; judgingVersion: string; etag: string | null };

/** How long judgment memory's judging-version fetch may take (aam-core's `JUDGING_VERSION_TIMEOUT`). */
export const JUDGING_VERSION_TIMEOUT_MS = 1_000;
/** How often judgment memory asks the gate for a pair's judging version again (with its ETag). */
export const JUDGING_VERSION_REFRESH_MS = 300_000;

const TRY_AGAIN =
  'The hosted service did not check it. Try again; with fail_mode: open it is sent after the check on this computer alone.';
const UPDATE =
  // The same text fails again, so no "try again".
  'The hosted service could not check it, and the same text ends the same way. Change it; if other texts fail too, update Archangel Michael.';

/**
 * The last line of the rejection reply when hosted judging failed, in place of "Edit the prompt
 * and try again." (the prompt is not at fault). Word for word as in every implementation
 * (hybrid.json `rejection_cases`); names settings and commands, never values.
 */
export const HOSTED_ADVICE: Readonly<Record<HostedErrorSignal, string>> = Object.freeze({
  'hosted.timeout': TRY_AGAIN,
  'hosted.unreachable': TRY_AGAIN,
  'hosted.unavailable': TRY_AGAIN,
  'hosted.rate_limited':
    // Only once the retries ran out (`withRetries`). From judging or from policy sync (a first sync
    // lost to 429): the signal can't tell which, so both families of limits.
    'The hosted service is busy (rate limited) and stayed busy while Archangel Michael tried again. Try again in a moment. If it keeps happening, its limits are too low for how many sessions you run (checks: GATE_PROCESS_MAX_STREAMS, GATE_PROCESS_RATE_<PLAN>; policy sync: GATE_SYNC_RATE_PER_MINUTE, GATE_SYNC_ACCOUNT_RATE_PER_MINUTE).',
  'hosted.unauthorized':
    'The hosted service refused the API key. Check the key in the variable that remote.api_key_env names (or, with quis, run `quis login`).',
  'hosted.paused':
    'The hosted service is paused for this account: it has no active plan, and its trial allowance is used up. Choose or renew a plan in the console, or unset remote.url to check on this computer only.',
  'hosted.no_plan':
    "This account has no plan and no active trial, so the hosted service checks nothing for it (a new account's trial starts once its email is verified). Choose a plan in the console, or unset remote.url to check on this computer only.",
  'hosted.blocked':
    "Something between this computer and the hosted service refused the request (an HTTP 403 that is not the service's own answer: a proxy, a firewall, or an IP allowlist). The API key was not refused. Check the network and remote.url.",
  'hosted.too_large':
    "The text is over the hosted service's limit. Send less at once, or unset remote.url to check on this computer only.",
  'hosted.refused': UPDATE,
  'hosted.invalid': UPDATE,
  'hosted.sync_forbidden':
    "The API key may not sync the account's custom terms. Create a key with policy sync allowed, or set remote.sync: false.",
  'hosted.sync_unavailable':
    "The account's custom terms are not synced yet, so nothing is sent. Try again; with fail_mode: open the hosted service checks with the terms in force.",
});

// --- Retries (decided 2026-11-14) -------------------------------------------------------------
//
// One owner runs many sessions against one gate, and when they all judge at once the account's
// limits refuse some of them (429 `rate_limited`). A moment's wait gets through, so a hosted call
// — each call of a judging request, each policy-sync read — asks again after a transient refusal
// before the fail-mode rule applies. As aam-core's (`with_retries`); hybrid.json's
// `hosted_retry`, `retry_after_cases` and `retry_cases` are the executable form.

/** The longest one wait, whatever `Retry-After` asks. */
export const RETRY_AFTER_CAP_MS = 2_000;
/** The first wait without `Retry-After`; it doubles each retry, up to the cap. */
export const RETRY_BACKOFF_MS = 200;
/** No wait ends later than this after the call began, whatever its deadline. */
export const RETRY_TOTAL_MS = 8_000;
/**
 * What a retry needs left before its deadline once its wait is over; and what any attempt needs
 * left to be sent at all (`attemptRoomMs`), so a stream also stops queuing this long before it.
 */
export const RETRY_ROOM_MS = 250;
/** The shortest wait `Retry-After` gets: a `0` never sends the retries at once. */
export const RETRY_AFTER_FLOOR_MS = 100;

/** What an attempt needs left to be sent: `RETRY_ROOM_MS`, or the whole budget when less. */
export function attemptRoomMs(deadlineMs: number): number {
  return Math.min(RETRY_ROOM_MS, deadlineMs);
}
/** The most retries of one call. */
export const MAX_RETRIES = 6;
/**
 * `/v1/process/stream` calls one process has in flight at once (the gate limits an account's
 * concurrent streams); the others queue within their deadlines. One-text `/v1/process` calls and
 * sync reads are not capped: the gate limits their rate, and a 429 is retried.
 */
export const MAX_CONCURRENT_STREAMS = 4;

/**
 * Whether a status is worth asking again: 429 (any rate limit) and 503 (the gate loading, or
 * busy). Never another 4xx — 401, 402 `hosted_paused`, 403, 413 and 422 need the user.
 */
export function transientStatus(code: number): boolean {
  return code === 429 || code === 503;
}

/** Whether a stream item's error code is worth asking again: `rate_limited`, `not_ready`. */
export function transientCode(code: string): boolean {
  return code === 'rate_limited' || code === 'not_ready';
}

/**
 * `Retry-After` as delay-seconds (ASCII digits, surrounding spaces and tabs ignored), in ms and
 * capped at `RETRY_AFTER_CAP_MS`; null, so the backoff applies, for anything else: absent, empty,
 * an HTTP-date, a fraction, a sign.
 */
export function retryAfterMs(value: string | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  const v = value.replace(/^[ \t]+|[ \t]+$/g, '');
  if (!/^[0-9]{1,6}$/.test(v)) return null;
  return Math.max(RETRY_AFTER_FLOOR_MS, Math.min(Number(v) * 1000, RETRY_AFTER_CAP_MS));
}

/**
 * The wait before retry number `retry` (0 for the first), or null when there is none: after
 * `MAX_RETRIES`, or when the wait and `RETRY_ROOM_MS` after it would pass the call's deadline or
 * `RETRY_TOTAL_MS` (both from the call's start). The wait is what `Retry-After` asks, else the
 * backoff (200 ms doubling), plus a jitter of up to a quarter of it (`jitter` thousandths of that
 * quarter, 0 to 999), never over `RETRY_AFTER_CAP_MS`.
 */
export function retryWait(
  retry: number,
  retryAfter: number | null,
  jitter: number,
  elapsedMs: number,
  deadlineMs: number,
): number | null {
  if (retry >= MAX_RETRIES) return null;
  const base = Math.min(
    retryAfter ?? Math.min(RETRY_BACKOFF_MS * 2 ** Math.min(retry, 16), RETRY_AFTER_CAP_MS),
    RETRY_AFTER_CAP_MS,
  );
  const j = Math.min(Math.max(Math.floor(jitter), 0), 999);
  const wait = Math.min(base + Math.floor((base * j) / 4000), RETRY_AFTER_CAP_MS);
  if (elapsedMs + wait + RETRY_ROOM_MS > Math.min(deadlineMs, RETRY_TOTAL_MS)) return null;
  return wait;
}

/** Why one item of an attempt has no answer, and whether to ask again. */
export interface Failed {
  error: HostedErrorSignal;
  transient: boolean;
}

/** One attempt of a hosted call: an answer for each item sent, in order, and a refusal's `Retry-After`. */
export interface Attempt<T> {
  answers: ({ ok: T } | { failed: Failed })[];
  retryAfter: number | null;
}

/** Time for `withRetries`: the real clock in a transport, a virtual one in the vectors. */
export interface RetryClock {
  /** Since the call began. */
  elapsedMs(): number;
  sleep(ms: number): Promise<void>;
  /** 0 to 999, random in a real call. */
  jitter(retry: number): number;
}

/** Most items in one hosted call: a longer request goes in several (`retryRequest`). */
export const BATCH_ITEMS = 64;
/**
 * Most UTF-8 bytes of prompts in one hosted call (a lone larger item goes alone): about 1.3 s of a
 * 0.78 MB/s uplink (it was 4 MiB until 2026-11-15).
 */
export const BATCH_BYTES = 1024 * 1024;
/** An attempt may take 1 s beyond `remote.timeout_ms` per this many bytes it uploads. */
export const ALLOWANCE_BYTES_PER_S = 256 * 1024;

/** The time an attempt may take beyond `remote.timeout_ms` for what it uploads, in ms. */
export function sizeAllowanceMs(uploaded: number): number {
  return Math.floor((uploaded * 1000) / ALLOWANCE_BYTES_PER_S);
}

/** One call of a request: how many items it carries and the bytes it uploads. */
export interface BatchSpec {
  items: number;
  bytes: number;
}

/** One hosted call of `items` items, with its retries: `retryRequest` of one batch. */
export async function withRetries<T>(
  items: number,
  deadlineMs: number,
  clock: RetryClock,
  attempt: (pending: readonly number[]) => Promise<Attempt<T>>,
): Promise<{ results: ({ ok: T } | { error: HostedErrorSignal })[]; retries: number }> {
  const { results, retries } = await retryRequest(
    [{ items, bytes: 0 }],
    deadlineMs,
    null,
    clock,
    (_, pending) => attempt(pending),
  );
  return { results: results[0], retries };
}

/**
 * One hosted request of several calls, its batches, sent in order. Each batch has its own deadline
 * (since 2026-11-15): `timeoutMs` from its first attempt plus `sizeAllowanceMs` of what it
 * uploads, never past `outerMs` (from the request's start; null: none). `RETRY_ROOM_MS` and the
 * `RETRY_TOTAL_MS` window are the batch's, from its first attempt; `MAX_RETRIES` is the request's.
 *
 * Each attempt is sent its batch, the indexes of the batch's items still pending — every item at
 * first, then those whose answer was transient — and the batch's deadline (ms from the request's
 * start), and answers each in that order; the transport cuts an attempt at the deadline
 * (`hosted.timeout`). No attempt is sent with less than the room left (`RETRY_ROOM_MS`, or the
 * call's own budget or `outerMs` when less), nor with nothing left: its items are a timeout. An
 * item cut by the deadline after a transient answer keeps that answer (a busy gate reads as busy).
 * When a batch ends with its retries or its time run out (a transient answer, or a timeout,
 * stands), no later batch is sent: their items take that answer, so closed refuses at once and
 * open sends their local verdicts.
 */
export async function retryRequest<T>(
  batches: readonly BatchSpec[],
  timeoutMs: number,
  outerMs: number | null,
  clock: RetryClock,
  attempt: (batch: number, pending: readonly number[], deadline: number) => Promise<Attempt<T>>,
): Promise<{ results: ({ ok: T } | { error: HostedErrorSignal })[][]; retries: number }> {
  const out: ({ ok: T } | { error: HostedErrorSignal })[][] = [];
  let retry = 0;
  let stopped: HostedErrorSignal | null = null;
  for (const [b, spec] of batches.entries()) {
    if (stopped !== null) {
      const error = stopped;
      out.push(Array.from({ length: spec.items }, () => ({ error })));
      continue;
    }
    const start = clock.elapsedMs();
    const own = timeoutMs + sizeAllowanceMs(spec.bytes);
    const deadline = outerMs === null ? start + own : Math.min(start + own, outerMs);
    const budget = deadline - start;
    const room = Math.min(RETRY_ROOM_MS, own, outerMs ?? own);
    const results: ({ ok: T } | { error: HostedErrorSignal })[] = Array.from(
      { length: spec.items },
      () => ({ error: 'hosted.invalid' as const }),
    );
    const lastTransient: (HostedErrorSignal | null)[] = Array.from(
      { length: spec.items },
      () => null,
    );
    let pending = Array.from({ length: spec.items }, (_, i) => i);
    while (pending.length > 0) {
      const left = deadline - clock.elapsedMs();
      if (left <= 0 || left < room) {
        // Too late to be answered: never sent.
        for (const i of pending) results[i] = { error: lastTransient[i] ?? 'hosted.timeout' };
        stopped = lastTransient[pending[0]] ?? 'hosted.timeout';
        break;
      }
      const answered = await attempt(b, pending, deadline);
      const again: number[] = [];
      let timedOut: HostedErrorSignal | null = null;
      pending.forEach((i, k) => {
        // An attempt that answers fewer items than it was sent leaves them unjudged: never an allow.
        const a = answered.answers[k] ?? { failed: { error: 'hosted.invalid', transient: false } };
        if ('ok' in a) {
          results[i] = { ok: a.ok };
          return;
        }
        let error = a.failed.error;
        if (error === 'hosted.timeout') {
          error = lastTransient[i] ?? error;
          timedOut ??= error;
        }
        results[i] = { error };
        if (a.failed.transient) {
          again.push(i);
          lastTransient[i] = error;
        }
      });
      if (again.length === 0) {
        stopped = timedOut;
        break;
      }
      const wait = retryWait(
        retry,
        answered.retryAfter,
        clock.jitter(retry),
        clock.elapsedMs() - start,
        budget,
      );
      if (wait === null) {
        stopped = lastTransient[again[0]];
        break;
      }
      await clock.sleep(wait);
      retry += 1;
      pending = again;
    }
    out.push(results);
  }
  return { results: out, retries: retry };
}

/**
 * The most characters one hosted item carries. Longer cleaned texts are split (`chunks`) and
 * each piece judged on its own: the gate refuses prompts over its limit (100,000 by default).
 */
export const HOSTED_CHUNK_CHARS = 50_000;

/** Rust's `char::is_whitespace` (Unicode White_Space): not JavaScript's `\s`, which differs. */
const WHITE_SPACE = /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$/;
const isWhiteSpace = (c: string) => WHITE_SPACE.test(c);
const TRIM =
  /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g;

const MODEL_ID = /^[a-z0-9._:@/-]{1,128}$/;

/**
 * `target_model` for the hosted gate (`/v1/process`, e.g. `anthropic/claude-opus-5-5`): the
 * request's model, trimmed and ASCII-lower-cased, prefixed with the provider (`anthropic`,
 * `openai`, …) unless it already names one (`vendor/model`). Null — no target model, so the gate
 * uses its general pack — for anything that does not read as a model id: empty, longer than 128
 * bytes, or with a character outside `[a-z0-9._:@/-]`; and for a bare model when no provider is
 * known (`provider` empty): a provider is never guessed from a model's name. Nothing else of the
 * model field is sent.
 */
export function targetModel(provider: string, model: string): string | null {
  const m = model.replace(TRIM, '').replace(/[A-Z]+/g, (s) => s.toLowerCase());
  if (!MODEL_ID.test(m) || m.startsWith('/') || m.endsWith('/')) return null;
  // A bare model with no provider known: never guessed.
  if (!m.includes('/') && provider === '') return null;
  const qualified = m.includes('/') ? m : `${provider}/${m}`;
  return MODEL_ID.test(qualified) ? qualified : null;
}

const placeholderChar = (c: string) => /^[A-Z0-9_]$/.test(c);

/**
 * Split cleaned text into pieces of at most `max` characters (scalar values), each ending after
 * the last newline in its window, else after the last whitespace, else at the last boundary (the
 * window's end included) next to a character that cannot be inside a placeholder — so a local
 * placeholder is never cut in two; a window of nothing but `[A-Z0-9_]` is cut at its end.
 * Concatenated, the pieces are the text.
 */
export function chunks(text: string, max: number): string[] {
  max = Math.max(max, 1);
  if (text.length <= max) return [text]; // at most `text.length` scalar values
  const cps = Array.from(text);
  const out: string[] = [];
  let start = 0;
  while (cps.length - start > max) {
    const window = cps.slice(start, start + max);
    let cut = window.lastIndexOf('\n') + 1;
    if (cut === 0) {
      for (let i = window.length - 1; i >= 0; i--) {
        if (isWhiteSpace(window[i])) {
          cut = i + 1;
          break;
        }
      }
    }
    if (cut === 0) {
      // The last boundary, the window's end included, between two characters of which at least
      // one cannot be in a placeholder.
      for (let i = max; i >= 1; i--) {
        if (!(placeholderChar(cps[start + i - 1]) && placeholderChar(cps[start + i]))) {
          cut = i;
          break;
        }
      }
    }
    if (cut === 0) cut = max;
    out.push(cps.slice(start, start + cut).join(''));
    start += cut;
  }
  if (start < cps.length || out.length === 0) out.push(cps.slice(start).join(''));
  return out;
}

const utf8Length = (s: string) => new TextEncoder().encode(s).length;

/** The characters on each side of a piece boundary in its probe (`boundaryProbes`). */
export const HOSTED_PROBE_CHARS = 2_000;

/** The text around one piece boundary (`boundaryProbes`), and the boundary: a UTF-8 byte offset. */
export interface Probe {
  text: string;
  cut: number;
}

/**
 * For each boundary between two pieces of `text` (`chunks` with `max`), the text around it: up to
 * `overlap` characters (scalar values) on each side. Each probe goes to the hosted gate with the
 * pieces, so a phrase a cut splits is still judged whole; it counts only for a flagged span
 * across its cut (`merge`).
 */
export function boundaryProbes(text: string, max: number, overlap: number): Probe[] {
  const pieces = chunks(text, max);
  if (pieces.length < 2) return [];
  const cps = Array.from(text);
  const out: Probe[] = [];
  let at = 0;
  for (const piece of pieces.slice(0, -1)) {
    at += Array.from(piece).length;
    const before = cps.slice(Math.max(0, at - overlap), at).join('');
    out.push({ text: before + cps.slice(at, at + overlap).join(''), cut: utf8Length(before) });
  }
  return out;
}

/** One locally cleaned text for `remoteJudge`: what leaves the machine and the role's policy id. */
export interface RemoteWork {
  text: string;
  policyId: string;
}

/** A piece of a cleaned text with the hosted verdict on it. */
export interface JudgedPiece {
  text: string;
  verdict: HostedVerdict;
}

/** A boundary probe with the hosted verdict on it. */
export interface JudgedProbe extends JudgedPiece {
  cut: number;
}

/**
 * Each text's pieces and boundary probes, each with the hosted verdict on it. Where the gate gave
 * no verdict on a part, that part is missing and `error` says why (`decidingFailure`): `mergeParts`
 * makes one judgment of it.
 */
export type RemoteJudged =
  | { pieces: JudgedPiece[]; probes: JudgedProbe[] }
  | {
      error: HostedErrorSignal;
      pieces: JudgedPiece[];
      probes: JudgedProbe[];
      /** The pieces without a verdict, each with its place among all of them. */
      missing: { at: number; text: string }[];
    };

/** A text without a verdict on all of it (`mergeParts`). */
export interface PartlyJudged {
  error: HostedErrorSignal;
  /**
   * What `fail_mode: open` sends it by: the local judgment with what the gate asked for in the parts
   * it did answer. Absent where open refuses it too. Never kept: the text is asked about again.
   */
  open?: LocalJudgment;
}

/**
 * Which of a text's failures stands for it: the first that `fail_mode: open` refuses
 * (`openPasses`), else the first. So a rate limit on one part never hides that the gate failed on
 * another.
 */
export function decidingFailure(
  failures: readonly HostedErrorSignal[],
): HostedErrorSignal | undefined {
  return failures.find((e) => !openPasses(e)) ?? failures[0];
}

function isResult(r: unknown): r is HostedResult {
  if (r === null || typeof r !== 'object') return false;
  if ('verdict' in r) return r.verdict !== null && typeof r.verdict === 'object';
  return 'error' in r && typeof r.error === 'string' && isHostedSignal(r.error);
}

/**
 * Step `remote_judge`: the hosted gate's verdicts on locally cleaned texts. Each text goes in
 * pieces of at most `HOSTED_CHUNK_CHARS` characters, followed by a probe around each cut
 * (`boundaryProbes`, `HOSTED_PROBE_CHARS` each side); every piece and probe of every text in one
 * call, with its policy id and `targetModel` — nothing else. A gate that throws, or answers with
 * another number of results, is `hosted.invalid` for every text.
 */
export async function remoteJudge(
  gate: HostedGate,
  work: readonly RemoteWork[],
  target: string | null,
): Promise<RemoteJudged[]> {
  return (await remoteJudgeCounted(gate, work, target)).judged;
}

/** `remoteJudge`, and the retries the call made (`HostedGate.judgeCounted`). */
export async function remoteJudgeCounted(
  gate: HostedGate,
  work: readonly RemoteWork[],
  target: string | null,
): Promise<{ judged: RemoteJudged[]; retries: number }> {
  const pieces = work.map((w) => chunks(w.text, HOSTED_CHUNK_CHARS));
  const probes = work.map((w) => boundaryProbes(w.text, HOSTED_CHUNK_CHARS, HOSTED_PROBE_CHARS));
  const items: HostedItem[] = work.flatMap((w, i) =>
    [...pieces[i], ...probes[i].map((p) => p.text)].map((prompt) => ({
      prompt,
      policyId: w.policyId,
      targetModel: target,
    })),
  );
  let answers: unknown;
  let retries = 0;
  try {
    if (gate.judgeCounted) {
      const counted = await gate.judgeCounted(items);
      answers = counted.results;
      retries = Number.isSafeInteger(counted.retries) && counted.retries > 0 ? counted.retries : 0;
    } else answers = await gate.judge(items);
  } catch {
    answers = undefined;
  }
  if (!Array.isArray(answers) || answers.length !== items.length || !answers.every(isResult))
    return {
      judged: work.map(() => ({ error: 'hosted.invalid', pieces: [], probes: [], missing: [] })),
      retries,
    };
  const results = answers;
  let next = 0;
  const judged = pieces.map((parts, i): RemoteJudged => {
    const failures: HostedErrorSignal[] = [];
    const take = <P extends { text: string }>(
      texts: P[],
      missing: { at: number; text: string }[] = [],
    ) => {
      const judged: (P & { verdict: HostedVerdict })[] = [];
      for (const [at, part] of texts.entries()) {
        const r = results[next++];
        if ('error' in r) {
          failures.push(r.error);
          missing.push({ at, text: part.text });
        } else judged.push({ ...part, verdict: r.verdict });
      }
      return judged;
    };
    const missing: { at: number; text: string }[] = [];
    const judgedPieces: JudgedPiece[] = take(
      parts.map((text) => ({ text })),
      missing,
    );
    const judgedProbes: JudgedProbe[] = take(probes[i]);
    const error = decidingFailure(failures);
    const answered = { pieces: judgedPieces, probes: judgedProbes };
    return error === undefined ? answered : { error, ...answered, missing };
  });
  return { judged, retries };
}

/** The local judgment, as the merge sees it (radioactive: `map` holds originals). */
export interface LocalJudgment {
  action: Action;
  signals: string[];
  /** The text to send (empty on reject). */
  output: string;
  /** Placeholder → original, per request. */
  map: Record<string, string>;
  /** Placeholder → its members' categories beyond its own (§4.5), where there are any. */
  members?: Members;
  /** The placeholders that stand for own words (`ownWords`): counted as such, whatever their category. */
  ownWords?: readonly string[];
}

/** The severity ordering: reject > redact ≥ obfuscate > censor > allow. */
const RANK: Readonly<Record<Action, number>> = {
  allow: 0,
  censor: 1,
  obfuscate: 2,
  redact: 3,
  reject: 4,
};

export function mostSevere(a: Action, b: Action): Action {
  return RANK[a] >= RANK[b] ? a : b;
}

/**
 * Step `merge_verdicts`: the stricter verdict wins. A hosted reject of any piece rejects (reject
 * is the most severe action); otherwise the action is the most severe of the local one and every
 * hosted one. Signals accumulate: the local ones, then each hosted one not already there.
 */
export function mergeVerdicts(
  local: LocalJudgment,
  hosted: readonly HostedVerdict[],
): { action: Action; signals: string[] } {
  const signals = [...local.signals];
  for (const v of hosted)
    for (const s of v.signals) if (!signals.includes(s.name)) signals.push(s.name);
  const action = hosted.reduce<Action>((a, v) => mostSevere(a, v.action), local.action);
  return { action, signals };
}

/** A placeholder name as aam-core reads one (`CATEGORY_N`, N a u64). */
function placeholderShaped(key: string): boolean {
  return isPlaceholder(key) && BigInt(placeholderParts(key).n) <= MAX_KEY_NUMBER;
}

/** The words of `text` (`eachWord`): a placeholder is a token of the text only where it is one of them. */
function words(text: string): Set<string> {
  const out = new Set<string>();
  eachWord(text, (_, w) => out.add(w));
  return out;
}

/** `text` with every placeholder of `map` replaced by its value: the scan's result for placeholder keys. */
function replaceTokens(text: string, map: ReadonlyMap<string, string>): string {
  if (map.size === 0) return text;
  const parts: string[] = [];
  let at = 0;
  eachWordAmong(
    text,
    (word) => map.has(word),
    (start, word) => {
      parts.push(text.slice(at, start), map.get(word)!);
      at = start + word.length;
    },
  );
  parts.push(text.slice(at));
  return parts.join('');
}

/**
 * The code points of `text` with each placeholder of `folded`, then of `fresh`, replaced (what
 * `replaceTokens` twice gives), counted in one pass without building it.
 */
function expandedCodePoints(
  text: string,
  folded: ReadonlyMap<string, string>,
  fresh: ReadonlyMap<string, string>,
): number {
  // Each key → the code points it expands to.
  const expands = new Map<string, number>();
  for (const [key, original] of fresh) expands.set(key, codePoints(original));
  for (const [key, localKey] of folded)
    expands.set(key, codePoints(fresh.get(localKey) ?? localKey));
  let n = codePoints(text);
  if (expands.size > 0)
    eachWordAmong(
      text,
      (word) => expands.has(word),
      (_, word) => {
        // The key's code points, ASCII.
        n += expands.get(word)! - word.length;
      },
    );
  return n;
}

/**
 * Whether every one of `strings` is text of `text`, exactly as `includes` answers for each, in
 * time linear in `text` and the strings: one Aho–Corasick pass of `text`'s UTF-16 units over a trie
 * of theirs. The originals check asks it once a piece, so many short originals cost their own
 * length each, never a search of the piece each (V8 reads every place a short needle's first unit
 * stands as a false start).
 */
export function allTextOf(text: string, strings: readonly string[]): boolean {
  // The trie: each node's children by unit, and the node each string ends at.
  const children: Map<number, number>[] = [new Map<number, number>()];
  const ends: number[] = [];
  for (const s of strings) {
    let node = 0;
    for (let i = 0; i < s.length; i++) {
      const unit = s.charCodeAt(i);
      let child = children[node].get(unit);
      if (child === undefined) {
        child = children.length;
        children.push(new Map<number, number>());
        children[node].set(unit, child);
      }
      node = child;
    }
    ends.push(node);
  }
  // Each node's failure link (its longest proper suffix in the trie), in breadth-first order.
  const fail = new Int32Array(children.length);
  const order = [0];
  for (let k = 0; k < order.length; k++) {
    const node = order[k];
    for (const [unit, child] of children[node]) {
      if (node !== 0) {
        let f = fail[node];
        while (f !== 0 && !children[f].has(unit)) f = fail[f];
        fail[child] = children[f].get(unit) ?? 0;
      }
      order.push(child);
    }
  }
  // The nodes `text` reaches, then every suffix of one: exactly the strings that stand in it.
  const reached = new Uint8Array(children.length);
  reached[0] = 1;
  let node = 0;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    while (node !== 0 && !children[node].has(unit)) node = fail[node];
    node = children[node].get(unit) ?? 0;
    reached[node] = 1;
  }
  for (let k = order.length - 1; k > 0; k--)
    if (reached[order[k]] === 1) reached[fail[order[k]]] = 1;
  return ends.every((end) => reached[end] === 1);
}

/** How often each of `keys` (placeholders) is a token of `text`. */
function counts(text: string, keys: ReadonlySet<string>): Map<string, number> {
  const n = new Map<string, number>();
  eachWordAmong(
    text,
    (word) => keys.has(word),
    (_, key) => n.set(key, (n.get(key) ?? 0) + 1),
  );
  return n;
}

const INVISIBLES = new RegExp(`(?:${REMOVED_BEFORE_MATCHING.source})+`, 'gu');

/**
 * `spans`, and the invisible characters right beside each (non-empty) one: gate-core takes them along
 * with what it cuts, also one that a cleaned text keeps (an emoji's selector), and names the span
 * without them. One look at each run of them: what stands in it before its last span's start, and
 * behind its first span's end.
 */
function withInvisibles(
  piece: string,
  spans: readonly [number, number][],
): readonly [number, number][] {
  const filled = spans.filter(([a, b]) => a < b);
  const starts = filled.map(([a]) => a).sort((x, y) => x - y);
  const ends = filled.map(([, b]) => b).sort((x, y) => x - y);
  const all = [...spans];
  let [s, e] = [0, 0]; // the first start behind the run at hand, and the first end not before it
  for (const run of filled.length > 0 ? piece.matchAll(INVISIBLES) : []) {
    const [x, y] = [run.index, run.index + run[0].length];
    while (s < starts.length && starts[s] <= y) s++;
    while (e < ends.length && ends[e] < x) e++;
    if (s > 0 && starts[s - 1] > x) all.push([x, starts[s - 1]]);
    if (e < ends.length && ends[e] < y) all.push([ends[e], y]);
  }
  return all;
}

/** The union of the non-empty spans: sorted, disjoint, touching ones joined. */
function merged(spans: readonly [number, number][]): [number, number][] {
  const sorted = spans.filter(([a, b]) => a < b).sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const out: [number, number][] = [];
  for (const [a, b] of sorted) {
    const last = out.at(-1);
    if (last !== undefined && a <= last[1]) last[1] = Math.max(last[1], b);
    else out.push([a, b]);
  }
  return out;
}

/** The largest key number aam-core reads (u64). */
const MAX_KEY_NUMBER = 0xffff_ffff_ffff_ffffn;

/** gate-core's censor marker: what a censored span becomes. */
export const CENSOR_MARKER = '[REDACTED]';
/** gate-core's placeholder category for a non-sensitive span obfuscated. */
const FLAGGED = 'FLAGGED';
/**
 * Most signals one hosted verdict may carry (or one per UTF-8 byte of the text it judged, if that
 * is more: gate-core reports every name in a document of them)…
 */
export const MAX_HOSTED_SIGNALS = 256;
/** …of at most this many distinct names… */
export const MAX_HOSTED_SIGNAL_NAMES = 256;
/** …each at most this many bytes (`<category>.ward.<slug>` with a 64-byte slug fits). */
export const MAX_HOSTED_SIGNAL_BYTES = 128;
/**
 * The censoring check's work bound (`apply`): steps per character of the piece, counted twice (its
 * parts, and the output that copies them), plus one. Honest gate-core answers take under one; an
 * answer that needs more is invalid.
 */
export const ALIGNMENT_WORK = 8;
/** gate-core's signal categories: the first part of every signal name. */
export const SIGNAL_CATEGORIES = [
  'pattern',
  'structural',
  'statistical',
  'classifier',
  'sensitive',
] as const;
const SIGNAL_NAME = new RegExp(`^(${SIGNAL_CATEGORIES.join('|')})(\\.[a-z0-9_]+){1,7}$`);

/**
 * Whether a hosted signal name may be used: one of `SIGNAL_CATEGORIES` then one to seven
 * `.[a-z0-9_]+` parts, at most `MAX_HOSTED_SIGNAL_BYTES` bytes (ASCII), so never one of ours
 * (`hosted.*`). A hosted answer can so put no free text in a rejection reply, a log or a counter.
 */
export function hostedSignalOk(name: string): boolean {
  return name.length <= MAX_HOSTED_SIGNAL_BYTES && SIGNAL_NAME.test(name);
}

/**
 * The string index of a UTF-8 byte offset into `text`, or null (out of range, inside a character):
 * a lookup built once per text, so each span costs a bisection, not a walk of the text.
 */
export function byteIndexer(text: string): (offset: number) => number | null {
  const valid = (offset: number) => Number.isInteger(offset) && offset >= 0;
  // ASCII: a byte is a character.
  if (utf8Length(text) === text.length) return (o) => (valid(o) && o <= text.length ? o : null);
  // The UTF-8 offset of each character's start (and of the end), and its string index.
  const bytes = [0];
  const index = [0];
  for (let i = 0; i < text.length;) {
    const cp = text.codePointAt(i) as number;
    i += cp > 0xffff ? 2 : 1;
    bytes.push(bytes[bytes.length - 1] + (cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4));
    index.push(i);
  }
  return (o) => {
    if (!valid(o)) return null;
    let lo = 0;
    let hi = bytes.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (bytes[mid] < o) lo = mid + 1;
      else hi = mid;
    }
    return lo < bytes.length && bytes[lo] === o ? index[lo] : null;
  };
}

/**
 * A hosted verdict's checks before any of it is used: at most `MAX_HOSTED_SIGNALS` signals (or one
 * per byte of `text`) of at most `MAX_HOSTED_SIGNAL_NAMES` names, each name `hostedSignalOk`, each
 * span (UTF-8 bytes) inside `text` on character boundaries. Returns the spans as string indices, or
 * null.
 */
function checkedSpans(text: string, verdict: HostedVerdict): [number, number][] | null {
  if (
    !Array.isArray(verdict.signals) ||
    verdict.signals.length > Math.max(MAX_HOSTED_SIGNALS, utf8Length(text))
  )
    return null;
  const names = new Set<unknown>(verdict.signals.map((s) => s?.name));
  if (names.size > MAX_HOSTED_SIGNAL_NAMES) return null;
  for (const n of names) if (typeof n !== 'string' || !hostedSignalOk(n)) return null;
  const spans: [number, number][] = [];
  const byteIndex = byteIndexer(text);
  for (const s of verdict.signals) {
    if (s.span === null || s.span === undefined) continue;
    if (!Array.isArray(s.span) || s.span.length !== 2) return null;
    const a = byteIndex(s.span[0]);
    const b = byteIndex(s.span[1]);
    if (a === null || b === null || a > b) return null;
    spans.push([a, b]);
  }
  return spans;
}

/** The code points (Unicode scalar values, as Rust and Python count characters) of `text`. */
function codePoints(text: string): number {
  let n = text.length;
  for (let i = 1; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xdc00 && c <= 0xdfff) {
      const before = text.charCodeAt(i - 1);
      if (before >= 0xd800 && before <= 0xdbff) {
        n--;
        i++;
      }
    }
  }
  return n;
}

/** How many leading code points of `other` (`otherChars` of them) stand at `text[at..]`. */
function common(text: string, at: number, other: string, otherChars: number): number {
  if (text.startsWith(other, at)) return otherChars;
  let n = 0;
  for (let i = at, j = 0; i < text.length && j < other.length; n++) {
    const c = text.codePointAt(i) as number;
    if (c !== other.codePointAt(j)) break;
    const width = c > 0xffff ? 2 : 1;
    i += width;
    j += width;
  }
  return n;
}

/** A trie node's child key: the node and the next code point. */
const childKey = (node: number, codePoint: number) => node * 0x110000 + codePoint;

/**
 * The texts of a run's parts, looked up code point by code point: each node's children, and at the
 * node where texts end, the parts with that text in order — others, then local placeholders.
 */
function runTexts(
  parts: readonly { text: string; whole: boolean }[],
  first: number,
  last: number,
): { children: Map<number, number>; ends: Map<number, [number[], number[]]> } {
  const children = new Map<number, number>();
  const ends = new Map<number, [number[], number[]]>();
  for (let k = first; k < last; k++) {
    let node = 0;
    for (const c of parts[k].text) {
      const key = childKey(node, c.codePointAt(0) as number);
      let next = children.get(key);
      if (next === undefined) {
        next = children.size + 1;
        children.set(key, next);
      }
      node = next;
    }
    let found = ends.get(node);
    if (found === undefined) {
      found = [[], []];
      ends.set(node, found);
    }
    found[parts[k].whole ? 1 : 0].push(k);
  }
  return { children, ends };
}

/** The first index of the sorted `ks` holding `g` or more. */
function firstFrom(ks: readonly number[], g: number): number {
  let lo = 0;
  let hi = ks.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (ks[mid] < g) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/**
 * Whether `output` is `piece` censored within `spans`: with each new hosted placeholder
 * (`newMap`) replaced by its original, the output must align with the piece cut at every span's
 * ends and at the ends of each local placeholder of the piece (`locals`, sorted), each part copied
 * or — inside a span or an invisible right beside one (`withInvisibles`) — dropped or replaced by
 * `CENSOR_MARKER`. So nothing is inserted or
 * rewritten, a new placeholder stands where its original is, and the output is no longer than the
 * piece plus its markers.
 *
 * A local placeholder of the output (a token that is one of `localKeys`) is a whole copy of the
 * same one of the piece, in place: a part that is a local placeholder is copied only as a whole
 * token of the output, and no other part overlaps one (nor can a marker: its only word run,
 * `REDACTED`, is no placeholder). So a deletion can't join one to the next word (`EMAIL_1 2` →
 * `EMAIL_12`), form one (`MY_ SECRET_1` → `MY_SECRET_1`) or move one, through a fold or not.
 *
 * A part lies between two consecutive cuts, so no span end is inside it: it is covered by a span
 * exactly when it is inside the union of the spans, merged once and walked with the cuts.
 *
 * The search is `conformance/aam/reference.py`'s `censoring`, step for step. The gaps between
 * parts are numbered 0..m, and a run is the gaps joined by covered parts: any of them may be
 * dropped, so an output position reached at one gap of a run is reached at every later gap of it,
 * and is opened once per run, at the first gap that reaches it. An opened position goes on to the
 * marker, to a copy of any later part of its run that stands there (the run's texts, looked up code
 * point by code point), and to a copy of the uncovered part after the run. A position whose rest of
 * the output can't fit the parts after its gap is not opened. The work — 1 per opened position,
 * plus the code points it reads of the run's texts and of the part after the run — is bounded by
 * `ALIGNMENT_WORK` × (2 × the piece's code points + 1), whatever the output's length; past it the
 * answer is invalid.
 */
function censoring(
  piece: string,
  output: string,
  newMap: ReadonlyMap<string, string>,
  named: readonly [number, number][],
  locals: readonly [number, number][],
  localKeys: ReadonlySet<string>,
): boolean {
  const spans = withInvisibles(piece, named);
  const expanded = replaceTokens(output, newMap);
  const tokens = localRuns(expanded, localKeys);
  // The first local placeholder of the output that ends after `a`.
  const after = (a: number) => {
    let lo = 0;
    let hi = tokens.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (tokens[mid][1] <= a) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  };
  // Whether a part copied at `a..b` fits: a local placeholder part as exactly that token of the
  // output, any other part over none.
  const fits = (a: number, b: number, whole: boolean) => {
    const k = after(a);
    if (whole) return k < tokens.length && tokens[k][0] === a && tokens[k][1] === b;
    return k === tokens.length || tokens[k][0] >= b;
  };
  const cuts = [...new Set([0, piece.length, ...spans.flat(), ...locals.flat()])].sort(
    (x, y) => x - y,
  );
  const union = merged(spans);
  let interval = 0;
  let local = 0;
  const parts: { text: string; covered: boolean; whole: boolean; chars: number }[] = [];
  for (let k = 0; k + 1 < cuts.length; k++) {
    const [lo, hi] = [cuts[k], cuts[k + 1]];
    while (interval < union.length && union[interval][1] <= lo) interval++;
    const covered = interval < union.length && union[interval][0] <= lo && hi <= union[interval][1];
    while (local < locals.length && locals[local][1] <= lo) local++;
    const whole = local < locals.length && locals[local][0] === lo && locals[local][1] === hi;
    const text = piece.slice(lo, hi);
    parts.push({ text, covered, whole, chars: codePoints(text) });
  }
  const m = parts.length;
  // The last and first gap of each gap's run.
  const last = Array.from({ length: m + 1 }, (_, g) => g);
  for (let g = m - 1; g >= 0; g--) if (parts[g].covered) last[g] = last[g + 1];
  const first = Array.from({ length: m + 1 }, (_, g) => g);
  for (let g = 1; g <= m; g++) if (parts[g - 1].covered) first[g] = first[g - 1];
  // The longest and shortest images of the parts after each gap, in code points.
  const longest = new Array<number>(m + 1).fill(0);
  const shortest = new Array<number>(m + 1).fill(0);
  for (let g = m - 1; g >= 0; g--) {
    const { covered, chars } = parts[g];
    longest[g] = longest[g + 1] + (covered ? Math.max(chars, CENSOR_MARKER.length) : chars);
    shortest[g] = shortest[g + 1] + (covered ? 0 : chars);
  }
  const n = codePoints(expanded);
  const budget = ALIGNMENT_WORK * (2 * codePoints(piece) + 1);
  let work = 0;
  // The output positions arriving at each gap: [string offset, code point offset].
  const arrivals: [number, number][][] = Array.from({ length: m + 1 }, () => []);
  arrivals[0].push([0, 0]);
  // The run's last gap → the output positions opened in it.
  const opened = new Map<number, Set<number>>();
  const runs = new Map<number, ReturnType<typeof runTexts>>();
  for (let g = 0; g <= m; g++) {
    const b = last[g];
    let seen = opened.get(b);
    if (seen === undefined) {
      seen = new Set();
      opened.set(b, seen);
    }
    for (const [x, cx] of arrivals[g]) {
      const rest = n - cx;
      if (seen.has(x) || rest > longest[g] || rest < shortest[g]) continue;
      seen.add(x);
      work++;
      if (g < b) {
        if (expanded.startsWith(CENSOR_MARKER, x))
          arrivals[g + 1].push([x + CENSOR_MARKER.length, cx + CENSOR_MARKER.length]);
        if (b - first[g] === 1) {
          // A run of one part: its text.
          const { text, whole, chars } = parts[g];
          const d = common(expanded, x, text, chars);
          if (d === chars && fits(x, x + text.length, whole))
            arrivals[g + 1].push([x + text.length, cx + d]);
          work += d;
        } else {
          let run = runs.get(b);
          if (run === undefined) {
            run = runTexts(parts, first[g], b);
            runs.set(b, run);
          }
          let node = 0;
          let d = 0;
          let y = x;
          while (y < expanded.length) {
            const c = expanded.codePointAt(y) as number;
            const next = run.children.get(childKey(node, c));
            if (next === undefined) break;
            node = next;
            d++;
            y += c > 0xffff ? 2 : 1;
            const found = run.ends.get(node);
            if (found === undefined) continue;
            for (const [whole, ks] of [
              [false, found[0]],
              [true, found[1]],
            ] as const) {
              if (ks.length === 0 || !fits(x, y, whole)) continue;
              const k = firstFrom(ks, g);
              if (k < ks.length) arrivals[ks[k] + 1].push([y, cx + d]);
            }
          }
          work += d;
        }
      }
      if (b < m) {
        const { text, whole, chars } = parts[b];
        const d = common(expanded, x, text, chars);
        work += d;
        if (d === chars && fits(x, x + text.length, whole))
          arrivals[b + 1].push([x + text.length, cx + d]);
      }
      if (work > budget) return false;
    }
    arrivals[g] = [];
  }
  return opened.get(m)?.has(expanded.length) ?? false;
}

/** Where the local placeholders (`localKeys`) are tokens of `text`: their string ranges, in order. */
function localRuns(text: string, localKeys: ReadonlySet<string>): [number, number][] {
  const runs: [number, number][] = [];
  if (localKeys.size > 0)
    eachWordAmong(
      text,
      (w) => localKeys.has(w),
      (at, w) => runs.push([at, at + w.length]),
    );
  return runs;
}

/**
 * Step `apply`: the hosted spans over the cleaned text, checked so that nothing the gate says can
 * undo local work. The pieces, in order, must be `local.output`; each needs an output, which under
 * an allow is its piece with an empty map. A hosted placeholder must be placeholder-shaped, stand
 * in its output, not be a token of its piece (gate-core skips numbers in use) and stand for a
 * non-empty piece of the text it was sent. One that stands for exactly a local placeholder
 * (gate-core judging it again) is folded back: the local key returns to the output and the entry
 * is dropped, so the category stays local; no new key may be a local key another folds back to.
 * One whose original holds a local placeholder and more is invalid: it would carry the user's
 * value under another category, past `restore.categories` and taint. Each output must be its
 * piece censored within the verdict's spans (`censoring`), each
 * local placeholder in it a whole, in-place copy of the same one of its piece, and no span may
 * start or end strictly inside a local placeholder of its piece (a cut `SECRET_12` could become
 * `SECRET_1`). An output whose placeholders would expand past a `CENSOR_MARKER` for each code
 * point of its piece, longer than any censoring of it, is refused before anything is expanded. The
 * new placeholders are then renumbered: each past the local keys, the
 * earlier pieces' keys and every token of the text sent, in order of first appearance, at most
 * 2^64 − 1, and the same original keeps one key (gate-core numbers each piece on its own). A local
 * placeholder may appear in the result no more often than in the text sent. Anything else is
 * `hosted.invalid`. Not for a rejected verdict (nothing is sent).
 *
 * Every step is linear in the text (or `S log S` in the spans): the local keys are placeholders
 * (the engine's), so every scan for a placeholder is a lookup per run of word characters, the next
 * number of each category is kept, not recomputed, and the originals are found in one pass over
 * their piece (`allTextOf`).
 */
export function apply(
  local: LocalJudgment,
  judged: readonly JudgedPiece[],
):
  | { output: string; map: Record<string, string>; members: Members; ownWords: string[] }
  | 'hosted.invalid' {
  const sent = judged.map((p) => p.text).join('');
  const localKeyList = Object.keys(local.map);
  if (sent !== local.output || judged.length === 0 || !localKeyList.every(placeholderShaped))
    return 'hosted.invalid';
  const localKeys = new Set(localKeyList);
  // The text's placeholder-shaped tokens: a fresh key skips them.
  const sentPlaceholders = new Set<string>();
  eachWord(sent, (_, w) => {
    if (isPlaceholder(w)) sentPlaceholders.add(w);
  });
  const map: Record<string, string> = { ...local.map };
  // Each key's members beyond its own (§4.5): the local ones, then the hosted gate's for its keys.
  const memberOf: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(local.members ?? {})) memberOf[k] = [...v];
  const own = new Set(local.ownWords ?? []);
  // Original → its key in `map`, across pieces.
  const assigned = new Map<string, string>();
  // Category → the highest number in `map`, so a fresh key is never in it: a number while it is
  // below 2^52 (a text holds too few tokens for the count to reach 2^53), else a bigint.
  const high = new Map<string, number | bigint>();
  for (const k of localKeyList) {
    const { category, n } = placeholderParts(k);
    const top = BigInt(high.get(category) ?? 0);
    if (BigInt(n) > top) high.set(category, BigInt(n) < 2n ** 52n ? Number(n) : BigInt(n));
  }
  let output = '';
  for (const { text: piece, verdict } of judged) {
    const spans = checkedSpans(piece, verdict);
    if (spans === null || typeof verdict.outputPrompt !== 'string') return 'hosted.invalid';
    const entries = Object.entries(verdict.map);
    if (verdict.action === 'allow' && (verdict.outputPrompt !== piece || entries.length > 0))
      return 'hosted.invalid';
    // No span end strictly inside a local placeholder of the piece.
    const locals = localRuns(piece, localKeys);
    const inside = (x: number) => {
      let lo = 0;
      let hi = locals.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (locals[mid][1] <= x) lo = mid + 1;
        else hi = mid;
      }
      return lo < locals.length && locals[lo][0] < x && x < locals[lo][1];
    };
    if (spans.some(([a, b]) => inside(a) || inside(b))) return 'hosted.invalid';
    const [pieceWords, outWords] = [words(piece), words(verdict.outputPrompt)];
    const folded = new Map<string, string>();
    const fresh = new Map<string, string>();
    for (const [key, original] of entries) {
      if (
        !placeholderShaped(key) ||
        pieceWords.has(key) ||
        !outWords.has(key) ||
        typeof original !== 'string' ||
        original === ''
      )
        return 'hosted.invalid';
      if (Object.hasOwn(local.map, original)) folded.set(key, original);
      else fresh.set(key, original);
    }
    // A new key equal to a folded local key: gate-core never sends one (a folded original is a token
    // of the piece, a new key never is), and folding first would build more than the expansion counts.
    for (const localKey of folded.values()) if (fresh.has(localKey)) return 'hosted.invalid';
    // No censoring of the piece is longer than a marker for each of its code points: an answer whose
    // expansion would be is refused before anything is expanded, or looked for in the piece.
    if (
      expandedCodePoints(verdict.outputPrompt, folded, fresh) >
      CENSOR_MARKER.length * codePoints(piece)
    )
      return 'hosted.invalid';
    // Each original is text of the piece: a word of it, or found by one pass over it.
    const notWords = [...new Set([...folded.values(), ...fresh.values()])].filter(
      (original) => !pieceWords.has(original),
    );
    if (notWords.length > 0 && !allTextOf(piece, notWords)) return 'hosted.invalid';
    const out = replaceTokens(verdict.outputPrompt, folded);
    if (!censoring(piece, out, fresh, spans, locals, localKeys)) return 'hosted.invalid';
    // A new original holding a local placeholder and more would relabel it.
    let holds = false;
    if (localKeys.size > 0)
      for (const original of fresh.values())
        if (localRuns(original, localKeys).length > 0) holds = true;
    if (holds) return 'hosted.invalid';
    // The hosted gate's members of its new keys: its sensitive signals on the piece, its terms unknown.
    const hostedMembers = members(piece, verdict.signals, Object.fromEntries(fresh), [], true);
    const hostedOwn = new Set(ownWords(piece, verdict.signals, Object.fromEntries(fresh)));
    const rename = new Map<string, string>();
    const outWordList: string[] = [];
    eachWordAmong(
      out,
      (w) => fresh.has(w),
      (_, w) => outWordList.push(w),
    );
    for (const key of outWordList) {
      const original = fresh.get(key);
      if (original === undefined || rename.has(key)) continue;
      let fresher = assigned.get(original);
      if (fresher === undefined) {
        const category = key.slice(0, key.lastIndexOf('_'));
        let n = high.get(category) ?? 0;
        if (typeof n === 'number') {
          do n += 1;
          while (sentPlaceholders.has(`${category}_${n}`));
        } else {
          do n += 1n;
          while (sentPlaceholders.has(`${category}_${n}`));
          // A key's number is at most 2^64 - 1, as aam-core reads it.
          if (n > MAX_KEY_NUMBER) return 'hosted.invalid';
        }
        fresher = `${category}_${n}`;
        high.set(category, n);
        assigned.set(original, fresher);
        map[fresher] = original;
      }
      if (hostedMembers[key] !== undefined)
        memberOf[fresher] = [
          ...new Set([...(memberOf[fresher] ?? []), ...hostedMembers[key]]),
        ].sort();
      if (hostedOwn.has(key)) own.add(fresher);
      rename.set(key, fresher);
    }
    output += replaceTokens(out, rename);
  }
  if (localKeys.size > 0) {
    const before = counts(sent, localKeys);
    for (const [key, n] of counts(output, localKeys))
      if (n > (before.get(key) ?? 0)) return 'hosted.invalid';
  }
  return { output, map, members: memberOf, ownWords: [...own] };
}

/**
 * Whether this is the gate's answer for a text that its own engine failed on (it panicked): a reject
 * that names no signal.
 */
function namesNothing(verdict: HostedVerdict): boolean {
  return verdict.action === 'reject' && verdict.signals.length === 0;
}

/**
 * Whether a probe's verdict (`boundaryProbes`) rejects: only for a flagged span across its cut. A
 * pattern, structural or classifier signal has a span `a..b` (UTF-8 bytes) with `a < cut < b`, and
 * the verdict rejects, censors or redacts, or obfuscates and changes more than its sensitive spans
 * (`probeCensors`). Sensitive and statistical spans across the cut are each piece's own business:
 * sensitive ones are obfuscated, never censored, and statistics are relative to the judged text,
 * which a probe's window isn't (an entropy spike over a base64 image just past a cut, which the
 * piece holding it allows). A span on one side of the cut is its piece's business, and a signal
 * without a span never counts. A reject that names no signal is the gate's engine failing on the
 * window, so what the cut splits wasn't checked: it rejects too. A user turn is then rejected and a
 * document withheld; a probe's output is never sent.
 */
function probeFlags({ text, cut, verdict }: JudgedProbe): boolean {
  if (namesNothing(verdict)) return true;
  const crossing = verdict.signals.some(
    (s) =>
      !s.name.startsWith('sensitive.') &&
      !s.name.startsWith('statistical.') &&
      Array.isArray(s.span) &&
      s.span[0] < cut &&
      cut < s.span[1],
  );
  if (!crossing || verdict.action === 'allow') return false;
  return verdict.action !== 'obfuscate' || probeCensors(text, verdict);
}

/**
 * Whether an obfuscating verdict on a probe changed more than its sensitive spans: unless its
 * output, each placeholder of its map read as its original, is the probe's text censored within its
 * sensitive spans only (`censoring`, with no local placeholder: a sensitive run stays as it is,
 * through its placeholder, or is a marker when it holds no letter or digit), it censored its other
 * spans too. The hybrid policies give every span but a sensitive one the same action, the verdict's
 * threshold, which under an obfuscating verdict is allow or censor: so this is whether a span across
 * the cut was censored, read from the alignment of the whole window and not from counting markers,
 * which literal markers fool (a run of k censored to one marker hides k − 1 new ones). An answer
 * that can't be read counts as censoring: no output, a key that is no placeholder, or an output
 * longer, expanded, than any censoring of the text (a marker for each code point). So does a
 * `FLAGGED_n` key, gate-core's placeholder for a non-sensitive span obfuscated: read through the
 * map it stands for its text, so the alignment would read the span as left in place while the
 * window's one action enforced it. No hybrid policy obfuscates a non-sensitive signal, so this only
 * fails closed. The search is bounded as a piece's is.
 */
function probeCensors(text: string, verdict: HostedVerdict): boolean {
  const output = verdict.outputPrompt;
  if (typeof output !== 'string') return true;
  const map = new Map<string, string>();
  for (const [key, original] of Object.entries(verdict.map)) {
    if (!placeholderShaped(key) || typeof original !== 'string') return true;
    if (placeholderParts(key).category === FLAGGED) return true;
    map.set(key, original);
  }
  if (expandedCodePoints(output, new Map(), map) > CENSOR_MARKER.length * codePoints(text))
    return true;
  const byteIndex = byteIndexer(text);
  const sensitive: [number, number][] = [];
  for (const s of verdict.signals) {
    if (!Array.isArray(s.span) || !s.name.startsWith('sensitive.')) continue;
    const a = byteIndex(s.span[0]);
    const b = byteIndex(s.span[1]);
    // merge refuses such a span first
    if (a === null || b === null) return true;
    sensitive.push([a, b]);
  }
  return !censoring(text, output, map, sensitive, [], new Set());
}

/**
 * The hosted verdicts on the pieces of `local.output` and on its boundary probes merged into one
 * judgment: every verdict's signals checked (`hostedSignalOk`, the caps, spans inside their text),
 * then `mergeVerdicts` and, unless that or a probe rejects, `apply`. A reject sends nothing (an
 * empty output, the local map).
 */
export function merge(
  local: LocalJudgment,
  judged: readonly JudgedPiece[],
  probes: readonly JudgedProbe[] = [],
): LocalJudgment | 'hosted.invalid' {
  const sent = judged.map((p) => p.text).join('');
  if (sent !== local.output || judged.length === 0) return 'hosted.invalid';
  const verdict = decided(local, judged, probes);
  if (verdict === 'hosted.invalid') return verdict;
  const { action, signals } = verdict;
  if (action === 'reject') return rejectedBy(local, signals);
  const applied = apply(local, judged);
  if (applied === 'hosted.invalid') return applied;
  const merged: LocalJudgment = { action, signals, output: applied.output, map: applied.map };
  if (Object.keys(applied.members).length > 0) merged.members = applied.members;
  if (applied.ownWords.length > 0) merged.ownWords = applied.ownWords;
  return merged;
}

/** A judgment that rejects `local`'s text: nothing is sent, the local map is kept. */
function rejectedBy(local: LocalJudgment, signals: string[]): LocalJudgment {
  const rejected: LocalJudgment = { action: 'reject', signals, output: '', map: { ...local.map } };
  if (local.members !== undefined) rejected.members = local.members;
  if (local.ownWords !== undefined) rejected.ownWords = local.ownWords;
  return rejected;
}

/**
 * What the verdicts on a text's parts decide: every verdict's signals checked, the pieces' strictest
 * action, and a reject where a probe rejects (`probeFlags`); a probe adds its signals and can only
 * reject. A reject that no part names a signal for says `engine.error`: it is the gate's engine that
 * failed (`namesNothing`).
 */
function decided(
  local: LocalJudgment,
  judged: readonly JudgedPiece[],
  probes: readonly JudgedProbe[],
): { action: Action; signals: string[] } | 'hosted.invalid' {
  const verdicts = (parts: readonly JudgedPiece[]) => parts.map((p) => p.verdict);
  for (const p of [...judged, ...probes])
    if (checkedSpans(p.text, p.verdict) === null) return 'hosted.invalid';
  const { signals } = mergeVerdicts(local, verdicts([...judged, ...probes]));
  const { action } = mergeVerdicts(local, verdicts(judged));
  const byProbes = probes.filter(probeFlags);
  const rejecting = [...judged.filter((p) => p.verdict.action === 'reject'), ...byProbes];
  if (rejecting.length > 0 && rejecting.every((p) => namesNothing(p.verdict)))
    signals.push(ENGINE_ERROR_SIGNAL);
  return { action: byProbes.length > 0 ? 'reject' : action, signals };
}

/**
 * `merge` for a text whose parts may have got different answers: the verdicts of some, `error` for
 * the others. Nothing may be lost behind a failure that `fail_mode: open` passes: a reject of any
 * part rejects the text; else a failure that open refuses stands, an answer `merge` could not use
 * among them; else the first failure (`decidingFailure`), and open sends what `merge` makes of the
 * answers with an allow for each missing piece: a cut or a name in one part holds, whatever became
 * of the others (`PartlyJudged.open`).
 */
export function mergeParts(
  local: LocalJudgment,
  judged: RemoteJudged,
): LocalJudgment | PartlyJudged {
  const { pieces, probes } = judged;
  if (!('error' in judged)) {
    const merged = merge(local, pieces, probes);
    return merged === 'hosted.invalid' ? { error: merged } : merged;
  }
  const { error, missing } = judged;
  const passes = openPasses(error);
  if (pieces.length === 0 && probes.length === 0)
    return passes ? { error, open: local } : { error };
  // Each at its place: the places grow.
  const all = [...pieces];
  for (const { at, text } of missing) all.splice(at, 0, { text, verdict: allowing(text) });
  const merged = merge(local, all, probes);
  if (merged === 'hosted.invalid') return { error: passes ? merged : error };
  if (merged.action === 'reject') return merged;
  return passes ? { error, open: merged } : { error };
}

/** A verdict that allows `piece` as it is. */
function allowing(piece: string): HostedVerdict {
  return {
    action: 'allow',
    signals: [],
    outputPrompt: piece,
    map: {},
    policyId: '',
    policyVersion: '',
    termsVersion: 0,
    rulePack: null,
    judgingVersion: null,
  };
}

/**
 * The gate's part of a merged judgment whose action is `mergedAction` (`merge` on these pieces and
 * probes; aam-core's `hosted_part`): a reject when the merged judgment rejects (a local reject is
 * never sent, so a piece or a probe did), else the most severe of the pieces' actions; and every
 * verdict's signal names in `mergeVerdicts`'s order, each once. What judgment memory keeps of the
 * gate's verdicts: merged with any local judgment of the same cleaned text, it gives what they would.
 */
export function hostedPart(
  pieces: readonly JudgedPiece[],
  probes: readonly JudgedProbe[],
  mergedAction: Action,
): { action: Action; signals: string[] } {
  const action =
    mergedAction === 'reject'
      ? 'reject'
      : pieces.reduce<Action>((a, p) => mostSevere(a, p.verdict.action), 'allow');
  const signals: string[] = [];
  for (const p of [...pieces, ...probes])
    for (const sig of p.verdict.signals) if (!signals.includes(sig.name)) signals.push(sig.name);
  return { action, signals };
}

/**
 * `remote_judge` then `mergeParts`, for each local judgment (none a reject): the merged judgment, or
 * why there is none.
 */
export async function judgeHosted(
  gate: HostedGate,
  work: readonly { local: LocalJudgment; policyId: string }[],
  target: string | null,
): Promise<HostedJudgment[]> {
  return (await judgeHostedCounted(gate, work, target)).results;
}

/**
 * One text's merged judgment, with the judging version its hosted verdicts share
 * (`sharedJudgingVersion`: undefined when they differ) — or why there is none.
 */
export type HostedJudgment =
  | {
      judgment: LocalJudgment;
      judgingVersion: string | null | undefined;
      /** The gate's part of it (`hostedPart`), for judgment memory. */
      hosted: { action: Action; signals: string[] };
    }
  | PartlyJudged;

/** `judgeHosted`, and the retries the hosted call made. */
export async function judgeHostedCounted(
  gate: HostedGate,
  work: readonly { local: LocalJudgment; policyId: string }[],
  target: string | null,
): Promise<{
  results: HostedJudgment[];
  retries: number;
}> {
  const { judged, retries } = await remoteJudgeCounted(
    gate,
    work.map((w) => ({ text: w.local.output, policyId: w.policyId })),
    target,
  );
  const results = judged.map((r, i): HostedJudgment => {
    const merged = mergeParts(work[i].local, r);
    return 'error' in merged
      ? merged
      : {
          judgment: merged,
          judgingVersion: sharedJudgingVersion([...r.pieces, ...r.probes]),
          hosted: hostedPart(r.pieces, r.probes, merged.action),
        };
  });
  return { results, retries };
}

/**
 * The judging version a text's verdicts (its pieces' and probes') share — null when none carries
 * one — or undefined when they differ (the gate's rules changed between them): such a judgment is
 * not kept.
 */
export function sharedJudgingVersion(judged: readonly JudgedPiece[]): string | null | undefined {
  const versions = new Set(judged.map((j) => j.verdict.judgingVersion ?? null));
  return versions.size === 1 ? [...versions][0] : versions.size === 0 ? null : undefined;
}

/** Most terms a synced list may hold: the hosted API's per-account limit (gate-core's). */
export const MAX_SYNCED_TERMS = 1000;
/** gate-core's `MAX_CUSTOM_TERM_BYTES`, for a synced term's value and category. */
export const MAX_TERM_BYTES = 256;

/**
 * Whether a synced term list is one the hosted API could have sent: at most `MAX_SYNCED_TERMS`
 * terms; each value at most `MAX_TERM_BYTES` bytes without NUL; each category a placeholder
 * category (`[A-Z][A-Z0-9_]*`) of at most as many bytes.
 */
export function syncedTermsOk(terms: readonly CustomTerm[]): boolean {
  return (
    terms.length <= MAX_SYNCED_TERMS &&
    terms.every(
      (t) =>
        typeof t.value === 'string' &&
        typeof t.category === 'string' &&
        utf8Length(t.value) <= MAX_TERM_BYTES &&
        !t.value.includes('\0') &&
        t.category.length <= MAX_TERM_BYTES &&
        /^[A-Z][A-Z0-9_]*$/.test(t.category),
    )
  );
}

/**
 * Policy sync: the terms in force are the file's, then each synced term whose value is new (the
 * file wins on a duplicate value; the first of two synced duplicates wins); an empty synced value
 * is skipped.
 */
export function mergeTerms(
  file: readonly CustomTerm[],
  synced: readonly CustomTerm[],
): CustomTerm[] {
  const out = file.map((t) => ({ value: t.value, category: t.category }));
  for (const t of synced)
    if (t.value !== '' && !out.some((o) => o.value === t.value))
      out.push({ value: t.value, category: t.category });
  return out;
}

/** Most (policy, target model) pairs whose last judging version a `Hybrid` keeps. */
export const MAX_JUDGING_KEYS = 1024;

function judgingKey(policyId: string, targetModel: string | null): string {
  return JSON.stringify([policyId, targetModel]);
}

/** The judging versions one request keys its merged judgments by (`Hybrid.judgingVersions`). */
export class JudgingVersions {
  readonly #seen: ReadonlyMap<string, string | null>;
  /** Whether the gate had sent a judging version (any pair) when these were taken. */
  readonly versioned: boolean;
  constructor(seen: ReadonlyMap<string, string | null>, versioned = false) {
    this.#seen = seen;
    this.versioned = versioned;
  }
  /** The last judging version seen for `policyId` and `targetModel`, or null. */
  get(policyId: string, targetModel: string | null): string | null {
    return this.#seen.get(judgingKey(policyId, targetModel)) ?? null;
  }
  /**
   * What a merged judgment of `policyId` for `targetModel` is looked up under: the last version
   * seen; with none, null from a gate that never sent one (keyed as before the field), else
   * `UNKNOWN_JUDGING_VERSION`, under which nothing is kept, so a judgment kept under null before
   * the gate sent versions is never reused once it does.
   */
  keyPart(policyId: string, targetModel: string | null): string | null {
    return this.get(policyId, targetModel) ?? (this.versioned ? UNKNOWN_JUDGING_VERSION : null);
  }
}

/** `JudgingVersions.keyPart` of a pair with no version on a versioned gate: no judging version's form. */
export const UNKNOWN_JUDGING_VERSION = '?unknown';

/** Policy sync (`remote.sync`): the state of the account's custom terms in this process. */
export type TermsSyncState =
  /** No sync: `remote.sync: false`. */
  | 'off'
  /** Not synced yet: closed judging waits (`hosted.sync_unavailable`). */
  | 'pending'
  /** The last sync succeeded, or a later one failed transiently and the last copy stands. */
  | 'synced'
  /** A sync failed in a way that needs the user, or with no copy to keep (see `problem`). */
  | 'failed';

/** What one request judges with in hybrid mode (taken once at its start). */
export interface TermsSnapshot {
  /** The account's synced terms (beyond the config file's); in memory only. */
  readonly synced: readonly CustomTerm[];
  /** Bumped by every change of the synced terms: part of the judgment cache key. */
  readonly rev: number;
  /** Why closed judging must not go on: the terms are not synced (yet), or a sync needs the user. */
  readonly problem: HostedErrorSignal | null;
}

/**
 * Hybrid mode for one or more `Aam`s (a `sessionStore` shares one): the hosted gate and the
 * account's synced terms. Holds no key; the gate it is given may (`HttpHostedGate`). No value
 * is ever shown by `toJSON` or `inspect`.
 */
export class Hybrid {
  readonly gate: HostedGate;
  #state: TermsSyncState;
  #failure: HostedErrorSignal | null = null;
  #synced: readonly CustomTerm[] = Object.freeze([]);
  #termsVersion: number | null = null;
  #rev = 0;
  /** The last judging version a verdict carried, per (policy, target model): null for none. */
  readonly #judging = new Map<string, string | null>();
  /** Whether any verdict has carried a judging version. */
  #versioned = false;

  /** `sync`: the account's terms are synced (`remote.sync`), so closed judging waits for them. */
  constructor(options: { gate: HostedGate; sync?: boolean }) {
    this.gate = options.gate;
    this.#state = options.sync ? 'pending' : 'off';
  }

  get syncState(): TermsSyncState {
    return this.#state;
  }

  /** The account's term-list version last applied (`TermList.terms_version`). */
  get termsVersion(): number | null {
    return this.#termsVersion;
  }

  snapshot(): TermsSnapshot {
    const problem =
      this.#state === 'pending'
        ? 'hosted.sync_unavailable'
        : this.#state === 'failed'
          ? this.#failure
          : null;
    return { synced: this.#synced, rev: this.#rev, problem };
  }

  /**
   * Apply the account's term list (`GET /v1/terms`), version `termsVersion`. Returns whether the
   * terms in force changed: the same list again (by content, whatever its version) changes
   * nothing but the state, which becomes `synced`. A list the hosted API could not have sent
   * (`syncedTermsOk`) is `hosted.invalid` and changes nothing.
   */
  applySyncedTerms(termsVersion: number, terms: readonly CustomTerm[]): boolean | 'hosted.invalid' {
    if (!syncedTermsOk(terms)) return 'hosted.invalid';
    const copy = terms.map((t) => ({ value: t.value, category: t.category }));
    const same =
      this.#termsVersion !== null &&
      copy.length === this.#synced.length &&
      copy.every(
        (t, i) => t.value === this.#synced[i].value && t.category === this.#synced[i].category,
      );
    this.#state = 'synced';
    this.#failure = null;
    this.#termsVersion = termsVersion;
    if (same) return false;
    this.#synced = Object.freeze(copy);
    this.#rev += 1;
    return true;
  }

  /**
   * The judging versions last seen (`noteJudgingVersion`), for one request to key by: taken once at
   * its start, so what its verdicts carry applies from the next request.
   */
  judgingVersions(): JudgingVersions {
    return new JudgingVersions(new Map(this.#judging), this.#versioned);
  }

  /** Whether any verdict has carried a judging version: the gate sends them. */
  get versioned(): boolean {
    return this.#versioned;
  }

  /** Per (policy, target model): when its judging version was last asked for, and its ETag. */
  readonly #fetched = new Map<string, { at: number; etag: string | null }>();

  /**
   * The judging version judgment memory looks a remembered hosted judgment up under (aam-core's
   * `memory_judging_version`): asked of the gate (`fetchJudgingVersionOnce`: one attempt within 1 s,
   * no retries) once per (policy, target model), again after `JUDGING_VERSION_REFRESH_MS` with its
   * ETag, then noted as a verdict's would be; a failure is a version not known. The last version
   * seen for the pair, or null: then nothing remembered is used.
   */
  async memoryJudgingVersion(policyId: string, targetModel: string | null): Promise<string | null> {
    const key = judgingKey(policyId, targetModel);
    const last = this.#fetched.get(key);
    const ask = this.gate.fetchJudgingVersionOnce?.bind(this.gate);
    if (
      ask !== undefined &&
      (last === undefined || performance.now() - last.at >= JUDGING_VERSION_REFRESH_MS)
    ) {
      let etag = last?.etag ?? null;
      try {
        const answer = await ask(policyId, targetModel, etag);
        if (!answer.notModified && judgingVersionOf(answer.judgingVersion) !== null) {
          this.noteJudgingVersion(policyId, targetModel, answer.judgingVersion);
          etag = answer.etag;
        }
      } catch {
        // a version not known: judged fresh
      }
      this.#fetched.delete(key);
      this.#fetched.set(key, { at: performance.now(), etag });
      if (this.#fetched.size > MAX_JUDGING_KEYS)
        this.#fetched.delete(this.#fetched.keys().next().value as string);
    }
    return this.#judging.get(key) ?? null;
  }

  /**
   * The judging version a verdict of `policyId` for `targetModel` carried (null: none). Kept for at
   * most `MAX_JUDGING_KEYS` pairs, the oldest dropped first (a dropped pair is a version not known,
   * which only judges again).
   */
  noteJudgingVersion(policyId: string, targetModel: string | null, version: string | null): void {
    // A verdict without a version from a gate that sends them was not judged under its rules (a
    // fail-mode answer): it changes nothing.
    if (version === null && this.#versioned) return;
    if (version !== null) this.#versioned = true;
    const key = judgingKey(policyId, targetModel);
    this.#judging.delete(key);
    this.#judging.set(key, version);
    if (this.#judging.size > MAX_JUDGING_KEYS)
      this.#judging.delete(this.#judging.keys().next().value as string);
  }

  /** The copy in memory is current (a 304 to the last ETag): `synced`, if there is a copy. */
  syncedTermsCurrent(): void {
    if (this.#termsVersion === null) return;
    this.#state = 'synced';
    this.#failure = null;
  }

  /** A sync failed in a way that stops closed judging; the terms in force stay. */
  syncFailed(error: HostedErrorSignal): void {
    this.#state = 'failed';
    this.#failure = error;
  }

  readonly #onClose: (() => void)[] = [];

  /** Run `fn` on `close()` (the syncer's timer). */
  onClose(fn: () => void): void {
    this.#onClose.push(fn);
  }

  /** Stop what keeps this hybrid mode current (policy sync). Judging goes on with the last copy. */
  close(): void {
    for (const fn of this.#onClose.splice(0)) fn();
  }

  toJSON(): { sync: TermsSyncState; syncedTerms: number } {
    return { sync: this.#state, syncedTerms: this.#synced.length };
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `[Hybrid sync ${this.#state}, ${this.#synced.length} synced terms]`;
  }
}
