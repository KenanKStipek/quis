// Hybrid mode's transport (docs/aam-plugin.md §1): the hosted gate as a `HostedGate`, over
// `POST /v1/process` (one text) and `POST /v1/process/stream` (several, NDJSON in, SSE out), and
// policy sync over `GET /v1/terms` (with an ETag) and `GET /v1/policies` — as quis's
// `HostedClient` (apps/cli/src/hosted.rs). Exported from `@archangelmichael/aam/node` only: the key
// comes from the environment, and the browser extension stays local-only.
//
// Every call is bounded by `remote.timeout_ms` (an AbortController over the whole call, the body
// included), retries included: a call asks again after a transient refusal — 429, 503, a stream
// item's `rate_limited` or `not_ready`, a connection reset before any answer — as `Retry-After`
// asks or with a backoff (`withRetries`, decided 2026-11-14), and one process has at most
// `MAX_CONCURRENT_STREAMS` stream calls in flight (`HostedSlots`; one-text calls are not capped). Errors carry a kind only (`hosted.*`): never a URL, a body, a header or the key. The
// key goes only in `Authorization` to the configured URL; redirects are never followed; and, as
// in Rust and Python, no ambient proxy is used: the calls go through `node:http`/`node:https`
// with an agent of their own (no `proxyEnv`), so `NODE_USE_ENV_PROXY` with `HTTP(S)_PROXY` cannot
// route the key through a proxy.

import { directFetch } from './direct-fetch.js';
import type { CustomTerm } from './engine.js';
import {
  MAX_CONCURRENT_STREAMS,
  isHostedSignal,
  judgingVersionOf,
  retryAfterMs,
  transientCode,
  transientStatus,
  BATCH_BYTES,
  BATCH_ITEMS,
  attemptRoomMs,
  retryRequest,
  sizeAllowanceMs,
  JUDGING_VERSION_TIMEOUT_MS,
  type BatchSpec,
  type JudgingVersionFetch,
  type Attempt,
  type Failed,
  type HostedErrorSignal,
  type HostedGate,
  type HostedItem,
  type HostedResult,
  type HostedVerdict,
} from './hosted.js';

/** Most items in one stream call, and most UTF-8 bytes of prompts: a long request goes in several. */
export { BATCH_BYTES, BATCH_ITEMS };

/** The largest answer read from the gate (a verdict carries the prompt back). */
const MAX_ANSWER_BYTES = 64 * 1024 * 1024;

/**
 * A hosted call that gave no usable answer: its kind only, whether to ask again, and the
 * `Retry-After` (ms) of a refused call.
 */
export class HostedFailure extends Error {
  constructor(
    readonly signal: HostedErrorSignal,
    readonly transient = false,
    readonly retryAfter: number | null = null,
  ) {
    super(signal);
    this.name = 'HostedFailure';
  }
}

/**
 * `/v1/process/stream` calls in flight at once. `HostedSlots.process` is the process's (each copy
 * of this package loaded), shared by every gate, so one pi or one AI SDK app never holds many of
 * the account's concurrent streams (the gate's limit). A slot is held for one stream attempt,
 * never during a retry's wait; one-text `/v1/process` calls and sync reads take none.
 */
export class HostedSlots {
  static readonly process = new HostedSlots(MAX_CONCURRENT_STREAMS);
  readonly max: number;
  #free: number;
  readonly #waiting: (() => boolean)[] = [];

  constructor(max: number) {
    this.max = Math.max(1, Math.floor(max));
    this.#free = this.max;
  }

  /**
   * A slot's release, or null when `deadline` (a `performance.now()` time) passes first — also
   * when a slot frees just as it does, before its timer fires.
   */
  acquire(deadline: number): Promise<(() => void) | null> {
    if (performance.now() >= deadline) return Promise.resolve(null);
    if (this.#free > 0) {
      this.#free -= 1;
      return Promise.resolve(this.#releaser());
    }
    return new Promise((resolve) => {
      let done = false;
      const timer = setTimeout(
        () => {
          if (done) return;
          done = true;
          resolve(null);
        },
        Math.max(0, deadline - performance.now()),
      );
      this.#waiting.push(() => {
        if (done) return false;
        if (performance.now() >= deadline) {
          done = true;
          clearTimeout(timer);
          resolve(null);
          return false;
        }
        done = true;
        clearTimeout(timer);
        resolve(this.#releaser());
        return true;
      });
    });
  }

  #releaser(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      // The oldest waiter still waiting takes the slot; else it is free.
      while (this.#waiting.length > 0) if (this.#waiting.shift()!()) return;
      this.#free += 1;
    };
  }
}

/** `GET /v1/terms`: the account's custom terms, or "the copy in memory is current" (304). */
export type TermsFetch =
  | { notModified: true }
  | { notModified: false; termsVersion: number; terms: CustomTerm[]; etag: string | null };

/** One of the account's policies, as `GET /v1/policies` lists it (never applied locally). */
export interface PolicySummary {
  policyId: string;
  latestVersion: number;
  publishedVersion: number | null;
}

/**
 * A request-level failure, by status. `sync`: a 403 on a sync read is a key without `sync`. A 500 on
 * judging is the gate's own failure on what it was sent, not a gate that is away.
 */
export function classifyStatus(code: number, sync: boolean): HostedErrorSignal {
  if (code === 403 && sync) return 'hosted.sync_forbidden';
  if (code === 401 || code === 403) return 'hosted.unauthorized';
  if (code === 402) return 'hosted.paused';
  if (code === 408 || code === 504) return 'hosted.timeout';
  if (code === 413) return 'hosted.too_large';
  if (code === 429) return 'hosted.rate_limited';
  if (code === 500 && !sync) return 'hosted.invalid';
  if (code >= 500 && code <= 599) return 'hosted.unavailable';
  return 'hosted.refused';
}

/** The most of a refused call's body read to classify it; the gate's are well under 1 KiB. */
export const MAX_ERROR_BODY_BYTES = 16 * 1024;

/**
 * The `code` of the gate's own error body: a JSON object whose `code` is a string.
 * Anything else (an HTML page from a proxy or an edge, an empty or cut-short body, another JSON
 * value) is null.
 */
export function errorBodyCode(body: string | null): string | null {
  if (body === null) return null;
  try {
    const v: unknown = JSON.parse(body);
    if (typeof v !== 'object' || v === null || Array.isArray(v)) return null;
    const code = (v as { code?: unknown }).code;
    return typeof code === 'string' ? code : null;
  } catch {
    return null;
  }
}

/**
 * A refused call by its status and its body (hybrid.json `classify_cases`): a 402 whose
 * code is `plan_required` is `hosted.no_plan`, any other 402 `hosted.paused`; a 403 the gate did
 * not write (no JSON error code) is `hosted.blocked`; the rest is `classifyStatus`.
 */
export function classifyResponse(
  code: number,
  sync: boolean,
  body: string | null,
): HostedErrorSignal {
  const errorCode = errorBodyCode(body);
  if (code === 402 && errorCode === 'plan_required') return 'hosted.no_plan';
  if (code === 403 && errorCode === null) return 'hosted.blocked';
  return classifyStatus(code, sync);
}

/** A refused call's body as text, at most `MAX_ERROR_BODY_BYTES`; null if it can't be read. */
async function errorBody(resp: Response): Promise<string | null> {
  const reader = resp.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (size < MAX_ERROR_BODY_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      size += value.byteLength;
    }
  } catch {
    return null;
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  const bytes = new Uint8Array(Math.min(size, MAX_ERROR_BODY_BYTES));
  let at = 0;
  for (const chunk of chunks) {
    const part = chunk.subarray(0, bytes.length - at);
    bytes.set(part, at);
    at += part.length;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** The kind for one of the contract's stable error codes (`ErrorCode`). */
export function errorForCode(code: string): HostedErrorSignal {
  switch (code) {
    case 'hosted_paused':
      return 'hosted.paused';
    case 'plan_required':
      return 'hosted.no_plan';
    case 'timeout':
      return 'hosted.timeout';
    case 'prompt_too_long':
    case 'body_too_large':
      return 'hosted.too_large';
    case 'rate_limited':
      return 'hosted.rate_limited';
    case 'unauthorized':
    case 'scope_missing':
    case 'account_deleted':
      return 'hosted.unauthorized';
    case 'internal':
      return 'hosted.invalid';
    case 'upstream_unavailable':
    case 'not_ready':
      return 'hosted.unavailable';
    default:
      return 'hosted.refused';
  }
}

/**
 * A stream item's `error` event (`{"message": …, "code": …}`), by its stable `code`, never by the
 * message's words. A missing or unknown code is `hosted.refused`.
 */
export function itemError(data: string): HostedErrorSignal {
  return itemFailed(data).error;
}

/** `itemError`, and whether to ask again (`rate_limited`, `not_ready`). */
function itemFailed(data: string): Failed {
  let code = '';
  try {
    const v = JSON.parse(data) as { code?: unknown };
    if (typeof v.code === 'string') code = v.code;
  } catch {
    // not JSON: refused
  }
  return { error: errorForCode(code), transient: transientCode(code) };
}

const ACTIONS = new Set(['allow', 'reject', 'censor', 'redact', 'obfuscate']);
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

/**
 * A `ProcessResult`, leniently: unknown fields are ignored, but `action`, `output_prompt` (present,
 * possibly null), the policy and each signal's name are required. Anything else is `hosted.invalid`.
 */
export function parseResult(text: string): HostedVerdict {
  const invalid = new HostedFailure('hosted.invalid');
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw invalid;
  }
  if (!isRecord(v) || typeof v.action !== 'string' || !ACTIONS.has(v.action)) throw invalid;
  if (!('output_prompt' in v) || (v.output_prompt !== null && typeof v.output_prompt !== 'string'))
    throw invalid;
  if (typeof v.policy_id !== 'string' || typeof v.policy_version !== 'string') throw invalid;
  const signals: HostedVerdict['signals'] = [];
  if (v.signals !== undefined && v.signals !== null) {
    if (!Array.isArray(v.signals)) throw invalid;
    for (const s of v.signals as unknown[]) {
      if (!isRecord(s) || typeof s.name !== 'string') throw invalid;
      let span: [number, number] | null = null;
      if (s.span !== undefined && s.span !== null) {
        if (!Array.isArray(s.span) || s.span.length !== 2 || !s.span.every(isCount)) throw invalid;
        span = [s.span[0], s.span[1]];
      }
      signals.push({ name: s.name, span });
    }
  }
  const map: Record<string, string> = {};
  if (v.obfuscation_map !== undefined && v.obfuscation_map !== null) {
    if (!isRecord(v.obfuscation_map)) throw invalid;
    for (const [k, o] of Object.entries(v.obfuscation_map)) {
      if (typeof o !== 'string') throw invalid;
      Object.defineProperty(map, k, {
        value: o,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  let termsVersion = 0;
  if (v.terms_version !== undefined) {
    if (!isCount(v.terms_version)) throw invalid;
    termsVersion = v.terms_version;
  }
  let rulePack: HostedVerdict['rulePack'] = null;
  if (v.rule_pack !== undefined && v.rule_pack !== null) {
    const p = v.rule_pack;
    if (!isRecord(p) || typeof p.id !== 'string' || typeof p.version !== 'string') throw invalid;
    rulePack = { id: p.id, version: p.version };
  }
  return {
    action: v.action as HostedVerdict['action'],
    signals,
    outputPrompt: v.output_prompt,
    map,
    policyId: v.policy_id,
    policyVersion: v.policy_version,
    termsVersion,
    rulePack,
    judgingVersion: judgingVersionOf(v.judging_version),
  };
}

/**
 * A `JudgingVersion` (`GET /v1/judging-version`): its value, which must be of the contract's form
 * (the endpoint's only point); the fields beside it are ignored.
 */
export function parseJudgingVersion(text: string): string {
  const invalid = new HostedFailure('hosted.invalid');
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw invalid;
  }
  const version = isRecord(v) ? judgingVersionOf(v.judging_version) : null;
  if (version === null) throw invalid;
  return version;
}

/** A `TermList` (`GET /v1/terms`): its version and the terms (ids and times are ignored). */
export function parseTerms(text: string): { termsVersion: number; terms: CustomTerm[] } {
  const invalid = new HostedFailure('hosted.invalid');
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw invalid;
  }
  if (!isRecord(v) || !isCount(v.terms_version) || !Array.isArray(v.terms)) throw invalid;
  const terms: CustomTerm[] = [];
  for (const t of v.terms as unknown[]) {
    if (!isRecord(t) || typeof t.value !== 'string' || typeof t.category !== 'string')
      throw invalid;
    terms.push({ value: t.value, category: t.category });
  }
  return { termsVersion: v.terms_version, terms };
}

/** A `PolicySummary` list (`GET /v1/policies`). */
export function parsePolicies(text: string): PolicySummary[] {
  const invalid = new HostedFailure('hosted.invalid');
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw invalid;
  }
  if (!Array.isArray(v)) throw invalid;
  return v.map((p: unknown) => {
    if (!isRecord(p) || typeof p.policy_id !== 'string' || !isCount(p.latest_version))
      throw invalid;
    const published = p.published_version;
    if (published !== undefined && published !== null && !isCount(published)) throw invalid;
    return {
      policyId: p.policy_id,
      latestVersion: p.latest_version,
      publishedVersion: published ?? null,
    };
  });
}

const utf8 = new TextEncoder();

/** Consecutive runs of at most `BATCH_ITEMS` items and (unless one alone is larger) `BATCH_BYTES`. */
export function batches<T extends { prompt: string }>(items: readonly T[]): T[][] {
  const out: T[][] = [];
  let start = 0;
  let bytes = 0;
  items.forEach((item, i) => {
    const size = utf8.encode(item.prompt).length;
    const n = i - start;
    if (n > 0 && (n >= BATCH_ITEMS || bytes + size > BATCH_BYTES)) {
      out.push(items.slice(start, i));
      start = i;
      bytes = 0;
    }
    bytes += size;
  });
  if (start < items.length) out.push(items.slice(start));
  return out;
}

/** What a batch's first attempt uploads (one JSON line per item), for the size allowance. */
function uploadBytes(batch: readonly HostedItem[]): number {
  return batch.reduce((n, i) => n + utf8.encode(JSON.stringify(requestBody(i))).length + 1, 0);
}

/** The request body for one item: the text, the policy and the target model — nothing else. */
export function requestBody(item: HostedItem): Record<string, string> {
  const body: Record<string, string> = { prompt: item.prompt, policy_id: item.policyId };
  if (item.targetModel !== null) body.target_model = item.targetModel;
  return body;
}

/** Minimal Server-Sent Events: `event:` and `data:`, blank-line dispatch, `:` comments ignored. */
class EventReader {
  #buffer = '';
  #name = '';
  #data: string[] = [];

  /** Feed text; complete events come out. An event cut off before its blank line never does. */
  push(text: string): { name: string; data: string }[] {
    this.#buffer += text;
    const events: { name: string; data: string }[] = [];
    let nl: number;
    while ((nl = this.#buffer.indexOf('\n')) !== -1) {
      const line = this.#buffer.slice(0, nl).replace(/[\r\n]+$/, '');
      this.#buffer = this.#buffer.slice(nl + 1);
      if (line === '') {
        if (this.#name === '' && this.#data.length === 0) continue;
        events.push({ name: this.#name || 'message', data: this.#data.join('\n') });
        this.#name = '';
        this.#data = [];
        continue;
      }
      if (line.startsWith(':')) continue;
      const colon = line.indexOf(':');
      const field = colon === -1 ? line : line.slice(0, colon);
      let value = colon === -1 ? '' : line.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'event') this.#name = value;
      else if (field === 'data') this.#data.push(value);
    }
    return events;
  }
}

export type { JudgingVersionFetch } from './hosted.js';

export interface HttpHostedGateOptions {
  /** `remote.url` (checked by the config: https://, or http:// to this machine). */
  url: string;
  apiKey: string;
  /** `remote.timeout_ms`: bounds each call as a whole, its retries included. */
  timeoutMs: number;
  /** Defaults to `directFetch()`: no ambient proxy (tests inject one). */
  fetch?: typeof fetch;
  /** Defaults to `HostedSlots.process` (tests give their own). */
  slots?: HostedSlots;
}

/** The hosted gate at `url`, with an API key. Never shows the key (`toJSON`, `inspect`). */
export class HttpHostedGate implements HostedGate {
  readonly #base: string;
  readonly #authorization: string;
  readonly #timeoutMs: number;
  readonly #fetch: typeof fetch;
  readonly #slots: HostedSlots;

  constructor(options: HttpHostedGateOptions) {
    this.#base = options.url.replace(/\/+$/, '');
    this.#authorization = `Bearer ${options.apiKey}`;
    this.#timeoutMs = options.timeoutMs;
    this.#fetch = options.fetch ?? directFetch();
    this.#slots = options.slots ?? HostedSlots.process;
  }

  async judge(items: readonly HostedItem[]): Promise<HostedResult[]> {
    return (await this.judgeCounted(items)).results;
  }

  /** `judge`, and the retries its calls made. */
  async judgeCounted(
    items: readonly HostedItem[],
  ): Promise<{ results: HostedResult[]; retries: number }> {
    // One retry budget for the whole request, across its batches: once one batch runs
    // out, no later batch is sent. A lone item (or a lone item left to ask again) goes to
    // /v1/process, several to the stream.
    const parts = batches(items);
    const done = await this.#retrying<HostedVerdict>(
      parts.map((b) => ({ items: b.length, bytes: uploadBytes(b) })),
      (b, pending, deadline, room) =>
        pending.length === 1
          ? this.#processOnce(parts[b][pending[0]], deadline)
          : this.#streamOnce(
              pending.map((i) => parts[b][i]),
              deadline,
              room,
            ),
    );
    const results = done.results
      .flat()
      .map((r): HostedResult => ('ok' in r ? { verdict: r.ok } : { error: r.error }));
    return { results, retries: done.retries };
  }

  /** `GET /v1/terms`, with the last ETag, and its retries. A key without the `sync` scope gets 403. */
  async fetchTerms(etag: string | null): Promise<TermsFetch> {
    return this.#once((deadline) =>
      this.#call(
        'GET',
        '/v1/terms',
        { etag },
        true,
        async (resp) => {
          if (resp.status === 304) return { notModified: true } as const;
          if (resp.status !== 200) throw new HostedFailure('hosted.invalid');
          const tag = resp.headers.get('etag');
          return { notModified: false, ...parseTerms(await readBody(resp)), etag: tag } as const;
        },
        deadline,
      ),
    );
  }

  /**
   * `GET /v1/judging-version?policy_id=…&target_model=…`, with the last ETag, and its retries: the
   * judging version the gate judges `policyId`'s items for `targetModel` under now. For judgment
   * memory (a process asks once per policy and target model before it reuses a remembered hosted
   * judgment); normal judging never calls it. A key without the `process` scope gets 403
   * (`hosted.unauthorized`); a gate without the endpoint answers 404 (`hosted.refused`), which a
   * caller reads as a version it does not know.
   */
  async fetchJudgingVersion(
    policyId: string,
    targetModel: string | null,
    etag: string | null,
  ): Promise<JudgingVersionFetch> {
    const query = new URLSearchParams({ policy_id: policyId });
    if (targetModel !== null) query.set('target_model', targetModel);
    return this.#once((deadline) =>
      this.#call(
        'GET',
        `/v1/judging-version?${query.toString()}`,
        { etag },
        false,
        async (resp) => {
          if (resp.status === 304) return { notModified: true } as const;
          if (resp.status !== 200) throw new HostedFailure('hosted.invalid');
          const judgingVersion = parseJudgingVersion(await readBody(resp));
          return { notModified: false, judgingVersion, etag: resp.headers.get('etag') } as const;
        },
        deadline,
      ),
    );
  }

  /**
   * `fetchJudgingVersion` for judgment memory (aam-core's `fetch_judging_version_once`): one
   * attempt, within `JUDGING_VERSION_TIMEOUT_MS` or `remote.timeout_ms` when shorter, never retried,
   * so a stalling gate costs a request at most a second, once per pair every five minutes. Throws a
   * `HostedFailure` without an answer.
   */
  async fetchJudgingVersionOnce(
    policyId: string,
    targetModel: string | null,
    etag: string | null,
  ): Promise<JudgingVersionFetch> {
    const query = new URLSearchParams({ policy_id: policyId });
    if (targetModel !== null) query.set('target_model', targetModel);
    const deadline = performance.now() + Math.min(JUDGING_VERSION_TIMEOUT_MS, this.#timeoutMs);
    return this.#call(
      'GET',
      `/v1/judging-version?${query.toString()}`,
      { etag },
      false,
      async (resp) => {
        if (resp.status === 304) return { notModified: true } as const;
        if (resp.status !== 200) throw new HostedFailure('hosted.invalid');
        const judgingVersion = parseJudgingVersion(await readBody(resp));
        return { notModified: false, judgingVersion, etag: resp.headers.get('etag') } as const;
      },
      deadline,
    );
  }

  /** `GET /v1/policies`: summaries, for status only — synced policies are never applied. */
  async fetchPolicies(): Promise<PolicySummary[]> {
    return this.#once((deadline) =>
      this.#call(
        'GET',
        '/v1/policies',
        {},
        true,
        async (resp) => {
          if (resp.status !== 200) throw new HostedFailure('hosted.invalid');
          return parsePolicies(await readBody(resp));
        },
        deadline,
      ),
    );
  }

  /**
   * One request of several calls (`batchSizes`) with one retry budget (`retryRequest`): the
   * deadline is `remote.timeout_ms` from now, which each attempt is given with the room it must
   * leave.
   */
  async #retrying<T>(
    batchSpecs: readonly BatchSpec[],
    attempt: (
      batch: number,
      pending: readonly number[],
      deadline: number,
      room: number,
    ) => Promise<Attempt<T>>,
  ): Promise<{ results: ({ ok: T } | { error: HostedErrorSignal })[][]; retries: number }> {
    const started = performance.now();
    const clock = {
      elapsedMs: () => performance.now() - started,
      sleep: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
      jitter: () => Math.floor(Math.random() * 1000),
    };
    return retryRequest(batchSpecs, this.#timeoutMs, null, clock, (b, pending, deadline) =>
      attempt(
        b,
        pending,
        started + deadline,
        attemptRoomMs(this.#timeoutMs + sizeAllowanceMs(batchSpecs[b].bytes)),
      ),
    );
  }

  /** One answer with its retries: the value, or a `HostedFailure`. */
  async #once<T>(call: (deadline: number) => Promise<T>): Promise<T> {
    const { results } = await this.#retrying<T>(
      [{ items: 1, bytes: 0 }],
      async (_b, _pending, deadline) => {
        try {
          return { answers: [{ ok: await call(deadline) }], retryAfter: null };
        } catch (e) {
          const f = failureOf(e);
          return {
            answers: [{ failed: { error: f.signal, transient: f.transient } }],
            retryAfter: f.retryAfter,
          };
        }
      },
    );
    const [r] = results[0];
    if ('ok' in r) return r.ok;
    throw new HostedFailure(r.error);
  }

  /** One text: `POST /v1/process`, once. */
  async #processOnce(item: HostedItem, deadline: number): Promise<Attempt<HostedVerdict>> {
    try {
      const verdict = await this.#call(
        'POST',
        '/v1/process',
        { json: JSON.stringify(requestBody(item)) },
        false,
        async (resp) => {
          if (resp.status !== 200) throw new HostedFailure('hosted.invalid');
          return parseResult(await readBody(resp));
        },
        deadline,
      );
      return { answers: [{ ok: verdict }], retryAfter: null };
    } catch (e) {
      const f = failureOf(e);
      return {
        answers: [{ failed: { error: f.signal, transient: f.transient } }],
        retryAfter: f.retryAfter,
      };
    }
  }

  /**
   * Several texts, once, holding one of the `HostedSlots`: one verdict (or error) per item, in
   * order; unanswered items are invalid. A stream that gets no slot by `room` before the deadline
   * is a timeout, never sent.
   */
  async #streamOnce(
    items: readonly HostedItem[],
    deadline: number,
    room: number,
  ): Promise<Attempt<HostedVerdict>> {
    const release = await this.#slots.acquire(deadline - room);
    if (release === null)
      return {
        answers: items.map(() => ({ failed: { error: 'hosted.timeout', transient: false } })),
        retryAfter: null,
      };
    try {
      return await this.#streamHeld(items, deadline);
    } finally {
      release();
    }
  }

  async #streamHeld(
    items: readonly HostedItem[],
    deadline: number,
  ): Promise<Attempt<HostedVerdict>> {
    const ndjson = items.map((i) => `${JSON.stringify(requestBody(i))}\n`).join('');
    const results: Attempt<HostedVerdict>['answers'] = [];
    const settled = (error: HostedErrorSignal) => ({ failed: { error, transient: false } });
    try {
      await this.#call(
        'POST',
        '/v1/process/stream',
        { ndjson },
        false,
        async (resp, timedOut) => {
          if (resp.status !== 200) throw new HostedFailure('hosted.invalid');
          const reader = new EventReader();
          let done = false;
          try {
            await readStream(resp, (text) => {
              for (const event of reader.push(text)) {
                if (done || results.length >= items.length) break;
                if (event.name === 'verdict') {
                  try {
                    results.push({ ok: parseResult(event.data) });
                  } catch {
                    results.push(settled('hosted.invalid'));
                  }
                } else if (event.name === 'error') results.push({ failed: itemFailed(event.data) });
                else if (event.name === 'done') done = true;
                // Signals arrive with the verdict too; unknown events are additive growth.
              }
              return !done && results.length < items.length;
            });
          } catch {
            // A broken or timed-out stream: what arrived stands, the rest failed the same way (an
            // answer had begun: not asked again).
            const signal = timedOut() ? 'hosted.timeout' : 'hosted.unreachable';
            while (results.length < items.length) results.push(settled(signal));
          }
          // A stream that ended because the deadline cut it was not answered in time.
          if (timedOut())
            while (results.length < items.length) results.push(settled('hosted.timeout'));
        },
        deadline,
      );
    } catch (e) {
      const f = failureOf(e);
      return {
        answers: items.map(() => ({ failed: { error: f.signal, transient: f.transient } })),
        retryAfter: f.retryAfter,
      };
    }
    // An item the stream never answered was never judged: never an allow.
    while (results.length < items.length) results.push(settled('hosted.invalid'));
    return { answers: results, retryAfter: null };
  }

  /**
   * One HTTP attempt by `deadline` (a `performance.now()` time), the answer read by `read` inside
   * it. A status of 400 or more is classified (429 and 503 transient, with their `Retry-After`); a
   * transport failure is unreachable (transient when the connection was reset before an answer;
   * timeout when the deadline cut it). Redirects are refused.
   */
  async #call<T>(
    method: 'GET' | 'POST',
    path: string,
    body: { json?: string; ndjson?: string; etag?: string | null },
    sync: boolean,
    read: (resp: Response, timedOut: () => boolean) => Promise<T>,
    deadline: number,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1, deadline - performance.now()));
    const headers: Record<string, string> = {
      authorization: this.#authorization,
      'user-agent': 'archangel-aam (hybrid)',
    };
    if (body.json !== undefined) {
      headers['content-type'] = 'application/json';
      headers.accept = 'application/json';
    } else if (body.ndjson !== undefined) {
      headers['content-type'] = 'application/x-ndjson';
      headers.accept = 'text/event-stream';
    } else headers.accept = 'application/json';
    if (body.etag) headers['if-none-match'] = body.etag;
    try {
      let resp: Response;
      try {
        resp = await this.#fetch(`${this.#base}${path}`, {
          method,
          headers,
          body: body.json ?? body.ndjson,
          redirect: 'manual',
          signal: controller.signal,
        });
      } catch (e) {
        if (controller.signal.aborted) throw new HostedFailure('hosted.timeout');
        throw new HostedFailure('hosted.unreachable', isReset(e));
      }
      if (resp.status >= 400) {
        // A 402 or a 403 says more in its body (`plan_required`; a page the gate did
        // not write), read under the call's own deadline; any other refused body is dropped.
        let refusedBody: string | null = null;
        if (resp.status === 402 || resp.status === 403) {
          refusedBody = await errorBody(resp);
          if (controller.signal.aborted) throw new HostedFailure('hosted.timeout');
        } else await resp.body?.cancel().catch(() => undefined);
        throw new HostedFailure(
          classifyResponse(resp.status, sync, refusedBody),
          transientStatus(resp.status),
          retryAfterMs(resp.headers.get('retry-after')),
        );
      }
      try {
        return await read(resp, () => controller.signal.aborted);
      } catch (e) {
        // An answer cut by the deadline (a partial body that fails to parse, say) is a timeout.
        if (controller.signal.aborted) throw new HostedFailure('hosted.timeout');
        if (e instanceof HostedFailure) throw e;
        throw new HostedFailure('hosted.unreachable');
      }
    } finally {
      clearTimeout(timer);
    }
  }

  toJSON(): { hostedGate: true } {
    return { hostedGate: true };
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return '[HttpHostedGate]';
  }
}

function failureOf(e: unknown): HostedFailure {
  return e instanceof HostedFailure && isHostedSignal(e.signal)
    ? e
    : new HostedFailure('hosted.unreachable');
}

/** A connection reset or closed before any answer (`node:http`'s codes, or undici's under `cause`). */
function isReset(e: unknown): boolean {
  const codes = new Set(['ECONNRESET', 'EPIPE', 'ECONNABORTED', 'UND_ERR_SOCKET']);
  const code = (v: unknown) =>
    typeof v === 'object' && v !== null && 'code' in v ? v.code : undefined;
  const cause = typeof e === 'object' && e !== null && 'cause' in e ? e.cause : undefined;
  return [code(e), code(cause)].some((c) => typeof c === 'string' && codes.has(c));
}

/** Read a response body as text, at most `MAX_ANSWER_BYTES`. */
async function readBody(resp: Response): Promise<string> {
  let text = '';
  await readStream(resp, (chunk) => {
    text += chunk;
    return true;
  });
  return text;
}

/** Feed a body's text to `each` until it returns false, the body ends, or the cap is reached. */
async function readStream(resp: Response, each: (text: string) => boolean): Promise<void> {
  if (!resp.body) return;
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let read = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        each(decoder.decode());
        break;
      }
      read += value.byteLength;
      if (read > MAX_ANSWER_BYTES) break; // what was read is cut off: not a usable answer
      if (!each(decoder.decode(value, { stream: true }))) break;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}
