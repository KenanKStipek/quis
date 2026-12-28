// conformance/aam/hybrid.json (docs/aam-plugin.md §1): every section, as aam-core's
// `hybrid_pure_vectors` and `hybrid_request_vectors` and quis's config tests run them.

import { readFileSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import {
  Aam,
  EngineError,
  HOSTED_CHUNK_CHARS,
  HOSTED_PROBE_CHARS,
  HOSTED_SIGNALS,
  Hybrid,
  boundaryProbes,
  syncedTermsOk,
  WITHHELD_TEXT,
  resolveConfig,
  chunks,
  merge,
  mergeTerms,
  openPasses,
  rejectionText,
  targetModel,
  type Action,
  type HostedVerdict,
  type AamConfig,
  type AamRequest,
  type ConfigError,
  type Engine,
  type HostedGate,
  type HostedItem,
  type HostedResult,
  type JudgeRequest,
  type Verdict,
  type LocalJudgment,
  type HostedErrorSignal,
  MAX_CONCURRENT_STREAMS,
  MAX_RETRIES,
  RETRY_AFTER_CAP_MS,
  RETRY_AFTER_FLOOR_MS,
  RETRY_BACKOFF_MS,
  ALLOWANCE_BYTES_PER_S,
  RETRY_ROOM_MS,
  RETRY_TOTAL_MS,
  retryAfterMs,
  retryRequest,
  transientCode,
  transientStatus,
  withRetries,
  type Attempt,
  type Failed,
  type RetryClock,
} from '../src/index.js';
import {
  BATCH_BYTES,
  BATCH_ITEMS,
  classifyResponse,
  errorForCode,
  loadConfig,
  parseResult,
  HostedFailure,
  TermsSyncer,
  type TermsSyncerOptions,
} from '../src/node.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam');
type Map_ = Record<string, string>;
type HostedVector = {
  action: Action;
  output_prompt: string | null;
  signals: { name: string; span: [number, number] | null }[];
  map: Map_;
  judging_version?: unknown;
};
const body = JSON.parse(readFileSync(join(dir, 'hybrid.json'), 'utf8')) as {
  pending: Record<string, string>;
  supersedes: string[];
  hosted_chunk_chars: number;
  config_cases: {
    name: string;
    file: string | null;
    env: Record<string, string>;
    expected: 'error' | Record<string, unknown>;
    problem: string | null;
  }[];
  target_model_cases: { provider: string; model: string; expected: string | null }[];
  chunk_cases: { text: string; max: number; expected: string[] }[];
  hosted_probe_chars: number;
  probe_cases: { text: string; max: number; overlap: number; expected: string[]; cuts: number[] }[];
  merge_cases: {
    name: string;
    local: { action: Action; output: string; map: Map_; signals: string[] };
    pieces: { text: string; hosted: HostedVector }[];
    probes: { text: string; cut: number; hosted: HostedVector }[];
    expected: 'invalid' | { action: Action; output: string; map: Map_; signals: string[] };
  }[];
  rejection_cases: { signals: string[]; expected: string }[];
  classify_cases: {
    name: string;
    status: number;
    sync: boolean;
    body: string | null;
    expected: string;
  }[];
  open_cases: { signal: HostedErrorSignal; passes: boolean }[];
  request_cases: RequestCase[];
  judging_version_cases: {
    name: string;
    result: Record<string, unknown>;
    expected: string | null;
  }[];
  terms_cases: {
    name: string;
    file: VectorTerm[];
    synced: VectorTerm[];
    expected: 'invalid' | VectorTerm[];
  }[];
  sync_cases: {
    name: string;
    state: 'pending' | 'synced';
    answer: HostedErrorSignal;
    expected: HostedErrorSignal | null;
  }[];
};
// hybrid.json's merge cases continue in the ones reference.py makes, in a file of their own.
const madeByTheReference = JSON.parse(
  readFileSync(join(dir, 'hybrid_generated.json'), 'utf8'),
) as Pick<typeof body, 'merge_cases'>;

/** A vector string, or a generator for `repeat` repeated `times` times. */
type Generated = string | { repeat: string; times: number };
type VectorTerm = { value: Generated; category: Generated };
const generated = (v: Generated): string => (typeof v === 'string' ? v : v.repeat.repeat(v.times));
const terms = (list: VectorTerm[]) =>
  list.map((t) => ({ value: generated(t.value), category: generated(t.category) }));

/** A vector value with each generator in it replaced by its string, and `{concat: […]}` by its strings joined. */
function expanded<T>(v: T): T;
function expanded(v: unknown): unknown {
  if (Array.isArray(v)) return v.map((x: unknown) => expanded(x));
  if (typeof v !== 'object' || v === null) return v;
  const keys = Object.keys(v);
  if (keys.length === 2 && 'repeat' in v && 'times' in v)
    return generated(v as { repeat: string; times: number });
  if (keys.length === 1 && 'concat' in v) return (expanded(v.concat) as string[]).join('');
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, expanded(x)]));
}

type Judged = {
  role: 'user' | 'document';
  raw: string;
  /** `engine_error`: the engine fails on this text. */
  action: Action | 'engine_error';
  output_prompt: string;
  map: Map_;
  signals: string[];
};
type Segment = Judged | { role: 'history'; text: string };
type RequestStep = {
  segments: Segment[];
  hosted: { prompt: string; policy: string; verdict?: HostedVector; error?: string }[];
  expected_hosted: { prompt: string; policy: string }[];
  expected_rejection: string[] | null;
  reply: { text: string; tool_calls: unknown[] };
  expected_sent: string[];
  expected_emitted: string[];
  expected_tainted: boolean;
  expected_reply: { text: string; tool_calls: unknown[] };
};
type RequestCase = {
  name: string;
  fail_mode: 'closed' | 'open';
  sync_problem: HostedErrorSignal | null;
  model: string;
  target_model: string;
  requests: RequestStep[];
};

/** A hosted verdict from the vectors (signals with their UTF-8 byte spans). */
export function hostedVerdict(v: HostedVector): HostedVerdict {
  return {
    action: v.action,
    signals: v.signals.map((s) => ({ name: s.name, span: s.span })),
    outputPrompt: v.output_prompt,
    map: v.map,
    policyId: 'vectors',
    policyVersion: '1',
    termsVersion: 0,
    rulePack: null,
    // As `parseResult` reads it from the wire.
    judgingVersion: parseResult(JSON.stringify(wireOf(v))).judgingVersion,
  };
}

/** A vector's hosted verdict as `/v1/process` would send it. */
function wireOf(v: HostedVector): Record<string, unknown> {
  const wire: Record<string, unknown> = {
    action: v.action,
    output_prompt: v.output_prompt,
    signals: v.signals.map((s) => ({ name: s.name, span: s.span })),
    obfuscation_map: v.map,
    policy_id: 'vectors',
    policy_version: '1',
  };
  if ('judging_version' in v) wire.judging_version = v.judging_version;
  return wire;
}

/** The vectors' local engine: one judgment per (policy, raw text). */
class VectorEngine implements Engine {
  readonly name = 'vectors';
  readonly #judgments = new Map<string, Judged>();
  constructor(steps: RequestStep[]) {
    for (const r of steps)
      for (const seg of r.segments)
        if (seg.role !== 'history')
          this.#judgments.set(
            `${seg.role === 'user' ? 'aam.user' : 'aam.document'}\u0000${seg.raw}`,
            seg,
          );
  }
  async judge(request: JudgeRequest): Promise<Verdict> {
    const seg = this.#judgments.get(`${request.policy}\u0000${request.text}`);
    if (!seg) throw new Error('no judgment in the vectors for this segment');
    if (seg.action === 'engine_error') throw new EngineError('engine trapped: RuntimeError');
    return {
      action: seg.action,
      riskScore: 0,
      signals: seg.signals.map((name) => ({
        category: name.split('.')[0],
        name,
        span: null,
        score: 0.5,
      })),
      outputPrompt: seg.action === 'reject' ? null : seg.output_prompt,
      obfuscationMap: Object.keys(seg.map).length > 0 ? seg.map : null,
      policyId: request.policy,
      policyVersion: 'vectors',
    };
  }
}

/** The hosted gate's answers from the vectors, by (policy, prompt); records every call's items. */
class VectorGate implements HostedGate {
  answers = new Map<string, RequestStep['hosted'][number]>();
  calls: HostedItem[][] = [];
  async judge(items: readonly HostedItem[]): Promise<HostedResult[]> {
    this.calls.push([...items]);
    return items.map((item) => {
      const answer = this.answers.get(`${item.policyId}\u0000${item.prompt}`);
      if (!answer) throw new Error('no hosted answer in the vectors');
      return answer.verdict
        ? { verdict: hostedVerdict(answer.verdict) }
        : ({ error: answer.error } as HostedResult);
    });
  }
}

describe('hybrid.json judging_version_cases', () => {
  for (const c of body.judging_version_cases)
    it(c.name, () => {
      const v = parseResult(JSON.stringify(c.result));
      expect(v.judgingVersion, c.name).toBe(c.expected);
      expect(v.action).toBe('allow');
    });
});

describe('hybrid.json request_cases', () => {
  for (const c of expanded(body.request_cases)) {
    it(c.name, async () => {
      const gate = new VectorGate();
      const hybrid = new Hybrid({ gate, sync: c.sync_problem !== null });
      if (c.sync_problem !== null) hybrid.syncFailed(c.sync_problem);
      const aam = new Aam({
        engine: new VectorEngine(c.requests),
        config: resolveConfig({ flags: { failMode: c.fail_mode } }),
        hybrid,
      });
      for (const [i, r] of c.requests.entries()) {
        const where = `${c.name} #${i}`;
        gate.answers = new Map(r.hosted.map((h) => [`${h.policy}\u0000${h.prompt}`, h]));
        gate.calls = [];
        let newest = -1;
        r.segments.forEach((s, j) => {
          if (s.role === 'user') newest = j;
        });
        const walk = async (request: AamRequest) => {
          const sent: string[] = [];
          let rejection: string[] | null = null;
          for (const [j, seg] of r.segments.entries()) {
            if (seg.role === 'history') sent.push(request.history(seg.text));
            else if (seg.role === 'document') sent.push(await request.document(seg.raw));
            else {
              const out = await request.user(seg.raw, { newest: j === newest });
              if (out.kind === 'rejected') rejection = out.signals;
              else sent.push(out.text);
            }
          }
          return { sent: rejection ? [] : sent, rejection };
        };
        const request = aam.request({ targetModel: targetModel('anthropic', c.model) });
        await request.gather(walk);
        const { sent, rejection } = await walk(request);
        expect(rejection, where).toEqual(r.expected_rejection);
        expect(gate.calls.length, `${where}: one call per request`).toBe(
          r.expected_hosted.length > 0 ? 1 : 0,
        );
        expect(
          gate.calls.flat().map((item) => ({ prompt: item.prompt, policy: item.policyId })),
          where,
        ).toEqual(r.expected_hosted);
        for (const item of gate.calls.flat()) expect(item.targetModel, where).toBe(c.target_model);
        expect(sent, where).toEqual(r.expected_sent);
        expect([...request.emitted].sort(), where).toEqual(r.expected_emitted);
        expect(aam.tainted, where).toBe(r.expected_tainted);
        const restore = request.restore();
        expect(restore.text(r.reply.text), where).toBe(r.expected_reply.text);
        expect(
          r.reply.tool_calls.map((t) => restore.toolJson(t)),
          where,
        ).toEqual(r.expected_reply.tool_calls);
      }
    });
  }
  it('withholds with the shared marker', () =>
    expect(WITHHELD_TEXT).toBe('[withheld by Archangel Michael]'));
});

describe('hybrid.json', () => {
  it('has no pending reason for TypeScript', () => {
    expect(Object.keys(body.pending)).not.toContain('typescript');
  });

  it('hosted_chunk_chars', () => expect(body.hosted_chunk_chars).toBe(HOSTED_CHUNK_CHARS));

  const setting = (c: AamConfig, key: string): unknown =>
    ({
      'policies.user': c.policies.user,
      'remote.url': c.remote.url,
      'remote.api_key_env': c.remote.apiKeyEnv,
      'remote.timeout_ms': c.remote.timeoutMs,
      'remote.sync': c.remote.sync,
    })[key];
  for (const c of body.config_cases) {
    it(`config: ${c.name}`, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-hybrid-'));
      const env: Record<string, string> = { HOME: dir, ...c.env };
      if (c.file !== null) {
        await writeFile(join(dir, 'c.yaml'), c.file);
        env.QUIS_CONFIG = join(dir, 'c.yaml');
      }
      if (c.expected === 'error') {
        const error = await loadConfig({ env }).then(
          () => undefined,
          (e: unknown) => e as ConfigError,
        );
        if (c.problem === null) expect(error?.problems, c.name).toHaveLength(1);
        else expect(error?.problems, c.name).toEqual([c.problem]);
        // Problems never quote the URL.
        for (const never of ['example.com', 'secret', '127.0.0.1', '10.0.0.5', '[::1]'])
          expect(error?.problems[0], c.name).not.toContain(never);
      } else {
        const config = await loadConfig({ env });
        for (const [key, value] of Object.entries(c.expected))
          expect(setting(config, key), `${c.name}: ${key}`).toEqual(value);
      }
    });
  }

  for (const c of body.target_model_cases) {
    it(`target_model(${JSON.stringify(c.provider)}, ${JSON.stringify(c.model)})`, () =>
      expect(targetModel(c.provider, c.model)).toBe(c.expected));
  }

  for (const [i, c] of body.chunk_cases.entries()) {
    it(`chunks #${i} (max ${c.max})`, () => expect(chunks(c.text, c.max)).toEqual(c.expected));
  }

  it('hosted_probe_chars', () => expect(body.hosted_probe_chars).toBe(HOSTED_PROBE_CHARS));
  for (const [i, c] of body.probe_cases.entries()) {
    it(`probes #${i} (max ${c.max}, overlap ${c.overlap})`, () =>
      expect(boundaryProbes(c.text, c.max, c.overlap)).toEqual(
        c.expected.map((text, k) => ({ text, cut: c.cuts[k] })),
      ));
  }

  for (const c of [...body.merge_cases, ...madeByTheReference.merge_cases]) {
    it(`merge: ${c.name}`, () => {
      const local: LocalJudgment = { ...c.local };
      const got = merge(
        local,
        c.pieces.map((p) => ({ text: p.text, verdict: hostedVerdict(p.hosted) })),
        c.probes.map((p) => ({ text: p.text, cut: p.cut, verdict: hostedVerdict(p.hosted) })),
      );
      // The vectors pin the judgment as sent; a key's member categories (§4.5), and which are own words, are kept beside it.
      const judgment =
        typeof got === 'string' ? got : { ...got, members: undefined, ownWords: undefined };
      expect(judgment).toEqual(c.expected === 'invalid' ? 'hosted.invalid' : c.expected);
    });
  }

  for (const c of body.rejection_cases) {
    it(`rejection: ${c.signals.join(', ')}`, () =>
      expect(rejectionText(c.signals)).toBe(c.expected));
  }

  // A refused call's signal by its status and its body (402 plan_required, an edge's 403).
  it('has the classify cases', () => expect(body.classify_cases.length).toBeGreaterThanOrEqual(15));
  for (const c of body.classify_cases) {
    it(`classify: ${c.name}`, () =>
      expect(classifyResponse(c.status, c.sync, c.body)).toBe(c.expected));
  }

  // What `fail_mode: open` sends the local verdict through: every signal, each once.
  it('open_cases', () =>
    expect(HOSTED_SIGNALS.map((signal) => ({ signal, passes: openPasses(signal) }))).toEqual(
      body.open_cases,
    ));

  for (const c of body.terms_cases) {
    it(`terms: ${c.name}`, () => {
      const hybrid = new Hybrid({ gate: new VectorGate(), sync: true });
      const synced = terms(c.synced);
      const applied = hybrid.applySyncedTerms(1, synced);
      if (c.expected === 'invalid') {
        // Nothing of it applies, and there is still no copy.
        expect(syncedTermsOk(synced)).toBe(false);
        expect(applied).toBe('hosted.invalid');
        expect(hybrid.termsVersion).toBeNull();
        expect(hybrid.snapshot().synced).toEqual([]);
        return;
      }
      expect(applied).toBe(true);
      expect(mergeTerms(terms(c.file), hybrid.snapshot().synced)).toEqual(terms(c.expected));
    });
  }

  // The problem a failed policy-sync read leaves (a first sync lost to a 429 names it),
  // through the syncer itself; hosted.invalid there is a list over the hosted API's limits.
  it('has the sync cases', () => expect(body.sync_cases.length).toBeGreaterThanOrEqual(22));
  for (const c of body.sync_cases) {
    it(`sync: ${c.name}`, async () => {
      const hybrid = new Hybrid({ gate: new VectorGate(), sync: true });
      if (c.state === 'synced') expect(hybrid.applySyncedTerms(1, [])).toBe(true);
      const answer = c.answer;
      const client: TermsSyncerOptions['client'] = {
        fetchTerms: () =>
          answer === 'hosted.invalid'
            ? Promise.resolve({
                notModified: false as const,
                termsVersion: 2,
                terms: [{ value: 'Acme', category: 'lower case' }],
                etag: null,
              })
            : Promise.reject(new HostedFailure(answer)),
        fetchPolicies: () => Promise.resolve([]),
      };
      const syncer = new TermsSyncer({
        client,
        hybrid,
        failMode: 'closed',
        warn: () => undefined,
      });
      await syncer.syncOnce();
      expect(hybrid.snapshot().problem).toBe(c.expected);
    });
  }
});

// Retries (decided 2026-11-14), as aam-core's `hybrid_retry_vectors` runs them: the constants,
// Retry-After, and the retry loop over a virtual clock, each attempt's answer classified as the
// transport classifies it.
type RetryAnswer =
  | {
      status: number;
      retry_after?: string | null;
      body?: string;
      items?: ('verdict' | { code: string })[];
      took_ms?: number;
    }
  | { transport: 'reset' | 'unreachable' | 'timeout'; took_ms?: number };
const retries = body as unknown as {
  hosted_retry: Record<string, number>;
  retry_after_cases: { value: string | null; expected: number | null }[];
  retry_cases: {
    name: string;
    items: number;
    deadline_ms: number;
    jitter: number[];
    sync: boolean;
    answers: RetryAnswer[];
    expected: { sent: number[][]; waits: number[]; results: string[]; retries: number };
  }[];
  request_retry_cases: {
    name: string;
    batches: number[];
    batch_bytes: number[];
    timeout_ms: number;
    outer_deadline_ms: number | null;
    jitter: number[];
    answers: RetryAnswer[];
    expected: {
      sent: [number, number[]][];
      waits: number[];
      results: string[][];
      retries: number;
    };
  }[];
};

/** A virtual clock: time passes only by the attempts' took_ms and the waits; the case's jitter. */
function vectorClock(jitter: number[]) {
  const state = { now: 0, waits: [] as number[] };
  const clock: RetryClock = {
    elapsedMs: () => state.now,
    sleep: (ms) => {
      state.waits.push(ms);
      state.now += ms;
      return Promise.resolve();
    },
    jitter: (retry) => jitter[retry] ?? 0,
  };
  return { state, clock };
}

/**
 * One attempt's answer from a vector, classified as the transport classifies it; one that would
 * come after `deadline` is cut there, a timeout, as the transports cut it.
 */
function vectorAttempt(
  a: RetryAnswer,
  pending: number,
  sync: boolean,
  deadline: number,
  state: { now: number },
): Attempt<null> {
  const all = (failed: Failed, retryAfter: number | null = null): Attempt<null> => ({
    answers: Array.from({ length: pending }, () => ({ failed })),
    retryAfter,
  });
  if ((a.took_ms ?? 0) > deadline - state.now) {
    state.now = deadline;
    return all({ error: 'hosted.timeout', transient: false });
  }
  state.now += a.took_ms ?? 0;
  if ('transport' in a)
    return all({
      error: a.transport === 'timeout' ? 'hosted.timeout' : 'hosted.unreachable',
      transient: a.transport === 'reset',
    });
  if (a.status !== 200)
    return all(
      {
        error: classifyResponse(a.status, sync, a.body ?? null),
        transient: transientStatus(a.status),
      },
      retryAfterMs(a.retry_after ?? null),
    );
  const items = a.items ?? Array.from({ length: pending }, () => 'verdict' as const);
  return {
    answers: items.map((i) =>
      i === 'verdict'
        ? { ok: null }
        : { failed: { error: errorForCode(i.code), transient: transientCode(i.code) } },
    ),
    retryAfter: null,
  };
}

describe('hybrid.json retries', () => {
  it('hosted_retry', () =>
    expect(retries.hosted_retry).toEqual({
      retry_after_cap_ms: RETRY_AFTER_CAP_MS,
      retry_after_floor_ms: RETRY_AFTER_FLOOR_MS,
      batch_items: BATCH_ITEMS,
      batch_bytes: BATCH_BYTES,
      allowance_bytes_per_s: ALLOWANCE_BYTES_PER_S,
      backoff_ms: RETRY_BACKOFF_MS,
      total_ms: RETRY_TOTAL_MS,
      room_ms: RETRY_ROOM_MS,
      max_retries: MAX_RETRIES,
      max_streams: MAX_CONCURRENT_STREAMS,
    }));
  for (const c of retries.retry_after_cases)
    it(`retry_after ${JSON.stringify(c.value)}`, () =>
      expect(retryAfterMs(c.value)).toBe(c.expected));
  it('has the retry cases', () => {
    expect(retries.retry_cases.length).toBeGreaterThanOrEqual(20);
    expect(retries.request_retry_cases.length).toBeGreaterThanOrEqual(6);
  });
  for (const c of retries.retry_cases) {
    it(`retry: ${c.name}`, async () => {
      const { state, clock } = vectorClock(c.jitter);
      const sent: number[][] = [];
      let next = 0;
      const got = await withRetries<null>(c.items, c.deadline_ms, clock, (pending) => {
        sent.push([...pending]);
        return Promise.resolve(
          vectorAttempt(c.answers[next++], pending.length, c.sync, c.deadline_ms, state),
        );
      });
      expect(got.results.map((r) => ('ok' in r ? 'verdict' : r.error))).toEqual(c.expected.results);
      expect(sent).toEqual(c.expected.sent);
      expect(state.waits).toEqual(c.expected.waits);
      expect(got.retries).toBe(c.expected.retries);
      expect(next).toBe(c.answers.length);
    });
  }
  for (const c of retries.request_retry_cases) {
    it(`request retry: ${c.name}`, async () => {
      const { state, clock } = vectorClock(c.jitter);
      const sent: [number, number[]][] = [];
      let next = 0;
      const batches = c.batches.map((items, b) => ({ items, bytes: c.batch_bytes[b] }));
      const got = await retryRequest<null>(
        batches,
        c.timeout_ms,
        c.outer_deadline_ms,
        clock,
        (batch, pending, deadline) => {
          sent.push([batch, [...pending]]);
          return Promise.resolve(
            vectorAttempt(c.answers[next++], pending.length, false, deadline, state),
          );
        },
      );
      expect(got.results.map((b) => b.map((r) => ('ok' in r ? 'verdict' : r.error)))).toEqual(
        c.expected.results,
      );
      expect(sent).toEqual(c.expected.sent);
      expect(state.waits).toEqual(c.expected.waits);
      expect(got.retries).toBe(c.expected.retries);
      expect(next).toBe(c.answers.length);
    });
  }
});
