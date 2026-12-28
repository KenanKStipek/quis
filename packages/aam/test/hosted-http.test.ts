// Hybrid mode's transport and sync (`@archangelmichael/aam/node`): the contract's fixtures, the wire
// against a mock hosted gate, every failure mode, the timeout, the key and policy sync.

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import nodeHttp from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  Aam,
  Hybrid,
  MAX_CONCURRENT_STREAMS,
  resolveConfig,
  type AamRequest,
  type HostedItem,
} from '../src/index.js';
import {
  BATCH_BYTES,
  HostedSlots,
  HttpHostedGate,
  SYNC_INTERVAL_MS,
  SYNC_BACKOFF_MS,
  SYNC_RETRY_MS,
  TermsSyncer,
  attachHybrid,
  batches,
  classifyResponse,
  classifyStatus,
  itemError,
  loadAam,
  parseJudgingVersion,
  parsePolicies,
  parseResult,
  parseTerms,
  requestBody,
} from '../src/node.js';
import { transientCode, transientStatus } from '../src/index.js';
import { directFetch } from '../src/direct-fetch.js';
import { MockObfuscatingEngine, RULE_PHRASE } from '../src/testing.js';
import { startMockHostedGate, type MockHostedServer } from '../src/testing-node.js';

// The contract's fixtures, as copied for quis (apps/cli checks the copies against
// packages/api-contract byte for byte): the public quis tree has only the copies.
const here = dirname(fileURLToPath(import.meta.url));
const FIXTURES = join(here, '../../../apps/cli/tests/fixtures/contract');
const CONTRACT = join(here, '../../../packages/api-contract/fixtures');
const fixture = (name: string) => readFileSync(join(FIXTURES, name), 'utf8');
const KEY = 'qk_test_CANARYKEY_0123456789';
const item = (prompt: string, targetModel: string | null = null): HostedItem => ({
  prompt,
  policyId: 'aam.user',
  targetModel,
});

describe('the contract', () => {
  it('every ProcessResult fixture parses', () => {
    const names = readdirSync(FIXTURES).filter((n) => n.startsWith('ProcessResult.'));
    expect(names.length).toBeGreaterThanOrEqual(5);
    for (const name of names) {
      const v = parseResult(fixture(name));
      expect(v.action === 'reject', name).toBe(v.outputPrompt === null);
    }
    const pack = parseResult(fixture('ProcessResult.rule_pack.json'));
    expect(pack.rulePack).toEqual({ id: 'claude', version: '2026.10.02-1' });
    expect(pack.signals[0].span).toEqual([8, 22]);
    expect(Object.keys(parseResult(fixture('ProcessResult.obfuscate.json')).map)).toHaveLength(2);
  });

  it('every result carries its judging version; one without the field has none', () => {
    const fixed = `jv1-${'0'.repeat(64)}`;
    for (const name of readdirSync(FIXTURES).filter((n) => n.startsWith('ProcessResult.')))
      expect(parseResult(fixture(name)).judgingVersion, name).toBe(fixed);
    const before = JSON.parse(fixture('ProcessResult.allow.json')) as Record<string, unknown>;
    delete before.judging_version;
    expect(parseResult(JSON.stringify(before)).judgingVersion).toBeNull();
    // A value not of the contract's form is none, and the verdict still stands.
    const odd = parseResult(JSON.stringify({ ...before, judging_version: 'two words' }));
    expect([odd.judgingVersion, odd.action]).toEqual([null, 'allow']);
    expect(parseJudgingVersion(fixture('JudgingVersion.json'))).toBe(fixed);
    for (const bad of ['', '{}', '{"judging_version": null}', '{"judging_version": "a b"}', '[]'])
      expect(() => parseJudgingVersion(bad), bad).toThrow('hosted.invalid');
  });

  it('the sync fixtures parse; a key without the sync scope is a 403', () => {
    expect(parseTerms(fixture('TermList.json'))).toEqual({
      termsVersion: 1,
      terms: [{ value: 'Project Falcon', category: 'CODENAME' }],
    });
    expect(parsePolicies(fixture('PolicySummary.list.json'))).toEqual([
      { policyId: 'strict-inbound', latestVersion: 2, publishedVersion: 2 },
    ]);
    expect(() => parseTerms('{}')).toThrow('hosted.invalid');
    expect(() => parsePolicies('{}')).toThrow('hosted.invalid');
    expect(fixture('Error.403_scope_sync.json')).toContain('policy sync');
    expect(classifyStatus(403, true)).toBe('hosted.sync_forbidden');
  });

  it('answers that cannot be used are invalid', () => {
    for (const bad of [
      '',
      '{}',
      '<html>',
      '{"action":"allow","policy_id":"p","policy_version":"1"}',
      '{"action":"bless","output_prompt":"x","policy_id":"p","policy_version":"1"}',
      '{"action":"allow","output_prompt":"x","policy_id":"p","policy_version":"1","signals":[{"span":[0,1]}]}',
    ])
      expect(() => parseResult(bad), bad).toThrow('hosted.invalid');
  });

  it('statuses and stream item errors map to kinds', () => {
    expect(
      [401, 403, 402, 408, 504, 413, 429, 503, 500, 400, 302].map((s) => classifyStatus(s, false)),
    ).toEqual([
      'hosted.unauthorized',
      'hosted.unauthorized',
      'hosted.paused',
      'hosted.timeout',
      'hosted.timeout',
      'hosted.too_large',
      'hosted.rate_limited',
      'hosted.unavailable',
      'hosted.invalid', // the gate failed on the text: not a gate that is away
      'hosted.refused',
      'hosted.refused',
    ]);
    expect(classifyStatus(500, true)).toBe('hosted.unavailable');
    expect(itemError('{"code":"internal","message":"judging failed"}')).toBe('hosted.invalid');
    expect(classifyStatus(401, true)).toBe('hosted.unauthorized');
    const asItem = (name: string) => fixture(name).replace('"error"', '"message"');
    expect(itemError(asItem('Error.402_hosted_paused.json'))).toBe('hosted.paused');
    expect(itemError(asItem('Error.408_timeout.json'))).toBe('hosted.timeout');
    expect(itemError(asItem('Error.413_prompt_too_long.json'))).toBe('hosted.too_large');
    expect(
      itemError('{"code":"invalid_request","message":"malformed JSON at line 1 column 3"}'),
    ).toBe('hosted.refused');
    expect(itemError('{"code":"rate_limited","message":"x"}')).toBe('hosted.rate_limited');
    expect(itemError('{"code":"not_ready","message":"x"}')).toBe('hosted.unavailable');
    // The stable code decides, never the message's words.
    expect(itemError('{"code":"invalid_request","message":"hosted processing is paused"}')).toBe(
      'hosted.refused',
    );
    expect(itemError('{"message":"hosted processing is paused"}')).toBe('hosted.refused');
    expect(itemError('not json')).toBe('hosted.refused');
  });

  // The contract's narrower codes on 429 and 503 (the team routes', which this
  // client never calls) are read by their status, as any code added later: rate limited or
  // unavailable, and asked again. On a stream item, where the gate never sends them, an unknown code
  // is refused and not asked again, as before.
  it('a narrower code on a 429 or a 503 is read by its status, and asked again', () => {
    for (const [status, code, signal] of [
      [429, 'invites_free_pool', 'hosted.rate_limited'],
      [503, 'clerk_busy', 'hosted.unavailable'],
      [503, 'invites_full', 'hosted.unavailable'],
      [503, 'invites_busy', 'hosted.unavailable'],
      [503, 'team_not_configured', 'hosted.unavailable'],
    ] as const) {
      const body = JSON.stringify({ code, error: 'x' });
      for (const sync of [false, true])
        expect(classifyResponse(status, sync, body), code).toBe(signal);
      expect(transientStatus(status), code).toBe(true);
      expect(itemError(JSON.stringify({ code, message: 'x' })), code).toBe('hosted.refused');
      expect(transientCode(code), code).toBe(false);
    }
  });

  it('the request body carries the text, the policy and the target model only', () => {
    expect(requestBody(item('use SECRET_1', 'anthropic/claude-opus-5-5'))).toEqual({
      prompt: 'use SECRET_1',
      policy_id: 'aam.user',
      target_model: 'anthropic/claude-opus-5-5',
    });
    expect(Object.keys(requestBody(item('x')))).toEqual(['prompt', 'policy_id']);
  });

  it('batches bound items and bytes', () => {
    const many = Array.from({ length: 150 }, () => item('x'.repeat(10)));
    expect(batches(many).map((b) => b.length)).toEqual([64, 64, 22]);
    const big = [3 * 1024 * 1024, 3 * 1024 * 1024, BATCH_BYTES + 1].map((n) => item('x'.repeat(n)));
    expect(batches(big).map((b) => b.length)).toEqual([1, 1, 1]);
    expect(batches([])).toEqual([]);
  });

  // Not among quis's copies: the monorepo's contract only.
  it.skipIf(!existsSync(join(CONTRACT, 'stream.ndjson.sse')))(
    "the stream fixture's events are read in order",
    async () => {
      const body = readFileSync(join(CONTRACT, 'stream.ndjson.sse'), 'utf8');
      const fakeFetch = (async () =>
        new Response(body, {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        })) as unknown as typeof fetch;
      const gate = new HttpHostedGate({
        url: 'https://gate.example',
        apiKey: KEY,
        timeoutMs: 1000,
        fetch: fakeFetch,
      });
      const results = await gate.judge([item('a'), item('b'), item('c'), item('d')]);
      expect(results.map((r) => ('verdict' in r ? r.verdict.action : r.error))).toEqual([
        'obfuscate',
        'hosted.refused',
        'censor',
        'hosted.invalid', // never answered: never an allow
      ]);
    },
  );
});

describe('a stream the gate ended', () => {
  // Past its lifetime, unread past its idle timeout, or at its instance's drain (SIGTERM), the gate
  // answers each item it did not judge `not_ready`, then `end` instead of `done` (its own
  // fixtures). Not among quis's copies: the monorepo's contract only.
  // Skipped, not passed, where the contract is absent (the quis export).
  for (const name of ['stream.ended.sse', 'stream.shutdown.sse']) {
    it.skipIf(!existsSync(join(CONTRACT, name)))(
      `${name} is asked again for its unjudged items`,
      async () => {
        const ended = readFileSync(join(CONTRACT, name), 'utf8');
        const v = JSON.stringify(JSON.parse(fixture('ProcessResult.allow.json')));
        const answered = `event: verdict\nid: 0\ndata: ${v}\n\nevent: verdict\nid: 1\ndata: ${v}\n\nevent: done\ndata: {}\n\n`;
        const seen: string[] = [];
        const fakeFetch = ((url: string | URL) => {
          seen.push(String(url));
          return Promise.resolve(
            new Response(seen.length === 1 ? ended : answered, {
              status: 200,
              headers: { 'content-type': 'text/event-stream' },
            }),
          );
        }) as unknown as typeof fetch;
        const gate = new HttpHostedGate({
          url: 'https://gate.example',
          apiKey: KEY,
          timeoutMs: 5000,
          fetch: fakeFetch,
        });
        const { results, retries } = await gate.judgeCounted([item('first'), item('second')]);
        expect(results.map((r) => 'verdict' in r)).toEqual([true, true]);
        expect(retries).toBe(1);
        expect(seen.map((u) => new URL(u).pathname)).toEqual([
          '/v1/process/stream',
          '/v1/process/stream',
        ]);
      },
    );
  }

  it.skipIf(!existsSync(join(CONTRACT, 'stream.shutdown.sse')))(
    'a stream the drain cut after its first item asks again for the second only',
    async () => {
      const shutdown = readFileSync(join(CONTRACT, 'stream.shutdown.sse'), 'utf8');
      const notReady = shutdown.split('\n\n').find((e) => e.includes('id: 1')) ?? '';
      const v = JSON.stringify(JSON.parse(fixture('ProcessResult.allow.json')));
      const cut = `event: verdict\nid: 0\ndata: ${v}\n\n${notReady}\n\nevent: end\ndata: {"reason":"shutdown"}\n\n`;
      const seen: { path: string; body: string }[] = [];
      const fakeFetch = ((url: string | URL, init?: RequestInit) => {
        seen.push({
          path: new URL(String(url)).pathname,
          body: typeof init?.body === 'string' ? init.body : '',
        });
        return Promise.resolve(
          seen.length === 1
            ? new Response(cut, { status: 200, headers: { 'content-type': 'text/event-stream' } })
            : new Response(v, { status: 200, headers: { 'content-type': 'application/json' } }),
        );
      }) as unknown as typeof fetch;
      const gate = new HttpHostedGate({
        url: 'https://gate.example',
        apiKey: KEY,
        timeoutMs: 5000,
        fetch: fakeFetch,
      });
      const { results, retries } = await gate.judgeCounted([item('first'), item('second')]);
      expect(results.map((r) => 'verdict' in r)).toEqual([true, true]);
      expect(retries).toBe(1);
      expect(seen.map((s) => s.path)).toEqual(['/v1/process/stream', '/v1/process']);
      expect((JSON.parse(seen[1]?.body ?? '{}') as { prompt?: string }).prompt).toBe('second');
    },
  );
});

describe('what a 402 and a 403 say', () => {
  const EDGE_PAGE =
    '<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1></body></html>';
  const answering = (status: number, body: string, contentType = 'application/json') =>
    new HttpHostedGate({
      url: 'https://gate.example',
      apiKey: KEY,
      timeoutMs: 1000,
      fetch: () =>
        Promise.resolve(
          new Response(body, {
            status,
            headers: { 'content-type': contentType },
          }),
        ),
    });
  const one = async (gate: HttpHostedGate) =>
    (await gate.judge([item('hello')])).map((r) => ('verdict' in r ? r.verdict.action : r.error));

  it('402 plan_required is hosted.no_plan, apart from a used-up trial', async () => {
    expect(await one(answering(402, fixture('Error.402_plan_required.json')))).toEqual([
      'hosted.no_plan',
    ]);
    expect(await one(answering(402, fixture('Error.402_hosted_paused.json')))).toEqual([
      'hosted.paused',
    ]);
    await expect(
      answering(402, fixture('Error.402_plan_required.json')).fetchTerms(null),
    ).rejects.toThrow('hosted.no_plan');
    const asItem = fixture('Error.402_plan_required.json').replace('"error"', '"message"');
    expect(itemError(asItem)).toBe('hosted.no_plan');
  });

  it("a stream's whole-request 402 is every item's answer, in one call", async () => {
    let calls = 0;
    const counting = (fixtureName: string) =>
      new HttpHostedGate({
        url: 'https://gate.example',
        apiKey: KEY,
        timeoutMs: 1000,
        fetch: () => {
          calls += 1;
          return Promise.resolve(
            new Response(fixture(fixtureName), {
              status: 402,
              headers: { 'content-type': 'application/json' },
            }),
          );
        },
      });
    const three = [item('a'), item('b'), item('c')];
    const kinds = async (gate: HttpHostedGate) =>
      (await gate.judge(three)).map((r) => ('verdict' in r ? r.verdict.action : r.error));
    expect(await kinds(counting('Error.402_plan_required.json'))).toEqual([
      'hosted.no_plan',
      'hosted.no_plan',
      'hosted.no_plan',
    ]);
    expect(calls).toBe(1);
    expect(await kinds(counting('Error.402_hosted_paused.json'))).toEqual([
      'hosted.paused',
      'hosted.paused',
      'hosted.paused',
    ]);
    expect(calls).toBe(2);
  });

  it("an edge's HTML 403 is hosted.blocked, the gate's scope_missing keeps its meaning", async () => {
    await expect(answering(403, EDGE_PAGE, 'text/html').fetchTerms(null)).rejects.toThrow(
      'hosted.blocked',
    );
    await expect(
      answering(403, fixture('Error.403_scope_sync.json')).fetchTerms(null),
    ).rejects.toThrow('hosted.sync_forbidden');
    expect(await one(answering(403, EDGE_PAGE, 'text/html'))).toEqual(['hosted.blocked']);
    expect(await one(answering(403, ''))).toEqual(['hosted.blocked']);
  });
});

describe('over HTTP (mock hosted gate)', () => {
  let mock: MockHostedServer;
  beforeEach(async () => {
    mock = await startMockHostedGate();
  });
  afterEach(async () => {
    await mock.close();
  });
  const gate = (timeoutMs = 2000) =>
    new HttpHostedGate({ url: `${mock.origin}/`, apiKey: KEY, timeoutMs });

  it('one item to /v1/process, several to /v1/process/stream; only text, policy and model', async () => {
    const [one] = await gate().judge([item(`the ${RULE_PHRASE}`, 'anthropic/claude-opus-5-5')]);
    expect('verdict' in one && one.verdict.outputPrompt).toBe('the [REDACTED]');
    const many = await gate().judge([item('a'), item('b', 'openai/gpt-5')]);
    expect(many.map((r) => 'verdict' in r && r.verdict.action)).toEqual(['allow', 'allow']);
    expect(mock.seen.map((s) => `${s.method} ${s.path}`)).toEqual([
      'POST /v1/process',
      'POST /v1/process/stream',
    ]);
    expect(mock.processBodies()).toEqual([
      {
        prompt: `the ${RULE_PHRASE}`,
        policy_id: 'aam.user',
        target_model: 'anthropic/claude-opus-5-5',
      },
      { prompt: 'a', policy_id: 'aam.user' },
      { prompt: 'b', policy_id: 'aam.user', target_model: 'openai/gpt-5' },
    ]);
    for (const s of mock.seen) {
      expect(s.headers.authorization).toBe(`Bearer ${KEY}`);
      // The key appears in Authorization only.
      const rest = Object.entries(s.headers).filter(([name]) => name !== 'authorization');
      expect(JSON.stringify(rest) + s.body).not.toContain('CANARYKEY');
    }
  });

  // http.setGlobalProxyFromEnv (Node 24 and later) switches the ambient proxy on at run time. Node
  // 22, which the packages support and the public CI's typescript job runs, lacks it, so there
  // this is skipped.
  const runtimeProxy = 'setGlobalProxyFromEnv' in nodeHttp;
  it.skipIf(!runtimeProxy)(
    'ignores ambient proxies, as Rust and Python do (NODE_USE_ENV_PROXY with HTTP_PROXY)',
    async () => {
      const http = await import('node:http');
      const seenByProxy: string[] = [];
      const proxy = http.createServer((req, res) => {
        seenByProxy.push(`${req.method} ${req.url} ${req.headers.authorization ?? ''}`);
        res.writeHead(502).end();
      });
      // Node 24 tunnels even plain http through the proxy (CONNECT); Node 26 forwards the request.
      proxy.on('connect', (req, socket) => {
        seenByProxy.push(`CONNECT ${req.url} ${req.headers['proxy-authorization'] ?? ''}`);
        socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
      });
      await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve));
      const address = proxy.address() as { port: number };
      const proxyUrl = `http://127.0.0.1:${address.port}`;
      // What NODE_USE_ENV_PROXY=1 does at start, at run time: the global agents and fetch's
      // dispatcher take the proxy from these variables, NO_PROXY empty (loopback included).
      const restore = (
        http as unknown as { setGlobalProxyFromEnv: (env: Record<string, string>) => () => void }
      ).setGlobalProxyFromEnv({ HTTP_PROXY: proxyUrl, HTTPS_PROXY: proxyUrl, NO_PROXY: '' });
      try {
        // The global fetch now goes through the proxy (a 502 on Node 26; on Node 24 the refused
        // tunnel leaves it waiting, so it is cut short)…
        await fetch(`${mock.origin}/v1/terms`, { signal: AbortSignal.timeout(1000) }).catch(
          () => undefined,
        );
        const reached = seenByProxy.length;
        expect(reached).toBeGreaterThan(0);
        // …but the hosted gate's calls never do: the key goes only to the gate.
        const [r] = await gate().judge([item('hello')]);
        expect('verdict' in r).toBe(true);
        expect(await gate().judge([item('a'), item('b')])).toHaveLength(2);
        expect(seenByProxy).toHaveLength(reached);
        expect(seenByProxy.join('\n')).not.toContain('CANARYKEY');
        expect(mock.seen.map((s) => s.path)).toEqual(['/v1/process', '/v1/process/stream']);
      } finally {
        restore();
        await new Promise<void>((resolve) => proxy.close(() => resolve()));
      }
    },
  );

  it('every failure mode is a hosted signal, and the key is in none', async () => {
    for (const [status, signal] of [
      [401, 'hosted.unauthorized'],
      [402, 'hosted.paused'],
      [413, 'hosted.too_large'],
      [429, 'hosted.rate_limited'],
      [503, 'hosted.unavailable'],
      [400, 'hosted.refused'],
    ] as const) {
      mock.mode = { kind: 'status', status };
      // 300 ms leaves no room to ask a 429 or a 503 again (the retries have tests of their own).
      expect(await gate(300).judge([item('x')]), String(status)).toEqual([{ error: signal }]);
      expect(await gate(300).judge([item('x'), item('y')]), String(status)).toEqual([
        { error: signal },
        { error: signal },
      ]);
    }
    mock.mode = { kind: 'malformed' };
    expect(await gate().judge([item('x')])).toEqual([{ error: 'hosted.invalid' }]);
    const closed = await startMockHostedGate();
    const origin = closed.origin;
    await closed.close();
    const unreachable = new HttpHostedGate({ url: origin, apiKey: KEY, timeoutMs: 2000 });
    expect(await unreachable.judge([item('x')])).toEqual([{ error: 'hosted.unreachable' }]);
  });

  it('remote.timeout_ms bounds the call', async () => {
    mock.mode = { kind: 'delay', ms: 20_000 };
    const started = Date.now();
    expect(await gate(300).judge([item('x')])).toEqual([{ error: 'hosted.timeout' }]);
    expect(await gate(300).judge([item('x'), item('y')])).toEqual([
      { error: 'hosted.timeout' },
      { error: 'hosted.timeout' },
    ]);
    expect(Date.now() - started).toBeLessThan(18_000);
  });

  it('redirects are never followed: the key never goes elsewhere', async () => {
    const elsewhere = await startMockHostedGate();
    try {
      mock.mode = { kind: 'redirect', location: `${elsewhere.origin}/v1/process` };
      expect(await gate().judge([item('x')])).toEqual([{ error: 'hosted.invalid' }]);
      mock.syncMode = { kind: 'redirect', location: `${elsewhere.origin}/v1/terms` };
      await expect(gate().fetchTerms(null)).rejects.toThrow('hosted.invalid');
      expect(elsewhere.seen).toEqual([]);
    } finally {
      await elsewhere.close();
    }
  });

  it('the judging version: its ETag and 304, the query, a gate without it, a key without process', async () => {
    // A gate before the endpoint: 404, a version the client does not know.
    await expect(gate().fetchJudgingVersion('aam.user', null, null)).rejects.toThrow(
      'hosted.refused',
    );
    mock.judgingVersion = 'jv1-abc';
    expect(
      await gate().fetchJudgingVersion('aam.document', 'anthropic/claude-opus-5-5', null),
    ).toEqual({ notModified: false, judgingVersion: 'jv1-abc', etag: '"jv1-abc"' });
    const asked = mock.seen.at(-1)!;
    expect([asked.method, asked.path, asked.body]).toEqual(['GET', '/v1/judging-version', '']);
    expect(Object.fromEntries(new URLSearchParams(asked.query))).toEqual({
      policy_id: 'aam.document',
      target_model: 'anthropic/claude-opus-5-5',
    });
    expect(asked.headers.authorization).toBe(`Bearer ${KEY}`);
    expect(await gate().fetchJudgingVersion('aam.user', null, '"jv1-abc"')).toEqual({
      notModified: true,
    });
    expect(mock.seen.at(-1)!.headers['if-none-match']).toBe('"jv1-abc"');
    expect(Object.fromEntries(new URLSearchParams(mock.seen.at(-1)!.query))).toEqual({
      policy_id: 'aam.user',
    });
    mock.judgingVersion = 'jv1-new';
    expect(await gate().fetchJudgingVersion('aam.user', null, '"jv1-abc"')).toMatchObject({
      judgingVersion: 'jv1-new',
    });
    // A key without the process scope: refused as for judging.
    mock.syncMode = { kind: 'status', status: 403 };
    await expect(gate().fetchJudgingVersion('aam.user', null, null)).rejects.toThrow(
      'hosted.unauthorized',
    );
    // Asked again after a transient refusal, as every hosted call.
    mock.syncMode = { kind: 'normal' };
    mock.limitSync(1, 0);
    expect(await gate().fetchJudgingVersion('aam.user', null, null)).toMatchObject({
      judgingVersion: 'jv1-new',
    });
  });

  it('judging never asks for the judging version; a change on a verdict re-judges from the next request', async () => {
    mock.judgingVersion = 'jv1-a';
    const hybrid = new Hybrid({ gate: gate() });
    const aam = new Aam({ engine: new MockObfuscatingEngine(), hybrid });
    const turn = async (texts: string[]) => {
      const walk = async (r: AamRequest) => {
        for (const t of texts) await r.document(t);
      };
      const request = aam.request({ targetModel: 'anthropic/claude-opus-5-5' });
      await request.gather(walk);
      await walk(request);
    };
    await turn(['alpha']);
    mock.judgingVersion = 'jv1-b';
    await turn(['alpha', 'beta']);
    await turn(['alpha', 'beta', 'gamma']);
    await turn(['alpha', 'beta', 'gamma']);
    expect(mock.prompts()).toEqual(['alpha', 'beta', 'alpha', 'gamma']);
    expect(mock.seen.every((s) => s.path !== '/v1/judging-version')).toBe(true);
  });

  it('terms sync: an ETag, 304, and the 403 of a key without the sync scope', async () => {
    mock.terms = { version: 3, terms: [{ value: 'Project Falcon', category: 'CODENAME' }] };
    const first = await gate().fetchTerms(null);
    expect(first).toEqual({
      notModified: false,
      termsVersion: 3,
      terms: [{ value: 'Project Falcon', category: 'CODENAME' }],
      etag: '"terms-3"',
    });
    expect(await gate().fetchTerms('"terms-3"')).toEqual({ notModified: true });
    expect(mock.seen.at(-1)!.headers['if-none-match']).toBe('"terms-3"');
    mock.syncMode = { kind: 'status', status: 403 };
    await expect(gate().fetchTerms(null)).rejects.toThrow('hosted.sync_forbidden');
    // Every sync request is a GET (nothing is ever uploaded).
    expect(mock.seen.every((s) => s.method === 'GET' && s.body === '')).toBe(true);
  });

  // Retries (decided 2026-11-14), against the local mock: never the real gate.
  const slotted = (timeoutMs = 5000, slots = new HostedSlots(4)) =>
    new HttpHostedGate({ url: mock.origin, apiKey: KEY, timeoutMs, slots });
  const gaps = () => {
    const at = mock.seen.map((s) => s.at);
    return at.slice(1).map((t, i) => t - at[i]);
  };

  it('a rate limit is waited out as Retry-After asks', async () => {
    mock.limit(1, 1);
    const { results, retries } = await slotted().judgeCounted([item('x')]);
    expect(results.map((r) => 'verdict' in r)).toEqual([true]);
    expect(retries).toBe(1);
    // At least the second (timer slack aside); the wait itself, to the millisecond, is
    // conformance/aam/hybrid.json's (retry_cases).
    expect(gaps()[0]).toBeGreaterThanOrEqual(990);
  });

  it('without Retry-After the backoff doubles; a 503 and a reset connection are retried', async () => {
    mock.limit(2, null);
    const first = await slotted().judgeCounted([item('x')]);
    expect(first.retries).toBe(2);
    const [a, b] = gaps();
    expect(a).toBeGreaterThanOrEqual(190);
    expect(b).toBeGreaterThanOrEqual(390);
    mock.limit(1, 0, 503);
    mock.resetNext(1);
    const second = await slotted().judgeCounted([item('y')]);
    expect(second.results.map((r) => 'verdict' in r)).toEqual([true]);
    expect(second.retries).toBe(2);
  });

  it('other refusals are never retried', async () => {
    for (const [status, signal] of [
      [400, 'hosted.refused'],
      [401, 'hosted.unauthorized'],
      [402, 'hosted.paused'],
      [403, 'hosted.unauthorized'],
      [413, 'hosted.too_large'],
      [422, 'hosted.refused'],
      [500, 'hosted.invalid'],
    ] as const) {
      const before = mock.seen.length;
      mock.limit(1, 0, status);
      expect(await slotted().judgeCounted([item('x')]), String(status)).toEqual({
        results: [{ error: signal }],
        retries: 0,
      });
      expect(mock.seen.length - before, String(status)).toBe(1);
      mock.limit(0, null);
    }
  });

  it('a wait past remote.timeout_ms is not taken', async () => {
    mock.limit(1, 1);
    expect(await slotted(1000).judgeCounted([item('x')])).toEqual({
      results: [{ error: 'hosted.rate_limited' }],
      retries: 0,
    });
    expect(mock.seen).toHaveLength(1);
  });

  it('a stream asks again for its rate-limited items only', async () => {
    mock.limitItems(1);
    const { results, retries } = await slotted().judgeCounted([item('first'), item('second')]);
    expect(results.map((r) => 'verdict' in r)).toEqual([true, true]);
    expect(retries).toBe(1);
    expect(mock.seen.map((s) => s.path)).toEqual(['/v1/process/stream', '/v1/process']);
    expect(JSON.parse(mock.seen[1].body)).toMatchObject({ prompt: 'first' });
  });

  it('policy sync is retried, but a missing scope is not', async () => {
    mock.limitSync(1, 0);
    expect(await slotted().fetchTerms(null)).toMatchObject({ notModified: false });
    expect(mock.seen).toHaveLength(2);
    mock.syncMode = { kind: 'status', status: 403 };
    await expect(slotted().fetchTerms(null)).rejects.toThrow('hosted.sync_forbidden');
    expect(mock.seen).toHaveLength(3);
  });

  const two = () => [item('first'), item('second')];

  it('one process has at most its cap of streams in flight', async () => {
    expect(HostedSlots.process.max).toBe(MAX_CONCURRENT_STREAMS);
    mock.mode = { kind: 'delay', ms: 150 };
    const slots = new HostedSlots(2);
    const all = await Promise.all(
      Array.from({ length: 6 }, () => slotted(5000, slots).judgeCounted(two())),
    );
    expect(all.every((r) => r.results.every((x) => 'verdict' in x))).toBe(true);
    expect(mock.seen.every((s) => s.path === '/v1/process/stream')).toBe(true);
    expect(mock.mostAtOnce).toBeLessThanOrEqual(2);
    expect(mock.seen).toHaveLength(6);
  });

  it('one-text calls are not capped (the gate limits their rate; a 429 is retried)', async () => {
    mock.mode = { kind: 'delay', ms: 300 };
    const slots = new HostedSlots(1);
    const all = await Promise.all(
      Array.from({ length: 4 }, () => slotted(5000, slots).judgeCounted([item('x')])),
    );
    expect(all.every((r) => 'verdict' in r.results[0])).toBe(true);
    expect(mock.mostAtOnce).toBeGreaterThan(1);
  });

  // A stream stops queuing 250 ms before its deadline, so one whose slot frees exactly
  // at its deadline is never sent (it used to go out at about the deadline).
  it('a stream queued until its deadline is never sent', async () => {
    const slots = new HostedSlots(1);
    const release = await slots.acquire(Infinity);
    // The slot frees between the end of the queuing (750 ms) and the deadline (1000 ms). Both are
    // timers of this thread, so they come in this order however late.
    setTimeout(() => release!(), 900);
    expect(await slotted(1000, slots).judgeCounted(two())).toEqual({
      results: [{ error: 'hosted.timeout' }, { error: 'hosted.timeout' }],
      retries: 0,
    });
    await new Promise((r) => setTimeout(r, 400));
    expect(mock.seen).toHaveLength(0);
  });

  const many = (n: number) => Array.from({ length: n }, (_, i) => item(`item ${i}`));

  // A request's batches share one retry budget.
  it('a request of several batches has one retry budget', async () => {
    mock.mode = { kind: 'status', status: 429 };
    const { results, retries } = await slotted(5000).judgeCounted(many(200));
    expect(results).toHaveLength(200);
    expect(results.every((r) => 'error' in r && r.error === 'hosted.rate_limited')).toBe(true);
    // Four fit in the five seconds; on a busy computer fewer.
    expect(retries).toBeGreaterThanOrEqual(1);
    expect(retries).toBeLessThanOrEqual(4);
    expect(mock.seen).toHaveLength(retries + 1); // the first batch only
    expect(mock.seen.every((s) => s.body.split('\n').filter(Boolean).length === 64)).toBe(true);
  });

  it('the total cap bounds the whole request', { timeout: 60_000 }, async () => {
    mock.mode = { kind: 'status', status: 429 };
    const { results, retries } = await slotted(60_000).judgeCounted(many(130));
    expect(results.every((r) => 'error' in r && r.error === 'hosted.rate_limited')).toBe(true);
    // Six, unless the jitter (or a busy computer) leaves the next wait no room under the cap.
    expect(retries).toBeGreaterThanOrEqual(1);
    expect(retries).toBeLessThanOrEqual(6);
    expect(mock.seen).toHaveLength(retries + 1);
  });

  // A 5 MB compaction input once timed out at 5 s in total (2026-11-15): each
  // batch has its own remote.timeout_ms. 8 items of 600 KiB are 8 batches of 1 MiB at most.
  it('a healthy large request gets every verdict', { timeout: 120_000 }, async () => {
    mock.mode = { kind: 'delay', ms: 1000 };
    const items = Array.from({ length: 8 }, (_, i) => item(`${i} ${'x'.repeat(600 * 1024)}`));
    const started = performance.now();
    const { results, retries } = await slotted(5000).judgeCounted(items);
    const took = performance.now() - started;
    expect(results.map((r) => 'verdict' in r)).toEqual(Array(8).fill(true));
    expect(retries).toBe(0);
    expect(mock.seen).toHaveLength(8); // one batch per item: 1 MiB at most
    expect(took).toBeGreaterThanOrEqual(7900);
  });

  // An attempt may take 1 s per 256 KiB it uploads beyond remote.timeout_ms.
  it('a slow link gets its size allowance', { timeout: 60_000 }, async () => {
    mock.mode = { kind: 'slowRead', bytesPerS: 200 * 1024 };
    const started = performance.now();
    const { results } = await slotted(5000).judgeCounted([item('y'.repeat(1024 * 1024 - 100))]);
    const took = performance.now() - started;
    expect(results.map((r) => 'verdict' in r)).toEqual([true]);
    expect(took).toBeGreaterThan(5000); // the upload alone took longer than remote.timeout_ms
  });

  // A gate that sends its headers and then stalls is cut at the
  // batch's deadline as a timeout, and the timed-out batch stops the request: one request, not one
  // per batch. On the default transport (directFetch), which aam-pi uses.
  it('a gate that stalls after its headers times out and stops the request', async () => {
    mock.mode = { kind: 'stallAfterHeaders' };
    const gate = new HttpHostedGate({
      url: mock.origin,
      apiKey: KEY,
      timeoutMs: 500,
      slots: new HostedSlots(4),
    });
    // Uncut, it never ends: the mock stalls for good.
    const { results } = await gate.judgeCounted(
      Array.from({ length: 65 }, (_, i) => item(`x${i}`)),
    );
    expect(results).toEqual(Array(65).fill({ error: 'hosted.timeout' }));
    expect(mock.seen).toHaveLength(1);
  });

  it(
    'a lone item whose gate stalls after its headers times out and stops the request',
    { timeout: 60_000 },
    async () => {
      mock.mode = { kind: 'stallAfterHeaders' };
      const gate = new HttpHostedGate({
        url: mock.origin,
        apiKey: KEY,
        timeoutMs: 500,
        slots: new HostedSlots(4),
      });
      const big = (c: string) => item(c.repeat(600 * 1024));
      // Cut at the batch's budget: 500 ms plus 1 s per 256 KiB of its 600 KiB. Uncut, it never ends.
      const { results } = await gate.judgeCounted([big('a'), big('b')]);
      expect(results).toEqual([{ error: 'hosted.timeout' }, { error: 'hosted.timeout' }]);
      expect(mock.seen).toHaveLength(1);
    },
  );

  // Belt and braces: a transport whose body ends cleanly when the deadline cuts it (as directFetch's
  // did) still reads as a timeout, for a stream and for a lone item.
  it(
    'a body that ends cleanly at the deadline still reads as a timeout',
    { timeout: 60_000 },
    async () => {
      mock.mode = { kind: 'stallAfterHeaders' };
      const inner = directFetch();
      const endsCleanly: typeof fetch = async (input, init) => {
        const resp = await inner(input, init);
        const reader = resp.body!.getReader();
        const body = new ReadableStream<Uint8Array>({
          async pull(controller) {
            try {
              const { done, value } = await reader.read();
              if (done) controller.close();
              else controller.enqueue(value);
            } catch {
              controller.close();
            }
          },
        });
        return new Response(body, { status: resp.status, headers: resp.headers });
      };
      const gate = new HttpHostedGate({
        url: mock.origin,
        apiKey: KEY,
        timeoutMs: 500,
        slots: new HostedSlots(4),
        fetch: endsCleanly,
      });
      const stream = await gate.judgeCounted(Array.from({ length: 3 }, (_, i) => item(`x${i}`)));
      expect(stream.results).toEqual(Array(3).fill({ error: 'hosted.timeout' }));
      const lone = await gate.judgeCounted([item('y')]);
      expect(lone.results).toEqual([{ error: 'hosted.timeout' }]);
      expect(mock.seen).toHaveLength(2);
    },
  );

  // Refused connections and narrowed attempts.
  it('a refused connection is never retried', async () => {
    const closed = await startMockHostedGate();
    const origin = closed.origin;
    await closed.close();
    const gate = new HttpHostedGate({
      url: origin,
      apiKey: KEY,
      timeoutMs: 5000,
      slots: new HostedSlots(4),
    });
    expect(await gate.judgeCounted([item('x')])).toEqual({
      results: [{ error: 'hosted.unreachable' }],
      retries: 0,
    });
  });

  // One of three rounds: only a clock can tell which of two deadlines ended it. A busy computer is
  // late now and then, an attempt with a deadline of its own each time.
  it('each attempt gets only what is left of the call', { timeout: 60_000, retry: 2 }, async () => {
    // The 429 comes 3 s late: the second attempt starts at about 3.25 s, gets no answer and is cut
    // at 5 s (with five seconds of its own: at 8.25 s).
    mock.mode = { kind: 'status', status: 429, delayMs: 3000 };
    const started = performance.now();
    const judging = slotted(5000).judgeCounted([item('x')]);
    await vi.waitFor(() => expect(mock.seen).toHaveLength(1), 30_000);
    mock.mode = { kind: 'delay', ms: 60_000 };
    // Cut after a 429, it reads as the busy gate it is, not as a slow one.
    expect((await judging).results).toEqual([{ error: 'hosted.rate_limited' }]);
    const took = performance.now() - started;
    expect(took).toBeGreaterThanOrEqual(4900);
    expect(took).toBeLessThan(7500);
  });

  describe('attachHybrid and loadAam', () => {
    const config = (extra: object = {}) =>
      resolveConfig({ file: { remote: { url: mock.origin, ...extra } } });

    it('no remote.url: no hybrid mode; no key: a problem naming the variable, never a value', async () => {
      expect(await attachHybrid(resolveConfig(), { env: {} })).toEqual({
        hybrid: undefined,
        problems: [],
      });
      expect(
        await attachHybrid(config({ api_key_env: 'MY_KEY' }), { env: { QUIS_API_KEY: KEY } }),
      ).toEqual({
        hybrid: undefined,
        problems: [
          'remote.url is set, but there is no API key for it: set MY_KEY (the variable remote.api_key_env names)',
        ],
      });
      expect(mock.seen).toEqual([]);
    });

    it('the first sync applies the terms before anything is judged; policies are only read', async () => {
      mock.terms = { version: 2, terms: [{ value: 'Project Falcon', category: 'CODENAME' }] };
      const { hybrid, problems } = await attachHybrid(config(), {
        env: { QUIS_API_KEY: KEY },
        keepSynced: false,
      });
      expect(problems).toEqual([]);
      expect(hybrid!.syncState).toBe('synced');
      expect(hybrid!.snapshot().synced).toEqual([
        { value: 'Project Falcon', category: 'CODENAME' },
      ]);
      expect(mock.seen.map((s) => `${s.method} ${s.path}`)).toEqual([
        'GET /v1/terms',
        'GET /v1/policies',
      ]);
    });

    it('a key without the sync scope: closed refuses to start, open warns and judges with the local terms', async () => {
      mock.syncMode = { kind: 'status', status: 403 };
      const closed = await attachHybrid(config(), {
        env: { QUIS_API_KEY: KEY },
        keepSynced: false,
      });
      expect(closed).toEqual({
        hybrid: undefined,
        problems: [
          "remote.sync is on, but the API key may not sync the account's custom terms: create a key with policy sync allowed, or set remote.sync: false",
        ],
      });
      const warnings: string[] = [];
      const open = await attachHybrid(
        resolveConfig({ file: { fail_mode: 'open', remote: { url: mock.origin } } }),
        { env: { QUIS_API_KEY: KEY }, keepSynced: false, warn: (m) => void warnings.push(m) },
      );
      expect(open.problems).toEqual([]);
      expect(open.hybrid!.snapshot().problem).toBe('hosted.sync_forbidden');
      expect(warnings[0]).toContain(
        'fail_mode: open, so the hosted gate judges with the local custom terms',
      );
      expect(warnings.join(' ')).not.toContain('CANARYKEY');
      // remote.sync: false never calls the sync endpoints.
      const before = mock.seen.length;
      const off = await attachHybrid(config({ sync: false }), { env: { QUIS_API_KEY: KEY } });
      expect(off.hybrid!.syncState).toBe('off');
      expect(mock.seen.length).toBe(before);
    });

    it('a transient failure with no copy: closed waits (sync_unavailable), and keeps the last copy later', async () => {
      // A 500: never asked again within the call, so the sync fails at once.
      mock.syncMode = { kind: 'status', status: 500 };
      const warnings: string[] = [];
      const { hybrid } = await attachHybrid(config(), {
        env: { QUIS_API_KEY: KEY },
        keepSynced: false,
        warn: (m) => void warnings.push(m),
      });
      expect(hybrid!.snapshot().problem).toBe('hosted.sync_unavailable');
      expect(warnings).toEqual([
        "could not sync the account's custom terms (hosted.unavailable); nothing is judged until a sync succeeds (fail_mode: closed)",
      ]);
      mock.syncMode = { kind: 'normal' };
      const syncer = new TermsSyncer({
        client: gate(),
        hybrid: hybrid!,
        failMode: 'closed',
        warn: () => undefined,
      });
      expect(await syncer.syncOnce()).toEqual({ kind: 'current' });
      mock.syncMode = { kind: 'status', status: 500 };
      expect(await syncer.syncOnce()).toEqual({ kind: 'retry', error: 'hosted.unavailable' });
      expect(hybrid!.syncState).toBe('synced'); // the last copy stands
    });

    it('a first sync lost to the rate limit names it (hosted.rate_limited)', async () => {
      // 429 to the end of the read's retries.
      mock.syncMode = { kind: 'status', status: 429 };
      const warnings: string[] = [];
      const { hybrid, problems } = await attachHybrid(config(), {
        env: { QUIS_API_KEY: KEY },
        keepSynced: false,
        warn: (m) => void warnings.push(m),
      });
      expect(problems).toEqual([]);
      expect(hybrid!.snapshot().problem).toBe('hosted.rate_limited');
      expect(warnings.join('\n')).toContain('hosted.rate_limited');
      expect(warnings.join('\n')).not.toContain('sync_unavailable');
    });

    it('a 402 hosted_paused on the sync is hosted.paused, with its advice (I)', async () => {
      mock.syncMode = { kind: 'status', status: 402 };
      const warnings: string[] = [];
      const { hybrid } = await attachHybrid(config(), {
        env: { QUIS_API_KEY: KEY },
        keepSynced: false,
        warn: (m) => void warnings.push(m),
      });
      expect(hybrid!.snapshot().problem).toBe('hosted.paused');
      expect(warnings.join('\n')).toContain('Choose or renew a plan in the console');
      expect(warnings.join('\n')).not.toContain('sync_unavailable');
    });

    it('402 plan_required on the sync is hosted.no_plan, with its own advice', async () => {
      mock.syncMode = { kind: 'noPlan' };
      const warnings: string[] = [];
      const { hybrid, problems } = await attachHybrid(config(), {
        env: { QUIS_API_KEY: KEY },
        keepSynced: false,
        warn: (m) => void warnings.push(m),
      });
      expect(problems).toEqual([]);
      expect(hybrid!.snapshot().problem).toBe('hosted.no_plan');
      expect(warnings.join('\n')).toContain('no plan and no active trial');
      expect(warnings.join('\n')).not.toContain('hosted.paused');
    });

    it("an edge's HTML 403 on the sync names the network, never the key's scope", async () => {
      mock.syncMode = { kind: 'edgeForbidden' };
      const { problems } = await attachHybrid(config(), {
        env: { QUIS_API_KEY: KEY },
        keepSynced: false,
        warn: () => undefined,
      });
      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain("not the gate's own answer");
      expect(problems[0]).toContain('IP allowlist');
      expect(problems[0]).not.toContain('policy sync allowed');
      expect(problems[0]).not.toContain('refused the API key');
    });

    it('re-syncs every 5 minutes, soon without a copy, until stopped', async () => {
      vi.useFakeTimers();
      try {
        const calls: (string | null)[] = [];
        let fail = true;
        const hybrid = new Hybrid({ gate: gate(), sync: true });
        const syncer = new TermsSyncer({
          client: {
            fetchTerms: async (etag) => {
              calls.push(etag);
              if (fail)
                throw new (await import('../src/node.js')).HostedFailure('hosted.unreachable');
              return { notModified: false, termsVersion: 1, terms: [], etag: '"t1"' };
            },
            fetchPolicies: async () => [],
          },
          hybrid,
          failMode: 'closed',
          warn: () => undefined,
        });
        syncer.start();
        await vi.advanceTimersByTimeAsync(SYNC_BACKOFF_MS[0]);
        expect(calls).toEqual([null]);
        fail = false;
        await vi.advanceTimersByTimeAsync(SYNC_BACKOFF_MS[1]);
        expect(calls).toEqual([null, null]);
        expect(hybrid.syncState).toBe('synced');
        await vi.advanceTimersByTimeAsync(SYNC_RETRY_MS);
        expect(calls).toHaveLength(2); // synced: the next is 5 minutes away
        await vi.advanceTimersByTimeAsync(SYNC_INTERVAL_MS);
        expect(calls).toEqual([null, null, '"t1"']);
        syncer.stop();
        await vi.advanceTimersByTimeAsync(SYNC_INTERVAL_MS * 3);
        expect(calls).toHaveLength(3);
      } finally {
        vi.useRealTimers();
      }
    });

    // A first sync lost to a rate limit is tried again soon, not in 15 s.
    // The backoff restarts at 1 s once a copy was synced, and a key that needs the user (401, 403,
    // 402) is asked again every 15 s, never on the fast backoff.
    it('the sync backoff restarts once synced; a refused key waits 15 s', async () => {
      vi.useFakeTimers();
      try {
        const at: number[] = [];
        const answers = [
          'hosted.rate_limited',
          null,
          'hosted.unauthorized',
          'hosted.rate_limited',
          'hosted.rate_limited',
          null,
        ];
        const hybrid = new Hybrid({ gate: gate(), sync: true });
        const syncer = new TermsSyncer({
          client: {
            fetchTerms: async () => {
              at.push(Date.now());
              const a = answers.shift();
              if (a)
                throw new (await import('../src/node.js')).HostedFailure(
                  a as 'hosted.rate_limited',
                );
              return { notModified: false, termsVersion: 1, terms: [], etag: '"t1"' };
            },
            fetchPolicies: async () => [],
          },
          hybrid,
          failMode: 'closed',
          warn: () => undefined,
        });
        const start = Date.now();
        syncer.start();
        await vi.advanceTimersByTimeAsync(325_000);
        syncer.stop();
        expect(at.map((t) => t - start)).toEqual([1000, 3000, 303_000, 318_000, 319_000, 321_000]);
      } finally {
        vi.useRealTimers();
      }
    });

    it('without a copy, re-syncs after 1, 2, 4 and 8 s, then every 15 s', async () => {
      vi.useFakeTimers();
      try {
        const at: number[] = [];
        let fail = true;
        const hybrid = new Hybrid({ gate: gate(), sync: true });
        const syncer = new TermsSyncer({
          client: {
            fetchTerms: async () => {
              at.push(Date.now());
              if (fail)
                throw new (await import('../src/node.js')).HostedFailure('hosted.rate_limited');
              return { notModified: false, termsVersion: 1, terms: [], etag: '"t1"' };
            },
            fetchPolicies: async () => [],
          },
          hybrid,
          failMode: 'closed',
          warn: () => undefined,
        });
        const start = Date.now();
        syncer.start();
        await vi.advanceTimersByTimeAsync(45_000);
        expect(at.map((t) => t - start)).toEqual([1000, 3000, 7000, 15_000, 30_000, 45_000]);
        fail = false;
        await vi.advanceTimersByTimeAsync(15_000);
        expect(hybrid.syncState).toBe('synced');
        syncer.stop();
        expect(SYNC_BACKOFF_MS).toEqual([1000, 2000, 4000, 8000]);
      } finally {
        vi.useRealTimers();
      }
    });

    it('loadAam judges in hybrid mode with the key from the environment it is given', async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-hybrid-load-'));
      await writeFile(join(dir, 'c.yaml'), `remote:\n  url: ${mock.origin}\n  timeout_ms: 2000\n`);
      const aam = await loadAam({
        engine: new MockObfuscatingEngine(),
        env: { QUIS_CONFIG: join(dir, 'c.yaml'), QUIS_API_KEY: KEY },
        hybrid: { keepSynced: false },
      });
      expect(aam.configProblems).toEqual([]);
      const r = await aam
        .request({ targetModel: 'anthropic/claude-opus-5-5' })
        .user(`deploy sk-test-CANARY-0001 for the ${RULE_PHRASE}`, { newest: true });
      expect(r).toEqual({ kind: 'text', text: 'deploy SECRET_1 for the [REDACTED]' });
      expect(mock.prompts()).toEqual([`deploy SECRET_1 for the ${RULE_PHRASE}`]);
      aam.hybrid!.close();
      // Without the key: blocked, the problem named.
      const blocked = await loadAam({
        engine: new MockObfuscatingEngine(),
        env: { QUIS_CONFIG: join(dir, 'c.yaml') },
      });
      expect(blocked.configProblems).toEqual([
        'remote.url is set, but there is no API key for it: set QUIS_API_KEY (the variable remote.api_key_env names)',
      ]);
    });
  });
});
