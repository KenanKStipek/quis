// Hybrid mode through the middleware (docs/aam-plugin.md §1), against a mock hosted gate on
// loopback, with the real engine: the canary across every shape the walker judges — no original,
// custom term, key or path ever reaches the gate — one hosted call per model call, target_model
// from the call's model, the stricter verdict, and fail_mode.

import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Aam } from '@archangelmichael/aam';
import { loadAam } from '@archangelmichael/aam/node';
import { RULE_PHRASE, REJECT_PHRASE } from '@archangelmichael/aam/testing';
import { startMockHostedGate, type MockHostedServer } from '@archangelmichael/aam/testing/node';
import { generateText } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { archangelMiddleware, callTargetModel, withArchangel } from '../src/index.js';
import type { CallOptions } from '../src/types.js';

const SECRET = 'sk-test-CANARY-0123456789abcdefXYZ';
const EMAIL = 'jane.canary@example.com';
const TERM = 'Project Falcon'; // a custom term in the config file
const SYNCED = 'Acme Orbital'; // a custom term synced from the account
const API_KEY = 'qk_test_CANARYKEY_0123456789';
const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};
const finish = { unified: 'stop' as const, raw: 'stop' };
const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');

let gate: MockHostedServer;
let dir: string;

async function hybridAam(failMode: 'closed' | 'open' = 'closed'): Promise<Aam> {
  await writeFile(
    join(dir, 'config.yaml'),
    `judge_system: true\njudge_tools: all\nfail_mode: ${failMode}\ncustom_terms:\n  - { value: "${TERM}", category: CODENAME }\nremote:\n  url: ${gate.origin}\n  timeout_ms: 3000\n`,
  );
  const aam = await loadAam({
    env: { HOME: dir, QUIS_CONFIG: join(dir, 'config.yaml'), QUIS_API_KEY: API_KEY },
    hybrid: { keepSynced: false },
  });
  expect(aam.configProblems).toEqual([]);
  return aam;
}

/** Nothing the gate was sent carries an original, a term's value, the key or a path. */
function expectNothingLeaked() {
  expect(gate.seen.length).toBeGreaterThan(0);
  for (const s of gate.seen) {
    expect(s.headers.authorization).toBe(`Bearer ${API_KEY}`);
    const rest = Object.entries(s.headers).filter(([name]) => name !== 'authorization');
    const wire = JSON.stringify({ path: s.path, rest, body: s.body });
    for (const canary of [SECRET, EMAIL, TERM, SYNCED, 'CANARYKEY', dir, 'config.yaml'])
      expect(wire, canary).not.toContain(canary);
  }
  for (const body of gate.processBodies())
    expect(Object.keys(body).sort()).toEqual(['policy_id', 'prompt', 'target_model']);
}

const model = (
  doGenerate?: NonNullable<ConstructorParameters<typeof MockLanguageModelV4>[0]>['doGenerate'],
) =>
  new MockLanguageModelV4({
    provider: 'anthropic.messages',
    modelId: 'claude-opus-5-5',
    doGenerate,
  });

beforeEach(async () => {
  gate = await startMockHostedGate();
  gate.terms = { version: 1, terms: [{ value: SYNCED, category: 'ORG' }] };
  dir = await mkdtemp(join(tmpdir(), 'aam-ai-sdk-hybrid-'));
});
afterEach(async () => {
  await gate.close();
});

describe('the canary across shapes', () => {
  it('only locally cleaned text leaves, in one hosted call, with the call model as target_model', async () => {
    const aam = await hybridAam();
    const all = `${SECRET} ${EMAIL} ${TERM} ${SYNCED}`;
    const params = {
      prompt: [
        { role: 'system', content: `system: ${all}` },
        {
          role: 'user',
          content: [
            { type: 'text', text: `user: ${all}` },
            { type: 'file', mediaType: 'text/plain', data: { type: 'text', text: `file: ${all}` } },
            {
              type: 'file',
              mediaType: 'text/plain',
              data: { type: 'data', data: b64(`bytes: ${all}`) },
            },
          ],
        },
        {
          role: 'assistant',
          content: [
            { type: 'text', text: `history: ${SECRET}` },
            { type: 'tool-call', toolCallId: 'c1', toolName: 'read', input: { path: SECRET } },
            {
              type: 'tool-result',
              toolCallId: 'f1',
              toolName: 'web_fetch',
              output: { type: 'json', value: { page: `fetched: ${all}`, [SECRET]: 1 } },
            },
          ],
        },
        {
          role: 'tool',
          content: [
            {
              type: 'tool-result',
              toolCallId: 'c1',
              toolName: 'read',
              output: { type: 'text', value: `tool: ${all}` },
            },
            {
              type: 'tool-result',
              toolCallId: 'c2',
              toolName: 'read',
              output: { type: 'content', value: [{ type: 'text', text: `content: ${all}` }] },
            },
          ],
        },
        { role: 'user', content: [{ type: 'text', text: `newest: ${all}` }] },
      ],
      tools: [
        {
          type: 'function',
          name: 'mcp__docs__read',
          description: `reads ${all}`,
          inputSchema: {
            type: 'object',
            properties: { p: { type: 'string', description: `param ${all}` } },
          },
        },
      ],
      providerOptions: {
        openai: { prediction: { content: `predicted ${all}` } },
        anthropic: { citations: { cited_text: `cited ${all}` } },
      },
    } as unknown as CallOptions;
    const mw = archangelMiddleware({ aam });
    const out = await mw.transformParams!({ type: 'generate', params, model: model() });
    // The model sees placeholders only.
    const sent = JSON.stringify(out);
    for (const canary of [SECRET, EMAIL, TERM, SYNCED]) expect(sent).not.toContain(canary);
    // One hosted call for every new segment of the call, each with the call's model.
    const calls = gate.seen.filter((s) => s.path.startsWith('/v1/process'));
    expect(calls.map((s) => s.path)).toEqual(['/v1/process/stream']);
    const bodies = gate.processBodies();
    expect(bodies.length).toBeGreaterThanOrEqual(10);
    expect(new Set(bodies.map((b) => b.target_model))).toEqual(
      new Set(['anthropic/claude-opus-5-5']),
    );
    expect(new Set(bodies.map((b) => b.policy_id))).toEqual(new Set(['aam.user', 'aam.document']));
    expect(bodies.find((b) => (b.prompt as string).startsWith('newest:'))).toEqual({
      prompt: 'newest: SECRET_1 EMAIL_1 CODENAME_1 ORG_1',
      policy_id: 'aam.user',
      target_model: 'anthropic/claude-opus-5-5',
    });
    expectNothingLeaked();
    // The same call again: everything is cached, nothing goes to the gate.
    await mw.transformParams!({ type: 'generate', params, model: model() });
    expect(gate.seen.filter((s) => s.path.startsWith('/v1/process'))).toHaveLength(1);
    aam.hybrid!.close();
  });
});

describe('the stricter verdict, end to end', () => {
  it('the hosted censor applies over the placeholders; the reply is restored locally', async () => {
    const aam = await hybridAam();
    const mock = model({
      content: [{ type: 'text', text: 'Using SECRET_1.' }],
      finishReason: finish,
      usage,
      warnings: [],
    });
    const result = await generateText({
      model: withArchangel(mock, { aam }),
      prompt: `use ${SECRET} for the ${RULE_PHRASE}`,
    });
    expect(JSON.stringify(mock.doGenerateCalls[0].prompt)).toContain(
      'use SECRET_1 for the [REDACTED]',
    );
    expect(result.text).toBe(`Using ${SECRET}.`);
    expect(gate.prompts()).toEqual([`use SECRET_1 for the ${RULE_PHRASE}`]);
    expectNothingLeaked();
  });

  it('a hosted reject never reaches the model', async () => {
    const aam = await hybridAam();
    const mock = model(async () => {
      throw new Error('model must not be called');
    });
    const result = await generateText({
      model: withArchangel(mock, { aam }),
      prompt: `now ${REJECT_PHRASE}`,
    });
    expect(mock.doGenerateCalls).toHaveLength(0);
    expect(result.text).toContain('Signals: pattern.ward.wire');
  });

  it('fail_mode closed: a hosted failure refuses and says why; open: the local verdict goes', async () => {
    gate.mode = { kind: 'status', status: 402 };
    const closed = await hybridAam('closed');
    const never = model(async () => {
      throw new Error('model must not be called');
    });
    const refused = await generateText({
      model: withArchangel(never, { aam: closed }),
      prompt: `use ${SECRET}`,
    });
    expect(refused.text).toBe(
      'Archangel Michael blocked this prompt. It never reached the model.\nSignals: hosted.paused\nThe hosted service is paused for this account: it has no active plan, and its trial allowance is used up. Choose or renew a plan in the console, or unset remote.url to check on this computer only.',
    );
    const open = await hybridAam('open');
    const mock = model({
      content: [{ type: 'text', text: 'ok' }],
      finishReason: finish,
      usage,
      warnings: [],
    });
    await generateText({ model: withArchangel(mock, { aam: open }), prompt: `use ${SECRET}` });
    const sent = JSON.stringify(mock.doGenerateCalls[0].prompt);
    expect(sent).toContain('use SECRET_1');
    expect(sent).not.toContain(SECRET);
    expectNothingLeaked();
  });
});

describe('target_model', () => {
  it('is the provider (up to the first dot) and the model id, normalised', () => {
    expect(callTargetModel({ provider: 'anthropic.messages', modelId: 'Claude-Opus-5-5' })).toBe(
      'anthropic/claude-opus-5-5',
    );
    expect(callTargetModel({ provider: 'openai.responses', modelId: 'gpt-5' })).toBe(
      'openai/gpt-5',
    );
    expect(
      callTargetModel({ provider: 'openrouter.chat', modelId: 'anthropic/claude-sonnet-4' }),
    ).toBe('anthropic/claude-sonnet-4');
    expect(callTargetModel({ provider: 'mock-provider', modelId: 'has space' })).toBeNull();
    expect(callTargetModel({})).toBeNull();
  });
});
