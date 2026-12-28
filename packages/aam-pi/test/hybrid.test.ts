// Hybrid mode in the pi extension (docs/aam-plugin.md §1), against a mock hosted gate on loopback,
// with the real engine and the extension's own setup (config file, key from the environment): the
// canary across every event and shape that judges — no original, custom term, key or path ever
// reaches the gate — target_model from pi's model, one hosted call per event, fail_mode.

import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RULE_PHRASE } from '@archangelmichael/aam/testing';
import { startMockHostedGate, type MockHostedServer } from '@archangelmichael/aam/testing/node';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { createAamExtension, piTargetModel, type PiAPI, type PiMessage } from '../src/index.js';

const SECRET = 'sk-test-CANARY-0123456789abcdefXYZ';
const EMAIL = 'jane.canary@example.com';
const TERM = 'Project Falcon';
const SYNCED = 'Acme Orbital';
const API_KEY = 'qk_test_CANARYKEY_0123456789';
const ALL = `${SECRET} ${EMAIL} ${TERM} ${SYNCED}`;

let gate: MockHostedServer;
let dir: string;

beforeEach(async () => {
  gate = await startMockHostedGate();
  gate.terms = { version: 1, terms: [{ value: SYNCED, category: 'ORG' }] };
  dir = await mkdtemp(join(tmpdir(), 'aam-pi-hybrid-'));
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await gate.close();
});

async function load(options: { failMode?: 'closed' | 'open'; key?: boolean } = {}) {
  const path = join(dir, 'config.yaml');
  await writeFile(
    path,
    `judge_system: true\njudge_tools: all\nfail_mode: ${options.failMode ?? 'closed'}\ncustom_terms:\n  - { value: "${TERM}", category: CODENAME }\nremote:\n  url: ${gate.origin}\n  timeout_ms: 3000\n`,
  );
  vi.stubEnv('QUIS_CONFIG', path);
  vi.stubEnv('QUIS_API_KEY', options.key === false ? '' : API_KEY);
  const handlers = new Map<string, (e: any, c: any) => unknown>();
  const notices: string[] = [];
  const summaries: string[] = [];
  const ctx = {
    hasUI: true,
    ui: { notify: (m: string) => void notices.push(m), setStatus() {} },
    model: { provider: 'anthropic', id: 'claude-opus-5-5' },
    modelRegistry: { streamSimple: () => ({}) },
    abort() {},
  };
  const pi: PiAPI = { on: (e, h) => void handlers.set(e, h), registerCommand() {} };
  await createAamExtension({
    keepSynced: false,
    summarizers: {
      compact: async (prep) => {
        summaries.push(JSON.stringify(prep));
        return { summary: 'ok', firstKeptEntryId: 'e', tokensBefore: 1 };
      },
      generateBranchSummary: async (entries) => {
        summaries.push(JSON.stringify(entries));
        return { summary: 'ok' };
      },
    },
  })(pi);
  const emit = (e: string, p: unknown) => handlers.get(e)!(p, ctx) as Promise<any>;
  return { emit, notices, summaries };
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
  for (const body of gate.processBodies()) {
    expect(Object.keys(body).sort()).toEqual(['policy_id', 'prompt', 'target_model']);
    expect(body.target_model).toBe('anthropic/claude-opus-5-5');
  }
}

const processCalls = () => gate.seen.filter((s) => s.path.startsWith('/v1/process')).length;

describe('the canary across pi events and shapes', () => {
  it('only locally cleaned text reaches the hosted gate', async () => {
    const h = await load();
    expect(await h.emit('input', { text: `typed ${ALL}`, source: 'interactive' })).toEqual({
      action: 'continue',
    });
    await h.emit('before_agent_start', { systemPrompt: `system prompt ${ALL}` });
    const transcript: PiMessage[] = [
      { role: 'user', content: [{ type: 'text', text: `typed ${ALL}` }] },
      {
        role: 'assistant',
        content: [
          { type: 'text', text: `history ${SECRET}` },
          { type: 'toolCall', id: 't1', name: 'bash', arguments: { cmd: `echo ${SECRET}` } },
        ],
      },
      {
        role: 'toolResult',
        toolCallId: 't1',
        toolName: 'bash',
        content: [{ type: 'text', text: `tool ${ALL}` }],
        isError: false,
      },
      { role: 'custom', customType: 'note', content: `custom ${ALL}`, display: true },
      { role: 'bashExecution', command: `cat ${SECRET}`, output: `out ${ALL}` },
      { role: 'branchSummary', summary: `branch ${ALL}` },
      { role: 'compactionSummary', summary: `compacted ${ALL}` },
      { role: 'user', content: `newest ${ALL}` },
    ];
    const before = processCalls();
    const { messages } = await h.emit('context', { messages: transcript });
    expect(processCalls() - before).toBe(1); // every new text of the call in one hosted call
    for (const canary of [SECRET, EMAIL, TERM, SYNCED])
      expect(JSON.stringify(messages)).not.toContain(canary);
    const system: PiMessage = {
      role: 'system',
      content: `system ${ALL}`,
      sections: { repo: `section ${ALL}` },
      toolsAdded: [{ name: 'mcp__docs__read', description: `reads ${ALL}` }],
    };
    await h.emit('context_with_system', { messages: [system, ...messages] });
    await h.emit('session_before_compact', {
      preparation: {
        messagesToSummarize: [{ role: 'user', content: `compact ${ALL}` }],
        turnPrefixMessages: [
          { role: 'toolResult', content: [{ type: 'text', text: `prefix ${ALL}` }] },
        ],
        previousSummary: `previous ${ALL}`,
      },
    });
    await h.emit('session_before_tree', {
      preparation: {
        entriesToSummarize: [
          { type: 'message', message: { role: 'user', content: `tree ${ALL}` } },
          { type: 'custom_message', content: `tree custom ${ALL}` },
          { type: 'branch_summary', summary: `tree branch ${ALL}` },
        ],
        userWantsSummary: true,
      },
      signal: new AbortController().signal,
    });
    expect(h.summaries).toHaveLength(2);
    for (const s of h.summaries)
      for (const canary of [SECRET, EMAIL, TERM, SYNCED]) expect(s).not.toContain(canary);
    expect(gate.prompts().length).toBeGreaterThanOrEqual(15);
    expectNothingLeaked();
  });
});

describe('pi in hybrid mode', () => {
  it('the hosted censor applies to what is sent; the typed prompt is cached for context', async () => {
    const h = await load();
    await h.emit('input', { text: `use ${SECRET} for the ${RULE_PHRASE}`, source: 'interactive' });
    const calls = processCalls();
    const { messages } = await h.emit('context', {
      messages: [{ role: 'user', content: `use ${SECRET} for the ${RULE_PHRASE}` }],
    });
    expect(messages[0].content).toBe('use SECRET_1 for the [REDACTED]');
    expect(processCalls()).toBe(calls); // judged on input, cached for the same model
    expectNothingLeaked();
  });

  it('an LLM call makes one hosted call once its system messages are known', async () => {
    const h = await load();
    const system: PiMessage = {
      role: 'system',
      content: 'You are a careful coding agent.',
    };
    const first = [{ role: 'user', content: 'write the sort' }] as PiMessage[];
    const sent = await h.emit('context', { messages: first });
    await h.emit('context_with_system', { messages: [system, ...sent.messages] });
    const before = processCalls();
    // The next call: one new turn, the same system messages (judged once, cached by digest).
    const next = [
      ...first,
      { role: 'assistant', content: [{ type: 'text', text: 'done' }] },
      { role: 'user', content: 'now the merge' },
    ] as PiMessage[];
    const sentNext = await h.emit('context', { messages: next });
    await h.emit('context_with_system', { messages: [system, ...sentNext.messages] });
    expect(processCalls()).toBe(before + 1);
    expectNothingLeaked();
  });

  it('closed: a hosted failure blocks the prompt with the reason; open: the local verdict goes', async () => {
    gate.mode = { kind: 'status', status: 503 };
    const closed = await load();
    expect(await closed.emit('input', { text: `use ${SECRET}`, source: 'interactive' })).toEqual({
      action: 'handled',
    });
    expect(closed.notices.at(-1)).toContain(
      'Signals: hosted.unavailable\nThe hosted service did not check it.',
    );
    const open = await load({ failMode: 'open' });
    const { messages } = await open.emit('context', {
      messages: [{ role: 'user', content: `use ${SECRET}` }],
    });
    expect(messages[0].content).toBe('use SECRET_1');
  });

  // 2026-11-14: many sessions on one gate, and a moment's 429.
  it('a rate limit that passes is waited out; one that does not says the gate is busy', async () => {
    const h = await load();
    gate.limit(2, 0);
    const passed = await h.emit('input', { text: `use ${SECRET}`, source: 'interactive' });
    expect(passed).not.toEqual({ action: 'handled' });
    expect(h.notices.join('\n')).not.toContain('hosted.rate_limited');
    expect(processCalls()).toBe(3);
    gate.mode = { kind: 'status', status: 429 };
    expect(await h.emit('input', { text: 'and now this', source: 'interactive' })).toEqual({
      action: 'handled',
    });
    expect(h.notices.at(-1)).toContain(
      'Signals: hosted.rate_limited\nThe hosted service is busy (rate limited) and stayed busy while Archangel Michael tried again.',
    );
    expectNothingLeaked();
  });

  it('without a key, every send is blocked and the problem named', async () => {
    const h = await load({ key: false });
    await h.emit('session_start', {});
    expect(h.notices.join('\n')).toContain(
      'remote.url is set, but there is no API key for it: set QUIS_API_KEY (the variable remote.api_key_env names)',
    );
    expect(await h.emit('input', { text: 'hello', source: 'interactive' })).toEqual({
      action: 'handled',
    });
    expect(gate.seen).toEqual([]);
  });

  it("target_model is pi's provider and model id, normalised", () => {
    expect(piTargetModel({ provider: 'anthropic', id: 'claude-opus-5-5' })).toBe(
      'anthropic/claude-opus-5-5',
    );
    expect(piTargetModel({ provider: 'openrouter', id: 'Anthropic/Claude-Sonnet-4' })).toBe(
      'anthropic/claude-sonnet-4',
    );
    expect(piTargetModel(undefined)).toBeNull();
    expect(piTargetModel({ provider: 'x', id: 'bad id' })).toBeNull();
  });
});
