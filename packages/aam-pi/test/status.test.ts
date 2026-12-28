// pi's status bar: `🛡 <share>%`, the share of judged texts AAM changed or stopped, with one
// decimal place; a problem replaces the number; the full breakdown is `/aam`.

import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Hybrid, type AamStats } from '@archangelmichael/aam';
import { MockHostedGate, MockObfuscatingEngine, RULE_PHRASE } from '@archangelmichael/aam/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAamExtension, type PiAPI } from '../src/index.js';
import { StatusTracker, breakdown, flaggedCount, shareText, statusText } from '../src/status.js';
import { harness, user } from './harness.js';

const KEY = 'sk-test-CANARY-0001';

afterEach(() => {
  vi.unstubAllEnvs();
});

/** Stats with only the given counts set. */
function stats(over: Partial<AamStats> = {}): AamStats {
  return {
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
    ...over,
  };
}

describe('the share', () => {
  it.each([
    [0, 0, ''],
    [239, 0, '0%'],
    [10_000, 1, '<0.1%'],
    [2001, 1, '<0.1%'], // 0.0499…% rounds to 0.0
    [2000, 1, '0.1%'], // 0.05% rounds up
    [250, 1, '0.4%'],
    [239, 25, '10.5%'], // a session: 22 censored + 3 redacted of 239
    [200, 21, '10.5%'],
    [3, 1, '33.3%'],
    [8, 1, '12.5%'],
    [10_000, 9_999, '>99.9%'], // 99.99% rounds to 100.0, but not everything was flagged
    [7, 7, '100%'],
  ])('%i judged, %i flagged: %j', (judged, flagged, text) => {
    expect(shareText(judged, flagged)).toBe(text);
  });

  it('counts every action that changed or stopped a text, not allow, and the hosted ones', () => {
    expect(
      flaggedCount(
        stats({
          judged: 15,
          byAction: { allow: 5, censor: 1, redact: 2, obfuscate: 3, reject: 4 },
          hostedFlagged: 2, // two of the five allowed locally, censored or rejected on the gate
        }),
      ),
    ).toBe(12);
    expect(flaggedCount(stats())).toBe(0);
  });
});

describe('the status text', () => {
  it.each([
    [{ judged: 0, flagged: 0 }, '🛡'],
    [{ judged: 239, flagged: 0 }, '🛡 0%'],
    [{ judged: 10_000, flagged: 1 }, '🛡 <0.1%'],
    [{ judged: 250, flagged: 1 }, '🛡 0.4%'],
    [{ judged: 239, flagged: 25 }, '🛡 10.5%'],
    [{ judged: 4, flagged: 4 }, '🛡 100%'],
  ] as const)('%j → %j', (state, text) => {
    expect(statusText(state)).toBe(text);
  });

  it.each([
    ['config', '🛡 ⚠ config'],
    ['terms', '🛡 ⚠ terms not synced'],
    ['engine', '🛡 ⚠ engine error'],
    ['gate', '🛡 ⚠ gate error'],
  ] as const)('the problem %s replaces the number: %j', (problem, text) => {
    expect(statusText({ judged: 239, flagged: 25, problem })).toBe(text);
    expect(statusText({ judged: 0, flagged: 0, problem })).toBe(text);
  });
});

describe('the problem tracker', () => {
  const ok = { config: false, terms: false };

  it('reports nothing while all is well', () => {
    const t = new StatusTracker();
    expect(t.problem(stats(), ok)).toBeUndefined();
    expect(t.problem(stats({ judged: 3, hostedCalls: 1 }), ok)).toBeUndefined();
  });

  it('puts the config and the terms first, as long as they last', () => {
    const t = new StatusTracker();
    // Counts only grow, as in a session.
    expect(t.problem(stats({ engineErrors: 2 }), { config: true, terms: true })).toBe('config');
    const s = stats({ engineErrors: 2, judged: 1, hostedCalls: 1, hostedErrors: 1 });
    expect(t.problem(s, { config: false, terms: true })).toBe('terms');
    expect(t.problem(s, ok)).toBe('gate'); // the failed call is still the last one
  });

  it('shows a hosted failure until a later hosted call is answered', () => {
    const t = new StatusTracker();
    expect(t.problem(stats({ judged: 1, hostedCalls: 1, hostedErrors: 1 }), ok)).toBe('gate');
    // Nothing new went to the gate (cached, or local only): still unknown, so still shown.
    expect(t.problem(stats({ judged: 1, hostedCalls: 1, hostedErrors: 1 }), ok)).toBe('gate');
    expect(t.problem(stats({ judged: 2, hostedCalls: 2, hostedErrors: 1 }), ok)).toBeUndefined();
    // A call with a failed item among answered ones is a failure.
    expect(t.problem(stats({ judged: 4, hostedCalls: 3, hostedErrors: 2 }), ok)).toBe('gate');
  });

  it('shows an engine failure until a later text is judged, before a hosted one', () => {
    const t = new StatusTracker();
    const s = stats({ judged: 1, engineErrors: 1, hostedCalls: 1, hostedErrors: 1 });
    expect(t.problem(s, ok)).toBe('engine');
    expect(t.problem(stats({ ...s, judged: 2, hostedCalls: 2 }), ok)).toBeUndefined();
  });

  it('knows whether the text went out all the same (fail_mode: open), and of a mixed call that one did not', () => {
    const t = new StatusTracker();
    const s = stats({ engineErrors: 1, engineErrorsSent: 1 });
    expect([t.problem(s, ok), t.sent]).toEqual(['engine', true]);
    const failed = stats({ ...s, engineErrors: 2 });
    expect([t.problem(failed, ok), t.sent]).toEqual(['engine', false]);
    const gate = stats({
      ...failed,
      judged: 1,
      hostedCalls: 1,
      hostedErrors: 2,
      hostedErrorsSent: 2,
    });
    expect([t.problem(gate, ok), t.sent]).toEqual(['gate', true]);
    const mixed = stats({ ...gate, hostedCalls: 2, hostedErrors: 4, hostedErrorsSent: 3 });
    expect([t.problem(mixed, ok), t.sent]).toEqual(['gate', false]);
    // Nothing new: what was said stands.
    expect([t.problem(mixed, ok), t.sent]).toEqual(['gate', false]);
  });
});

describe('/aam', () => {
  it('prints the share, then the summary one part a line', () => {
    expect(
      breakdown(
        { judged: 239, flagged: 25 },
        'judged 239 prompts · 22 censored · 3 redacted · AAM writes nothing to disk',
      ),
    ).toBe(
      [
        'Archangel Michael 🛡 10.5%: 25 of 239 judged texts changed or stopped',
        'judged 239 prompts',
        '22 censored',
        '3 redacted',
        'AAM writes nothing to disk',
      ].join('\n'),
    );
    expect(breakdown({ judged: 0, flagged: 0 }, 'judged 0 prompts').split('\n')[0]).toBe(
      'Archangel Michael 🛡: nothing judged yet',
    );
    expect(breakdown({ judged: 1, flagged: 0 }, 'judged 1 prompt').split('\n')[0]).toBe(
      'Archangel Michael 🛡 0%: 0 of 1 judged text changed or stopped',
    );
  });

  it.each([
    ['config', false, 'the configuration is invalid, so every send is blocked'],
    ['terms', false, "the account's custom terms are not synced, so nothing is sent"],
    ['terms', true, "the account's custom terms are not synced; judging goes on without them"],
    ['engine', false, 'the engine failed on the last text, so it was not sent'],
    ['engine', true, 'the engine failed on the last text, so it was sent unjudged'],
    ['gate', false, 'the hosted gate gave no usable verdict on the last call, so it was not sent'],
    [
      'gate',
      true,
      'the hosted gate gave no usable verdict on the last call, so the local verdict was sent',
    ],
  ] as const)('names the problem %s (sent %s) above the share', (problem, sent, why) => {
    const lines = breakdown(
      { judged: 239, flagged: 25, problem, sent },
      'judged 239 prompts · AAM writes nothing to disk',
    ).split('\n');
    expect(lines.slice(0, 2)).toEqual([
      `Archangel Michael ${statusText({ judged: 0, flagged: 0, problem })}: ${why}`,
      '10.5%: 25 of 239 judged texts changed or stopped',
    ]);
  });
});

describe('in pi', () => {
  it('shows the bare shield at session start, then the share after a judged call', async () => {
    const h = await harness();
    await h.emit('session_start', { reason: 'startup' });
    expect(h.statuses.at(-1)).toBe('🛡');
    await h.emit('input', { text: `k ${KEY}`, source: 'interactive' });
    expect(h.statuses.at(-1)).toBe('🛡 100%'); // obfuscated
    await h.emit('context', { messages: [user(`k ${KEY}`), user('plain words')] });
    expect(h.statuses.at(-1)).toBe('🛡 50.0%');
  });

  it('shows 0% when nothing was flagged', async () => {
    const h = await harness();
    await h.emit('input', { text: 'hello there', source: 'interactive' });
    expect(h.statuses.at(-1)).toBe('🛡 0%');
  });

  it('clears the status without a UI', async () => {
    const h = await harness();
    h.ctx.hasUI = false;
    await h.emit('input', { text: 'hello there', source: 'interactive' });
    expect(h.statuses.at(-1)).toBeUndefined();
  });

  it('shows an engine failure, and the share again once the engine judges', async () => {
    const h = await harness();
    h.engine.failWith = new Error('boom');
    await h.emit('input', { text: 'hello there', source: 'interactive' });
    expect(h.statuses.at(-1)).toBe('🛡 ⚠ engine error');
    h.engine.failWith = null;
    await h.emit('input', { text: 'hello again', source: 'interactive' });
    expect(h.statuses.at(-1)).toBe('🛡 0%');
  });

  it('shows a hosted failure (hybrid), and the share again once the gate answers', async () => {
    const gate = new MockHostedGate();
    const h = await harness({ hybrid: new Hybrid({ gate }) });
    gate.failWith = 'hosted.unreachable';
    await h.emit('context', { messages: [user('first words')] });
    expect(h.statuses.at(-1)).toBe('🛡 ⚠ gate error');
    gate.failWith = null;
    await h.emit('context', { messages: [user('first words'), user(`a ${RULE_PHRASE}`)] });
    // Judged again locally (a failed hosted judgment is not kept): 3 judged, the rule phrase
    // censored on the gate.
    expect(h.statuses.at(-1)).toBe('🛡 33.3%');
  });

  it('shows terms not synced while the account sync is pending (hybrid)', async () => {
    const h = await harness({ hybrid: new Hybrid({ gate: new MockHostedGate(), sync: true }) });
    await h.emit('session_start', { reason: 'startup' });
    expect(h.statuses.at(-1)).toBe('🛡 ⚠ terms not synced');
    await h.emit('input', { text: 'hello there', source: 'interactive' });
    expect(h.statuses.at(-1)).toBe('🛡 ⚠ terms not synced');
  });

  it('shows a configuration problem from the start', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'aam-pi-status-'));
    const path = join(dir, 'config.yaml');
    await writeFile(path, 'custom_terms:\n  - { "Acme Corp": ORG }\n');
    vi.stubEnv('QUIS_CONFIG', path);
    const handlers = new Map<string, (e: any, c: any) => unknown>();
    const statuses: (string | undefined)[] = [];
    const ctx = {
      hasUI: true,
      ui: { notify() {}, setStatus: (_k: string, t?: string) => void statuses.push(t) },
      abort() {},
    };
    const pi: PiAPI = { on: (e, h) => void handlers.set(e, h), registerCommand() {} };
    await createAamExtension({ engine: new MockObfuscatingEngine() })(pi);
    await handlers.get('session_start')!({ reason: 'startup' }, ctx);
    expect(statuses.at(-1)).toBe('🛡 ⚠ config');
    await handlers.get('input')!({ text: 'hello there', source: 'interactive' }, ctx);
    expect(statuses.at(-1)).toBe('🛡 ⚠ config');
  });

  it('/aam prints the breakdown, multi-line, counts only', async () => {
    const h = await harness();
    await h.emit('input', { text: `k ${KEY}`, source: 'interactive' });
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toBe(
      [
        'Archangel Michael 🛡 100%: 1 of 1 judged text changed or stopped',
        'judged 1 prompt',
        '1 obfuscated (SECRET ×1)',
        'AAM writes nothing to disk',
        'Judgment memory: off (not asked for by the extension’s caller)',
        'Passwords and keys in tool calls: nothing to ask you yet',
        'Subagents: not protected by Archangel Michael (turned off by the extension’s caller)',
      ].join('\n'),
    );
  });
});
