// §5 details: the exact malformed-map definition, Aam.clear(), and the policy
// version in the judgment cache key.

import { describe, expect, it } from 'vitest';

import {
  Aam,
  WITHHELD_TEXT,
  resolveConfig,
  type Engine,
  type JudgeRequest,
  type Verdict,
} from '../src/index.js';

const KEY = 'sk-test-CANARY-0001';

function engineReturning(
  make: (req: JudgeRequest) => Partial<Verdict>,
): Engine & { calls: number } {
  const e = {
    name: 'fixed',
    calls: 0,
    async judge(req: JudgeRequest): Promise<Verdict> {
      e.calls++;
      return {
        action: 'allow',
        riskScore: 0,
        signals: [],
        outputPrompt: req.text,
        obfuscationMap: null,
        policyId: req.policy,
        policyVersion: '1',
        ...make(req),
      };
    },
  };
  return e;
}

const signal = { category: 'sensitive', name: 'sensitive.secret', span: null, score: 0.6 };
const closed = resolveConfig();
const open = resolveConfig({ flags: { failMode: 'open' } });

describe('§5 malformed engine output is an engine error', () => {
  const cases: Array<[string, (req: JudgeRequest) => Partial<Verdict>]> = [
    [
      'a key that is not placeholder-shaped',
      () => ({
        action: 'obfuscate',
        signals: [signal],
        outputPrompt: 'x secret_1',
        obfuscationMap: { secret_1: KEY },
      }),
    ],
    [
      'an empty original',
      () => ({
        action: 'obfuscate',
        signals: [signal],
        outputPrompt: 'x SECRET_1',
        obfuscationMap: { SECRET_1: '' },
      }),
    ],
    [
      'a missing output_prompt on censor',
      () => ({ action: 'censor', signals: [signal], outputPrompt: null }),
    ],
    [
      'a missing output_prompt on obfuscate',
      () => ({
        action: 'obfuscate',
        signals: [signal],
        outputPrompt: null,
        obfuscationMap: { SECRET_1: KEY },
      }),
    ],
    [
      'a missing output_prompt on an allow with signals',
      () => ({ action: 'allow', signals: [signal], outputPrompt: null }),
    ],
    [
      'a missing output_prompt on a clean allow',
      () => ({ action: 'allow', signals: [], outputPrompt: null }),
    ],
  ];
  it.each(cases)('%s (rejects with engine.error, open or closed)', async (_name, make) => {
    for (const config of [closed, open]) {
      const aam = new Aam({ engine: engineReturning(make), config });
      expect(await aam.user(`x ${KEY}`, { newest: true })).toMatchObject({
        kind: 'rejected',
        signals: ['engine.error'],
      });
      expect(await aam.document(`x ${KEY}`)).toBe(WITHHELD_TEXT);
      expect(aam.session.counts().placeholders).toBe(0);
    }
  });

  it('a reject needs no output_prompt', async () => {
    const reject = new Aam({
      engine: engineReturning(() => ({ action: 'reject', signals: [signal], outputPrompt: null })),
      config: closed,
    });
    expect(await reject.user('x', { newest: true })).toMatchObject({
      kind: 'rejected',
      signals: ['sensitive.secret'],
    });
  });

  it("a clean allow forwards the engine's output_prompt, never the raw segment (§4.5)", async () => {
    const allow = new Aam({
      engine: engineReturning(() => ({
        action: 'allow',
        signals: [],
        outputPrompt: 'typed exactly',
      })),
      config: closed,
    });
    expect(await allow.user('typed\u200B exactly', { newest: true })).toEqual({
      kind: 'text',
      text: 'typed exactly',
    });
  });
});

describe('Aam.clear()', () => {
  it('forgets the session and the judgment cache', async () => {
    const engine = engineReturning((req) => ({
      action: 'obfuscate',
      signals: [signal],
      outputPrompt: req.text.replace(KEY, 'SECRET_1'),
      obfuscationMap: { SECRET_1: KEY },
    }));
    const aam = new Aam({ engine });
    await aam.user(`a ${KEY}`, { newest: true });
    expect(aam.session.hasPlaceholders()).toBe(true);
    aam.clear();
    expect(aam.session.hasPlaceholders()).toBe(false);
    expect(aam.restoreFor(['SECRET_1']).text('SECRET_1')).toBe('SECRET_1');
    await aam.user(`a ${KEY}`, { newest: true });
    expect(engine.calls).toBe(2); // not served from the old cache
  });
});

describe('judgment cache', () => {
  it('does not serve a judgment made under an older policy version', async () => {
    let version = '1';
    const engine = engineReturning(() => ({ policyVersion: version }));
    const aam = new Aam({ engine });
    await aam.user('hello', { newest: true });
    await aam.user('hello', { newest: true });
    expect(engine.calls).toBe(1);
    version = '2'; // the engine's policy changed under us (e.g. a hot-swapped engine)
    await aam.user('other', { newest: true });
    await aam.user('hello', { newest: true });
    expect(engine.calls).toBe(3);
  });
});
