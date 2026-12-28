import { EngineError, EngineUnavailable, type Verdict } from '@archangelmichael/aam';
import { describe, expect, it } from 'vitest';

import { BackgroundEngine, engineFailureMessage } from '../src/content/remote-engine.js';

const verdict: Verdict = {
  action: 'allow',
  riskScore: 0,
  signals: [],
  outputPrompt: 'x',
  obfuscationMap: null,
  policyId: 'aam.user',
  policyVersion: '1',
};

describe('BackgroundEngine', () => {
  it('returns the verdict from the engine host', async () => {
    const engine = new BackgroundEngine(async () => ({ ok: true, verdict }));
    expect(await engine.judge({ text: 'x', policy: 'aam.user' })).toEqual(verdict);
  });

  it.each([
    ['host error', async () => ({ ok: false as const, error: 'EngineError' })],
    ['no response', async () => undefined],
    [
      'extension context invalidated',
      async () => {
        throw new Error('Extension context invalidated.');
      },
    ],
  ])('%s → EngineError', async (_name, send) => {
    await expect(
      new BackgroundEngine(send, 10_000, 1).judge({ text: 'secret-ish', policy: 'aam.user' }),
    ).rejects.toThrow(EngineError);
  });

  it('retries a transport failure while the background wakes up, then succeeds', async () => {
    let calls = 0;
    const engine = new BackgroundEngine(
      async () => {
        if (++calls < 3)
          throw new Error('Could not establish connection. Receiving end does not exist.');
        return { ok: true as const, verdict };
      },
      10_000,
      1,
    );
    expect(await engine.judge({ text: 'x', policy: 'aam.user' })).toEqual(verdict);
    expect(calls).toBe(3);
  });

  it('does not retry a verdict-level error from the host', async () => {
    let calls = 0;
    const engine = new BackgroundEngine(
      async () => (calls++, { ok: false as const, error: 'EngineError' }),
      10_000,
      1,
    );
    await expect(engine.judge({ text: 'x', policy: 'aam.user' })).rejects.toThrow(EngineError);
    expect(calls).toBe(1);
  });

  it('times out instead of hanging the composer', async () => {
    const engine = new BackgroundEngine(() => new Promise(() => {}), 20);
    await expect(engine.judge({ text: 'x', policy: 'aam.user' })).rejects.toThrow('timed out');
  });

  it('does not echo transport error text (it could contain the prompt)', async () => {
    const engine = new BackgroundEngine(
      async () => {
        throw new Error('failed to send: sk-test-CANARY-0001');
      },
      10_000,
      1,
    );
    await expect(engine.judge({ text: 'x', policy: 'aam.user' })).rejects.toThrow(
      /^engine unavailable$/,
    );
  });
});

describe('BackgroundEngine failure reasons — counts only', () => {
  it.each([
    ['timeout', () => new BackgroundEngine(() => new Promise(() => {}), 10, 1)],
    [
      'transport',
      () =>
        new BackgroundEngine(
          async () => {
            throw new Error('Receiving end does not exist.');
          },
          10_000,
          1,
        ),
    ],
    ['transport', () => new BackgroundEngine(async () => undefined, 10_000, 1)],
    [
      'host',
      () =>
        new BackgroundEngine(async () => ({ ok: false as const, error: 'EngineError' }), 10_000, 1),
    ],
    [
      'invalid',
      () =>
        new BackgroundEngine(async () => ({ ok: false as const, error: 'bad request' }), 10_000, 1),
    ],
    [
      'invalid',
      () =>
        new BackgroundEngine(
          async () => ({ ok: true as const, verdict: { action: 'allow' } as unknown as Verdict }),
          10_000,
          1,
        ),
    ],
    [
      'orphaned',
      () =>
        new BackgroundEngine(
          async () => {
            throw new Error('Extension context invalidated.');
          },
          10_000,
          1,
        ),
    ],
    [
      'orphaned',
      () =>
        new BackgroundEngine(
          async () => ({ ok: true as const, verdict }),
          10_000,
          1,
          () => false,
        ),
    ],
  ] as const)('%s', async (kind, make) => {
    const engine = make();
    const error: unknown = await engine
      .judge({ text: 'x', policy: 'aam.user' })
      .catch((e: unknown) => e);
    // Only an engine that wasn't there, or didn't answer in time, is one `failMode: 'open'` passes.
    expect(error).toBeInstanceOf(EngineError);
    expect(error instanceof EngineUnavailable).toBe(
      kind === 'orphaned' || kind === 'transport' || kind === 'timeout',
    );
    expect(engine.lastFailure).toBe(kind);
    expect(engine.diagnostics().failures[kind]).toBe(1);
    expect(engineFailureMessage(kind)).toMatch(
      kind === 'orphaned' ? /reload this page/i : new RegExp(`\\(${kind}\\)`),
    );
  });

  it('warms the engine host and records timings', async () => {
    const sent: string[] = [];
    const engine = new BackgroundEngine(
      async (m) => (
        sent.push(m.kind),
        m.kind === 'aam.warm'
          ? { ok: true as const, warm: true as const, compileMs: 12 }
          : { ok: true as const, verdict, ms: 3 }
      ),
      10_000,
      1,
    );
    await engine.warm();
    await engine.judge({ text: 'x', policy: 'aam.user' });
    expect(sent).toEqual(['aam.warm', 'aam.judge']);
    const d = engine.diagnostics();
    expect(d.compileMs).toBe(12);
    expect(d.lastJudgeMs).toBeGreaterThanOrEqual(0);
    expect(d.lastHostMs).toBe(3);
  });
});
