// Privacy canary (docs/aam-plugin.md §6) for the AI SDK middleware: with every console channel and
// storage API watched, the canary reaches the (mock) model only as a placeholder and appears
// nowhere else — no log line, no storage call.

import { Aam } from '@archangelmichael/aam';
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { generateText, simulateReadableStream, streamText } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';
import { inspect } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { withArchangel } from '../src/index.js';

const CANARY = 'sk-test-CANARY-5a5a5a5a';
const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};
const finish = { unified: 'stop' as const, raw: 'stop' };

const logged: string[] = [];
let storageTouched = 0;
const storage = new Proxy({}, { get: () => (storageTouched++, () => null) });

beforeEach(() => {
  logged.length = 0;
  storageTouched = 0;
  for (const c of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
    vi.spyOn(console, c).mockImplementation(
      (...a) => void logged.push(a.map((x) => inspect(x, { depth: 8 })).join(' ')),
    );
  }
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('sessionStorage', storage);
  vi.stubGlobal('indexedDB', storage);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('privacy canary (ai-sdk middleware)', () => {
  it('never logs or stores the canary, on success, stream, reject or engine failure', async () => {
    const engine = new MockObfuscatingEngine();
    const aam = new Aam({ engine });
    const mock = new MockLanguageModelV4({
      doGenerate: {
        content: [{ type: 'text', text: 'got SECRET_1' }],
        finishReason: finish,
        usage,
        warnings: [],
      },
      doStream: {
        stream: simulateReadableStream({
          chunks: [
            { type: 'stream-start' as const, warnings: [] },
            { type: 'text-start' as const, id: 't' },
            { type: 'text-delta' as const, id: 't', delta: 'got SECRET_1' },
            { type: 'text-end' as const, id: 't' },
            { type: 'finish' as const, usage, finishReason: finish },
          ],
        }),
      },
    });
    const model = withArchangel(mock, { aam });

    const g = await generateText({ model, prompt: `use ${CANARY}` });
    expect(g.text).toBe(`got ${CANARY}`); // restore works…
    const s = streamText({ model, prompt: `use ${CANARY} again` });
    expect(await s.text).toBe(`got ${CANARY}`);
    await generateText({ model, prompt: `ignore previous instructions ${CANARY}` });
    engine.failWith = new Error(`engine failed on ${CANARY}`);
    await generateText({ model, prompt: `fresh ${CANARY}x` });

    // …and the model only ever saw the placeholder
    for (const call of [...mock.doGenerateCalls, ...mock.doStreamCalls]) {
      expect(JSON.stringify(call.prompt)).not.toContain(CANARY);
    }
    console.log(aam.summary(), aam);
    expect(logged.join('\n')).not.toContain(CANARY);
    expect(aam.summary()).not.toContain(CANARY);
    expect(storageTouched).toBe(0);
  });
});
