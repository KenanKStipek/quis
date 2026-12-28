// `names` (docs/aam-plugin.md §7), the experimental opt-in: off by default, the prompt reaches the
// model as typed; on, the real engine's PERSON placeholder goes out and the reply comes back with
// the name.

import { Aam, resolveConfig } from '@archangelmichael/aam';
import { loadEngine } from '@archangelmichael/aam/node';
import { generateText } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';
import { describe, expect, it } from 'vitest';

import { withArchangel } from '../src/index.js';

const PROMPT = 'Can you email Jennifer about the launch?';

function model() {
  return new MockLanguageModelV4({
    doGenerate: {
      content: [{ type: 'text', text: 'Drafted a note to PERSON_1.' }],
      finishReason: { unified: 'stop', raw: 'stop' },
      usage: {
        inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
        outputTokens: { total: 1, text: 1, reasoning: 0 },
      },
      warnings: [],
    },
  });
}

describe('names', () => {
  it('off by default: the name reaches the model as typed', async () => {
    const mock = model();
    const aam = new Aam({ engine: await loadEngine() });
    await generateText({ model: withArchangel(mock, { aam }), prompt: PROMPT });
    expect(JSON.stringify(mock.doGenerateCalls[0].prompt)).toContain(PROMPT);
  });

  it('on: the model sees PERSON_1, the caller sees the name', async () => {
    const mock = model();
    const config = resolveConfig({ flags: { names: true } });
    const result = await generateText({
      model: withArchangel(mock, { aam: { engine: await loadEngine(), config } }),
      prompt: PROMPT,
    });
    const sent = JSON.stringify(mock.doGenerateCalls[0].prompt);
    expect(sent).toContain('Can you email PERSON_1 about the launch?');
    expect(sent).not.toContain('Jennifer');
    expect(result.text).toBe('Drafted a note to Jennifer.');
  });
});
