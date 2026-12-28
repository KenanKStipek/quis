// What the middleware put back into a tool call doesn't go out with the next call (docs/aam-plugin.md
// §4.4): the app keeps the call with the values, and the model gets back what it wrote.
import { Aam, resolveConfig } from '@archangelmichael/aam';
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { generateText, simulateReadableStream, streamText, type ModelMessage } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';
import { describe, expect, it } from 'vitest';

import { withArchangel } from '../src/index.js';

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};
const finish = { unified: 'tool-calls' as const, raw: 'tool_calls' };

/** A model that makes one tool call, and keeps the prompts it was sent. */
function calling(input: string) {
  const call = { type: 'tool-call' as const, toolCallId: 'c1', toolName: 'bash', input };
  return new MockLanguageModelV4({
    doGenerate: async () => ({ content: [call], finishReason: finish, usage, warnings: [] }),
    doStream: async () => ({
      stream: simulateReadableStream({
        chunks: [
          { type: 'stream-start', warnings: [] },
          { type: 'tool-input-start', id: 'c1', toolName: 'bash' },
          ...Array.from(input).map((delta) => ({
            type: 'tool-input-delta' as const,
            id: 'c1',
            delta,
          })),
          { type: 'tool-input-end', id: 'c1' },
          call,
          { type: 'finish', usage, finishReason: finish },
        ],
      }),
    }),
  });
}

describe.each([false, true])('a tool call in the app’s history (streamed: %s)', (streamed) => {
  it.each([
    [true, { command: 'echo SECRET_1 4711' }, { command: 'echo sunflower 4711' }],
    [false, { command: 'echo 4711' }, { command: 'echo 4711' }],
  ])('goes back as the model wrote it (values known: %s)', async (values, wrote, kept) => {
    const aam = new Aam({ engine: new MockObfuscatingEngine(), config: resolveConfig({}) });
    // Known as in a file the model read: `PASSWORD=sunflower`, and later `PIN=4711`.
    const map = { SECRET_1: 'sunflower' };
    if (values) aam.session.absorb('PASSWORD=SECRET_1', map);
    const model = calling(JSON.stringify(wrote));
    const messages: ModelMessage[] = [
      { role: 'user', content: 'go' },
      { role: 'assistant', content: values ? 'It is sunflower.' : 'Hm.' },
      { role: 'user', content: 'go on' },
    ];
    const run = async () => {
      const options = { model: withArchangel(model, { aam }), messages };
      if (!streamed) return (await generateText(options)).toolCalls;
      return streamText(options).toolCalls;
    };
    const [call] = await run();
    expect(call.input).toEqual(kept);
    aam.session.absorb('PASSWORD=SECRET_1 PIN=SECRET_2', { ...map, SECRET_2: '4711' });
    messages.push(
      { role: 'assistant', content: [{ ...call, type: 'tool-call' }] },
      {
        role: 'tool',
        content: [
          {
            type: 'tool-result',
            toolCallId: 'c1',
            toolName: 'bash',
            output: { type: 'text', value: 'ok' },
          },
        ],
      },
    );
    await run();
    const sent = (streamed ? model.doStreamCalls : model.doGenerateCalls)[1].prompt;
    const calls = sent.flatMap((m) => (m.role === 'assistant' ? m.content : []));
    expect(calls.find((p) => p.type === 'tool-call')).toMatchObject({ input: wrote });
  });
});

it('a custom part keeps what the provider sealed, and its words hold no value', async () => {
  const key = 'sk-test-CANARY-5e6f7a8b9c0d1e2f3a4b5c6d';
  const aam = new Aam({ engine: new MockObfuscatingEngine(), config: resolveConfig({}) });
  aam.session.absorb('SECRET_1', { SECRET_1: key });
  const other = 'sk-test-CANARY-9f8e7d6c5b4a39281706f5e4';
  const sealed = `gAAAAAB${'x9Q_-Zk4'.repeat(300_000)}==`;
  // A key alone has no white space either.
  const part = (note: string, id: string) => ({
    type: 'custom' as const,
    kind: 'acme.compaction',
    providerOptions: { acme: { sealed, note, id } },
  });
  const model = calling('{}');
  const messages = [
    { role: 'user', content: 'go' },
    { role: 'assistant', content: [part(`has ${key}`, other)] },
    { role: 'user', content: 'go on' },
  ] as unknown as ModelMessage[];
  await generateText({ model: withArchangel(model, { aam }), messages });
  expect(model.doGenerateCalls[0].prompt[1].content).toMatchObject([
    part('has SECRET_1', 'SECRET_2'),
  ]);
});
