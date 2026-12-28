// Placeholder numbering versus literal placeholders in pi's context (decided
// 2026-11-16), with the real gate-core engine through the extension.
//
// A stored summary that kept placeholders, a file a held-back command wrote, a pasted `SECRET_1`:
// a later pi session (or this one after a restart) starts a fresh placeholder namespace. A new
// secret's placeholder never takes a `{CATEGORY}_{N}` that appears literally in any text of the
// request it goes out in, so the model never sees one name for two values, and a reply's literal
// is never restored (restore covers only what this request emitted). These tests first pinned the
// collision (a new secret got `SECRET_1` too); they now pin the fix. Whether a failed AAM summary
// may fall back to pi summarizing the judged copy is decided apart from this (it still cancels).

import { loadEngine } from '@archangelmichael/aam/node';
import { describe, expect, it } from 'vitest';

import type { PiMessage } from '../src/index.js';
import { harness, user } from './harness.js';

const OLD = 'sk-test-CANARY-0001';
const NEW = 'sk-test-CANARY-0002';

const textOf = (m: PiMessage) => (m.content as { text: string }[])[0].text;

describe('placeholder numbering versus literal placeholders in the context', () => {
  it('a stored summary holds SECRET_1 literally: a new secret after a restart is SECRET_2', async () => {
    // Session 1 judged OLD as SECRET_1; suppose pi had stored the summary with that placeholder.
    const first = await harness({ engine: await loadEngine() });
    const sent1 = (await first.emit('context', { messages: [user(`deploy with ${OLD}`)] }))
      .messages as PiMessage[];
    expect(sent1[0].content).toBe('deploy with SECRET_1');

    // Session 2 (a restart: a new namespace) sends that summary plus a new secret.
    const second = await harness({ engine: await loadEngine() });
    const storedSummary: PiMessage = {
      role: 'compactionSummary',
      summary: 'The user deployed with SECRET_1.',
      tokensBefore: 1,
      timestamp: 1,
    };
    const sent2 = (
      await second.emit('context', { messages: [storedSummary, user(`now rotate to ${NEW}`)] })
    ).messages as PiMessage[];
    expect(sent2[0].summary).toBe('The user deployed with SECRET_1.');
    expect(sent2[1].content).toBe('now rotate to SECRET_2');

    // The model answers about the old summary's SECRET_1: it is not this request's, so it stays.
    const reply: PiMessage = {
      role: 'assistant',
      content: [{ type: 'text', text: 'The earlier deploy used SECRET_1; now SECRET_2.' }],
    };
    const restored = (await second.emit('message_end', { message: reply })).message as PiMessage;
    expect(textOf(restored)).toBe(`The earlier deploy used SECRET_1; now ${NEW}.`);
  });

  it('one judged text holding a literal and a new secret', async () => {
    const h = await harness({ engine: await loadEngine() });
    const sent = (
      await h.emit('context', {
        messages: [user(`SECRET_1 was the old key; the new one is ${NEW}`)],
      })
    ).messages as PiMessage[];
    expect(sent[0].content).toBe('SECRET_1 was the old key; the new one is SECRET_2');
  });

  it('a tool result holding a literal and a new secret (the reproduction)', async () => {
    const h = await harness({ engine: await loadEngine() });
    const messages: PiMessage[] = [
      user('read the notes'),
      {
        role: 'assistant',
        content: [{ type: 'toolCall', id: 'c1', name: 'read', arguments: { path: 'notes.md' } }],
      },
      {
        role: 'toolResult',
        toolCallId: 'c1',
        toolName: 'read',
        content: [{ type: 'text', text: `the old key was SECRET_1; new ${NEW}` }],
        isError: false,
        timestamp: 1,
      },
    ];
    const sent = (await h.emit('context', { messages })).messages as PiMessage[];
    expect(textOf(sent[2])).toBe('the old key was SECRET_1; new SECRET_2');
  });

  it('an edit tool call holding a literal is never restored to the new secret', async () => {
    const h = await harness({ engine: await loadEngine() });
    const messages: PiMessage[] = [
      {
        role: 'toolResult',
        toolCallId: 'c0',
        toolName: 'read',
        content: [{ type: 'text', text: "deploy.sh: echo 'deploy with SECRET_1'" }],
        isError: false,
        timestamp: 1,
      },
      user(`rotate the key to ${NEW}, keep the script`),
    ];
    const sent = (await h.emit('context', { messages })).messages as PiMessage[];
    expect(sent[1].content).toBe('rotate the key to SECRET_2, keep the script');
    const reply: PiMessage = {
      role: 'assistant',
      content: [
        {
          type: 'toolCall',
          id: 'c1',
          name: 'edit',
          arguments: { path: 'deploy.sh', newText: "echo 'deploy with SECRET_1'", key: 'SECRET_2' },
        },
      ],
    };
    const restored = (await h.emit('message_end', { message: reply })).message as PiMessage;
    expect((restored.content as unknown as { arguments: unknown }[])[0].arguments).toEqual({
      path: 'deploy.sh',
      newText: "echo 'deploy with SECRET_1'",
      key: NEW,
    });
  });

  it('a literal in assistant history and several categories', async () => {
    const h = await harness({ engine: await loadEngine() });
    const messages: PiMessage[] = [
      user('what did you write?'),
      { role: 'assistant', content: [{ type: 'text', text: 'I wrote EMAIL_1 and SECRET_1.' }] },
      user(`mail jane@example.com the key ${NEW}`),
    ];
    const sent = (await h.emit('context', { messages })).messages as PiMessage[];
    expect(sent[2].content).toBe('mail EMAIL_2 the key SECRET_2');
  });

  it('a literal in the run’s system prompt (before_agent_start, which context never sees)', async () => {
    const h = await harness({ engine: await loadEngine() });
    await h.emit('before_agent_start', { systemPrompt: 'Examples use SECRET_1 and SECRET_2.' });
    const sent = (await h.emit('context', { messages: [user(`deploy with ${NEW}`)] }))
      .messages as PiMessage[];
    expect(sent[0].content).toBe('deploy with SECRET_3');
  });

  it('a literal in a system message seen by an earlier call (context_with_system)', async () => {
    const h = await harness({ engine: await loadEngine() });
    const system: PiMessage = {
      role: 'system',
      content: 'AGENTS.md: placeholders look like SECRET_1.',
      sections: { tools: 'never echo SECRET_2' },
    };
    const first = (await h.emit('context', { messages: [user('hello')] })).messages as PiMessage[];
    await h.emit('context_with_system', { messages: [system, ...first] });
    await h.emit('message_end', {
      message: { role: 'assistant', content: [{ type: 'text', text: 'hi' }] },
    });
    const sent = (
      await h.emit('context', {
        messages: [
          user('hello'),
          { role: 'assistant', content: [{ type: 'text', text: 'hi' }] },
          user(`now use ${NEW}`),
        ],
      })
    ).messages as PiMessage[];
    expect(sent[2].content).toBe('now use SECRET_3');
  });

  it('a name the call emitted that its system messages hold literally is not restored', async () => {
    const h = await harness({ engine: await loadEngine() });
    const sent = (await h.emit('context', { messages: [user(`deploy with ${NEW}`)] }))
      .messages as PiMessage[];
    expect(sent[0].content).toBe('deploy with SECRET_1');
    // Only now does pi show the system messages: one writes SECRET_1 as an example.
    const system = { role: 'system', content: 'Placeholders look like SECRET_1.' } as PiMessage;
    await h.emit('context_with_system', { messages: [system, ...sent] });
    const reply: PiMessage = {
      role: 'assistant',
      content: [{ type: 'text', text: 'Deployed with SECRET_1.' }],
    };
    const restored = (await h.emit('message_end', { message: reply })) as
      { message: PiMessage } | undefined;
    // Ambiguous in this call: left as the model wrote it, never a wrong value.
    expect(restored?.message ?? reply).toEqual(reply);
    // The next call numbers past it.
    const next = (
      await h.emit('context', { messages: [user(`deploy with ${NEW}`), user(`and ${OLD}`)] })
    ).messages as PiMessage[];
    expect(next[1].content).toBe('and SECRET_2');
  });

  it('a thinking block’s literal is reserved (the model reads it)', async () => {
    const h = await harness({ engine: await loadEngine() });
    const messages: PiMessage[] = [
      user('read the config'),
      {
        role: 'assistant',
        content: [
          { type: 'thinking', thinking: 'the file says SECRET_1', thinkingSignature: 'sig' },
          { type: 'text', text: 'ok' },
        ],
      },
      user(`keys ${NEW} and ${OLD}`),
    ];
    const sent = (await h.emit('context', { messages })).messages as PiMessage[];
    expect(sent[2].content).toBe('keys SECRET_2 and SECRET_3');
  });
});
