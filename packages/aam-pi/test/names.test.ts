// `names` (docs/aam-plugin.md §7), the experimental opt-in: pi reads it from the shared config file
// (or QUIS_NAMES) like every other setting. Off by default; on, the real engine's PERSON
// placeholder is what the model sees and the finished reply holds the name again.

import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resolveConfig } from '@archangelmichael/aam';
import { loadEngine } from '@archangelmichael/aam/node';
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAamExtension, type PiAPI, type PiMessage } from '../src/index.js';
import { harness, user } from './harness.js';

const PROMPT = 'Can you email Jennifer about the launch?';

afterEach(() => {
  vi.unstubAllEnvs();
});

async function fromConfigFile(body: string) {
  const dir = await mkdtemp(join(tmpdir(), 'aam-pi-names-'));
  const path = join(dir, 'config.yaml');
  await writeFile(path, body);
  vi.stubEnv('QUIS_CONFIG', path);
  const engine = new MockObfuscatingEngine();
  const handlers = new Map<string, (e: any, c: any) => unknown>();
  const ctx = { hasUI: true, ui: { notify() {}, setStatus() {} } };
  const pi: PiAPI = { on: (e, h) => void handlers.set(e, h), registerCommand() {} };
  await createAamExtension({ engine })(pi);
  await handlers.get('context')!({ messages: [user(PROMPT)] }, ctx);
  return engine.requests.map((r) => r.names);
}

describe('names', () => {
  it('comes from the config file: off by default, on with names: true', async () => {
    expect(await fromConfigFile('judge_system: false\n')).toEqual([false]);
    expect(await fromConfigFile('names: true\n')).toEqual([true]);
  });

  it('off: the name goes out as typed', async () => {
    const h = await harness({ engine: await loadEngine() });
    const sent = (await h.emit('context', { messages: [user(PROMPT)] })).messages as PiMessage[];
    expect(sent[0].content).toBe(PROMPT);
  });

  it('on: the model sees PERSON_1 and the finished reply holds the name', async () => {
    const h = await harness({
      engine: await loadEngine(),
      config: resolveConfig({ flags: { names: true } }),
    });
    const sent = (await h.emit('context', { messages: [user(PROMPT)] })).messages as PiMessage[];
    expect(sent[0].content).toBe('Can you email PERSON_1 about the launch?');
    const reply: PiMessage = {
      role: 'assistant',
      content: [{ type: 'text', text: 'Drafted a note to PERSON_1.' }],
    };
    const restored = (await h.emit('message_end', { message: reply })).message as PiMessage;
    expect((restored.content as any[])[0].text).toBe('Drafted a note to Jennifer.');
  });
});
