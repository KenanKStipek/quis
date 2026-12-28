// With an invalid config the extension fails closed — every send is blocked with a notice that
// lists the problems (never values) until the config is fixed; it never runs on defaults.

import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createAamExtension, type PiAPI } from '../src/index.js';

const TERM = 'Acme Corp';

afterEach(() => {
  vi.unstubAllEnvs();
});

async function load() {
  const dir = await mkdtemp(join(tmpdir(), 'aam-pi-cfg-'));
  const path = join(dir, 'config.yaml');
  await writeFile(path, `custom_terms:\n  - { "${TERM}": ORG }\n`);
  vi.stubEnv('QUIS_CONFIG', path);
  const engine = new MockObfuscatingEngine();
  const handlers = new Map<string, (e: any, c: any) => unknown>();
  const notices: string[] = [];
  let aborts = 0;
  const ctx = {
    hasUI: true,
    ui: { notify: (m: string) => void notices.push(m), setStatus() {} },
    abort: () => void aborts++,
  };
  const pi: PiAPI = { on: (e, h) => void handlers.set(e, h), registerCommand() {} };
  await createAamExtension({ engine })(pi);
  return {
    engine,
    notices,
    ctx,
    aborts: () => aborts,
    emit: (e: string, p: unknown) => handlers.get(e)!(p, ctx) as any,
  };
}

describe('invalid config', () => {
  it('blocks the prompt, lists the problems without values, and judges nothing', async () => {
    const h = await load();
    expect(await h.emit('input', { text: 'hello there', source: 'interactive' })).toEqual({
      action: 'handled',
    });
    const notice = h.notices.join('\n');
    expect(notice).toContain(
      'Signals: config.invalid\nProblems: custom_terms[0] has an unknown key (allowed: value, category) (line 2)',
    );
    expect(notice).toContain('custom_terms[0]');
    expect(notice).not.toContain(TERM);
    expect(h.engine.requests).toHaveLength(0);
  });

  it('withholds everything at context time and cancels summaries', async () => {
    const h = await load();
    const sent = (await h.emit('context', { messages: [{ role: 'user', content: 'hi' }] }))
      .messages;
    expect(sent[0].content).toBe('[withheld by Archangel Michael]');
    expect(
      await h.emit('session_before_compact', {
        preparation: { messagesToSummarize: [], turnPrefixMessages: [] },
      }),
    ).toEqual({ cancel: true });
  });
});

describe('oversized segments (§6)', () => {
  it('reject the typed prompt and withhold the rest at context time, whatever fail_mode says', async () => {
    const { resolveConfig } = await import('@archangelmichael/aam');
    const engine = new MockObfuscatingEngine();
    const handlers = new Map<string, (e: any, c: any) => unknown>();
    const notices: string[] = [];
    const ctx = {
      hasUI: true,
      ui: { notify: (m: string) => void notices.push(m), setStatus() {} },
      abort() {},
    };
    await createAamExtension({
      engine,
      config: resolveConfig({ flags: { failMode: 'open' } }),
      maxSegmentBytes: 32,
    })({ on: (e, h) => void handlers.set(e, h), registerCommand() {} });
    const big = 'y'.repeat(40);
    expect(await handlers.get('input')!({ text: big, source: 'interactive' }, ctx)).toEqual({
      action: 'handled',
    });
    expect(notices.at(-1)).toContain('Signals: aam.segment_too_large');
    const sent = (
      (await handlers.get('context')!(
        {
          messages: [
            {
              role: 'toolResult',
              toolCallId: 't',
              toolName: 'read',
              content: [{ type: 'text', text: big }],
              isError: false,
            },
            { role: 'user', content: 'ok' },
          ],
        },
        ctx,
      )) as any
    ).messages;
    expect(sent[0].content[0].text).toBe('[withheld by Archangel Michael]');
    expect(engine.requests.map((r) => r.text)).toEqual(['ok']);
  });
});
