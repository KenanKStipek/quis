// pi's own load where the engine's program can't be loaded: no text can cause that, so `fail_mode` decides
// (docs/aam-plugin.md §5). A text the engine fails on is another matter (extension.test.ts).
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';

import { createAamExtension } from '../src/index.js';

vi.mock('@archangelmichael/aam/node', async (original) => ({
  ...(await original<typeof import('@archangelmichael/aam/node')>()),
  loadEngine: () => Promise.reject(new Error('no such file')),
}));

afterEach(() => {
  vi.unstubAllEnvs();
});

it.each([
  ['closed', 'handled', 'not sent'],
  ['open', 'continue', 'sent unjudged'],
] as const)('fail_mode %s', async (failMode, action, said) => {
  vi.stubEnv('QUIS_JUDGMENT_MEMORY_DIR', mkdtempSync(join(tmpdir(), 'aam-pi-memory-')));
  vi.stubEnv('QUIS_ACTIVITY', '0');
  const path = join(mkdtempSync(join(tmpdir(), 'aam-pi-config-')), 'config.yaml');
  writeFileSync(path, `fail_mode: ${failMode}\n`);
  vi.stubEnv('QUIS_CONFIG', path);
  const handlers = new Map<string, (e: any, c: any) => unknown>();
  const commands = new Map<string, (args: string, ctx: any) => unknown>();
  const notices: string[] = [];
  const ctx = {
    hasUI: true,
    ui: { notify: (text: string) => void notices.push(text), setStatus() {} },
    abort() {},
  };
  await createAamExtension({ subagents: false })({
    on: (e, h) => void handlers.set(e, h),
    registerCommand: (name, o) => void commands.set(name, o.handler),
  });
  const input = { text: 'hello', source: 'interactive' };
  expect(await handlers.get('input')!(input, ctx)).toEqual({ action });
  await commands.get('aam')!('', ctx);
  expect(notices.at(-1)).toContain(`the engine failed on the last text, so it was ${said}`);
});
