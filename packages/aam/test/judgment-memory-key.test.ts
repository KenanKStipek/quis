// The judgment-memory key (memory-node.ts `acquireKey`): asked of a local quis that speaks
// aam-jm-key/1 (the byte check before it is run, then its reply), else quis's 0600 key file. Only stub
// quis scripts under a scratch HOME are ever run here: never a real quis, never /usr/bin/security.

import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { mkdirSync, symlinkSync } from 'node:fs';

import {
  FALLBACK_KEY_FILE,
  JudgmentMemory,
  KEY_PROTOCOL,
  acquireKey,
  defaultMemoryDir,
  findQuis,
  quisCandidates,
  speaksKeyProtocol,
} from '../src/memory-node.js';

const scratch: string[] = [];
function tempDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'am-jmpi-key-'));
  chmodSync(d, 0o700);
  scratch.push(d);
  return d;
}
afterEach(() => {
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
});

const KEY = 'c0ffee'.repeat(10) + 'c0ff';

/** A stub quis: logs its arguments, then runs `body`. `marker` puts the protocol string in its bytes. */
function stubQuis(dir: string, body: string, marker = true): { path: string; log: string } {
  const path = join(dir, 'quis');
  const log = join(dir, 'quis.log');
  writeFileSync(
    path,
    [
      '#!/bin/sh',
      marker ? `# speaks ${KEY_PROTOCOL}` : '# an older quis',
      `printf '%s\\n' "$$" "$@" >> '${log}'`,
      body,
      '',
    ].join('\n'),
    { mode: 0o700 },
  );
  return { path, log };
}
const env = (home: string) => ({ PATH: '/usr/bin:/bin', HOME: home });

describe('the key from the local quis', () => {
  it('asks a quis that speaks aam-jm-key/1, on a pipe, and makes no key file', async () => {
    const home = tempDir();
    const dir = tempDir();
    const quis = stubQuis(home, `printf 'aam-jm-key/1 keychain ${KEY}\\n'`);
    expect(await speaksKeyProtocol(quis.path)).toBe(true);
    const got = await acquireKey(dir, { quis: quis.path, env: env(home) });
    expect([Buffer.from(got.key).toString('hex'), got.place, got.via]).toEqual([
      KEY,
      'keychain',
      'quis',
    ]);
    const args = readFileSync(quis.log, 'utf8').trim().split('\n').slice(1);
    expect(args).toEqual(['memory', 'integration-key', '--protocol', KEY_PROTOCOL, '--dir', dir]);
    expect(args.join(' ')).not.toContain(KEY);
    expect(existsSync(join(dir, 'key'))).toBe(false);
    const memory = await JudgmentMemory.open({
      dir,
      key: { quis: quis.path, env: env(home) },
      engineBuild: 'e',
      settings: {
        policies: { user: 'aam.user', document: 'aam.document' },
        customTerms: [],
        names: false,
      },
    });
    expect([memory.keyPlace, memory.keyVia]).toEqual(['keychain', 'quis']);
    // The same key, so quis's own conversation names: the conformance vectors' key gives theirs.
    expect(memory.keys.conversationName('pi', 's-1')).toHaveLength(64);
  });

  it('never runs a quis whose bytes predate the protocol: the key file serves', async () => {
    const home = tempDir();
    const dir = tempDir();
    // Its bytes never hold the protocol string, even in what it would print.
    const quis = stubQuis(home, `printf 'aam-jm-key/%s keychain ${KEY}\\n' 1`, false);
    expect(await speaksKeyProtocol(quis.path)).toBe(false);
    const got = await acquireKey(dir, { quis: quis.path, env: env(home) });
    expect([got.place, got.via]).toEqual(['file', 'file']);
    expect(got.why).toMatch(/predates/);
    expect(existsSync(quis.log)).toBe(false); // never started
    const key = statSync(join(dir, FALLBACK_KEY_FILE));
    expect([key.mode & 0o777, key.size]).toEqual([0o600, 32]);
    expect(Buffer.from(got.key)).toEqual(readFileSync(join(dir, FALLBACK_KEY_FILE)));
    expect(got.made).toBe(true);
    expect((await acquireKey(dir, { quis: null })).made).toBe(false);
  });

  it('pi’s own key file is one quis’s reconciliation never touches', async () => {
    const dir = tempDir();
    const settings = {
      policies: { user: 'aam.user', document: 'aam.document' },
      customTerms: [],
      names: false,
    };
    const open = () =>
      JudgmentMemory.open({ dir, key: { quis: null }, engineBuild: 'e', settings });
    const c = (await open()).conversation('pi', 's');
    await c.load();
    const ctx = { role: 'user' as const, policyId: 'aam.user', synced: null };
    c.rememberLocal(ctx, '3', 'fine', { action: 'allow', signals: [], output: 'fine', map: {} });
    await c.flush();
    expect(existsSync(join(dir, 'key')), 'quis’s key file is never made by pi').toBe(false);
    // What every quis run with a Keychain key does to a key file beside it (aam-core key.rs).
    rmSync(join(dir, 'key'), { force: true });
    const again = (await open()).conversation('pi', 's');
    await again.load();
    expect(again.local(ctx, '3', 'fine')).not.toBeNull();
  });

  it('a symlink at the key file is refused even when it points at a valid private key', async () => {
    const dir = tempDir();
    const elsewhere = join(tempDir(), 'real-key');
    writeFileSync(elsewhere, Buffer.alloc(32, 7), { mode: 0o600 });
    symlinkSync(elsewhere, join(dir, FALLBACK_KEY_FILE));
    await expect(acquireKey(dir, { quis: null })).rejects.toMatchObject({ code: 'key-refused' });
  });

  it('a key from quis replaces pi’s own key file (the Keychain’s protection wins)', async () => {
    const home = tempDir();
    const dir = tempDir();
    await acquireKey(dir, { quis: null });
    expect(existsSync(join(dir, FALLBACK_KEY_FILE))).toBe(true);
    const quis = stubQuis(home, `printf 'aam-jm-key/1 keychain ${KEY}\\n'`);
    expect((await acquireKey(dir, { quis: quis.path, env: env(home) })).via).toBe('quis');
    expect(existsSync(join(dir, FALLBACK_KEY_FILE))).toBe(false);
  });

  it('falls back to the key file on a refusal, a malformed reply, or a quis that hangs (its group killed)', async () => {
    for (const [body, why, timeoutMs] of [
      ['exit 12', /exit code 12/, 30_000],
      ["printf 'aam-jm-key/2 keychain 00\\n'", /protocol/, 30_000],
      [`printf 'aam-jm-key/1 keychain ${KEY}\\nmore\\n'`, /protocol/, 30_000],
      ['exec sleep 30', /in time/, 400],
    ] as const) {
      const home = tempDir();
      const dir = tempDir();
      const quis = stubQuis(home, body);
      const started = performance.now();
      const got = await acquireKey(dir, { quis: quis.path, env: env(home), timeoutMs });
      expect(performance.now() - started).toBeLessThan(25_000);
      expect([got.via, got.place], body).toEqual(['file', 'file']);
      expect(got.why, body).toMatch(why);
      const pid = Number(readFileSync(quis.log, 'utf8').split('\n')[0]);
      await new Promise((r) => setTimeout(r, 100));
      expect(() => process.kill(pid, 0), `${body}: still running`).toThrow();
    }
  });

  it('with QUIS_JUDGMENT_MEMORY_KEYCHAIN=0 never runs quis: its answer would be this same key file', async () => {
    for (const value of ['0', 'off', 'no']) {
      const home = tempDir();
      const dir = tempDir();
      const quis = stubQuis(home, `printf 'aam-jm-key/1 keychain ${KEY}\\n'`);
      const got = await acquireKey(dir, {
        quis: quis.path,
        env: { ...env(home), QUIS_JUDGMENT_MEMORY_KEYCHAIN: value },
      });
      expect([got.via, got.place], value).toEqual(['file', 'file']);
      expect(got.why).toBe(`QUIS_JUDGMENT_MEMORY_KEYCHAIN is ${value}`);
      expect(existsSync(quis.log), value).toBe(false);
    }
    // Unset, empty, 1, true, on, yes: the default (quis is asked).
    for (const value of ['', '1', 'true', 'ON', 'yes']) {
      const home = tempDir();
      const quis = stubQuis(home, `printf 'aam-jm-key/1 keychain ${KEY}\\n'`);
      const got = await acquireKey(tempDir(), {
        quis: quis.path,
        env: { ...env(home), QUIS_JUDGMENT_MEMORY_KEYCHAIN: value },
      });
      expect(got.via, value).toBe('quis');
    }
  });

  it('quis is looked for in its install places first, then in PATH folders that are safe only', async () => {
    const home = tempDir();
    const mk = (d: string, mode = 0o755) => {
      mkdirSync(d, { recursive: true });
      chmodSync(d, mode);
      const q = stubQuis(d, `printf 'aam-jm-key/1 keychain ${KEY}\\n'`);
      return q.path;
    };
    const fixed = mk(join(home, 'fixed'));
    const pathBin = mk(join(home, 'path-bin'));
    const nodeBin = mk(join(home, 'proj', 'node_modules', '.bin'));
    const shared = mk(join(home, 'shared'), 0o777);
    const groupw = mk(join(home, 'groupw'), 0o775);
    // A fixed install place first.
    expect(findQuis({ PATH: join(home, 'path-bin') }, [fixed])).toBe(fixed);
    // Then PATH, skipping node_modules/.bin and folders others can write.
    const PATH = [
      join(home, 'proj', 'node_modules', '.bin'),
      join(home, 'shared'),
      join(home, 'groupw'),
      join(home, 'path-bin'),
    ].join(':');
    expect(findQuis({ PATH }, [join(home, 'none', 'quis')])).toBe(pathBin);
    expect(
      findQuis({ PATH: [nodeBin, shared, groupw].map((f) => join(f, '..')).join(':') }, []),
    ).toBeNull();
    // A quis file others can write is skipped too.
    chmodSync(fixed, 0o777);
    expect(findQuis({ PATH: '' }, [fixed])).toBeNull();
    // The defaults: QUIS_BIN, the install places quis and the Claude Code plugin use.
    const c = quisCandidates({ HOME: '/h', QUIS_BIN: '/q/quis', CLAUDE_PLUGIN_DATA: '/d' });
    expect(c).toEqual([
      '/q/quis',
      '/opt/homebrew/bin/quis',
      '/usr/local/bin/quis',
      '/h/.local/bin/quis',
      '/h/.cargo/bin/quis',
      '/d/bin/quis',
      '/h/.claude/plugins/data/quis-archangel-michael/bin/quis',
    ]);
    // acquireKey outside vitest's guard, with scratch places only, runs the safe one.
    const vitest = process.env.VITEST;
    delete process.env.VITEST;
    try {
      const dir = tempDir();
      const got = await acquireKey(dir, {
        env: { PATH, HOME: home },
        candidates: [join(home, 'none', 'quis')],
      });
      expect(got.via).toBe('quis');
      expect(readFileSync(join(home, 'path-bin', 'quis.log'), 'utf8')).toContain('integration-key');
      expect(existsSync(join(home, 'shared', 'quis.log'))).toBe(false);
      expect(existsSync(join(home, 'proj', 'node_modules', '.bin', 'quis.log'))).toBe(false);
    } finally {
      process.env.VITEST = vitest;
    }
  });

  it('under vitest, never looks for quis on PATH, and never defaults into the real home', async () => {
    const home = tempDir();
    const dir = tempDir();
    const quis = stubQuis(home, `printf 'aam-jm-key/1 keychain ${KEY}\\n'`);
    const got = await acquireKey(dir, { env: { PATH: home, HOME: home } });
    expect(got.via).toBe('file');
    expect(existsSync(quis.log)).toBe(false);
    expect(process.env.VITEST).toBeDefined();
    expect(defaultMemoryDir({ HOME: userInfo().homedir })).toBeUndefined();
    const scratchDir = defaultMemoryDir({ HOME: home, XDG_CACHE_HOME: '/var/x' });
    expect(scratchDir?.startsWith(home) || scratchDir === '/var/x/quis/judgments').toBe(true);
  });
});
