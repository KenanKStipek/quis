// scripts/package.mjs: the store zips. Chrome Web Store and AMO each get one zip per release, built
// twice and compared byte for byte (AMO asks that a reviewer can rebuild the bundled code), with
// exactly the files the extension needs and nothing that talks to the network.

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { FILES, readZip, zip } from '../scripts/package.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const version = (
  JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string }
).version;
const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

let tmp = '';
beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), 'aam-browser-package-'));
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

describe('zip', () => {
  const files = new Map([
    ['b/two.txt', Buffer.from('two\n'.repeat(100))],
    ['a.txt', Buffer.from('one\n')],
    ['empty', Buffer.alloc(0)],
  ]);

  it('writes the same bytes for the same files, in any order', () => {
    const reversed = new Map([...files].reverse());
    expect(zip(files).equals(zip(reversed))).toBe(true);
  });

  it('is a zip unzip reads: sorted entries, fixed times, plain file modes', () => {
    writeFileSync(join(tmp, 'x.zip'), zip(files));
    const list = execFileSync('unzip', ['-Z', '-l', join(tmp, 'x.zip')], { encoding: 'utf8' });
    const rows = list.split('\n').filter((l) => l.startsWith('-rw'));
    expect(rows.map((r) => r.split(/\s+/).at(-1))).toEqual(['a.txt', 'b/two.txt', 'empty']);
    for (const r of rows) expect(r).toMatch(/^-rw-r--r-- .* 80-Jan-01 00:00 /);
    expect(
      execFileSync('unzip', ['-p', join(tmp, 'x.zip'), 'b/two.txt'], { encoding: 'utf8' }),
    ).toBe('two\n'.repeat(100));
    expect(spawnSync('unzip', ['-tq', join(tmp, 'x.zip')]).status).toBe(0);
  });

  it('reads back what it wrote', () => {
    const read = readZip(zip(files));
    expect([...read.keys()]).toEqual(['a.txt', 'b/two.txt', 'empty']);
    expect(read.get('b/two.txt')?.equals(files.get('b/two.txt')!)).toBe(true);
    // stored, never compressed: 100,000 zeros stay 100,000 bytes, plus the headers
    expect(zip(new Map([['zeros', Buffer.alloc(100_000)]])).length).toBe(
      100_000 + 30 + 46 + 22 + 10,
    );
    expect(readZip(zip(new Map([['zeros', Buffer.alloc(100_000)]]))).get('zeros')).toEqual(
      Buffer.alloc(100_000),
    );
  });

  it('refuses paths a browser would not load from a zip', () => {
    for (const bad of ['/abs', '../up', 'a/../b', 'back\\slash', ''])
      expect(() => zip(new Map([[bad, Buffer.from('x')]])), bad).toThrow();
  });
});

describe('package.mjs, for real', () => {
  const packageInto = (out: string) =>
    spawnSync(process.execPath, [join(root, 'scripts/package.mjs'), '--out', out], {
      cwd: tmp, // another working directory: the bytes must not depend on it
      encoding: 'utf8',
      timeout: 110_000,
    });

  it('builds the Chrome and Firefox zips twice, byte for byte the same, with only what ships', () => {
    const first = packageInto(join(tmp, 'one'));
    expect(first.status, first.stderr + first.stdout).toBe(0);
    const second = spawnSync(
      process.execPath,
      [join(root, 'scripts/package.mjs'), '--out', join(tmp, 'two')],
      { cwd: root, encoding: 'utf8', timeout: 110_000 },
    );
    expect(second.status, second.stderr + second.stdout).toBe(0);
    const names = readdirSync(join(tmp, 'one')).sort();
    expect(names).toEqual([
      `archangel-michael-chrome-${version}.zip`,
      `archangel-michael-firefox-${version}.zip`,
    ]);
    for (const name of names) {
      const a = readFileSync(join(tmp, 'one', name));
      const b = readFileSync(join(tmp, 'two', name));
      expect(sha256(a), name).toBe(sha256(b));
      expect(first.stdout).toContain(`${name}: `);
      expect(first.stdout).toContain(sha256(a));

      const files = readZip(a);
      expect([...files.keys()].sort()).toEqual([...FILES].sort());
      const manifest = JSON.parse(files.get('manifest.json')!.toString()) as Record<string, any>;
      expect(manifest.version).toBe(version);
      expect(JSON.stringify(manifest)).not.toContain('127.0.0.1');
      expect(
        files
          .get('aam_engine.wasm')!
          .equals(readFileSync(join(root, '../../packages/aam/wasm/aam_engine.wasm'))),
      ).toBe(true);
    }
  }, 240_000);

  it('sends nothing anywhere: one fetch, of its own engine, and no other network API', () => {
    const run = packageInto(join(tmp, 'out'));
    expect(run.status, run.stderr + run.stdout).toBe(0);
    for (const name of readdirSync(join(tmp, 'out'))) {
      const files = readZip(readFileSync(join(tmp, 'out', name)));
      const code = ['background.js', 'content.js', 'popup.js', 'popup.html']
        .map((f) => files.get(f)!.toString('utf8'))
        .join('\n');
      expect(code.match(/\bfetch\(/g)).toHaveLength(1);
      expect(code).toMatch(/fetch\(\w+\(\)\.runtime\.getURL\("aam_engine\.wasm"\)\)/);
      expect(code).not.toMatch(
        /XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts|RTCPeerConnection|\.storage\b|localStorage|indexedDB|document\.cookie/,
      );
      // The one remote URL is the homepage link in the popup, opened by the user.
      expect([...new Set(code.match(/https?:\/\/[\w.-]+/g))]).toEqual([
        'https://archangelmichael.app',
      ]);
    }
  }, 240_000);
});
