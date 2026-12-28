// The files a command names, read to see whether a password or key would go with it.
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { MAX_FILE, filesIn, readTaken } from '../src/taken.js';

/** Files that this disk says nothing of but their size, as it does of one that iCloud holds. */
const inCloud = vi.hoisted(() => new Set<string>());
const opened = vi.hoisted(() => [] as string[]);
vi.mock('node:fs/promises', async (real) => {
  const fs = await real<typeof import('node:fs/promises')>();
  return {
    ...fs,
    lstat: async (path: string) => {
      const stats = await fs.lstat(path);
      return inCloud.has(path) ? Object.assign(stats, { blocks: 0 }) : stats;
    },
    open: (path: string, ...rest: [number]) => {
      opened.push(path);
      return fs.open(path, ...rest);
    },
  };
});

let dir: string;
let home: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aam-pi-taken-'));
  home = join(dir, 'home');
  mkdirSync(join(home, '.aws'), { recursive: true });
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const secret = (path: string) => path.includes('/.aws/');
const read = (path: string) => readTaken(path, { cwd: dir, home, isSecret: secret });

describe('readTaken', () => {
  it('gives the text of a plain small file, from this folder, the home folder or the root', async () => {
    writeFileSync(join(dir, 'a.txt'), 'hello é');
    writeFileSync(join(home, 'b.txt'), 'home');
    writeFileSync(join(dir, 'full.txt'), 'x'.repeat(MAX_FILE));
    expect(await read('a.txt')).toEqual({ text: 'hello é' });
    expect(await read(join(dir, 'a.txt'))).toEqual({ text: 'hello é' });
    expect(await read('~/b.txt')).toEqual({ text: 'home' });
    expect(await read('full.txt')).toEqual({ text: 'x'.repeat(MAX_FILE) });
  });

  it('opens nothing else, and waits for nothing', async () => {
    writeFileSync(join(dir, 'big.txt'), 'x'.repeat(MAX_FILE + 1));
    writeFileSync(join(dir, 'binary'), 'a\0b');
    mkdirSync(join(dir, 'folder'));
    execFileSync('/usr/bin/mkfifo', [join(dir, 'pipe')]);
    symlinkSync('loop', join(dir, 'loop'));
    symlinkSync('/net/evil.example/x', join(dir, 'far'));
    const others = [
      'none',
      '…/a.txt',
      '~jane/x',
      '/dev/zero',
      '/net/evil.example/x',
      '//evil/x',
      '',
    ];
    for (const path of ['big.txt', 'binary', 'folder', 'pipe', 'loop', 'far', ...others])
      expect(await read(path), path).toBeUndefined();
    expect(await readTaken('a.txt', { cwd: undefined, home, isSecret: secret })).toBeUndefined();
  });

  it.runIf(process.platform === 'darwin')('leaves what iCloud holds where it is', async () => {
    const file = join(dir, 'far.txt');
    writeFileSync(file, 'hello');
    expect(await read('far.txt')).toEqual({ text: 'hello' });
    inCloud.add(file);
    opened.length = 0;
    expect(await read('far.txt')).toBeUndefined();
    expect(opened).toEqual([]);
  });

  it('takes a link for what it leads to', async () => {
    writeFileSync(join(home, '.aws/credentials'), 'x');
    writeFileSync(join(dir, 'a.txt'), 'hello');
    symlinkSync(join(home, '.aws/credentials'), join(dir, 'notes.txt'));
    symlinkSync('a.txt', join(dir, 'b.txt'));
    expect(await read('notes.txt')).toEqual({ secret: true });
    expect(await read('b.txt')).toEqual({ text: 'hello' });
  });
});

it('filesIn names what lies directly in a folder', async () => {
  writeFileSync(join(home, 'b'), '');
  writeFileSync(join(home, 'a'), '');
  expect(await filesIn('home', { cwd: dir, home })).toEqual(['.aws', 'a', 'b']);
  expect(await filesIn('home/a', { cwd: dir, home })).toEqual([]);
  expect(await filesIn('none', { cwd: dir, home })).toEqual([]);
});
