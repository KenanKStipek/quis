// What `readTarget` and `targetPath` accept: a plain file, named as pi resolves it.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { MAX_TARGET_BYTES, readTarget, targetPath } from '../src/safe-writes.js';

const dir = mkdtempSync(join(tmpdir(), 'aam-pi-target-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const at = (name: string) => join(dir, name);

describe('the file a call writes', () => {
  it('is read only when it is a plain file within the bound', async () => {
    writeFileSync(at('a'), 'one\r\ntwo\n');
    expect(await readTarget(at('a'))).toBe('one\ntwo\n');
    symlinkSync(at('a'), at('link'));
    expect(await readTarget(at('link'))).toBeUndefined();
    expect(await readTarget(dir)).toBeUndefined();
    expect(await readTarget(at('none'))).toBeUndefined();
    execFileSync('mkfifo', [at('pipe')]);
    expect(await readTarget(at('pipe'))).toBeUndefined();
    writeFileSync(at('b'), Buffer.from([0x61, 0xff]));
    expect(await readTarget(at('b'))).toBeUndefined();
    writeFileSync(at('big'), '');
    truncateSync(at('big'), MAX_TARGET_BYTES);
    expect((await readTarget(at('big')))?.length).toBe(MAX_TARGET_BYTES);
    truncateSync(at('big'), MAX_TARGET_BYTES + 1);
    expect(await readTarget(at('big'))).toBeUndefined();
  });

  it('is the one pi would write, or none', () => {
    expect(targetPath('write', { path: 'x/a.ts' }, '/work')).toBe('/work/x/a.ts');
    expect(targetPath('edit', { path: '../a.ts' }, '/work')).toBe('/a.ts');
    expect(targetPath('edit', { path: '/x/a.ts' }, undefined)).toBe('/x/a.ts');
    expect(targetPath('edit', { path: 'a.ts' }, undefined)).toBeUndefined();
    expect(targetPath('write', { path: `~/a.ts` }, homedir())).toBeUndefined();
    expect(targetPath('write', { path: 'file:///x/a.ts' }, '/work')).toBeUndefined();
    expect(targetPath('read', { path: '/x/a.ts' }, '/work')).toBeUndefined();
    expect(targetPath('write', {}, '/work')).toBeUndefined();
  });
});
