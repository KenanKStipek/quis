// scripts/verify-wasm.sh and scripts/build-wasm.sh without Docker: verify-wasm.sh's comparison (its
// --compare mode, the step that decides "verified" after the rebuild) and build-wasm.sh's checks of
// its environment before Docker runs.

import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { packageRoot, wasmDir } from '../scripts/wasm-stamp.mjs';

const FILES = ['aam_engine.wasm', 'aam_engine.wasm.stamp.json', 'Cargo.lock'];
let tmp = '';

beforeEach(() => {
  tmp = mkdtempSync(join(tmpdir(), 'aam-wasm-scripts-'));
});
afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

/** A folder holding the three files the comparison covers, each with the given content. */
function engineDir(name: string, content: (file: string) => string): string {
  const dir = join(tmp, name);
  mkdirSync(dir);
  for (const f of FILES) writeFileSync(join(dir, f), content(f));
  return dir;
}

/** A PATH with only the named tools (as links to the system's), e.g. no sha256sum or shasum. */
function onlyTools(...tools: string[]): string {
  const bin = join(tmp, 'bin');
  mkdirSync(bin, { recursive: true });
  for (const tool of tools) {
    const found = ['/usr/bin', '/bin'].map((d) => join(d, tool)).find((p) => existsSync(p));
    if (!found) throw new Error(`no ${tool} on this machine`);
    symlinkSync(found, join(bin, tool));
  }
  return bin;
}

/** A docker that only fails: whatever the script does, these tests never start a real build. */
function noDocker(): string {
  const bin = join(tmp, 'nodocker');
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, 'docker'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  return bin;
}

function compare(committed: string, rebuilt: string, path?: string) {
  path = `${noDocker()}:${path ?? process.env.PATH ?? ''}`;
  return spawnSync(
    '/bin/sh',
    [join(packageRoot, 'scripts/verify-wasm.sh'), '--compare', committed, rebuilt],
    { encoding: 'utf8', env: { PATH: path } },
  );
}

describe('verify-wasm.sh decides byte for byte', () => {
  const same = (f: string) => `the ${f}\n`;
  const oneByteOff = (f: string) => (f === 'aam_engine.wasm' ? 'the aam_engine.wasn\n' : same(f));

  it('fails on a one-byte difference even with no SHA-256 tool installed', () => {
    const r = compare(
      engineDir('a', same),
      engineDir('b', oneByteOff),
      onlyTools('dirname', 'cmp'),
    );
    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stderr).toContain('FAIL: packages/aam/wasm/aam_engine.wasm differs from its rebuild');
    expect(r.stderr).toContain('no sha256sum or shasum');
    expect(r.stdout).not.toContain('the committed engine is the one its sources build');
  });

  it('passes identical files with no SHA-256 tool installed', () => {
    const r = compare(engineDir('a', same), engineDir('b', same), onlyTools('dirname', 'cmp'));
    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('the committed engine is the one its sources build');
  });

  it('names both SHA-256 hashes when the tools are there', () => {
    const r = compare(engineDir('a', same), engineDir('b', oneByteOff));
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/committed sha256 [0-9a-f]{64}, rebuilt sha256 [0-9a-f]{64}/);
  });

  it('fails when a rebuilt file is missing, or cmp is', () => {
    const rebuilt = engineDir('b', same);
    rmSync(join(rebuilt, 'Cargo.lock'));
    expect(compare(engineDir('a', same), rebuilt).status).toBe(1);
    const r = compare(engineDir('c', same), engineDir('d', same), onlyTools('dirname'));
    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stderr).toContain('cmp');
  });
});

describe('build-wasm.sh', () => {
  // A copy of the script beside the toolchain file it reads, and a docker that leaves a mark.
  function run(jobs: string) {
    const pkg = join(tmp, 'packages/aam');
    mkdirSync(join(pkg, 'scripts'), { recursive: true });
    mkdirSync(join(pkg, 'wasm'), { recursive: true });
    copyFileSync(join(packageRoot, 'scripts/build-wasm.sh'), join(pkg, 'scripts/build-wasm.sh'));
    copyFileSync(join(wasmDir, 'rust-toolchain.toml'), join(pkg, 'wasm/rust-toolchain.toml'));
    const bin = join(tmp, 'fakebin');
    mkdirSync(bin, { recursive: true });
    const mark = join(tmp, 'docker-ran');
    writeFileSync(join(bin, 'docker'), `#!/bin/sh\n: >"${mark}"\nexit 1\n`, { mode: 0o755 });
    const r = spawnSync('/bin/sh', [join(pkg, 'scripts/build-wasm.sh')], {
      encoding: 'utf8',
      env: {
        PATH: `${bin}:${dirname(process.execPath)}:/usr/bin:/bin`,
        TMPDIR: tmp,
        CARGO_BUILD_JOBS: jobs,
      },
    });
    return { ...r, dockerRan: existsSync(mark) };
  }

  it('accepts CARGO_BUILD_JOBS only as a number of jobs, 1 to 999, before Docker runs', () => {
    for (const jobs of [
      '4 CARGO_PROFILE_RELEASE_OPT_LEVEL=0',
      '0',
      '1000',
      '04',
      'default',
      '-1',
      '4;id',
    ]) {
      const r = run(jobs);
      expect(r.status, jobs).toBe(1);
      expect(r.stderr, jobs).toContain('CARGO_BUILD_JOBS must be a number of jobs from 1 to 999');
      expect(r.dockerRan, `${jobs}: docker must not run`).toBe(false);
    }
    // A valid value (and none) gets as far as Docker (the fake one fails there).
    for (const jobs of ['4', '1', '999', '']) {
      const r = run(jobs);
      expect(r.stderr, jobs).not.toContain('CARGO_BUILD_JOBS must be');
      expect(r.dockerRan, jobs).toBe(true);
    }
  });
});

describe('verify-wasm.sh --stamp-only', () => {
  // A copy of the stamp's input files, the scripts and the binary, with a stamp that matches them.
  function tree(): string {
    const root = join(tmp, 'tree');
    const listed = spawnSync(
      process.execPath,
      [join(packageRoot, 'scripts/wasm-stamp.mjs'), 'files'],
      {
        encoding: 'utf8',
      },
    ).stdout;
    const files = [
      ...listed.split('\n').filter(Boolean),
      'packages/aam/scripts/wasm-stamp.mjs',
      'packages/aam/scripts/verify-wasm.sh',
      'packages/aam/wasm/aam_engine.wasm',
    ];
    for (const f of files) {
      mkdirSync(dirname(join(root, f)), { recursive: true });
      copyFileSync(join(packageRoot, '../..', f), join(root, f));
    }
    const stamp = join(root, 'packages/aam/scripts/wasm-stamp.mjs');
    spawnSync(process.execPath, [stamp, 'write', '1.94.0', 'image', 'linux/arm64'], {
      encoding: 'utf8',
    });
    return root;
  }

  function stampOnly(root: string) {
    return spawnSync(
      '/bin/sh',
      [join(root, 'packages/aam/scripts/verify-wasm.sh'), '--stamp-only'],
      {
        encoding: 'utf8',
        env: { PATH: `${noDocker()}:${dirname(process.execPath)}:/usr/bin:/bin` },
      },
    );
  }

  it('passes when the sources and the binary are the stamp’s, with no Docker', () => {
    const r = stampOnly(tree());
    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('the binary and the sources are the ones the stamp names');
  });

  it('fails on a changed source file, and on a changed binary', () => {
    const root = tree();
    writeFileSync(join(root, 'apps/gate/gate-core/src/lib.rs'), '// changed\n', { flag: 'a' });
    let r = stampOnly(root);
    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stderr).toContain('FAIL: the sources (wasm-stamp.mjs inputs)');
    const fresh = tree();
    writeFileSync(join(fresh, 'packages/aam/wasm/aam_engine.wasm'), '\0', { flag: 'a' });
    r = stampOnly(fresh);
    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stderr).toContain('FAIL: packages/aam/wasm/aam_engine.wasm');
  });
});
