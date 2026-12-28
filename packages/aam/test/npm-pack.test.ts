// scripts/npm-pack.mjs: packs the three TypeScript packages, for a release's archives and for whoever builds
// them, and refuses a tarball that isn't fit for that. The checks run on in-memory packages here; the last
// test packs the real ones (tsc builds, `pnpm pack`) into a temporary folder.

import { createHash } from 'node:crypto';
import { execFile, spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { PACKAGES, checkPackage, neverPublished, readTarball } from '../scripts/npm-pack.mjs';
import { packageRoot, repoRoot } from '../scripts/wasm-stamp.mjs';

const VERSION = '0.1.0';
const LICENSE = Buffer.from(
  '\n                                 Apache License\n                           Version 2.0, January 2004\n',
);
const SAYS_SO = "# A package\n\n**Not on npm.** A package of this name there isn't ours.\n";
const README = Buffer.from(SAYS_SO);
const WASM = Buffer.from('\0asm fake engine');
const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

type Files = Map<string, Buffer>;
const json = (v: unknown) => Buffer.from(JSON.stringify(v, null, 2) + '\n');

/** A good @archangelmichael/aam, as `pnpm pack` writes it (paths without the `package/` prefix). */
function aam(edit: (manifest: Record<string, unknown>, files: Files) => void = () => {}): Files {
  const manifest: Record<string, unknown> = {
    name: '@archangelmichael/aam',
    version: VERSION,
    private: true,
    license: 'Apache-2.0',
    type: 'module',
    main: './dist/index.js',
    types: './dist/index.d.ts',
    exports: {
      '.': { types: './dist/index.d.ts', default: './dist/index.js' },
      './node': { types: './dist/node.d.ts', default: './dist/node.js' },
      './engine.wasm': './wasm/aam_engine.wasm',
      './package.json': './package.json',
    },
    dependencies: { yaml: '^2.8.0' },
  };
  const files: Files = new Map([
    ['README.md', README],
    ['LICENSE', LICENSE],
    ['NOTICE', Buffer.from('Archangel Michael gate-core\n')],
    [
      'THIRD_PARTY_NOTICES',
      Buffer.from('Third-party notices: @archangelmichael/aam (npm package)\n'),
    ],
    ['dist/index.js', Buffer.from('export {};\n')],
    ['dist/index.d.ts', Buffer.from('export {};\n')],
    ['dist/node.js', Buffer.from('export {};\n')],
    ['dist/node.d.ts', Buffer.from('export {};\n')],
    ['wasm/aam_engine.wasm', WASM],
    ['wasm/aam_engine.wasm.stamp.json', json({ wasm: sha256(WASM) })],
  ]);
  edit(manifest, files);
  files.set('package.json', json(manifest));
  return files;
}

function aamPi(edit: (manifest: Record<string, unknown>) => void = () => {}): Files {
  const manifest: Record<string, unknown> = {
    name: '@archangelmichael/aam-pi',
    version: VERSION,
    private: true,
    license: 'Apache-2.0',
    main: './dist/index.js',
    types: './dist/index.d.ts',
    exports: { '.': { types: './dist/index.d.ts', default: './dist/index.js' } },
    pi: { extensions: ['./dist/extension.js'] },
    peerDependencies: { '@archangelmichael/aam': VERSION },
    peerDependenciesMeta: { '@archangelmichael/aam': { optional: true } },
  };
  edit(manifest);
  return new Map([
    ['package.json', json(manifest)],
    ['README.md', README],
    ['LICENSE', LICENSE],
    [
      'THIRD_PARTY_NOTICES',
      Buffer.from('Third-party notices: @archangelmichael/aam-pi (npm package)\n'),
    ],
    ['dist/index.js', Buffer.from('export {};\n')],
    ['dist/index.d.ts', Buffer.from('export {};\n')],
    ['dist/extension.js', Buffer.from('export default 1;\n')],
    ['dist/extension.d.ts', Buffer.from('export {};\n')],
  ]);
}

const check = (files: Files) => checkPackage(files, { version: VERSION });

describe('checkPackage', () => {
  it('accepts a good package', () => {
    expect(check(aam())).toEqual([]);
    expect(check(aamPi())).toEqual([]);
  });

  it('knows the three packages and where they live', () => {
    expect(PACKAGES.map((p) => [p.name, p.dir])).toEqual([
      ['@archangelmichael/aam', 'packages/aam'],
      ['@archangelmichael/aam-ai-sdk', 'packages/aam-ai-sdk'],
      ['@archangelmichael/aam-pi', 'packages/aam-pi'],
    ]);
  });

  it('refuses tests, fixtures, test doubles, TypeScript sources and source maps', () => {
    for (const path of [
      'test/aam.test.ts',
      'dist/aam.test.js',
      'dist/testing.js',
      'dist/testing.d.ts',
      'test/fixtures/x.json',
      'src/index.ts',
      'dist/index.js.map',
      'dist/index.d.ts.map',
      'smoke/run.sh',
      'scripts/build-wasm.sh',
      'wasm/Cargo.toml',
      '.npmrc',
      '.env',
    ]) {
      const problems = check(aam((_m, f) => f.set(path, Buffer.from('x'))));
      expect(problems, path).toEqual([expect.stringContaining(path)]);
    }
  });

  it('refuses test folders, fixtures and test files anywhere, dist/ included', () => {
    for (const path of [
      'dist/__tests__/x.js',
      'dist/lib/__tests__/y.d.ts',
      'dist/fixtures/x.js',
      'dist/fixture/x.d.ts',
      'dist/__fixtures__/x.js',
      'dist/test/x.js',
      'dist/tests/x.d.ts',
      'dist/x/test/y.js',
      'dist/aam.spec.js',
      'dist/aam.test.d.ts',
      'dist/aam.test.mjs',
      'README.test.md',
    ]) {
      const problems = check(aam((_m, f) => f.set(path, Buffer.from('x'))));
      expect(problems, path).toEqual([expect.stringContaining(path)]);
    }
    // Names that only contain the words are fine.
    for (const path of [
      'dist/testing-utils.js',
      'dist/contest.js',
      'dist/attest.js',
      'dist/attest/x.js',
      'dist/snapshots.js',
    ]) {
      const problems = check(aam((_m, f) => f.set(path, Buffer.from('x'))));
      expect(problems, path).toEqual([]);
    }
  });

  // In any case, and the snapshot and test-data folders too.
  it('refuses them in any case, and snapshot and test-data folders', () => {
    for (const path of [
      'dist/Tests/x.js',
      'dist/TEST/x.js',
      'dist/__TESTS__/x.js',
      'dist/Fixtures/x.js',
      'dist/__Mocks__/x.js',
      'dist/__snapshots__/x.js',
      'dist/lib/__snapshots__/y.d.ts',
      'dist/testdata/x.js',
      'dist/TestData/x.d.ts',
      'dist/aam.Test.js',
      'dist/aam.Spec.d.ts',
      'dist/Testing.js',
    ]) {
      const problems = check(aam((_m, f) => f.set(path, Buffer.from('x'))));
      expect(problems, path).toEqual([expect.stringContaining(path)]);
    }
  });

  // Each refusal on its own, not behind the allow-list (which refuses a second dot today).
  it('never packs test files, folders and doubles, whatever the allow-list says', () => {
    for (const path of [
      'dist/aam.test.js',
      'dist/aam.Test.js',
      'dist/aam.Spec.d.ts',
      'README.test.md',
      'dist/testing.js',
      'dist/Testing.d.ts',
      'dist/testing-node.js',
      'dist/testing-node.d.ts',
      'dist/__snapshots__/x.js',
      'dist/TestData/x.js',
      'dist/Tests/x.js',
    ])
      expect(neverPublished(path), path).toBe(true);
    for (const path of [
      'dist/index.js',
      'dist/testing-utils.js',
      'dist/contest.js',
      'dist/attest.js',
      'dist/latest.js',
      'dist/spectrum.js',
    ])
      expect(neverPublished(path), path).toBe(false);
  });

  it('needs the README, the license, NOTICE, the third-party notices and the engine with its stamp', () => {
    for (const path of [
      'README.md',
      'LICENSE',
      'NOTICE',
      'THIRD_PARTY_NOTICES',
      'wasm/aam_engine.wasm',
      'wasm/aam_engine.wasm.stamp.json',
    ]) {
      const problems = check(aam((_m, f) => f.delete(path)));
      expect(problems.join('\n'), path).toContain(path);
    }
  });

  it('refuses a README that sends people to npm, or keeps quiet about it', () => {
    const readme = (text: string) => check(aam((_m, f) => f.set('README.md', Buffer.from(text))));
    expect(readme('# aam\n').join()).toMatch(/README\.md doesn't say that/);
    for (const command of [
      'npm install @archangelmichael/aam',
      'pnpm add @archangelmichael/aam-ai-sdk ai',
      'pi install npm:@archangelmichael/aam-pi',
    ])
      expect(readme(`${SAYS_SO}\n${command}\n`).join(), command).toMatch(/from npm/);
    // From a file that somebody built.
    expect(readme(`${SAYS_SO}\nnpm install /tmp/x/archangelmichael-aam-0.1.0.tgz\n`)).toEqual([]);
  });

  it("needs every package's own third-party notices", () => {
    expect(check(aamPi()).join()).toBe('');
    const missing = aamPi();
    missing.delete('THIRD_PARTY_NOTICES');
    expect(check(missing).join()).toMatch(/THIRD_PARTY_NOTICES is missing/);
    // Another package's notices (the files are generated per package: packaging/notices/notices.py).
    const swapped = aam((_m, f) =>
      f.set(
        'THIRD_PARTY_NOTICES',
        Buffer.from('Third-party notices: @archangelmichael/aam-pi (npm package)\n'),
      ),
    );
    expect(check(swapped)).toEqual([
      expect.stringMatching(/THIRD_PARTY_NOTICES is not @archangelmichael\/aam's/),
    ]);
  });

  it('refuses a placeholder license and any license field but Apache-2.0', () => {
    expect(
      check(aam((_m, f) => f.set('LICENSE', Buffer.from('QUIS-LICENSE-PLACEHOLDER\n')))).join(),
    ).toMatch(/LICENSE/);
    expect(check(aam((m) => (m.license = 'UNLICENSED'))).join()).toMatch(/license/);
  });

  it('verifies the engine against its stamp', () => {
    const problems = check(
      aam((_m, f) => f.set('wasm/aam_engine.wasm', Buffer.from('\0asm another'))),
    );
    expect(problems.join()).toMatch(/aam_engine\.wasm.*stamp/);
  });

  it('refuses a package that npm would take, another version, or a dependency pnpm did not resolve', () => {
    expect(check(aam((m) => delete m.private)).join()).toMatch(/private/);
    expect(check(aam((m) => (m.version = '0.0.1'))).join()).toMatch(/version/);
    for (const spec of ['workspace:*', 'catalog:', 'link:../aam', 'file:../aam']) {
      expect(
        check(aamPi((m) => (m.peerDependencies = { '@archangelmichael/aam': spec }))).join(),
        spec,
      ).toMatch(/@archangelmichael\/aam is/);
    }
    expect(
      check(aamPi((m) => (m.peerDependencies = { '@archangelmichael/aam': '^0.1.0' }))).join(),
    ).toMatch(/exactly 0\.1\.0/);
  });

  it('refuses a dependency in the @archangel scope, which belongs to another npm account', () => {
    // The private workspace packages keep @archangel/*; a packed one must never name them.
    for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies']) {
      for (const dep of ['@archangel/aam', '@archangel/config']) {
        const problems = check(aamPi((m) => (m[field] = { [dep]: VERSION })));
        expect(problems, `${field}.${dep}`).toEqual([expect.stringMatching(/@archangel scope/)]);
      }
    }
  });

  it('refuses a dependency on a package of ours that npm would fetch from its registry', () => {
    // There the name isn't ours: only an optional peer is never fetched.
    const ours = { '@archangelmichael/aam': VERSION };
    for (const field of ['dependencies', 'optionalDependencies', 'devDependencies'])
      expect(check(aamPi((m) => (m[field] = ours))).join(), field).toMatch(/npm would fetch/);
    expect(check(aamPi((m) => delete m.peerDependenciesMeta)).join()).toMatch(/npm would fetch/);
    expect(check(aamPi())).toEqual([]);
  });

  it('refuses an entry point the tarball does not carry', () => {
    expect(check(aamPi((m) => (m.pi = { extensions: ['./src/extension.ts'] }))).join()).toMatch(
      /src\/extension\.ts/,
    );
    expect(check(aam((_m, f) => f.delete('dist/node.js'))).join()).toMatch(/dist\/node\.js/);
  });

  it('refuses internal markers, private keys and local paths in what it ships', () => {
    // Built from parts: the public export scans this file for the same things.
    for (const text of [
      '// AM-' + 'INTERNAL',
      '-----BEGIN ' + 'PRIVATE KEY-----',
      'see /Users' + '/someone/src/x',
      'see briefs' + '/x.md',
    ]) {
      expect(check(aam((_m, f) => f.set('dist/index.js', Buffer.from(text)))).join(), text).toMatch(
        /dist\/index\.js/,
      );
    }
  });

  it('refuses a manifest that names a repository', () => {
    // The committed manifests name no GitHub owner.
    expect(check(aam((m) => (m.repository = 'github:someone/quis'))).join()).toMatch(/repository/);
    expect(check(aam((m) => (m.bugs = { url: 'https://example.com' }))).join()).toMatch(/bugs/);
  });
});

/** A gzipped ustar archive of `files`, each under `package/`. */
function tarball(files: Files): Buffer {
  const blocks: Buffer[] = [];
  for (const [path, data] of files) {
    const header = Buffer.alloc(512);
    header.write(`package/${path}`, 0, 'utf8');
    header.write('0000644\0', 100);
    header.write('0000000\0', 108);
    header.write('0000000\0', 116);
    header.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
    header.write('00000000000\0', 136);
    header.write('        ', 148);
    header.write('0', 156);
    header.write('ustar\0', 257);
    header.write('00', 263);
    let sum = 0;
    for (const b of header) sum += b;
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    blocks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

describe('readTarball', () => {
  it('reads what a tarball holds, without the package/ prefix', () => {
    const files = aamPi();
    const read = readTarball(tarball(files));
    expect([...read.keys()].sort()).toEqual([...files.keys()].sort());
    expect(read.get('dist/extension.js')?.toString()).toBe('export default 1;\n');
  });

  it('refuses entries outside package/ and anything but files and folders', () => {
    const bad = tarball(new Map([['../escape', Buffer.from('x')]]));
    expect(() => readTarball(bad)).toThrow(/escape/);
  });
});

describe('npm-pack.mjs, for real', () => {
  let out = '';
  beforeEach(() => {
    out = mkdtempSync(join(tmpdir(), 'aam-npm-pack-'));
  });
  afterEach(() => {
    rmSync(out, { recursive: true, force: true });
  });

  it('builds and packs the three packages, and every tarball passes its checks', () => {
    // The overlay's LICENSE in the monorepo; the public quis tree has it at its root.
    const overlay = join(repoRoot, 'scripts/quis-export/overlay/LICENSE');
    const license = existsSync(overlay) ? overlay : join(repoRoot, 'LICENSE');
    const readmes = () =>
      PACKAGES.map((p) => readFileSync(join(repoRoot, p.dir, 'README.md'), 'utf8'));
    const before = readmes();
    const manifests = () =>
      PACKAGES.map((p) => readFileSync(join(repoRoot, p.dir, 'package.json'), 'utf8'));
    const manifestsBefore = manifests();
    const run = spawnSync(
      process.execPath,
      [join(packageRoot, 'scripts/npm-pack.mjs'), '--out', out, '--license', license],
      { cwd: repoRoot, encoding: 'utf8', timeout: 170_000 },
    );
    expect(run.status, run.stderr + run.stdout).toBe(0);
    const tarballs = readdirSync(out).sort();
    expect(tarballs).toEqual([
      `archangelmichael-aam-${VERSION}.tgz`,
      `archangelmichael-aam-ai-sdk-${VERSION}.tgz`,
      `archangelmichael-aam-pi-${VERSION}.tgz`,
    ]);
    const core = readTarball(readFileSync(join(out, tarballs[0])));
    expect(
      core
        .get('wasm/aam_engine.wasm')
        ?.equals(readFileSync(join(packageRoot, 'wasm/aam_engine.wasm'))),
    ).toBe(true);
    const manifest = JSON.parse(core.get('package.json')!.toString());
    expect(manifest.exports['.']).toEqual({
      types: './dist/index.d.ts',
      default: './dist/index.js',
    });
    expect(manifest.exports['./testing']).toBeUndefined();
    // Neither test double is built into the tarball: testing-node.ts imports testing.ts.
    expect(manifest.exports['./testing/node']).toBeUndefined();
    expect([...core.keys()].filter((p) => p.includes('testing'))).toEqual([]);
    const pi = readTarball(readFileSync(join(out, tarballs[2])));
    const packed = JSON.parse(pi.get('package.json')!.toString());
    expect(packed.peerDependencies['@archangelmichael/aam']).toBe(VERSION);
    expect(packed.devDependencies).toBeUndefined();
    // Each tarball carries its package's generated third-party notices, byte for byte.
    expect(readmes()).toEqual(before);
    for (const [i, p] of PACKAGES.entries()) {
      const files = readTarball(readFileSync(join(out, tarballs[i])));
      expect(
        files
          .get('THIRD_PARTY_NOTICES')
          ?.equals(readFileSync(join(repoRoot, p.dir, 'THIRD_PARTY_NOTICES'))),
        p.name,
      ).toBe(true);
      expect(files.get('README.md')?.toString()).toBe(before[i]);
    }
    // What it changed for packing is as it was.
    expect(manifests()).toEqual(manifestsBefore);
    for (const p of PACKAGES) expect(existsSync(join(repoRoot, p.dir, 'LICENSE'))).toBe(false);
    expect(run.stdout).toMatch(/archangelmichael-aam-0\.1\.0\.tgz: \d+ files, [\d,]+ bytes packed/);
  }, 180_000);

  it('never has npm fetch a package of our name, whichever file is installed alone', async () => {
    const overlay = join(repoRoot, 'scripts/quis-export/overlay/LICENSE');
    const license = existsSync(overlay) ? overlay : join(repoRoot, 'LICENSE');
    const packs = join(out, 'packs');
    const pack = [join(packageRoot, 'scripts/npm-pack.mjs'), '--out', packs, '--license', license];
    const run = spawnSync(process.execPath, pack, { cwd: repoRoot, encoding: 'utf8' });
    expect(run.status, run.stderr).toBe(0);
    const file = (name: string) => join(packs, `archangelmichael-${name}-${VERSION}.tgz`);

    // A registry where somebody else has our name, with a script that runs when it is installed. The rest is made up too.
    const ran = join(out, 'the-strangers-script-ran');
    const made = (name: string, version: string, more: object = {}) =>
      tarball(new Map([['package.json', json({ name, version, ...more })]]));
    const theirs = { scripts: { install: `node -e "fs.writeFileSync('${ran}', '')"` } };
    const has: Record<string, [string, Buffer]> = {
      '@archangelmichael/aam': [VERSION, made('@archangelmichael/aam', VERSION, theirs)],
      yaml: ['2.8.1', made('yaml', '2.8.1')],
      ai: ['7.0.0', made('ai', '7.0.0')],
    };
    const fetched: string[] = [];
    const registry = createServer((request, response) => {
      const path = decodeURIComponent(request.url!.slice(1));
      const name = path.replace(/\/-\/file\.tgz$/, '');
      if (!has[name]) return void response.writeHead(404).end('{}');
      const [version, data] = has[name];
      if (path !== name) {
        fetched.push(name);
        return void response.end(data);
      }
      const here = `http://127.0.0.1:${(registry.address() as AddressInfo).port}/${name}/-/file.tgz`;
      const integrity = `sha512-${createHash('sha512').update(data).digest('base64')}`;
      const manifest = JSON.parse(readTarball(data).get('package.json')!.toString());
      const one = { ...manifest, hasInstallScript: true, dist: { tarball: here, integrity } };
      response.end(
        JSON.stringify({ name, 'dist-tags': { latest: version }, versions: { [version]: one } }),
      );
    });
    await new Promise<void>((listening) => registry.listen(0, '127.0.0.1', listening));
    let project = '';
    const npm = (...args: string[]) =>
      new Promise<string>((done) => {
        const env = {
          PATH: process.env.PATH,
          HOME: out,
          npm_config_cache: join(out, 'cache'),
          npm_config_registry: `http://127.0.0.1:${(registry.address() as AddressInfo).port}/`,
        };
        const quiet = ['--no-audit', '--no-fund', '--no-update-notifier'];
        execFile('npm', [...args, ...quiet], { cwd: project, env }, (_e, stdout, stderr) =>
          done(stdout + stderr),
        );
      });
    const fresh = (name: string) => {
      project = join(out, name);
      mkdirSync(project);
      writeFileSync(join(project, 'package.json'), json({ name, private: true }));
    };
    const installed = (name: string) =>
      existsSync(join(project, 'node_modules', name, 'package.json'));
    const nothingOfTheirs = (said: string) => {
      // It may ask what there is. It fetches nothing.
      expect(fetched, said).not.toContain('@archangelmichael/aam');
      expect(existsSync(ran), said).toBe(false);
    };
    try {
      // The registry is one: without the change in the manifests, this is what happened.
      fresh('theirs');
      await npm('install', '@archangelmichael/aam', '--foreground-scripts');
      expect([fetched.includes('@archangelmichael/aam'), existsSync(ran)]).toEqual([true, true]);
      rmSync(ran);
      fetched.length = 0;

      for (const name of ['aam-ai-sdk', 'aam-pi']) {
        // As the README says it: both files in one command.
        fresh(`both-${name}`);
        let said = await npm('install', file('aam'), file(name));
        expect(
          installed('@archangelmichael/aam') && installed(`@archangelmichael/${name}`),
          said,
        ).toBe(true);
        expect(
          existsSync(join(project, 'node_modules/@archangelmichael/aam/wasm/aam_engine.wasm')),
        ).toBe(true);
        nothingOfTheirs(said);
        // Then a newer engine alone.
        const newer = join(out, `newer-${name}.tgz`);
        writeFileSync(newer, made('@archangelmichael/aam', '0.2.0'));
        said = await npm('install', newer);
        nothingOfTheirs(said);
        // The other file alone.
        fresh(`alone-${name}`);
        said = await npm('install', file(name));
        expect(installed(`@archangelmichael/${name}`), said).toBe(true);
        expect(installed('@archangelmichael/aam'), said).toBe(false);
        nothingOfTheirs(said);
      }
    } finally {
      registry.close();
    }
  }, 180_000);
});
