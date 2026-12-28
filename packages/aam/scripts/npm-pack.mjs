// Packs the three TypeScript packages, for a quis release (pi's extension in its archives) and for whoever
// builds them from this repository, and refuses any tarball that isn't fit for that:
//
//   node packages/aam/scripts/npm-pack.mjs --out <dir> [--license <file>] [--no-build]
//
// They are on no registry: each manifest is `private`, so that npm refuses to publish it.
//
// For @archangelmichael/aam, @archangelmichael/aam-ai-sdk and @archangelmichael/aam-pi, in that order: build (tsc,
// tsconfig.build.json → dist/), then `pnpm pack` into --out. pnpm applies each package.json's
// `publishConfig` (the dist/ entry points instead of src/) and turns `workspace:*` into the exact
// version. npm itself would pack the src/ entry points, so pack with this script, never with
// `npm pack`. --license is copied into each package for the pack and removed again (default: the
// repository root's LICENSE, the canonical Apache-2.0 text). A package's development dependencies are left out
// of its tarball: nobody who has the tarball needs them, and npm would look for ours on its registry.
//
// Every tarball is then read back and checked (checkPackage): only the files a user needs (README,
// LICENSE, NOTICE, THIRD_PARTY_NOTICES, dist/*.js and *.d.ts, the engine wasm with its stamp), no
// tests, fixtures, test doubles, TypeScript sources or source maps; each package's own generated
// third-party notices; the engine matches its stamp
// (wasm/aam_engine.wasm.stamp.json, whose sources test/wasm-stamp.test.ts and
// scripts/verify-wasm.sh check); license Apache-2.0 and not a placeholder; the release version;
// every dependency resolved, @archangelmichael/aam an optional peer at exactly this version, which npm never
// fetches (on its registry the name isn't ours), none in the @archangel
// scope (the private workspace packages'; on npm another account owns it); every entry point present;
// no internal marker, private key or local path; a README that says that the package isn't on npm; and no
// `repository` or `bugs`.
// It prints each tarball's file count and sizes. Exit 0: every tarball passed; 1: refused; 2: usage.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '../../..');

/** What is packed, in dependency order. */
export const PACKAGES = [
  { name: '@archangelmichael/aam', dir: 'packages/aam' },
  { name: '@archangelmichael/aam-ai-sdk', dir: 'packages/aam-ai-sdk' },
  { name: '@archangelmichael/aam-pi', dir: 'packages/aam-pi' },
];

const ALLOWED = [
  /^package\.json$/,
  /^README\.md$/,
  /^LICENSE$/,
  /^NOTICE$/,
  /^THIRD_PARTY_NOTICES$/,
  /^dist\/(?:[\w-]+\/)*[\w-]+\.(?:js|d\.ts)$/,
  /^wasm\/aam_engine\.wasm(?:\.stamp\.json)?$/,
];
// Never packed, wherever they are (dist/ included), even where the patterns above allow them,
// in any case: test doubles, test, fixture, snapshot and test-data folders, and test files.
const NEVER = [
  /(?:^|\/)testing(?:-node)?\.(?:js|d\.ts)$/i,
  /(?:^|\/)(?:__tests__|__fixtures__|__mocks__|__snapshots__|fixtures?|tests?|testdata)\//i,
  /\.(?:test|spec)\.[^/]+$/i,
];

/**
 * Whether a path is never packed, whatever the allow-list says. Today the allow-list already
 * refuses a file name with a second dot (`aam.test.js`); this holds even if it is widened.
 */
export const neverPublished = (path) => NEVER.some((re) => re.test(path));
// The markers are built from parts, so this file does not carry what it looks for (the public
// export scans every file for them too).
const DENY = [
  [new RegExp(['INTERNAL', 'RULEPACK'].map((m) => `AM-${m}`).join('|')), 'an internal marker'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY/, 'a private key'],
  [/(?<![\w.-])\/(?:Users|home)\/[A-Za-z0-9._-]+\//, 'a local path'],
  [/(?<![\w-])briefs\//, 'a private path'],
];
const UNRESOLVED = /^(?:workspace|catalog|link|file|portal):/;
const DEP_FIELDS = ['dependencies', 'peerDependencies', 'optionalDependencies', 'devDependencies'];

const sha256 = (data) => createHash('sha256').update(data).digest('hex');

/**
 * The files in a gzipped npm tarball, by path without the leading `package/`. Only regular files
 * and folders; anything else, or a path outside `package/`, throws.
 */
export function readTarball(gz) {
  const tar = gunzipSync(gz);
  const files = new Map();
  let longName = null;
  for (let at = 0; at + 512 <= tar.length;) {
    const header = tar.subarray(at, at + 512);
    if (header.every((b) => b === 0)) break;
    const field = (start, len) =>
      header
        .subarray(start, start + len)
        .toString('utf8')
        .replace(/\0.*$/s, '');
    const size = parseInt(field(124, 12).trim() || '0', 8);
    const type = field(156, 1) || '0';
    const data = tar.subarray(at + 512, at + 512 + size);
    at += 512 + Math.ceil(size / 512) * 512;
    if (type === 'L') {
      longName = data.toString('utf8').replace(/\0.*$/s, '');
      continue;
    }
    if (type === 'x' || type === 'g') continue; // pax headers: npm and pnpm write plain ustar
    const prefix = field(345, 155);
    const name = longName ?? (prefix ? `${prefix}/${field(0, 100)}` : field(0, 100));
    longName = null;
    if (!name.startsWith('package/') || name.split('/').includes('..')) {
      throw new Error(`tarball entry ${JSON.stringify(name)} would escape package/`);
    }
    if (type === '5') continue;
    if (type !== '0') throw new Error(`tarball entry ${name}: type ${type} is not a regular file`);
    files.set(name.slice('package/'.length), Buffer.from(data));
  }
  return files;
}

/** Entry points named by the manifest (main, types, exports, pi.extensions), as tarball paths. */
function entryPoints(manifest) {
  const out = [];
  const add = (v) => {
    if (typeof v === 'string') out.push(v.replace(/^\.\//, ''));
    else if (v && typeof v === 'object') Object.values(v).forEach(add);
  };
  add(manifest.main);
  add(manifest.types);
  add(manifest.exports);
  add(manifest.pi?.extensions);
  return [...new Set(out)];
}

/**
 * Problems with a packed package (empty: none). `files`: its tarball's contents by path. `version`: the
 * release version every package carries.
 */
export function checkPackage(files, { version }) {
  const problems = [];
  const raw = files.get('package.json');
  if (!raw) return ['package.json is missing'];
  let manifest;
  try {
    manifest = JSON.parse(raw.toString('utf8'));
  } catch {
    return ['package.json is not JSON'];
  }
  const name = String(manifest.name);
  const say = (text) => problems.push(`${name}: ${text}`);
  if (!PACKAGES.some((p) => p.name === name)) say('not one of the packages this script packs');
  if (manifest.private !== true) say('is not private: npm would publish it');
  if (manifest.version !== version)
    say(`version ${manifest.version}, not the release version ${version}`);
  if (manifest.license !== 'Apache-2.0') say(`license ${manifest.license}, not Apache-2.0`);

  for (const field of DEP_FIELDS) {
    for (const [dep, spec] of Object.entries(manifest[field] ?? {})) {
      if (UNRESOLVED.test(String(spec)))
        say(`${field}.${dep} is ${spec}: pack with pnpm, which resolves it`);
      else if (dep.startsWith('@archangel/')) {
        // The private workspace packages' scope: on npm it belongs to another account.
        say(`${field}.${dep} is in the @archangel scope, which another npm account owns`);
      } else if (dep.startsWith('@archangelmichael/')) {
        if (spec !== version)
          say(
            `${field}.${dep} is ${spec}: it must be exactly ${version}, the engine released with it`,
          );
        const optional = manifest.peerDependenciesMeta?.[dep]?.optional === true;
        if (field !== 'peerDependencies' || !optional)
          say(`${field}.${dep}: npm would fetch it from its registry, where the name isn't ours`);
      }
    }
  }

  for (const path of [...files.keys()].sort()) {
    if (!ALLOWED.some((re) => re.test(path)) || neverPublished(path)) {
      say(
        `${path} must not be in it (only the README, LICENSE, NOTICE, THIRD_PARTY_NOTICES, dist/*.js and *.d.ts, and the engine)`,
      );
    }
  }
  // Every package carries its own third-party notices (generated per package by
  // packaging/notices/notices.py, which CI checks are current): the engine's crates for aam.
  const required = ['README.md', 'LICENSE', 'THIRD_PARTY_NOTICES'];
  if (name === '@archangelmichael/aam') {
    required.push('NOTICE', 'wasm/aam_engine.wasm', 'wasm/aam_engine.wasm.stamp.json');
  }
  for (const path of required) if (!files.has(path)) say(`${path} is missing`);
  for (const path of entryPoints(manifest)) {
    if (!files.has(path)) say(`${path} is an entry point, but the tarball does not carry it`);
  }

  const notices = files.get('THIRD_PARTY_NOTICES');
  if (
    notices &&
    !notices.toString('utf8').startsWith(`Third-party notices: ${name} (npm package)\n`)
  ) {
    say(`THIRD_PARTY_NOTICES is not ${name}'s`);
  }

  const license = files.get('LICENSE')?.toString('utf8') ?? '';
  if (
    files.has('LICENSE') &&
    (!/Apache License\s+Version 2\.0/.test(license) || /PLACEHOLDER/.test(license))
  ) {
    say('LICENSE is not the Apache-2.0 text');
  }

  // A name that nobody holds on npm can be taken by anybody: no README may send people there.
  const readme = files.get('README.md')?.toString('utf8');
  if (readme !== undefined) {
    if (!readme.includes("**Not on npm.** A package of this name there isn't ours."))
      say("README.md doesn't say that the package isn't on npm");
    if (
      /\b(?:install|add|i|dlx|npx)\b[^\n]*\s@archangelmichael\/|npm:@archangelmichael\//.test(
        readme,
      )
    )
      say('README.md has a command that gets a package of ours from npm');
  }

  const wasm = files.get('wasm/aam_engine.wasm');
  const stamp = files.get('wasm/aam_engine.wasm.stamp.json');
  if (wasm && stamp) {
    let expected = null;
    try {
      expected = JSON.parse(stamp.toString('utf8')).wasm;
    } catch {}
    if (sha256(wasm) !== expected) {
      say(
        `wasm/aam_engine.wasm (sha256 ${sha256(wasm)}) is not the engine its stamp names (${expected})`,
      );
    }
  }

  for (const [path, data] of files) {
    if (path.endsWith('.wasm')) continue;
    const text = data.toString('utf8');
    for (const [re, what] of DENY) if (re.test(text)) say(`${path} carries ${what}`);
  }

  if (manifest.repository !== undefined || manifest.bugs !== undefined)
    say('repository and bugs name a GitHub owner: commit neither');
  return problems;
}

function usage(message) {
  console.error(`npm-pack: ${message}`);
  console.error(
    'usage: node packages/aam/scripts/npm-pack.mjs --out <dir> [--license <file>] [--no-build]',
  );
  process.exit(2);
}

function parseArgs(argv) {
  const args = { build: true, license: join(repoRoot, 'LICENSE') };
  for (let i = 0; i < argv.length; i++) {
    const value = () => argv[++i] ?? usage(`${argv[i - 1]} needs a value`);
    if (argv[i] === '--out') args.out = resolve(value());
    else if (argv[i] === '--license') args.license = resolve(value());
    else if (argv[i] === '--no-build') args.build = false;
    else usage(`unknown argument ${argv[i]}`);
  }
  if (!args.out) usage('--out is required');
  if (!existsSync(args.license)) usage(`no license file at ${args.license}`);
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  mkdirSync(args.out, { recursive: true });
  if (readdirSync(args.out).length) usage(`${args.out} is not empty`);
  const version = JSON.parse(
    readFileSync(join(repoRoot, PACKAGES[0].dir, 'package.json'), 'utf8'),
  ).version;
  for (const p of PACKAGES) {
    if (existsSync(join(repoRoot, p.dir, 'LICENSE'))) {
      usage(`${p.dir}/LICENSE exists; this script copies --license there`);
    }
  }
  const copied = [];
  const manifests = PACKAGES.map((p) => join(repoRoot, p.dir, 'package.json')).map((path) => [
    path,
    readFileSync(path, 'utf8'),
  ]);
  try {
    for (const p of PACKAGES) {
      const dir = join(repoRoot, p.dir);
      copyFileSync(args.license, join(dir, 'LICENSE'));
      copied.push(join(dir, 'LICENSE'));
      if (args.build) {
        rmSync(join(dir, 'dist'), { recursive: true, force: true });
        execFileSync('pnpm', ['run', 'build'], {
          cwd: dir,
          stdio: ['ignore', 'ignore', 'inherit'],
        });
      }
      const path = join(dir, 'package.json');
      const manifest = JSON.parse(readFileSync(path, 'utf8'));
      delete manifest.devDependencies;
      writeFileSync(path, `${JSON.stringify(manifest, null, 2)}\n`);
      execFileSync('pnpm', ['pack', '--pack-destination', args.out], {
        cwd: dir,
        stdio: ['ignore', 'ignore', 'inherit'],
      });
    }
  } finally {
    for (const f of copied) rmSync(f, { force: true });
    for (const [path, text] of manifests) writeFileSync(path, text);
  }
  let failed = false;
  for (const tgz of readdirSync(args.out)
    .filter((f) => f.endsWith('.tgz'))
    .sort()) {
    const data = readFileSync(join(args.out, tgz));
    const files = readTarball(data);
    const problems = checkPackage(files, { version });
    const unpacked = [...files.values()].reduce((n, b) => n + b.length, 0);
    console.log(
      `${tgz}: ${files.size} files, ${data.length.toLocaleString('en-US')} bytes packed, ` +
        `${unpacked.toLocaleString('en-US')} bytes unpacked, sha256 ${sha256(data)}`,
    );
    for (const path of [...files.keys()].sort()) {
      console.log(`  ${files.get(path).length.toLocaleString('en-US').padStart(11)}  ${path}`);
    }
    for (const p of problems) console.error(`npm-pack: REFUSED: ${p}`);
    failed ||= problems.length > 0;
  }
  if (failed) process.exit(1);
  console.log(`npm-pack: ${PACKAGES.length} packages, version ${version}, as they should be`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
