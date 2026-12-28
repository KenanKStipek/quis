// The provenance stamp of the committed wasm binary (wasm/aam_engine.wasm.stamp.json).
//
//   inputs     sha256 over every source that determines the binary: gate-core (src, build.rs,
//              the name lexicon in data/ that build.rs compiles, Cargo.toml, and the apps/gate
//              workspace manifest it inherits version/edition from), this crate (src, Cargo.toml,
//              Cargo.lock, rust-toolchain.toml) and scripts/build-wasm.sh (the image and the
//              flags). The build embeds it, so the binary reports it from `aam_build_id()`.
//              Manifests are hashed without `license =` and the `[workspace]` members lists: the
//              public quis export rewrites exactly those (scripts/quis-export), they never reach
//              the binary, and the stamp must hold in the exported tree too (manifestForStamp).
//              Contents and repo-relative paths only, never where the checkout is. Files no checkout
//              tracks (dotfiles, editor files ending `~` or named `#…#`) and the test-only modules in
//              src/ (`tests.rs`, `*_tests.rs`, compiled under cfg(test) only) are not inputs
//              (`isInput`), so a checkout and a clean copy agree; gate-core's own build id
//              (apps/gate/gate-core/src/build_id.rs) skips the same.
//   wasm       sha256 of the binary itself.
//   toolchain  the pinned Rust (wasm/rust-toolchain.toml).
//   image      the digest-pinned container image scripts/build-wasm.sh builds in.
//   platform   the platform it built on: only linux/arm64 is canonical (byte-identical from any
//              checkout path; not claimed across architectures, see scripts/build-wasm.sh).
//
// scripts/build-wasm.sh writes the stamp, and sends exactly the input files (plus
// apps/gate/Cargo.lock) into its build container; test/wasm-stamp.test.ts recomputes the stamp with
// no Rust toolchain and fails on drift; scripts/verify-wasm.sh rebuilds and compares the bytes.
// `node scripts/wasm-stamp.mjs inputs` prints the input hash, `files` the input files, `stubs` the
// target files the build container gets empty (TARGET_STUBS), and `check` compares the input hash
// and the binary's hash with the stamp (offline; scripts/verify-wasm.sh --stamp-only).
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const packageRoot = join(here, '..');
export const repoRoot = join(packageRoot, '../..');
export const wasmDir = join(packageRoot, 'wasm');
export const wasmPath = join(wasmDir, 'aam_engine.wasm');
export const stampPath = join(wasmDir, 'aam_engine.wasm.stamp.json');
export const REBUILD = 'rebuild the wasm: pnpm --filter @archangelmichael/aam build:wasm';

const INPUTS = [
  'apps/gate/Cargo.toml',
  'apps/gate/gate-core/Cargo.toml',
  'apps/gate/gate-core/build.rs',
  'apps/gate/gate-core/data',
  'apps/gate/gate-core/src',
  'packages/aam/scripts/build-wasm.sh',
  'packages/aam/wasm/Cargo.toml',
  'packages/aam/wasm/Cargo.lock',
  'packages/aam/wasm/rust-toolchain.toml',
  'packages/aam/wasm/src',
];

// Targets gate-core's manifest declares by name. cargo needs their files to exist to parse the
// manifest, never builds a dependency's benches or examples: scripts/build-wasm.sh creates them empty
// in the container, so they are not inputs.
export const TARGET_STUBS = [
  'apps/gate/gate-core/benches/pipeline.rs',
  'apps/gate/gate-core/examples/names_eval.rs',
];

/** Whether a file named `name` (no directory) in an input directory is an input (`build_id.rs`'s `is_input`). */
export function isInput(name) {
  return !(
    name.startsWith('.') ||
    name.endsWith('~') ||
    name.startsWith('#') ||
    name === 'tests.rs' ||
    name.endsWith('_tests.rs')
  );
}

function files(path) {
  const abs = join(repoRoot, path);
  if (!statSync(abs).isDirectory()) return [path];
  return readdirSync(abs, { recursive: true })
    .map((p) => join(path, String(p)))
    .filter((p) => statSync(join(repoRoot, p)).isFile() && isInput(basename(p)));
}

const sha256 = (data) => createHash('sha256').update(data).digest('hex');

/**
 * A Cargo.toml as the stamp sees it: without `license = …` lines and without the `members` and
 * `default-members` arrays of `[workspace]` (single- or multi-line). Everything else counts.
 */
export function manifestForStamp(text) {
  const out = [];
  let table = '';
  let skippingArray = false;
  for (const line of text.split('\n')) {
    if (skippingArray) {
      if (line.includes(']')) skippingArray = false;
      continue;
    }
    const header = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (header) table = header[1].trim();
    if (/^\s*license\s*=/.test(line)) continue;
    if (table === 'workspace' && /^\s*(?:default-)?members\s*=/.test(line)) {
      skippingArray = line.includes('[') && !line.includes(']');
      continue;
    }
    out.push(line);
  }
  return out.join('\n');
}

function contentForStamp(path) {
  const data = readFileSync(join(repoRoot, path));
  return path.endsWith('Cargo.toml') ? manifestForStamp(data.toString('utf8')) : data;
}

/** Every input file, repo-relative with `/`, sorted. */
export function inputFiles() {
  return INPUTS.flatMap(files)
    .map((p) => p.split(sep).join('/'))
    .sort();
}

/** The input hash: sorted `path NUL sha256(content)` lines; paths repo-relative with `/`. */
export function inputsHash() {
  const lines = inputFiles().map((p) => `${p}\0${sha256(contentForStamp(p))}\n`);
  return sha256(lines.join(''));
}

export function wasmHash() {
  return sha256(readFileSync(wasmPath));
}

export function readStamp() {
  return JSON.parse(readFileSync(stampPath, 'utf8'));
}

/** `name@version` for every package in a Cargo.lock. */
export function lockPackages(path) {
  const out = new Map();
  for (const block of readFileSync(path, 'utf8').split('[[package]]').slice(1)) {
    const name = /^name = "([^"]+)"/m.exec(block)?.[1];
    const version = /^version = "([^"]+)"/m.exec(block)?.[1];
    if (name && version) out.set(name, [...(out.get(name) ?? []), version]);
  }
  return out;
}

/**
 * Crates both lockfiles pin where the wasm uses a version the gate does not (the wasm must build
 * gate-core with the gate's dependency versions; the gate may also pin other majors).
 */
export function lockDisagreements() {
  const gate = lockPackages(join(repoRoot, 'apps/gate/Cargo.lock'));
  const wasm = lockPackages(join(wasmDir, 'Cargo.lock'));
  const out = [];
  for (const [name, versions] of wasm) {
    const g = gate.get(name);
    if (g && !versions.every((v) => g.includes(v)))
      out.push(`${name}: wasm ${versions.join('/')} vs gate ${g.join('/')}`);
  }
  return out;
}

// Through a link too (macOS /tmp and /var are links into /private): node resolves this module's own
// URL to the real path.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const command = process.argv[2];
  if (command === 'inputs') process.stdout.write(inputsHash());
  else if (command === 'files') process.stdout.write(inputFiles().join('\n') + '\n');
  else if (command === 'stubs') process.stdout.write(TARGET_STUBS.join('\n') + '\n');
  else if (command === 'check') {
    const stamp = readStamp();
    const found = { inputs: inputsHash(), wasm: wasmHash() };
    const what = {
      inputs: 'the sources (wasm-stamp.mjs inputs)',
      wasm: 'packages/aam/wasm/aam_engine.wasm',
    };
    let ok = true;
    for (const key of ['inputs', 'wasm']) {
      if (found[key] === stamp[key])
        console.log(`verify-wasm: ok: ${what[key]}, sha256 ${found[key]}`);
      else {
        ok = false;
        console.error(
          `verify-wasm: FAIL: ${what[key]}: sha256 ${found[key]}, the stamp says ${stamp[key]}`,
        );
      }
    }
    if (ok)
      console.log(
        'verify-wasm: the binary and the sources are the ones the stamp names (not rebuilt)',
      );
    else console.error(`verify-wasm: the stamp does not match; ${REBUILD}`);
    process.exit(ok ? 0 : 1);
  } else if (command === 'write') {
    const stamp = {
      inputs: inputsHash(),
      wasm: wasmHash(),
      toolchain: process.argv[3] ?? 'unknown',
      image: process.argv[4] ?? 'unknown',
      platform: process.argv[5] ?? 'unknown',
    };
    writeFileSync(stampPath, JSON.stringify(stamp, null, 2) + '\n');
    console.log(`stamp: inputs ${stamp.inputs.slice(0, 12)}… wasm ${stamp.wasm.slice(0, 12)}…`);
  } else {
    console.error(
      `usage: wasm-stamp.mjs inputs | files | stubs | check | write <toolchain> <image> <platform>  (${relative(process.cwd(), stampPath)})`,
    );
    process.exit(2);
  }
}
