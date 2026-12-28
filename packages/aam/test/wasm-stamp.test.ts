// The committed wasm must match its sources. No Rust toolchain needed: the stamp is
// recomputed from the sources and compared, and the binary is asked for the input hash it was
// built from. Any failure means: rebuild the wasm and commit it with its stamp.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import {
  REBUILD,
  TARGET_STUBS,
  inputFiles,
  isInput,
  inputsHash,
  lockDisagreements,
  manifestForStamp,
  readStamp,
  packageRoot,
  wasmDir,
  wasmHash,
  wasmPath,
} from '../scripts/wasm-stamp.mjs';
import { loadEngine } from '../src/node.js';

describe('committed wasm', () => {
  it('was built from the current gate-core and wasm crate sources', () => {
    expect(inputsHash(), REBUILD).toBe(readStamp().inputs);
  });

  it('is the binary the stamp describes', () => {
    expect(wasmHash(), REBUILD).toBe(readStamp().wasm);
  });

  it('reports the same build id from inside the binary', async () => {
    const engine = await loadEngine();
    expect(engine.buildId, REBUILD).toBe(readStamp().inputs);
  });

  it("takes the crates it shares with the gate server at the gate's versions", () => {
    expect(lockDisagreements(), REBUILD).toEqual([]);
  });

  it('embeds no local paths', () => {
    const text = readFileSync(wasmPath).toString('latin1');
    for (const needle of [homedir(), '/Users/']) {
      expect(text.includes(needle), `${needle} in the binary; ${REBUILD}`).toBe(false);
    }
  });
});

// The public quis export rewrites two things in these manifests, neither of which reaches the
// binary: `license` (a placeholder in the monorepo) and the gate workspace's `members`
// (gate-server is not exported). The stamp ignores exactly those, so the same committed wasm
// passes in the monorepo and in the exported tree.
describe('stamp inputs', () => {
  const gate =
    '[workspace]\nresolver = "2"\nmembers = ["gate-core", "gate-server"]\n\n[workspace.package]\nversion = "0.2.0"\nedition = "2021"\nlicense = "UNLICENSED"\n';
  const exported = gate
    .replace('["gate-core", "gate-server"]', '["gate-core"]')
    .replace('"UNLICENSED"', '"LicenseRef-QUIS-LICENSE-PLACEHOLDER"');

  it('ignore the license and workspace members the export rewrites', () => {
    expect(manifestForStamp(exported)).toBe(manifestForStamp(gate));
    const multiLine = gate.replace(
      'members = ["gate-core", "gate-server"]',
      'members = [\n  "gate-core",\n  "gate-server",\n]',
    );
    expect(manifestForStamp(multiLine)).toBe(manifestForStamp(gate));
    // license.workspace = true is kept (it is not what the export rewrites).
    expect(manifestForStamp('[package]\nlicense.workspace = true\n')).toContain(
      'license.workspace',
    );
  });

  it('still see every other manifest change', () => {
    for (const changed of [
      gate.replace('version = "0.2.0"', 'version = "0.2.1"'),
      gate.replace('edition = "2021"', 'edition = "2024"'),
      gate.replace('resolver = "2"', 'resolver = "3"'),
      gate + '\n[profile.release]\nopt-level = 3\n',
    ]) {
      expect(manifestForStamp(changed)).not.toBe(manifestForStamp(gate));
    }
  });
});

// The input hash must cover everything the build reads: scripts/build-wasm.sh sends exactly these
// files (and apps/gate/Cargo.lock, which only shapes wasm/Cargo.lock) into the build container, so a
// file missing here fails the build instead of escaping the stamp.
describe('stamp inputs cover the build', () => {
  it("include gate-core's build script and the name lexicon it compiles, and the build script", () => {
    const files = inputFiles();
    const lexicon = readdirSync(join(packageRoot, '../../apps/gate/gate-core/data/names')).map(
      (f) => `apps/gate/gate-core/data/names/${f}`,
    );
    for (const f of [
      'apps/gate/gate-core/build.rs',
      ...lexicon,
      'apps/gate/gate-core/src/lib.rs',
      'packages/aam/wasm/src/lib.rs',
      'packages/aam/scripts/build-wasm.sh',
    ]) {
      expect(files, f).toContain(f);
    }
    // Test-only modules and files no checkout tracks are not inputs, as for gate-core's build id.
    for (const f of [
      'apps/gate/gate-core/src/stages_tests.rs',
      'apps/gate/gate-core/src/fidelity_tests.rs',
      'apps/gate/gate-core/src/names/tests.rs',
    ])
      expect(files, f).not.toContain(f);
    for (const name of [
      '.DS_Store',
      '.lib.rs.swp',
      'lib.rs~',
      '#lib.rs#',
      'tests.rs',
      'x_tests.rs',
    ])
      expect(isInput(name), name).toBe(false);
    for (const name of ['lib.rs', 'build_id.rs', 'given.tsv', 'testing.rs'])
      expect(isInput(name), name).toBe(true);
    // Tests, benches and examples never reach the binary (and some stay private in the export).
    expect(
      files.filter((f) => /^apps\/gate\/gate-core\/(tests|benches|examples)\//.test(f)),
    ).toEqual([]);
  });
});

// scripts/build-wasm.sh and verify-wasm.sh run the CLI from wherever the checkout is, and on macOS
// /tmp and /var (TMPDIR) are links into /private: a path through a link must still run it, never
// print nothing and exit 0.
describe('the stamp CLI', () => {
  it('runs when invoked through a symbolic link', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aam-wasm-stamp-link-'));
    try {
      symlinkSync(join(packageRoot, 'scripts'), join(dir, 'scripts'));
      const out = execFileSync(process.execPath, [join(dir, 'scripts/wasm-stamp.mjs'), 'inputs'], {
        encoding: 'utf8',
      });
      expect(out).toBe(inputsHash());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// gate-core's manifest declares a bench and an example. cargo needs their files to exist to parse
// the manifest, but never builds a dependency's benches or examples: the container gets them as
// empty stubs, so their content can neither reach the binary nor need a rebuild.
describe('target stubs', () => {
  it("are exactly gate-core's declared benches, examples, tests and binaries", () => {
    const manifest = readFileSync(
      join(packageRoot, '../../apps/gate/gate-core/Cargo.toml'),
      'utf8',
    );
    const dirs: Record<string, string> = {
      bench: 'benches',
      example: 'examples',
      test: 'tests',
      bin: 'src/bin',
    };
    const declared = [
      ...manifest.matchAll(/^\[\[(bench|example|test|bin)\]\]\nname = "([^"]+)"$/gm),
    ].map(([, kind, name]) => `apps/gate/gate-core/${dirs[kind]}/${name}.rs`);
    expect(declared.length).toBeGreaterThan(0);
    expect([...TARGET_STUBS].sort()).toEqual(declared.sort());
    expect(manifest).not.toMatch(/^path\s*=/m);
    for (const stub of TARGET_STUBS) expect(inputFiles(), stub).not.toContain(stub);
  });
});

// The committed wasm comes only from the container build: one digest-pinned image whose Rust is the
// pinned toolchain, at one fixed path (/src), so the bytes do not depend on the checkout's path.
describe('the build image', () => {
  const script = readFileSync(join(packageRoot, 'scripts/build-wasm.sh'), 'utf8');
  const toolchain = /^channel = "(.*)"$/m.exec(
    readFileSync(join(wasmDir, 'rust-toolchain.toml'), 'utf8'),
  )?.[1];

  it('is pinned by digest, with the Rust of rust-toolchain.toml', () => {
    const image = /^image=(\S+)$/m.exec(script)?.[1] ?? '';
    expect(image).toMatch(/^rust:[0-9.]+-slim-[a-z]+@sha256:[0-9a-f]{64}$/);
    expect(image.startsWith(`rust:${toolchain}-slim-`), image).toBe(true);
  });

  it('is the one the stamp records', () => {
    const image = /^image=(\S+)$/m.exec(script)?.[1];
    expect(image).toBeDefined();
    expect(readStamp().image, REBUILD).toBe(image);
  });

  it('builds for linux/arm64, the one canonical platform, which the stamp records', () => {
    // cargo hashes the host's rustc `host:` line into build scripts' and proc-macros' metadata, and
    // gate-core's -C metadata mixes those in: an amd64 build is not expected to match. Only arm64
    // output is canonical.
    expect(script).toMatch(/^platform=\$\{AAM_WASM_PLATFORM:-linux\/arm64\}$/m);
    expect(script).toContain('--platform="$platform"');
    expect(readStamp().platform, REBUILD).toBe('linux/arm64');
  });

  it('builds at the fixed path /src', () => {
    expect(script).toContain('/src/packages/aam/wasm');
    expect(script).toMatch(/--remap-path-prefix=\/src=/);
  });
});
