// gate-core's personal-name lexicon ships inside the wasm engine, so its NOTICE (apps/gate/NOTICE,
// copied byte for byte) ships in this package.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const pkg = join(dirname(fileURLToPath(import.meta.url)), '..');

// `npm pack --dry-run` starts npm and walks the package: under a second alone, but over vitest's
// 5 s default twice under heavy machine load. This test's own limit only; a hung npm still fails.
const NPM_PACK = { timeout: 180_000 };

describe('NOTICE', () => {
  it("is gate-core's, byte for byte", () => {
    expect(readFileSync(join(pkg, 'NOTICE'))).toEqual(
      readFileSync(join(pkg, '../../apps/gate/NOTICE')),
    );
  });

  it('is packed with the engine', NPM_PACK, () => {
    const out = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
      cwd: pkg,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const files = (JSON.parse(out) as { files: { path: string }[] }[])[0].files.map((f) => f.path);
    expect(files).toContain('NOTICE');
    expect(files).toContain('THIRD_PARTY_NOTICES');
    expect(files).toContain('wasm/aam_engine.wasm');
    expect(files).toContain('src/index.ts');
    expect(files.filter((f) => f.startsWith('test/'))).toEqual([]);
  });
});
