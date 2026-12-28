// Loading pi's own summarizers from the pi that is running (pi 1.5.2 does not resolve its package
// name for a built `.js` extension installed outside pi's tree). The fake installs below are laid
// out like pi's managed install: `<root>/current-version` and
// `<root>/releases/<version>/node_modules/{.bin/pi → …/dist/bundle/cli.js, @earendil-works/pi-coding-agent}`.

import { mkdir, mkdtemp, realpath, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative } from 'node:path';
import { pathToFileURL } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import { PI_PACKAGE, SummarizersUnavailable, loadPiSummarizers } from '../src/pi-summarizers.js';

let base: string;
let root: string;
const planted = '__aamPiLoaderPlanted';

/** A pi package directory whose `dist/index.js` exports tagged fakes (or only `compact`). */
async function fakePi(
  dir: string,
  tag: string,
  opts: { complete?: boolean; name?: string; entry?: string } = {},
) {
  await mkdir(join(dir, 'dist', 'bundle'), { recursive: true });
  await writeFile(
    join(dir, 'package.json'),
    JSON.stringify({
      name: opts.name ?? PI_PACKAGE,
      version: tag,
      type: 'module',
      bin: { pi: 'dist/bundle/cli.js' },
      main: './dist/index.js',
      types: './dist/index.d.ts',
      exports: { '.': { types: './dist/index.d.ts', import: opts.entry ?? './dist/index.js' } },
    }),
  );
  await writeFile(join(dir, 'dist', 'package.json'), '{"type":"module"}'); // a nameless marker
  await writeFile(join(dir, 'dist', 'bundle', 'cli.js'), '');
  const branch =
    opts.complete === false
      ? ''
      : `export async function generateBranchSummary() { return { summary: ${JSON.stringify(tag)} }; }\n`;
  await writeFile(
    join(dir, 'dist', 'index.js'),
    `export const TAG = ${JSON.stringify(tag)};\n` +
      `globalThis[${JSON.stringify(planted)}] = (globalThis[${JSON.stringify(planted)}] ?? []).concat(${JSON.stringify(tag)});\n` +
      `export async function compact() { return { summary: ${JSON.stringify(tag)} }; }\n` +
      branch,
  );
}

/** A managed release: its pi package and `node_modules/.bin/pi`, the launcher's target. */
async function release(version: string, opts: { complete?: boolean } = {}) {
  const nm = join(root, 'releases', version, 'node_modules');
  await fakePi(join(nm, '@earendil-works', 'pi-coding-agent'), version, opts);
  await mkdir(join(nm, '.bin'), { recursive: true });
  await symlink('../@earendil-works/pi-coding-agent/dist/bundle/cli.js', join(nm, '.bin', 'pi'));
  return join(nm, '.bin', 'pi');
}

const current = (version: string) => writeFile(join(root, 'current-version'), `${version}\n`);
const imported = () => ((globalThis as Record<string, unknown>)[planted] ?? []) as string[];
const tagOf = async (s: Awaited<ReturnType<typeof loadPiSummarizers>>) =>
  (await s.summarizers.compact({}, {}, undefined, undefined, undefined, undefined, 'off', () => 0))
    .summary;

/** The specifier does not resolve (pi 1.5.2's bundled CLI loading a built `.js` extension). */
const unresolvable = {
  runtime: { execArgv: [], versions: {} }, // a plain `node <script>` process
  resolve: () => {
    throw new Error('ERR_MODULE_NOT_FOUND');
  },
  importSpecifier: async () => {
    throw new Error('ERR_MODULE_NOT_FOUND');
  },
};

beforeAll(async () => {
  base = await realpath(await mkdtemp(join(tmpdir(), 'aam-pi-loader-')));
  root = join(base, 'install');
  await release('1.5.2');
  await release('1.6.0');
  await release('1.7.0-broken', { complete: false });
  await fakePi(
    join(base, 'project', 'node_modules', '@earendil-works', 'pi-coding-agent'),
    'planted',
  );
  await fakePi(join(base, 'other'), 'other', { name: 'not-pi' });
  await fakePi(join(base, 'evil'), 'evil');
  await writeFile(join(base, 'evil', 'dist', 'notes.txt'), 'just data');
  // Where `..` and `.` as current-version would point (both must be refused before any import).
  await fakePi(join(root, 'node_modules', '@earendil-works', 'pi-coding-agent'), 'dotdot');
  await fakePi(join(root, 'releases', 'node_modules', '@earendil-works', 'pi-coding-agent'), 'dot');
  // A pi-named package whose entry points outside it.
  await fakePi(join(base, 'escape-target'), 'escaped');
  await fakePi(join(base, 'escape'), 'escape', { entry: '../escape-target/dist/index.js' });
  await current('1.5.2');
});

describe("loading pi's summarizers", () => {
  it('from the running pi when the specifier does not resolve (process.argv[1], through .bin/pi)', async () => {
    const loaded = await loadPiSummarizers({
      ...unresolvable,
      entry: join(root, 'releases', '1.5.2', 'node_modules', '.bin', 'pi'),
      env: {},
    });
    expect(loaded.source).toBe('entry');
    expect(loaded.version).toBe('1.5.2');
    expect(await tagOf(loaded)).toBe('1.5.2');
    expect(typeof loaded.summarizers.generateBranchSummary).toBe('function');
  });

  it('from PI_MANAGED_INSTALL_ROOT and its current-version when the entry is not pi; a switch follows', async () => {
    const env = { PI_MANAGED_INSTALL_ROOT: root };
    const entry = join(base, 'other', 'dist', 'bundle', 'cli.js'); // a package, but not pi
    await current('1.6.0');
    try {
      const a = await loadPiSummarizers({ ...unresolvable, entry, env });
      expect([a.source, a.version, await tagOf(a)]).toEqual(['managed', '1.6.0', '1.6.0']);
      await current('1.5.2');
      const b = await loadPiSummarizers({ ...unresolvable, entry, env });
      expect([b.source, b.version, await tagOf(b)]).toEqual(['managed', '1.5.2', '1.5.2']);
    } finally {
      await current('1.5.2');
    }
  });

  it('prefers the running pi over a current-version that already points at another release', async () => {
    await current('1.6.0'); // pi updated while this 1.5.2 process runs
    try {
      const loaded = await loadPiSummarizers({
        ...unresolvable,
        entry: join(root, 'releases', '1.5.2', 'node_modules', '.bin', 'pi'),
        env: { PI_MANAGED_INSTALL_ROOT: root },
      });
      expect([loaded.source, await tagOf(loaded)]).toEqual(['entry', '1.5.2']);
    } finally {
      await current('1.5.2');
    }
  });

  it('takes the specifier first when it resolves inside the running pi, importing the checked file', async () => {
    const own = join(
      root,
      'releases',
      '1.5.2',
      'node_modules',
      '@earendil-works',
      'pi-coding-agent',
    );
    let specifierImports = 0;
    const loaded = await loadPiSummarizers({
      ...unresolvable,
      resolve: () => pathToFileURL(join(own, 'dist', 'index.js')).href,
      // Resolving the name again could give another file (a race, or a loader whose resolve and
      // import differ): the file that was checked is what gets imported.
      importSpecifier: async () => {
        specifierImports++;
        return {
          compact: async () => ({ summary: 'decoy' }),
          generateBranchSummary: async () => ({}),
        };
      },
      entry: join(root, 'releases', '1.5.2', 'node_modules', '.bin', 'pi'),
      env: { PI_MANAGED_INSTALL_ROOT: root },
    });
    expect([loaded.source, await tagOf(loaded)]).toEqual(['specifier', '1.5.2']);
    expect(specifierImports).toBe(0);
  });

  it('never imports a specifier whose resolved file is missing on disk', async () => {
    const own = join(
      root,
      'releases',
      '1.5.2',
      'node_modules',
      '@earendil-works',
      'pi-coding-agent',
    );
    let specifierImports = 0;
    const loaded = await loadPiSummarizers({
      ...unresolvable,
      resolve: () => pathToFileURL(join(own, 'dist', 'missing.js')).href,
      importSpecifier: async () => {
        specifierImports++;
        return {
          compact: async () => ({ summary: 'decoy' }),
          generateBranchSummary: async () => ({}),
        };
      },
      entry: join(root, 'releases', '1.5.2', 'node_modules', '.bin', 'pi'),
      env: {},
    });
    expect([loaded.source, await tagOf(loaded)]).toEqual(['entry', '1.5.2']);
    expect(specifierImports).toBe(0);
  });

  it('takes the specifier when it resolves to nothing on disk but loads (a virtual module)', async () => {
    const loaded = await loadPiSummarizers({
      ...unresolvable,
      importSpecifier: async () => ({
        compact: async () => ({ summary: 'virtual' }),
        generateBranchSummary: async () => ({}),
      }),
      entry: undefined,
      env: {},
    });
    expect([loaded.source, await tagOf(loaded)]).toEqual(['specifier', 'virtual']);
  });

  it("never imports a specifier that resolves outside the running pi (a project's node_modules)", async () => {
    const plantedIndex = join(
      base,
      'project',
      'node_modules',
      '@earendil-works',
      'pi-coding-agent',
      'dist',
      'index.js',
    );
    let specifierImports = 0;
    const loaded = await loadPiSummarizers({
      resolve: () => pathToFileURL(plantedIndex).href,
      importSpecifier: async () => {
        specifierImports++;
        return import(pathToFileURL(plantedIndex).href);
      },
      entry: join(root, 'releases', '1.5.2', 'node_modules', '.bin', 'pi'),
      env: { PI_MANAGED_INSTALL_ROOT: root },
    });
    expect([loaded.source, await tagOf(loaded)]).toEqual(['entry', '1.5.2']);
    expect(specifierImports).toBe(0);
    expect(imported()).not.toContain('planted');
  });

  it('skips a pi that lacks the summarizers and takes the next one', async () => {
    await current('1.6.0');
    try {
      const loaded = await loadPiSummarizers({
        ...unresolvable,
        importSpecifier: async () => ({ compact: async () => ({}) }), // no generateBranchSummary
        entry: join(root, 'releases', '1.7.0-broken', 'node_modules', '.bin', 'pi'),
        env: { PI_MANAGED_INSTALL_ROOT: root },
      });
      expect([loaded.source, await tagOf(loaded)]).toEqual(['managed', '1.6.0']);
    } finally {
      await current('1.5.2');
    }
  });

  it('refuses a relative install root and a current-version that leaves releases/', async () => {
    // The root relative to the current directory does exist, and is still refused.
    const fromCwd = relative(process.cwd(), root);
    expect(isAbsolute(fromCwd)).toBe(false);
    await expect(
      loadPiSummarizers({
        ...unresolvable,
        entry: undefined,
        env: { PI_MANAGED_INSTALL_ROOT: fromCwd },
      }),
    ).rejects.toBeInstanceOf(SummarizersUnavailable);
    await current('../releases/1.6.0');
    try {
      await expect(
        loadPiSummarizers({
          ...unresolvable,
          entry: undefined,
          env: { PI_MANAGED_INSTALL_ROOT: root },
        }),
      ).rejects.toBeInstanceOf(SummarizersUnavailable);
    } finally {
      await current('1.5.2');
    }
  });

  it("refuses `.` and `..` as current-version, as pi's launcher does", async () => {
    try {
      for (const version of ['.', '..']) {
        await current(version);
        await expect(
          loadPiSummarizers({
            ...unresolvable,
            entry: undefined,
            env: { PI_MANAGED_INSTALL_ROOT: root },
          }),
        ).rejects.toBeInstanceOf(SummarizersUnavailable);
      }
      expect(imported()).not.toContain('dot');
      expect(imported()).not.toContain('dotdot');
    } finally {
      await current('1.5.2');
    }
  });

  it('reads current-version exactly as the launcher does: no spaces, no CR, a whole first line', async () => {
    const env = { PI_MANAGED_INSTALL_ROOT: root };
    try {
      for (const body of [' 1.6.0\n', '1.6.0 \n', '1.6.0\r\n', '1.6.0']) {
        await writeFile(join(root, 'current-version'), body);
        await expect(
          loadPiSummarizers({ ...unresolvable, entry: undefined, env }),
        ).rejects.toBeInstanceOf(SummarizersUnavailable);
      }
      await writeFile(join(root, 'current-version'), '1.6.0\nignored second line\n');
      const loaded = await loadPiSummarizers({ ...unresolvable, entry: undefined, env });
      expect([loaded.source, loaded.version]).toEqual(['managed', '1.6.0']);
    } finally {
      await current('1.5.2');
    }
  });

  it('refuses a pi package whose entry lies outside the package', async () => {
    await expect(
      loadPiSummarizers({
        ...unresolvable,
        entry: join(base, 'escape', 'dist', 'bundle', 'cli.js'),
        env: {},
      }),
    ).rejects.toBeInstanceOf(SummarizersUnavailable);
    expect(imported()).not.toContain('escaped');
  });

  it('skips the entry point when the process runs code from -e/-p (argv[1] is then data) or is Electron', async () => {
    // The case: `node -e "…" <path>` with a pi-named package planted beside that path.
    const entry = join(base, 'evil', 'dist', 'notes.txt');
    const runtimes = [
      { execArgv: ['--input-type=module', '-e'], versions: {} },
      { execArgv: ['--eval=x'], versions: {} },
      { execArgv: ['-p'], versions: {} },
      { execArgv: ['-pe'], versions: {} },
      { execArgv: ['--print'], versions: {} },
      { execArgv: [], versions: { electron: '33.0.0' } },
      { execArgv: [], versions: {}, defaultApp: true },
    ];
    for (const runtime of runtimes) {
      await expect(
        loadPiSummarizers({ ...unresolvable, runtime, entry, env: {} }),
        JSON.stringify(runtime),
      ).rejects.toBeInstanceOf(SummarizersUnavailable);
    }
    expect(imported()).not.toContain('evil');
    // A plain `node <script>` with the same entry would use it (so the runtimes above are why).
    const plain = await loadPiSummarizers({ ...unresolvable, entry, env: {} });
    expect([plain.source, await tagOf(plain)]).toEqual(['entry', 'evil']);
  });

  it("fails with a short reason when no pi offers them, and never imports a package that isn't pi", async () => {
    const error = await loadPiSummarizers({
      ...unresolvable,
      entry: join(base, 'other', 'dist', 'bundle', 'cli.js'),
      env: {},
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(SummarizersUnavailable);
    expect((error as Error).message).toBe("pi's summarizer could not be loaded");
    expect(imported()).not.toContain('other');
  });
});

describe('trust rules the verification probed', () => {
  const own = () =>
    join(root, 'releases', '1.5.2', 'node_modules', '@earendil-works', 'pi-coding-agent');
  const bin152 = () => join(root, 'releases', '1.5.2', 'node_modules', '.bin', 'pi');

  it('refuses a relative entry point even where it exists from the current directory', async () => {
    const dir = join(base, 'relative-plant');
    await fakePi(dir, 'relative-plant');
    const entry = relative(process.cwd(), join(dir, 'dist', 'bundle', 'cli.js'));
    expect(isAbsolute(entry)).toBe(false);
    await expect(loadPiSummarizers({ ...unresolvable, entry, env: {} })).rejects.toBeInstanceOf(
      SummarizersUnavailable,
    );
    expect(imported()).not.toContain('relative-plant');
  });

  it('judges a resolved file by its real path: a link inside the running pi to a file outside is refused', async () => {
    await fakePi(join(base, 'link-target'), 'link-target');
    const link = join(own(), 'dist', 'linked.js');
    await symlink(join(base, 'link-target', 'dist', 'index.js'), link);
    const loaded = await loadPiSummarizers({
      ...unresolvable,
      resolve: () => pathToFileURL(link).href,
      entry: bin152(),
      env: {},
    });
    expect([loaded.source, await tagOf(loaded)]).toEqual(['entry', '1.5.2']);
    expect(imported()).not.toContain('link-target');
  });

  it('imports the real path it checked, not the path the name resolved to', async () => {
    // A link outside the running pi (a stopgap, say) to the running pi's own entry.
    const link = join(base, 'stopgap-index.js');
    await symlink(join(own(), 'dist', 'index.js'), link);
    const loaded = await loadPiSummarizers({
      ...unresolvable,
      resolve: () => pathToFileURL(link).href,
      entry: bin152(),
      env: {},
    });
    expect(loaded.source).toBe('specifier');
    expect(loaded.file).toBe(join(own(), 'dist', 'index.js'));
  });

  it('trusts the entry-point pi for the specifier without a managed install', async () => {
    const loaded = await loadPiSummarizers({
      ...unresolvable,
      resolve: () => pathToFileURL(join(own(), 'dist', 'index.js')).href,
      entry: bin152(),
      env: {},
    });
    expect([loaded.source, await tagOf(loaded)]).toEqual(['specifier', '1.5.2']);
  });

  it("by default goes by the process's own flags: under node -e, argv[1] is not used", async () => {
    const dir = join(base, 'default-runtime-plant');
    await fakePi(dir, 'default-runtime-plant');
    await writeFile(join(dir, 'dist', 'notes.txt'), 'just data');
    const noRuntime = {
      resolve: unresolvable.resolve,
      importSpecifier: unresolvable.importSpecifier,
    };
    const saved = process.execArgv;
    process.execArgv = [...saved, '-e'];
    try {
      await expect(
        loadPiSummarizers({ ...noRuntime, entry: join(dir, 'dist', 'notes.txt'), env: {} }),
      ).rejects.toBeInstanceOf(SummarizersUnavailable);
    } finally {
      process.execArgv = saved;
    }
    expect(imported()).not.toContain('default-runtime-plant');
  });
});
