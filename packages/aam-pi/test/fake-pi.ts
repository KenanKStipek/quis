// A fake pi managed install, laid out like pi's (`~/.pi/agent/install`):
//   <root>/current-version
//   <root>/releases/<version>/node_modules/.bin/pi → ../@earendil-works/pi-coding-agent/dist/bundle/cli.js
//   <root>/releases/<version>/node_modules/@earendil-works/pi-coding-agent/{package.json, dist/index.js}
// Its `compact` and `generateBranchSummary` record their arguments on `globalThis[key]` and answer
// with the summaries given (which reference placeholders, as a model's summary would).

import { mkdir, mkdtemp, realpath, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export interface FakePiCalls {
  compact: unknown[][];
  branch: { entries: unknown[]; options: Record<string, any> }[];
}

export async function fakePiInstall(
  opts: { version?: string; compactSummary?: string; branchSummary?: string } = {},
) {
  const version = opts.version ?? '1.5.2';
  const root = join(await realpath(await mkdtemp(join(tmpdir(), 'aam-pi-fake-'))), 'install');
  const key = `__aamFakePi_${Math.random().toString(36).slice(2)}`;
  const nm = join(root, 'releases', version, 'node_modules');
  const pkg = join(nm, '@earendil-works', 'pi-coding-agent');
  await mkdir(join(pkg, 'dist', 'bundle'), { recursive: true });
  await mkdir(join(nm, '.bin'), { recursive: true });
  await writeFile(
    join(pkg, 'package.json'),
    JSON.stringify({
      name: '@earendil-works/pi-coding-agent',
      version,
      type: 'module',
      bin: { pi: 'dist/bundle/cli.js' },
      main: './dist/index.js',
      exports: { '.': { types: './dist/index.d.ts', import: './dist/index.js' } },
    }),
  );
  await writeFile(join(pkg, 'dist', 'bundle', 'cli.js'), '');
  await writeFile(
    join(pkg, 'dist', 'index.js'),
    `const calls = (globalThis[${JSON.stringify(key)}] ??= { compact: [], branch: [] });
export async function compact(...args) {
  calls.compact.push(args);
  const p = args[0];
  return {
    summary: ${JSON.stringify(opts.compactSummary ?? 'Summary: the user deployed with SECRET_1.')},
    firstKeptEntryId: p.firstKeptEntryId,
    tokensBefore: p.tokensBefore,
    details: { readFiles: [], modifiedFiles: [] },
  };
}
export async function generateBranchSummary(entries, options) {
  calls.branch.push({ entries, options });
  return { summary: ${JSON.stringify(opts.branchSummary ?? 'Branch: tried SECRET_1.')}, readFiles: [], modifiedFiles: [] };
}
`,
  );
  await symlink('../@earendil-works/pi-coding-agent/dist/bundle/cli.js', join(nm, '.bin', 'pi'));
  await writeFile(join(root, 'current-version'), `${version}\n`);
  return {
    root,
    /** The launcher's target, as `process.argv[1]` is when pi runs. */
    bin: join(nm, '.bin', 'pi'),
    calls: () =>
      ((globalThis as Record<string, unknown>)[key] ?? { compact: [], branch: [] }) as FakePiCalls,
  };
}
