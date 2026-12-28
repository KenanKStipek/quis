// pi's own summarizers (`compact`, `generateBranchSummary`), loaded from the pi that is running.
//
// pi exports them from its package entry, but a built `.js` extension installed outside pi's tree
// cannot always import pi's package name: pi 1.5.2's bundled CLI does not alias it for one, so
// `import('@earendil-works/pi-coding-agent')` fails with ERR_MODULE_NOT_FOUND. The pi extension
// API offers no summarizer of its own (pi 1.5.2's ExtensionContext has `compact()`, which would
// start another compaction, and nothing for branch summaries). So, in order:
//
//   1. the package name, but only where pi itself answers it: an alias or virtual module that
//      resolves to no file, or a file inside the running pi's package (2 or 3 below). A file
//      anywhere else (a project's node_modules, a stale symlink to an old release) is never
//      imported; a file inside is imported by the real path checked, not by the name again.
//   2. the running process's pi: the real path of `process.argv[1]` (pi's launcher runs
//      `node_modules/.bin/pi`, a symlink to the package's CLI), up to the nearest named
//      package.json, which must be pi's; then that package's own entry. Not when the process runs
//      inline code (`-e`/`-p`) or is Electron: `argv[1]` is then data, not the program.
//   3. pi's managed install: `$PI_MANAGED_INSTALL_ROOT/current-version` names the release the
//      launcher runs, `releases/<version>/node_modules/@earendil-works/pi-coding-agent`.
//
// Nothing is fetched and nothing is read relative to the current directory: every path is
// absolute, and a candidate is used only when it exports both functions.

import { readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const PI_PACKAGE = '@earendil-works/pi-coding-agent';
/** pi's package names, current and former (pi aliases both for extensions). */
const PI_PACKAGE_NAMES: readonly string[] = [PI_PACKAGE, '@mariozechner/pi-coding-agent'];
/** The launcher's own check of `current-version` (`~/.pi/agent/bin/pi`). */
const VERSION_RE = /^[0-9A-Za-z._+-]+$/;
/** How far up from the entry point to look for pi's package.json. */
const MAX_PARENTS = 12;

/** A summarizer call's retry policy, as pi's `settings.retry` (pi-ai `RetryPolicy`). */
export interface RetryPolicy {
  enabled: boolean;
  maxRetries: number;
  baseDelayMs: number;
  maxAgentDelayMs?: number;
}
/** pi-ai's `RetryCallbacks` (the ones AAM uses). */
export interface RetryCallbacks {
  onRetryScheduled?: (attempt: number, maxAttempts: number, delayMs: number, error: string) => void;
  onRetryFinished?: (success: boolean, attempt: number, finalError?: string) => void;
}

type StreamFn = (model: unknown, context: unknown, options?: unknown) => unknown;

/** Summary results as pi returns them (structural). */
export interface CompactionResult {
  summary: string;
  firstKeptEntryId: string;
  tokensBefore: number;
  usage?: unknown;
  details?: unknown;
}
export interface BranchSummaryResult {
  summary?: string;
  usage?: unknown;
  readFiles?: string[];
  modifiedFiles?: string[];
  aborted?: boolean;
  error?: string;
}

/** pi's own summarizers (pi 1.5.2's signatures; older pis ignore the trailing arguments). */
export interface PiSummarizers {
  compact(
    preparation: unknown,
    model: unknown,
    apiKey: string | undefined,
    headers: Record<string, string> | undefined,
    customInstructions: string | undefined,
    signal: AbortSignal | undefined,
    thinkingLevel: unknown,
    streamFn: StreamFn,
    env?: Record<string, string>,
    retry?: RetryPolicy,
    callbacks?: RetryCallbacks,
    sessionId?: string,
  ): Promise<CompactionResult>;
  generateBranchSummary(
    entries: unknown[],
    options: {
      model: unknown;
      signal: AbortSignal;
      customInstructions?: string;
      replaceInstructions?: boolean;
      thinkingLevel?: unknown;
      reserveTokens?: number;
      streamFn: StreamFn;
      retry?: RetryPolicy;
      callbacks?: RetryCallbacks;
    },
  ): Promise<BranchSummaryResult>;
}

/** Where to look; every field defaults to the running process (tests pass their own). */
export interface PiLocator {
  /** The process's entry point (default `process.argv[1]`). */
  entry?: string;
  /** The environment (default `process.env`), for `PI_MANAGED_INSTALL_ROOT`. */
  env?: Record<string, string | undefined>;
  /** Resolve the package name without running it (default `import.meta.resolve`); throws if unresolvable. */
  resolve?: (specifier: string) => string;
  /** Import the package name (default a dynamic `import()` here, which pi may alias). */
  importSpecifier?: (specifier: string) => Promise<unknown>;
  /** How the process runs (default `process`): whether `entry` is a program at all. */
  runtime?: {
    execArgv?: readonly string[];
    versions?: Record<string, string | undefined>;
    defaultApp?: boolean;
  };
}

/**
 * Whether the process runs code it was given inline (`node -e`/`-p`, `--eval`/`--print`) or is an
 * Electron app: then `process.argv[1]` is data (a file opened, an argument), not the program.
 */
function entryIsData(runtime: NonNullable<PiLocator['runtime']>): boolean {
  if (runtime.versions?.electron !== undefined || runtime.defaultApp === true) return true;
  return (runtime.execArgv ?? []).some(
    (arg) => /^--(?:eval|print)(?:=|$)/.test(arg) || /^-[A-Za-z]*[ep][A-Za-z]*$/.test(arg), // -e, -p, -pe
  );
}

export type SummarizersSource = 'specifier' | 'entry' | 'managed';
export interface LoadedSummarizers {
  summarizers: PiSummarizers;
  source: SummarizersSource;
  /** The pi package directory it came from (absent for an alias that names no file). */
  dir?: string;
  /** That package's version, when known. */
  version?: string;
  /** The real path imported (absent for an alias that names no file). */
  file?: string;
}

/** No pi offered the summarizers. The message is what AAM tells the user; `reasons` is per step. */
export class SummarizersUnavailable extends Error {
  constructor(readonly reasons: readonly string[]) {
    super("pi's summarizer could not be loaded");
    this.name = 'SummarizersUnavailable';
  }
}

interface PiPackage {
  dir: string;
  version?: string;
  /** The real path of the package's import entry. */
  entry: string;
}

const within = (dir: string, file: string) => {
  const rel = relative(dir, file);
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
};

function readJson(file: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(readFileSync(file, 'utf8'));
    return value !== null && typeof value === 'object'
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** The `import` entry a package's `exports` (or `main`) names for `.`. */
function importEntry(manifest: Record<string, unknown>): string | undefined {
  let target: unknown = manifest.exports;
  if (target !== null && typeof target === 'object' && !Array.isArray(target)) {
    const map = target as Record<string, unknown>;
    target =
      '.' in map ? map['.'] : Object.keys(map).some((k) => k.startsWith('.')) ? undefined : map;
  }
  if (target !== null && typeof target === 'object' && !Array.isArray(target)) {
    const conditions = target as Record<string, unknown>;
    target = conditions.import ?? conditions.node ?? conditions.default;
  }
  if (typeof target === 'string') return target;
  if (manifest.exports !== undefined) return undefined;
  return typeof manifest.main === 'string' ? manifest.main : 'index.js';
}

/** The pi package rooted at `dir` (absolute, real), or why not. */
function piPackageAt(dir: string): PiPackage | string {
  const manifest = readJson(join(dir, 'package.json'));
  if (!manifest) return 'no package.json';
  if (typeof manifest.name !== 'string' || !PI_PACKAGE_NAMES.includes(manifest.name))
    return 'not the pi package';
  const target = importEntry(manifest);
  if (target === undefined) return 'no import entry';
  let entry: string;
  try {
    entry = realpathSync(resolve(dir, target));
  } catch {
    return 'its entry is missing';
  }
  if (!within(dir, entry)) return 'its entry is outside the package';
  const version = typeof manifest.version === 'string' ? manifest.version : undefined;
  return { dir, version, entry };
}

/** Step 2: the pi package that holds the process's entry point. */
function runningPi(entry: string | undefined): PiPackage | string {
  if (entry === undefined || !isAbsolute(entry)) return 'no absolute entry point';
  let dir: string;
  try {
    dir = dirname(realpathSync(entry));
  } catch {
    return 'the entry point is missing';
  }
  for (let i = 0; i < MAX_PARENTS; i++) {
    const manifest = readJson(join(dir, 'package.json'));
    // The nearest package.json with a name is the package boundary; nameless ones only mark a type.
    if (manifest && typeof manifest.name === 'string') return piPackageAt(dir);
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return 'the entry point is in no package';
}

/** Step 3: the release pi's managed install currently runs. */
function managedPi(root: string | undefined): PiPackage | string {
  if (root === undefined || root === '') return 'PI_MANAGED_INSTALL_ROOT is unset';
  if (!isAbsolute(root)) return 'PI_MANAGED_INSTALL_ROOT is not absolute';
  let version: string;
  try {
    // As the launcher reads it (`IFS= read -r`): the first line, which must end in a newline,
    // taken as is (a space or a CR then fails the charset below).
    const text = readFileSync(join(root, 'current-version'), 'utf8');
    const end = text.indexOf('\n');
    if (end < 0) return 'current-version has no complete line';
    version = text.slice(0, end);
  } catch {
    return 'no current-version';
  }
  if (!VERSION_RE.test(version) || version === '.' || version === '..')
    return 'current-version is invalid';
  let dir: string;
  try {
    dir = realpathSync(join(root, 'releases', version, 'node_modules', ...PI_PACKAGE.split('/')));
  } catch {
    return `release ${version} is missing`;
  }
  return piPackageAt(dir);
}

function summarizersOf(module: unknown): PiSummarizers | undefined {
  const m = module as Partial<PiSummarizers> | null | undefined;
  if (typeof m?.compact !== 'function' || typeof m.generateBranchSummary !== 'function')
    return undefined;
  return { compact: m.compact, generateBranchSummary: m.generateBranchSummary };
}

const defaultResolve = (specifier: string): string => import.meta.resolve(specifier);
const defaultImport = (specifier: string): Promise<unknown> => import(/* @vite-ignore */ specifier);

/** pi's summarizers from the pi that is running; throws `SummarizersUnavailable` if none has them. */
export async function loadPiSummarizers(locator: PiLocator = {}): Promise<LoadedSummarizers> {
  const entry = 'entry' in locator ? locator.entry : process.argv[1];
  const env = locator.env ?? process.env;
  const runtime = locator.runtime ?? process;
  const reasons: string[] = [];
  // Locate both packages first (reading package.json files only, running nothing).
  const fromEntry = entryIsData(runtime)
    ? 'the process runs inline code or is Electron, so its argv[1] is no program'
    : runningPi(entry);
  const fromManaged = managedPi(env.PI_MANAGED_INSTALL_ROOT);
  const trusted = [fromEntry, fromManaged].filter((p): p is PiPackage => typeof p !== 'string');

  // 1. The package name, where pi answers it.
  let resolved: string | undefined;
  try {
    resolved = (locator.resolve ?? defaultResolve)(PI_PACKAGE);
  } catch {
    resolved = undefined; // not on disk: only an alias or a virtual module can answer it
  }
  let specifierAllowed = true;
  /** The checked real path the name resolves to: imported itself, never the name again. */
  let checked: string | undefined;
  if (resolved !== undefined && resolved.startsWith('file:')) {
    let file: string | undefined;
    try {
      file = realpathSync(fileURLToPath(resolved));
    } catch {
      file = undefined;
    }
    const owner = file === undefined ? undefined : trusted.find((p) => within(p.dir, file));
    if (file === undefined || owner === undefined) {
      specifierAllowed = false;
      reasons.push('specifier: resolves outside the running pi');
    } else {
      checked = file;
    }
  }
  if (specifierAllowed) {
    try {
      const module: unknown =
        checked === undefined
          ? await (locator.importSpecifier ?? defaultImport)(PI_PACKAGE) // an alias or virtual module
          : await import(/* @vite-ignore */ pathToFileURL(checked).href);
      const s = summarizersOf(module);
      if (s) return { summarizers: s, source: 'specifier', ...(checked ? { file: checked } : {}) };
      reasons.push('specifier: no summarizers');
    } catch {
      reasons.push('specifier: does not load');
    }
  }

  // 2. and 3. The running pi, then the managed install's current release.
  const tried = new Set<string>();
  for (const [source, found] of [
    ['entry', fromEntry],
    ['managed', fromManaged],
  ] as const) {
    if (typeof found === 'string') {
      reasons.push(`${source}: ${found}`);
      continue;
    }
    if (tried.has(found.entry)) continue;
    tried.add(found.entry);
    try {
      const s = summarizersOf(await import(/* @vite-ignore */ pathToFileURL(found.entry).href));
      if (s)
        return {
          summarizers: s,
          source,
          dir: found.dir,
          version: found.version,
          file: found.entry,
        };
      reasons.push(`${source}: no summarizers`);
    } catch {
      reasons.push(`${source}: does not load`);
    }
  }
  throw new SummarizersUnavailable(reasons);
}
