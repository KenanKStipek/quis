// Node-only helpers for @archangelmichael/aam: load the bundled wasm engine and the user's config file.
// Not part of the core entry point (the core must run in browsers and workers).

import { lstat, readFile } from 'node:fs/promises';
import { userInfo } from 'node:os';
import { join } from 'node:path';
import { LineCounter, isMap, isPair, isScalar, parseDocument, type Document } from 'yaml';

import { Aam } from './aam.js';
import {
  ConfigError,
  resolveConfig,
  type AamConfig,
  type ConfigFlags,
  type ConfigPath,
  type Locate,
} from './config.js';
import { WasmEngine, type Engine } from './engine.js';
import { Hybrid } from './hosted.js';
import { HttpHostedGate } from './hosted-http.js';
import { noteEngineBuild } from './memory-node.js';
import { TermsSyncer } from './sync.js';

export {
  BATCH_BYTES,
  BATCH_ITEMS,
  HostedFailure,
  HttpHostedGate,
  batches,
  classifyResponse,
  classifyStatus,
  errorBodyCode,
  errorForCode,
  MAX_ERROR_BODY_BYTES,
  HostedSlots,
  itemError,
  parseJudgingVersion,
  parsePolicies,
  parseResult,
  parseTerms,
  requestBody,
  type HttpHostedGateOptions,
  type JudgingVersionFetch,
  type PolicySummary,
  type TermsFetch,
} from './hosted-http.js';
export {
  CONVERSATION_MAX_BYTES,
  Conversation,
  DEFAULT_MAX_BYTES as DEFAULT_MEMORY_DIR_MAX_BYTES,
  ENGINE_FAMILY,
  JudgmentMemory,
  FALLBACK_KEY_FILE,
  KEY_FILE,
  KEYCHAIN_ENV,
  KEY_PROTOCOL,
  MemoryError,
  QUIS_KEY_TIMEOUT_MS,
  acquireKey,
  clearIntegration,
  clientBuild,
  defaultMemoryDir,
  engineBuildOf,
  expire,
  fileKey,
  findQuis,
  quisCandidates,
  safeQuis,
  memoryStatus,
  noteEngineBuild,
  speaksKeyProtocol,
  type ConversationStats,
  type KeyOptions,
  type KeyPlaceInfo,
  type MemoryErrorCode,
  type MemoryOptions,
  type MemorySettings,
  type Removal,
} from './memory-node.js';
export {
  MAX_TEAM_ANSWER_BYTES,
  TEAM_PROTOCOL,
  TEAM_TIMEOUT_MS,
  askTeam,
  isInTeamMaybe,
  readTeamAnswer,
  teamFolder,
  teamInForce,
  toldTeam,
  type TeamAnswer,
  type TeamLook,
  type TeamOptions,
  type TeamRulesHere,
  type TeamSay,
} from './team-node.js';
export {
  SYNC_INTERVAL_MS,
  SYNC_BACKOFF_MS,
  SYNC_RETRY_MS,
  TermsSyncer,
  syncProblem,
  type Synced,
  type TermsSyncerOptions,
} from './sync.js';

export {
  ACTIVITY_DIR_ENV,
  ACTIVITY_ENV,
  ActivityRecorder,
  activityDir,
  activityPlace,
  activityRecorder,
  activitySwitchedOff,
  brokenConfigTurnsOff,
  tidyActivity,
} from './activity-node.js';
export {
  Book,
  blockedWhyOf,
  cutKindOf,
  dayGoes,
  failingWhyOf,
  heldBackWhyOf,
  kindOf,
  notesOf,
  type ActivityTool,
  type CallKind,
  type Line,
  type Note,
  type StoppedWhy,
} from './activity.js';

/** URL of the wasm binary that ships in this package. */
export const wasmUrl = new URL('../wasm/aam_engine.wasm', import.meta.url);

/**
 * Instantiate the bundled gate-core engine. Its build (the wasm's SHA-256) is noted for judgment
 * memory's local records (`engineBuildOf`).
 */
export async function loadEngine(): Promise<WasmEngine> {
  const wasm = await readFile(wasmUrl);
  const engine = await WasmEngine.create(wasm);
  noteEngineBuild(engine, wasm);
  return engine;
}

/** The effective user's home directory from the user database, if it has one. */
function systemHome(): string | undefined {
  try {
    return userInfo().homedir || undefined;
  } catch {
    return undefined;
  }
}

const NO_HOME =
  'no home directory (HOME is empty or unset, and the user database has none for this user), so no default config file is read; set QUIS_CONFIG or XDG_CONFIG_HOME';
let noHomeSaid = false;

/**
 * `$XDG_CONFIG_HOME/quis/config.yaml`, else `~/.config/quis/config.yaml`, as in every port
 * (conformance/aam/config_env.json path_cases): an empty variable is unset, and a relative
 * `XDG_CONFIG_HOME` is used as written (relative to the working directory), never skipped. `~` is
 * `env.HOME`, else (empty or unset) the user's home in the user database — never the process
 * `HOME` — so a missing HOME never silently drops the user's custom terms. `undefined`: there is
 * no default location.
 */
export function defaultConfigPath(env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (env.XDG_CONFIG_HOME) return join(env.XDG_CONFIG_HOME, 'quis', 'config.yaml');
  const home = env.HOME || systemHome();
  return home === undefined ? undefined : join(home, '.config', 'quis', 'config.yaml');
}

export interface LoadConfigOptions {
  /** Defaults to `QUIS_CONFIG` or the XDG path. A missing file at the *default* path is fine. */
  path?: string;
  env?: NodeJS.ProcessEnv;
  flags?: ConfigFlags;
}

/** Line numbers for config paths in a parsed YAML document. */
function locator(doc: Document, lines: LineCounter): Locate {
  const lineAt = (offset: number | undefined) =>
    offset === undefined ? undefined : lines.linePos(offset).line;
  return (path: ConfigPath, key = false) => {
    if (!key) {
      // A missing field is reported at its nearest ancestor that exists.
      for (let n = path.length; n >= 1; n--) {
        const node = doc.getIn(path.slice(0, n) as unknown[], true) as
          { range?: [number, number, number] } | undefined;
        if (node?.range) return lineAt(node.range[0]);
      }
      return undefined;
    }
    const parent =
      path.length === 1 ? doc.contents : doc.getIn(path.slice(0, -1) as unknown[], true);
    if (!isMap(parent)) return undefined;
    const name = path[path.length - 1];
    const pair = parent.items.find((it) => isPair(it) && isScalar(it.key) && it.key.value === name);
    return lineAt((pair?.key as { range?: [number, number, number] } | undefined)?.range?.[0]);
  };
}

/** A YAML 1.2 core integer as written (decimal, `0o` octal, `0x` hex). */
const YAML_INT = /^[-+]?[0-9]+$|^0o[0-7]+$|^0x[0-9a-fA-F]+$/;

/**
 * The file as JavaScript values, but the integer keys (`remote.timeout_ms`,
 * `judgment_memory.ttl_days`, `judgment_memory.max_bytes`) written as a YAML float (`5000.0`,
 * `1e3`) passed on as their source text: JavaScript has one number type, and these keys take a
 * YAML integer only, as in every port.
 */
function withYamlFloats(doc: Document): unknown {
  const file = doc.toJS() as unknown;
  for (const [section, key] of [
    ['remote', 'timeout_ms'],
    ['judgment_memory', 'ttl_days'],
    ['judgment_memory', 'max_bytes'],
  ]) {
    const node = doc.getIn([section, key], true);
    if (isScalar(node) && typeof node.value === 'number' && !YAML_INT.test(node.source ?? '')) {
      (file as Record<string, Record<string, unknown>>)[section][key] = String(node.source);
    }
  }
  return file;
}

/**
 * Read the config file (never writes it), then apply `QUIS_*` env and flags. Every failure is a
 * `ConfigError` listing every problem by field, rule and line — never a value, a key the user
 * wrote, the file's path or the YAML parser's message (it quotes the file).
 */
export async function loadConfig(options: LoadConfigOptions = {}): Promise<AamConfig> {
  const env = options.env ?? process.env;
  // An empty QUIS_CONFIG is unset, as every QUIS_* variable is.
  const explicit = options.path ?? (env.QUIS_CONFIG || undefined);
  const path = explicit ?? defaultConfigPath(env);
  if (path === undefined && !noHomeSaid) {
    noHomeSaid = true;
    process.emitWarning(NO_HOME);
  }
  let text: string | undefined;
  try {
    if (path !== undefined) text = await readFile(path, 'utf8');
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT')
      throw new ConfigError([`config file cannot be read (${code ?? 'error'})`]);
    // A symbolic link to nothing (a dotfiles link whose target is not mounted) is a problem, as in
    // every port: falling back to defaults would drop the user's custom terms.
    const entry = path === undefined ? false : await lstat(path).then(Boolean, () => false);
    if (entry) throw new ConfigError(['the config file is a symlink to nothing']);
    if (explicit !== undefined) throw new ConfigError(['config file not found']);
  }
  if (text === undefined) return resolveConfig({ env, flags: options.flags });
  const lines = new LineCounter();
  const doc = parseDocument(text, { lineCounter: lines, uniqueKeys: true });
  if (doc.errors.length > 0) {
    const line = doc.errors[0].linePos?.[0]?.line;
    const problems = [
      `config file is not valid YAML${line === undefined ? '' : ` (line ${line})`}`,
    ];
    try {
      resolveConfig({ env }); // still list the environment's problems
    } catch (e) {
      if (e instanceof ConfigError) problems.push(...e.problems);
    }
    throw new ConfigError(problems);
  }
  const config = resolveConfig({
    file: withYamlFloats(doc),
    locate: locator(doc, lines),
    env,
    flags: options.flags,
  });
  // Named term sets apply only in quis with a circuit: said once, in counts.
  for (const warning of config.warnings) process.emitWarning(warning);
  return config;
}

/**
 * The problem when `remote.url` is set but no key is found. Names the variable (the user's
 * setting), never a value.
 */
export function missingKeyProblem(config: AamConfig): string {
  return `remote.url is set, but there is no API key for it: set ${config.remote.apiKeyEnv} (the variable remote.api_key_env names)`;
}

export interface AttachHybridOptions {
  /** Where the key is read: the variable `remote.api_key_env` names. Default `process.env`. */
  env?: NodeJS.ProcessEnv;
  /** Defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /** Keep the account's terms synced after the first sync (default true; `hybrid.close()` stops it). */
  keepSynced?: boolean;
  /** Where sync warnings go (setting names and kinds only). Default `process.emitWarning`. */
  warn?: (message: string) => void;
}

/**
 * Hybrid mode for `config` (docs/aam-plugin.md §1), as quis's `hybrid::attach`: nothing without
 * `remote.url`; else the hosted gate with the key from the variable `remote.api_key_env` names,
 * and — with `remote.sync` — the account's terms synced once before anything is judged, then kept
 * synced. `problems`: configuration problems (no key; a sync the user must fix, under
 * `fail_mode: closed`) — the caller refuses to start (an `Aam` with `configProblems`).
 */
export async function attachHybrid(
  config: AamConfig,
  options: AttachHybridOptions = {},
): Promise<{ hybrid: Hybrid | undefined; problems: string[] }> {
  const url = config.remote.url;
  if (url === null) return { hybrid: undefined, problems: [] };
  const key = (options.env ?? process.env)[config.remote.apiKeyEnv]?.trim();
  if (!key) return { hybrid: undefined, problems: [missingKeyProblem(config)] };
  const gate = new HttpHostedGate({
    url,
    apiKey: key,
    timeoutMs: config.remote.timeoutMs,
    fetch: options.fetch,
  });
  const hybrid = new Hybrid({ gate, sync: config.remote.sync });
  if (!config.remote.sync) return { hybrid, problems: [] };
  const syncer = new TermsSyncer({
    client: gate,
    hybrid,
    failMode: config.failMode,
    warn: options.warn ?? ((message) => process.emitWarning(message)),
  });
  const problem = await syncer.firstSync();
  if (problem !== undefined) return { hybrid: undefined, problems: [problem] };
  if (options.keepSynced !== false) {
    syncer.start();
    hybrid.onClose(() => syncer.stop());
  }
  return { hybrid, problems: [] };
}

export interface LoadAamOptions extends LoadConfigOptions {
  /** Defaults to the bundled wasm engine. */
  engine?: Engine;
  /** The integration's segment limit (§6), default `DEFAULT_MAX_SEGMENT_BYTES`. */
  maxSegmentBytes?: number;
  /** Hybrid mode's transport and sync (`remote.url`); the key comes from `env`. */
  hybrid?: Omit<AttachHybridOptions, 'env'>;
}

/**
 * An `Aam` from the bundled engine and the user's configuration — in hybrid mode when
 * `remote.url` is set (`attachHybrid`). An invalid configuration does not throw and never falls
 * back to defaults: the returned `Aam` fails closed — it judges nothing and blocks every send
 * with a notice listing `configProblems` — until it is fixed. A hybrid mode that cannot start
 * (no key; a sync the key may not make, under `fail_mode: closed`) is an invalid configuration.
 */
export async function loadAam(options: LoadAamOptions = {}): Promise<Aam> {
  const engine = options.engine ?? (await loadEngine());
  try {
    const config = await loadConfig(options);
    const { hybrid, problems } = await attachHybrid(config, {
      ...options.hybrid,
      env: options.env ?? process.env,
    });
    return new Aam({
      engine,
      config,
      configProblems: problems,
      hybrid,
      maxSegmentBytes: options.maxSegmentBytes,
    });
  } catch (e) {
    const problems =
      e instanceof ConfigError ? e.problems : ['the configuration could not be loaded'];
    return new Aam({
      engine,
      config: resolveConfig(),
      configProblems: problems,
      maxSegmentBytes: options.maxSegmentBytes,
    });
  }
}
