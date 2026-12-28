// Configuration (docs/aam-plugin.md §7) — one schema for every implementation.
// File `$XDG_CONFIG_HOME/quis/config.yaml`, else `~/.config/quis/config.yaml`, or `QUIS_CONFIG` (shared with the
// `quis` binary); precedence flags > env (`QUIS_*`) > file > defaults.
// This module is pure (no file or process access): `@archangelmichael/aam/node` reads the file and env.
//
// Problems name fields, rules and line numbers only (§6) — never values, and never a key the user
// wrote (a misplaced custom term would be a key). Every problem is collected, not just the first.

import type { CustomTerm } from './engine.js';

export type FailMode = 'closed' | 'open';

/** Whether a category's placeholders are restored into tool-call arguments (§4.5), or only into prose. */
export type ToolCallRestore = 'all' | 'prose_only';

/** Which tool definitions are judged (§5): MCP ones only (default), all, or none. */
export type JudgeTools = 'mcp' | 'all' | 'none';

/**
 * `egress_guard` (§7): before a real SECRET goes into a tool call that may send it off this computer, the
 * person is asked (`ask`), nobody is and the call isn't run (`deny`), or nothing is held up (`off`).
 */
export type EgressGuard = 'ask' | 'deny' | 'off';

export interface AamConfig {
  policies: { user: string; document: string };
  judgeSystem: boolean;
  judgeTools: JudgeTools;
  failMode: FailMode;
  customTerms: CustomTerm[];
  /**
   * `names`: personal names (`sensitive.person`, PERSON placeholders), an experimental opt-in, off by
   * default. On, both policies run with gate-core's `signals.names: on`, as measured.
   */
  names: boolean;
  /**
   * `restore.taint` (§4.5): after an injection signal in a judged document, SECRET placeholders are
   * no longer restored into tool-call arguments for the rest of the session. Default on.
   */
  restore: {
    taint: boolean;
    /** `restore.tool_calls`: the tool-call restore mode of every category without an override. */
    toolCalls: ToolCallRestore;
    /** `restore.categories`: per-category overrides of `toolCalls` (file only). */
    categories: Record<string, ToolCallRestore>;
  };
  /**
   * The hosted gate (hybrid mode, docs/aam-plugin.md §1): with `url` set, AAM judges locally,
   * then sends the locally cleaned text to the hosted gate (`@archangelmichael/aam/node` attaches it).
   * `apiKeyEnv` names the variable holding the key; `timeoutMs` bounds each call (100–60000);
   * `sync` syncs the account's custom terms.
   */
  remote: { url: string | null; apiKeyEnv: string; timeoutMs: number; sync: boolean };
  /**
   * The named `custom_terms` sets (every one but `default`), parsed and checked so a shared config
   * works everywhere, never applied here: they apply only in quis, where a circuit names them.
   */
  namedTermSets: { name: string; terms: CustomTerm[] }[];
  /** What the configuration leaves unapplied here, in counts (never a term). */
  warnings: string[];
  /**
   * `judgment_memory` (`docs/aam-plugin.md` §6): what was judged is remembered across
   * restarts as keyed fingerprints, never text. `enabled: null` (unset) lets each integration
   * decide; `dir` is an absolute path (`QUIS_JUDGMENT_MEMORY_DIR` wins); `ttlDays` 1–365 (30);
   * `maxBytes` 1 MiB–16 GiB (256 MiB). Parsed and checked here as in quis, before this package's
   * store exists.
   */
  judgmentMemory: {
    enabled: boolean | null;
    dir: string | null;
    ttlDays: number;
    maxBytes: number;
  };
  /**
   * `activity.local`: whether AAM counts its own work on this machine (counts and types only, for
   * `quis activity` and the desktop app; `@archangelmichael/aam/node`'s recorder). On by default;
   * only an integration that records reads it.
   */
  activity: { local: boolean };
  /** `egress_guard` (`EgressGuard`). Only aam-pi acts on it here: this package reads and checks it. */
  egressGuard: EgressGuard;
}

export interface ConfigFlags {
  policyUser?: string;
  policyDocument?: string;
  judgeSystem?: boolean;
  judgeTools?: JudgeTools;
  failMode?: FailMode;
  customTerms?: CustomTerm[];
  namedTermSets?: { name: string; terms: CustomTerm[] }[];
  names?: boolean;
  restoreTaint?: boolean;
  restoreToolCalls?: ToolCallRestore;
  restoreCategories?: Record<string, ToolCallRestore>;
  remoteUrl?: string | null;
  remoteApiKeyEnv?: string;
  remoteTimeoutMs?: number;
  remoteSync?: boolean;
  memoryEnabled?: boolean;
  memoryDir?: string;
  memoryTtlDays?: number;
  memoryMaxBytes?: number;
  activityLocal?: boolean;
  egressGuard?: EgressGuard;
}

/** `judgment_memory.ttl_days`: days a conversation's memory is kept unused, by default and at most. */
export const MEMORY_TTL_DAYS_RANGE: readonly [number, number] = [1, 365];
/** `judgment_memory.max_bytes`: the store's cap on disk, 1 MiB to 16 GiB. */
export const MEMORY_MAX_BYTES_RANGE: readonly [number, number] = [1 << 20, 16 * 2 ** 30];
export const DEFAULT_MEMORY_TTL_DAYS = 30;
export const DEFAULT_MEMORY_MAX_BYTES = 256 * 2 ** 20;

/** `remote.timeout_ms`: how long one call to the hosted gate may take, by default and at most. */
export const DEFAULT_REMOTE_TIMEOUT_MS = 5_000;
export const REMOTE_TIMEOUT_MS_RANGE: readonly [number, number] = [100, 60_000];

/**
 * The built-in policies hybrid mode can judge with: they obfuscate sensitive data locally, before
 * the output goes on to the hosted gate.
 */
export const HYBRID_POLICIES: readonly string[] = ['aam.user', 'aam.document'];

export const DEFAULT_CONFIG: Readonly<AamConfig> = Object.freeze({
  policies: Object.freeze({ user: 'aam.user', document: 'aam.document' }),
  judgeSystem: false,
  judgeTools: 'mcp',
  failMode: 'closed',
  customTerms: Object.freeze([]) as unknown as CustomTerm[],
  namedTermSets: Object.freeze([]) as unknown as { name: string; terms: CustomTerm[] }[],
  warnings: Object.freeze([]) as unknown as string[],
  names: false,
  restore: Object.freeze({
    taint: true,
    toolCalls: 'all',
    categories: Object.freeze({}) as Record<string, ToolCallRestore>,
  }),
  remote: Object.freeze({
    url: null,
    apiKeyEnv: 'QUIS_API_KEY',
    timeoutMs: DEFAULT_REMOTE_TIMEOUT_MS,
    sync: true,
  }),
  judgmentMemory: Object.freeze({
    enabled: null,
    dir: null,
    ttlDays: DEFAULT_MEMORY_TTL_DAYS,
    maxBytes: DEFAULT_MEMORY_MAX_BYTES,
  }),
  activity: Object.freeze({ local: true }),
  egressGuard: 'ask',
});

export class ConfigError extends Error {
  constructor(readonly problems: string[]) {
    super(`invalid AAM configuration: ${problems.join('; ')}`);
    this.name = 'ConfigError';
  }
}

const CATEGORY_RE = /^[A-Z][A-Z0-9_]*$/;
/** A named `custom_terms` set: `[a-z0-9][a-z0-9._-]`, at most 64 bytes. */
const SET_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** The most named `custom_terms` sets (`default` included). */
export const MAX_TERM_SETS = 32;
/** gate-core's term limits, which a named set keeps. */
const MAX_SET_TERMS = 1000;
const MAX_SET_TERM_BYTES = 256;

/**
 * gate-core's `MAX_NORMALIZED_TERM_BYTES`: the most bytes a custom term may take once
 * NFKC-normalised, the form the engine matches, in every port and on the hosted gate
 * (conformance/aam/config_file.json `term_length_cases`).
 */
export const MAX_NORMALIZED_TERM_BYTES = 1024;
/** gate-core's `TERM_EXPANDS_PROBLEM`, after the term's place; never the value. */
export const TERM_EXPANDS_PROBLEM =
  'is over 1,024 bytes once NFKC-normalised (terms are matched in that form)';
const termUtf8 = new TextEncoder();
/** Whether a term is past `MAX_NORMALIZED_TERM_BYTES` once NFKC-normalised. */
export function termExpandsTooFar(value: string): boolean {
  return termUtf8.encode(value.normalize('NFKC')).length > MAX_NORMALIZED_TERM_BYTES;
}

/** What TypeScript and Python say of named sets (counts only): they run no circuits. */
export function termSetWarnings(sets: { terms: unknown[] }[]): string[] {
  if (sets.length === 0) return [];
  const terms = sets.reduce((n, s) => n + s.terms.length, 0);
  const [noun, verb] =
    sets.length === 1 ? ['named term set', 'applies'] : ['named term sets', 'apply'];
  return [
    `custom_terms: ${sets.length} ${noun} (${terms} ${terms === 1 ? 'term' : 'terms'}) ${verb} only in quis with a circuit; ignored here`,
  ];
}
/** The config file's top-level keys this port reads (conformance `config_file.json` `top_level_keys.shared`). */
export const FILE_KEYS = [
  'policies',
  'judge_system',
  'judge_tools',
  'fail_mode',
  'custom_terms',
  'names',
  'restore',
  'remote',
  'judgment_memory',
  'claude_code',
  'activity',
  'egress_guard',
];

/** `claude_code.exclude_dirs` (§7): checked here so one file works everywhere; only quis applies it. */
export const MAX_EXCLUDE_DIRS = 64;
export const MAX_EXCLUDE_DIR_BYTES = 1024;
const EXCLUDE_DIR_RULE = `must be an absolute path (starting with /) of at most ${MAX_EXCLUDE_DIR_BYTES} bytes, with no control character`;

/** An exclusion's path components as every port reads them: `.` and empty ones dropped, `..` taken back. */
function excludeDirComponents(dir: string): string[] {
  const parts: string[] = [];
  for (const part of dir.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') parts.pop();
    else parts.push(part);
  }
  return parts;
}

/** quis's folders where its Claude Code plugin stands aside: their shape only, never applied here. */
function claudeCode(p: Problems, v: unknown): void {
  if (v === null) return;
  if (!isRecord(v)) {
    p.add(['claude_code'], 'must be a mapping');
    return;
  }
  p.keys(['claude_code'], v, ['exclude_dirs']);
  const dirs = v.exclude_dirs;
  if (dirs === undefined || dirs === null) return;
  if (!Array.isArray(dirs)) {
    p.add(['claude_code', 'exclude_dirs'], 'must be a list of absolute paths');
    return;
  }
  if (dirs.length > MAX_EXCLUDE_DIRS) {
    p.add(
      ['claude_code', 'exclude_dirs'],
      `holds ${dirs.length} folders; at most ${MAX_EXCLUDE_DIRS}`,
    );
    return;
  }
  dirs.forEach((dir: unknown, i) => {
    const ok =
      typeof dir === 'string' &&
      dir.startsWith('/') &&
      new TextEncoder().encode(dir).length <= MAX_EXCLUDE_DIR_BYTES &&
      !/[\u0000-\u001f\u007f-\u009f]/.test(dir);
    if (!ok) p.add(['claude_code', 'exclude_dirs', i], EXCLUDE_DIR_RULE);
    else if (excludeDirComponents(dir).length === 0)
      p.add(['claude_code', 'exclude_dirs', i], 'is the whole disk; name the folders to exclude');
  });
}

/** A path into the config file, e.g. `["custom_terms", 0, "category"]`. */
export type ConfigPath = ReadonlyArray<string | number>;

/**
 * Where a node sits in the source file (1-based line), for problem messages. `key: true` asks for
 * the line of the key itself (an unknown key) rather than its value.
 */
export type Locate = (path: ConfigPath, key?: boolean) => number | undefined;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function fieldName(path: ConfigPath): string {
  let out = '';
  for (const p of path) out += typeof p === 'number' ? `[${p}]` : out === '' ? p : `.${p}`;
  return out === '' ? 'config' : out;
}

class Problems {
  readonly list: string[] = [];
  constructor(private readonly locate?: Locate) {}

  /** `lineOf` locates the problem when it is not `path` itself (an unknown key under `path`). */
  add(path: ConfigPath, rule: string, lineOf?: { path: ConfigPath; key: boolean }): void {
    const line = this.locate?.(lineOf?.path ?? path, lineOf?.key ?? false);
    this.list.push(`${fieldName(path)} ${rule}${line === undefined ? '' : ` (line ${line})`}`);
  }

  /** Unknown keys: reported by position, never by name (it may be a custom term). */
  keys(path: ConfigPath, obj: Record<string, unknown>, allowed: string[]): void {
    const expected = allowed.join(', ');
    for (const key of Object.keys(obj)) {
      if (!allowed.includes(key))
        this.add(path, `has an unknown key (allowed: ${expected})`, {
          path: [...path, key],
          key: true,
        });
    }
  }
}

/** What `remote.url` must be (§7; conformance/aam/hybrid.json), word for word as in every port. */
const REMOTE_URL_RULE =
  'must be an https:// URL (http:// only to this machine) with a host and no user name, password, query or fragment';

const TIMEOUT_RULE = `must be a whole number of milliseconds from ${REMOTE_TIMEOUT_MS_RANGE[0]} to ${REMOTE_TIMEOUT_MS_RANGE[1]}`;

/** A whole number in `range` (a YAML integer: not a quoted string, a float or a null). */
const wholeIn = (v: unknown, range: readonly [number, number]): v is number =>
  typeof v === 'number' && Number.isInteger(v) && v >= range[0] && v <= range[1];

/** A judgment-memory directory: an absolute path (no `~`). */
const absolutePath = (v: string): boolean => v.startsWith('/') && !v.includes('\0');

const timeoutOk = (v: unknown): v is number =>
  typeof v === 'number' &&
  Number.isInteger(v) &&
  v >= REMOTE_TIMEOUT_MS_RANGE[0] &&
  v <= REMOTE_TIMEOUT_MS_RANGE[1];

/** 127.0.0.0/8 written as four decimal octets. */
const LOOPBACK_V4 = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/**
 * Whether `url` may be the hosted gate: `https://`, or `http://` to this machine (localhost,
 * 127.0.0.0/8, [::1]); a host and an optional port; no user name or password, query, fragment,
 * whitespace or control character. Exactly quis's `remote_url_ok`.
 */
export function remoteUrlOk(url: string): boolean {
  const lower = url.replace(/[A-Z]+/g, (c) => c.toLowerCase());
  let rest: string;
  let tls: boolean;
  if (lower.startsWith('https://')) [rest, tls] = [url.slice(8), true];
  else if (lower.startsWith('http://')) [rest, tls] = [url.slice(7), false];
  else return false;
  // Rust's char::is_whitespace and char::is_control (C0, DEL, C1).
  if (
    /[?#\t\n\v\f\r \u0000-\u001f\u007f-\u009f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/.test(
      url,
    )
  )
    return false;
  const authority = rest.split('/')[0];
  if (authority === '' || authority.includes('@')) return false;
  let host: string;
  let port: string | undefined;
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close === -1) return false;
    host = authority.slice(1, close);
    const after = authority.slice(close + 1);
    if (after !== '') {
      if (!after.startsWith(':')) return false;
      port = after.slice(1);
    }
  } else {
    const colon = authority.indexOf(':');
    [host, port] =
      colon === -1
        ? [authority, undefined]
        : [authority.slice(0, colon), authority.slice(colon + 1)];
  }
  const portOk =
    port === undefined || (/^[0-9]+$/.test(port) && Number(port) >= 1 && Number(port) < 65536);
  if (host === '' || !portOk) return false;
  const v4 = LOOPBACK_V4.exec(host);
  const loopback =
    host.replace(/[A-Z]+/g, (c) => c.toLowerCase()) === 'localhost' ||
    host === '::1' ||
    (v4 !== null && v4.slice(1).every((o) => Number(o) < 256));
  return tls || loopback;
}

/** A string key's problem: YAML 1.2 core read an unquoted null, boolean or number (the value is never quoted back). */
const stringProblem = (v: unknown): string =>
  v === null || typeof v === 'boolean' || typeof v === 'number'
    ? 'must be a string; YAML reads this unquoted value as a null, boolean or number, so put it in quotes'
    : 'must be a non-empty string';

function str(p: Problems, path: ConfigPath, v: unknown): string | undefined {
  if (typeof v === 'string' && v !== '') return v;
  p.add(path, stringProblem(v));
  return undefined;
}

function bool(p: Problems, path: ConfigPath, v: unknown): boolean | undefined {
  if (typeof v === 'boolean') return v;
  p.add(path, 'must be true or false');
  return undefined;
}

function oneOf<T extends string>(
  p: Problems,
  path: ConfigPath,
  v: unknown,
  allowed: readonly T[],
): T | undefined {
  if (typeof v === 'string' && (allowed as readonly string[]).includes(v)) return v as T;
  p.add(path, `must be one of ${allowed.join(', ')}`);
  return undefined;
}

function terms(p: Problems, path: ConfigPath, v: unknown): CustomTerm[] | undefined {
  if (!Array.isArray(v)) {
    p.add(path, 'must be a list');
    return undefined;
  }
  const out: CustomTerm[] = [];
  v.forEach((item, i) => {
    const at = [...path, i];
    if (!isRecord(item)) return void p.add(at, 'must be a mapping with value and category');
    p.keys(at, item, ['value', 'category']);
    const { value, category } = item;
    const valueOk = typeof value === 'string' && value !== '';
    const categoryOk = typeof category === 'string' && CATEGORY_RE.test(category);
    if (!valueOk) p.add([...at, 'value'], stringProblem(value));
    // Never trimmed silently: the engine matches the term exactly.
    const padded = valueOk && value.replace(/^[ \t]+|[ \t]+$/g, '') !== value;
    if (padded)
      p.add([...at, 'value'], 'has surrounding whitespace; remove it (terms are matched exactly)');
    if (!categoryOk) p.add([...at, 'category'], `must match ${CATEGORY_RE.source}`);
    // gate-core's limit, in every form: a longer category's names could not be told from a planted
    // word, which the session ignores past it (categories are ASCII: characters are bytes).
    const categoryLong = categoryOk && category.length > MAX_SET_TERM_BYTES;
    if (categoryLong) p.add([...at, 'category'], `is over ${MAX_SET_TERM_BYTES} bytes`);
    // gate-core's cap, in every port and on the hosted gate: the engine compiles the normalised
    // form, which a few compatibility characters make far longer.
    const expands = valueOk && !padded && termExpandsTooFar(value);
    if (expands) p.add([...at, 'value'], TERM_EXPANDS_PROBLEM);
    if (valueOk && !padded && !expands && categoryOk && !categoryLong)
      out.push({ value: value, category: category });
  });
  return out;
}

const TOOL_CALL_MODES = ['all', 'prose_only'] as const;
const EGRESS_GUARDS = ['ask', 'deny', 'off'] as const;

/** `restore.categories`: entries are named by position — category keys are the user's words. */
function categories(
  p: Problems,
  path: ConfigPath,
  v: unknown,
): Record<string, ToolCallRestore> | undefined {
  if (!isRecord(v)) {
    p.add(path, 'must be a mapping');
    return undefined;
  }
  const out: Record<string, ToolCallRestore> = {};
  Object.entries(v).forEach(([category, mode], i) => {
    const keyOk = CATEGORY_RE.test(category);
    if (!keyOk)
      p.add(path, `key #${i + 1} must match [A-Z][A-Z0-9_]* (e.g. SECRET)`, {
        path: [...path, category],
        key: true,
      });
    if (typeof mode !== 'string' || !(TOOL_CALL_MODES as readonly string[]).includes(mode)) {
      p.add(path, `entry #${i + 1} must be one of ${TOOL_CALL_MODES.join(', ')}`, {
        path: [...path, category],
        key: false,
      });
    } else if (keyOk) out[category] = mode as ToolCallRestore;
  });
  return out;
}

function fileFlags(file: unknown, p: Problems): ConfigFlags {
  const out: ConfigFlags = {};
  if (file === undefined || file === null) return out;
  if (!isRecord(file)) {
    p.add([], 'must be a mapping');
    return out;
  }
  p.keys([], file, FILE_KEYS);
  if (file.policies !== undefined) {
    if (!isRecord(file.policies)) p.add(['policies'], 'must be a mapping');
    else {
      p.keys(['policies'], file.policies, ['user', 'document']);
      if (file.policies.user !== undefined)
        out.policyUser = str(p, ['policies', 'user'], file.policies.user);
      if (file.policies.document !== undefined)
        out.policyDocument = str(p, ['policies', 'document'], file.policies.document);
    }
  }
  if (file.judge_system !== undefined)
    out.judgeSystem = bool(p, ['judge_system'], file.judge_system);
  if (file.judge_tools !== undefined)
    out.judgeTools = oneOf(p, ['judge_tools'], file.judge_tools, ['mcp', 'all', 'none'] as const);
  if (file.fail_mode !== undefined)
    out.failMode = oneOf(p, ['fail_mode'], file.fail_mode, ['closed', 'open'] as const);
  if (file.egress_guard !== undefined)
    out.egressGuard = oneOf(p, ['egress_guard'], file.egress_guard, EGRESS_GUARDS);
  if (file.custom_terms !== undefined) {
    // A list is the set `default`; a mapping names sets, `default` among them (docs/aam-plugin.md §7).
    if (Array.isArray(file.custom_terms))
      out.customTerms = terms(p, ['custom_terms'], file.custom_terms);
    else if (isRecord(file.custom_terms)) {
      const sets = Object.entries(file.custom_terms);
      if (sets.length > MAX_TERM_SETS)
        p.add(['custom_terms'], `holds ${sets.length} sets; at most ${MAX_TERM_SETS}`);
      out.customTerms = [];
      out.namedTermSets = [];
      sets.forEach(([name, list], i) => {
        // A name is printed only once it passes: it is the user's word.
        if (!SET_NAME_RE.test(name))
          return void p.add(
            ['custom_terms'],
            `set #${i + 1}: a name is [a-z0-9][a-z0-9._-], at most 64 bytes`,
            {
              path: ['custom_terms', name],
              key: true,
            },
          );
        const parsed = terms(p, ['custom_terms', name], list);
        // A named set keeps gate-core's limits (MAX_CUSTOM_TERMS, MAX_CUSTOM_TERM_BYTES), as in quis.
        if (name !== 'default' && Array.isArray(list) && list.length > MAX_SET_TERMS)
          p.add(['custom_terms', name], `holds ${list.length} terms; at most ${MAX_SET_TERMS}`);
        if (name !== 'default')
          parsed?.forEach((t, j) => {
            if (new TextEncoder().encode(t.value).length > MAX_SET_TERM_BYTES)
              p.add(['custom_terms', name, j, 'value'], `is over ${MAX_SET_TERM_BYTES} bytes`);
          });
        if (name === 'default') out.customTerms = parsed ?? [];
        else out.namedTermSets?.push({ name, terms: parsed ?? [] });
      });
    } else
      p.add(['custom_terms'], 'must be a list of { value, category }, or a mapping of named lists');
  }
  if (file.names !== undefined) out.names = bool(p, ['names'], file.names);
  if (file.restore !== undefined) {
    if (!isRecord(file.restore)) p.add(['restore'], 'must be a mapping');
    else {
      p.keys(['restore'], file.restore, ['tool_calls', 'categories', 'taint']);
      if (file.restore.tool_calls !== undefined)
        out.restoreToolCalls = oneOf(
          p,
          ['restore', 'tool_calls'],
          file.restore.tool_calls,
          TOOL_CALL_MODES,
        );
      if (file.restore.categories !== undefined)
        out.restoreCategories = categories(p, ['restore', 'categories'], file.restore.categories);
      if (file.restore.taint !== undefined)
        out.restoreTaint = bool(p, ['restore', 'taint'], file.restore.taint);
    }
  }
  if (file.remote !== undefined) {
    if (!isRecord(file.remote)) p.add(['remote'], 'must be a mapping');
    else {
      p.keys(['remote'], file.remote, ['url', 'api_key_env', 'timeout_ms', 'sync']);
      if (file.remote.url !== undefined && file.remote.url !== null) {
        out.remoteUrl = str(p, ['remote', 'url'], file.remote.url);
        if (out.remoteUrl !== undefined && !remoteUrlOk(out.remoteUrl))
          p.add(['remote', 'url'], REMOTE_URL_RULE);
      }
      if (file.remote.api_key_env !== undefined)
        out.remoteApiKeyEnv = str(p, ['remote', 'api_key_env'], file.remote.api_key_env);
      if (file.remote.timeout_ms !== undefined) {
        // A YAML integer: not a quoted string, a float or a null (`@archangelmichael/aam/node` passes a
        // float written as 5000.0 or 1e3 on as its source text).
        if (timeoutOk(file.remote.timeout_ms)) out.remoteTimeoutMs = file.remote.timeout_ms;
        else p.add(['remote', 'timeout_ms'], TIMEOUT_RULE);
      }
      if (file.remote.sync !== undefined)
        out.remoteSync = bool(p, ['remote', 'sync'], file.remote.sync);
    }
  }
  // An empty section is no section (as in quis and Python).
  if (file.judgment_memory !== undefined && file.judgment_memory !== null) {
    const m = file.judgment_memory;
    if (!isRecord(m)) p.add(['judgment_memory'], 'must be a mapping');
    else {
      p.keys(['judgment_memory'], m, ['enabled', 'dir', 'ttl_days', 'max_bytes']);
      if (m.enabled !== undefined)
        out.memoryEnabled = bool(p, ['judgment_memory', 'enabled'], m.enabled);
      if (m.dir !== undefined) {
        out.memoryDir = str(p, ['judgment_memory', 'dir'], m.dir);
        if (out.memoryDir !== undefined && !absolutePath(out.memoryDir)) {
          p.add(['judgment_memory', 'dir'], 'must be an absolute path');
          out.memoryDir = undefined;
        }
      }
      if (m.ttl_days !== undefined) {
        if (wholeIn(m.ttl_days, MEMORY_TTL_DAYS_RANGE)) out.memoryTtlDays = m.ttl_days;
        else
          p.add(
            ['judgment_memory', 'ttl_days'],
            `must be a whole number of days from ${MEMORY_TTL_DAYS_RANGE[0]} to ${MEMORY_TTL_DAYS_RANGE[1]}`,
          );
      }
      if (m.max_bytes !== undefined) {
        if (wholeIn(m.max_bytes, MEMORY_MAX_BYTES_RANGE)) out.memoryMaxBytes = m.max_bytes;
        else
          p.add(
            ['judgment_memory', 'max_bytes'],
            `must be a whole number of bytes from ${MEMORY_MAX_BYTES_RANGE[0]} to ${MEMORY_MAX_BYTES_RANGE[1]}`,
          );
      }
    }
  }
  if (file.claude_code !== undefined) claudeCode(p, file.claude_code);
  if (file.activity !== undefined && file.activity !== null) {
    if (!isRecord(file.activity)) p.add(['activity'], 'must be a mapping');
    else {
      p.keys(['activity'], file.activity, ['local']);
      if (file.activity.local !== undefined)
        out.activityLocal = bool(p, ['activity', 'local'], file.activity.local);
    }
  }
  return out;
}

/** Validate the parsed YAML/JSON file body (§7 schema, snake_case keys). */
export function parseFileConfig(file: unknown, locate?: Locate): ConfigFlags {
  const p = new Problems(locate);
  const out = fileFlags(file, p);
  if (p.list.length > 0) throw new ConfigError(p.list);
  return out;
}

// The environment layer, one schema in every implementation (conformance/aam/config_env.json): an
// empty variable is unset (the file or the default decides), and every problem names the variable,
// never its value. Booleans take QUIS_NAMES's rule: case-insensitive true/1/yes and false/0/no, no
// trimming. Enumerations are exact.
const ENV_TRUE = new Set(['true', '1', 'yes']);
const ENV_FALSE = new Set(['false', '0', 'no']);

function envFlags(env: Readonly<Record<string, string | undefined>>, p: Problems): ConfigFlags {
  const out: ConfigFlags = {};
  const get = (k: string) => (env[k] === undefined || env[k] === '' ? undefined : env[k]);
  out.policyUser = get('QUIS_POLICY_USER');
  out.policyDocument = get('QUIS_POLICY_DOCUMENT');
  out.remoteApiKeyEnv = get('QUIS_REMOTE_API_KEY_ENV');
  const flag = (name: string): boolean | undefined => {
    const v = get(name)?.toLowerCase();
    if (v === undefined) return undefined;
    if (ENV_TRUE.has(v)) return true;
    if (ENV_FALSE.has(v)) return false;
    p.add([name], 'must be true, false, 1, 0, yes or no');
    return undefined;
  };
  const choice = <T extends string>(name: string, allowed: readonly T[]): T | undefined => {
    const v = get(name);
    const known = (x: string): x is T => (allowed as readonly string[]).includes(x);
    if (v === undefined || known(v)) return v;
    p.add([name], `must be ${allowed.slice(0, -1).join(', ')} or ${allowed[allowed.length - 1]}`);
    return undefined;
  };
  out.judgeSystem = flag('QUIS_JUDGE_SYSTEM');
  out.names = flag('QUIS_NAMES');
  out.restoreTaint = flag('QUIS_RESTORE_TAINT');
  out.restoreToolCalls = choice('QUIS_RESTORE_TOOL_CALLS', TOOL_CALL_MODES);
  out.judgeTools = choice('QUIS_JUDGE_TOOLS', ['mcp', 'all', 'none'] as const);
  out.failMode = choice('QUIS_FAIL_MODE', ['closed', 'open'] as const);
  out.egressGuard = choice('QUIS_EGRESS_GUARD', EGRESS_GUARDS);
  out.memoryDir = get('QUIS_JUDGMENT_MEMORY_DIR');
  if (out.memoryDir !== undefined && !absolutePath(out.memoryDir)) {
    p.add(['QUIS_JUDGMENT_MEMORY_DIR'], 'must be an absolute path');
    out.memoryDir = undefined;
  }
  out.remoteUrl = get('QUIS_REMOTE_URL');
  if (out.remoteUrl !== undefined && !remoteUrlOk(out.remoteUrl))
    p.add(['QUIS_REMOTE_URL'], REMOTE_URL_RULE);
  // Never read: the environment reaches the processes quis starts (the tool `quis run` runs), so
  // terms there would be exposed to the very tool they are kept from.
  if (get('QUIS_CUSTOM_TERMS'))
    p.add(
      ['QUIS_CUSTOM_TERMS'],
      'is set, but custom terms belong in the config file (environment variables reach the processes quis starts)',
    );
  // The former names of QUIS_POLICY_*: an old setting is never silently ignored.
  for (const [old, now] of [
    ['QUIS_POLICIES_USER', 'QUIS_POLICY_USER'],
    ['QUIS_POLICIES_DOCUMENT', 'QUIS_POLICY_DOCUMENT'],
  ])
    if (get(old)) p.add([old], `is no longer read; use ${now}`);
  // Unset variables leave no key, so the layer can be spread over another.
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== undefined));
}

/** Read `QUIS_*` environment variables (§7). Custom terms are never read from the environment. */
export function parseEnvConfig(env: Readonly<Record<string, string | undefined>>): ConfigFlags {
  const p = new Problems();
  const out = envFlags(env, p);
  if (p.list.length > 0) throw new ConfigError(p.list);
  return out;
}

export interface ResolveInput {
  /** Parsed body of config.yaml (or undefined when there is no file). */
  file?: unknown;
  /** Line numbers for file problems (see `@archangelmichael/aam/node`). */
  locate?: Locate;
  env?: Readonly<Record<string, string | undefined>>;
  flags?: ConfigFlags;
}

/** Merge defaults < file < env < flags. Throws one `ConfigError` listing every problem in file and env. */
export function resolveConfig(input: ResolveInput = {}): AamConfig {
  const p = new Problems(input.locate);
  const file = fileFlags(input.file, p);
  const envProblems = new Problems(); // environment variables have no line
  const env = envFlags(input.env ?? {}, envProblems);
  const problems = [...p.list, ...envProblems.list];
  const flags = input.flags ?? {};
  if (typeof flags.remoteUrl === 'string' && !remoteUrlOk(flags.remoteUrl))
    problems.push(`remoteUrl ${REMOTE_URL_RULE}`);
  if (flags.remoteTimeoutMs !== undefined && !timeoutOk(flags.remoteTimeoutMs))
    problems.push(`remoteTimeoutMs ${TIMEOUT_RULE}`);
  const config: AamConfig = {
    policies: { ...DEFAULT_CONFIG.policies },
    judgeSystem: DEFAULT_CONFIG.judgeSystem,
    judgeTools: DEFAULT_CONFIG.judgeTools,
    failMode: DEFAULT_CONFIG.failMode,
    customTerms: [],
    namedTermSets: [],
    warnings: [],
    names: DEFAULT_CONFIG.names,
    restore: { ...DEFAULT_CONFIG.restore, categories: {} },
    remote: { ...DEFAULT_CONFIG.remote },
    judgmentMemory: { ...DEFAULT_CONFIG.judgmentMemory },
    activity: { ...DEFAULT_CONFIG.activity },
    egressGuard: DEFAULT_CONFIG.egressGuard,
  };
  for (const l of [file, env, flags]) {
    if (l.policyUser !== undefined) config.policies.user = l.policyUser;
    if (l.policyDocument !== undefined) config.policies.document = l.policyDocument;
    if (l.judgeSystem !== undefined) config.judgeSystem = l.judgeSystem;
    if (l.judgeTools !== undefined) config.judgeTools = l.judgeTools;
    if (l.failMode !== undefined) config.failMode = l.failMode;
    if (l.customTerms !== undefined) config.customTerms = l.customTerms.map((t) => ({ ...t }));
    if (l.namedTermSets !== undefined)
      config.namedTermSets = l.namedTermSets.map((s) => ({
        name: s.name,
        terms: s.terms.map((t) => ({ ...t })),
      }));
    if (l.names !== undefined) config.names = l.names;
    if (l.restoreTaint !== undefined) config.restore.taint = l.restoreTaint;
    if (l.restoreToolCalls !== undefined) config.restore.toolCalls = l.restoreToolCalls;
    if (l.restoreCategories !== undefined) config.restore.categories = { ...l.restoreCategories };
    if (l.remoteUrl !== undefined) config.remote.url = l.remoteUrl;
    if (l.remoteApiKeyEnv !== undefined) config.remote.apiKeyEnv = l.remoteApiKeyEnv;
    if (l.remoteTimeoutMs !== undefined) config.remote.timeoutMs = l.remoteTimeoutMs;
    if (l.remoteSync !== undefined) config.remote.sync = l.remoteSync;
    if (l.memoryEnabled !== undefined) config.judgmentMemory.enabled = l.memoryEnabled;
    if (l.memoryDir !== undefined) config.judgmentMemory.dir = l.memoryDir;
    if (l.memoryTtlDays !== undefined) config.judgmentMemory.ttlDays = l.memoryTtlDays;
    if (l.memoryMaxBytes !== undefined) config.judgmentMemory.maxBytes = l.memoryMaxBytes;
    if (l.activityLocal !== undefined) config.activity.local = l.activityLocal;
    if (l.egressGuard !== undefined) config.egressGuard = l.egressGuard;
  }
  if (config.remote.url !== null) {
    // Hybrid mode sends the local output on: a policy that only reports sensitive data would let
    // it leave the machine.
    for (const [setting, id] of [
      ['policies.user', config.policies.user],
      ['policies.document', config.policies.document],
    ]) {
      if (!HYBRID_POLICIES.includes(id))
        problems.push(
          `remote.url is set, but ${setting} is a policy that masks nothing, so private values would leave this computer: use aam.user or aam.document`,
        );
    }
  }
  if (problems.length > 0) throw new ConfigError(problems);
  config.warnings = termSetWarnings(config.namedTermSets);
  return config;
}
