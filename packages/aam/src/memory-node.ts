// Judgment memory for Node (docs/aam-plugin.md §6): the keys (HMAC-SHA-256 fingerprints, HKDF-SHA-256
// sealing key, ChaCha20-Poly1305 values, all node:crypto), one conversation's file, the directory, the
// expiry scan and the clearing. A port of aam-core's `memory` (mod.rs) and the key file of
// `memory::key`, so a store written here is one quis reads, counts, expires and clears
// (`quis memory status|clear`), in the same folder. Node only: exported from `@archangelmichael/aam/node`.
//
// RADIOACTIVE by design: nothing here holds text past the call that hashes it. A record is a keyed
// fingerprint and a sealed outcome (judgment-memory.ts); never text, a map or an original.

import { spawn } from 'node:child_process';
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
} from 'node:crypto';
import {
  constants,
  promises as fsp,
  readFileSync,
  readdirSync,
  realpathSync,
  statSync,
  type Dir,
} from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { userInfo } from 'node:os';
import { delimiter, dirname, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import type { LocalJudgment } from './hosted.js';
import {
  CONVERSATION_DOMAIN,
  HOSTED_DOMAIN,
  LOCAL_DOMAIN,
  MAX_VALUE,
  MERGE_RULES,
  RECORD_HEAD,
  SEAL_INFO,
  decodeOutcome,
  encodeOutcome,
  hostedOutcome,
  localJudgmentOf,
  localOutcome,
  mergedJudgment,
  rememberable,
  splitRecords,
  type ConversationMemory,
  type Framed,
  type HostedPart,
  type LocalContext,
  type LocalSettings,
  type MemoryKind,
  type MemoryOutcome,
} from './judgment-memory.js';

const utf8 = new TextEncoder();

/** The sealing key derived from the machine's key: HKDF-SHA-256, no salt, info "aam-jm/1 seal". */
export function sealKey(key: Uint8Array): Uint8Array {
  return new Uint8Array(hkdfSync('sha256', key, new Uint8Array(0), SEAL_INFO, 32));
}

const hex = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('hex');

function lengthPrefix(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

/** The machine's keys: the fingerprint key itself (HMAC), and the sealing key derived from it. */
export class MemoryKeys {
  readonly #fingerprint: Buffer;
  readonly #seal: Buffer;

  constructor(key: Uint8Array) {
    if (key.length !== 32) throw new Error('a judgment-memory key is 32 bytes');
    this.#fingerprint = Buffer.from(key);
    this.#seal = Buffer.from(sealKey(key));
  }

  /** HMAC-SHA-256 over `fields`, each length-prefixed (a 4-byte big-endian length). */
  fingerprint(fields: readonly Uint8Array[]): Uint8Array {
    const h = createHmac('sha256', this.#fingerprint);
    for (const f of fields) {
      h.update(lengthPrefix(f.length));
      h.update(f);
    }
    return new Uint8Array(h.digest());
  }

  /** A conversation's file name (without extension and integration). */
  conversationName(integration: string, conversation: string): string {
    return hex(
      this.fingerprint([
        utf8.encode(CONVERSATION_DOMAIN),
        utf8.encode(integration),
        utf8.encode(conversation),
      ]),
    );
  }

  /** `value` sealed for `fingerprint` under `nonce` (the tag appended). */
  seal(fingerprint: Uint8Array, nonce: Uint8Array, value: Uint8Array): Uint8Array {
    const c = createCipheriv('chacha20-poly1305', this.#seal, nonce, { authTagLength: 16 });
    c.setAAD(fingerprint, { plaintextLength: value.length });
    return new Uint8Array(Buffer.concat([c.update(value), c.final(), c.getAuthTag()]));
  }

  /** The value sealed for `fingerprint`, or null when it doesn't open (another key, fingerprint, byte). */
  open(fingerprint: Uint8Array, nonce: Uint8Array, sealed: Uint8Array): Uint8Array | null {
    if (sealed.length < 16 || nonce.length !== 12) return null;
    try {
      const d = createDecipheriv('chacha20-poly1305', this.#seal, nonce, { authTagLength: 16 });
      d.setAAD(fingerprint, { plaintextLength: sealed.length - 16 });
      d.setAuthTag(sealed.subarray(sealed.length - 16));
      return new Uint8Array(
        Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]),
      );
    } catch {
      return null;
    }
  }

  /** A whole record for `fingerprint`: framing, nonce and sealed value; null for a value too large. */
  record(fingerprint: Uint8Array, nonce: Uint8Array, value: Uint8Array): Uint8Array | null {
    if (value.length > MAX_VALUE || fingerprint.length !== 32 || nonce.length !== 12) return null;
    const sealed = this.seal(fingerprint, nonce, value);
    const out = new Uint8Array(2 + 32 + 12 + sealed.length);
    new DataView(out.buffer).setUint16(0, 32 + 12 + sealed.length);
    out.set(fingerprint, 2);
    out.set(nonce, 34);
    out.set(sealed, 46);
    return out;
  }

  /** Overwrite the key bytes this object holds (it can't be used afterwards). */
  wipe(): void {
    this.#fingerprint.fill(0);
    this.#seal.fill(0);
  }

  toJSON(): string {
    return 'MemoryKeys(..)';
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return 'MemoryKeys(..)';
  }
}

/** `HMAC(key, "aam-jm/1 local" | vector | policy id | policy version | text)`. */
export function localFingerprint(
  keys: MemoryKeys,
  vector: Uint8Array,
  policyId: string,
  policyVersion: string,
  text: string,
): Uint8Array {
  return keys.fingerprint([
    utf8.encode(LOCAL_DOMAIN),
    vector,
    utf8.encode(policyId),
    utf8.encode(policyVersion),
    utf8.encode(text),
  ]);
}

/**
 * `HMAC(key, "aam-jm/1 hosted" | judging version | merge rules | client build | policy id | target
 * model or "" | local placeholders (sorted, joined by ",") | cleaned)`, aam-core's hosted key.
 */
export function hostedFingerprint(
  keys: MemoryKeys,
  judgingVersion: string,
  mergeRules: string,
  clientBuild: string,
  policyId: string,
  targetModel: string | null,
  placeholders: readonly string[],
  cleaned: string,
): Uint8Array {
  const sorted = [...placeholders].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return keys.fingerprint([
    utf8.encode(HOSTED_DOMAIN),
    utf8.encode(judgingVersion),
    utf8.encode(mergeRules),
    utf8.encode(clientBuild),
    utf8.encode(policyId),
    utf8.encode(targetModel ?? ''),
    utf8.encode(sorted.join(',')),
    utf8.encode(cleaned),
  ]);
}

// ---- the store ------------------------------------------------------------------------------------

/** The default expiry: a conversation unused this long is deleted. */
export const DEFAULT_TTL_DAYS = 30;
/** The default cap on the whole directory. */
export const DEFAULT_MAX_BYTES = 256 * 1024 * 1024;
/** The cap on one conversation's file. */
export const CONVERSATION_MAX_BYTES = 16 * 1024 * 1024;
/** The most conversation files one expiry scan looks at, and the most leftovers besides. */
export const MAX_SCAN = 1_000;
/** The most directory entries one scan reads the names of. */
export const MAX_ENTRIES = 100_000;
/** How long an appender waits for its shared lock before it skips its append. */
export const APPEND_LOCK_WAIT_MS = 50;
/** How long compaction waits for its exclusive lock before it leaves it for later. */
export const COMPACT_LOCK_WAIT_MS = 200;
/** How often a start scans for expired conversations at most (the stamp's age). */
export const SCAN_INTERVAL_MS = 3_600_000;
/** Pending records past this many bytes are written at once rather than on the next tick. */
export const FLUSH_AT_BYTES = 1 << 20;
export const EXTENSION = 'jm';
/** The stamp: its age dates the last scan, its content is the scan's cursor. */
export const STAMP = '.expiry';
/** quis's own key file in the store's directory (quis reconciles it with the Keychain). */
export const KEY_FILE = 'key';
/**
 * pi's own key file, when no quis that speaks `KEY_PROTOCOL` is found: a name quis's
 * reconciliation never touches (it removes `key` whenever the Keychain holds the key), so a restart
 * keeps its memory. pi's records are read by pi only; quis expires and clears them by name, and
 * `quis memory clear` deletes this file with the rest.
 */
export const FALLBACK_KEY_FILE = 'pi.key';
/**
 * The first field of TypeScript's local vector: what the engine is, so TypeScript's local records
 * are its own (Rust's is "aam-core gate-core").
 */
export const ENGINE_FAMILY = 'aam-ts wasm gate-core';

/** Why the memory can't be used. Never carries a path or a key. */
export type MemoryErrorCode =
  'io' | 'dir-refused' | 'dir-not-private' | 'key-refused' | 'integration';

const MESSAGES: Readonly<Record<MemoryErrorCode, string>> = {
  io: "the judgment-memory directory can't be used",
  'dir-refused': 'the judgment-memory directory is not a private directory of this user’s',
  'dir-not-private':
    'the judgment-memory directory is readable by others; make it private (chmod 700) or choose another',
  'key-refused': 'the judgment-memory key file is not a private 32-byte file of this user’s',
  integration: 'not an integration name or a conversation id',
};

export class MemoryError extends Error {
  readonly code: MemoryErrorCode;
  constructor(code: MemoryErrorCode, errno?: string) {
    super(errno === undefined ? MESSAGES[code] : `${MESSAGES[code]} (${errno})`);
    this.code = code;
    this.name = 'MemoryError';
  }
}

const errnoOf = (e: unknown): string | undefined =>
  typeof (e as { code?: unknown })?.code === 'string' ? (e as { code: string }).code : undefined;

const euid = (): number => process.geteuid?.() ?? -1;

const O = constants;
/** macOS `open(2)`'s `flock(2)` locks, the lock quis's `flock` takes. */
const O_SHLOCK = 0x10;
const O_EXLOCK = 0x20;
const LOCKS = process.platform === 'darwin';

/** A file opened without following a symlink or waiting, if it is a regular file of this user's. */
async function openOwn(path: string): Promise<FileHandle | null> {
  let fh: FileHandle;
  try {
    fh = await fsp.open(path, O.O_RDONLY | O.O_NOFOLLOW | O.O_NONBLOCK);
  } catch (e) {
    const code = errnoOf(e);
    if (code === 'ENOENT' || code === 'ELOOP') return null;
    throw e;
  }
  const st = await fh.stat().catch(() => null);
  if (st === null || !st.isFile() || st.uid !== euid()) {
    await fh.close();
    return null;
  }
  return fh;
}

/**
 * `flags` opened at `path` without following a symlink and without waiting (a FIFO without a
 * reader is ENXIO), then refused unless it is a regular file of this user's.
 */
async function openRegular(path: string, flags: number, mode = 0o600): Promise<FileHandle> {
  const fh = await fsp.open(path, flags | O.O_NOFOLLOW | O.O_NONBLOCK, mode);
  const st = await fh.stat().catch(() => null);
  if (st === null || !st.isFile() || st.uid !== euid()) {
    await fh.close();
    throw new MemoryError('io', 'not a regular file of this user’s');
  }
  return fh;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * A `flock` on `path` (made 0600 if absent), shared or exclusive, waited for at most `waitMs`: the
 * handle to close, `undefined` where the platform has no open-time lock (no lock is taken), or null
 * when it was not had in time.
 */
async function takeLock(
  path: string,
  exclusive: boolean,
  waitMs: number,
): Promise<FileHandle | undefined | null> {
  if (!LOCKS) return undefined;
  const started = performance.now();
  for (;;) {
    try {
      return await openRegular(path, O.O_RDWR | O.O_CREAT | (exclusive ? O_EXLOCK : O_SHLOCK));
    } catch (e) {
      const code = errnoOf(e);
      if (code !== 'EAGAIN' && code !== 'EWOULDBLOCK') return null;
    }
    if (performance.now() - started >= waitMs) return null;
    await sleep(1);
  }
}

/** Whether `name` may name an integration: `[a-z0-9]`, `-` inside, at most 32 bytes. */
export function integrationOk(name: string): boolean {
  return /^[a-z0-9-]{1,32}$/.test(name) && !name.startsWith('-') && !name.endsWith('-');
}

/** The integration a conversation file belongs to, by its name (`<integration>-<64 hex>.jm`). */
export function integrationOf(fileName: string): string | null {
  if (!fileName.endsWith('.jm')) return null;
  const stem = fileName.slice(0, -3);
  const dash = stem.lastIndexOf('-');
  if (dash < 0) return null;
  const integration = stem.slice(0, dash);
  const h = stem.slice(dash + 1);
  return /^[0-9a-fA-F]{64}$/.test(h) && integrationOk(integration) ? integration : null;
}

/** The integration a file of the store belongs to: a conversation, its lock or a temporary file. */
function ownerOf(fileName: string): string | null {
  const at = fileName.indexOf('.jm');
  if (at < 0) return null;
  const base = fileName.slice(0, at + 3);
  const rest = fileName.slice(base.length);
  if (!(rest === '' || rest === '.lock' || rest.startsWith('.tmp-'))) return null;
  return integrationOf(base);
}

/** Make `dir` (0700) and its missing parents, or check the one there: private, this user's. */
async function privateDir(dir: string): Promise<void> {
  try {
    await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
  } catch (e) {
    throw new MemoryError('io', errnoOf(e));
  }
  const st = await fsp.lstat(dir).catch((e: unknown) => {
    throw new MemoryError('io', errnoOf(e));
  });
  if (!st.isDirectory() || st.uid !== euid()) throw new MemoryError('dir-refused');
  if ((st.mode & 0o077) !== 0) throw new MemoryError('dir-not-private');
}

/**
 * The key file: read when it is a regular file of 32 bytes the user owns, readable by no one else;
 * made (0600, linked into place only if there still is none, so a racing process's key wins) when
 * there is none. Anything else is refused.
 */
export async function fileKey(path: string): Promise<{ key: Uint8Array; made: boolean }> {
  for (let attempt = 0; attempt < 3; attempt++) {
    let fh: FileHandle;
    try {
      fh = await fsp.open(path, O.O_RDONLY | O.O_NOFOLLOW | O.O_NONBLOCK);
    } catch (e) {
      const code = errnoOf(e);
      if (code === 'ELOOP') throw new MemoryError('key-refused');
      if (code !== 'ENOENT') throw new MemoryError('io', code);
      const key = new Uint8Array(randomBytes(32));
      const tmp = `${path}.tmp-${process.pid}`;
      try {
        await fsp.rm(tmp, { force: true });
        const out = await fsp.open(tmp, O.O_WRONLY | O.O_CREAT | O.O_EXCL | O.O_NOFOLLOW, 0o600);
        try {
          await out.write(key);
          await out.sync();
        } finally {
          await out.close();
        }
        await fsp.link(tmp, path);
        return { key, made: true };
      } catch (e2) {
        if (errnoOf(e2) === 'EEXIST') continue;
        throw new MemoryError('io', errnoOf(e2));
      } finally {
        await fsp.rm(tmp, { force: true });
      }
    }
    try {
      const st = await fh.stat();
      if (!st.isFile() || st.size !== 32 || st.uid !== euid() || (st.mode & 0o077) !== 0)
        throw new MemoryError('key-refused');
      const key = new Uint8Array(32);
      const { bytesRead } = await fh.read(key, 0, 32, 0);
      if (bytesRead !== 32) throw new MemoryError('key-refused');
      return { key, made: false };
    } finally {
      await fh.close();
    }
  }
  throw new MemoryError('key-refused');
}

// ---- the key, from the local quis --------------------------------------------------------------

/**
 * The protocol of `quis memory integration-key`: the subcommand
 * prints `aam-jm-key/1 <keychain|file> <64 hex>` and nothing else on stdout. A quis whose bytes don't
 * hold this string predates the subcommand (and keychain-quiet, which it postdates) and is never run.
 */
export const KEY_PROTOCOL = 'aam-jm-key/1';
/** How long the local quis may take to answer (its own `security` runs have 3 s each). */
export const QUIS_KEY_TIMEOUT_MS = 5_000;

export interface KeyOptions {
  /**
   * The quis to ask for the key: a path; null never asks one (pi's key file serves); unset, the
   * first quis in its install places (`quisCandidates`), then in a safe `PATH` folder (`findQuis`)
   * — never under vitest (`VITEST` set), so no test runs a quis it didn't name.
   */
  quis?: string | null;
  /** The install places looked in before `PATH` (default `quisCandidates(env)`). */
  candidates?: readonly string[];
  /** The environment quis runs in (default `process.env`). */
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
}

/** Where the key came from: the local quis (from its Keychain or its key file), or the key file. */
export interface KeyPlaceInfo {
  place: 'keychain' | 'file';
  via: 'quis' | 'file';
  /** Why the key file serves without quis (counts and words only). */
  why?: string;
  /** pi's key file was made at this start (none was there: earlier records are judged once more). */
  made?: boolean;
}

/** The Claude Code plugin's id in its data folder (`quis@archangel-michael`, sanitised as Claude Code does). */
const PLUGIN_DATA_ID = 'quis-archangel-michael';

/**
 * Where quis is installed, in the order they are tried before `PATH`: `$QUIS_BIN`, `/opt/homebrew/bin` and
 * the usual prefixes, `~/.local/bin`, `~/.cargo/bin` (`cargo install`), and the Claude Code
 * plugin's data folder (`${CLAUDE_PLUGIN_DATA}/bin`, else `<Claude Code's config>/plugins/data/
 * quis-archangel-michael/bin`), where the plugin's installer puts it, off `PATH`. Absolute paths only.
 */
export function quisCandidates(env: NodeJS.ProcessEnv): string[] {
  const out: string[] = [];
  const add = (p: string | undefined) => {
    if (p !== undefined && p !== '' && isAbsolute(p)) out.push(p);
  };
  add(env.QUIS_BIN);
  add('/opt/homebrew/bin/quis');
  add('/usr/local/bin/quis');
  const home = env.HOME !== undefined && isAbsolute(env.HOME) ? env.HOME : undefined;
  if (home !== undefined) {
    add(join(home, '.local/bin/quis'));
    add(join(home, '.cargo/bin/quis'));
  }
  if (env.CLAUDE_PLUGIN_DATA !== undefined && isAbsolute(env.CLAUDE_PLUGIN_DATA))
    add(join(env.CLAUDE_PLUGIN_DATA, 'bin/quis'));
  const claude =
    env.CLAUDE_CONFIG_DIR !== undefined && isAbsolute(env.CLAUDE_CONFIG_DIR)
      ? env.CLAUDE_CONFIG_DIR
      : home !== undefined
        ? join(home, '.claude')
        : undefined;
  if (claude !== undefined) add(join(claude, 'plugins/data', PLUGIN_DATA_ID, 'bin/quis'));
  return out;
}

const underNodeModules = (p: string) => p.split('/').includes('node_modules');
const ownedSafely = (st: { uid: number; mode: number }) =>
  (st.uid === euid() || st.uid === 0) && (st.mode & 0o022) === 0;

/** A folder quis may be run from: no `node_modules`, owned by this user or root, writable by no one else. */
function safeDir(dir: string): boolean {
  if (!isAbsolute(dir) || underNodeModules(dir)) return false;
  try {
    const st = statSync(dir);
    return st.isDirectory() && ownedSafely(st);
  } catch {
    return false;
  }
}

/**
 * A quis that may be run: an executable regular file, in a safe folder, and (after its symlinks)
 * owned by this user or root and writable by no one else, in a safe folder too.
 */
export function safeQuis(path: string): boolean {
  if (!isAbsolute(path) || underNodeModules(path) || !safeDir(dirname(path))) return false;
  try {
    const real = realpathSync(path);
    const st = statSync(real);
    return (
      st.isFile() &&
      (st.mode & 0o111) !== 0 &&
      ownedSafely(st) &&
      !underNodeModules(real) &&
      safeDir(dirname(real))
    );
  } catch {
    return false;
  }
}

/**
 * Every quis that may be run, in the order they are tried: the safe ones in `candidates` (its install
 * places), then in the safe `PATH` folders (`safeDir`: never `node_modules/.bin`, never a folder others
 * can write).
 */
export function* safeQuises(
  env: NodeJS.ProcessEnv,
  candidates: readonly string[],
): Generator<string> {
  for (const c of candidates) if (safeQuis(c)) yield c;
  for (const dir of (env.PATH ?? '').split(delimiter)) {
    if (!safeDir(dir)) continue;
    const candidate = join(dir, 'quis');
    if (safeQuis(candidate)) yield candidate;
  }
}

/** The quis to ask for the key: the first of `safeQuises`. */
export function findQuis(env: NodeJS.ProcessEnv, candidates: readonly string[]): string | null {
  for (const quis of safeQuises(env, candidates)) return quis;
  return null;
}

/**
 * quis's off switch for the Keychain (`QUIS_JUDGMENT_MEMORY_KEYCHAIN`; tests, automation and
 * harnesses set it to `0`). With it, quis is never run: pi uses its own 0600 `pi.key`, never quis's
 * `key`, so pi and a quis run with the switch keep separate keys.
 */
export const KEYCHAIN_ENV = 'QUIS_JUDGMENT_MEMORY_KEYCHAIN';

/** The switch's value when it turns the Keychain off (as quis reads it), else null. */
function keychainOff(env: NodeJS.ProcessEnv): string | null {
  const value = (env[KEYCHAIN_ENV] ?? '').trim();
  const on = value === '' || ['1', 'true', 'on', 'yes'].includes(value.toLowerCase());
  return on ? null : value;
}

const speaks = new Map<string, boolean>();
/** The largest file the byte check reads (quis is tens of MiB): anything larger is no quis. */
export const MAX_QUIS_BYTES = 512 * 1024 * 1024;

/** The byte check for `KEY_PROTOCOL`. */
export const speaksKeyProtocol = (path: string): Promise<boolean> =>
  speaksProtocol(path, KEY_PROTOCOL);

/**
 * The byte check: whether the file at `path` holds the protocol's name `protocol` (streamed, nothing
 * executed), cached per file identity, size and mtime.
 */
export async function speaksProtocol(path: string, protocol: string): Promise<boolean> {
  let fh: FileHandle;
  try {
    fh = await fsp.open(path, O.O_RDONLY | O.O_NONBLOCK);
  } catch {
    return false;
  }
  try {
    const st = await fh.stat();
    if (!st.isFile() || (st.mode & 0o111) === 0 || st.size > MAX_QUIS_BYTES) return false;
    const id = `${protocol} ${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}`;
    const known = speaks.get(id);
    if (known !== undefined) return known;
    const marker = Buffer.from(protocol);
    const chunk = Buffer.alloc(1 << 20);
    let carry = Buffer.alloc(0);
    let found = false;
    for (let at = 0; ;) {
      const { bytesRead } = await fh.read(chunk, 0, chunk.length, at);
      if (bytesRead === 0) break;
      at += bytesRead;
      const window = Buffer.concat([carry, chunk.subarray(0, bytesRead)]);
      if (window.includes(marker)) {
        found = true;
        break;
      }
      carry = Buffer.from(window.subarray(Math.max(0, window.length - marker.length + 1)));
    }
    if (speaks.size > 64) speaks.clear();
    speaks.set(id, found);
    return found;
  } finally {
    await fh.close();
  }
}

const REPLY = /^aam-jm-key\/1 (keychain|file) ([0-9a-f]{64})\n?$/;

/**
 * What `quis` prints for `args`, within `timeoutMs` and `maxBytes`, in a process group of its own that is
 * killed after. `why` names no path and repeats nothing of the answer.
 */
export function runQuis(
  quis: string,
  args: readonly string[],
  options: { env: NodeJS.ProcessEnv; timeoutMs: number; maxBytes: number },
): Promise<{ out: Buffer } | { why: string }> {
  return new Promise((resolve) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(quis, args, {
        env: options.env,
        stdio: ['ignore', 'pipe', 'ignore'],
        detached: true, // its own process group: a kill reaches whatever it starts too
      });
    } catch {
      resolve({ why: 'quis could not be started' });
      return;
    }
    const out: Buffer[] = [];
    let size = 0;
    let done = false;
    const killGroup = () => {
      try {
        if (child.pid !== undefined) process.kill(-child.pid, 'SIGKILL');
      } catch {
        // gone
      }
    };
    const finish = (r: { out: Buffer } | { why: string }) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      for (const b of out) b.fill(0);
      resolve(r);
    };
    const timer = setTimeout(() => {
      killGroup();
      finish({ why: 'quis did not answer in time' });
    }, options.timeoutMs);
    child.stdout?.on('data', (b: Buffer) => {
      size += b.length;
      if (size > options.maxBytes) {
        killGroup();
        finish({ why: 'quis answered too much' });
      } else out.push(b);
    });
    child.on('error', () => finish({ why: 'quis could not be started' }));
    child.on('close', (code) => {
      if (code !== 0) return finish({ why: `quis answered with exit code ${code ?? 'none'}` });
      finish({ out: Buffer.concat(out) });
    });
  });
}

/** Ask `quis` for the key of the store in `dir`. */
async function askQuis(
  quis: string,
  dir: string,
  env: NodeJS.ProcessEnv,
  timeoutMs: number,
): Promise<{ key: Uint8Array; place: 'keychain' | 'file' } | { why: string }> {
  const args = ['memory', 'integration-key', '--protocol', KEY_PROTOCOL, '--dir', dir];
  const answer = await runQuis(quis, args, { env, timeoutMs, maxBytes: 4096 });
  if ('why' in answer) return answer;
  const m = REPLY.exec(answer.out.toString('latin1'));
  answer.out.fill(0);
  if (m === null) return { why: 'quis gave no key in the protocol’s form' };
  return { key: new Uint8Array(Buffer.from(m[2], 'hex')), place: m[1] as 'keychain' | 'file' };
}

/**
 * The machine's key for the store in `dir`: from the local quis when one speaks `KEY_PROTOCOL`
 * (quis decides, without any dialog, whether it is in the login Keychain or its key file, and
 * reconciles the two), else pi's own 0600 `<dir>/pi.key` (`FALLBACK_KEY_FILE`; never quis's
 * `key`). Node never runs `/usr/bin/security`.
 */
export async function acquireKey(
  dir: string,
  options: KeyOptions = {},
): Promise<{ key: Uint8Array } & KeyPlaceInfo> {
  const env = options.env ?? process.env;
  const off = keychainOff(env);
  const search = () =>
    process.env.VITEST !== undefined
      ? null
      : findQuis(env, options.candidates ?? quisCandidates(env));
  const quis = options.quis === null || off !== null ? null : (options.quis ?? search());
  let why: string;
  if (off !== null) why = `${KEYCHAIN_ENV} is ${off}`;
  else if (quis === null)
    why =
      options.quis === null
        ? 'no quis is asked for the key'
        : 'no quis in its install places or a safe PATH folder';
  else if (!safeQuis(quis)) why = 'the quis named is not in a safe place, so it is not run';
  else if (!(await speaksKeyProtocol(quis)))
    why = 'the quis found predates aam-jm-key/1, so it is not run';
  else {
    const r = await askQuis(quis, dir, env, options.timeoutMs ?? QUIS_KEY_TIMEOUT_MS);
    if ('key' in r) {
      // quis's key wins (the Keychain protects it at rest): pi's own key file goes.
      await fsp.rm(join(dir, FALLBACK_KEY_FILE), { force: true }).catch(() => undefined);
      return { key: r.key, place: r.place, via: 'quis' };
    }
    why = r.why;
  }
  const { key, made } = await fileKey(join(dir, FALLBACK_KEY_FILE));
  return { key, place: 'file', via: 'file', why, made };
}

// ---- builds -----------------------------------------------------------------------------------

const ENGINE_BUILDS = new WeakMap<object, string>();

/** Note the build of an engine instantiated from `wasm` (its SHA-256): `loadEngine` does. */
export function noteEngineBuild(engine: object, wasm: Uint8Array): void {
  ENGINE_BUILDS.set(engine, `wasm-sha256:${createHash('sha256').update(wasm).digest('hex')}`);
}

/** The build of an engine `loadEngine` made, or undefined (a mock, a caller's own: never remembered). */
export function engineBuildOf(engine: object): string | undefined {
  return ENGINE_BUILDS.get(engine);
}

let clientBuildValue: string | undefined;

/**
 * This package's own build, the client build both keys name: SHA-256 over the sorted
 * `name NUL sha256(content)` lines of its module files (the directory this module runs from:
 * `src/*.ts` or `dist/*.js`), its version and Node's. Coarse: any change judges again, once.
 */
export function clientBuild(): string {
  if (clientBuildValue !== undefined) return clientBuildValue;
  const here = dirname(fileURLToPath(import.meta.url));
  const h = createHash('sha256').update('aam-ts client build\n');
  for (const name of readdirSync(here).sort()) {
    if (!/\.(js|ts)$/.test(name) || name.endsWith('.d.ts')) continue;
    const digest = createHash('sha256')
      .update(readFileSync(join(here, name)))
      .digest('hex');
    h.update(`${name}\0${digest}\n`);
  }
  try {
    const pkg = JSON.parse(readFileSync(join(here, '..', 'package.json'), 'utf8')) as {
      version?: unknown;
    };
    h.update(`version\0${String(pkg.version)}\n`);
  } catch {
    h.update('version\0unknown\n');
  }
  h.update(`node\0${process.versions.node}\n`);
  clientBuildValue = `aam-ts:${h.digest('hex')}`;
  return clientBuildValue;
}

// ---- the memory and its conversations ----------------------------------------------------------

/** The settings a local judgment depends on beside the policy and the text. */
export type MemorySettings = LocalSettings;

export interface MemoryOptions {
  dir: string;
  key?: KeyOptions;
  ttlDays?: number;
  maxBytes?: number;
  /** The engine's build (`engineBuildOf`): part of every local record's key. */
  engineBuild: string;
  /** This client's build (default `clientBuild()`; another value in tests). */
  clientBuild?: string;
  /** The merge rules (default `MERGE_RULES`; another value in tests). */
  mergeRules?: string;
  settings: MemorySettings;
}

const lp = (fields: readonly Uint8Array[]): Uint8Array[] =>
  fields.flatMap((f) => [lengthPrefix(f.length), f]);

/** SHA-256 over length-prefixed fields. */
function vectorDigest(fields: readonly Uint8Array[]): Uint8Array {
  const h = createHash('sha256');
  for (const part of lp(fields)) h.update(part);
  return new Uint8Array(h.digest());
}

function termsDigest(terms: readonly { value: string; category: string }[]): Uint8Array {
  return vectorDigest(terms.flatMap((t) => [utf8.encode(t.value), utf8.encode(t.category)]));
}

function settingsDigest(s: LocalSettings): Uint8Array {
  const off = s.signalsOff ?? [];
  return vectorDigest([
    utf8.encode(s.policies.user),
    utf8.encode(s.policies.document),
    utf8.encode(
      (s.names ? 'names' : 'no names') + (off.length > 0 ? ` without ${off.join(' ')}` : ''),
    ),
    ...s.customTerms.flatMap((t) => [utf8.encode(t.value), utf8.encode(t.category)]),
  ]);
}

/** The memory of one process: the directory and the keys. */
export class JudgmentMemory {
  readonly dir: string;
  readonly keyPlace: 'keychain' | 'file';
  readonly keyVia: 'quis' | 'file';
  /** Why the key file serves without quis, if it does. */
  readonly keyWhy: string | undefined;
  /** pi's key file was made at this start (earlier records of this machine are judged once more). */
  readonly keyMade: boolean;
  readonly keys: MemoryKeys;
  readonly conversationMax: number;
  readonly clientBuild: string;
  readonly mergeRules: string;
  readonly #engineBuild: string;
  readonly #settings: Uint8Array;
  readonly #vectors = new Map<string, Uint8Array>();
  readonly #synced = new WeakMap<object, string>();
  /** The digest of each settings object that stood in place of the first ones. */
  readonly #inPlace = new WeakMap<LocalSettings, Uint8Array>();

  private constructor(o: MemoryOptions, keys: MemoryKeys, info: KeyPlaceInfo) {
    this.dir = o.dir;
    this.keys = keys;
    this.keyPlace = info.place;
    this.keyVia = info.via;
    this.keyWhy = info.why;
    this.keyMade = info.made === true;
    this.conversationMax = Math.min(CONVERSATION_MAX_BYTES, o.maxBytes ?? DEFAULT_MAX_BYTES);
    this.clientBuild = o.clientBuild ?? clientBuild();
    this.mergeRules = o.mergeRules ?? MERGE_RULES;
    this.#engineBuild = o.engineBuild;
    this.#settings = settingsDigest(o.settings);
  }

  /**
   * Open the memory in `options.dir`: the directory made private, the key asked for or read, and
   * (at most once per `SCAN_INTERVAL_MS`) expired conversations deleted and the cap kept.
   */
  static async open(options: MemoryOptions): Promise<JudgmentMemory> {
    if (!isAbsolute(options.dir)) throw new MemoryError('dir-refused');
    await privateDir(options.dir);
    const { key, ...info } = await acquireKey(options.dir, options.key);
    const keys = new MemoryKeys(key);
    key.fill(0);
    const memory = new JudgmentMemory(options, keys, info);
    const stamp = await fsp.lstat(join(options.dir, STAMP)).catch(() => null);
    if (stamp === null || Date.now() - stamp.mtimeMs >= SCAN_INTERVAL_MS) {
      const ttlMs = (options.ttlDays ?? DEFAULT_TTL_DAYS) * 86_400_000;
      await expire(options.dir, ttlMs, options.maxBytes ?? DEFAULT_MAX_BYTES, Date.now());
    }
    return memory;
  }

  /**
   * The store of one conversation of `integration`, not loaded yet; `parents` (a fork's) are read
   * too, never written.
   */
  conversation(integration: string, id: string, parents: readonly string[] = []): Conversation {
    if (!integrationOk(integration) || id === '') throw new MemoryError('integration');
    const path = join(
      this.dir,
      `${integration}-${this.keys.conversationName(integration, id)}.${EXTENSION}`,
    );
    const ps = parents
      .filter((p) => p !== '' && p !== id)
      .map((p) => this.conversation(integration, p));
    return new Conversation(this, path, ps);
  }

  /** The local version vector of `context` (TypeScript's: `ENGINE_FAMILY` and every field, in order). */
  vector(context: LocalContext): Uint8Array {
    let synced = '';
    if (context.synced !== null) {
      synced = this.#synced.get(context.synced) ?? '';
      if (synced === '') {
        synced = Buffer.from(termsDigest(context.synced)).toString('hex');
        this.#synced.set(context.synced, synced);
      }
    }
    let settings = this.#settings;
    if (context.settings !== undefined) {
      settings = this.#inPlace.get(context.settings) ?? settingsDigest(context.settings);
      this.#inPlace.set(context.settings, settings);
    }
    const name = `${context.role}\0${synced}\0${Buffer.from(settings).toString('hex')}`;
    let v = this.#vectors.get(name);
    if (v === undefined) {
      v = vectorDigest([
        utf8.encode(ENGINE_FAMILY),
        utf8.encode(this.#engineBuild),
        utf8.encode(this.clientBuild),
        utf8.encode(context.role),
        settings,
        synced === '' ? new Uint8Array(0) : Buffer.from(synced, 'hex'),
        new Uint8Array(0), // the stage: no circuits in TypeScript
        new Uint8Array(0), // the stage's data
      ]);
      if (this.#vectors.size > 64) this.#vectors.clear();
      this.#vectors.set(name, v);
    }
    return v;
  }

  toJSON(): { dir: string; key: string } {
    return { dir: this.dir, key: this.keyPlace };
  }
}

/** What one conversation's store did (counts only). */
export interface ConversationStats {
  /** Records read at load (a fork's parents' included). */
  loaded: number;
  /** Lookups answered from the store. */
  hits: number;
  /** Records that didn't open or read (skipped, never trusted). */
  unopenable: number;
  /** Records written. */
  written: number;
  /** Appends skipped (the lock not had in time, the write failed). */
  skipped: number;
  compactions: number;
  /** Records found in a fork's ancestors and copied into its own file. */
  adopted: number;
}

interface Entry {
  nonce: Uint8Array;
  sealed: Uint8Array;
  /** The tick of its last use in this process (0: never). */
  used: number;
}

const fpKey = (fp: Uint8Array) =>
  Buffer.from(fp.buffer, fp.byteOffset, fp.byteLength).toString('latin1');
const sameBytes = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && Buffer.from(a.buffer, a.byteOffset, a.byteLength).equals(b);

/** The store of one conversation: its file, read once into an index, and the records to append. */
export class Conversation implements ConversationMemory {
  readonly path: string;
  readonly #memory: JudgmentMemory;
  readonly #lock: string;
  readonly #parents: readonly Conversation[];
  #loading: Promise<void> | undefined;
  readonly #index = new Map<string, Entry>();
  #pending: Uint8Array[] = [];
  #pendingBytes = 0;
  #damaged = false;
  #onDisk = 0;
  #tick = 0;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #flushing: Promise<number> = Promise.resolve(0);
  /** Set by `discard`: nothing more is remembered or written. */
  #discarded = false;
  readonly #stats: ConversationStats = {
    loaded: 0,
    hits: 0,
    unopenable: 0,
    written: 0,
    skipped: 0,
    compactions: 0,
    adopted: 0,
  };

  constructor(memory: JudgmentMemory, path: string, parents: readonly Conversation[]) {
    this.#memory = memory;
    this.path = path;
    this.#lock = `${path}.lock`;
    this.#parents = parents;
  }

  get memory(): JudgmentMemory {
    return this.#memory;
  }

  /** Read the file (and a fork's parents') into the index, once. Damage only costs judging again. */
  load(): Promise<void> {
    this.#loading ??= (async () => {
      await Promise.all(this.#parents.map((p) => p.load()));
      try {
        await this.#read();
      } catch {
        this.#damaged = true;
      }
    })();
    return this.#loading;
  }

  async #read(): Promise<void> {
    const fh = await openOwn(this.path);
    if (fh === null) return;
    let bytes: Buffer;
    try {
      // A file far past its cap is not read; it is rewritten at the next write.
      const limit = Math.max(this.#memory.conversationMax * 2, 1 << 20);
      const st = await fh.stat();
      if (st.size > limit) {
        this.#damaged = true;
        return;
      }
      bytes = await fh.readFile();
      if (bytes.length > limit) {
        this.#damaged = true;
        return;
      }
    } finally {
      await fh.close();
    }
    this.#onDisk = bytes.length;
    const { records, torn } = splitRecords(bytes);
    if (torn) this.#damaged = true;
    for (const r of records)
      this.#index.set(fpKey(r.fingerprint), {
        nonce: new Uint8Array(r.nonce),
        sealed: new Uint8Array(r.sealed),
        used: 0,
      });
    this.#stats.loaded += records.length;
    const now = new Date();
    await fsp.lutimes(this.path, now, now).catch(() => undefined);
  }

  /** The outcome stored for `fingerprint` (here, else a fork's parents), if it opens and is of `kind`. */
  lookup(fingerprint: Uint8Array, kind: MemoryKind): MemoryOutcome | null {
    const k = fpKey(fingerprint);
    const own = this.#find(k, fingerprint, kind);
    if (own !== null) {
      this.#stats.hits += 1;
      return own;
    }
    for (const p of this.#parents) {
      const o = p.#find(k, fingerprint, kind);
      if (o !== null) {
        this.#stats.hits += 1;
        this.#adopt(k, fingerprint, p.#index.get(k));
        return o;
      }
    }
    return null;
  }

  /**
   * A record found in an ancestor, copied into this conversation's own file (its sealed bytes as they
   * are, no new judgment), so a fork keeps what it inherited: resumed later, or forked again, it
   * finds it even when the ancestor's file is gone.
   */
  #adopt(k: string, fingerprint: Uint8Array, entry: Entry | undefined): void {
    if (entry === undefined || this.#discarded || this.#index.has(k)) return;
    const record = new Uint8Array(RECORD_HEAD + entry.sealed.length);
    new DataView(record.buffer).setUint16(0, 44 + entry.sealed.length);
    record.set(fingerprint, 2);
    record.set(entry.nonce, 34);
    record.set(entry.sealed, RECORD_HEAD);
    this.#index.set(k, { nonce: entry.nonce, sealed: entry.sealed, used: ++this.#tick });
    this.#pending.push(record);
    this.#pendingBytes += record.length;
    this.#stats.adopted += 1;
    this.#schedule();
  }

  #find(k: string, fingerprint: Uint8Array, kind: MemoryKind): MemoryOutcome | null {
    const entry = this.#index.get(k);
    if (entry === undefined) return null;
    const value = this.#memory.keys.open(fingerprint, entry.nonce, entry.sealed);
    const o = value === null ? null : decodeOutcome(value);
    if (o !== null && o.kind === kind) {
      entry.used = ++this.#tick;
      return o;
    }
    this.#index.delete(k);
    this.#stats.unopenable += 1;
    this.#damaged = true;
    return null;
  }

  /** Remember `outcome` under `fingerprint`: sealed, written at the next flush. */
  remember(fingerprint: Uint8Array, outcome: MemoryOutcome): boolean {
    if (this.#discarded) return false;
    const value = encodeOutcome(outcome);
    if (value === null) return false;
    const k = fpKey(fingerprint);
    const old = this.#index.get(k);
    if (old !== undefined) {
      // The same judgment already stored: nothing new.
      const opened = this.#memory.keys.open(fingerprint, old.nonce, old.sealed);
      if (opened !== null && sameBytes(opened, value)) return true;
    }
    const nonce = new Uint8Array(randomBytes(12));
    const record = this.#memory.keys.record(fingerprint, nonce, value);
    if (record === null) return false;
    this.#index.set(k, { nonce, sealed: record.subarray(RECORD_HEAD), used: ++this.#tick });
    this.#pending.push(record);
    this.#pendingBytes += record.length;
    this.#schedule();
    return true;
  }

  /** A flush on the next tick (coalesced; never awaited by judging), or now past `FLUSH_AT_BYTES`. */
  #schedule(): void {
    if (this.#pendingBytes >= FLUSH_AT_BYTES) {
      void this.flush();
      return;
    }
    if (this.#timer !== undefined) return;
    this.#timer = setTimeout(() => {
      this.#timer = undefined;
      void this.flush();
    }, 0);
    this.#timer.unref?.();
  }

  /**
   * Write what was remembered since the last flush: one write appending the batch under a shared
   * lock (skipped after `APPEND_LOCK_WAIT_MS`), or a compaction when the file is damaged or would
   * pass its cap. Resolves to the records' bytes written. Flushes run one at a time.
   */
  flush(): Promise<number> {
    if (this.#timer !== undefined) {
      clearTimeout(this.#timer);
      this.#timer = undefined;
    }
    this.#flushing = this.#flushing.then(
      () => this.#flushNow(),
      () => this.#flushNow(),
    );
    return this.#flushing;
  }

  /**
   * Drop what wasn't written yet and remember nothing more (its files are being deleted: `/aam
   * forget`). Lookups still answer from what was read.
   */
  discard(): void {
    this.#discarded = true;
    if (this.#timer !== undefined) {
      clearTimeout(this.#timer);
      this.#timer = undefined;
    }
    this.#pending = [];
    this.#pendingBytes = 0;
  }

  async #flushNow(): Promise<number> {
    if (this.#pending.length === 0 || this.#discarded) return 0;
    const pending = Buffer.concat(this.#pending);
    this.#pending = [];
    this.#pendingBytes = 0;
    const records = splitRecords(pending).records.length;
    if (this.#damaged || this.#onDisk + pending.length > this.#memory.conversationMax) {
      const done = await this.#compact(pending).catch(() => false);
      if (done) {
        this.#stats.written += records;
        return pending.length;
      }
      this.#stats.skipped += 1;
      return 0;
    }
    const lock = await takeLock(this.#lock, false, APPEND_LOCK_WAIT_MS);
    if (lock === null) {
      this.#stats.skipped += 1;
      return 0;
    }
    // Discarded while waiting for the lock (`/aam forget`): nothing may be written now.
    if (this.#discarded) {
      await lock?.close();
      return 0;
    }
    try {
      const fh = await openRegular(this.path, O.O_WRONLY | O.O_APPEND | O.O_CREAT);
      try {
        // One write of whole records: O_APPEND puts it after whatever another process appended.
        const { bytesWritten } = await fh.write(pending, 0, pending.length);
        if (bytesWritten !== pending.length) throw new Error('a short append');
        this.#onDisk = (await fh.stat()).size;
      } finally {
        await fh.close();
      }
      this.#stats.written += records;
      return pending.length;
    } catch {
      // A short write leaves a torn tail: the next write compacts.
      this.#damaged = true;
      this.#stats.skipped += 1;
      return 0;
    } finally {
      await lock?.close();
    }
  }

  /**
   * Rewrite the file under the exclusive lock: what is on disk now (other processes' appends
   * included) and `pending`, each record that opens, once, the most recently used first, within
   * three quarters of the cap. Torn, unopenable and stale records go first.
   */
  async #compact(pending: Uint8Array): Promise<boolean> {
    const lock = await takeLock(this.#lock, true, COMPACT_LOCK_WAIT_MS);
    if (lock === null) return false;
    if (this.#discarded) {
      await lock?.close();
      return false;
    }
    const tmp = `${this.path}.tmp-${process.pid}`;
    try {
      let onDisk: Uint8Array = new Uint8Array(0);
      const fh = await openOwn(this.path);
      if (fh !== null) {
        try {
          const limit = Math.max(this.#memory.conversationMax * 2, 1 << 20);
          const st = await fh.stat();
          if (st.size <= limit) onDisk = await fh.readFile();
        } finally {
          await fh.close();
        }
      }
      const keys = this.#memory.keys;
      // fingerprint → (record, rank); a higher rank is kept first.
      const kept = new Map<string, { record: Uint8Array; rank: [number, number] }>();
      const higher = (a: [number, number], b: [number, number]) =>
        a[0] !== b[0] ? a[0] > b[0] : a[1] > b[1];
      const consider = (r: Framed, rank: [number, number]) => {
        const v = keys.open(r.fingerprint, r.nonce, r.sealed);
        if (v === null || decodeOutcome(v) === null) return;
        const record = new Uint8Array(RECORD_HEAD + r.sealed.length);
        new DataView(record.buffer).setUint16(0, 44 + r.sealed.length);
        record.set(r.fingerprint, 2);
        record.set(r.nonce, 34);
        record.set(r.sealed, RECORD_HEAD);
        const k = fpKey(r.fingerprint);
        const old = kept.get(k);
        if (old !== undefined && higher(old.rank, rank)) return;
        kept.set(k, { record, rank });
      };
      splitRecords(onDisk).records.forEach((r, order) =>
        consider(r, [this.#index.get(fpKey(r.fingerprint))?.used ?? 0, order + 1]),
      );
      for (const r of splitRecords(pending).records) {
        const e = this.#index.get(fpKey(r.fingerprint));
        consider(r, [
          e === undefined ? Number.MAX_SAFE_INTEGER : Math.max(e.used, 1),
          Number.MAX_SAFE_INTEGER,
        ]);
      }
      const ranked = [...kept.values()].sort((a, b) =>
        higher(a.rank, b.rank) ? -1 : higher(b.rank, a.rank) ? 1 : 0,
      );
      const target = Math.floor(this.#memory.conversationMax / 4) * 3;
      const out: Uint8Array[] = [];
      let size = 0;
      for (const { record } of ranked) {
        if (size + record.length > target) break;
        out.push(record);
        size += record.length;
      }
      await fsp.rm(tmp, { force: true });
      const w = await fsp.open(tmp, O.O_WRONLY | O.O_CREAT | O.O_EXCL | O.O_NOFOLLOW, 0o600);
      try {
        await w.writeFile(Buffer.concat(out));
      } finally {
        await w.close();
      }
      if (this.#discarded) throw new Error('discarded');
      await fsp.rename(tmp, this.path);
      this.#onDisk = size;
      this.#damaged = false;
      this.#stats.compactions += 1;
      return true;
    } catch {
      await fsp.rm(tmp, { force: true }).catch(() => undefined);
      return false;
    } finally {
      await lock?.close();
    }
  }

  /** Records in the index (its own). */
  len(): number {
    return this.#index.size;
  }

  stats(): ConversationStats {
    const s = { ...this.#stats };
    for (const p of this.#parents) s.loaded += p.#stats.loaded;
    return s;
  }

  local(context: LocalContext, policyVersion: string, text: string): LocalJudgment | null {
    if (!rememberable(text)) return null;
    const fp = localFingerprint(
      this.#memory.keys,
      this.#memory.vector(context),
      context.policyId,
      policyVersion,
      text,
    );
    const o = this.lookup(fp, 'local');
    return o === null ? null : localJudgmentOf(text, o);
  }

  rememberLocal(
    context: LocalContext,
    policyVersion: string,
    text: string,
    judgment: LocalJudgment,
  ): boolean {
    if (!rememberable(text)) return false;
    const o = localOutcome(text, judgment);
    if (o === null) return false;
    const fp = localFingerprint(
      this.#memory.keys,
      this.#memory.vector(context),
      context.policyId,
      policyVersion,
      text,
    );
    return this.remember(fp, o);
  }

  #hostedKey(
    judgingVersion: string,
    policyId: string,
    targetModel: string | null,
    local: LocalJudgment,
  ): Uint8Array {
    return hostedFingerprint(
      this.#memory.keys,
      judgingVersion,
      this.#memory.mergeRules,
      this.#memory.clientBuild,
      policyId,
      targetModel,
      Object.keys(local.map),
      local.output,
    );
  }

  merged(
    judgingVersion: string,
    policyId: string,
    targetModel: string | null,
    local: LocalJudgment,
  ): LocalJudgment | null {
    if (!rememberable(local.output)) return null;
    const o = this.lookup(this.#hostedKey(judgingVersion, policyId, targetModel, local), 'hosted');
    return o === null ? null : mergedJudgment(local, o);
  }

  rememberMerged(
    judgingVersion: string,
    policyId: string,
    targetModel: string | null,
    local: LocalJudgment,
    merged: LocalJudgment,
    part: HostedPart,
  ): boolean {
    if (!rememberable(local.output)) return false;
    const o = hostedOutcome(local, merged, part);
    if (o === null) return false;
    return this.remember(this.#hostedKey(judgingVersion, policyId, targetModel, local), o);
  }

  toJSON(): ConversationStats {
    return this.stats();
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `[Conversation ${this.#index.size} records]`;
  }
}

// ---- the directory --------------------------------------------------------------------------------

async function readCursor(dir: string): Promise<string | null> {
  const fh = await openOwn(join(dir, STAMP)).catch(() => null);
  if (fh === null) return null;
  try {
    const b = Buffer.alloc(256);
    const { bytesRead } = await fh.read(b, 0, 256, 0);
    const name = b.subarray(0, bytesRead).toString('utf8').trim();
    return integrationOf(name) !== null ? name : null;
  } finally {
    await fh.close();
  }
}

async function writeCursor(dir: string, cursor: string | null): Promise<void> {
  const stamp = join(dir, STAMP);
  try {
    const fh = await openRegular(stamp, O.O_WRONLY | O.O_CREAT | O.O_TRUNC);
    try {
      await fh.write(cursor ?? '');
    } finally {
      await fh.close();
    }
  } catch {
    // a stamp that can't be written only means the next start scans again
  }
  const now = new Date();
  await fsp.lutimes(stamp, now, now).catch(() => undefined);
}

/** The names of at most `MAX_ENTRIES` entries of `dir` (names only: nothing is opened). */
async function names(dir: string): Promise<string[] | null> {
  let d: Dir;
  try {
    d = await fsp.opendir(dir);
  } catch {
    return null;
  }
  const out: string[] = [];
  try {
    for await (const e of d) {
      out.push(e.name);
      if (out.length >= MAX_ENTRIES) break;
    }
  } catch {
    // what was read serves
  }
  return out;
}

/**
 * Delete what expired (aam-core's `memory::expire`): conversation files not used for `ttlMs` (by
 * mtime), with their lock files; leftovers (lock files without their conversation, temporary files
 * a compaction left) an hour old; then, over the directory's cap, the least recently used
 * conversations. At most `MAX_SCAN` conversation files are looked at, from the stamp's cursor on,
 * wrapping around, and at most `MAX_SCAN` leftovers. Returns the conversations deleted and the bytes
 * of those kept (and of young temporary files).
 */
export async function expire(
  dir: string,
  ttlMs: number,
  maxBytes: number,
  now: number,
): Promise<{ deleted: number; total: number }> {
  const entries = await names(dir);
  if (entries === null) return { deleted: 0, total: 0 };
  const conversations: string[] = [];
  const others: string[] = [];
  for (const name of entries) {
    if (integrationOf(name) !== null) conversations.push(name);
    else if (ownerOf(name) !== null) others.push(name);
  }
  conversations.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const cursor = await readCursor(dir);
  let start = 0;
  if (cursor !== null)
    while (start < conversations.length && conversations[start] <= cursor) start++;
  const window = [...conversations.slice(start), ...conversations.slice(0, start)].slice(
    0,
    MAX_SCAN,
  );
  const remove = async (name: string): Promise<boolean> => {
    try {
      await fsp.unlink(join(dir, name));
    } catch {
      return false;
    }
    await fsp.unlink(join(dir, `${name}.lock`)).catch(() => undefined);
    return true;
  };
  const present = new Set(conversations);
  const leftovers = others.filter((name) => {
    const at = name.indexOf('.jm');
    const base = at < 0 ? '' : name.slice(0, at + 3);
    return name.includes('.jm.tmp-') || (name.endsWith('.lock') && !present.has(base));
  });
  let temporary = 0;
  for (const name of leftovers.slice(0, MAX_SCAN)) {
    const st = await fsp.lstat(join(dir, name)).catch(() => null);
    if (st === null) continue;
    if (now - st.mtimeMs > 3_600_000) await fsp.unlink(join(dir, name)).catch(() => undefined);
    else if (st.isFile() && name.includes('.jm.tmp-')) temporary += st.size;
  }
  let deleted = 0;
  const live: { modified: number; size: number; name: string }[] = [];
  for (const name of window) {
    const st = await fsp.lstat(join(dir, name)).catch(() => null);
    if (st === null || !st.isFile()) continue;
    if (now - st.mtimeMs > ttlMs) deleted += (await remove(name)) ? 1 : 0;
    else live.push({ modified: st.mtimeMs, size: st.size, name });
  }
  // The cap: this window's share of it when one scan doesn't see every conversation.
  const share =
    window.length < conversations.length
      ? Math.floor((maxBytes * window.length) / Math.max(conversations.length, 1))
      : maxBytes;
  let total = live.reduce((n, l) => n + l.size, 0) + temporary;
  live.sort((a, b) => a.modified - b.modified);
  for (const l of live) {
    if (total <= share) break;
    if (await remove(l.name)) {
      deleted += 1;
      total -= l.size;
    }
  }
  await writeCursor(dir, window.length > 0 ? window[window.length - 1] : null);
  return { deleted, total };
}

/** What a deletion did: conversations deleted, and entries it couldn't delete. */
export interface Removal {
  conversations: number;
  failed: number;
  firstError?: string;
}

/**
 * Delete one integration's conversations, their lock and temporary files with them (the
 * equivalent of `quis setup … --undo`). Every entry is tried; the key and other files stay.
 */
export async function clearIntegration(dir: string, integration: string): Promise<Removal> {
  const out: Removal = { conversations: 0, failed: 0 };
  let entries: string[];
  try {
    entries = await fsp.readdir(dir);
  } catch (e) {
    if (errnoOf(e) === 'ENOENT') return out;
    return { conversations: 0, failed: 1, firstError: errnoOf(e) };
  }
  for (const name of entries) {
    if (ownerOf(name) !== integration) continue;
    try {
      await fsp.unlink(join(dir, name));
      if (name.endsWith('.jm')) out.conversations += 1;
    } catch (e) {
      out.failed += 1;
      out.firstError ??= errnoOf(e);
    }
  }
  return out;
}

/** Counts of what `dir` holds, per integration (conversations, bytes), opening no record. */
export async function memoryStatus(
  dir: string,
): Promise<{ integrations: Record<string, { conversations: number; bytes: number }> }> {
  const out: Record<string, { conversations: number; bytes: number }> = {};
  for (const name of (await names(dir)) ?? []) {
    const integration = integrationOf(name);
    if (integration === null) continue;
    const st = await fsp.lstat(join(dir, name)).catch(() => null);
    if (st === null || !st.isFile()) continue;
    const e = (out[integration] ??= { conversations: 0, bytes: 0 });
    e.conversations += 1;
    e.bytes += st.size;
  }
  return { integrations: out };
}

/** The effective user's home from the user database, if it has one. */
function systemHome(): string | undefined {
  try {
    return userInfo().homedir || undefined;
  } catch {
    return undefined;
  }
}

/**
 * The store's default directory under `HOME` (from `env` only): `~/Library/Caches/
 * app.archangelmichael/judgments` on macOS, `$XDG_CACHE_HOME/quis/judgments` (default
 * `~/.cache/quis/judgments`) elsewhere, as quis's. Undefined without a home, and under vitest
 * (`VITEST` set) when `HOME` is the user database's home: a test never defaults into the real cache.
 */
export function defaultMemoryDir(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const home = env.HOME;
  if (home === undefined || home === '') return undefined;
  if (process.env.VITEST !== undefined && systemHome() === home) return undefined;
  if (process.platform === 'darwin')
    return join(home, 'Library/Caches/app.archangelmichael/judgments');
  const cache = env.XDG_CACHE_HOME;
  return cache !== undefined && cache.startsWith('/')
    ? join(cache, 'quis/judgments')
    : join(home, '.cache/quis/judgments');
}
