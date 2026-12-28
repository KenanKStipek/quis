// The judgment cache (docs/aam-plugin.md §5): text already judged under the same rules is never
// judged again. Keyed by a SHA-256 digest of everything that decides the judgment (the caller
// passes those fields; the text goes in last), never by the text itself; the least recently used
// entries go first when the byte budget is reached. An entry keeps only what rebuilding the output
// needs from the text it was looked up with: nothing for a text the judgment left unchanged, else
// the part between the head and the tail the two share (`Delta`).
//
// Rust (`aam-core::pipeline`) and Python (`archangel_aam.pipeline`) cache the same way.
//
// RADIOACTIVE: a value may hold a judgment's map (originals). In memory only; never logged.

/** How a judgment's output differs from the text judged: nothing (the same), or its middle. */
export type Delta =
  | undefined
  | {
      /** Code units the output shares with the start of the text… */
      readonly head: number;
      /** …and with its end. */
      readonly tail: number;
      /** What is between them in the output. */
      readonly middle: string;
    };

/** The `Delta` that rebuilds `output` from `text` (`rebuild`). */
export function delta(text: string, output: string): Delta {
  if (output === text) return undefined;
  const max = Math.min(text.length, output.length);
  let head = 0;
  while (head < max && text.charCodeAt(head) === output.charCodeAt(head)) head++;
  let tail = 0;
  while (
    tail < max - head &&
    text.charCodeAt(text.length - 1 - tail) === output.charCodeAt(output.length - 1 - tail)
  )
    tail++;
  return { head, tail, middle: output.slice(head, output.length - tail) };
}

/** The output `d` (from `delta(text, output)`) describes, rebuilt from the same `text`. */
export function rebuild(text: string, d: Delta): string {
  if (d === undefined) return text;
  return text.slice(0, d.head) + d.middle + text.slice(text.length - d.tail);
}

/** What a `Delta` costs the budget (UTF-16). */
export function deltaBytes(d: Delta): number {
  return d === undefined ? 0 : 16 + d.middle.length * 2;
}

type Hasher = {
  update(data: string, encoding: 'utf8' | 'utf16le'): Hasher;
  digest(encoding: 'binary'): string;
};
type NodeCrypto = { createHash(algorithm: 'sha256'): Hasher };

/** Node's own SHA-256 when there is one (synchronous, native); undefined in a browser. */
function nodeCrypto(): NodeCrypto | undefined {
  const proc = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process;
  try {
    const crypto = proc?.getBuiltinModule?.('node:crypto') as NodeCrypto | undefined;
    return typeof crypto?.createHash === 'function' ? crypto : undefined;
  } catch {
    return undefined;
  }
}

const NODE = nodeCrypto();

/** Whether `s` has no lone surrogate: its UTF-8 then stands for it exactly. */
function wellFormed(s: string): boolean {
  const f = (s as { isWellFormed?: () => boolean }).isWellFormed;
  if (typeof f === 'function') return f.call(s);
  return !/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s);
}

/**
 * The digest of `parts` (a key's fields, the text last), as 32 one-byte characters: SHA-256 over
 * each part's length, an encoding tag and its code units — UTF-8 for a well-formed string, else
 * UTF-16LE, so two strings with different lone surrogates never share a digest. Node's native
 * hash when available, else `sha256` here; both give the same digest.
 */
export function digest(parts: readonly string[]): string {
  if (NODE) {
    const hash = NODE.createHash('sha256');
    for (const part of parts) {
      const utf8 = wellFormed(part);
      hash.update(`${part.length}${utf8 ? 'u' : 'w'}:`, 'utf8');
      hash.update(part, utf8 ? 'utf8' : 'utf16le');
    }
    return hash.digest('binary');
  }
  return digestPortable(parts);
}

const encoder = new TextEncoder();

/** `digest` without Node (a browser): the same bytes into `sha256`. */
export function digestPortable(parts: readonly string[]): string {
  let size = 0;
  for (const part of parts) size += 24 + part.length * 3;
  const bytes = new Uint8Array(size + 72);
  let at = 0;
  for (const part of parts) {
    const utf8 = wellFormed(part);
    at += encoder.encodeInto(`${part.length}${utf8 ? 'u' : 'w'}:`, bytes.subarray(at)).written;
    if (utf8) at += encoder.encodeInto(part, bytes.subarray(at)).written;
    else
      for (let i = 0; i < part.length; i++) {
        const c = part.charCodeAt(i);
        bytes[at++] = c & 0xff;
        bytes[at++] = c >>> 8;
      }
  }
  const h = sha256(bytes, at);
  let out = '';
  for (const word of h)
    out += String.fromCharCode(word >>> 24, (word >>> 16) & 0xff, (word >>> 8) & 0xff, word & 0xff);
  return out;
}

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * SHA-256 (FIPS 180-4) of `bytes[0, length)`; `bytes` must have room for the padding (at least
 * 72 bytes past `length`). Returns the eight words of the digest.
 */
function sha256(bytes: Uint8Array, length: number): Uint32Array {
  const total = ((length + 9 + 63) >> 6) << 6;
  bytes.fill(0, length, total);
  bytes[length] = 0x80;
  const view = new DataView(bytes.buffer, bytes.byteOffset, total);
  view.setUint32(total - 8, Math.floor(length / 0x20000000));
  view.setUint32(total - 4, (length << 3) >>> 0);
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (hh + s1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (s0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }
  return h;
}

/**
 * What one entry costs the budget beyond what its value holds: the key (a context number and a
 * 32-character digest), the map's slot and the value's object, rounded up. Measured at about 220
 * bytes in V8; the memory test checks it covers what an entry retains.
 */
export const ENTRY_BYTES = 288;

/** What a shared `CacheBudget` sees of a cache. */
interface Shedder {
  readonly size: number;
  shed(bytes: number, all: boolean): void;
}

/**
 * A judgment budget several caches share (`sessionStore` in `@archangelmichael/aam-ai-sdk`): their
 * entries together never cost more than `budget`. Past it, the least recently used cache's oldest
 * entries go first — never the entries the cache being filled has used in its current request.
 */
export class CacheBudget {
  readonly budget: number;
  #used = 0;
  /** The caches in use order, least recently used first. */
  readonly #caches = new Set<Shedder>();
  /** The cache `use` last moved to the end. */
  #last: Shedder | undefined;

  constructor(budget: number) {
    this.budget = budget;
  }

  /** What every cache's entries cost together (never more than `budget`). */
  get bytes(): number {
    return this.#used;
  }

  /** @internal `cache`'s entries now cost `bytes` more (or less). */
  charge(cache: Shedder, bytes: number): void {
    this.#used += bytes;
    if (cache.size === 0) {
      this.#caches.delete(cache);
      if (this.#last === cache) this.#last = undefined;
    }
  }

  /** @internal `cache` was used: it is now the most recently used. */
  use(cache: Shedder): void {
    // A request uses one cache many times in a row: moving it again costs V8's Set a rehash.
    if (this.#last === cache) return;
    this.#caches.delete(cache);
    this.#caches.add(cache);
    this.#last = cache;
  }

  /** @internal Room for `bytes` more, made for `current` from the least recently used caches. */
  room(current: Shedder, bytes: number): boolean {
    if (this.#used + bytes <= this.budget) return true; // the common case: no scan
    // The live set, least recently used first (a cache shed to empty leaves it, safely mid-iteration).
    for (const cache of this.#caches) {
      cache.shed(this.#used + bytes - this.budget, cache !== current);
      if (this.#used + bytes <= this.budget) return true;
    }
    return false;
  }
}

/**
 * A least-recently-used map within a byte budget, each value costing `cost(value)`. It resists a
 * scan: every integration re-sends its conversation in the same order, which plain LRU would turn
 * into evicting each entry just before it is needed. So an entry used by the current request
 * (`begin` starts one) is never evicted to make room; when only those are left, a new entry is not
 * kept. A conversation larger than the cache then re-judges only what does not fit. An entry larger
 * than the budget is not kept. With a shared `CacheBudget`, the caches' entries together stay
 * within it too.
 */
export class JudgmentCache<V> {
  readonly budget: number;
  readonly #cost: (value: V) => number;
  readonly #shared: CacheBudget | undefined;
  /** In use order, least recently used first; each with the request that last used it. */
  readonly #entries = new Map<string, { v: V; g: number }>();
  #used = 0;
  #generation = 0;

  constructor(budget: number, cost: (value: V) => number, shared?: CacheBudget) {
    this.budget = budget;
    this.#cost = cost;
    this.#shared = shared;
  }

  /** A new request: what earlier ones used may be evicted again. */
  begin(): void {
    this.#generation += 1;
  }

  /** The value, now the most recently used (and used by the current request). */
  get(key: string): V | undefined {
    const entry = this.#entries.get(key);
    if (entry === undefined) return undefined;
    this.#entries.delete(key);
    entry.g = this.#generation;
    this.#entries.set(key, entry);
    this.#shared?.use(this);
    return entry.v;
  }

  has(key: string): boolean {
    return this.#entries.has(key);
  }

  /** Keep `value`, evicting least recently used entries the current request has not used. */
  set(key: string, value: V): void {
    const old = this.#entries.get(key);
    if (old !== undefined) {
      this.#entries.delete(key);
      this.#charge(-this.#cost(old.v));
    }
    const bytes = this.#cost(value);
    if (bytes > this.budget) return;
    if (this.#used + bytes > this.budget) this.shed(this.#used + bytes - this.budget, false);
    if (this.#used + bytes > this.budget) return;
    if (this.#shared && !this.#shared.room(this, bytes)) return;
    this.#entries.set(key, { v: value, g: this.#generation });
    this.#charge(bytes);
    this.#shared?.use(this);
  }

  /**
   * Evict least recently used entries until `bytes` are freed: any of them when `all` (another
   * cache's, for a shared budget), else only those the current request has not used.
   */
  shed(bytes: number, all: boolean): void {
    let freed = 0;
    for (const [key, entry] of this.#entries) {
      if (freed >= bytes || (!all && entry.g === this.#generation)) break;
      this.#entries.delete(key);
      const cost = this.#cost(entry.v);
      freed += cost;
      this.#charge(-cost);
    }
  }

  #charge(bytes: number): void {
    this.#used += bytes;
    this.#shared?.charge(this, bytes);
  }

  clear(): void {
    this.#entries.clear();
    this.#charge(-this.#used);
  }

  /** What the entries cost the budget (never more than `budget`). */
  get bytes(): number {
    return this.#used;
  }

  get size(): number {
    return this.#entries.size;
  }
}
