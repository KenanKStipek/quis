// The scan (docs/aam-plugin.md §4.2) — one algorithm for restore, forward mapping and session
// renaming. Mirrors conformance/aam/reference.py exactly:
//  - single left-to-right pass over Unicode scalar values; replacement is simultaneous
//  - longest key first, ties in plain code-point order
//  - word-character boundary on word-character key edges only; a word character is the engine's
//    (gate-core's committed table, word-chars.ts = conformance/aam/word_chars.json): `_` and every
//    letter or digit of a script written with spaces, accented ones included — scripts written
//    without spaces, or with glued prefixes, have none. Nor is the end of an escape (`\nEMAIL_1`) or
//    Markdown's emphasis (`_EMAIL_1_`) part of a word: `beginsWord` and `endsWord` (escapes.ts) are
//    the whole rule, for the scan, the stream's restorer and what a session reserves alike
//
// Strings are held as arrays of code points (one array element per scalar value) so lengths,
// ordering and "the character before the match" mean what they mean in the Python reference
// and the Rust implementation, not UTF-16 code units.

import { utf8Bytes } from './engine.js';
import { beginsWord, endsWord } from './escapes.js';
import { isWord } from './words.js';
import type { Placed } from './written.js';

export { isWord, isWordCodePoint, wordCharRanges } from './words.js';

/** A replacement dictionary: key → value. Plain objects and Maps are both accepted. */
export type Dict = ReadonlyMap<string, string> | Readonly<Record<string, string>>;

export function toMap(dict: Dict): ReadonlyMap<string, string> {
  return dict instanceof Map ? dict : new Map(Object.entries(dict));
}

export function codePoints(text: string): string[] {
  return Array.from(text);
}

function compareCodePoints(a: readonly string[], b: readonly string[]): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i].codePointAt(0)! < b[i].codePointAt(0)! ? -1 : 1;
  }
  return a.length - b.length;
}

export interface Key {
  readonly text: string;
  readonly cps: readonly string[];
}

/** A word may begin and end at the word-character edges of `text[start, end)`. */
function edgesOk(text: readonly string[], start: number, end: number): boolean {
  return (
    (!isWord(text[start]) || beginsWord(text, start)) &&
    (!isWord(text[end - 1]) || endsWord(text, end))
  );
}

/** An Aho–Corasick automaton over code points: every occurrence of every key in one pass. */
class Automaton {
  readonly #next: Map<string, number>[] = [new Map<string, number>()];
  readonly #fail: number[] = [0];
  /** The key ending at each state. */
  readonly #key: (Key | undefined)[] = [undefined];
  /** The nearest state on each state's failure chain (itself excluded) where a key ends, or -1. */
  readonly #out: number[] = [-1];

  constructor(keys: readonly Key[]) {
    for (const key of keys) {
      let state = 0;
      for (const c of key.cps) {
        let next = this.#next[state].get(c);
        if (next === undefined) {
          next = this.#next.length;
          this.#next.push(new Map<string, number>());
          this.#fail.push(0);
          this.#key.push(undefined);
          this.#out.push(-1);
          this.#next[state].set(c, next);
        }
        state = next;
      }
      this.#key[state] = key;
    }
    const queue = [...this.#next[0].values()];
    for (let head = 0; head < queue.length; head++) {
      const state = queue[head];
      for (const [c, child] of this.#next[state]) {
        let f = this.#fail[state];
        while (f !== 0 && !this.#next[f].has(c)) f = this.#fail[f];
        const fail = this.#next[f].get(c) ?? 0;
        this.#fail[child] = fail;
        this.#out[child] = this.#key[fail] !== undefined ? fail : this.#out[fail];
        queue.push(child);
      }
    }
  }

  /** At each start, the longest key occurring there whose edges pass the boundary rule. */
  longestAt(text: readonly string[]): Map<number, Key> {
    const best = new Map<number, Key>();
    let state = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      while (state !== 0 && !this.#next[state].has(c)) state = this.#fail[state];
      state = this.#next[state].get(c) ?? 0;
      let k = this.#key[state] !== undefined ? state : this.#out[state];
      for (; k !== -1; k = this.#out[k]) {
        const key = this.#key[k]!;
        const start = i + 1 - key.cps.length;
        if (!edgesOk(text, start, i + 1)) continue;
        const had = best.get(start);
        if (had === undefined || had.cps.length < key.cps.length) best.set(start, key);
      }
    }
    return best;
  }
}

/**
 * The ordered key set of one dictionary. Keys are bucketed by first code point (a key can only
 * match where its first character does) and each bucket is longest-first, ties in code-point order.
 * A whole-text scan (`matches`) finds every key with an automaton instead: comparing keys where they
 * could start is quadratic for a long periodic key (a 20 KB email of `abab…` over its prefix
 * repeated) and costs seconds for many keys sharing a long prefix.
 */
export class KeySet {
  readonly keys: readonly Key[];
  private readonly buckets = new Map<string, Key[]>();
  #automaton: Automaton | undefined;

  constructor(keys: Iterable<string>) {
    const list: Key[] = [];
    for (const text of keys) if (text) list.push({ text, cps: codePoints(text) });
    list.sort((a, b) => b.cps.length - a.cps.length || compareCodePoints(a.cps, b.cps));
    this.keys = list;
    for (const key of list) {
      const first = key.cps[0];
      const bucket = this.buckets.get(first);
      if (bucket) bucket.push(key);
      else this.buckets.set(first, [key]);
    }
  }

  /**
   * Every match of the scan in `text`, in order, as `[position, key]`: at each position the
   * longest key at whose word-character edges a word may begin and end, then
   * on past it. The same matches as `matchAt` at every position, in time linear in the text.
   */
  matches(text: readonly string[]): [number, Key][] {
    if (this.keys.length === 0) return [];
    this.#automaton ??= new Automaton(this.keys);
    const longest = this.#automaton.longestAt(text);
    const found: [number, Key][] = [];
    let pos = 0;
    while (pos < text.length) {
      const key = longest.get(pos);
      if (key === undefined) pos += 1;
      else {
        found.push([pos, key]);
        pos += key.cps.length;
      }
    }
    return found;
  }

  get size(): number {
    return this.keys.length;
  }

  /** Keys that start with the character at the front of `tail`. */
  candidates(first: string): readonly Key[] {
    return this.buckets.get(first) ?? [];
  }

  /**
   * The key matching at `pos`, or undefined. What stands before `pos` in `text` is the raw input.
   * When `atEndIsBoundary` is false (streaming, not final) a word-character-ended key is not yet a
   * match where the end of the input decides whether a word ends there: the next character is unknown.
   */
  matchAt(text: readonly string[], pos: number, atEndIsBoundary = true): Key | undefined {
    let begins: boolean | undefined;
    for (const key of this.candidates(text[pos])) {
      const cps = key.cps;
      const end = pos + cps.length;
      if (end > text.length) continue;
      let i = 1;
      while (i < cps.length && text[pos + i] === cps[i]) i++;
      if (i < cps.length) continue;
      if (isWord(cps[0]) && !(begins ??= beginsWord(text, pos))) continue;
      if (isWord(cps[cps.length - 1]) && !endsWord(text, end, atEndIsBoundary)) continue;
      return key;
    }
    return undefined;
  }
}

/**
 * Replace every dictionary key in `text` with its value (`keys`, when given, are `dict`'s keys,
 * compiled once for many texts). With `emitted`, every value substituted is added to it: for forward mapping and session renaming the values are placeholders, so that is
 * what the plugin emitted by substitution (§4.5). A placeholder already in the text is never a key,
 * so it is never counted — emitted sets are tracked here, never found by scanning outgoing text.
 */
export function scanReplace(
  text: string,
  dict: Dict,
  emitted?: Set<string>,
  keys?: KeySet,
): string {
  const map = toMap(dict);
  if (map.size === 0 || text === '') return text;
  const cps = codePoints(text);
  let out = '';
  let pos = 0;
  for (const [at, key] of (keys ?? new KeySet(map.keys())).matches(cps)) {
    for (; pos < at; pos++) out += cps[pos];
    const value = map.get(key.text)!;
    out += value;
    emitted?.add(value);
    pos += key.cps.length;
  }
  for (; pos < cps.length; pos++) out += cps[pos];
  return out;
}

/** `scanReplace`, with where in the result each value stands and the key it took the place of. */
export function scanReplaceNoting(
  text: string,
  dict: ReadonlyMap<string, string>,
  keys: KeySet,
): { text: string; placed: Placed[] } {
  const placed: Placed[] = [];
  if (dict.size === 0 || text === '') return { text, placed };
  const cps = codePoints(text);
  let out = '';
  let pos = 0;
  for (const [at, key] of keys.matches(cps)) {
    for (; pos < at; pos++) out += cps[pos];
    const value = dict.get(key.text)!;
    placed.push({ at: out.length, length: value.length, name: key.text });
    out += value;
    pos += key.cps.length;
  }
  for (; pos < cps.length; pos++) out += cps[pos];
  return { text: out, placed };
}

/**
 * What stands beside a string and may name what it is: the key it stands under (a list's strings under
 * the list's), the `name` beside its `value`, or the words of the command before it (`curl -u` in
 * `["curl", "-u", "jane:…"]`).
 */
export type Beside = { key: string } | { words: string };

/** `s`, if it is a word of a command. */
const commandWord = (s: unknown): string | undefined =>
  // eslint-disable-next-line no-control-regex
  typeof s === 'string' && /^[^\u0000- "\\]+$/.test(s) && utf8Bytes(s) <= 64 ? s : undefined;

/**
 * The words of a command, a list of them, that say what its `i`th is: the program, the next one
 * (`docker login`) and the one right before. Only for an option or what stands behind one.
 */
function wordsBefore(items: readonly unknown[], i: number): Beside | undefined {
  const word = items[i];
  const last = commandWord(items[i - 1]);
  if (typeof word !== 'string' || word.includes(' ') || last === undefined) return undefined;
  if (!last.startsWith('-') && !word.startsWith('-')) return undefined;
  const program = commandWord(items[0]);
  if (program === undefined) return undefined;
  const next = i > 2 ? commandWord(items[1]) : undefined;
  return { words: [program, ...(next ? [next] : []), ...(i > 1 ? [last] : [])].join(' ') };
}

/** The name that an object gives beside its `value`: `{"name": "DB_PASSWORD", "value": "…"}`. */
const nameBeside = (value: object): string | undefined =>
  ['name', 'Name', 'key', 'Key']
    .map((k) => (Object.hasOwn(value, k) ? (value as Record<string, unknown>)[k] : undefined))
    .find((v) => typeof v === 'string');

/** `mapStrings` with an `fn` that may have to wait: one string after the other, in their order. */
export async function mapStringsInOrder(
  value: unknown,
  fn: (text: string, beside?: Beside) => string | Promise<string>,
  beside?: Beside,
): Promise<unknown> {
  // One of a million strings waits: the others cost no turn of the event loop.
  const of = async (text: string, near?: Beside) => {
    const mapped = fn(text, near);
    return typeof mapped === 'string' ? mapped : await mapped;
  };
  if (typeof value === 'string') return of(value, beside);
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const [i, v] of value.entries())
      out.push(await mapStringsInOrder(v, fn, wordsBefore(value, i) ?? beside));
    return out;
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    const name = nameBeside(value);
    for (const [k, item] of Object.entries(value)) {
      const named = typeof item === 'string' && (k === 'value' || k === 'Value') ? name : undefined;
      Object.defineProperty(out, await of(k), {
        value: await mapStringsInOrder(item, fn, { key: named ?? k }),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

/** Where in `text` the keys stand (the same scan as `scanReplace`), each with its value as the name. */
export function placesOf(text: string, dict: ReadonlyMap<string, string>, keys: KeySet): Placed[] {
  if (dict.size === 0 || text === '') return [];
  const cps = codePoints(text);
  const found: Placed[] = [];
  let [at, pos] = [0, 0];
  for (const [start, key] of keys.matches(cps)) {
    for (; pos < start; pos++) at += cps[pos].length;
    found.push({ at, length: key.text.length, name: dict.get(key.text)! });
  }
  return found;
}

/** Keys in order of matched occurrence (same scan as `scanReplace`; `keys` as there). */
export function findMatches(text: string, dict: Dict, keys?: KeySet): string[] {
  const map = toMap(dict);
  if (map.size === 0) return [];
  return (keys ?? new KeySet(map.keys())).matches(codePoints(text)).map(([, key]) => key.text);
}

/**
 * Restore placeholders in text (keys = placeholders) with the caller's own map — like
 * `quis restore --map`. Plugins restore replies through `ReplyRestore` (`AamRequest.restore()`),
 * which holds only what the plugin emitted (§4.5); nothing here reads a session.
 */
export function restoreText(text: string, reverseMap: Dict): string {
  return scanReplace(text, reverseMap);
}

/**
 * Re-obfuscate outgoing text: known originals → their session placeholders (§4.4). With `emitted`,
 * the placeholders substituted are added to it. `keys`, when given, are `forwardMap`'s keys,
 * compiled once for many texts.
 */
export function forward(
  text: string,
  forwardMap: Dict,
  emitted?: Set<string>,
  keys?: KeySet,
): string {
  return scanReplace(text, forwardMap, emitted, keys);
}

/**
 * Restore inside every string of a JSON value — object keys included — with the caller's own map
 * (see `restoreText`). `keys`, when given, are `reverseMap`'s keys, compiled once for many values.
 */
export function restoreJson(value: unknown, reverseMap: Dict, keys?: KeySet): unknown {
  const map = toMap(reverseMap);
  // The keys compiled once for every string of the value.
  keys ??= new KeySet(map.keys());
  return mapStrings(value, (s) => scanReplace(s, map, undefined, keys));
}

/**
 * A copy of a JSON value with `fn` applied to every string (`member`: the key it stands under, a list's
 * strings under the list's) and to every object key (no `member`).
 */
export function mapStrings(
  value: unknown,
  fn: (text: string, member?: string) => string,
  member?: string,
): unknown {
  if (typeof value === 'string') return fn(value, member);
  if (Array.isArray(value)) return value.map((v) => mapStrings(v, fn, member));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, item] of Object.entries(value)) {
      // defineProperty keeps a restored "__proto__" key an own property, never a prototype write.
      Object.defineProperty(out, fn(k), {
        value: mapStrings(item, fn, k),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}
