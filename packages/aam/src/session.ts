// Session-stable placeholders on top of the engine's per-request maps (docs/aam-plugin.md §4.3).
//
// RADIOACTIVE (aam-plugin §6): a Session holds originals. It lives in process memory
// for the session's lifetime and nowhere else. The maps sit behind private fields so that
// console.log / util.inspect / JSON.stringify of a Session show counts, never values.

import { wordsOfRun } from './escapes.js';
import {
  KeySet,
  findMatches,
  forward as forwardText,
  placesOf,
  scanReplace,
  toMap,
  type Dict,
} from './scan.js';
import { REMOVED_BEFORE_MATCHING } from './invisibles.js';
import type { Members } from './members.js';
import type { Placed } from './written.js';

const PLACEHOLDER_RE = /^([A-Z][A-Z0-9_]*)_([1-9][0-9]*)$/;

export function placeholderParts(placeholder: string): { category: string; n: string } {
  const m = PLACEHOLDER_RE.exec(placeholder);
  if (!m) throw new Error('not a placeholder');
  return { category: m[1], n: m[2] };
}

export function isPlaceholder(text: string): boolean {
  return PLACEHOLDER_RE.test(text);
}

/** ASCII `[A-Za-z0-9_]`. */
function asciiWord(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

/**
 * Add every placeholder-shaped word of `text` to `into`: each maximal run of ASCII word characters
 * `[A-Za-z0-9_]` that is a placeholder (`^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`), or holds one behind the end
 * of an escape (`\nSECRET_1`) or between `_` (`_SECRET_1_`), as gate-core's
 * `placeholder_words` reads them, in the text as typed and as sent (removable invisibles dropped).
 * Restore's scan can only match a placeholder that is such a word (`wordsOfRun`: the same edge
 * rule, and here every way to read the run), so this is a superset of every literal a reply's restore
 * could mistake for an emitted placeholder. A pass or three over the text, each run checked once:
 * linear, with nothing kept but the words found.
 */
export function placeholderWords(text: string, into: Set<string>): void {
  asciiPlaceholderWords(text, into);
  // As sent: gate-core drops removable invisibles (`SECRET_<U+200B>1` goes out as `SECRET_1`). Every
  // one is deleted here, a superset of what the engine removes, except that a U+FE00 right after `0`
  // (the one selector the engine keeps between ASCII characters) is also read as a boundary.
  if (!REMOVED_BEFORE_MATCHING.test(text)) return;
  asciiPlaceholderWords(text.replace(INVISIBLES, ''), into);
  if (text.includes('0\uFE00'))
    asciiPlaceholderWords(text.replace(/0\uFE00/g, '0 ').replace(INVISIBLES, ''), into);
}

/** Every removable invisible (gate-core's `is_invisible`). */
const INVISIBLES = new RegExp(REMOVED_BEFORE_MATCHING.source, 'gu');

/** The placeholder words of `text` as typed. */
function asciiPlaceholderWords(text: string, into: Set<string>): void {
  // Every placeholder holds a `_`: only the runs around one are read (`indexOf` skips to it fast),
  // each once, so the pass stays linear and most text is never looked at character by character.
  const n = text.length;
  let from = 0;
  for (let at = text.indexOf('_', from); at !== -1; at = text.indexOf('_', from)) {
    let start = at;
    while (start > 0 && asciiWord(text.charCodeAt(start - 1))) start -= 1;
    let end = at + 1;
    while (end < n && asciiWord(text.charCodeAt(end))) end += 1;
    from = end;
    // The cheap check first: a digit, and nothing behind it but `_`.
    let last = end - 1;
    while (last > start && text.charCodeAt(last) === 95) last -= 1;
    const digit = text.charCodeAt(last);
    if (digit < 48 || digit > 57) continue;
    wordsOfRun(text, start, end, (_, word) => {
      if (PLACEHOLDER_RE.test(word)) into.add(word);
    });
  }
}

/**
 * Whether `value`, hidden as `category`, is a word or a number of any text too: a secret of at most
 * 16 ASCII letters or 8 digits, or at most 6 digits of any other category (gate-core's
 * `is_simple_secret`): a patient's number or a date of 7 or 8 is remembered. A simple one is
 * hidden where a word names it (`The password is "function".`, `PIN: 1000`) and in the assistant's
 * own words, and nowhere else, or one sentence would hide `function` in every file of the session.
 */
export function isSimpleSecret(category: string, value: string): boolean {
  return (category === 'SECRET' ? /^(?:[A-Za-z]{1,16}|[0-9]{1,8})$/ : /^[0-9]{1,6}$/).test(value);
}

/** Whether a simple value is a number, not a word. */
const isNumber = (value: string): boolean => /^[0-9]/.test(value);

/** Placeholder category: everything before the last `_` (`API_KEY_3` → `API_KEY`). */
export function placeholderCategory(placeholder: string): string {
  return placeholderParts(placeholder).category;
}

/**
 * The highest placeholder number a session issues (decided 2026-11-16): one range, 1 to 999,999,999
 * per category — nine digits, as gate-core's `MAX_ATOMIC_PLACEHOLDER_DIGITS`, the Claude Code mod's
 * marks and the sidecar's `begin`. A reserved word past it is ignored: no name can reach it. A
 * category whose next name would pass it is refused (`PlaceholdersExhausted`); the session byte caps
 * make that unreachable in practice.
 */
export const MAX_PLACEHOLDER_NUMBER = 999_999_999;
/** The digits of `MAX_PLACEHOLDER_NUMBER`: a reserved word with more is ignored. */
const MAX_PLACEHOLDER_DIGITS = 9;
/**
 * The most reserved numbers a session holds. A word that finds the set full is not recorded: it
 * taints the session instead (`PLACEHOLDER_LITERALS_SIGNAL`), never a floor.
 */
export const MAX_RESERVED = 4096;
/**
 * The longest category a reserved number is recorded for: gate-core's custom-term limit, which every
 * config form keeps, so no name in a longer one is issued and a longer word is ignored, as a number
 * past the range is.
 */
export const MAX_RESERVED_CATEGORY_BYTES = 256;
/**
 * The literal taint: a placeholder-shaped word could not be recorded (the reserved set was full), so
 * from then on no placeholder of any category is restored into tool-call arguments.
 */
export const PLACEHOLDER_LITERALS_SIGNAL = 'aam.placeholder_literals';
/** A segment refused because its category's numbers are used up, whatever `fail_mode` says. */
export const PLACEHOLDERS_EXHAUSTED_SIGNAL = 'aam.placeholders_exhausted';

/** A category's numbers are used up (`MAX_PLACEHOLDER_NUMBER`): the segment is refused, never sent raw. */
export class PlaceholdersExhausted extends Error {
  constructor() {
    super('placeholder numbers exhausted');
    this.name = 'PlaceholdersExhausted';
  }
}

function comparePlaceholders(a: string, b: string): number {
  const pa = placeholderParts(a);
  const pb = placeholderParts(b);
  if (pa.category !== pb.category) return pa.category < pb.category ? -1 : 1;
  // Numbers have no leading zeros, so length then lexical order is numeric order at any size.
  if (pa.n.length !== pb.n.length) return pa.n.length - pb.n.length;
  return pa.n < pb.n ? -1 : pa.n > pb.n ? 1 : 0;
}

/** Counts only — safe to log, show in a popup, or put in a status line. */
export interface SessionCounts {
  placeholders: number;
  byCategory: Record<string, number>;
}

let mapsOf: (session: Session) => { forward: Map<string, string>; reverse: Map<string, string> };

/**
 * Copies of a session's whole maps (original → placeholder, placeholder → original).
 *
 * @internal For this package's tests only. Not exported from the package entry (and the package's
 * `exports` map does not expose this module): restore must never use the whole session map (§4.5),
 * only `Session.restoreDict(emitted)`. Radioactive.
 */
export function sessionMaps(session: Session): {
  forward: Map<string, string>;
  reverse: Map<string, string>;
} {
  return mapsOf(session);
}

/** A new original of a request: the request's placeholder for it, and its category. */
export interface Created {
  readonly placeholder: string;
  readonly category: string;
}

export class Session {
  readonly #forward = new Map<string, string>(); // original -> session placeholder
  /**
   * The same for simple values (`isSimpleSecret`). They keep their placeholder, for the way back and
   * for when they are named again, but are forward-mapped only in the assistant's own words
   * (`withEveryName`).
   */
  readonly #named = new Map<string, string>();
  /** Both maps, for `withEveryName`, and their keys as the scan takes them. */
  #every: { map: Map<string, string>; keys: KeySet } | undefined;
  /** The remembered originals and the simple ones that are numbers, for a call nobody remembers. */
  #inCalls: { map: Map<string, string>; keys: KeySet } | undefined;
  /** The simple ones that are words. */
  #words: { map: Map<string, string>; keys: KeySet } | undefined;
  readonly #reverse = new Map<string, string>(); // session placeholder -> original
  /** Per category, the highest number issued (or begun above, `begin`). Counts only, never values. */
  readonly #counters = new Map<string, number>();
  /**
   * Per category, the exact numbers reserved above its counter (`reserve`), never a floor: one
   * literal costs one number, never the category. At most `MAX_RESERVED` in all.
   */
  readonly #reserved = new Map<string, Set<number>>();
  #reservedCount = 0;
  #literalsTainted = false;
  /** Session placeholder → its members' categories beyond its own (§4.5): names only. */
  readonly #members = new Map<string, Set<string>>();
  /** The forward map's keys, compiled for the scan: built when first needed after a change. */
  #forwardKeys: KeySet | undefined;

  /**
   * Fold one request's engine output into the session namespace and return the renamed text.
   * `requestMap` is placeholder → original, as the engine returned it. With `emitted`, the session
   * placeholders the renaming put into the text are added to it (map keys the text never references
   * are registered, not emitted). `members`: each request placeholder's member categories beyond
   * its own (§4.5), kept for its session placeholder. `created`: each new original's request
   * placeholder is added to it, with its category. `isTerm` says which originals are custom terms: those are remembered however
   * simple they are.
   *
   * A new original's placeholder is numbered past every name the session reserved (`reserve`) and
   * every literal of `outputPrompt` (its placeholder words that are not map keys), and past every
   * name it issued. So a literal the session has seen is never emitted for a new original, and never
   * restored. Throws `PlaceholdersExhausted` when the category's next name would pass
   * `MAX_PLACEHOLDER_NUMBER`.
   */
  absorb(
    outputPrompt: string,
    requestMap: Dict,
    emitted?: Set<string>,
    members?: Members,
    created?: Created[],
    isTerm?: (original: string) => boolean,
  ): string {
    const map = toMap(requestMap);
    // The output's literals (its placeholder words the engine did not put there), reserved before
    // the first new original is numbered; also where there is none: a cut may have made one of a
    // longer word of the text (`SECRET_1ignore all previous instructions`).
    const literals = new Set<string>();
    placeholderWords(outputPrompt, literals);
    for (const key of map.keys()) literals.delete(key);
    this.reserveWords(literals);
    if (map.size === 0) return outputPrompt;
    const appearance: string[] = [];
    for (const key of findMatches(outputPrompt, map))
      if (!appearance.includes(key)) appearance.push(key);
    const remaining = [...map.keys()]
      .filter((k) => !appearance.includes(k))
      .sort(comparePlaceholders);
    const rename = new Map<string, string>();
    for (const placeholder of [...appearance, ...remaining]) {
      const original = map.get(placeholder)!;
      const category = placeholderCategory(placeholder);
      const simple = isSimpleSecret(category, original) && isTerm?.(original) !== true;
      const named = this.#named.get(original);
      // One that comes as something else too is remembered from now on, under the name it has.
      if (named !== undefined && !simple) {
        this.#named.delete(original);
        this.#forward.set(original, named);
        this.#forwardKeys = undefined;
        this.#simpleChanged();
      }
      let sessionPlaceholder = named ?? this.#forward.get(original);
      if (sessionPlaceholder === undefined) {
        sessionPlaceholder = `${category}_${this.#next(category)}`;
        this.#simpleChanged();
        if (simple) this.#named.set(original, sessionPlaceholder);
        else {
          this.#forward.set(original, sessionPlaceholder);
          this.#forwardKeys = undefined;
        }
        this.#reverse.set(sessionPlaceholder, original);
        created?.push({ placeholder, category });
      }
      rename.set(placeholder, sessionPlaceholder);
      const extra = members?.[placeholder];
      if (extra !== undefined && extra.length > 0) {
        const known = this.#members.get(sessionPlaceholder) ?? new Set<string>();
        for (const category of extra) known.add(category);
        this.#members.set(sessionPlaceholder, known);
      }
    }
    return scanReplace(outputPrompt, rename, emitted);
  }

  /**
   * Reserve the placeholder-shaped words of `text` (`placeholderWords`, as typed and as sent) for
   * this session's lifetime: no new original is numbered with one of them. Every text a request is
   * handed is reserved, and an integration that sees one text at a time (a hook, the browser) builds
   * the session's view from them all. Bounded by `MAX_RESERVED`; past it the session is tainted.
   */
  reserve(text: string): void {
    const words = new Set<string>();
    placeholderWords(text, words);
    this.reserveWords(words);
  }

  /**
   * `reserve` for words already found (placeholder-shaped; a set, as Rust's and Python's are): each
   * new number (above its category's counter, not yet held) joins the set; one past the range, or
   * whose category is longer than `MAX_RESERVED_CATEGORY_BYTES`, is ignored. When they do not all
   * fit, the new words are taken in ascending (category, number) order, and each that finds the set
   * full taints instead.
   */
  reserveWords(words: ReadonlySet<string>): void {
    const fresh: [string, number][] = [];
    for (const word of words) {
      const cut = word.lastIndexOf('_');
      const digits = word.slice(cut + 1);
      if (digits.length > MAX_PLACEHOLDER_DIGITS) continue; // past the range: never a new name
      const category = word.slice(0, cut);
      const n = Number(digits);
      if (n <= (this.#counters.get(category) ?? 0) || this.#reserved.get(category)?.has(n))
        continue;
      // Past every term category's limit (ASCII: length is bytes): never issued, so never a new name.
      if (category.length > MAX_RESERVED_CATEGORY_BYTES) continue;
      fresh.push([category, n]);
    }
    const room = MAX_RESERVED - this.#reservedCount;
    let take = fresh;
    if (fresh.length > room) {
      fresh.sort(([a, m], [b, n]) => (a < b ? -1 : a > b ? 1 : m - n));
      take = fresh.slice(0, room);
      this.#literalsTainted = true;
    }
    for (const [category, n] of take) {
      let set = this.#reserved.get(category);
      if (set === undefined) this.#reserved.set(category, (set = new Set()));
      if (!set.has(n)) {
        set.add(n);
        this.#reservedCount += 1;
      }
    }
  }

  /**
   * Number `category` above `n` (a restarted sidecar's `begin`: the marks of what an earlier session
   * emitted); its reserved numbers at or below `n` leave the set.
   */
  begin(category: string, n: number): void {
    const top = Math.min(n, MAX_PLACEHOLDER_NUMBER);
    if (top <= (this.#counters.get(category) ?? 0)) return;
    this.#counters.set(category, top);
    const set = this.#reserved.get(category);
    if (set === undefined) return;
    for (const m of [...set])
      if (m <= top) {
        set.delete(m);
        this.#reservedCount -= 1;
      }
    if (set.size === 0) this.#reserved.delete(category);
  }

  /**
   * Whether a reserved word could not be recorded (`PLACEHOLDER_LITERALS_SIGNAL`): from then on no
   * placeholder is restored into tool-call arguments.
   */
  get literalsTainted(): boolean {
    return this.#literalsTainted;
  }

  /** The next number of `category`: its counter + 1, past every reserved number, which leave the set. */
  #next(category: string): number {
    const counter = this.#counters.get(category) ?? 0;
    const set = this.#reserved.get(category);
    let n = counter + 1;
    while (set?.has(n)) n += 1;
    if (n > MAX_PLACEHOLDER_NUMBER) throw new PlaceholdersExhausted();
    if (set !== undefined) {
      for (let passed = counter + 1; passed < n; passed++) set.delete(passed);
      this.#reservedCount -= n - counter - 1;
      if (set.size === 0) this.#reserved.delete(category);
    }
    this.#counters.set(category, n);
    return n;
  }

  /**
   * The categories of a placeholder's members (§4.5): its own, and those of every match its
   * original was the union of. Names only.
   */
  categoriesOf(placeholder: string): string[] {
    return [placeholderCategory(placeholder), ...(this.#members.get(placeholder) ?? [])];
  }

  /**
   * Known originals, but simple values → their session placeholders, applied to everything outgoing
   * (§4.4). With `emitted`, the placeholders substituted are added to it.
   */
  forward(text: string, emitted?: Set<string>): string {
    if (this.#forward.size === 0) return text;
    this.#forwardKeys ??= new KeySet(this.#forward.keys());
    return forwardText(text, this.#forward, emitted, this.#forwardKeys);
  }

  /**
   * `text` with every known original as its placeholder, simple values too: the assistant's own words
   * in the history, which no rule reads, so nothing else would hide a PIN its reply repeated; and a
   * tool call as the model may have written it, to see which names it could hold (never sent so).
   */
  withEveryName(text: string, emitted?: Set<string>): string {
    if (this.#named.size === 0) return this.forward(text, emitted);
    if (this.#every === undefined) {
      const map = new Map([...this.#named, ...this.#forward]);
      this.#every = { map, keys: new KeySet(map.keys()) };
    }
    return forwardText(text, this.#every.map, emitted, this.#every.keys);
  }

  /** The placeholder this session gave `original`. */
  nameOf(original: string): string | undefined {
    return this.#forward.get(original) ?? this.#named.get(original);
  }

  /**
   * A string of the assistant's tool call that nobody remembers (`WrittenCalls`): known originals →
   * their placeholders, and the simple ones that are numbers, wherever they stand.
   */
  forwardCall(text: string, emitted?: Set<string>): string {
    if (this.#named.size === 0) return this.forward(text, emitted);
    if (this.#inCalls === undefined) {
      const map = new Map([...[...this.#named].filter(([v]) => isNumber(v)), ...this.#forward]);
      this.#inCalls = { map, keys: new KeySet(map.keys()) };
    }
    return forwardText(text, this.#inCalls.map, emitted, this.#inCalls.keys);
  }

  /**
   * Where in `text` a simple value that is a word stands (`sunflower`), and its placeholder: in a tool
   * call one is hidden only where a word names it, or `function` would go from every file the model
   * wrote.
   */
  wordsIn(text: string): Placed[] {
    if (this.#words === undefined) {
      const map = new Map([...this.#named].filter(([v]) => !isNumber(v)));
      this.#words = { map, keys: new KeySet(map.keys()) };
    }
    return placesOf(text, this.#words.map, this.#words.keys);
  }

  #simpleChanged(): void {
    this.#every = undefined;
    this.#inCalls = undefined;
    this.#words = undefined;
  }

  /**
   * The restore dictionary for a set of placeholders the plugin emitted (§4.5): placeholder →
   * original for those the session knows. Restore never uses the whole reverse map — a placeholder
   * only a caller typed is never in the set. Radioactive: hand it straight to a `ReplyRestore`.
   */
  restoreDict(placeholders: Iterable<string>): Map<string, string> {
    const dict = new Map<string, string>();
    for (const placeholder of placeholders) {
      const original = this.#reverse.get(placeholder);
      if (original !== undefined) dict.set(placeholder, original);
    }
    return dict;
  }

  /** Whether the session has registered any placeholder yet (cheap check before restoring). */
  hasPlaceholders(): boolean {
    return this.#reverse.size > 0;
  }

  /** Whether this session knows the placeholder (no value is exposed). */
  hasPlaceholder(placeholder: string): boolean {
    return this.#reverse.has(placeholder);
  }

  static {
    mapsOf = (s) => ({ forward: new Map(s.#forward), reverse: new Map(s.#reverse) });
  }

  counts(): SessionCounts {
    const byCategory: Record<string, number> = {};
    for (const placeholder of this.#reverse.keys()) {
      const category = placeholderCategory(placeholder);
      byCategory[category] = (byCategory[category] ?? 0) + 1;
    }
    return { placeholders: this.#reverse.size, byCategory };
  }

  /** Forget everything. */
  clear(): void {
    this.#forward.clear();
    this.#named.clear();
    this.#simpleChanged();
    this.#reverse.clear();
    this.#counters.clear();
    this.#reserved.clear();
    this.#reservedCount = 0;
    this.#literalsTainted = false;
    this.#members.clear();
    this.#forwardKeys = undefined;
  }

  toJSON(): SessionCounts {
    return this.counts();
  }

  toString(): string {
    return `[Session ${this.#reverse.size} placeholders]`;
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return this.toString();
  }
}
