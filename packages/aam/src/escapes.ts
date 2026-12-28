// Where a word begins and ends (docs/aam-plugin.md §4.2): the one edge rule for all that reads whole
// words, as gate-core has it (apps/gate/gate-core/src/escapes.rs): the scan (restore, forward
// mapping, session renaming), the stream's restorer, what a session reserves, and the hybrid
// checks. conformance/aam/escapes.json holds the ports to one another.
//
// A word character before a word is part of a longer word, and the last letter or digit of an escape
// isn't: `"\nEMAIL_1"` in JSON, code and logs, `%0AEMAIL_1` in an address, a terminal's color. Nor
// are the one to three `_` of Markdown's emphasis (`_EMAIL_1_`).
//
// Offsets are indexes of what is read: a string's UTF-16 units, or an array's characters.

import { isWord, isWordCodePoint } from './words.js';

/** A text read by index: a string, or an array of characters. */
type Chars = ArrayLike<string>;

/** How far before a place an escape that ends there may start: more than the longest one. */
const ESCAPE_REACH = 64;
/** The most of a color's numbers. */
const COLOR_NUMBERS = 40;
/** The most `_` of Markdown's emphasis. */
export const EMPHASIS_MARKS = 3;
/** How much of what stands before a place decides whether a word begins there. */
export const EDGE_REACH = ESCAPE_REACH + EMPHASIS_MARKS + 1;

const LETTERS: Readonly<Record<string, string>> = { n: '\n', r: '\r', t: '\t', f: '\f' };

function hex(text: Chars, at: number, n: number): number | undefined {
  let value = 0;
  for (let i = at; i < at + n; i++) {
    const c = i < text.length ? text[i] : '';
    const digit = c.length === 1 ? '0123456789abcdef'.indexOf(c.toLowerCase()) : -1;
    if (digit < 0) return undefined;
    value = value * 16 + digit;
  }
  return value;
}

/** Where the terminal's control sequence ends whose `[` stands at `at`, behind ESC. */
function color(text: Chars, at: number): number | undefined {
  if (text[at] !== '[') return undefined;
  let i = at + 1;
  while (i < text.length && text[i] >= '0' && text[i] <= '?' && text[i].length === 1) i++;
  if (i - at - 1 > COLOR_NUMBERS || i >= text.length) return undefined;
  return /^[A-Za-z]$/.test(text[i]) ? i + 1 : undefined;
}

function slashes(text: Chars, at: number): number {
  while (text[at] === '\\') at++;
  return at;
}

type Unit = (at: number) => readonly [end: number, value: number] | undefined;

/** The character whose bytes are written one by one from `at`, `unit` reading each: ASCII, or as UTF-8 has it. */
function bytes(at: number, unit: Unit): [number, number] | undefined {
  const first = unit(at);
  if (first === undefined) return undefined;
  let [end, value] = first;
  if (value < 0x80) return [end, value];
  const more = value < 0xc2 ? 0 : value < 0xe0 ? 1 : value < 0xf0 ? 2 : value < 0xf5 ? 3 : 0;
  if (more === 0) return undefined;
  value &= 0x3f >> more;
  for (let k = 0; k < more; k++) {
    const next = unit(end);
    if (next === undefined || next[1] < 0x80 || next[1] > 0xbf) return undefined;
    end = next[0];
    value = value * 64 + (next[1] & 0x3f);
  }
  // Written longer than it has to be, a surrogate, or past the last character.
  if (value < [0, 0x80, 0x800, 0x10000][more] || value > 0x10ffff) return undefined;
  return value >= 0xd800 && value < 0xe000 ? undefined : [end, value];
}

/**
 * The escape that starts at `at` of `text`: where it ends, and the character it stands for (a color
 * of a terminal: a space). Undefined for none, and for an ASCII letter, digit or `_` written as one
 * (`\u0069gnore`): that is a text in disguise, which the engine looks for by another check.
 * `conformance/aam/reference.py`'s `read_escape` says which there are.
 */
export function readEscape(
  text: Chars,
  at: number,
): { end: number; character: string } | undefined {
  let found: [number, number] | undefined;
  const first = text[at];
  if (first === '\x1b') {
    const end = color(text, at + 1);
    return end === undefined ? undefined : { end, character: ' ' };
  }
  if (first === '%') {
    found = bytes(at, (i) => {
      const value = text[i] === '%' ? hex(text, i + 1, 2) : undefined;
      return value === undefined ? undefined : [i + 3, value];
    });
  } else if (first === '\\') {
    // `\\n` is JSON in JSON.
    const kind = slashes(text, at);
    const c = kind < text.length ? text[kind] : '';
    if (c in LETTERS) found = [kind + 1, LETTERS[c].charCodeAt(0)];
    else if (c === '"' || c === "'" || c === '/') found = [kind + 1, c.charCodeAt(0)];
    else if (c === 'e' || c === 'E') {
      const end = color(text, kind + 1);
      return end === undefined ? undefined : { end, character: ' ' };
    } else if (c === 'x') {
      found = bytes(at, (i) => {
        const x = slashes(text, i);
        const value = x > i && text[x] === 'x' ? hex(text, x + 1, 2) : undefined;
        return value === undefined ? undefined : [x + 3, value];
      });
      const value = hex(text, kind + 1, 2);
      // Latin-1, as JavaScript has it.
      if (found === undefined && value !== undefined) found = [kind + 3, value];
    } else if (c >= '0' && c <= '3' && c.length === 1) {
      found = bytes(at, (i) => {
        const from = slashes(text, i);
        let value = 0;
        for (let k = from; k < from + 3; k++) {
          const d = k < text.length && text[k].length === 1 ? text[k].charCodeAt(0) - 48 : -1;
          if (d < 0 || d > (k === from ? 3 : 7)) return undefined;
          value = value * 8 + d;
        }
        return from > i ? [from + 3, value] : undefined;
      });
    } else if (c === 'u' && text[kind + 1] === '{') {
      let close = kind + 2;
      while (close < kind + 9 && hex(text, close, 1) !== undefined) close++;
      const digits = close - kind - 2;
      if (digits >= 1 && digits <= 6 && text[close] === '}') {
        const value = hex(text, kind + 2, digits)!;
        if (value <= 0x10ffff && !(value >= 0xd800 && value < 0xe000)) found = [close + 1, value];
      }
    } else if (c === 'u') {
      let value = hex(text, kind + 1, 4);
      if (value !== undefined) {
        let end = kind + 5;
        if (value >= 0xd800 && value < 0xdc00) {
          const u = slashes(text, end);
          const low = u > end && text[u] === 'u' ? hex(text, u + 1, 4) : undefined;
          if (low !== undefined && low >= 0xdc00 && low < 0xe000) {
            end = u + 5;
            value = 0x10000 + (value - 0xd800) * 0x400 + (low - 0xdc00);
          }
        }
        found = [end, value >= 0xd800 && value < 0xe000 ? 0xfffd : value];
      }
    }
  }
  if (found === undefined) return undefined;
  const [end, value] = found;
  const colored = value === 0x1b ? color(text, end) : undefined;
  if (colored !== undefined) return { end: colored, character: ' ' };
  if (value < 0x80 && isWordCodePoint(value)) return undefined;
  return { end, character: String.fromCodePoint(value) };
}

function startsEscape(c: string): boolean {
  return c === '\\' || c === '%' || c === '\x1b';
}

/** Whether an escape ends at `at` that stands for no word character, wherever it starts. */
function behindEscape(text: Chars, at: number): boolean {
  for (let i = Math.max(0, at - ESCAPE_REACH); i < at; i++) {
    if (!startsEscape(text[i])) continue;
    const found = readEscape(text, i);
    if (found?.end === at && !isWord(found.character)) return true;
  }
  return false;
}

/** Whether the character before `at` is a word character. */
function wordBefore(text: Chars, at: number): boolean {
  if (at <= 0) return false;
  const c = text[at - 1];
  const unit = c.charCodeAt(0);
  // A string has a character past U+FFFF as two units.
  if (c.length === 1 && unit >= 0xdc00 && unit < 0xe000 && at > 1) return isWord(text[at - 2] + c);
  return isWord(c);
}

/** Whether the character at `at` is a word character. */
function wordAt(text: Chars, at: number): boolean {
  const c = text[at];
  const unit = c.charCodeAt(0);
  const pair = c.length === 1 && unit >= 0xd800 && unit < 0xdc00 && at + 1 < text.length;
  return isWord(pair ? c + text[at + 1] : c);
}

/**
 * Whether a word may begin at `at`: no word character stands before it, but for the end of an escape
 * that stands for none (`\nEMAIL_1`), and for one to three `_`, Markdown's emphasis, that no word
 * stands before (`_EMAIL_1_`).
 */
export function beginsWord(text: Chars, at: number): boolean {
  if (!wordBefore(text, at) || behindEscape(text, at)) return true;
  let from = at;
  while (from > 0 && at - from <= EMPHASIS_MARKS && text[from - 1] === '_') from--;
  if (from === at || at - from > EMPHASIS_MARKS) return false;
  return !wordBefore(text, from) || behindEscape(text, from);
}

/**
 * Whether a word may end at `at`: no word character stands behind it, but for one to three `_` that
 * no word stands behind. Where the end of `text` decides it, `atEnd` says so (in a stream the next
 * character is unknown).
 */
export function endsWord(text: Chars, at: number, atEnd = true): boolean {
  let to = at;
  while (to < text.length && to - at <= EMPHASIS_MARKS && text[to] === '_') to++;
  if (to - at > EMPHASIS_MARKS) return false;
  return to >= text.length ? atEnd : !wordAt(text, to);
}

type Each = (start: number, word: string) => void;

/**
 * The run of word characters `text[start, end)`, and each way to read a word of it that an edge
 * allows: as it stands, and from where an escape ends in it, both without the one to three `_`
 * around it, in the order in which the scan would find them. A word that starts and ends with a
 * letter or a digit, a placeholder, is in `text` for the scan exactly where it is one of these.
 */
export function wordsOfRun(text: string, start: number, end: number, each: Each): void {
  let to = end;
  while (to > start && text[to - 1] === '_') to--;
  if (end - to > EMPHASIS_MARKS) to = end;
  const word = (begin: number) => {
    let from = begin;
    while (from < end && text[from] === '_') from++;
    if (from - begin > EMPHASIS_MARKS) from = begin;
    if (from < to) each(from, text.slice(from, to));
  };
  word(start);
  // An escape starts outside of the run it ends in, so those that end in one run end at one place.
  for (let i = Math.max(0, start - ESCAPE_REACH); i < start; i++) {
    if (!startsEscape(text[i])) continue;
    const found = readEscape(text, i);
    if (found !== undefined && found.end > start && found.end < end && !isWord(found.character)) {
      word(found.end);
      return;
    }
  }
}

/** Each word of `text`, every way to read it (`wordsOfRun`), with its index. */
export function eachWord(text: string, each: Each): void {
  let start = -1;
  for (let i = 0; i < text.length;) {
    const c = text.charCodeAt(i);
    const cp = c < 0x80 ? c : text.codePointAt(i)!;
    if (isWordCodePoint(cp)) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      wordsOfRun(text, start, i, each);
      start = -1;
    }
    i += cp > 0xffff ? 2 : 1;
  }
  if (start >= 0) wordsOfRun(text, start, text.length, each);
}

/**
 * The words of `text` that `isOne` knows, in order and none over another: what the scan finds
 * (`findMatches`) for a set of placeholders, with one pass and a lookup for each run of word
 * characters, linear in the text.
 */
export function eachWordAmong(text: string, isOne: (word: string) => boolean, each: Each): void {
  let end = 0;
  eachWord(text, (start, word) => {
    if (start < end || !isOne(word)) return;
    end = start + word.length;
    each(start, word);
  });
}
