// Which characters make a word (docs/aam-plugin.md §4.2): gate-core's committed table.

import { WORD_CHAR_RANGES_HEX } from './word-chars.js';

/** gate-core's word-character table (word-chars.ts, generated): range starts and ends. */
const [WORD_STARTS, WORD_ENDS] = (() => {
  const pairs = WORD_CHAR_RANGES_HEX.split(' ');
  const starts = new Uint32Array(pairs.length);
  const ends = new Uint32Array(pairs.length);
  pairs.forEach((pair, i) => {
    const [a, b] = pair.split('-');
    starts[i] = parseInt(a, 16);
    ends[i] = parseInt(b, 16);
  });
  return [starts, ends];
})();

/** The word-character table as inclusive `[start, end]` ranges (tests compare it with the JSON). */
export function wordCharRanges(): [number, number][] {
  return Array.from(WORD_STARTS, (start, i) => [start, WORD_ENDS[i]]);
}

/**
 * A word character for the boundary rule (one scalar value): `_` and every letter or digit of a
 * script written with spaces, accented ones included — gate-core's committed table
 * (word-chars.ts, the same ranges as conformance/aam/word_chars.json), never this runtime's
 * Unicode tables.
 */
export function isWord(ch: string | undefined): boolean {
  if (ch === undefined) return false;
  const c = ch.codePointAt(0)!;
  if (ch.length !== (c > 0xffff ? 2 : 1)) return false;
  return isWordCodePoint(c);
}

/** `isWord` for one scalar value (or a lone surrogate's code unit). */
export function isWordCodePoint(c: number): boolean {
  if (c < 0x80)
    return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
  let lo = 0;
  let hi = WORD_STARTS.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (WORD_STARTS[mid] <= c) lo = mid + 1;
    else hi = mid;
  }
  return lo > 0 && c <= WORD_ENDS[lo - 1];
}
