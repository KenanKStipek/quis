// The one-pass scan (`KeySet.matches`, an automaton over every key) finds exactly
// what trying `matchAt` at every position finds, on random dictionaries with long periodic keys,
// their prefixes and overlaps.

import { describe, expect, it } from 'vitest';
import { KeySet, codePoints, findMatches, scanReplace } from '../src/scan.js';

/** The length (scalar values) the random long periodic keys run past. */
const LONG_KEY = 64;

function lcg(seed: number): (n: number) => number {
  let x = BigInt(seed);
  return (n) => {
    x = (x * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
    return Number((x >> 33n) % BigInt(n));
  };
}

/** The scan as `matchAt` at every position, left to right. */
function byPositions(keys: KeySet, text: string[]): [number, string][] {
  const found: [number, string][] = [];
  let pos = 0;
  while (pos < text.length) {
    const key = keys.matchAt(text, pos);
    if (key === undefined) pos += 1;
    else {
      found.push([pos, key.text]);
      pos += key.cps.length;
    }
  }
  return found;
}

describe('the one-pass scan', () => {
  it('matches trying every position, long keys included', () => {
    const next = lcg(7);
    const alphabet = ['a', 'b', ' ', '@', 'é', '_', '-', '東', '😀', '\\', 'n'];
    const word = (len: number) =>
      Array.from({ length: len }, () => alphabet[next(alphabet.length)]).join('');
    for (let round = 0; round < 1_000; round++) {
      const keys: string[] = [];
      for (let k = 1 + next(6); k > 0; k--) {
        // A short word, or a long periodic one (a unit repeated past LONG_KEY, maybe with a tail).
        if (next(2) === 0) keys.push(word(1 + next(4)));
        else {
          const long =
            word(1 + next(3))
              .repeat(LONG_KEY)
              .slice(0, LONG_KEY + next(8)) + word(next(2));
          keys.push(long);
          // A longer key at the same start, or one that ends with this one.
          const pick = next(3);
          if (pick === 1) keys.push(long + word(1 + next(3)));
          if (pick === 2) keys.push(word(1 + next(3)) + long);
        }
      }
      // Text made of keys, their prefixes and noise, so long keys occur, overlap and nearly occur.
      let text = '';
      for (let p = next(8); p > 0; p--) {
        const key = keys[next(keys.length)];
        const pick = next(3);
        text += pick === 0 ? key : pick === 1 ? key.slice(0, next(key.length + 1)) : word(next(4));
      }
      const set = new KeySet(keys);
      const cps = codePoints(text);
      const found = set.matches(cps).map(([at, key]): [number, string] => [at, key.text]);
      expect(found, JSON.stringify({ keys, text })).toEqual(byPositions(set, cps));
      const dict = new Map(keys.map((k, i) => [k, `K_${i + 1}`]));
      expect(findMatches(text, dict)).toEqual(found.map(([, k]) => k));
      expect(scanReplace(text, dict, undefined, set)).toBe(scanReplace(text, dict));
    }
  });
});
