// The originals check finds a piece's originals in one pass over it (`allTextOf`), so a hostile
// answer's many short originals cost their own length each, not a search of the piece each. It must
// answer exactly what `includes` answers.

import { describe, expect, it } from 'vitest';
import { allTextOf } from '../src/hosted.js';

/** A seeded LCG, so every run draws the same strings. */
function lcg(seed: number): (n: number) => number {
  let x = BigInt(seed);
  return (n) => {
    x = (x * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
    return Number((x >> 33n) % BigInt(n));
  };
}

describe('allTextOf: the one pass the originals are found in', () => {
  it('answers what includes answers, on random pieces and originals', () => {
    // Few letters, so most short strings stand in the piece and many long ones nearly do; astral
    // characters and lone surrogates, since `includes` compares UTF-16 units.
    const alphabets = [
      ['a', 'b'],
      ['a', 'b', 'c', '[', ']', ' '],
      ['a', 'é', '𝒜', '\uD835', '\uDC9C', 'R'],
      ['[REDACTED]', 'EMAIL_1', 'a', ' ', ','],
    ];
    const next = lcg(23);
    const draw = (alphabet: string[], n: number) =>
      Array.from({ length: n }, () => alphabet[next(alphabet.length)]).join('');
    let checked = 0;
    let found = 0;
    let sets = 0;
    let setsFound = 0;
    for (let round = 0; round < 400; round++) {
      const alphabet = alphabets[round % alphabets.length];
      const piece = draw(alphabet, next(200));
      const originals = [
        ...Array.from({ length: 40 }, () => draw(alphabet, 1 + next(8))),
        // Stretches of the piece, and the same one character longer.
        ...Array.from({ length: 20 }, () => {
          const at = next(piece.length + 1);
          const stretch = piece.slice(at, at + 1 + next(30));
          return next(2) === 0 ? stretch : stretch + draw(alphabet, 1);
        }),
        piece,
        `${piece}a`,
      ];
      for (const original of originals) {
        const want = piece.includes(original);
        expect(allTextOf(piece, [original]), JSON.stringify([piece, original])).toBe(want);
        checked += 1;
        if (want) found += 1;
      }
      // Sets of originals, in one pass: true exactly when every one stands in the piece.
      for (let k = 0; k < 10; k++) {
        const set = Array.from({ length: 1 + next(6) }, () => originals[next(originals.length)]);
        const want = set.every((original) => piece.includes(original));
        expect(allTextOf(piece, set), JSON.stringify([piece, set])).toBe(want);
        sets += 1;
        if (want) setsFound += 1;
      }
    }
    // Both answers are well represented.
    expect(found).toBeGreaterThan(checked / 4);
    expect(checked - found).toBeGreaterThan(checked / 4);
    expect(setsFound).toBeGreaterThan(sets / 10);
    expect(sets - setsFound).toBeGreaterThan(sets / 4);
  });

  it('holds the empty piece, the empty string and no strings', () => {
    expect(allTextOf('', [''])).toBe(true);
    expect(allTextOf('', ['a'])).toBe(false);
    expect(allTextOf('ab', [''])).toBe(true);
    expect(allTextOf('ab', [])).toBe(true);
  });
});
