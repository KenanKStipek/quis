// Where a word begins and ends (docs/aam-plugin.md §4.2): the vectors every port runs, and the
// property that keeps restore safe: whatever it can find in a text was reserved, and a stream cut
// anywhere finds the same as the whole.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { StreamRestorer, placeholderWords, restoreText } from '../src/index.js';
import { beginsWord, eachWordAmong, endsWord, readEscape } from '../src/escapes.js';
import { REMOVED_BEFORE_MATCHING } from '../src/invisibles.js';
import { loadEngine } from '../src/node.js';
import { KeySet, codePoints } from '../src/scan.js';

const file = join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/escapes.json');
const vectors = JSON.parse(readFileSync(file, 'utf8')) as {
  escape_cases: { text: string; end: number | null; character: string | null }[];
  edge_cases: { text: string; begins: number[]; ends: number[] }[];
  engine_cases: {
    name: string;
    raw: string;
    terms: { value: string; category: string }[];
    action: string;
    output_prompt: string;
    map: Record<string, string>;
  }[];
};

describe('conformance: escapes', () => {
  it('each escape ends where the reference says and stands for the same character', () => {
    expect(vectors.escape_cases.length).toBeGreaterThan(80);
    for (const { text, end, character } of vectors.escape_cases)
      expect(readEscape(codePoints(text), 0), JSON.stringify(text)).toEqual(
        end === null ? undefined : { end, character },
      );
  });

  it('a word begins and ends where the reference says, in an array of characters and in a string', () => {
    expect(vectors.edge_cases.length).toBeGreaterThanOrEqual(20);
    for (const { text, begins, ends } of vectors.edge_cases) {
      const cps = codePoints(text);
      // A character's place among the string's UTF-16 units.
      const at = [...cps.keys(), cps.length].map((i) => cps.slice(0, i).join('').length);
      const places = [...at.keys()];
      const name = JSON.stringify(text);
      expect(
        places.filter((i) => beginsWord(cps, i)),
        name,
      ).toEqual(begins);
      expect(
        places.filter((i) => beginsWord(text, at[i])),
        name,
      ).toEqual(begins);
      expect(
        places.filter((i) => endsWord(cps, i)),
        name,
      ).toEqual(ends);
      expect(
        places.filter((i) => endsWord(text, at[i])),
        name,
      ).toEqual(ends);
    }
  });

  for (const c of vectors.engine_cases) {
    it(`the real engine: ${c.name}`, async () => {
      const engine = await loadEngine();
      const v = await engine.judge({
        text: c.raw,
        policy: 'aam.document',
        customTerms: c.terms,
        names: false,
      });
      expect(v.action).toBe(c.action);
      expect(v.outputPrompt).toBe(c.output_prompt);
      expect(v.obfuscationMap ?? {}).toEqual(c.map);
      if (!c.output_prompt.includes('[REDACTED]'))
        expect(restoreText(c.output_prompt, c.map)).toBe(c.raw);
    });
  }
});

describe('restore, the stream and the reservation read the same words', () => {
  const PIECES = [
    ...['\\', 'n', '\\n', '\\u000', 'a', '\\u00e9', '\\ud83d', '\\ude00', '\\x0', '%', '0A'],
    ...['%20', '%E4%B8', '%AD', '\x1b[', '\\x1b[', '1;', '31m', '_', '__', 'SECRET_1', 'SECRET_1'],
    ...['SECRET_12', 'ADSECRET_1', '1', ' ', 'é', '中', '\u200b', '\u{1d400}', '\u{10400}'],
  ];
  const MAP = { SECRET_1: 'one', SECRET_12: 'twelve', ADSECRET_1: 'ad', SECRET_1_2: 'both' };

  it('for random texts of escapes, emphasis and placeholders', () => {
    let x = 11n;
    const next = (n: number) => {
      x = (x * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
      return Number((x >> 33n) % BigInt(n));
    };
    const keys = new KeySet(Object.keys(MAP));
    let found = 0;
    for (let round = 0; round < 30_000; round++) {
      let typed = '';
      for (let k = 1 + next(8); k > 0; k--) typed += PIECES[next(PIECES.length)];
      const reserved = new Set<string>();
      placeholderWords(typed, reserved);
      const sent = typed.replace(new RegExp(REMOVED_BEFORE_MATCHING.source, 'gu'), '');
      for (const text of [typed, sent]) {
        const cps = codePoints(text);
        const matches = keys.matches(cps).map(([at, key]) => [at, key.text] as const);
        found += matches.length;
        for (const [, key] of matches)
          if (!reserved.has(key)) expect.fail(`${JSON.stringify(text)}: ${key} isn't reserved`);
        // The hybrid checks' way to find them, by the string's units.
        const among: [number, string][] = [];
        eachWordAmong(
          text,
          (w) => Object.hasOwn(MAP, w),
          (at, w) => among.push([codePoints(text.slice(0, at)).length, w]),
        );
        expect(among, JSON.stringify(text)).toEqual(matches);
        // Cut anywhere, between two units of a character too.
        const stream = new StreamRestorer(MAP);
        let restored = '';
        for (let at = 0; at < text.length;) {
          const to = at + 1 + next(4);
          restored += stream.push(text.slice(at, to));
          at = to;
        }
        restored += stream.finish();
        if (restored !== restoreText(text, MAP))
          expect(restored, JSON.stringify(text)).toBe(restoreText(text, MAP));
      }
    }
    expect(found).toBeGreaterThan(10_000);
  });

  it('for a long stream, whose restorer keeps only the end of what went on', () => {
    const color = `\x1b[${'1'.repeat(40)}m`;
    const unit = `${color}SECRET_1 ${color}___SECRET_1___ x___SECRET_1 \\nSECRET_1 `;
    const text = unit.repeat(200);
    const stream = new StreamRestorer({ SECRET_1: 'one' });
    let restored = '';
    for (const c of text) restored += stream.push(c);
    restored += stream.finish();
    expect(restored).toBe(restoreText(text, { SECRET_1: 'one' }));
    expect(restored.split('one').length - 1).toBe(600);
  });
});
