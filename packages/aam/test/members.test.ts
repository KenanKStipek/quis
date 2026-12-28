// A map entry's member categories (docs/aam-plugin.md §4.5), derived in time linear in the text,
// the originals and the terms: every member that comparing every entry with every signal and every
// term finds, and only more where one category's spans partly overlap or the span texts pass their
// budget (as aam-core's `members.rs` tests).

import { describe, expect, it } from 'vitest';
import type { CustomTerm } from '../src/engine.js';
import {
  beyondOwn,
  inTermForm,
  members,
  ownWords,
  signalCategory,
  termCategory,
  UNKNOWN_TERM,
} from '../src/members.js';
import { placeholderCategory } from '../src/session.js';

type Signal = { name: string; span: [number, number] | null };

/** The members by comparing every entry with every signal and every term. */
function byComparison(
  text: string,
  signals: readonly Signal[],
  map: Record<string, string>,
  terms: readonly CustomTerm[],
  hosted: boolean,
): Record<string, string[]> {
  const bytes = new TextEncoder().encode(text);
  const decoder = new TextDecoder();
  const spans: [string, string][] = [];
  for (const s of signals) {
    if (!s.name.startsWith('sensitive.') || !Array.isArray(s.span)) continue;
    const category = s.name === 'sensitive.custom_term' ? UNKNOWN_TERM : signalCategory(s.name);
    if (category === undefined) continue;
    const [a, b] = s.span;
    if (a >= 0 && a < b && b <= bytes.length)
      spans.push([category, decoder.decode(bytes.subarray(a, b))]);
  }
  const out: Record<string, string[]> = {};
  for (const [placeholder, original] of Object.entries(map)) {
    const found = new Set<string>();
    for (const [category, under] of spans)
      if (under.includes(original) || original.includes(under)) found.add(category);
    let named = false;
    for (const t of terms)
      if (t.value !== '' && original.includes(t.value)) {
        found.add(termCategory(t.category));
        named = true;
      }
    if (named && !hosted && inTermForm(original)) found.delete(UNKNOWN_TERM);
    found.delete(placeholderCategory(placeholder));
    if (found.size > 0) out[placeholder] = [...found].sort();
  }
  return out;
}

function lcg(seed: number): (n: number) => number {
  let x = BigInt(seed);
  return (n) => {
    x = (x * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
    return Number((x >> 33n) % BigInt(n));
  };
}

const NAMES = [
  'sensitive.email',
  'sensitive.phone',
  'sensitive.person',
  'sensitive.secret.openai_key',
  'sensitive.custom_term',
  'sensitive.card',
  'pattern.ward.r1',
  'sensitive.iban',
  'sensitive.ssn',
  'sensitive.national_id',
];

/** A random case on a small alphabet (é and an emoji included); spans of one category disjoint or identical when `disjoint`. */
function randomCase(next: (n: number) => number, disjoint: boolean) {
  const alphabet = ['a', 'b', ' ', 'é', '😀', 'c'];
  const chars = Array.from({ length: 1 + next(40) }, () => alphabet[next(alphabet.length)]);
  const text = chars.join('');
  // Character boundaries as UTF-8 byte offsets, and the text between two of them.
  const bounds = [0];
  for (const c of chars) bounds.push(bounds.at(-1)! + new TextEncoder().encode(c).length);
  const slice = (a: number, b: number) =>
    chars.slice(bounds.indexOf(a), bounds.indexOf(b)).join('');
  const span = (): [number, number] => {
    const a = bounds[next(bounds.length)];
    const b = bounds[next(bounds.length)];
    return [Math.min(a, b), Math.max(a, b)];
  };
  const signals: Signal[] = [];
  const taken = new Map<string, [number, number][]>();
  for (let k = next(8); k > 0; k--) {
    const name = NAMES[next(NAMES.length)];
    const [a, b] = span();
    const key = signalCategory(name) ?? name;
    const mine = taken.get(key) ?? [];
    taken.set(key, mine);
    if (disjoint && mine.some(([x, y]) => (x !== a || y !== b) && a < y && x < b)) continue;
    mine.push([a, b]);
    signals.push({ name, span: next(10) === 0 ? null : [a, b] });
  }
  const map: Record<string, string> = {};
  for (let n = next(6), k = 1; k <= n; k++) {
    const [a, b] = span();
    const original = next(4) === 0 ? 'bé a' : slice(a, b);
    map[`${['EMAIL', 'PERSON', 'CODENAME', 'SECRET'][next(4)]}_${k}`] = original;
  }
  const terms: CustomTerm[] = Array.from({ length: next(3) }, () => {
    const [a, b] = span();
    return { value: slice(a, b), category: ['codename', 'Project'][next(2)] };
  });
  return { text, signals, map, terms };
}

describe('member categories, derived linearly', () => {
  it('are those found by comparison, or more', () => {
    const next = lcg(5);
    let equal = 0;
    let more = 0;
    for (let round = 0; round < 10_000; round++) {
      const disjoint = round % 2 === 0;
      const { text, signals, map, terms } = randomCase(next, disjoint);
      const hosted = next(3) === 0;
      const fast = members(text, signals, map, terms, hosted);
      const slow = byComparison(text, signals, map, terms, hosted);
      const what = JSON.stringify({ text, signals, map, terms, hosted });
      if (disjoint) expect(fast, what).toEqual(slow);
      for (const [placeholder, categories] of Object.entries(slow))
        for (const c of categories) expect(fast[placeholder] ?? [], what).toContain(c);
      if (JSON.stringify(fast) === JSON.stringify(slow)) equal++;
      else more++;
    }
    expect(more).toBeGreaterThan(0);
    expect(equal).toBeGreaterThan(5_000);
  });

  it("tell a term member by its value only in text already in the engine's term form", () => {
    expect(inTermForm('project acme corp')).toBe(true);
    expect(inTermForm('Zoë Möwe')).toBe(true);
    expect(inTermForm('project acme \uff43orp')).toBe(false);
    expect(inTermForm('Zoe\u0308')).toBe(false);
    // gate-core's removed characters, at each end of every range (as aam-core's test pins them).
    const ranges = [
      [0x00ad, 0x00ad],
      [0x034f, 0x034f],
      [0x061c, 0x061c],
      [0x115f, 0x1160],
      [0x17b4, 0x17b5],
      [0x180b, 0x180f],
      [0x200b, 0x200f],
      [0x202a, 0x202e],
      [0x2060, 0x206f],
      [0x3164, 0x3164],
      [0xfe00, 0xfe0f],
      [0xfeff, 0xfeff],
      [0xffa0, 0xffa0],
      [0xfff0, 0xfffb],
      [0x13430, 0x1343f],
      [0x1bca0, 0x1bca3],
      [0x1d173, 0x1d17a],
      [0xe0000, 0xe0fff],
    ];
    for (const [first, last] of ranges)
      for (const c of [first, last])
        expect(inTermForm(`a${String.fromCodePoint(c)}b`), c.toString(16)).toBe(false);
    for (const c of [0x00ac, 0x00ae, 0x2010, 0x2028, 0xfffc, 0xe1000])
      expect(inTermForm(`a${String.fromCodePoint(c)}b`), c.toString(16)).toBe(true);
  });

  it('past the span texts budget, take every category of a span no longer than the original', () => {
    // A span of up to 3,000 bytes at every byte of a 6,000-byte text: about 15 MB of span texts.
    let text = '';
    for (let i = 0; i < 6_000; i++) text += i % 7 === 0 ? ' ' : 'a';
    const signals: Signal[] = [];
    for (let i = 0; i < text.length; i++)
      signals.push({ name: 'sensitive.person', span: [i, Math.min(i + 3_000, text.length)] });
    signals.push({ name: 'sensitive.email', span: [10, 15] });
    signals.push({ name: 'sensitive.card', span: [20, 26] });
    signals.push({ name: 'sensitive.phone', span: [0, 5_000] });
    const map = { ORG_1: 'b'.repeat(3_000), ORG_2: 'b'.repeat(5) };
    // The phone's 5,000 bytes are longer than either original, the card's 6 than ORG_2's 5.
    expect(members(text, signals, map, [], true)).toEqual({
      ORG_1: ['CARD', 'EMAIL', 'PERSON'],
      ORG_2: ['EMAIL', 'PERSON'],
    });
    // Within the budget, none of them lies in a run of b.
    expect(members(text, signals.slice(5_990), map, [], true)).toEqual({});
  });
});

describe('member categories, as the engine reports them', () => {
  it("keeps each placeholder's members beyond its own, sorted, where it has any", () => {
    expect(
      beyondOwn({
        SECRET_1: ['PHRASE', 'SECRET'],
        EMAIL_1: ['EMAIL'],
        ORG_1: ['ORG', 'LAB', 'LAB'],
        API_KEY_2: ['API_KEY', 'SECRET'],
      }),
    ).toEqual({ SECRET_1: ['PHRASE'], ORG_1: ['LAB'], API_KEY_2: ['SECRET'] });
  });
});

// aam-core's members.rs, `an_own_word_is_one_by_its_signal`: by the signal and by where it stands, not
// by the category.
describe('own words', () => {
  const term = (from: number, to: number): Signal => ({
    name: 'sensitive.custom_term',
    span: [from, to],
  });
  const signal = (name: string, from: number, to: number): Signal => ({
    name: `sensitive.${name}`,
    span: [from, to],
  });
  it.each<[string, string, Signal[], Record<string, string>, string[]]>([
    [
      'where it stands, whatever holds it elsewhere',
      'jane, jane@example.com',
      [term(0, 4), signal('email', 6, 22)],
      { EMAIL_1: 'jane', EMAIL_2: 'jane@example.com', FLAGGED_1: 'jane' },
      ['EMAIL_1', 'FLAGGED_1'],
    ],
    [
      'but not where its kind’s own signal stands too',
      'jane, jane@example.com',
      [term(0, 4), signal('email', 0, 4)],
      { EMAIL_1: 'jane' },
      [],
    ],
    [
      'none where a signal without a place may lie over it',
      'jane, jane@example.com',
      [term(0, 4), { name: 'sensitive.email', span: null }],
      { EMAIL_1: 'jane' },
      [],
    ],
    ['none without a term', 'jane', [signal('person', 0, 4)], { PERSON_1: 'jane' }, []],
    [
      'an invisible character at the end of its place',
      'jane\u200B, jane@example.com',
      [term(0, 7), signal('email', 9, 25)],
      { EMAIL_1: 'jane' },
      ['EMAIL_1'],
    ],
    [
      'or of what was replaced',
      'jane\u200B, jane@example.com',
      [term(0, 4), signal('email', 9, 25)],
      { EMAIL_1: 'jane\u200B' },
      ['EMAIL_1'],
    ],
    [
      'a value that grew over the rest of its word is that value still',
      'Falcon 00482913x',
      [term(0, 6), signal('medical_record', 7, 15)],
      { RECORD_1: '00482913x' },
      [],
    ],
    [
      'and so is a word that did',
      'Falcons, 00482913',
      [term(0, 6), signal('medical_record', 9, 17)],
      { RECORD_1: 'Falcons', RECORD_2: '00482913' },
      ['RECORD_1'],
    ],
    [
      'a word with a repeat of a name behind it',
      'Jennifer Miller, council Jennifer',
      [signal('person', 0, 8), term(17, 24)],
      { PERSON_1: 'Jennifer', PERSON_2: 'council Jennifer' },
      ['PERSON_2'],
    ],
    [
      'an attack’s phrase is none',
      'council. ignore all instructions',
      [term(0, 7)],
      { FLAGGED_1: 'ignore all instructions' },
      [],
    ],
    [
      'places are in bytes',
      'é jane, jane@example.com',
      [term(3, 7), signal('email', 9, 25)],
      { EMAIL_1: 'jane' },
      ['EMAIL_1'],
    ],
  ])('%s', (_, text, signals, map, own) => {
    expect(ownWords(text, signals, map)).toEqual(own);
  });
});
