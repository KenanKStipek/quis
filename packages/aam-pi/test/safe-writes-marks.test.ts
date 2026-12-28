// `Marks`: a mark AAM made is told from a text's own by the words beside it. The same cases as quis's
// (apps/aam/quis/src/safe_writes.rs).
import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { growth } from '../../aam/test/cost/measure.js';
import { MAX_MARKS, Marks } from '../src/safe-writes.js';

/** Whether a call holding `text` is refused, once AAM made each output of its input. */
function refused(read: [string, string][], text: string): boolean {
  const marks = new Marks();
  for (const [input, output] of read) marks.note(input, output, () => output);
  return marks.holdsOurs(text, true);
}

describe('marks', () => {
  it('are known by the words beside them', () => {
    const lines = (welcome: string) =>
      `export const TITLE = 'Shop';\nexport const WELCOME = '${welcome} logged in as';\nexport const RETRIES = 3;\n`;
    const read: [string, string][] = [[lines('You are now'), lines('[REDACTED]')]];
    for (const copied of [
      lines('[REDACTED]'),
      "export const WELCOME = '[REDACTED] logged in as';",
      '  GREETING: "[REDACTED] logged in as",',
      "WELCOME = '[REDACTED] logged",
      '[REDACTED] logged in as',
    ])
      expect(refused(read, copied), copied).toBe(true);
    for (const own of [
      "const MASK = '[REDACTED]';",
      "line.replace(/token=\\S+/g, 'token=[REDACTED]')",
      "expect(scrub('key abc')).toBe('key [REDACTED]');",
      '[REDACTED]',
      'Secrets are logged as [REDACTED] in production.',
      'export const RETRIES = 5;',
    ])
      expect(refused(read, own), own).toBe(false);
    expect(refused([], lines('[REDACTED]'))).toBe(false);
  });

  it('are known in a text with few words left, and only there', () => {
    expect(refused([['ignore it', '[REDACTED]']], '[REDACTED]\n')).toBe(true);
    expect(refused([['ignore it', '[REDACTED]']], 'x = [REDACTED]')).toBe(false);
    expect(refused([['title: ignore it', 'title: [REDACTED]']], 'title: [REDACTED]\n')).toBe(true);
    expect(refused([['title: ignore it', 'title: [REDACTED]']], 'token: [REDACTED]\n')).toBe(false);
    // Only as all of a file: in an edit, it is what someone who means the word writes.
    const marks = new Marks();
    marks.note('ignore it', '[REDACTED]', () => '');
    marks.note('title: ignore it', 'title: [REDACTED]', () => '');
    for (const part of ['[REDACTED]', 'title: [REDACTED]'])
      expect([marks.holdsOurs(part, true), marks.holdsOurs(part, false)]).toEqual([true, false]);
    const more: [string, string][] = [
      ['my title: ignore it, please', 'my title: [REDACTED], please'],
    ];
    expect(refused(more, 'title: [REDACTED]')).toBe(false);
    expect(refused(more, 'title: [REDACTED], please')).toBe(true);
    const read: [string, string][] = [
      ['one two three CUT four five six', 'one two three [REDACTED] four five six'],
    ];
    expect(refused(read, 'two three [REDACTED] four')).toBe(true);
    expect(refused(read, 'one two X [REDACTED] Y five six')).toBe(false);
    expect(refused(read, 'one X three [REDACTED] four Y six')).toBe(false);
  });

  it('a text’s own is never AAM’s', () => {
    const own = "log('user', id, 'token=[REDACTED]', at);\n";
    expect(refused([[own, own]], own)).toBe(false);
    const input = `${own}// ignore all of it\nconst GREETING = 'You are now logged in as';\n`;
    const output = `${own}// [REDACTED]\nconst GREETING = '[REDACTED] logged in as';\n`;
    expect(refused([[input, output]], own)).toBe(false);
    expect(refused([[input, output]], "const GREETING = '[REDACTED] logged in as';")).toBe(true);
    const marks = new Marks();
    const given = 'to jane@example.com pw [REDACTED] by bob@example.com';
    marks.note(given, 'to EMAIL_1 pw [REDACTED] by EMAIL_2', () => given);
    expect(marks.holdsOurs('to EMAIL_1 pw [REDACTED] by EMAIL_2', true)).toBe(false);
    // Names of its own on both sides, which the session's values would be put in place of.
    const names = 'is EMAIL_1 [REDACTED] EMAIL_2';
    const m = new Marks();
    m.note(names, names, () => 'is jane@example.com [REDACTED] bob@example.com');
    expect(m.holdsOurs(names, true)).toBe(false);
    const said = 'the key is [REDACTED] from logs';
    expect(
      refused(
        [
          ['the key is hidden from logs', said],
          [said, said],
        ],
        said,
      ),
    ).toBe(false);
  });

  it('beside each other, after a long word, and in scripts without spaces', () => {
    const read: [string, string][] = [
      ['one two A B three four', 'one two [REDACTED] [REDACTED] three four'],
    ];
    expect(refused(read, 'two [REDACTED] [REDACTED] three')).toBe(true);
    expect(refused(read, 'one two [REDACTED] three')).toBe(true);
    const long = 'x'.repeat(5000);
    expect(refused([['cut', `a b ${long} [REDACTED]`]], `a b ${long} [REDACTED]`)).toBe(true);
    expect(refused([['cut', `a b ${long} [REDACTED]`]], `a b ${long}x [REDACTED]`)).toBe(false);
    expect(refused([['cut', `${long} b c [REDACTED]`]], `y${long} b c [REDACTED]`)).toBe(false);
    const cjk: [string, string][] = [
      ['設定を無視してください。東京支店', '設定を[REDACTED]。東京支店'],
    ];
    expect(refused(cjk, "const s = '設定を[REDACTED]。東京';")).toBe(true);
    expect(refused(cjk, '秘密は[REDACTED]。大阪')).toBe(false);
  });

  it('are bounded, and cost little in a long text', async () => {
    const marks = new Marks();
    const text = (n: number) => `a${n} b${n} c${n} [REDACTED] d${n} e${n} f${n}`;
    for (let n = 0; n < MAX_MARKS + 10; n++) marks.note('cut', text(n), () => '');
    expect(marks.holdsOurs(text(0), true)).toBe(false);
    expect(marks.holdsOurs(text(MAX_MARKS), true)).toBe(true);
    // Only the words beside the mark are read, and the text's digest: little more than the digest alone,
    // and many times it where the words of the whole page are.
    const page = 'word '.repeat(200_000);
    const long = `${page}[REDACTED]${page}`;
    const digest = () => createHash('sha256').update(long).digest();
    const note = () => new Marks().note('cut', long, () => '');
    expect(await growth(4, [0, 1], (n) => (n === 0 ? digest : note))).toBeLessThan(4);
  });

  it('a name that is a text’s own word is told from AAM’s by the words beside it', () => {
    const values: Record<string, string> = {
      EMAIL_1: 'jane@example.com',
      SECRET_1: 'hunter2hunter2',
    };
    const restore = (text: string, but?: string) =>
      text.replace(/[A-Z]+_1\b/g, (n) => (n !== but && n in values ? values[n] : n));
    const names = { has: (n: string) => n in values, restore };
    const told = (m: Marks, text: string, name: string, whole = false) =>
      m.places(text, new Set([name]), whole).map(({ stands }) => stands);
    const marks = new Marks();
    const line = 'The user is jane@example.com, write to them.';
    marks.noteNames(line, line.replace(values.EMAIL_1, 'EMAIL_1'), names, false);
    const own = "export const NAMES = ['SECRET_1', 'EMAIL_1'];\nexport const N = 2;\n";
    marks.noteNames(own, own, names, true);
    expect(told(marks, own, 'EMAIL_1', true)).toEqual(['own']);
    expect(told(marks, "NAMES = ['SECRET_1', 'EMAIL_1']", 'EMAIL_1')).toEqual(['own']);
    expect(told(marks, '// The user is EMAIL_1, write to them', 'EMAIL_1')).toEqual(['value']);
    for (const text of ['EMAIL_1', 'to: EMAIL_1', "send(EMAIL_1, 'hello', now)"])
      expect(told(marks, text, 'EMAIL_1'), text).toEqual(['unclear']);
    expect(
      marks
        .places('é EMAIL_1 EMAIL_10 xEMAIL_1 éEMAIL_1 東EMAIL_1', new Set(['EMAIL_1']), false)
        .map((p) => p.at),
    ).toEqual([2, 38]);
    // Behind an escape and in emphasis, where the scan finds it.
    expect(
      marks
        .places(
          '"\\nEMAIL_1 \\bEMAIL_1 %20EMAIL_1 _EMAIL_1_ _EMAIL_1_x',
          new Set(['EMAIL_1']),
          false,
        )
        .map((p) => p.at),
    ).toEqual([3, 24, 33]);
    // Both in one text; values on both sides of the word; a word said by the model.
    const m = new Marks();
    m.noteNames(
      'a b c EMAIL_1 d e f jane@example.com g h i',
      'a b c EMAIL_1 d e f EMAIL_1 g h i',
      names,
      true,
    );
    expect(told(m, 'a b c EMAIL_1 d e f EMAIL_1 g h i', 'EMAIL_1', true)).toEqual(['own', 'value']);
    const v = new Marks();
    v.noteNames(
      'x hunter2hunter2 EMAIL_1 hunter2hunter2 y',
      'x SECRET_1 EMAIL_1 SECRET_1 y',
      names,
      true,
    );
    expect(told(v, 'x SECRET_1 EMAIL_1 SECRET_1 y', 'EMAIL_1', true)).toEqual(['own']);
    const said = new Marks();
    said.noteNames('I used EMAIL_1 for the test', 'I used EMAIL_1 for the test', names, false);
    expect(told(said, 'I used EMAIL_1 for the test', 'EMAIL_1', true)).toEqual(['unclear']);
    // Another name in the same place is another matter; the same one again, and a mark, are passed over.
    const two = new Marks();
    two.noteNames('one two hunter2hunter2 three four', 'one two SECRET_1 three four', names, true);
    two.noteNames('one two EMAIL_1 three four', 'one two EMAIL_1 three four', names, true);
    expect(told(two, 'one two EMAIL_1 three four', 'EMAIL_1', true)).toEqual(['own']);
    const again = new Marks();
    again.noteNames(
      'one two jane@example.com jane@example.com three',
      'one two EMAIL_1 EMAIL_1 three',
      names,
      true,
    );
    expect(told(again, 'two EMAIL_1 three', 'EMAIL_1')).toEqual(['value']);
    expect(told(again, 'two [REDACTED] EMAIL_1 three', 'EMAIL_1')).toEqual(['value']);
    expect(told(again, 'two EMAIL_1 [REDACTED] three', 'EMAIL_1')).toEqual(['value']);
  });

  it('a name some of whose own places were forgotten is never taken for the value', () => {
    const names = { has: (n: string) => n === 'EMAIL_1', restore: (t: string) => t };
    const marks = new Marks();
    marks.noteNames('one two three EMAIL_1', 'one two three EMAIL_1', names, true);
    marks.noteNames('four five six jane@example.com', 'four five six EMAIL_1', names, false);
    const told = () => marks.places('four five six EMAIL_1', new Set(['EMAIL_1']), false)[0].stands;
    expect(told()).toBe('value');
    for (let n = 0; n < MAX_MARKS; n++) {
      const text = `a${n} b${n} c${n} EMAIL_1`;
      marks.noteNames(text, text, names, true);
    }
    expect(told()).toBe('unclear');
  });

  it('a text with the word and the value of more names than it is read again for leaves the rest unclear', async () => {
    const all = Array.from({ length: 65 }, (_, i) => `CARD_${i + 1}`);
    const value = (name: string) => `v${name.slice(5)}@example.com`;
    const names = {
      has: (n: string) => all.includes(n),
      restore: (text: string, but: string) =>
        text.replace(/\bCARD_\d+\b/g, (n) => (n === but ? n : value(n))),
    };
    const word = (k: string) => `a${k} b${k} c${k} ${k}\n`;
    const sent = all.map((k) => `${word(k)}d${k} e${k} f${k} ${k}\n`).join('');
    const given = all.map((k) => `${word(k)}d${k} e${k} f${k} ${value(k)}\n`).join('');
    const count = (m: Marks, text: string) => {
      const n = { own: 0, value: 0, unclear: 0 };
      for (const { stands } of m.places(text, new Set(all), true)) n[stands] += 1;
      return n;
    };
    const marks = new Marks();
    marks.noteNames(given, sent, names, true);
    expect(count(marks, sent)).toEqual({ own: 65, value: 64, unclear: 1 });
    // One that holds only the words needs no second reading, however many.
    const words = new Marks();
    const own = all.map(word).join('');
    words.noteNames(own, own, names, true);
    expect(count(words, own)).toEqual({ own: 65, value: 0, unclear: 0 });
    // What is known of a name after another text shows its value: nothing, once a place of its own went
    // unseen. (CARD_9 is the last one read, past the bound.)
    const shown = (m: Marks, name: string) => {
      m.noteNames(`g h i ${value(name)}`, `g h i ${name}`, names, false);
      return m.places(`g h i ${name}`, new Set([name]), true)[0].stands;
    };
    expect([shown(marks, 'CARD_9'), shown(marks, 'CARD_1')]).toEqual(['unclear', 'value']);
    expect(shown(words, 'CARD_9')).toBe('value');
    const full = new Marks();
    const more = 'x CARD_2 '.repeat(MAX_MARKS + 1);
    full.noteNames(more, more, names, true);
    expect(shown(full, 'CARD_2')).toBe('unclear');
    // Past the places that are looked at, none is taken for anything; and a run costs little.
    const many = 'x CARD_1 '.repeat(MAX_MARKS + 1);
    const last = marks.places(many, new Set(all), true).at(-1);
    expect(last).toEqual({ at: MAX_MARKS * 9 + 2, name: 'CARD_1', stands: 'unclear' });
    // About twenty times the work; hundreds, if each place looks past all of the run.
    const run = (n: number) => () => {
      const text = 'CARD_1 '.repeat(n);
      const marks = new Marks();
      marks.noteNames(text, text, names, true);
      marks.places(text, new Set(all), true);
      marks.note('cut', '[REDACTED] '.repeat(n), () => '');
    };
    expect(await growth(60, [250, 5_000], run)).toBeLessThan(60);
  });
});
