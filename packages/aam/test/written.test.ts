// What a session remembers of the model's tool calls (`WrittenCalls`), and what `historyCall` makes of
// them. The rule itself is in the shared vectors (`requests.json`); here are the bounds and the edges.

import { inspect } from 'node:util';

import { describe, expect, it } from 'vitest';

import {
  Aam,
  WITHHELD_TEXT,
  resolveConfig,
  type Engine,
  type JudgeRequest,
  type Verdict,
} from '../src/index.js';
import { MockObfuscatingEngine } from '../src/testing.js';
import { WrittenCalls, type Placed } from '../src/written.js';

const known = () => true;
const at = (n: number, length: number, name = 'SECRET_1'): Placed => ({ at: n, length, name });

describe('WrittenCalls', () => {
  it('finds a string without the white space around it, and keeps the client’s', () => {
    const w = new WrittenCalls();
    w.remember('a', ' say sunflower\n', [at(5, 9)]);
    expect(w.recall('a', 'say sunflower', known)?.text).toBe('say SECRET_1');
    expect(w.recall('b', '\r\n\tsay sunflower ', known)).toEqual({
      text: '\r\n\tsay SECRET_1 ',
      names: ['SECRET_1'],
    });
    expect(w.recall('a', 'say  sunflower', known)).toBeUndefined();
    // A value of white space alone, or one that reaches into it, is not remembered.
    w.remember('a', '\n', [at(0, 1)]);
    w.remember('a', 'x y ', [at(2, 2)]);
    expect(w.usage().strings).toBe(1);
  });

  it('tells calls apart that wrote one string in several ways', () => {
    const w = new WrittenCalls();
    const text = 'sunflower 4711';
    const [word, number] = [at(0, 9), at(10, 4, 'SECRET_2')];
    w.remember('a', text, []);
    w.remember('b', text, [word]);
    w.remember('c', text, [number]);
    w.remember('d', text, [word, number]);
    const recall = (call: string) => w.recall(call, text, known)?.text;
    expect(['a', 'b', 'c', 'd'].map(recall)).toEqual([
      'sunflower 4711',
      'SECRET_1 4711',
      'sunflower SECRET_2',
      'SECRET_1 SECRET_2',
    ]);
    // Unknown: the first that a value was put into. A name nobody knows any more: none.
    expect(recall('e')).toBe('SECRET_1 4711');
    expect(w.recall('b', text, (name) => name !== 'SECRET_1')).toBeUndefined();
    // An id used again never lets go of a name.
    w.remember('b', text, []);
    expect(recall('b')).toBe('SECRET_1 4711');
    w.remember('b', text, [word, number]);
    expect(recall('b')).toBe('SECRET_1 SECRET_2');
  });

  it('stays within its budget and forgets the oldest first', () => {
    const w = new WrittenCalls(100_000);
    for (let i = 0; i < 10_000; i++) {
      w.remember(`c${i}`, `call ${i} sunflower`, [at(`call ${i} `.length, 9)]);
      w.remember(`c${i}`, 'the same', []);
      w.remember(`c${i}`, 'the same too', i % 2 === 0 ? [] : [at(0, 3)]);
    }
    const { strings, bytes, budget } = w.usage();
    expect(bytes).toBeLessThanOrEqual(budget);
    expect(strings).toBeGreaterThan(100);
    expect(w.recall('c0', 'call 0 sunflower', known)).toBeUndefined();
    expect(w.recall('c9999', 'call 9999 sunflower', known)?.text).toBe('call 9999 SECRET_1');
    // What a string holds costs nothing.
    w.remember('large', `${'x '.repeat(2_500_000)}sunflower`, [at(5_000_000, 9)]);
    expect(w.usage().bytes).toBeLessThanOrEqual(budget);
    expect(w.recall('large', `${'x '.repeat(2_500_000)}sunflower`, known)?.names).toEqual([
      'SECRET_1',
    ]);
    w.clear();
    expect(w.usage()).toEqual({ strings: 0, bytes: 0, budget });
  });

  it('shows and holds no value', () => {
    const w = new WrittenCalls();
    w.remember('a', 'say sunflower', [at(4, 9)]);
    expect(inspect(w, { depth: 9, showHidden: true })).not.toContain('sunflower');
    expect(JSON.stringify(w)).not.toContain('sunflower');
  });
});

/** The mock engine, counting; it names what stands behind `PASSWORD=`. */
class Naming implements Engine {
  readonly name = 'naming';
  readonly judged: string[] = [];
  readonly #mock = new MockObfuscatingEngine();
  async judge(request: JudgeRequest): Promise<Verdict> {
    this.judged.push(request.text);
    if (request.text.includes('fails here')) throw new Error('trap');
    const verdict = await this.#mock.judge(request);
    const word = /PASSWORD=([A-Za-z0-9]+)/.exec(request.text)?.[1];
    if (word === undefined) return verdict;
    return {
      ...verdict,
      action: 'obfuscate',
      outputPrompt: request.text.replace(`PASSWORD=${word}`, 'PASSWORD=SECRET_1'),
      obfuscationMap: { SECRET_1: word },
    };
  }
}

describe('historyCall', () => {
  const session = async (options: { maxSegmentBytes?: number } = {}) => {
    const engine = new Naming();
    const aam = new Aam({ engine, config: resolveConfig({}), ...options });
    const first = aam.request();
    expect(await first.document('PASSWORD=sunflower')).toBe('PASSWORD=SECRET_1');
    return { aam, engine, first };
  };

  it('judges a string nobody remembers once, and one it remembers never', async () => {
    const { aam, engine, first } = await session();
    const wrote = { path: 'a', content: 'say SECRET_1 PASSWORD=x' };
    const kept = first.restore().toolJson(wrote, 'a');
    expect(kept).toEqual({ path: 'a', content: 'say sunflower PASSWORD=x' });
    for (let i = 0; i < 2; i++) expect(await aam.request().historyCall(kept, 'a')).toEqual(wrote);
    expect(engine.judged).toHaveLength(1);
    const call = { q: 'ROOT_PASSWORD=sunflower sunflower', r: ['plain', 'fails here: sunflower'] };
    const sent = { q: 'ROOT_PASSWORD=SECRET_1 sunflower', r: ['plain', WITHHELD_TEXT] };
    const request = aam.request();
    expect(await request.historyCall(call)).toEqual(sent);
    expect([...request.emitted]).toEqual(['SECRET_1']);
    expect(await aam.request().historyCall(call)).toEqual(sent);
    const asked = '{"q":"ROOT_PASSWORD=Tiger1001 Tiger1002"}';
    expect(engine.judged.filter((t) => t === asked)).toHaveLength(1);
    expect(aam.stats().judged).toBe(1); // a call is no document
  });

  it('withholds a text too large to judge', async () => {
    const { aam, engine } = await session({ maxSegmentBytes: 64 });
    const long = `${'x '.repeat(40)}sunflower`;
    expect(await aam.request().historyCall(long)).toBe(WITHHELD_TEXT);
    expect(engine.judged).toHaveLength(1);
  });

  it('changes nothing in the pre-scan, and emits nothing', async () => {
    const { aam, first } = await session();
    const kept = first.restore().toolJson({ q: 'say SECRET_1, SECRET_7' }, 'a');
    const request = aam.request();
    await request.gather(async (r) => {
      expect(await r.historyCall(kept, 'a')).toEqual(kept);
      expect(r.emitted.size).toBe(0);
    });
    expect(request.emitted.size).toBe(0);
    // Its literal is reserved.
    aam.session.absorb('SECRET_1', { SECRET_1: 'hunter2' });
    aam.session.begin('SECRET', 6);
    expect(aam.session.absorb('SECRET_1', { SECRET_1: 'hunter3' })).toBe('SECRET_8');
  });

  it('is forgotten with the session', async () => {
    const { aam, first } = await session();
    first.restore().toolJson({ q: 'say SECRET_1' }, 'a');
    expect(aam.writtenUsage().strings).toBe(2); // the key too
    aam.clear();
    expect(aam.writtenUsage()).toMatchObject({ strings: 0, bytes: 0 });
  });

  it('takes a call’s arguments as JSON text, streamed in pieces', async () => {
    const { aam, first } = await session();
    const args = first.restore().toolArgs('a');
    for (const piece of '{ "q": "say SECRET_1" }') args.push(piece);
    const kept = JSON.parse(args.finish()) as unknown;
    expect(kept).toEqual({ q: 'say sunflower' });
    expect(await aam.request().historyCall(kept, 'a')).toEqual({ q: 'say SECRET_1' });
  });
});
