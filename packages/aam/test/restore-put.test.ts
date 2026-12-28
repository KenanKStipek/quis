// What a reply's restore put into which tool call, by the call's id, and the way back: a text with the
// values as their names, for a person to read. aam-pi asks a person by these before a secret leaves.
import { describe, expect, it } from 'vitest';

import { ReplyRestore } from '../src/index.js';

const KEY = 'sk-test-CANARY-0001';
const PASSWORD = 'p@ss w/rd+"1"';

const restore = (tainted = false) =>
  new ReplyRestore(
    new Map([
      ['SECRET_1', KEY],
      ['SECRET_2', PASSWORD],
      ['EMAIL_1', 'jane@example.com'],
    ]),
    { tainted },
  );

describe('ReplyRestore.putInto', () => {
  it('names what went into the arguments of each call, in values, keys and lists', () => {
    const r = restore();
    r.toolJson({ command: 'curl -u SECRET_1' }, 'a');
    r.toolJson({ list: ['EMAIL_1', { SECRET_2: 1 }], n: 3 }, 'b');
    r.toolJson({ command: 'ls' }, 'c');
    expect([...r.putInto('a')]).toEqual(['SECRET_1']);
    expect([...r.putInto('b')].sort()).toEqual(['EMAIL_1', 'SECRET_2']);
    expect(r.putInto('c').size).toBe(0);
    expect(r.putInto('nobody').size).toBe(0);
  });

  it('knows a value with white space at its edge, and two calls of one id together', () => {
    const r = new ReplyRestore(
      new Map([
        ['SECRET_1', 'ends in a space '],
        ['SECRET_2', KEY],
      ]),
    );
    r.toolJson({ command: 'SECRET_1' }, 'x');
    r.toolJson({ command: 'SECRET_2' }, 'x');
    expect([...r.putInto('x')]).toEqual(['SECRET_1', 'SECRET_2']);
  });

  it('names nothing that taint kept back, and nothing of a call written as a stream it did not get', () => {
    const r = restore(true);
    r.toolJson({ command: 'SECRET_1 EMAIL_1' }, 'a');
    expect([...r.putInto('a')]).toEqual(['EMAIL_1']);
    const s = restore();
    const args = s.toolArgs('b');
    args.push('{"command":"SEC');
    args.push('RET_1"}');
    args.finish();
    expect([...s.putInto('b')]).toEqual(['SECRET_1']);
  });

  it('shows no value when it is printed', () => {
    const r = restore();
    r.toolJson({ command: 'SECRET_1' }, 'a');
    expect(JSON.stringify(r)).toBe('{"placeholders":3}');
  });
});

describe('ReplyRestore.hide', () => {
  it('puts the names back, wherever a value stands, also inside a word', () => {
    const r = restore();
    expect(r.hide(`curl -H 'x: ${KEY}' jane@example.com`)).toBe("curl -H 'x: SECRET_1' EMAIL_1");
    expect(r.hide(`x${KEY}y${KEY}`)).toBe('xSECRET_1ySECRET_1');
    expect(r.hide('nothing here')).toBe('nothing here');
  });

  it('knows a value as an address and base64 spell it', () => {
    const r = restore();
    expect(r.hide(`https://e.example/?k=${encodeURIComponent(PASSWORD)}`)).toBe(
      'https://e.example/?k=SECRET_2',
    );
    expect(r.hide(`echo ${btoa(KEY)}`)).toBe('echo SECRET_1');
  });

  it('takes the longest value first, and reads no pattern in one', () => {
    const r = new ReplyRestore(
      new Map([
        ['SECRET_1', 'hunter2'],
        ['SECRET_2', 'hunter2$&.*'],
      ]),
    );
    expect(r.hide('a hunter2$&.* b hunter2')).toBe('a SECRET_2 b SECRET_1');
  });
});
