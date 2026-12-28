// A simple secret, a word or a short number, is hidden where a word names it and in the assistant's
// own words, and not remembered for the rest of the session, also when the hosted gate named it; a
// custom term is remembered, whatever its category. What the shared vectors hold (`requests.json`)
// isn't repeated here.

import { describe, expect, it } from 'vitest';

import { Aam, Hybrid, resolveConfig } from '../src/index.js';
import { Session, isSimpleSecret } from '../src/session.js';
import { MockHostedGate, MockObfuscatingEngine, mockHostedVerdict } from '../src/testing.js';

describe('isSimpleSecret', () => {
  it('is a secret of at most 16 letters or 8 digits, or at most 6 digits of another category', () => {
    for (const value of ['function', 'HttpClient', 'a'.repeat(16), '1', '12345678'])
      expect(isSimpleSecret('SECRET', value), value).toBe(true);
    for (const value of ['a'.repeat(17), '123456789', 'hunter2', 'a b', 'größe', 'word\n', ''])
      expect(isSimpleSecret('SECRET', value), value).toBe(false);
    expect(isSimpleSecret('CODENAME', 'function')).toBe(false);
    for (const value of ['482913', '1']) expect(isSimpleSecret('PHONE', value), value).toBe(true);
    for (const value of ['5550100', '30028841', '555-010', '123456789', '482913\n'])
      expect(isSimpleSecret('PHONE', value), value).toBe(false);
  });
});

describe('a simple secret in a session', () => {
  it('keeps its name, is never forward-mapped, and is remembered once it comes as a term', () => {
    const s = new Session();
    expect(s.absorb('PIN: SECRET_1', { SECRET_1: '1000' })).toBe('PIN: SECRET_1');
    expect(s.forward('max 1000')).toBe('max 1000');
    const emitted = new Set<string>();
    expect(s.withEveryName('max 1000', emitted)).toBe('max SECRET_1');
    expect([...emitted]).toEqual(['SECRET_1']);
    expect(s.absorb('PIN: SECRET_1', { SECRET_1: '1000' })).toBe('PIN: SECRET_1');
    expect([...s.restoreDict(['SECRET_1'])]).toEqual([['SECRET_1', '1000']]);
    expect(s.counts()).toEqual({ placeholders: 1, byCategory: { SECRET: 1 } });
    s.absorb('max SECRET_1', { SECRET_1: '1000' }, undefined, undefined, undefined, () => true);
    expect(s.forward('max 1000')).toBe('max SECRET_1');
    // A new one, simple or not, is known there at once.
    s.absorb('PIN: SECRET_1, SECRET_2', { SECRET_1: '2000', SECRET_2: 'hunter2' });
    expect(s.withEveryName('1000 2000 hunter2')).toBe('SECRET_1 SECRET_2 SECRET_3');
    s.clear();
    expect(s.withEveryName('max 1000')).toBe('max 1000');
  });
});

/** Names `function` where a sentence says that it is the code word, which no local rule knows. */
function namingGate(): MockHostedGate {
  const gate = new MockHostedGate();
  gate.answer = (item) => {
    const verdict = mockHostedVerdict(item);
    const at = item.prompt.indexOf('code word is function');
    if (at === -1) return { verdict };
    const [start, end] = [at + 13, at + 21];
    return {
      verdict: {
        ...verdict,
        action: 'obfuscate',
        signals: [{ name: 'sensitive.secret.password', span: [start, end] }],
        outputPrompt: `${item.prompt.slice(0, start)}SECRET_9${item.prompt.slice(end)}`,
        map: { SECRET_9: 'function' },
      },
    };
  };
  return gate;
}

describe('hybrid mode', () => {
  it('a simple secret the hosted gate named is not remembered either', async () => {
    const aam = new Aam({
      engine: new MockObfuscatingEngine(),
      hybrid: new Hybrid({ gate: namingGate(), sync: false }),
      config: resolveConfig({}),
    });
    const r = aam.request({ targetModel: null });
    expect(await r.document('The code word is function. A function is code.')).toBe(
      'The code word is SECRET_1. A function is code.',
    );
    expect(await r.document('function a() {}')).toBe('function a() {}');
    expect(r.history('Every function is fine.')).toBe('Every SECRET_1 is fine.');
    expect(await r.historyCall('function b() {}')).toBe('function b() {}');
    expect(r.restore().text('It is SECRET_1.')).toBe('It is function.');
  });
});
