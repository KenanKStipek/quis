// The judgment cache (judgment-cache.ts, aam.ts): text already judged under the same rules is
// never judged again. Least recently used first out (never everything), keyed by a digest of what
// decides the judgment, holding no text, within its byte budget; hosted failures never cached.

import { runInNewContext } from 'node:vm';
import { setFlagsFromString } from 'node:v8';
import { describe, expect, it, vi } from 'vitest';

import {
  Aam,
  CacheBudget,
  DEFAULT_CACHE_BYTES,
  Hybrid,
  MAX_JUDGING_KEYS,
  UNKNOWN_JUDGING_VERSION,
  resolveConfig,
  type AamRequest,
  type Engine,
  type JudgeRequest,
  type Verdict,
} from '../src/index.js';
import {
  ENTRY_BYTES,
  JudgmentCache,
  delta,
  digest,
  digestPortable,
  rebuild,
} from '../src/judgment-cache.js';
import { MockHostedGate, MockObfuscatingEngine, mockHostedVerdict } from '../src/testing.js';
import { growth } from './cost/measure.js';

const MODEL = 'anthropic/claude-opus-5-5';
const KEY = 'sk-test-CANARY-5f1e';

/** The mock engine, with a policy version the test can change. */
class VersionedEngine extends MockObfuscatingEngine {
  version = '1';
  override async judge(request: JudgeRequest): Promise<Verdict> {
    return { ...(await super.judge(request)), policyVersion: this.version };
  }
}

function hybridSetup(options: { cacheBytes?: number; failMode?: 'open' | 'closed' } = {}) {
  const engine = new VersionedEngine();
  const gate = new MockHostedGate();
  const hybrid = new Hybrid({ gate });
  const config = resolveConfig({ flags: { failMode: options.failMode ?? 'closed' } });
  const aam = new Aam({ engine, hybrid, cacheBytes: options.cacheBytes, config });
  return { engine, gate, hybrid, aam };
}

/** One request as an integration sends it: the gather pass, then the pass that goes out. */
async function send(aam: Aam, texts: readonly string[], targetModel: string | null = MODEL) {
  const walk = async (r: AamRequest) => {
    const out: string[] = [];
    for (const t of texts) out.push(await r.document(t));
    return out;
  };
  const request = aam.request({ targetModel });
  await request.gather(walk);
  return walk(request);
}

const texts = (n: number, tag = 't') =>
  Array.from({ length: n }, (_, i) => `${tag} ${i}: ${'x'.repeat(100)}`);

describe('delta and rebuild', () => {
  it('rebuild(text, delta(text, output)) is the output, and an unchanged text costs nothing', () => {
    const cases: [string, string][] = [
      ['same', 'same'],
      [`use ${KEY} now`, 'use SECRET_1 now'],
      ['abc', ''],
      ['', 'abc'],
      ['aaaa', 'aa'],
      ['aa', 'aaaa'],
      ['😀x😀', '😀y😀'],
      ['\ud83dx', '�x'],
      [`${KEY} middle ${KEY}`, 'SECRET_1 middle SECRET_1'],
    ];
    for (const [text, output] of cases) expect(rebuild(text, delta(text, output))).toBe(output);
    expect(delta('same', 'same')).toBeUndefined();
    expect(
      delta(`a long head ${KEY} and a long tail`, 'a long head SECRET_1 and a long tail'),
    ).toEqual({
      head: 12,
      tail: 16,
      middle: 'SECRET_1',
    });
  });
});

describe('the digest', () => {
  it('is SHA-256 of each part with its length and encoding, the same with or without Node', () => {
    const { createHash } = process.getBuiltinModule('node:crypto');
    const expected = createHash('sha256').update('5u:hello').digest('binary');
    expect(digest(['hello'])).toBe(expected);
    expect(digestPortable(['hello'])).toBe(expected);
    const samples = [
      '',
      'a',
      'x'.repeat(55),
      'x'.repeat(56),
      'x'.repeat(64),
      'é😀中',
      '\ud800',
      '\udc00',
      'a\ud800b',
      'y'.repeat(100_000),
    ];
    for (const s of samples) expect(digestPortable([s, 'p'])).toBe(digest([s, 'p']));
  });

  it('never confuses parts, encodings or lone surrogates', () => {
    const all = [
      digest(['ab', 'c']),
      digest(['a', 'bc']),
      digest(['abc']),
      digest(['\ud800']),
      digest(['\udc00']),
      digest(['�']),
    ];
    expect(new Set(all).size).toBe(all.length);
  });
});

describe('the LRU', () => {
  it('evicts the least recently used entries, never the whole cache', () => {
    const cache = new JudgmentCache<number>(1000, (v) => (v < 0 ? -v : 100));
    for (let i = 0; i < 10; i++) {
      cache.begin(); // each its own request
      cache.set(`k${i}`, i);
    }
    expect(cache.size).toBe(10);
    cache.begin();
    cache.get('k0'); // now the most recent
    cache.begin();
    cache.set('k10', 10);
    expect(cache.has('k1')).toBe(false); // the oldest went
    expect(cache.has('k0')).toBe(true);
    expect(cache.size).toBe(10);
    expect(cache.bytes).toBe(1000);
    cache.set('big', -1001); // larger than the budget: not kept, nothing evicted
    expect(cache.size).toBe(10);
    cache.begin();
    cache.set('k0', -300); // replaced: its old cost is returned first
    expect(cache.bytes).toBeLessThanOrEqual(1000);
    expect(cache.has('k0')).toBe(true);
  });

  it('never evicts what the current request used: when only that is left, a new entry is not kept', () => {
    const cache = new JudgmentCache<number>(300, () => 100);
    cache.begin();
    for (const k of ['a', 'b', 'c']) cache.set(k, 1);
    cache.set('d', 1); // the same request: nothing to evict
    expect([...['a', 'b', 'c', 'd']].map((k) => cache.has(k))).toEqual([true, true, true, false]);
    cache.begin();
    cache.get('b');
    cache.set('e', 1); // a, c are older and unused by this request: a goes
    expect(['a', 'b', 'c', 'e'].map((k) => cache.has(k))).toEqual([false, true, true, true]);
    cache.set('f', 1); // c goes; b and e were used by this request
    cache.set('g', 1); // only this request's entries are left: not kept
    expect(['b', 'c', 'e', 'f', 'g'].map((k) => cache.has(k))).toEqual([
      true,
      false,
      true,
      true,
      false,
    ]);
  });

  it('a full cache keeps judging only what fell out (hybrid mode)', async () => {
    // Room for 100 texts (hybrid mode keeps the merged judgment only).
    const { gate, aam } = hybridSetup({ cacheBytes: 100 * ENTRY_BYTES + 50 });
    const all = texts(150);
    await send(aam, all.slice(0, 100));
    await send(aam, all.slice(0, 1)); // text 0 is now the most recently used
    await send(aam, all.slice(100)); // 50 new: texts 1..50 go, the least recently used
    expect(gate.items).toHaveLength(150);
    expect(aam.cacheUsage().bytes).toBeLessThanOrEqual(aam.cacheUsage().budget);
    await send(aam, [all[0], ...all.slice(51)]); // all still there
    expect(gate.items).toHaveLength(150);
    await send(aam, all.slice(1, 2)); // the least recently used went
    expect(gate.items).toHaveLength(151);
  });

  it('one request larger than the cache still judges each text once', async () => {
    const { gate, engine, aam } = hybridSetup({ cacheBytes: 10 * ENTRY_BYTES });
    await send(aam, texts(100));
    expect(gate.calls).toHaveLength(1);
    expect(gate.items).toHaveLength(100);
    expect(engine.requests).toHaveLength(100);
  });
});

describe('what decides a judgment is in its key', () => {
  it('a new policy version judges again', async () => {
    const { gate, engine, aam } = hybridSetup();
    await send(aam, ['alpha']);
    await send(aam, ['alpha']);
    expect(gate.items).toHaveLength(1);
    engine.version = '2';
    await send(aam, ['beta']); // the new version is seen…
    await send(aam, ['alpha']); // …and judges alpha again
    expect(gate.items.map((i) => i.prompt)).toEqual(['alpha', 'beta', 'alpha']);
  });

  it('a new terms revision judges again; the same list under a new version does not', async () => {
    const { gate, hybrid, aam } = hybridSetup();
    await send(aam, ['alpha']);
    expect(hybrid.applySyncedTerms(2, [{ value: 'Acme Orbital', category: 'ORG' }])).toBe(true);
    await send(aam, ['alpha']);
    expect(gate.items).toHaveLength(2);
    expect(hybrid.applySyncedTerms(3, [{ value: 'Acme Orbital', category: 'ORG' }])).toBe(false);
    await send(aam, ['alpha']);
    expect(gate.items).toHaveLength(2);
  });

  it('another target model judges again; the first is still cached', async () => {
    const { gate, aam } = hybridSetup();
    await send(aam, ['alpha'], MODEL);
    await send(aam, ['alpha'], 'openai/gpt-5');
    await send(aam, ['alpha'], null);
    await send(aam, ['alpha'], MODEL);
    await send(aam, ['alpha'], null);
    expect(gate.items.map((i) => i.targetModel)).toEqual([MODEL, 'openai/gpt-5', null]);
  });

  it('the policy is in the key: a user turn and a document of the same text are judged apart', async () => {
    const { gate, aam } = hybridSetup();
    // Both policies' versions seen first, so only the policy tells the two keys apart.
    const warm = aam.request({ targetModel: MODEL });
    await warm.document('warm a');
    await warm.user('warm b');
    const r = aam.request({ targetModel: MODEL });
    await r.document('alpha');
    await r.user('alpha');
    expect(gate.items.slice(2).map((i) => i.policyId)).toEqual(['aam.document', 'aam.user']);
  });

  it('local mode: a new policy version judges again', async () => {
    const engine = new VersionedEngine();
    const aam = new Aam({ engine });
    await aam.document('alpha');
    await aam.document('alpha');
    expect(engine.requests).toHaveLength(1);
    engine.version = '2';
    await aam.document('beta');
    await aam.document('alpha');
    expect(engine.requests.map((r) => r.text)).toEqual(['alpha', 'beta', 'alpha']);
  });
});

describe('the hosted rules are in the key (judging_version)', () => {
  /** The mock gate, its verdicts carrying `version()` (a gate's rules changing as it goes). */
  function versioned() {
    const setup = hybridSetup();
    let version: string | null = 'jv1-a';
    setup.gate.answer = (item) => ({
      verdict: { ...mockHostedVerdict(item), judgingVersion: version },
    });
    return { ...setup, setVersion: (v: string | null) => (version = v) };
  }
  const prompts = (gate: MockHostedGate) => gate.items.map((i) => i.prompt);

  it('a new version re-judges what was judged under the old one, once, from the next request', async () => {
    const { gate, aam, setVersion } = versioned();
    await send(aam, ['alpha']);
    setVersion('jv1-b'); // the gate's rules change mid-process
    await send(aam, ['alpha', 'beta']); // alpha is still keyed by jv1-a: reused; beta says jv1-b
    expect(prompts(gate)).toEqual(['alpha', 'beta']);
    await send(aam, ['alpha', 'beta', 'gamma']); // from now on the key is jv1-b
    expect(prompts(gate)).toEqual(['alpha', 'beta', 'alpha', 'gamma']);
    await send(aam, ['alpha', 'beta', 'gamma']);
    expect(prompts(gate)).toEqual(['alpha', 'beta', 'alpha', 'gamma']);
    expect(gate.calls).toHaveLength(3);
  });

  it('a gate without the field behaves as before: nothing is judged again', async () => {
    const { gate, aam, setVersion } = versioned();
    setVersion(null);
    await send(aam, ['alpha']);
    await send(aam, ['alpha', 'beta']);
    await send(aam, ['alpha', 'beta', 'gamma']);
    expect(prompts(gate)).toEqual(['alpha', 'beta', 'gamma']);
  });

  it('a gate that starts sending the field re-judges once', async () => {
    const { gate, aam, setVersion } = versioned();
    setVersion(null);
    await send(aam, ['alpha']);
    setVersion('jv1-a');
    await send(aam, ['alpha', 'beta']);
    await send(aam, ['alpha', 'beta']);
    expect(prompts(gate)).toEqual(['alpha', 'beta', 'alpha']);
  });

  it('the last value is per policy and target model', async () => {
    const { gate, aam, setVersion } = versioned();
    await send(aam, ['alpha'], MODEL);
    await send(aam, ['alpha'], null);
    setVersion('jv1-b');
    await send(aam, ['beta'], 'openai/gpt-5'); // another model learns jv1-b
    await send(aam, ['alpha'], MODEL); // MODEL still has jv1-a: reused
    await send(aam, ['alpha'], null);
    expect(prompts(gate)).toEqual(['alpha', 'alpha', 'beta']);
    // A user turn's policy learning jv1-b leaves the document policy's key alone.
    const r = aam.request({ targetModel: MODEL });
    await r.user('delta');
    await send(aam, ['alpha'], MODEL);
    expect(prompts(gate)).toEqual(['alpha', 'alpha', 'beta', 'delta']);
  });

  it('a text whose pieces carry different versions is not kept', async () => {
    const { gate, aam } = hybridSetup();
    let n = 0;
    gate.answer = (item) => ({
      verdict: { ...mockHostedVerdict(item), judgingVersion: `jv1-${n++ % 2}` },
    });
    const long = `${'word '.repeat(12_000)}end`; // more than one piece
    await send(aam, [long]);
    const first = gate.items.length;
    expect(first).toBeGreaterThan(1);
    await send(aam, [long]);
    expect(gate.items.length).toBe(first * 2);
  });

  it('a verdict without a version from a gate that sends them is not kept and resets nothing', async () => {
    const { gate, aam, setVersion } = versioned();
    await send(aam, ['alpha']); // jv1-a: the gate sends versions
    setVersion(null); // an answer never judged under its rules (a fail-mode answer)
    await send(aam, ['alpha', 'beta']); // beta has none: not kept
    await send(aam, ['alpha', 'beta']); // alpha still keyed by jv1-a; beta asked again
    expect(prompts(gate)).toEqual(['alpha', 'beta', 'beta']);
  });

  it('stores nothing for a verdict without a version once one has been seen, in the same call too', async () => {
    const { gate, aam } = hybridSetup();
    // The first verdict of the call carries a version, the second none: the second is not kept.
    gate.answer = (item) => ({
      verdict: {
        ...mockHostedVerdict(item),
        judgingVersion: item.prompt === 'alpha' ? 'jv1-a' : null,
      },
    });
    await send(aam, ['alpha', 'beta']);
    expect(aam.cacheUsage().entries).toBe(1); // alpha's merged judgment only
    await send(aam, ['alpha', 'beta']);
    expect(aam.cacheUsage().entries).toBe(1);
    expect(gate.items.map((i) => i.prompt)).toEqual(['alpha', 'beta', 'beta']);
  });

  it('stores nothing for a verdict without a version in a call another verdict versions, in any order', async () => {
    const { gate, aam } = hybridSetup();
    gate.answer = (item) => ({
      verdict: {
        ...mockHostedVerdict(item),
        judgingVersion: item.prompt === 'alpha' ? 'jv1-a' : null,
      },
    });
    await send(aam, ['beta', 'alpha']); // the version-less answer comes first
    expect(aam.cacheUsage().entries).toBe(1);
    await send(aam, ['beta', 'alpha']);
    expect(gate.items.map((i) => i.prompt)).toEqual(['beta', 'alpha', 'beta']);
  });

  it('what was kept before the gate sent versions is not reused once it does', async () => {
    const { gate, aam, setVersion } = versioned();
    setVersion(null);
    await send(aam, ['alpha'], MODEL); // a gate without the field: kept under none
    setVersion('jv1-a');
    await send(aam, ['beta'], 'openai/gpt-5'); // the gate now sends versions (another pair)
    await send(aam, ['alpha'], MODEL); // MODEL has no version yet: not the entry kept under none
    expect(prompts(gate)).toEqual(['alpha', 'beta', 'alpha']);
  });

  it('keeps the last version of at most MAX_JUDGING_KEYS pairs, the one noted longest ago first out', () => {
    const hybrid = new Hybrid({ gate: new MockHostedGate() });
    hybrid.noteJudgingVersion('aam.user', 'model-0', 'jv1-first');
    hybrid.noteJudgingVersion('aam.user', 'model-1', 'jv1-second');
    for (let i = 2; i < MAX_JUDGING_KEYS; i++)
      hybrid.noteJudgingVersion('aam.user', `model-${i}`, 'jv1-x');
    hybrid.noteJudgingVersion('aam.user', 'model-0', 'jv1-first'); // noted again: now the newest
    hybrid.noteJudgingVersion('aam.user', 'model-new', 'jv1-y'); // one past the bound
    const seen = hybrid.judgingVersions();
    expect(seen.get('aam.user', 'model-1')).toBeNull(); // the one noted longest ago
    expect(seen.get('aam.user', 'model-0')).toBe('jv1-first');
    expect(seen.get('aam.user', 'model-2')).toBe('jv1-x');
    expect(seen.get('aam.user', 'model-new')).toBe('jv1-y');
    expect(seen.keyPart('aam.user', 'model-1')).toBe(UNKNOWN_JUDGING_VERSION);
    // A version-less verdict on this versioned gate changes nothing.
    hybrid.noteJudgingVersion('aam.user', 'model-0', null);
    expect(hybrid.judgingVersions().get('aam.user', 'model-0')).toBe('jv1-first');
  });
});

describe('hosted failures are never cached', () => {
  it('the next request asks again', async () => {
    const { gate, aam } = hybridSetup();
    gate.failWith = 'hosted.unavailable';
    expect(await send(aam, ['alpha'])).toEqual(['[withheld by Archangel Michael]']);
    gate.failWith = null;
    expect(await send(aam, ['alpha'])).toEqual(['alpha']);
    expect(gate.calls).toHaveLength(2);
    await send(aam, ['alpha']);
    expect(gate.calls).toHaveLength(2);
  });
});

describe('the open-mode fallback is never cached', () => {
  it('after a hosted failure under fail_mode: open, the next request asks again and applies the verdict', async () => {
    const { gate, aam } = hybridSetup({ failMode: 'open' });
    gate.failWith = 'hosted.unavailable';
    expect(await send(aam, ['plain text the gate will reject'])).toEqual([
      'plain text the gate will reject', // the local verdict, sent under open
    ]);
    gate.failWith = null;
    gate.answer = (item) => ({
      verdict: {
        ...mockHostedVerdict(item),
        action: 'reject',
        outputPrompt: null,
        signals: [{ name: 'pattern.ward.wire', span: null }],
      },
    });
    expect(await send(aam, ['plain text the gate will reject'])).toEqual([
      '[withheld by Archangel Michael]',
    ]);
    expect(gate.calls).toHaveLength(2);
  });
});

/** An engine that allows everything unchanged and counts its calls. */
function allowEngine(): Engine & { calls: number } {
  const engine = {
    name: 'allow',
    calls: 0,
    judge: async (r: JudgeRequest): Promise<Verdict> => {
      engine.calls += 1;
      return {
        action: 'allow',
        signals: [],
        outputPrompt: r.text,
        obfuscationMap: null,
        riskScore: 0,
        policyId: r.policy,
        policyVersion: '1',
      };
    },
  };
  return engine;
}

describe('past the budget, a re-sent conversation re-judges only its overflow', () => {
  // Room for 50 judgments of unchanged texts; a conversation of 100 texts (2× the budget), re-sent.
  const room = 50;
  const conversation = texts(100, 'turn');

  it('local mode', async () => {
    const engine = allowEngine();
    const aam = new Aam({ engine, cacheBytes: room * ENTRY_BYTES });
    const turn = async () => {
      const r = aam.request();
      for (const t of conversation) await r.document(t);
    };
    await turn();
    expect(engine.calls).toBe(100);
    for (const n of [2, 3]) {
      const before = engine.calls;
      await turn();
      expect(engine.calls - before, `turn ${n}`).toBe(100 - room);
    }
  });

  it('hybrid mode, locally and on the hosted gate', async () => {
    const { gate, engine, aam } = hybridSetup({ cacheBytes: room * ENTRY_BYTES });
    await send(aam, conversation);
    expect(gate.items).toHaveLength(100);
    for (const n of [2, 3]) {
      const [items, local] = [gate.items.length, engine.requests.length];
      await send(aam, conversation);
      expect(gate.items.length - items, `turn ${n}: hosted`).toBe(100 - room);
      expect(engine.requests.length - local, `turn ${n}: local`).toBe(100 - room);
    }
  });
});

describe('the cache holds no text', () => {
  it('nothing for an unchanged text; the changed middle otherwise', async () => {
    const { aam } = hybridSetup();
    await send(aam, [`unchanged ${'u'.repeat(10_000)}`]);
    expect(aam.cacheUsage()).toEqual({
      entries: 1, // the merged judgment only
      bytes: ENTRY_BYTES,
      budget: DEFAULT_CACHE_BYTES,
    });
    const local = new Aam({ engine: new MockObfuscatingEngine() });
    await local.document(`head ${'h'.repeat(10_000)} ${KEY} ${'t'.repeat(10_000)} tail`);
    const { bytes } = local.cacheUsage();
    // The middle (SECRET_1), the signal and the emitted placeholder; never the 20,000 characters.
    expect(bytes).toBeGreaterThan(ENTRY_BYTES);
    expect(bytes).toBeLessThan(ENTRY_BYTES + 200);
  });

  it('a re-sent text with a secret comes back the same from the cache', async () => {
    const { gate, aam } = hybridSetup();
    const text = `deploy with ${KEY} today`;
    const first = await send(aam, [text, 'plain']);
    const again = await send(aam, [text, 'plain']);
    expect(again).toEqual(first);
    expect(first).toEqual(['deploy with SECRET_1 today', 'plain']);
    expect(gate.calls).toHaveLength(1);
  });
});

/** The heap after a full collection. */
function heapAfterGc(): number {
  setFlagsFromString('--expose-gc');
  const gc = runInNewContext('gc') as () => void;
  gc();
  gc();
  return process.memoryUsage().heapUsed;
}

describe('memory stays within the stated bound', () => {
  it('the accounted bytes never pass the budget, and cover what the cache retains', async () => {
    const budget = 4 * 1024 * 1024;
    const engine: Engine = {
      name: 'allow',
      judge: async (r) => ({
        action: 'allow',
        signals: [],
        outputPrompt: r.text,
        obfuscationMap: null,
        riskScore: 0,
        policyId: r.policy,
        policyVersion: '1',
      }),
    };
    const aam = new Aam({ engine, cacheBytes: budget });
    const before = heapAfterGc();
    // 40,000 texts of 1 KB: 40 MB of text, about 7.7 MB of entries: past the budget.
    for (let i = 0; i < 40_000; i++) await aam.document(`${i} ${'z'.repeat(1024)}`);
    const usage = aam.cacheUsage();
    expect(usage.bytes).toBeLessThanOrEqual(budget);
    expect(usage.entries).toBe(Math.floor(budget / ENTRY_BYTES));
    const retained = heapAfterGc() - before;
    // What the cache holds really is within what it counts (no text: 40 MB went through).
    expect(retained).toBeLessThan(usage.bytes);
  }, 60_000);
});

describe('a budget shared by several caches', () => {
  it('keeps their entries together within it, the least recently used cache shedding first', async () => {
    const budget = new CacheBudget(100 * ENTRY_BYTES);
    const engine = allowEngine();
    const [a, b, c] = [0, 1, 2].map(() => new Aam({ engine, cacheBudget: budget }));
    const fill = async (aam: Aam, tag: string) => {
      const r = aam.request();
      for (const t of texts(60, tag)) await r.document(t);
    };
    await fill(a, 'a');
    await fill(b, 'b');
    expect(budget.bytes).toBeLessThanOrEqual(budget.budget);
    expect([a, b].map((x) => x.cacheUsage().entries)).toEqual([40, 60]);
    await fill(c, 'c');
    expect([a, b, c].map((x) => x.cacheUsage().entries)).toEqual([0, 40, 60]);
    expect(budget.bytes).toBe(a.cacheUsage().bytes + b.cacheUsage().bytes + c.cacheUsage().bytes);
    // A cleared cache gives its share back.
    c.clear();
    expect(budget.bytes).toBe(40 * ENTRY_BYTES);
    // The most recent cache keeps all of its own, and re-judges nothing.
    const before = engine.calls;
    await fill(b, 'b');
    expect(engine.calls - before).toBe(20);
  });
});

describe('closed mode sends nothing while the terms are not synced, cached or not', () => {
  for (const cacheBytes of [0, undefined])
    it(`a request re-sent after a sync failure is withheld (cache ${cacheBytes ?? 'default'})`, async () => {
      const gate = new MockHostedGate();
      const hybrid = new Hybrid({ gate, sync: true });
      hybrid.applySyncedTerms(1, [{ value: 'Kestrel', category: 'PROJECT' }]);
      const aam = new Aam({
        engine: new VersionedEngine(),
        hybrid,
        cacheBytes,
        config: resolveConfig(),
      });
      expect(await send(aam, [`the Kestrel notes, ${KEY}`])).toEqual([
        'the PROJECT_1 notes, SECRET_1',
      ]);
      hybrid.syncFailed('hosted.sync_unavailable');
      expect(await send(aam, [`the Kestrel notes, ${KEY}`])).toEqual([
        '[withheld by Archangel Michael]',
      ]);
    });
});

describe('a shared budget that binds', () => {
  it('still never evicts what the current request used: a re-sent conversation re-judges only its overflow', async () => {
    // The shared budget, not the cache's own, is the limit: room for 50 of a conversation of 100.
    const engine = allowEngine();
    const aam = new Aam({ engine, cacheBudget: new CacheBudget(50 * ENTRY_BYTES) });
    const conversation = texts(100, 'turn');
    const perTurn: number[] = [];
    for (let turn = 0; turn < 3; turn++) {
      const before = engine.calls;
      const r = aam.request();
      for (const t of conversation) await r.document(t);
      perTurn.push(engine.calls - before);
    }
    expect(perTurn).toEqual([100, 50, 50]);
  });

  it('an insert that fits scans no cache, whatever their number', async () => {
    const shed = vi.spyOn(JudgmentCache.prototype, 'shed');
    const insert = (caches: number) => {
      const budget = new CacheBudget(1 << 30);
      const all = Array.from(
        { length: caches },
        () => new JudgmentCache<number>(1 << 25, () => 288, budget),
      );
      for (const c of all) {
        c.begin();
        c.set('warm', 1);
      }
      return () => {
        all[0].begin();
        for (let i = 0; i < 5_000; i++) all[0].set(`k${i}`, i);
        expect(budget.bytes).toBe((caches + 5_000) * 288);
      };
    };
    // A hundred times the caches: the same work, and a hundred times as much if each is looked at.
    expect(await growth(10, [100, 10_000], insert)).toBeLessThan(10);
    expect(shed).not.toHaveBeenCalled();
    shed.mockRestore();
  });
});
