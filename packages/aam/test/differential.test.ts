// Differential check against conformance/aam/reference.py on seeded random inputs (astral
// characters, glued placeholders, overlapping keys, random chunkings), plus multi-step sessions
// (originals recurring across requests, per-request renumbering). Without python3 it is skipped
// locally but FAILS in CI (CI env var set): the reference must actually run there.

import { spawnSync } from 'node:child_process';
import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { Session, StreamRestorer, forward, restoreJson, restoreText } from '../src/index.js';
import { sessionMaps } from '../src/session.js';

const conformance = join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam');
const hasPython = spawnSync('python3', ['--version']).status === 0;
/** The reference run is a few seconds: against hanging only. */
const PYTHON_TIMEOUT_MS = 240_000;
/** The test's own limit: past python3's, so that it is python3's that says what hung. */
const REFERENCE = { timeout: PYTHON_TIMEOUT_MS + 60_000 };
const inCI = !!process.env.CI && process.env.CI !== 'false';

function rng(seed: number) {
  return () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
}

const ALPHABET = [
  'S',
  'E',
  'C',
  'R',
  'T',
  '_',
  '1',
  '2',
  '0',
  ' ',
  '.',
  'x',
  'é',
  '😀',
  '\n',
  '"',
  'A',
  'K',
  'Y',
  '-',
];
const KEYS = [
  'SECRET_1',
  'SECRET_10',
  'SECRET_2',
  'EMAIL_1',
  'API_KEY_1',
  'A_1',
  'ab',
  '😀',
  'x-y',
  'SECRET_1_1',
  '_X_1',
  '(5) 0',
  '-x',
];

function generate(n: number) {
  const r = rng(42);
  const pick = <T>(xs: T[]) => xs[Math.floor(r() * xs.length)];
  const cases = [];
  for (let i = 0; i < n; i++) {
    const map: Record<string, string> = {};
    const count = 1 + Math.floor(r() * 5);
    for (let k = 0; k < count; k++)
      map[pick(KEYS)] = pick(['ORIG', 'o😀', 'Zoë', 'ab', 'x y', 'SECRET_2']);
    let input = '';
    const len = Math.floor(r() * 30);
    for (let k = 0; k < len; k++) input += r() < 0.35 ? pick(Object.keys(map)) : pick(ALPHABET);
    const chunks: string[] = [];
    const cps = Array.from(input);
    for (let at = 0; at < cps.length;) {
      const step = 1 + Math.floor(r() * 4);
      chunks.push(cps.slice(at, at + step).join(''));
      at += step;
    }
    cases.push({ map, input, chunks });
  }
  return cases;
}

const PY = `
import json, sys
sys.path.insert(0, sys.argv[1])
import reference as ref
cases = json.load(sys.stdin)
out = []
for c in cases:
    m = c["map"]
    restored = ref.restore_text(c["input"], m)
    fwd = ref.forward(c["input"], m)
    s = ref.Session()
    absorbed = None
    try:
        a = s.absorb(c["input"], {k: m[k] for k in m if ref.PLACEHOLDER_RE.match(k)})
        absorbed = [a, s.reverse_map]
    except ValueError:
        pass
    out.append({"restored": restored, "forward": fwd, "absorbed": absorbed,
                "stream": ref.stream_all(c["chunks"], m),
                "json": ref.restore_json({"k": c["input"], c["input"]: [c["input"]]}, m)})
print(json.dumps(out, ensure_ascii=False))
`;

function python(script: string, input: unknown): any {
  // Its input is a file, which has an end whatever happens; on a busy computer python3 once waited for
  // ever for the end of a pipe.
  const dir = mkdtempSync(join(tmpdir(), 'aam-differential-'));
  const path = join(dir, 'cases.json');
  writeFileSync(path, JSON.stringify(input));
  const stdin = openSync(path, 'r');
  const run = spawnSync('python3', ['-c', script, conformance], {
    stdio: [stdin, 'pipe', 'pipe'],
    encoding: 'utf8',
    maxBuffer: 1 << 28,
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    timeout: PYTHON_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  closeSync(stdin);
  rmSync(dir, { recursive: true });
  expect(run.error, `python3 gave no answer within ${PYTHON_TIMEOUT_MS / 1000} s`).toBeUndefined();
  expect(run.status, run.stderr).toBe(0);
  return JSON.parse(run.stdout);
}

/** Sessions of 2–6 requests; each request's engine map numbers from 1 and reuses a small pool of originals. */
function generateSessions(n: number) {
  const r = rng(7);
  const pick = <T>(xs: T[]) => xs[Math.floor(r() * xs.length)];
  const POOL = [
    'sk-test-CANARY-1',
    'sk-test-CANARY-2',
    'jane@example.com',
    'Zoë 😀',
    '555-0100',
    'SECRET_9',
    'a b',
  ];
  const CATS = ['SECRET', 'EMAIL', 'API_KEY', 'PHONE'];
  const FILL = [' ', ' and ', '.', 'x', '\n', 'é', '😀', 'SECRET_1', '_', '-'];
  const sessions = [];
  for (let i = 0; i < n; i++) {
    const steps = [];
    const count = 2 + Math.floor(r() * 5);
    for (let k = 0; k < count; k++) {
      const map: Record<string, string> = {};
      const counters: Record<string, number> = {};
      const used = new Set<string>();
      const size = 1 + Math.floor(r() * 4);
      for (let j = 0; j < size; j++) {
        const original = pick(POOL);
        if (used.has(original)) continue; // the engine names each original once per request
        used.add(original);
        const cat = pick(CATS);
        counters[cat] = (counters[cat] ?? 0) + 1;
        map[`${cat}_${counters[cat]}`] = original;
      }
      const keys = Object.keys(map);
      let output = '';
      const len = Math.floor(r() * 8);
      for (let j = 0; j < len; j++) output += r() < 0.5 ? pick(keys) : pick(FILL);
      let probe = '';
      for (let j = 0; j < 6; j++) probe += r() < 0.5 ? pick(POOL) : pick(FILL);
      steps.push({ map, output, probe });
    }
    sessions.push(steps);
  }
  return sessions;
}

const PY_SESSIONS = `
import json, sys
sys.path.insert(0, sys.argv[1])
import reference as ref
out = []
for steps in json.load(sys.stdin):
    s = ref.Session()
    res = []
    for st in steps:
        a = s.absorb(st["output"], st["map"])
        res.append({"absorbed": a, "reverse": dict(s.reverse_map), "forward": ref.forward(st["probe"], s.forward_map),
                    "restored": ref.restore_text(a, s.reverse_map)})
    out.append(res)
print(json.dumps(out, ensure_ascii=False))
`;

describe.skipIf(!hasPython && !inCI)('differential vs reference.py', () => {
  it('has python3 (required in CI)', () => {
    expect(
      hasPython,
      'python3 is required in CI for the differential check against conformance/aam/reference.py',
    ).toBe(true);
  });

  it('agrees on multi-step sessions', REFERENCE, () => {
    if (!hasPython) throw new Error('python3 missing');
    const sessions = generateSessions(400);
    const expected = python(PY_SESSIONS, sessions) as any[][];
    sessions.forEach((steps, i) => {
      const s = new Session();
      steps.forEach((st, k) => {
        const e = expected[i][k]!;
        const where = JSON.stringify({ session: i, step: k, steps });
        const a = s.absorb(st.output, st.map);
        expect(a, where).toBe(e.absorbed);
        expect(Object.fromEntries(sessionMaps(s).reverse), where).toEqual(e.reverse);
        expect(s.forward(st.probe), where).toBe(e.forward);
        expect(restoreText(a, sessionMaps(s).reverse), where).toBe(e.restored);
      });
    });
  });

  it('agrees on seeded random cases', REFERENCE, () => {
    if (!hasPython) throw new Error('python3 missing');
    const cases = generate(1500);
    const expected = python(PY, cases) as Record<string, any>[];
    cases.forEach((c, i) => {
      const e = expected[i];
      const where = JSON.stringify(c);
      expect(restoreText(c.input, c.map), where).toBe(e.restored);
      expect(forward(c.input, c.map), where).toBe(e.forward);
      const r = new StreamRestorer(c.map);
      expect(c.chunks.map((x) => r.push(x)).join('') + r.finish(), where).toBe(e.stream);
      expect(restoreJson({ k: c.input, [c.input]: [c.input] }, c.map), where).toEqual(e.json);
      if (e.absorbed) {
        const s = new Session();
        const req = Object.fromEntries(
          Object.entries(c.map).filter(([k]) => /^[A-Z][A-Z0-9_]*_[1-9][0-9]*$/.test(k)),
        );
        expect(s.absorb(c.input, req), where).toBe(e.absorbed[0]);
        expect(Object.fromEntries(sessionMaps(s).reverse), where).toEqual(e.absorbed[1]);
      }
    });
  });
});
