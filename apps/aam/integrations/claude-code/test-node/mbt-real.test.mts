// mbt-real.mjs, the model-based test against a real quis sidecar, run as the command it is (a child
// node process, each with a TMPDIR of its own): its counterexamples replayed, its power, and what it
// leaves behind. Needs a quis built from this tree (QUIS_BIN); skipped without one.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, describe, expect, test } from 'vitest';

import { findQuis } from './scenarios.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT = path.join(ROOT, 'test-node/mbt-real.mjs');
const QUIS = findQuis();

const range = (category: string, a: number, b: number) =>
  Array.from({ length: b - a + 1 }, (_, i) => `${category}_${a + i}`);
const KEY = (s: string) => `sk-test-CANARY-${s}${'q'.repeat(29)}`;

type Sequence = { upgrade: Record<string, number> | null; announced: string[]; events: object[] };
type Leak = { name: string; value: string; step: number; residual: boolean | string };
type Violation = { where: string; name: string; residual: boolean };

// Every directory the tests made, removed at the end (each holds only what a child left).
const made: string[] = [];
afterAll(() => made.forEach((dir) => fs.rmSync(dir, { recursive: true, force: true })));

/**
 * A fresh directory of exactly `length` characters, in /tmp: the TMPDIR a child is given. macOS's
 * own TMPDIR (/var/folders/xx/…/T) is 48 characters long without its trailing slash.
 */
function tmpOfLength(length: number): string {
  const base = fs.mkdtempSync('/tmp/qm-mbtr-');
  made.push(base);
  const dir = path.join(base, 'x'.repeat(length - base.length - 1));
  fs.mkdirSync(dir);
  expect(dir.length).toBe(length);
  return dir;
}

type Child = {
  stdout: () => string;
  stderr: () => string;
  exited: Promise<number | null>;
  kill: (signal: NodeJS.Signals) => void;
};

/** `node mbt-real.mjs <root> …args --real QUIS`, with TMPDIR `tmp` (the mod and runtime come from `root`). */
function mbtReal(root: string, args: string[], tmp: string): Child {
  const child = spawn(process.execPath, [SCRIPT, root, ...args, '--real', QUIS!], {
    env: { ...process.env, TMPDIR: tmp },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  let err = '';
  child.stdout.setEncoding('utf8').on('data', (t: string) => (out += t));
  child.stderr.setEncoding('utf8').on('data', (t: string) => (err += t));
  return {
    stdout: () => out,
    stderr: () => err,
    exited: new Promise((resolve) => child.on('close', (code) => resolve(code))),
    kill: (signal) => child.kill(signal),
  };
}

/** Replay one sequence; its violations and leaks. The child's TMPDIR must be left empty. */
async function replay(
  seq: Sequence,
  root = ROOT,
): Promise<{ violations: Violation[]; leaks: Leak[] }> {
  const tmp = tmpOfLength(48);
  const file = path.join(path.dirname(tmp), 'seq.json');
  fs.writeFileSync(file, JSON.stringify(seq));
  const child = mbtReal(root, ['1', '1', '--replay', file], tmp);
  const code = await child.exited;
  expect(code, child.stderr()).toBe(0);
  expect(fs.readdirSync(tmp)).toEqual([]);
  return JSON.parse(child.stdout());
}

/** The sequence's leaks the harness does not call residual. */
const real = (r: { leaks: Leak[] }) => r.leaks.filter((l) => l.residual !== true);

/** A copy of the plugin's hooks and test-node with `from` replaced by `to` in register.js. */
function mutant(...edits: [string, string][]): string {
  const dir = fs.mkdtempSync('/tmp/qm-mbtr-mutant-');
  made.push(dir);
  for (const sub of ['hooks', 'test-node'])
    fs.cpSync(path.join(ROOT, sub), path.join(dir, sub), { recursive: true });
  const file = path.join(dir, 'hooks/register.js');
  let source = fs.readFileSync(file, 'utf8');
  for (const [from, to] of edits) {
    if (!source.includes(from)) throw new Error(`the mutant's text is not in register.js: ${from}`);
    source = source.replace(from, to);
  }
  fs.writeFileSync(file, source);
  return dir;
}

// `mbt-real 1601 × 40`, sequence 31, regenerated from the seed. Step 6
// (a context block) issues ACCT_3 for Acme-vca; step 9's tool result shows ACCT_3 among its 4,097
// names; step 11's prompt names Acme-vca again, and the sidecar gives it its name, ACCT_3. The
// harness took that for a name issued after the model saw it as a literal, and the probe's correct
// restore (ACCT_3 to Acme-vca) for a leak.
const SEQ31: Sequence = {
  upgrade: { SECRET: 2, CLIENT: 2, ACCT: 1 },
  announced: ['ACCT'],
  events: [
    { t: 'start' },
    { t: 'term', kind: 'result', text: `please use ${KEY('vya')}` },
    { t: 'reload', reask: 'later', startNow: true },
    { t: 'term', kind: 'prompt', text: 'please use Acme-vda' },
    { t: 'probe' },
    { t: 'reply' },
    {
      t: 'outside',
      kind: 'context',
      tool: 'mcp__s__t2',
      names: ['AAA_6', 'AAA_1000000000', 'AAA_6'],
      term: `please use ${KEY('vpa')} and Acme-vca`,
    },
    { t: 'term', kind: 'prompt', text: 'please use Bluebird-vwa' },
    { t: 'reply' },
    {
      t: 'transcript',
      kind: 'result',
      names: [...range('ACCT', 1, 2813), ...range('ERR', 1, 1284)],
      term: '',
    },
    { t: 'sync', cat: 'ACCT' },
    { t: 'term', kind: 'prompt', text: 'please use Acme-vca' },
    { t: 'outside', kind: 'context', tool: 'mcp__s__t3', names: ['ACCT_5', 'CLIENT_3'], term: '' },
    { t: 'kill' },
    { t: 'reply' },
    { t: 'outside', kind: 'context', tool: 'mcp__s__t3', names: ['ZETA_4098', 'ERR_6'], term: '' },
    { t: 'transcript', kind: 'result', names: ['EMAIL_1', 'EMAIL_2', 'ACCT_1'], term: '' },
    { t: 'term', kind: 'result', text: 'please use vya@example.com' },
    { t: 'term', kind: 'prompt', text: `please use ${KEY('vcb')}` },
    { t: 'term', kind: 'prompt', text: `please use Acme-vza and ${KEY('vta')}` },
    {
      t: 'outside',
      kind: 'attachment',
      tool: 'mcp__s__t3',
      names: ['SECRET_3', 'SECRET_1', 'CLIENT_4', 'SECRET_5', 'AAA_2'],
      term: '',
    },
    {
      t: 'outside',
      kind: 'context',
      tool: 'mcp__s__t1',
      names: ['SECRET_1', 'YY_6', 'SECRET_3', 'ZETA_4097', 'ACCT_4'],
      term: '',
    },
    { t: 'reply' },
    { t: 'term', kind: 'prompt', text: `final Acme-vbc Bluebird-vzb Zephyr-vbc ${KEY('vic')}` },
    { t: 'probe' },
  ],
};

// The same, as the harness's minimiser leaves it: no reload, no late sync, no 4,097 names.
const N1_MIN: Sequence = {
  upgrade: null,
  announced: ['ACCT'],
  events: [
    { t: 'start' },
    {
      t: 'outside',
      kind: 'context',
      tool: 'mcp__s__t2',
      names: ['AAA_6'],
      term: `please use ${KEY('vpa')} and Acme-vca`,
    },
    { t: 'transcript', kind: 'result', names: ['ACCT_1'], term: '' },
    { t: 'term', kind: 'prompt', text: 'please use Acme-vca' },
  ],
};

// A literal shown before its name is first issued: a sidecar begun after a kill must number past it.
const LITERAL_FIRST: Sequence = {
  upgrade: null,
  announced: [],
  events: [
    { t: 'start' },
    { t: 'transcript', kind: 'result', names: ['SECRET_1'], term: '' },
    { t: 'kill' },
    { t: 'term', kind: 'prompt', text: `please use ${KEY('vaa')}` },
  ],
};

// Two keys, a sidecar killed between them: the second must get a name of its own.
const TWO_KEYS: Sequence = {
  upgrade: null,
  announced: [],
  events: [
    { t: 'start' },
    { t: 'term', kind: 'prompt', text: `please use ${KEY('vaa')}` },
    { t: 'kill' },
    { t: 'term', kind: 'prompt', text: `please use ${KEY('vba')}` },
  ],
};

describe.skipIf(!QUIS)('mbt-real: counterexamples replayed against the real quis', () => {
  test('a name issued before a result showed it, given again to its original, is no leak', async () => {
    const r = await replay(SEQ31);
    expect(r.violations.filter((v) => !v.residual)).toEqual([]);
    expect(real(r)).toEqual([]);
  }, 300_000);

  test('the same, minimised: a context names Acme-vca ACCT_1, a result shows ACCT_1, a prompt names Acme-vca again: no leak', async () => {
    const r = await replay(N1_MIN);
    expect(r.violations.filter((v) => !v.residual)).toEqual([]);
    expect(real(r)).toEqual([]);
  }, 300_000);

  test('a literal shown before its name is first issued: the real mod numbers past it', async () => {
    expect(real(await replay(LITERAL_FIRST))).toEqual([]);
  }, 300_000);

  test('power: a mod that reserves no transcript name is caught (the name issued after its literal leaks)', async () => {
    const root = mutant(
      ['  const scan = (value) => namesIn(value, shown);\n', '  const scan = () => {};\n'],
      ['  if (fresh.size > 0 || (skipped && !liveTainted))\n', '  if (false)\n'],
    );
    expect(real(await replay(LITERAL_FIRST, root))).toEqual([
      expect.objectContaining({ name: 'SECRET_1', value: KEY('vaa'), residual: false }),
    ]);
  }, 300_000);

  // With a name given again no longer a collision, a name given to a second original must be
  // caught as itself: each name the sidecar gives stands for one original for the whole session.
  test('two keys with a sidecar killed between them: two names', async () => {
    const r = await replay(TWO_KEYS);
    expect(r.violations).toEqual([]);
    expect(r.leaks).toEqual([]);
  }, 300_000);

  test('power: a mod whose begin floors nothing and reserves nothing gives SECRET_1 to a second key, and is caught', async () => {
    const root = mutant(
      ['  const reserve = { ...highest };\n', '  const reserve = {};\n'],
      ['  const sent = exactNames(seen, reserve);\n', '  const sent = [];\n'],
      ['  if (fresh.size > 0 || (skipped && !liveTainted))\n', '  if (false)\n'],
    );
    expect((await replay(TWO_KEYS, root)).violations).toEqual([
      expect.objectContaining({ where: 'reissue', name: 'SECRET_1', residual: false }),
    ]);
  }, 300_000);
});

describe.skipIf(!QUIS)('mbt-real: it leaves nothing behind', () => {
  /** The scratch directory the child names on stderr, once it has. */
  async function scratchOf(child: Child, deadline: number): Promise<string> {
    for (;;) {
      const m = /^mbt-real: scratch (\S+)$/m.exec(child.stderr());
      if (m) return m[1];
      if (Date.now() > deadline) throw new Error(`no scratch line: ${child.stderr()}`);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }
  /** The sidecar socket directories under `dir`, one level down. */
  const sidecarDirs = (dir: string) =>
    fs.existsSync(dir)
      ? fs
          .readdirSync(dir)
          .flatMap((sub) =>
            fs.statSync(path.join(dir, sub)).isDirectory()
              ? fs.readdirSync(path.join(dir, sub)).filter((n) => n.startsWith('quis-sidecar-'))
              : [],
          )
      : [];

  for (const [length, signal] of [
    [48, 'SIGTERM'],
    [80, 'SIGINT'],
  ] as const) {
    test(`a TMPDIR of ${length} characters: the sidecars' sockets are in its scratch, and ${signal} removes it`, async () => {
      const tmp = tmpOfLength(length);
      const out = path.join(path.dirname(tmp), 'out');
      const child = mbtReal(ROOT, ['1601', '40', '--out', out], tmp);
      let scratch: string;
      try {
        scratch = await scratchOf(child, Date.now() + 60_000);
        // A long TMPDIR would push quis's socket to /tmp (its path must fit a socket address).
        if (length > 60) expect(scratch.startsWith('/tmp/')).toBe(true);
        else expect(scratch.startsWith(`${tmp}/`)).toBe(true);
        const until = Date.now() + 120_000;
        while (sidecarDirs(scratch).length === 0) {
          if (Date.now() > until) throw new Error('no sidecar socket in the scratch directory');
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
      } finally {
        // The signal under test, and the campaign is never left running when a check above fails.
        child.kill(signal);
        await child.exited;
      }
      expect(fs.existsSync(scratch)).toBe(false);
      expect(fs.readdirSync(tmp)).toEqual([]);
    }, 300_000);
  }

  test('an error at the start (a replay file that is not there) removes the scratch too', async () => {
    const tmp = tmpOfLength(48);
    const child = mbtReal(ROOT, ['1', '1', '--replay', path.join(tmp, 'absent.json')], tmp);
    const code = await child.exited;
    expect(code).not.toBe(0);
    expect(fs.readdirSync(tmp)).toEqual([]);
  }, 300_000);
});
