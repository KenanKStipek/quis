// What checking a hosted answer costs: the coverage of the spans, the renumbering of new keys and
// the censoring alignment stay linear, the alignment's work bounded on a hostile answer. Each case of
// `cost/hosted-cost-case.ts` runs in a node process of its own, killed at its budget, so a slow
// check never runs on.
// - Scaling (always on, so a regression fails the suite): the coverage, renumbering, members and
//   marker-run cases at
//   sizes N and 4N, each merged once to warm up, then five times each, interleaved, by the main
//   thread's CPU clock; the ratio of the best of each must stay at most 8 (linear and `n log n` give
//   about 4, quadratic about 16). A ratio doesn't drift with load the way an absolute time does.
// - Absolute budgets (only with `AAM_HOSTED_COST=1`, `apps/aam/scripts/hosted-cost.sh`): each at
//   least ten times the quiet-machine time, so load doesn't fail them (the honest names document's
//   about twice, so that comparing every key with every signal, about 310 ms, fails it); a case
//   passes when one of three attempts ends within it. The honest names document's case needs `AAM_HOSTED_COST_CASE`,
//   the file aam-core's cost test wrote.

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const cost = process.env.AAM_HOSTED_COST === '1';
const honest = process.env.AAM_HOSTED_COST_CASE;
const dir = fileURLToPath(new URL('./cost/', import.meta.url));

/** Building a case may take this long; its merge then gets its budget. */
const SETUP_MS = 60_000;

type Result = { ms: number; keys: number; output: string };

/** One case's result, from the first of three attempts to end within `budgetMs`. */
async function run(which: string, budgetMs: number): Promise<Result> {
  let last: unknown;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return (await attemptOnce([which, honest ?? ''], budgetMs)) as Result;
    } catch (e) {
      last = e;
    }
  }
  throw last;
}

/**
 * Run the case runner once with `args`: its last line, parsed, or a failure when it isn't ready
 * within `SETUP_MS` or its merges pass `budgetMs` (the process is killed).
 */
function attemptOnce(args: string[], budgetMs: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ['--expose-gc', '--import', `${dir}resolve-ts.mjs`, `${dir}hosted-cost-case.ts`, ...args],
      { stdio: ['ignore', 'pipe', 'inherit'] },
    );
    const what = args.join(' ');
    let out = '';
    let timer = setTimeout(() => fail(`${what}: not ready within ${SETUP_MS} ms`), SETUP_MS);
    function fail(why: string) {
      clearTimeout(timer);
      child.kill('SIGKILL');
      reject(new Error(why));
    }
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      const ready = !out.includes('ready\n') && (out + chunk).includes('ready\n');
      out += chunk;
      if (ready) {
        clearTimeout(timer);
        timer = setTimeout(() => fail(`${what}: over its budget of ${budgetMs} ms`), budgetMs);
      }
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      const last = out.trim().split('\n').at(-1) ?? '';
      if (code !== 0 || !last.startsWith('{')) reject(new Error(`${what}: exit ${code}: ${out}`));
      else resolve(JSON.parse(last));
    });
  });
}

/**
 * The ratio of the best of five merges at `large` (4N) and at `small` (N), by CPU time, in a
 * process of its own stopped by a watchdog; at most 8 (linear about 4, quadratic about 16).
 */
async function scaling(small: string, large: string): Promise<void> {
  const times = (await attemptOnce(['scale', small, large], 600_000)) as {
    small: number[];
    large: number[];
  };
  const best = (t: number[]) => Math.min(...t);
  const ratio = best(times.large) / Math.max(best(times.small), 1e-3);
  console.log(
    `${small} ${best(times.small).toFixed(1)} ms, ${large} ${best(times.large).toFixed(1)} ms (CPU): ratio ${ratio.toFixed(1)}`,
  );
  expect(ratio, JSON.stringify(times)).toBeLessThanOrEqual(8);
}

describe('what checking a hosted answer costs, as it grows', () => {
  it('coverage is linear in the spans', async () => {
    await scaling('coverage:20000', 'coverage:80000');
  }, 900_000);

  it('renumbering is linear in the keys', async () => {
    await scaling('renumbering:16:500', 'renumbering:32:1000');
  }, 900_000);

  it('member categories are linear in the keys and signals', async () => {
    await scaling('members:2000', 'members:8000');
  }, 900_000);

  it('the censoring alignment over a run of literal markers is linear in the run', async () => {
    await scaling('markers:1000', 'markers:4000');
  }, 900_000);

  it('the marker-run case is merged, so its scaling times the whole check', async () => {
    const r = await run('markers:1000', 60_000);
    expect([r.output, r.keys]).toEqual(['obfuscate', 334 + 333]);
  }, 300_000);
});

describe.skipIf(!cost)('what checking a hosted answer costs', () => {
  it('merges 50,000 unit spans on a 50,000-byte piece within 1 s', async () => {
    const r = await run('coverage:50000', 1_000);
    console.log(`50,000 unit spans: ${r.ms.toFixed(0)} ms`);
    expect(r.output).toBe('censor');
  }, 300_000);

  it('merges 64 pieces of 4,000 new keys within 6 s', async () => {
    const r = await run('renumbering:64:4000', 6_000);
    console.log(`64 pieces x 4,000 new keys: ${r.ms.toFixed(0)} ms`);
    expect([r.output, r.keys]).toEqual(['obfuscate', 256_000]);
  }, 300_000);

  it('merges 8 pieces holding every alignment the old bound allowed open within 3 s', async () => {
    const r = await run('alignments:8:50000', 3_000);
    console.log(`8 pieces x 50,000 unit spans, every alignment open: ${r.ms.toFixed(0)} ms`);
    expect(r.output).toBe('censor');
  }, 300_000);

  it('merges 63 probes each read at the work bound, and 64 pieces, within 3 s', async () => {
    const r = await run('probes:63', 3_000);
    console.log(
      `63 probes of 4,000 bytes, each read by a search at its work bound, and 64 pieces of 50,000: ${r.ms.toFixed(0)} ms`,
    );
    expect(r.output).toBe('allow');
  }, 300_000);

  it('merges 63 astral probes, each with every sensitive span it may carry and read at the work bound, within 3 s', async () => {
    const r = await run('probes-astral:63', 3_000);
    console.log(
      `63 probes of 15,664 bytes of 𝒜, each with 15,662 sensitive spans and read at the work bound: ${r.ms.toFixed(0)} ms`,
    );
    expect(r.output).toBe('allow');
  }, 300_000);

  it('merges 8 pieces with the censoring search at its work bound within 3 s', async () => {
    const r = await run('work:8:50000', 3_000);
    console.log(
      `8 pieces x 50,000 bytes of nested parts, at the work bound: ${r.ms.toFixed(0)} ms`,
    );
    expect(r.output).toBe('censor');
  }, 300_000);

  it('merges 8 pieces with every output marker read as deep as the work bound allows within 3 s', async () => {
    const r = await run('prefixes:8:50000', 3_000);
    console.log(
      `8 pieces x 50,000 bytes of unit parts and marker prefixes, each marker read deep: ${r.ms.toFixed(0)} ms`,
    );
    expect(r.output).toBe('censor');
  }, 300_000);

  it('refuses originals each looked for far into a 50,000-byte piece within 3 s', async () => {
    const r = await run('originals:50000', 3_000);
    console.log(
      `25,000 originals of a 50,000-byte piece, each found only in its second half: ${r.ms.toFixed(0)} ms`,
    );
    expect(r.output).toBe('hosted.invalid');
  }, 300_000);

  it('refuses originals each read past every false start of a 50,000-byte piece within 3 s', async () => {
    const r = await run('originals-false-starts:50000', 3_000);
    console.log(
      `21,550 originals of two to six characters past 25,000 false starts each: ${r.ms.toFixed(0)} ms`,
    );
    expect(r.output).toBe('hosted.invalid');
  }, 300_000);

  it('merges 8 pieces of originals each past every false start within 3 s', async () => {
    const r = await run('originals-accepted:8:50000', 3_000);
    console.log(
      `8 pieces x 5,000 four-character originals past 25,000 false starts each: ${r.ms.toFixed(0)} ms`,
    );
    expect([r.output, r.keys]).toEqual(['obfuscate', 5_000]);
  }, 300_000);

  it.skipIf(!honest)(
    'merges the honest names document within 150 ms',
    async () => {
      const r = await run('honest', 150);
      console.log(`an honest names document, ${r.keys} keys: ${r.ms.toFixed(0)} ms`);
      expect(r.output).toBe('obfuscate');
      expect(r.keys).toBeGreaterThan(5_000);
    },
    300_000,
  );
});
