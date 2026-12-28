// What the scan costs with a long periodic key: a session original such as a 20 KB email whose
// local part is `abab…`, forward-mapped over 40 KB of `abab…` (an attacker's document needs only to
// repeat the original's prefix). Comparing the key at every position where it could start is
// quadratic; the scan must stay linear in the text. Each case of `cost/scan-cost-case.ts` runs in
// a node process of its own, killed at its budget.
// - Scaling (always on): each case at N and 4N, by the main thread's CPU clock; the ratio of the
//   best of five each must stay at most 8 (linear about 4, quadratic about 16).
// - Absolute budget (only with `AAM_HOSTED_COST=1`, `apps/aam/scripts/hosted-cost.sh`): 250 ms at
//   40 KB, a case passing when one of three attempts ends within it; also with 5,000 keys sharing a
//   60-letter prefix over 40 KB of it.

import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const cost = process.env.AAM_HOSTED_COST === '1';
const dir = fileURLToPath(new URL('./cost/', import.meta.url));
const SETUP_MS = 300_000;

/** The runner's last line, parsed, or a failure when it isn't ready in time or passes `budgetMs`. */
function attemptOnce(args: string[], budgetMs: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ['--expose-gc', '--import', `${dir}resolve-ts.mjs`, `${dir}scan-cost-case.ts`, ...args],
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

async function scaling(kind: string, small: number): Promise<void> {
  const [s, l] = [`${kind}:${small}`, `${kind}:${4 * small}`];
  const times = (await attemptOnce(['scale', s, l], 600_000)) as {
    small: number[];
    large: number[];
  };
  const best = (t: number[]) => Math.min(...t);
  const ratio = best(times.large) / Math.max(best(times.small), 1e-3);
  console.log(
    `${s} ${best(times.small).toFixed(1)} ms, ${l} ${best(times.large).toFixed(1)} ms (CPU): ratio ${ratio.toFixed(1)}`,
  );
  expect(ratio, JSON.stringify(times)).toBeLessThanOrEqual(8);
}

async function within(spec: string, budgetMs: number): Promise<{ ms: number; unchanged: boolean }> {
  let last: unknown;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return (await attemptOnce([spec], budgetMs)) as { ms: number; unchanged: boolean };
    } catch (e) {
      last = e;
    }
  }
  throw last;
}

describe('what forward mapping a long periodic original costs, as the text grows', () => {
  it('stays linear with a long periodic email', async () => {
    await scaling('email', 10_000);
  }, 900_000);

  it('stays linear with a long periodic word', async () => {
    await scaling('run', 10_000);
  }, 900_000);
});

describe.skipIf(!cost)('what forward mapping a long periodic original costs', () => {
  for (const kind of ['email', 'run'])
    it(`forwards 40 KB with a 20 KB periodic ${kind} within 250 ms`, async () => {
      const r = await within(`${kind}:20000`, 250);
      console.log(`${kind}:20000: ${r.ms.toFixed(1)} ms`);
      expect(r.unchanged).toBe(true);
    }, 300_000);

  it('forwards 40 KB with 5,000 keys sharing a 60-letter prefix within 250 ms', async () => {
    const r = await within('prefix:40000', 250);
    console.log(`prefix:40000: ${r.ms.toFixed(1)} ms`);
    expect(r.unchanged).toBe(true);
  }, 300_000);
});
