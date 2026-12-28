// The measurement of judgment memory in pi: a 5 MB pi session (hybrid mode, the real gate-core
// wasm engine, an in-process gate that counts items and names a judging version), restarted. Per
// round, interleaved (the order rotating): a pi without memory, a pi with an empty store (the first
// run, which writes it), and a pi resuming with the store the first run wrote. Hosted items and wall
// time of `session_start` + the first `context`. Skipped unless JMEM_MEASURE=1; JMEM_MEASURE_FILE
// gets one JSON line per run and a summary.
//   JMEM_MEASURE=1 JMEM_MEASURE_FILE=/tmp/x pnpm exec vitest run --project root packages/aam-pi/test/memory-measure.test.ts

import { appendFileSync, chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { loadavg, tmpdir } from 'node:os';
import { join } from 'node:path';

import { Hybrid } from '@archangelmichael/aam';
import { MockHostedGate, RULE_PHRASE } from '@archangelmichael/aam/testing';
import { describe, expect, it } from 'vitest';

import type { PiMessage } from '../src/index.js';
import { harness } from './harness.js';

const MB = 1024 * 1024;

function filler(seed: number, n: number): string {
  const line = `line ${seed}: the quick brown fox jumps over the lazy dog; build ok in ${seed % 97} ms\n`;
  return line.repeat(Math.ceil(n / line.length)).slice(0, n);
}

/** judgment-cache.test.ts's long session: prompts, ~4 KB tool results (secrets, rule phrases), bash, notes. */
function longSession(bytes: number): PiMessage[] {
  const messages: PiMessage[] = [];
  let size = 0;
  for (let i = 0; size < bytes; i++) {
    const prompt = `Turn ${i}: look at src/module_${i}.ts and fix the failing test`;
    messages.push({ role: 'user', content: prompt, timestamp: i });
    messages.push({
      role: 'assistant',
      content: [
        { type: 'text', text: `Reading module ${i}.` },
        { type: 'toolCall', id: `t${i}`, name: 'read', arguments: { path: `src/module_${i}.ts` } },
      ],
    });
    let result = filler(i, 4096);
    if (i % 7 === 3) result += `\nconst key = "sk-test-CANARY-${i}-abcdef";\n`;
    if (i % 11 === 5) result += `\n// ${RULE_PHRASE} of the build\n`;
    messages.push({
      role: 'toolResult',
      toolCallId: `t${i}`,
      toolName: 'read',
      content: [{ type: 'text', text: result }],
      isError: false,
    });
    size += prompt.length + result.length;
    if (i % 5 === 0) {
      const output = filler(i + 100_000, 2048);
      messages.push({ role: 'bashExecution', command: `npm test -- module_${i}`, output });
      size += output.length + 20;
    }
    if (i % 13 === 0) {
      const note = `note ${i}: ${filler(i + 200_000, 512)}`;
      messages.push({ role: 'custom', customType: 'note', content: note, display: true });
      size += note.length;
    }
  }
  return messages;
}

const run = process.env.JMEM_MEASURE === '1';

describe.skipIf(!run)('judgment memory: a 5 MB pi session restarted (measurement)', () => {
  it('hosted items and time, without memory, with an empty store and with the store', async () => {
    const { loadEngine } = await import('@archangelmichael/aam/node');
    const engine = await loadEngine();
    const messages = longSession(5 * MB);
    const out = process.env.JMEM_MEASURE_FILE;
    const note = (line: string) => (out ? appendFileSync(out, `${line}\n`) : undefined);
    const dirs: string[] = [];
    const fresh = () => {
      const d = mkdtempSync(join(tmpdir(), 'am-jmpi-measure-'));
      chmodSync(d, 0o700);
      dirs.push(d);
      return d;
    };
    const warm = fresh();
    type Kind = 'none' | 'cold' | 'warm';
    const once = async (kind: Kind) => {
      const gate = Object.assign(new MockHostedGate(), { judgingVersion: 'jv1-measure' });
      const t0 = performance.now();
      const h = await harness({
        engine,
        hybrid: new Hybrid({ gate }),
        memory: kind === 'none' ? false : { dir: kind === 'warm' ? warm : fresh(), quis: null },
        session: { id: 'measured-session', file: '/scratch/measured.jsonl' },
      });
      await h.emit('session_start', { type: 'session_start', reason: 'resume' });
      const loaded = performance.now() - t0;
      await h.emit('context', { messages });
      const ms = performance.now() - t0;
      await h.emit('session_shutdown', { type: 'session_shutdown' });
      return { kind, items: gate.items.length, calls: gate.calls.length, ms, loadedMs: loaded };
    };
    // The store the restarts resume from: one first run writes it (timed as a cold run).
    const { mkdirSync } = await import('node:fs');
    rmSync(warm, { recursive: true, force: true });
    mkdirSync(warm, { mode: 0o700 });
    const gate = Object.assign(new MockHostedGate(), { judgingVersion: 'jv1-measure' });
    const seedStart = performance.now();
    const seeder = await harness({
      engine,
      hybrid: new Hybrid({ gate }),
      memory: { dir: warm, quis: null },
      session: { id: 'measured-session', file: '/scratch/measured.jsonl' },
    });
    await seeder.emit('session_start', { type: 'session_start', reason: 'startup' });
    await seeder.emit('context', { messages });
    await seeder.emit('session_shutdown', { type: 'session_shutdown' });
    note(
      `load ${loadavg()
        .map((l) => l.toFixed(1))
        .join(
          ' ',
        )}; ${messages.length} messages; seed run ${gate.items.length} items in ${gate.calls.length} calls, ${Math.round(performance.now() - seedStart)} ms`,
    );
    const rounds = Number(process.env.JMEM_ROUNDS ?? '5');
    const orders: Kind[][] = [
      ['none', 'cold', 'warm'],
      ['warm', 'none', 'cold'],
      ['cold', 'warm', 'none'],
    ];
    const results: Record<Kind, { items: number; ms: number; loadedMs: number }[]> = {
      none: [],
      cold: [],
      warm: [],
    };
    for (let r = 0; r < rounds; r++) {
      for (const kind of orders[r % 3]) {
        const res = await once(kind);
        results[kind].push(res);
        note(JSON.stringify({ round: r, ...res, load: loadavg()[0].toFixed(1) }));
      }
    }
    const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
    const summary = Object.fromEntries(
      (Object.keys(results) as Kind[]).map((k) => [
        k,
        {
          items: median(results[k].map((x) => x.items)),
          ms: Math.round(median(results[k].map((x) => x.ms))),
          loadedMs: Math.round(median(results[k].map((x) => x.loadedMs))),
        },
      ]),
    );
    note(
      `medians ${JSON.stringify(summary)}; items warm/none ${(summary.warm.items / summary.none.items).toFixed(4)}, time warm/none ${(summary.warm.ms / summary.none.ms).toFixed(3)}, time cold/none ${(summary.cold.ms / summary.none.ms).toFixed(3)}`,
    );
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
    rmSync(warm, { recursive: true, force: true });
    expect(summary.warm.items).toBe(0);
    expect(summary.none.items).toBeGreaterThan(1000);
  }, 1_800_000);
});
