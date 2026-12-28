// Text already judged is never judged again (decided 2026-11-15): a long pi session
// in hybrid mode, judged once, then a second turn, a compaction and a /tree summary in the same
// process. Only the new text goes to the hosted gate. Counted through an in-process mock gate.

import { appendFileSync } from 'node:fs';

import { Hybrid } from '@archangelmichael/aam';
import { MockHostedGate, RULE_PHRASE } from '@archangelmichael/aam/testing';
import { describe, expect, it } from 'vitest';

import type { PiMessage, PiSummarizers } from '../src/index.js';
import { harness } from './harness.js';

const MB = 1024 * 1024;

/** A gate that counts calls and items, as the hosted gate would see them. */
function countingGate() {
  const gate = new MockHostedGate();
  return { gate, hybrid: new Hybrid({ gate }), items: () => gate.items.length };
}

/** A filler of `n` characters, distinct per `seed` (a tool's output, a file read). */
function filler(seed: number, n: number): string {
  const line = `line ${seed}: the quick brown fox jumps over the lazy dog; build ok in ${seed % 97} ms\n`;
  return line.repeat(Math.ceil(n / line.length)).slice(0, n);
}

/**
 * A pi transcript holding about `bytes` of judged text: user turns, assistant replies with tool
 * calls, tool results of about 4 KB (some with a secret, some with a hosted rule phrase), bash runs
 * and custom messages. `judged` counts the texts the hosted gate sees once.
 */
export function longSession(bytes: number): { messages: PiMessage[]; judged: number } {
  const messages: PiMessage[] = [];
  let size = 0;
  let judged = 0;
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
    judged += 2;
    if (i % 5 === 0) {
      const output = filler(i + 100_000, 2048);
      messages.push({ role: 'bashExecution', command: `npm test -- module_${i}`, output });
      size += output.length + 20;
      judged += 2;
    }
    if (i % 13 === 0) {
      const note = `note ${i}: ${filler(i + 200_000, 512)}`;
      messages.push({ role: 'custom', customType: 'note', content: note, display: true });
      size += note.length;
      judged += 1;
    }
  }
  return { messages, judged };
}

function summarizers(seen: { compact: unknown[]; branch: unknown[] }): PiSummarizers {
  return {
    async compact(preparation) {
      seen.compact.push(preparation);
      const p = preparation as { firstKeptEntryId?: string; tokensBefore?: number };
      return {
        summary: 'Summary of the session.',
        firstKeptEntryId: p.firstKeptEntryId ?? 'e',
        tokensBefore: p.tokensBefore ?? 1,
      };
    },
    async generateBranchSummary(entries) {
      seen.branch.push(entries);
      return { summary: 'Branch summary.' };
    },
  };
}

async function longSessionRun(bytes: number) {
  const { gate, hybrid, items } = countingGate();
  const seen = { compact: [] as unknown[], branch: [] as unknown[] };
  // JCACHE_MEASURE=real measures with the real engine (gate-core in WebAssembly) instead of the mock.
  const engine =
    process.env.JCACHE_MEASURE === 'real'
      ? await (await import('@archangelmichael/aam/node')).loadEngine()
      : undefined;
  const h = await harness({ hybrid, summarizers: summarizers(seen), engine });
  const { messages, judged } = longSession(bytes);

  const t0 = performance.now();
  await h.emit('context', { messages });
  const first = { items: items(), calls: gate.calls.length, ms: performance.now() - t0 };

  // The second turn: the reply, a new prompt and a new tool result.
  const turn2: PiMessage[] = [
    ...messages,
    { role: 'assistant', content: [{ type: 'text', text: 'Fixed.' }] },
    { role: 'user', content: 'Now run the whole suite', timestamp: 1e9 },
    {
      role: 'toolResult',
      toolCallId: 'tn',
      toolName: 'bash',
      content: [{ type: 'text', text: 'all 2,412 tests passed' }],
      isError: false,
    },
  ];
  const t1 = performance.now();
  await h.emit('context', { messages: turn2 });
  const second = {
    items: items() - first.items,
    prompts: gate.items.slice(first.items).map((i) => i.prompt),
    ms: performance.now() - t1,
  };

  // A compaction of everything but the last turns, in the same process.
  const cut = turn2.length - 6;
  const t2 = performance.now();
  const compaction = await h.emit('session_before_compact', {
    preparation: {
      firstKeptEntryId: 'k',
      tokensBefore: 1,
      messagesToSummarize: turn2.slice(0, cut),
      turnPrefixMessages: turn2.slice(cut, cut + 2),
      previousSummary: undefined,
    },
  });
  const compact = { items: items() - first.items - second.items, ms: performance.now() - t2 };

  // A /tree branch summary of the same entries.
  const before = items();
  const tree = await h.emit('session_before_tree', {
    preparation: {
      targetId: 'x',
      oldLeafId: 'y',
      commonAncestorId: null,
      userWantsSummary: true,
      entriesToSummarize: turn2.map((m, i) => ({
        type: 'message',
        id: `e${i}`,
        parentId: null,
        timestamp: 't',
        message: m,
      })),
    },
    signal: new AbortController().signal,
  });
  const branch = { items: items() - before };
  return { judged, first, second, compact, branch, compaction, tree, seen, notices: h.notices };
}

describe('a long pi session is judged once (hybrid mode)', () => {
  for (const size of [5, 20]) {
    it(`${size} MB: a second turn, a compaction and a /tree summary judge only new text`, async () => {
      const run = await longSessionRun(size * MB);
      // JCACHE_MEASURE=1 (or =real) appends the measurement to JCACHE_MEASURE_FILE.
      if (process.env.JCACHE_MEASURE && process.env.JCACHE_MEASURE_FILE)
        appendFileSync(
          process.env.JCACHE_MEASURE_FILE,
          `${size} MB: first ${run.first.items} items in ${run.first.calls} calls, ${run.first.ms.toFixed(0)} ms; ` +
            `second turn ${run.second.items} items, ${run.second.ms.toFixed(0)} ms; ` +
            `compaction ${run.compact.items} items, ${run.compact.ms.toFixed(0)} ms; tree ${run.branch.items} items, engine ${process.env.JCACHE_MEASURE}\n`,
        );
      expect(run.notices).toEqual([]);
      expect(run.first.items).toBe(run.judged);
      // Only the two new texts of the second turn.
      expect(run.second.prompts).toEqual(['Now run the whole suite', 'all 2,412 tests passed']);
      // The summaries were made (not cancelled), from judged text, with no hosted call at all.
      expect(run.compaction).toMatchObject({ compaction: { summary: 'Summary of the session.' } });
      expect(run.tree).toMatchObject({ summary: { summary: 'Branch summary.' } });
      expect(run.compact.items).toBe(0);
      expect(run.branch.items).toBe(0);
      expect(JSON.stringify(run.seen.compact)).not.toContain('sk-test-CANARY-');
      expect(JSON.stringify(run.seen.branch)).not.toContain('sk-test-CANARY-');
    }, 600_000);
  }
});
