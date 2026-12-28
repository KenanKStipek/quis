// The honest-gate corpus replayed: every case aam-core's `honest_gate_corpus`
// wrote (`AAM_HONEST_REPLAY_OUT`) — real gate-core verdicts as `/v1/process` returns them, on locally
// cleaned text — through `parseResult` and `merge`, with exactly Rust's result. Runs only when
// `AAM_HONEST_REPLAY` names that file (`apps/aam/scripts/honest-gate-corpus.sh`).

import { createReadStream } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { merge, type LocalJudgment } from '../src/hosted.js';
import { parseResult } from '../src/hosted-http.js';

const file = process.env.AAM_HONEST_REPLAY;

type Case = {
  scenario: string;
  policy: string;
  local: LocalJudgment;
  pieces: { text: string; wire: string }[];
  probes: { text: string; cut: number; wire: string }[];
  expected: 'invalid' | LocalJudgment;
};

/** The file's lines, which end with `\n` alone: readline ends one at U+2028 too, which a text in a case may hold. */
async function* linesOf(path: string): AsyncGenerator<string> {
  let rest = '';
  for await (const part of createReadStream(path, 'utf8')) {
    const lines = (rest + (part as string)).split('\n');
    rest = lines.pop() ?? '';
    yield* lines;
  }
  if (rest !== '') yield rest;
}

/** Rust holds the own words' placeholders in order, TypeScript as they came. */
const inOrder = (j: LocalJudgment | string) =>
  typeof j === 'string' || j.ownWords === undefined
    ? j
    : { ...j, ownWords: [...j.ownWords].sort() };

describe.skipIf(!file)('the honest-gate corpus, replayed', () => {
  it('gives Rust’s result on every case', async () => {
    let cases = 0;
    const mismatches: string[] = [];
    for await (const line of linesOf(file as string)) {
      if (line.trim() === '') continue;
      const c = JSON.parse(line) as Case;
      cases += 1;
      const got = merge(
        c.local,
        c.pieces.map((p) => ({ text: p.text, verdict: parseResult(p.wire) })),
        c.probes.map((p) => ({ text: p.text, cut: p.cut, verdict: parseResult(p.wire) })),
      );
      const want = c.expected === 'invalid' ? 'hosted.invalid' : c.expected;
      try {
        expect(inOrder(got)).toEqual(want);
      } catch {
        mismatches.push(`${c.scenario} ${c.policy} (${c.pieces.length} pieces)`);
      }
    }
    console.log(`honest-gate replay (TypeScript): ${cases} cases, ${mismatches.length} mismatches`);
    expect(mismatches.slice(0, 20)).toEqual([]);
    expect(cases).toBeGreaterThan(1000);
  }, 1_800_000);
});
