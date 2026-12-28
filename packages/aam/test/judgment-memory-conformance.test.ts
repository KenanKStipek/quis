// Judgment memory's record format against conformance/aam/judgment_memory.json: the vectors quis
// (aam-core's tests/judgment_memory_conformance.rs) and reference.py check too, so TypeScript reads and
// writes byte for byte what Rust does (one machine, one key).

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import {
  MERGE_RULES,
  applySpans,
  decodeOutcome,
  encodeOutcome,
  mergedJudgment,
  splitRecords,
  type MemoryOutcome,
  type Span,
} from '../src/judgment-memory.js';
import { MemoryKeys, hostedFingerprint, localFingerprint, sealKey } from '../src/memory-node.js';

const vectors = JSON.parse(
  readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/judgment_memory.json'),
    'utf8',
  ),
) as Record<string, any>;

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const bytes = (h: string) => new Uint8Array(Buffer.from(h, 'hex'));
const key = bytes(vectors.key);
const keys = new MemoryKeys(key);
const enc = new TextEncoder();
const spans = (s: [number, number, number][]): Span[] =>
  s.map(([start, end, marker]) => ({ start, end, marker: marker as 0 | 1 }));
const outcome = (o: any): MemoryOutcome => ({
  kind: o.kind,
  action: o.action,
  signals: o.signals,
  spans: spans(o.spans),
});
const asVector = (o: MemoryOutcome) => ({
  kind: o.kind,
  action: o.action,
  signals: o.signals,
  spans: o.spans.map((s) => [s.start, s.end, s.marker]),
});

describe('judgment memory (conformance/aam/judgment_memory.json)', () => {
  it('derives the sealing key', () => {
    expect(hex(sealKey(key))).toBe(vectors.seal_key);
  });

  it('embeds the merge rules the vectors name', () => {
    expect(MERGE_RULES).toBe(vectors.merge_rules);
  });

  it('names conversations', () => {
    expect(vectors.conversation_cases.some((c: any) => c.integration === 'pi')).toBe(true);
    for (const c of vectors.conversation_cases)
      expect(keys.conversationName(c.integration, c.conversation), c.integration).toBe(c.expected);
  });

  it('makes fingerprints over length-prefixed fields', () => {
    for (const c of vectors.fingerprint_cases) {
      const fields = c.fields.map((f: any) =>
        typeof f === 'string' ? enc.encode(f) : bytes(f.hex),
      );
      expect(hex(keys.fingerprint(fields)), c.name).toBe(c.expected);
    }
  });

  it('keys local and hosted records', () => {
    for (const c of vectors.local_cases)
      expect(
        hex(localFingerprint(keys, bytes(c.vector), c.policy_id, c.policy_version, c.text)),
        c.name,
      ).toBe(c.expected);
    for (const c of vectors.hosted_cases)
      expect(
        hex(
          hostedFingerprint(
            keys,
            c.judging_version,
            c.merge_rules,
            c.client_build,
            c.policy_id,
            c.target_model,
            c.placeholders,
            c.cleaned,
          ),
        ),
        c.name,
      ).toBe(c.expected);
  });

  it('encodes values, and refuses what may not be stored', () => {
    for (const c of vectors.value_cases) {
      const got = encodeOutcome(outcome(c.outcome));
      expect(got === null ? 'error' : hex(got), c.name).toBe(c.expected);
      if (got !== null) expect(asVector(decodeOutcome(got)!), c.name).toEqual(c.outcome);
    }
  });

  it('decodes values, every rule checked again', () => {
    for (const c of vectors.decode_cases) {
      const got = decodeOutcome(bytes(c.value));
      expect(got === null ? 'error' : asVector(got), c.name).toEqual(c.expected);
    }
  });

  it('frames and seals records with a given nonce', () => {
    for (const c of vectors.record_cases)
      expect(hex(keys.record(bytes(c.fingerprint), bytes(c.nonce), bytes(c.value))!), c.name).toBe(
        c.expected,
      );
  });

  it('opens a record only under its own fingerprint, unchanged, under this key', () => {
    for (const c of vectors.open_cases) {
      const { records } = splitRecords(bytes(c.record));
      expect(records.length, c.name).toBe(1);
      const r = records[0];
      const got = keys.open(bytes(c.fingerprint), r.nonce, r.sealed);
      expect(got === null ? 'error' : hex(got), c.name).toBe(c.expected);
    }
  });

  it('splits files, and sees a torn tail', () => {
    for (const c of vectors.file_cases) {
      const { records, torn } = splitRecords(bytes(c.file.join('')));
      expect({ records: records.length, torn }, c.name).toEqual(c.expected);
    }
  });

  it('applies spans in UTF-8 byte offsets', () => {
    for (const c of vectors.spans_cases) {
      const got = applySpans(c.text, spans(c.spans));
      expect(got ?? 'error', c.name).toBe(c.expected);
    }
  });

  it('merges a hosted value onto a local judgment of the same cleaned text', () => {
    for (const c of vectors.merge_cases) {
      const map = Object.fromEntries(
        (c.local.placeholders ?? []).map((p: string) => [p, `original of ${p}`]),
      );
      const got = mergedJudgment(
        { action: c.local.action, signals: c.local.signals, output: c.local.output, map },
        outcome(c.hosted),
      );
      expect(
        got === null ? 'error' : { action: got.action, signals: got.signals, output: got.output },
        c.name,
      ).toEqual(c.expected);
      if (got !== null) expect(got.map, c.name).toEqual(map);
    }
  });
});
