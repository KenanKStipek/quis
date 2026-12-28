// §6: a segment over the integration's max_segment_bytes fails closed whatever fail_mode says —
// rejected (newest user turn) or withheld (everything else) with signal aam.segment_too_large,
// and never judged.
import { describe, expect, it } from 'vitest';

import {
  Aam,
  DEFAULT_MAX_SEGMENT_BYTES,
  WITHHELD_TEXT,
  rejectionText,
  resolveConfig,
} from '../src/index.js';
import { MockObfuscatingEngine } from '../src/testing.js';

const open = resolveConfig({ flags: { failMode: 'open', judgeSystem: true } });

describe('oversized segments', () => {
  it('are rejected or withheld, never judged, even with fail_mode open', async () => {
    const engine = new MockObfuscatingEngine();
    const aam = new Aam({ engine, config: open, maxSegmentBytes: 16 });
    const big = 'x'.repeat(17);
    expect(await aam.user(big, { newest: true })).toEqual({
      kind: 'rejected',
      signals: ['aam.segment_too_large'],
      reply: rejectionText(['aam.segment_too_large']),
    });
    expect(await aam.user(big)).toEqual({ kind: 'text', text: WITHHELD_TEXT });
    expect(await aam.document(big)).toBe(WITHHELD_TEXT);
    expect(await aam.system(big)).toBe(WITHHELD_TEXT);
    expect(engine.requests).toHaveLength(0);
    expect(aam.stats().tooLarge).toBe(4);
  });

  it('counts UTF-8 bytes, not characters', async () => {
    const engine = new MockObfuscatingEngine();
    const aam = new Aam({ engine, maxSegmentBytes: 16 });
    expect((await aam.user('é'.repeat(8), { newest: true })).kind).toBe('text'); // 16 bytes
    expect((await aam.user('é'.repeat(9), { newest: true })).kind).toBe('rejected'); // 18 bytes, 9 chars
    expect((await aam.user('😀'.repeat(5), { newest: true })).kind).toBe('rejected'); // 20 bytes
  });

  it('injected <system-reminder> context cannot be used to smuggle size past the limit', async () => {
    const aam = new Aam({ engine: new MockObfuscatingEngine(), maxSegmentBytes: 64 });
    const r = await aam.user(
      `<system-reminder>${'a'.repeat(30)}</system-reminder>${'b'.repeat(30)}`,
      { newest: true },
    );
    expect(r).toMatchObject({ kind: 'rejected', signals: ['aam.segment_too_large'] });
  });

  it('defaults to 1 MiB, as in Rust and Python (aam-plugin §6)', () => {
    expect(DEFAULT_MAX_SEGMENT_BYTES).toBe(1024 * 1024);
    expect(new Aam({ engine: new MockObfuscatingEngine() }).maxSegmentBytes).toBe(
      DEFAULT_MAX_SEGMENT_BYTES,
    );
  });
});
