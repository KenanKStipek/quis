import { afterEach, describe, expect, it, vi } from 'vitest';
import { growth } from './cost/measure.js';

/** A thread's clock as Linux keeps it: it goes by the tick, and what ends before the next one took no time at all. */
function byTheTick(tickMs: number) {
  let now = 1.3;
  vi.spyOn(process, 'threadCpuUsage').mockImplementation(() => ({
    user: Math.floor(now / tickMs) * tickMs * 1000,
    system: 0,
  }));
  return (ms: number) => {
    now += ms;
  };
}

describe('how the work grows with the text', () => {
  afterEach(() => vi.restoreAllMocks());

  // GitHub's Linux, 2026-12-28: a text twenty times as long "took 16,400 times as long", since the short one took 0.
  it.each([1, 4, 10])('is told on a clock that goes by %s ms', async (tick) => {
    const spend = byTheTick(tick);
    const sizes = [2_000, 40_000] as const;
    const linear = await growth(80, sizes, (n) => () => spend(n * 0.0004));
    expect(linear).toBeGreaterThan(8);
    expect(linear).toBeLessThan(50);
    expect(await growth(80, sizes, (n) => () => spend(n * n * 2e-7))).toBeGreaterThan(160);
  });
});
