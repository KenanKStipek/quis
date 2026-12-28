// What the code under test costs, whatever else the computer does.
//
// A test that says "slow" must mean our code. On a busy computer a process waits for its turn, and a
// clock on the wall counts the waiting. This thread's processor time counts only the work. It still
// varies about three times between a computer's fast and its slow cores, so where the fault is work
// that grows faster than the text, two sizes are compared (`growth`). What only another process or a
// timer can show is no matter of this file: count what happened there, and let a time limit stop only
// what hangs.
//
// Every TypeScript test here that measures its own work uses it, those of the other packages too.

/** The processor time this thread has used, in ms. */
export function cpuMs(): number {
  const { user, system } = process.threadCpuUsage();
  return (user + system) / 1000;
}

/** The processor time `work` takes on this thread, in ms, whatever it awaits. */
export async function costOf(work: () => unknown): Promise<number> {
  const started = cpuMs();
  await work();
  return cpuMs() - started;
}

/**
 * Linux counts a thread's time by the tick (up to 10 ms): what ends before the next one took nothing.
 * So short work is done again and again until so much time has passed (ms), and the time is shared out.
 */
const ENOUGH_MS = 60;

/** The processor time of one run of `work`, in ms: work that can be done again as it is, and doesn't wait for anything. */
export function costOfOneRun(work: () => unknown): number {
  const started = cpuMs();
  let [spent, runs] = [0, 0];
  do {
    work();
    runs++;
    spent = cpuMs() - started;
  } while (spent < ENOUGH_MS && runs < 5000);
  return spent / runs;
}

/** The processor time of one run of the work that `make` prepares for `size`, in ms. */
async function costOfOne(
  make: (size: number) => (() => unknown) | Promise<() => unknown>,
  size: number,
): Promise<number> {
  let [spent, runs] = [0, 0];
  do {
    spent += await costOf(await make(size));
    runs++;
  } while (spent < ENOUGH_MS && runs < 2000);
  return spent / runs;
}

/**
 * How many times the processor time of the size `small` the size `large` takes, each the best of its
 * rounds. `make` prepares the work of a size, unmeasured and anew for each round. The first round only
 * warms up. They take turns, so that a slow core falls on both, for three rounds at least and nine at
 * most: it stops as soon as the answer is under `limit`, or far over it (after one round where that
 * took a second and more: no chance then, and more rounds would take minutes).
 */
export async function growth(
  limit: number,
  [small, large]: readonly [number, number],
  make: (size: number) => (() => unknown) | Promise<() => unknown>,
): Promise<number> {
  await (
    await make(small)
  )();
  let [least, most, times] = [Infinity, Infinity, Infinity];
  for (let round = 1; round <= 9; round++) {
    least = Math.min(least, await costOfOne(make, small));
    most = Math.min(most, await costOfOne(make, large));
    times = most / Math.max(least, 0.001);
    const far = times > 2 * limit;
    if (round >= 3 ? far || times < limit : far && most > 1000) break;
  }
  return times;
}
