// One case of `scan-cost.test.ts`, in a process of its own so the test can stop it at its budget:
// builds a session that knows one long periodic original, prints `ready`, forward-maps the text
// with it, then prints `{"ms", "unchanged"}`. With `scale <small> <large>`: builds both, prints
// `ready`, forwards each once to warm up, then five times each, interleaved, timed by the main
// thread's CPU clock, then prints `{"small": [ms…], "large": [ms…]}`.
//
//   node --import ./resolve-ts.mjs scan-cost-case.ts <case>
//   node --import ./resolve-ts.mjs scan-cost-case.ts scale <case> <case>
//
// A case, as aam-core's `scan_cost.rs`: `email:<n>`, a `"ab"` × n/2 email over `"ab"` × n (the key
// fails only at its `@`), or `run:<n>`, a `"ab"` × n/2 key over `"ab"` × n (it occurs at every other
// position, always inside a longer word, so it is never replaced), or `prefix:<n>`, 5,000 keys of
// 64 scalar values sharing a 60-letter prefix (`a` × 60, then four letters from `b` to `z`) over
// `a` × n (comparing every key that starts with `a` at every position costs seconds; none occurs).

import { Session } from '../../src/session.js';
import { cpuMs } from './measure.js';

type Case = { session: Session; text: string };

/** 5,000 keys of `a` × 60 and four letters from `b` to `z`. */
function prefixKeys(): string[] {
  return Array.from({ length: 5_000 }, (_, i) => {
    let tail = '';
    for (let d = 0, k = i; d < 4; d++, k = Math.floor(k / 25))
      tail += String.fromCharCode(98 + (k % 25));
    return 'a'.repeat(60) + tail;
  });
}

function build(spec: string): Case {
  const [kind, size] = spec.split(':');
  const n = Number(size);
  const keys =
    kind === 'email'
      ? [`${'ab'.repeat(n / 2)}@example.com`]
      : kind === 'run'
        ? ['ab'.repeat(n / 2)]
        : kind === 'prefix'
          ? prefixKeys()
          : undefined;
  if (keys === undefined) throw new Error(`no scan cost case ${spec}`);
  const map = Object.fromEntries(keys.map((k, i) => [`EMAIL_${i + 1}`, k]));
  const session = new Session();
  session.absorb(Object.keys(map).join(' '), map);
  return { session, text: kind === 'prefix' ? 'a'.repeat(n) : 'ab'.repeat(n) };
}

function cpuTimed(c: Case): number {
  (globalThis as { gc?: () => void }).gc?.();
  const started = cpuMs();
  c.session.forward(c.text);
  return cpuMs() - started;
}

if (process.argv[2] === 'scale') {
  const [small, large] = [build(process.argv[3]), build(process.argv[4])];
  console.log('ready');
  cpuTimed(small);
  cpuTimed(large);
  const times = { small: [] as number[], large: [] as number[] };
  for (let i = 0; i < 5; i++) {
    times.small.push(cpuTimed(small));
    times.large.push(cpuTimed(large));
  }
  console.log(JSON.stringify(times));
} else {
  const c = build(process.argv[2]);
  console.log('ready');
  const started = performance.now();
  const out = c.session.forward(c.text);
  console.log(JSON.stringify({ ms: performance.now() - started, unchanged: out === c.text }));
}
