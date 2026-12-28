// One cost case of `hosted-cost.test.ts`, in a process of its own so the test can stop it at its
// budget: builds the case, prints `ready`, runs `merge`, then prints `{"ms", "keys", "output"}`.
// With `scale <small> <large>`: builds both, prints `ready`, merges each once to warm up, then five
// times each, interleaved, timed by the main thread's CPU clock (what the merge costs, whatever else
// the machine runs), then prints `{"small": [ms…], "large": [ms…]}`.
//
//   node --import ./resolve-ts.mjs hosted-cost-case.ts <case> [honest-case.json]
//   node --import ./resolve-ts.mjs hosted-cost-case.ts scale <case> <case>
//
// A case: `coverage:<bytes>`, `renumbering:<pieces>:<words>`, `members:<words>`,
// `alignments:<pieces>:<bytes>`, `work:<pieces>:<bytes>`, `prefixes:<pieces>:<bytes>`,
// `originals:<bytes>`, `originals-false-starts:<chars>`, `originals-accepted:<pieces>:<bytes>`,
// `markers:<n>`, `probes:<count>`, `probes-astral:<count>` or `honest`.

import { readFileSync } from 'node:fs';
import {
  CENSOR_MARKER,
  HOSTED_CHUNK_CHARS,
  HOSTED_PROBE_CHARS,
  merge,
  type HostedVerdict,
  type JudgedPiece,
  type JudgedProbe,
  type LocalJudgment,
} from '../../src/hosted.js';
import { parseResult } from '../../src/hosted-http.js';
import { cpuMs } from './measure.js';

/** A seeded LCG, as aam-core's `hosted_cost.rs` (the same texts are not needed, only the same shape). */
function lcg(seed: number): (n: number) => number {
  let x = BigInt(seed);
  return (n) => {
    x = (x * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
    return Number((x >> 33n) % BigInt(n));
  };
}

function verdict(
  action: HostedVerdict['action'],
  signals: HostedVerdict['signals'],
  output: string,
  map: Record<string, string>,
): HostedVerdict {
  return {
    action,
    signals,
    outputPrompt: output,
    map,
    policyId: 'aam.document',
    policyVersion: '1',
    termsVersion: 0,
    rulePack: null,
  };
}

const allow = (output: string): LocalJudgment => ({
  action: 'allow',
  signals: [],
  output,
  map: {},
});

type Case = [LocalJudgment, JudgedPiece[], JudgedProbe[]];

/** Coverage: `bytes` unit spans on a piece of `bytes` bytes (every other byte, each reported twice), the output the piece. */
function coverage(bytes: number): Case {
  const next = lcg(7);
  let piece = '';
  for (let i = 0; i < bytes; i++) piece += String.fromCharCode(97 + next(26));
  const signals: HostedVerdict['signals'] = [];
  for (let i = 0; i < piece.length / 2; i++)
    for (const name of ['pattern.ward.r1', 'pattern.ward.r2'])
      signals.push({ name, span: [2 * i, 2 * i + 1] });
  return [allow(piece), [{ text: piece, verdict: verdict('censor', signals, piece, {}) }], []];
}

/** Renumbering: `count` pieces of `words` distinct words, each obfuscated as `PERSON_1`, … under one span over its piece. */
function renumbering(count: number, words: number): Case {
  const next = lcg(11);
  const seen = new Set<string>();
  const pieces: JudgedPiece[] = [];
  for (let k = 0; k < count; k++) {
    let piece = '';
    let output = '';
    const map: Record<string, string> = {};
    let n = 0;
    while (n < words) {
      let word = String.fromCharCode(65 + next(26));
      for (let i = 1; i < 5; i++) word += String.fromCharCode(97 + next(26));
      if (seen.has(word)) continue;
      seen.add(word);
      n += 1;
      piece += `${word} `;
      output += `PERSON_${n} `;
      map[`PERSON_${n}`] = word;
    }
    const signals = [{ name: 'sensitive.person', span: [0, piece.length] as [number, number] }];
    pieces.push({ text: piece, verdict: verdict('obfuscate', signals, output, map) });
  }
  return [allow(pieces.map((p) => p.text).join('')), pieces, []];
}

/**
 * Members: one piece of `words` distinct words, each obfuscated as `PERSON_1`, … with one
 * `sensitive.person` signal on its own word: the hosted keys' member categories are derived in time
 * linear in the keys and the signals, never by comparing every key with every signal.
 */
function membersCase(words: number): Case {
  const next = lcg(13);
  const seen = new Set<string>();
  let piece = '';
  let output = '';
  const map: Record<string, string> = {};
  const signals: HostedVerdict['signals'] = [];
  let n = 0;
  while (n < words) {
    let word = String.fromCharCode(65 + next(26));
    for (let i = 1; i < 5; i++) word += String.fromCharCode(97 + next(26));
    if (seen.has(word)) continue;
    seen.add(word);
    n += 1;
    signals.push({ name: 'sensitive.person', span: [piece.length, piece.length + word.length] });
    piece += `${word} `;
    output += `PERSON_${n} `;
    map[`PERSON_${n}`] = word;
  }
  return [allow(piece), [{ text: piece, verdict: verdict('obfuscate', signals, output, map) }], []];
}

/**
 * Alignments: `count` pieces of one repeated character, `bytes` each, a unit span on every byte and
 * an output of 7 of the character: the shape that held every alignment the censoring check's old
 * bound allowed (8) open for every part.
 */
function alignments(count: number, bytes: number): Case {
  const piece = 'a'.repeat(bytes);
  const signals: HostedVerdict['signals'] = [];
  for (let i = 0; i < bytes; i++) signals.push({ name: 'pattern.ward.r1', span: [i, i + 1] });
  const v = verdict('censor', signals, 'a'.repeat(7), {});
  const pieces = Array.from({ length: count }, () => ({ text: piece, verdict: v }));
  return [allow(piece.repeat(count)), pieces, []];
}

/**
 * The censoring search at its work bound: `count` pieces of nested parts (`a`, `aa`, `aaa`, … up to
 * `bytes` bytes, one censor span over the piece, cut between parts), each with the longest output of
 * `a`s that stays within the bound (found by bisection), so the check runs to the end reading the
 * output at every position as deep as the longest part.
 */
function work(count: number, bytes: number): Case {
  let piece = '';
  const cuts: number[] = [];
  for (let k = 1; piece.length + k <= bytes; k++) {
    piece += 'a'.repeat(k);
    cuts.push(piece.length);
  }
  cuts.pop();
  const signals: HostedVerdict['signals'] = [
    { name: 'pattern.ward.r1', span: [0, piece.length] },
    ...cuts.map((c) => ({ name: 'pattern.ward.r2', span: [c, c] as [number, number] })),
  ];
  const ok = (n: number) =>
    merge(allow(piece), [
      { text: piece, verdict: verdict('censor', signals, 'a'.repeat(n), {}) },
    ]) !== 'hosted.invalid';
  let [lo, hi] = [0, piece.length];
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ok(mid)) lo = mid;
    else hi = mid - 1;
  }
  if (lo === 0 || ok(lo + 1)) throw new Error('no output at the bound');
  const v = verdict('censor', signals, 'a'.repeat(lo), {});
  const pieces = Array.from({ length: count }, () => ({ text: piece, verdict: v }));
  return [allow(piece.repeat(count)), pieces, []];
}

/**
 * The censoring search reading every output marker deep: `count` pieces of `bytes` bytes, one
 * censor span over the piece, cut at every character of a run of `x`s and then between every prefix
 * (of length 1 to `longest`) of a stream of markers (`[`, `[R`, …), each part censored to a marker.
 * Each output marker's position is read as deep as the longest prefix; `longest` is the largest the
 * work bound accepts (found by bisection, up to where longer prefixes leave fewer markers to read),
 * so the check runs to the end.
 */
function prefixes(count: number, bytes: number): Case {
  const one = (longest: number) => {
    const stream = CENSOR_MARKER.repeat(Math.ceil(longest / CENSOR_MARKER.length));
    const xs = bytes - (longest * (longest + 1)) / 2;
    let piece = 'x'.repeat(xs);
    const cuts = Array.from({ length: xs }, (_, i) => i + 1);
    for (let k = 1; k <= longest; k++) {
      piece += stream.slice(0, k);
      cuts.push(piece.length);
    }
    cuts.pop();
    const signals: HostedVerdict['signals'] = [
      { name: 'pattern.ward.r1', span: [0, piece.length] },
      ...cuts.map((c) => ({ name: 'pattern.ward.r2', span: [c, c] as [number, number] })),
    ];
    return { piece, v: verdict('censor', signals, CENSOR_MARKER.repeat(xs + longest), {}) };
  };
  const ok = (longest: number) => {
    const { piece, v } = one(longest);
    return merge(allow(piece), [{ text: piece, verdict: v }]) !== 'hosted.invalid';
  };
  let [lo, hi] = [0, Math.floor(Math.sqrt((2 * bytes) / 3))];
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ok(mid)) lo = mid;
    else hi = mid - 1;
  }
  if (lo === 0 || ok(lo + 1)) throw new Error('no answer at the bound');
  const { piece, v } = one(lo);
  console.error(`prefixes: the longest prefix within the bound is ${lo}`);
  const pieces = Array.from({ length: count }, () => ({ text: piece, verdict: v }));
  return [allow(piece.repeat(count)), pieces, []];
}

/**
 * Originals looked for in the piece: one piece of `bytes` random letters and digits, obfuscated
 * under one span with a key for each 10-character stretch of its second half (`A_1 A_2 …`, as many
 * as a censoring's length allows), so each original is text of the piece only far into it. Refused
 * (the output is no censoring), after every original is looked for.
 */
function originals(bytes: number): Case {
  const next = lcg(17);
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let piece = '';
  for (let i = 0; i < bytes; i++) piece += alphabet[next(alphabet.length)];
  const map: Record<string, string> = {};
  const output: string[] = [];
  const seen = new Set<string>();
  for (let at = bytes / 2; at < bytes - 10; at++) {
    const original = piece.slice(at, at + 10);
    if (seen.has(original)) continue;
    seen.add(original);
    output.push(`A_${output.length + 1}`);
    map[`A_${output.length}`] = original;
  }
  const signals = [{ name: 'sensitive.person', span: [0, bytes] as [number, number] }];
  return [
    allow(piece),
    [{ text: piece, verdict: verdict('obfuscate', signals, output.join(' '), map) }],
    [],
  ];
}

/** ASCII punctuation but `_`: no word characters, none an `a`. */
const SYMBOLS = '!"#$%&\'()*+,-./:;<=>?@[\\]^`{|}~';
/** Arrows (U+2190 to U+21AE): no word characters. */
const ARROWS = Array.from({ length: 31 }, (_, i) => String.fromCharCode(0x2190 + i)).join('');
/** Letters and digits. */
const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

/**
 * Originals that start where the piece's first half does, but only stand in its second: one piece
 * of `chars` characters, its first half `a`s, its second `a`s and arrows (`ARROWS`, which make
 * V8 store the piece two bytes a unit) at random, obfuscated under one span with a key for
 * each distinct stretch of two to six characters of the second half that starts with an `a`
 * (21,550, each shorter than V8's Boyer–Moore needles). Looking for each in the piece reads
 * every `a` of the first half as a false start. Refused (the output is no censoring), after every
 * original is looked for.
 */
function originalsFalseStarts(chars: number): Case {
  const next = lcg(19);
  let piece = 'a'.repeat(chars / 2);
  for (let i = chars / 2; i < chars; i++)
    piece += next(2) === 0 ? 'a' : ARROWS[next(ARROWS.length)];
  const map: Record<string, string> = {};
  const output: string[] = [];
  const seen = new Set<string>();
  for (let at = chars / 2; at <= chars - 6; at++)
    for (let n = 2; n <= 6 && piece[at] === 'a'; n++) {
      const original = piece.slice(at, at + n);
      if (seen.has(original)) continue;
      seen.add(original);
      output.push(`A_${output.length + 1}`);
      map[`A_${output.length}`] = original;
    }
  const bytes = new TextEncoder().encode(piece).length;
  const signals = [{ name: 'sensitive.person', span: [0, bytes] as [number, number] }];
  return [
    allow(piece),
    [{ text: piece, verdict: verdict('obfuscate', signals, output.join(' '), map) }],
    [],
  ];
}

/**
 * The same false starts under an honest answer: `count` pieces of `bytes` characters, the first
 * half `a`s (then a space), the second `bytes / 10` distinct four-character originals (an `a`, a
 * symbol, two letters or digits), each followed by a space and obfuscated under a span of its own,
 * so each is text of the piece, no word of it, only past the `a`s. Merged.
 */
function originalsAccepted(count: number, bytes: number): Case {
  let piece = `${'a'.repeat(bytes / 2 - 1)} `;
  let output = piece;
  const map: Record<string, string> = {};
  const signals: HostedVerdict['signals'] = [];
  for (let i = 0; i < bytes / 10; i++) {
    const original =
      'a' +
      SYMBOLS[i % SYMBOLS.length] +
      ALNUM[Math.floor(i / SYMBOLS.length) % ALNUM.length] +
      ALNUM[Math.floor(i / (SYMBOLS.length * ALNUM.length)) % ALNUM.length];
    signals.push({ name: 'sensitive.person', span: [piece.length, piece.length + 4] });
    piece += `${original} `;
    output += `A_${i + 1} `;
    map[`A_${i + 1}`] = original;
  }
  const v = verdict('obfuscate', signals, output, map);
  const pieces = Array.from({ length: count }, () => ({ text: piece, verdict: v }));
  return [allow(piece.repeat(count)), pieces, []];
}

/**
 * A run of `n` literal markers already in the text, a local placeholder, a name or a comma after
 * each, under gate-core's honest answer: an entropy spike's censor over the run, the names in it
 * obfuscated (so the output is a marker, then each name's placeholder and a marker).
 */
function markers(n: number): Case {
  const name = (i: number) => {
    let w = 'Nm';
    for (let k = 0, x = i; k < 4; k++, x = Math.floor(x / 26))
      w += String.fromCharCode(97 + (x % 26));
    return w;
  };
  let piece = 'header: ';
  let output = piece + CENSOR_MARKER;
  const localMap: Record<string, string> = {};
  const map: Record<string, string> = {};
  const signals: HostedVerdict['signals'] = [];
  const start = piece.length;
  let emails = 0;
  let names = 0;
  for (let i = 0; i < n; i++) {
    piece += CENSOR_MARKER;
    if (i % 3 === 0) {
      emails += 1;
      piece += `EMAIL_${emails}`;
      localMap[`EMAIL_${emails}`] = `ana${i}@example.com`;
    } else if (i % 3 === 1) {
      const word = name(i);
      names += 1;
      piece += ' ';
      signals.push({ name: 'sensitive.person', span: [piece.length, piece.length + word.length] });
      piece += `${word} `;
      output += `PERSON_${names}${CENSOR_MARKER}`;
      map[`PERSON_${names}`] = word;
    } else piece += ', ';
  }
  signals.push({ name: 'statistical.entropy_spike', span: [start, piece.length] });
  piece += ' tail\n';
  output += ' tail\n';
  const local: LocalJudgment = { action: 'obfuscate', signals: [], output: piece, map: localMap };
  return [local, [{ text: piece, verdict: verdict('obfuscate', signals, output, map) }], []];
}

/**
 * Probes read to the end: `count` probes of nested parts (`a`, `aa`, … up to the probe's 4,000
 * code points), each with a pattern span across its cut and a name over all of it, cut between
 * parts by empty sensitive spans, under an obfuscating verdict whose output is the longest run of
 * `a`s the search over the sensitive spans takes within its work bound (found by bisection): every
 * probe is read by a search at its bound, and none flags. Its `count + 1` pieces of 50,000 bytes are
 * allowed. `astral`: the parts are of `𝒜` (four UTF-8 bytes), and the verdict carries as many
 * sensitive spans as a verdict on the probe may carry signals (one per byte, 15,664), the cuts'
 * repeated.
 */
function probes(count: number, astral = false): Case {
  const part = astral ? '𝒜' : 'a';
  const width = astral ? 4 : 1;
  let chars = 0;
  const cuts: number[] = [];
  for (let k = 1; chars + k <= 2 * HOSTED_PROBE_CHARS; k++) {
    chars += k;
    cuts.push(chars * width);
  }
  cuts.pop();
  const text = part.repeat(chars);
  const bytes = chars * width;
  const signals: HostedVerdict['signals'] = [
    { name: 'pattern.ward.r1', span: [0, bytes] },
    { name: 'sensitive.person', span: [0, bytes] },
  ];
  const empty = astral ? bytes - signals.length : cuts.length;
  for (let i = 0; i < empty; i++) {
    const c = cuts[i % cuts.length];
    signals.push({ name: 'sensitive.person', span: [c, c] });
  }
  const piece = 'x'.repeat(HOSTED_CHUNK_CHARS);
  const pieces = Array.from({ length: count + 1 }, () => ({
    text: piece,
    verdict: verdict('allow', [], piece, {}),
  }));
  const cut = Math.floor(chars / 2) * width;
  const one = (n: number, k: number): Case => {
    const v = verdict('obfuscate', signals, part.repeat(n), {});
    const judged = Array.from({ length: k }, () => ({ text, cut, verdict: v }));
    return [allow(piece.repeat(k + 1)), pieces.slice(0, k + 1), judged];
  };
  const ok = (n: number) => {
    const merged = merge(...one(n, 1));
    return merged !== 'hosted.invalid' && merged.action !== 'reject';
  };
  let [lo, hi] = [0, chars];
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ok(mid)) lo = mid;
    else hi = mid - 1;
  }
  if (lo === 0 || ok(lo + 1)) throw new Error('no output at the bound');
  return one(lo, count);
}

type Wire = {
  local: LocalJudgment;
  pieces: { text: string; wire: string }[];
  probes: { text: string; cut: number; wire: string }[];
};

/** The honest names document: gate-core's answers, as aam-core's cost test wrote them. */
function honest(file: string): Case {
  const c = JSON.parse(readFileSync(file, 'utf8')) as Wire;
  return [
    c.local,
    c.pieces.map((p) => ({ text: p.text, verdict: parseResult(p.wire) })),
    c.probes.map((p) => ({ text: p.text, cut: p.cut, verdict: parseResult(p.wire) })),
  ];
}

/** A case by name (see the top). */
function build(spec: string): Case {
  const [kind, ...n] = spec.split(':');
  const at = (i: number) => Number(n[i]);
  if (kind === 'coverage') return coverage(at(0));
  if (kind === 'renumbering') return renumbering(at(0), at(1));
  if (kind === 'members') return membersCase(at(0));
  if (kind === 'alignments') return alignments(at(0), at(1));
  if (kind === 'work') return work(at(0), at(1));
  if (kind === 'prefixes') return prefixes(at(0), at(1));
  if (kind === 'originals') return originals(at(0));
  if (kind === 'originals-false-starts') return originalsFalseStarts(at(0));
  if (kind === 'originals-accepted') return originalsAccepted(at(0), at(1));
  if (kind === 'markers') return markers(at(0));
  if (kind === 'probes') return probes(at(0));
  if (kind === 'probes-astral') return probes(at(0), true);
  if (kind === 'honest') return honest(process.argv[3]);
  throw new Error(`no cost case ${spec}`);
}

/** How long `c` takes to merge (ms), and what it gives. */
function timed([local, pieces, probes]: Case): { ms: number; keys: number; output: string } {
  const started = performance.now();
  const merged = merge(local, pieces, probes);
  const ms = performance.now() - started;
  return {
    ms,
    keys: merged === 'hosted.invalid' ? -1 : Object.keys(merged.map).length,
    output: merged === 'hosted.invalid' ? merged : merged.action,
  };
}

/**
 * The main thread's CPU time (ms) `c` takes to merge, from a collected heap when the runner has
 * `--expose-gc` (so a major collection the earlier merges left lands in neither).
 */
function cpuTimed([local, pieces, probes]: Case): number {
  (globalThis as { gc?: () => void }).gc?.();
  const started = cpuMs();
  merge(local, pieces, probes);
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
  console.log(JSON.stringify(timed(c)));
}
