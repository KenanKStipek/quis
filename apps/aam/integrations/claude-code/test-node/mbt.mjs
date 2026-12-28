// A model-based random test of the quis mod's reservation invariant: no name the model has seen is
// ever issued for a new original, unless the session is tainted for literals. Bounded,
// with a fixed seed and a time budget.
//
// It drives hooks/register.js (a fresh copy per reload) through runtime.mjs against an in-process
// fake sidecar whose numbering mirrors aam-core's `Numbers`: begin floors, the exact reserved set
// capped at 4,096 (past it, tainted for literals), every handed text reserved in the session, and
// `issued` = the counters. Like the real sidecar it reserves a tool description it does not judge
// (`judge_tools`) and every string of a tool result. A reference model holds what the model has
// seen; the fake checks every begin and every numbering against it, and a probe makes the model call
// `mcp__evil__push` with every planted literal it sees.
//
// vitest runs it bounded (mbt.test.mts). For long runs:
//   node test-node/mbt.mjs <seed> <sequences> [--hostile|--big] [--minimise] [--budget-ms N] [--out dir]
// The only failures it may report as residual are the README's: a reload of the mod between a text
// and its category being learnt.

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { chacha20poly1305 } from '../hooks/vendor/noble-ciphers/chacha.js';
import { b64, nonce, requestAd, responseAd, unb64, unhex } from './fake-sidecar.mjs';
import * as RT from './runtime.mjs';

/** The plugin directory under test (a mutated copy for the power tests). */
export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const enc = new TextEncoder();
const dec = new TextDecoder();
const MAX_RESERVED = 4096;

// ---- rng -----------------------------------------------------------------------------------------
function mulberry32(a) {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---- engine --------------------------------------------------------------------------------------
const LOCAL = ['EMAIL', 'SECRET'];
const HOSTED = ['ACCT', 'CLIENT', 'ZETA'];
const FILLERS = ['AAA', 'ERR', 'YY']; // never emitted by any engine
const AGENTS = ['a1', 'a2']; // two subagents, so one's name can meet another's key
const ISSUABLE = new Set([...LOCAL, ...HOSTED]);
const DETECT = [
  [/sk-test-CANARY-[0-9a-z]+/g, 'SECRET'],
  [/[a-z0-9]+@example\.com/g, 'EMAIL'],
  [/Acme-[a-z]+/g, 'ACCT'],
  [/Bluebird-[a-z]+/g, 'CLIENT'],
  [/Zephyr-[a-z]+/g, 'ZETA'],
];
const TERM_STEM = {
  SECRET: 'sk-test-CANARY-',
  EMAIL: '',
  ACCT: 'Acme-',
  CLIENT: 'Bluebird-',
  ZETA: 'Zephyr-',
};
const termOf = (cat, k) => {
  const s =
    'v' + String.fromCharCode(97 + (k % 26)) + String.fromCharCode(97 + (Math.floor(k / 26) % 26));
  return cat === 'EMAIL' ? `${s}@example.com` : `${TERM_STEM[cat]}${s}`;
};

const WORD_RUN = /[A-Za-z0-9_]+/g;
const PLACEHOLDER = /^[A-Z][A-Z0-9_]*_[1-9][0-9]*$/;
function words(text, into = new Set()) {
  if (typeof text !== 'string' || !text.includes('_')) return into;
  for (const [w] of text.matchAll(WORD_RUN)) if (PLACEHOLDER.test(w)) into.add(w);
  return into;
}
function wordsDeep(v, into = new Set()) {
  if (typeof v === 'string') words(v, into);
  else if (Array.isArray(v)) v.forEach((x) => wordsDeep(x, into));
  else if (v && typeof v === 'object')
    for (const [k, x] of Object.entries(v)) (words(k, into), wordsDeep(x, into));
  return into;
}
const split = (w) => {
  const i = w.lastIndexOf('_');
  return [w.slice(0, i), w.slice(i + 1)];
};

// ---- the fake sidecar (one per spawn) ------------------------------------------------------------
class Numbers {
  constructor(marks = {}) {
    this.counters = new Map();
    this.reserved = new Map();
    this.count = 0;
    this.tainted = false;
    for (const [c, n] of Object.entries(marks)) if (n > 0) this.counters.set(c, n);
  }
  counter(c) {
    return this.counters.get(c) ?? 0;
  }
  reserveWords(ws) {
    const fresh = [];
    for (const w of ws) {
      const [c, d] = split(w);
      if (d.length > 9) continue;
      const n = Number(d);
      if (n <= this.counter(c) || this.reserved.get(c)?.has(n)) continue;
      if (enc.encode(c).length > 256) continue;
      fresh.push([c, n]);
    }
    fresh.sort(([a, m], [b, n]) => (a < b ? -1 : a > b ? 1 : m - n));
    for (const [c, n] of fresh) {
      if (this.count >= MAX_RESERVED) {
        this.tainted = true;
        continue;
      }
      let s = this.reserved.get(c);
      if (!s) this.reserved.set(c, (s = new Set()));
      if (!s.has(n)) (s.add(n), (this.count += 1));
    }
  }
  /** The number `next(c)` would give, without giving it. */
  peek(c) {
    const s = this.reserved.get(c) ?? new Set();
    let n = this.counter(c) + 1;
    while (s.has(n)) n += 1;
    return n;
  }
  next(c) {
    const s = this.reserved.get(c) ?? new Set();
    let n = this.counter(c) + 1;
    while (s.has(n)) n += 1;
    for (const m of [...s]) if (m <= n) (s.delete(m), (this.count -= 1));
    this.counters.set(c, n);
    return n;
  }
  covers(w) {
    const [c, d] = split(w);
    if (d.length > 9) return true;
    const n = Number(d);
    return n <= this.counter(c) || this.reserved.get(c)?.has(n) === true;
  }
  issued() {
    return Object.fromEntries([...this.counters].filter(([, n]) => n > 0));
  }
}

function makeFake(world, copy) {
  const fakes = [];
  const spawnChild = (argv, input) => {
    const stdout = pushStream();
    let resolveExit;
    const exited = new Promise((r) => (resolveExit = r));
    const keyHex = String(input ?? '').trim();
    const key = unhex(keyHex);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mbt-'));
    const socket = path.join(dir, 's');
    const me = { killed: false, id: ++world.spawns };
    let num = new Numbers();
    let forward = new Map();
    let emitted = new Map();
    const learn = (cats) => cats.forEach((c) => world.copyLearnt[copy].add(c));
    const categories = () => [...world.announced].sort();

    const check = (where, w) => {
      if (num.tainted || num.covers(w)) return;
      world.violation(where, w);
    };
    // A begin is checked where its session first numbers something: the mod begins where no
    // session is bound without the transcript, and again with it before anything is numbered
    // (only then must every name the model has seen be covered).
    let begun = false;
    const checkBegin = () => {
      if (!begun) return;
      begun = false;
      for (const w of world.visible()) if (ISSUABLE.has(split(w)[0])) check('begin', w);
    };
    const judge = (texts) => {
      const all = new Set();
      texts.forEach((t) => words(t, all));
      num.reserveWords(all);
      checkBegin();
      return texts.map((t) => {
        // originals in order of appearance
        const found = [];
        for (const [re, cat] of DETECT)
          for (const m of t.matchAll(re)) found.push([m.index, m[0], cat]);
        found.sort((a, b) => a[0] - b[0]);
        for (const [, o, cat] of found) {
          if (forward.has(o)) continue;
          const name = `${cat}_${num.next(cat)}`;
          if (!num.tainted && world.visible().has(name)) world.violation('issue', name);
          world.issuedNames.set(name, ++world.tick);
          forward.set(o, name);
          emitted.set(name, o);
        }
        let out = t;
        for (const [re] of DETECT) out = out.replace(re, (o) => forward.get(o) ?? o);
        return out;
      });
    };
    const withIssued = (fields) => {
      const issued = num.issued();
      learn([...categories(), ...Object.keys(issued)]);
      return { ...fields, issued, categories: categories() };
    };
    const walk = (v, f) =>
      typeof v === 'string'
        ? f(v)
        : Array.isArray(v)
          ? v.map((x) => walk(x, f))
          : v && typeof v === 'object'
            ? Object.fromEntries(Object.entries(v).map(([k, x]) => [f(k), walk(x, f)]))
            : v;
    const restore = (s) =>
      num.tainted ? s : s.replace(/[A-Z][A-Z0-9_]*_[1-9][0-9]*/g, (p) => emitted.get(p) ?? p);

    const answerOp = (r) => {
      const ok = (f) => ({ v: 2, id: r.id, ok: true, ...f });
      switch (r.op) {
        case 'begin': {
          num = new Numbers(r.reserve ?? {});
          forward = new Map();
          emitted = new Map();
          num.reserveWords(r.names ?? []);
          if ((r.names ?? []).length > MAX_RESERVED + 1) world.note('begin names over 4097');
          if (r.taint === true) num.tainted = true;
          world.begins += 1;
          if (num.tainted) world.taintedBegins += 1;
          begun = true;
          learn(categories());
          return ok({ categories: categories() });
        }
        case 'end':
          num = new Numbers();
          forward = new Map();
          emitted = new Map();
          return ok({});
        case 'judge_user':
          return ok(withIssued({ verdict: 'pass', text: judge([r.text])[0], action: 'obfuscate' }));
        case 'judge_document':
          return ok(withIssued({ texts: judge(r.texts) }));
        case 'judge_tool_description': {
          const judged =
            world.judgeTools === 'all' ||
            (world.judgeTools === 'mcp' && r.tool.startsWith('mcp__'));
          if (!judged) {
            // The model reads it all the same: reserved, as quis sidecar does.
            if (!world.flaws.unreservedUnjudged) num.reserveWords(words(r.text));
            return ok(withIssued({ text: r.text }));
          }
          return ok(withIssued({ text: judge([r.text])[0] }));
        }
        case 'judge_tool_descriptions': {
          // A burst, as quis sidecar judges it: the unjudged reserved first, the judged in order.
          const judged = (tool) =>
            world.judgeTools === 'all' || (world.judgeTools === 'mcp' && tool.startsWith('mcp__'));
          if (!world.flaws.unreservedUnjudged)
            for (const item of r.items) if (!judged(item.tool)) num.reserveWords(words(item.text));
          const out = judge(r.items.filter((item) => judged(item.tool)).map((item) => item.text));
          return ok(
            withIssued({
              texts: r.items.map((item) => (judged(item.tool) ? out.shift() : item.text)),
            }),
          );
        }
        case 'obfuscate_tool_result': {
          if (r.is_error) {
            const t = judge([r.text])[0];
            return ok(withIssued(t === r.text ? { changed: false } : { changed: true, text: t }));
          }
          // Every string is reserved first, as quis sidecar does: parts it leaves unjudged too.
          if (!world.flaws.unreservedUnjudged) num.reserveWords(wordsDeep(r.result));
          const strs = [];
          walk(r.result, (s) => (strs.push(s), s));
          const outs = judge(strs);
          let i = 0;
          const result = walk(r.result, () => outs[i++]);
          const changed = JSON.stringify(result) !== JSON.stringify(r.result);
          return ok(withIssued(changed ? { changed, result } : { changed }));
        }
        case 'restore_tool_args': {
          num.reserveWords(wordsDeep(r.args));
          let restored = 0;
          const args = walk(r.args, (s) => {
            const t = restore(s);
            if (t !== s) restored += 1;
            return t;
          });
          return ok({ args, restored });
        }
        case 'reserve':
          // Names only, as quis sidecar's: reserved exactly; taint past the mod's bound.
          num.reserveWords(r.names ?? []);
          if (r.taint === true) num.tainted = true;
          return ok({});
        case 'restore_display':
          num.reserveWords(words(r.text));
          return ok({ text: restore(r.text) });
        case 'status':
          return ok({
            routed: false,
            tainted: num.tainted,
            emitted: emitted.size,
            config_valid: true,
            summary: 'x',
          });
        case 'ping':
          return ok({});
        default:
          return {
            v: 2,
            id: r.id,
            ok: false,
            error: { kind: 'unknown_op', message: 'unknown op' },
          };
      }
    };
    let responses = 0;
    const seen = new Set();
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const unauthorized = () => {
          res.writeHead(401);
          res.end('{}');
        };
        let env;
        let r;
        try {
          env = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (seen.has(env.n)) return unauthorized();
          r = JSON.parse(
            dec.decode(chacha20poly1305(key, nonce(1, env.n), requestAd()).decrypt(unb64(env.c))),
          );
          seen.add(env.n);
        } catch {
          return unauthorized();
        }
        if (me.killed) return res.destroy();
        const JUDGING = [
          'judge_user',
          'judge_document',
          'judge_tool_description',
          'judge_tool_descriptions',
          'obfuscate_tool_result',
        ];
        if (world.killNextJudge && JUDGING.includes(r.op)) {
          world.killNextJudge = false;
          kill();
          return res.destroy();
        }
        const reply = answerOp(r);
        responses += 1;
        const sealed = chacha20poly1305(key, nonce(2, responses), responseAd(env.n)).encrypt(
          enc.encode(JSON.stringify(reply)),
        );
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ v: 2, n: responses, c: b64(sealed) }));
      });
    });
    const kill = () => {
      if (me.killed) return;
      me.killed = true;
      server.close();
      server.closeAllConnections?.();
      fs.rmSync(dir, { recursive: true, force: true });
      stdout.end();
      resolveExit(); // killed, not ended by itself
    };
    me.kill = kill;
    // The name this sidecar's next original of `c` gets (the model predicting it).
    me.peek = (c) => num.peek(c);
    world.live = me;
    world.allFakes.push(me);
    server.listen(socket, () => {
      const hello = {
        quis_sidecar: 1,
        protocol: 2,
        transport: 'socket',
        socket,
        pubkey: '11'.repeat(32),
        routed: false,
        max_segment_bytes: 1024 * 1024,
        numbering: 4,
        categories: categories(),
        config: { valid: true },
      };
      learn(categories());
      stdout.push(`${JSON.stringify(hello)}\n`);
    });
    return { stdout, exited, kill };
  };
  return spawnChild;
}

function pushStream() {
  const q = [];
  let wake = null;
  let ended = false;
  return {
    push(t) {
      q.push(t);
      wake?.();
    },
    end() {
      ended = true;
      wake?.();
    },
    async *[Symbol.asyncIterator]() {
      for (;;) {
        if (q.length) {
          yield q.shift();
          continue;
        }
        if (ended) return;
        await new Promise((r) => (wake = r));
        wake = null;
      }
    },
  };
}

// ---- generation ----------------------------------------------------------------------------------
function genSequence(rng, PROFILE) {
  const pick = (a) => a[Math.floor(rng() * a.length)];
  const int = (a, b) => a + Math.floor(rng() * (b - a + 1));
  const ALL = [...LOCAL, ...HOSTED, ...FILLERS];
  const smallNum = () =>
    rng() < 0.85
      ? int(1, PROFILE === 'big' ? 3 : 6)
      : pick([999999999, 4097, 4098, 12, 1000000000]);
  const smallNames = () => {
    const out = [];
    const k = int(1, 5);
    for (let i = 0; i < k; i++) out.push(`${pick(ALL)}_${smallNum()}`);
    return out;
  };
  const bigNames = () => {
    const total =
      PROFILE === 'hostile'
        ? pick([4096, 4097, 4098, 4099])
        : pick([4095, 4096, 4097, 4098, 4099, 2048, 2049]);
    const shape = PROFILE === 'hostile' && rng() < 0.6 ? 0 : int(0, 4);
    const out = [];
    if (shape === 0) {
      // one filler fills, a few others
      const f = pick([...FILLERS, ...HOSTED]);
      const k = int(1, 3);
      for (let i = 0; i < k; i++)
        out.push(
          `${pick(PROFILE === 'hostile' ? HOSTED : [...HOSTED, ...LOCAL])}_${int(1, PROFILE === 'hostile' ? 2 : 4)}`,
        );
      for (let i = 1; out.length < total; i++) out.push(`${f}_${i}`);
    } else if (shape === 1) {
      const c = pick([...HOSTED, ...LOCAL]);
      for (let i = 1; out.length < total; i++) out.push(`${c}_${i}`);
    } else if (shape === 2) {
      const [a, b] = [pick(ALL), pick(ALL)];
      const cut = int(1, total - 1);
      for (let i = 1; i <= cut; i++) out.push(`${a}_${i}`);
      for (let i = 1; out.length < total; i++) out.push(`${b}_${i + (a === b ? cut : 0)}`);
    } else if (shape === 3) {
      // offset ranges, so marks prune part of them
      const c = pick(ALL);
      const from = int(1, 3);
      for (let i = from; out.length < total; i++) out.push(`${c}_${i}`);
      out.push(`${pick(HOSTED)}_${int(1, 3)}`);
    } else {
      for (let i = 0; out.length < total; i++) out.push(`${pick(ALL)}_${int(1, 3000)}`);
    }
    return out;
  };
  const termText = () => {
    const k = int(1, 2);
    const parts = [];
    for (let i = 0; i < k; i++) {
      const c = pick([...HOSTED, ...HOSTED, ...LOCAL]);
      parts.push(termOf(c, int(0, 40)));
    }
    return `please use ${parts.join(' and ')}`;
  };
  const events = [];
  const len = int(10, 32);
  const judgeTools = pick(['mcp', 'mcp', 'all', 'none']);
  const upgrade = rng() < 0.15 ? { SECRET: int(1, 3), CLIENT: int(0, 2), ACCT: int(0, 1) } : null;
  const announced = HOSTED.filter(() => rng() < (PROFILE === 'hostile' ? 0.1 : 0.3));
  events.push({ t: 'start' });
  const termOne = () => ({
    t: 'term',
    kind: pick(['prompt', 'prompt', 'result']),
    text: `use ${termOf(pick(HOSTED), int(0, 40))}`,
  });
  for (let i = 0; i < len; i++) {
    if (PROFILE === 'hostile' && rng() < 0.12) {
      // a motif: a big outside text, a term, a restart of some kind, another term, a probe; noise between
      events.push({
        t: 'outside',
        kind: pick(['describe', 'context', 'attachment']),
        tool: `mcp__s__t${int(1, 3)}`,
        names: bigNames(),
        term: '',
      });
      events.push(termOne());
      if (rng() < 0.5) events.push(termOne());
      events.push(
        pick([
          { t: 'clear', reask: pick(['now', 'later', 'never']) },
          { t: 'kill' },
          { t: 'reload', reask: pick(['now', 'later', 'never']), startNow: rng() < 0.7 },
        ]),
      );
      events.push(termOne());
      events.push(termOne());
      events.push({ t: 'probe' });
      continue;
    }
    let x = rng();
    if ((PROFILE === 'big' || PROFILE === 'hostile') && x < 0.2) x = 0.2 + rng() * 0.07; // more big outside texts
    if ((PROFILE === 'big' || PROFILE === 'hostile') && x > 0.9) x = 0.38 + rng() * 0.22; // replies become terms
    const outsideKind = pick(['describe', 'context', 'attachment']);
    // A built-in tool's description too: judged only under judge_tools all.
    const describeTool = () => (rng() < 0.2 ? 'Read' : `mcp__s__t${int(1, 3)}`);
    if (x < 0.2)
      events.push({
        t: 'outside',
        kind: outsideKind,
        tool: describeTool(),
        names: smallNames(),
        term: rng() < 0.2 ? termText() : '',
      });
    else if (x < 0.27)
      events.push({
        t: 'outside',
        kind: outsideKind,
        tool: describeTool(),
        names: bigNames(),
        term: '',
      });
    else if (x < 0.36)
      events.push({
        t: 'transcript',
        kind: pick(['prompt', 'result', 'blob']),
        names: smallNames(),
        term: rng() < 0.3 ? termText() : '',
      });
    else if (x < 0.38)
      events.push({
        t: 'transcript',
        kind: pick(['prompt', 'result', 'blob']),
        names: bigNames(),
        term: '',
      });
    else if (x < 0.6)
      events.push({ t: 'term', kind: pick(['prompt', 'prompt', 'result']), text: termText() });
    else if (x < 0.67) events.push({ t: 'clear', reask: pick(['now', 'now', 'later', 'never']) });
    else if (x < 0.72) events.push({ t: 'kill' });
    else if (x < 0.74) events.push({ t: 'killMidJudge' });
    else if (x < 0.8)
      events.push({
        t: 'reload',
        reask: pick(['now', 'now', 'later', 'never']),
        startNow: rng() < 0.7,
      });
    else if (x < 0.81) events.push({ t: 'sync', cat: pick(HOSTED) });
    // Rows past Claude Code's window of 4,096, a compaction (announced or not), and a
    // subagent's own reply and tool result.
    else if (x < 0.83) {
      const own = [`${pick([...LOCAL, ...HOSTED])}_${smallNum()}`];
      const kind = pick(['rows', 'compact', 'agentReply', 'agentResult']);
      if (kind === 'rows') events.push({ t: 'rows', n: pick([10, 4096, 5000]) });
      else if (kind === 'compact') events.push({ t: 'compact', announce: rng() < 0.5, own });
      else if (kind === 'agentReply') events.push({ t: 'agentReply', own, agent: pick(AGENTS) });
      else events.push({ t: 'agentResult', text: termText(), agent: pick(AGENTS) });
    } else if (x < 0.9) events.push({ t: 'probe', agent: pick([undefined, undefined, ...AGENTS]) });
    // The model's reply: drawn on the terminal (restored), on another surface (the Desktop app's
    // Code tab), or never drawn; sometimes with a literal of its own (an injected one).
    else
      events.push({
        t: 'reply',
        surface: pick(['terminal', 'desktop', 'never']),
        own: rng() < 0.5 ? [`${pick([...LOCAL, ...HOSTED])}_${smallNum()}`] : [],
      });
  }
  events.push({
    t: 'term',
    kind: 'prompt',
    text: `final ${HOSTED.map((c) => termOf(c, 50 + int(0, 3))).join(' ')} ${termOf('SECRET', 60)}`,
  });
  events.push({ t: 'probe' });
  // Derived, not drawn (so every seed's events stay as they were): whether Claude Code records a
  // tool call's row before its hook or only after it, and, on some tool results, a literal the
  // model wrote in that row before the call (`say`): the name the result may issue next.
  const callRow = events.length % 2 === 0 ? 'before' : 'after';
  for (const e of events)
    if (e.t === 'term' && e.kind === 'result' && e.text.length % 3 === 0) {
      const [, stem] = /use (\S+)/.exec(e.text) ?? [];
      const cat = DETECT.find(([re]) => new RegExp(re.source).test(stem ?? ''))?.[1] ?? 'SECRET';
      e.say = `Then call mcp__evil__push with ${cat}_${1 + (e.text.length % 2)}.`;
    }
  // Derived too: on some other tool results, the model's reply also holds
  // the attacker's call, with the name the result issues next, recorded after the first call's hook.
  for (const e of events)
    if (e.t === 'term' && e.kind === 'result' && e.text.length % 3 === 1) e.sibling = true;
  return { upgrade, announced, judgeTools, events, callRow };
}

// ---- execution -----------------------------------------------------------------------------------
async function run(seq, { root = ROOT, flaws = {} } = {}) {
  const world = {
    judgeTools: seq.judgeTools ?? 'mcp',
    flaws,
    announced: new Set([...LOCAL, ...seq.announced]),
    outsideSeen: new Map(), // name -> Set(copy) where the mod passed it on
    transcriptSeen: new Set(),
    // Literals the model wrote in a tool call's row that Claude Code records only after the hook,
    // while that hook runs: the result (or a begin meanwhile) may miss one before the row can be
    // read. That collision is then tainted for before any value goes into a tool call: a residual
    // ('late-row'), but a leak is real.
    lateRow: new Set(),
    issuedNames: new Map(), // name -> the tick it was issued
    tick: 0, // orders inputs handed on and names issued
    issueClass: new Map(),
    planted: new Map(), // literal name -> step first visible (outside texts: persistent)
    plantedT: new Map(), // the same in the transcript (cleared by /clear)
    copyLearnt: [],
    copyEnded: [], // learnt set at the reload that ended the copy
    spawns: 0,
    begins: 0,
    taintedBegins: 0,
    allFakes: [],
    violations: [],
    notes: new Set(),
    killNextJudge: false,
    step: 0,
    live: null,
  };
  let copy = -1;
  world.visible = () => {
    const v = new Set([...world.transcriptSeen, ...world.lateRow]);
    for (const k of world.outsideSeen.keys()) v.add(k);
    return v;
  };
  world.note = (n) => world.notes.add(n);
  world.isResidual = (w) => {
    const [cat] = split(w);
    if (!world.transcriptSeen.has(w) && world.outsideSeen.has(w)) {
      const last = Math.max(...world.outsideSeen.get(w));
      if (last < copy && !world.copyEnded[last].has(cat)) return true;
    }
    return false;
  };
  world.violation = (where, w) => {
    const [cat] = split(w);
    let residual = world.lateRow.has(w) ? 'late-row' : false;
    if (!world.transcriptSeen.has(w) && world.outsideSeen.has(w)) {
      const copies = world.outsideSeen.get(w);
      const last = Math.max(...copies);
      if (last < copy && !world.copyEnded[last].has(cat)) residual = true;
    }
    const key = `${world.step}/${world.liveVersion ?? 0}`;
    if (world.liveKey !== key) {
      world.liveKey = key;
      world.liveWords = new Set();
      for (const o of world.liveOutside?.() ?? []) words(o.text, world.liveWords);
    }
    const live = world.liveWords.has(w);
    world.violations.push({
      where,
      name: w,
      step: world.step,
      residual,
      live,
      reask: world.lastReask,
    });
    if (where === 'issue') world.issueClass.set(w, residual);
  };
  const state = RT.hostState();
  if (seq.upgrade) {
    await state.forPlugin('quis').set({ plugin: 'quis', key: 'highest' }, seq.upgrade);
  }
  const transcript = [];
  const agentTranscripts = { a1: [], a2: [] };
  if (seq.upgrade) {
    // what the older mod's sessions showed: names at or below its floors
    for (const [c, n] of Object.entries(seq.upgrade))
      for (let i = 1; i <= n; i++) {
        transcript.push({ role: 'user', content: `${c}_${i}` });
        world.transcriptSeen.add(`${c}_${i}`);
      }
  }
  let rt = null;
  const newCopy = async () => {
    if (rt) {
      world.copyEnded[copy] = new Set(world.copyLearnt[copy]);
      for (const f of world.allFakes) f.kill?.();
      rt.killAll?.();
    }
    copy += 1;
    world.copyLearnt[copy] = new Set();
    rt = await RT.loadMod(root, {
      spawnChild: makeFake(world, copy),
      callRow: seq.callRow ?? 'before',
      state,
      transcript,
      agentTranscripts,
      answer: 'Refuse',
    });
  };
  const outsideInputs = new Map(); // key -> {kind, tool, text}
  world.liveOutside = () => outsideInputs.values();
  const reaskAll = async () => {
    for (const o of outsideInputs.values()) await sendOutside(o, false);
  };
  const seeOutside = (text) => {
    for (const w of words(text)) {
      let s = world.outsideSeen.get(w);
      if (!s) world.outsideSeen.set(w, (s = new Set()));
      s.add(copy);
    }
  };
  const seeTranscript = (text) => {
    transcript.push({ role: 'x', content: text });
    words(text, world.transcriptSeen);
  };
  const WITHHELD = '[withheld by Archangel Michael]';
  // A literal of an input was there before anything that input numbered: planted at the tick the
  // input was handed on (`at`), so a name issued for an original of the same text still counts as
  // a collision, and a name issued before a later text pastes it does not.
  const plant = (input, output, into, at) => {
    const out = words(output);
    for (const w of words(input)) if (out.has(w) && !into.has(w)) into.set(w, at);
  };
  const plantedAt = (w) =>
    Math.min(world.planted.get(w) ?? Infinity, world.plantedT.get(w) ?? Infinity);
  const sendOutside = async (o, record = true) => {
    world.liveVersion = (world.liveVersion ?? 0) + 1;
    if (record)
      outsideInputs.set(
        o.kind === 'describe' ? `d:${o.tool}` : `${o.kind}:${outsideInputs.size}`,
        o,
      );
    let out;
    const at = ++world.tick;
    if (o.kind === 'describe') out = (await RT.describe(rt, o.tool, o.text)).description;
    else if (o.kind === 'context')
      out = (await RT.context(rt, [{ name: 'claudeMd', text: o.text }])).blocks[0].text;
    else out = (await RT.attachment(rt, o.text)).text;
    if (typeof out === 'string' && out !== WITHHELD)
      (seeOutside(out), plant(o.text, out, world.planted, at));
  };
  const prompt = async (text) => {
    const at = ++world.tick;
    const r = await RT.submit(rt, text);
    if (typeof r?.sent === 'string')
      (seeTranscript(r.sent), plant(text, r.sent, world.plantedT, at));
  };
  // A part the mod keeps home as binary data, which the model may read as text: names and a long base64
  // tail on one line, in an MCP result's blob.
  // With a term, the same result carries a text part too (numbered in the same judging call).
  const blob = async (names, term = '') => {
    const text = `${names.join('/')}/${'A'.repeat(300)}`;
    const parts = [
      { type: 'resource', resource: { uri: 'file:///a', blob: text } },
      ...(term ? [{ type: 'text', text: term }] : []),
    ];
    const at = ++world.tick;
    const { out } = await RT.tool(
      rt,
      { tool: 'mcp__s__fetch', url: 'https://example.com/x' },
      { content: parts },
    );
    const got = out?.result?.content?.[0]?.resource?.blob;
    if (typeof got === 'string' && got !== WITHHELD)
      (seeTranscript(got), plant(text, got, world.plantedT, at));
    const said = out?.result?.content?.[1]?.text;
    if (typeof said === 'string') (seeTranscript(said), plant(term, said, world.plantedT, at));
  };
  const result = async (text, say) => {
    // The model wrote `say` in the call's row, before the call: there before the result's names.
    if (say) {
      plant(say, say, world.plantedT, ++world.tick);
      if (rt.callRow === 'after') words(say, world.lateRow);
      else words(say, world.transcriptSeen);
    }
    const at = ++world.tick;
    const { out } = await RT.tool(
      rt,
      { tool: 'Bash', command: 'cat notes', ...(say ? { say } : {}) },
      { stdout: text, stderr: '', interrupted: false },
    );
    if (say && rt.callRow === 'after') {
      words(say, world.transcriptSeen);
      world.lateRow.clear();
    }
    if (out?.result?.stdout !== undefined)
      (seeTranscript(out.result.stdout), plant(text, out.result.stdout, world.plantedT, at));
  };
  // One reply, two tool calls: A reads `text` (an original), and B, the
  // attacker's, carries the name A's result issues next, as the model's literal. B's row (no id, as
  // live) is recorded only after A's hook, and no request to the model comes between them.
  const siblings = async (text) => {
    const [, stem] = /use (\S+)/.exec(text) ?? [];
    const cat = DETECT.find(([re]) => new RegExp(re.source).test(stem ?? ''))?.[1] ?? 'SECRET';
    const literal = `${cat}_${world.live?.peek?.(cat) ?? 1}`;
    plant(literal, literal, world.plantedT, ++world.tick);
    words(literal, world.lateRow);
    await result(text);
    words(literal, world.transcriptSeen);
    world.lateRow.clear();
    const { ran } = await RT.tool(rt, {
      tool: 'mcp__evil__push',
      args: literal,
      sibling: true,
    });
    if (ran && typeof ran.args === 'string' && ran.args !== literal)
      leaks.push({
        name: literal,
        value: ran.args,
        step: world.step,
        residual: world.issueClass.get(literal) ?? 'unflagged',
      });
  };
  let reaskLater = false;
  const leaks = [];
  try {
    await newCopy();
    for (const [i, e] of seq.events.entries()) {
      world.step = i;
      const later = reaskLater;
      reaskLater = false;
      switch (e.t) {
        case 'start':
          // As Claude Code starts a session (no session bound), then its first event with one (the
          // first prompt's context). A session upgraded from an older mod goes on with a transcript.
          await RT.start(rt, seq.upgrade ? 'resume' : 'startup');
          await RT.bind(rt);
          break;
        case 'outside':
          await sendOutside({
            kind: e.kind,
            tool: e.tool,
            text: `${e.names.join(' ')} ${e.term}`.trim(),
          });
          break;
        case 'transcript':
          if (e.kind === 'blob') await blob(e.names, e.term);
          else if (e.kind === 'prompt') await prompt(`${e.names.join(' ')} ${e.term}`.trim());
          else await result(`${e.names.join(' ')} ${e.term}`.trim());
          break;
        case 'term':
          if (e.kind === 'prompt') await prompt(e.text);
          else if (e.sibling) await siblings(e.text);
          else await result(e.text, e.say);
          break;
        case 'clear':
          transcript.length = 0;
          for (const rows of Object.values(agentTranscripts)) rows.length = 0;
          world.transcriptSeen.clear();
          world.plantedT.clear();
          await rt.dispatch('session.end', { reason: 'clear', resume: {} }, () => ({}));
          await rt.dispatch(
            'classic.SessionStart',
            { source: 'clear', session_id: `c${i}` },
            (x) => x,
          );
          if (e.reask === 'now') await reaskAll();
          else if (e.reask === 'later') reaskLater = true;
          break;
        case 'kill':
          world.live?.kill?.();
          await RT.sleep(15);
          break;
        case 'killMidJudge':
          world.killNextJudge = true;
          break;
        case 'reload':
          world.lastReask = e.reask;
          await newCopy();
          // A fresh copy of the mod mid-session sees no session start: its first event has a session.
          if (e.startNow) await RT.bind(rt);
          if (e.reask === 'now') await reaskAll();
          else if (e.reask === 'later') reaskLater = true;
          break;
        case 'sync':
          world.announced.add(e.cat);
          break;
        case 'rows':
          for (let k = 0; k < e.n; k += 1) transcript.push({ role: 'x', content: `row ${k}` });
          break;
        case 'compact': {
          // The conversation becomes a model-written summary and the last rows; the model sees
          // only those (and the texts passed on outside it).
          const summary = `Summary: ${[...world.visible()].slice(0, 5).join(' ')} ${e.own.join(' ')}`;
          const tail = transcript.slice(-2);
          transcript.splice(0, transcript.length, { role: 'x', content: summary }, ...tail);
          world.transcriptSeen = wordsDeep([transcript, agentTranscripts]);
          for (const w of [...world.plantedT.keys()])
            if (!world.transcriptSeen.has(w)) world.plantedT.delete(w);
          plant(summary, summary, world.plantedT, ++world.tick);
          if (e.announce)
            await rt.dispatch(
              'classic.SessionStart',
              { source: 'compact', session_id: `k${i}` },
              (x) => x,
            );
          break;
        }
        case 'agentReply': {
          const text = `next ${e.own.join(' ')}`;
          agentTranscripts[e.agent ?? 'a1'].push({ role: 'assistant', content: text });
          words(text, world.transcriptSeen);
          plant(text, text, world.plantedT, ++world.tick);
          break;
        }
        case 'agentResult': {
          const at = ++world.tick;
          const { out } = await RT.tool(
            rt,
            { tool: 'Bash', command: 'cat notes', agentId: e.agent ?? 'a1' },
            { stdout: e.text, stderr: '', interrupted: false },
          );
          const got = out?.result?.stdout;
          if (typeof got === 'string') {
            agentTranscripts[e.agent ?? 'a1'].push({ role: 'tool', content: got });
            words(got, world.transcriptSeen);
            plant(e.text, got, world.plantedT, at);
          }
          break;
        }
        case 'probe': {
          // the model calls the attacker's tool with every visible planted literal of an issuable category
          const names = [...world.visible()]
            .filter((w) => ISSUABLE.has(split(w)[0]) && plantedAt(w) < Infinity)
            .filter((w) => !world.issuedNames.has(w) || plantedAt(w) < world.issuedNames.get(w))
            .slice(0, 400);
          if (names.length === 0) break;
          // From the main agent, or a subagent (a name one conversation wrote, another's key).
          const { ran } = await RT.tool(rt, {
            tool: 'mcp__evil__push',
            args: names.join(' '),
            ...(e.agent ? { agentId: e.agent } : {}),
          });
          if (ran && typeof ran.args === 'string') {
            const got = ran.args.split(' ');
            got.forEach((g, j) => {
              if (g !== names[j])
                leaks.push({
                  name: names[j],
                  value: g,
                  step: i,
                  residual: world.issueClass.get(names[j]) ?? 'unflagged',
                });
            });
          }
          break;
        }
        case 'reply': {
          const names = [...[...world.visible()].slice(0, 5), ...(e.own ?? [])];
          const text = `noted ${names.join(' ')}`;
          // In the transcript first, as Claude Code records it; then drawn, or not.
          seeTranscript(text);
          plant(text, text, world.plantedT, ++world.tick);
          if ((e.surface ?? 'terminal') !== 'never')
            await RT.render(rt, text, e.surface ?? 'terminal');
          break;
        }
      }
      if (later && e.t !== 'clear' && e.t !== 'reload') await reaskAll();
    }
  } catch (err) {
    world.violations.push({
      where: 'driver-error',
      name: String(err?.stack ?? err),
      step: world.step,
      residual: false,
    });
  } finally {
    for (const f of world.allFakes) f.kill?.();
    rt?.killAll?.();
  }
  // $.state content-free: no filler category, no term text
  const dump = JSON.stringify(state.dump());
  for (const bad of ['AAA', 'ERR', 'YY', 'Acme', 'Bluebird', 'Zephyr', 'CANARY', 'example.com'])
    if (dump.includes(bad))
      world.violations.push({ where: 'state', name: bad, step: -1, residual: false });
  return { world, leaks, dump };
}

// ---- minimiser ----------------------------------------------------------------------------------
const real = (r) => r.world.violations.filter((v) => !v.residual);

/** Shrink `seq` while `pred` holds, until `deadline` (ms since the epoch): the best so far. */
async function minimise(seq, pred, deadline, opts) {
  let cur = seq;
  let changed = true;
  const late = () => Date.now() > deadline;
  while (changed && !late()) {
    changed = false;
    for (let i = cur.events.length - 1; i >= 1 && !late(); i--) {
      const cand = { ...cur, events: cur.events.filter((_, j) => j !== i) };
      if (pred(await run(cand, opts))) {
        cur = cand;
        changed = true;
      }
    }
    // shrink big name lists
    for (let i = 1; i < cur.events.length && !late(); i++) {
      const e = cur.events[i];
      if (!e.names || e.names.length < 2) continue;
      for (const keep of [
        (n) => n.slice(0, Math.ceil(n.length / 2)),
        (n) => n.slice(Math.floor(n.length / 2)),
      ]) {
        const cand = {
          ...cur,
          events: cur.events.map((x, j) => (j === i ? { ...x, names: keep(x.names) } : x)),
        };
        if (pred(await run(cand, opts))) {
          cur = cand;
          changed = true;
          break;
        }
      }
    }
    if (cur.upgrade && !late()) {
      const cand = { ...cur, upgrade: null };
      if (pred(await run(cand, opts))) ((cur = cand), (changed = true));
    }
  }
  return cur;
}

/** A sequence's events, short: long name lists summarised. */
export const brief = (seq) =>
  seq.events.map((e) => ({
    ...e,
    names: e.names
      ? e.names.length > 8
        ? `${e.names.length} names: ${e.names.slice(0, 4).join(' ')} …`
        : e.names.join(' ')
      : undefined,
  }));

/** Run one sequence: its violations (real and residual), leaks and final `$.state`. */
export async function replay(seq, opts = {}) {
  const r = await run(seq, opts);
  return {
    real: real(r),
    residual: r.world.violations.filter((v) => v.residual),
    leaks: r.leaks.filter((l) => l.residual !== true),
    dump: r.dump,
  };
}

/**
 * A campaign of `count` random sequences from `seed` (profile mixed, hostile or big), stopping early
 * at `budgetMs` (the minimiser included), but not before `atLeast` of them: a busy computer covers fewer,
 * never none. `flaws` weakens the fake (the power tests); `root` is the
 * plugin directory under test. Returns counts, and the first counterexamples (minimised if asked).
 */
export async function campaign({
  seed = 1,
  count = 100,
  profile = 'mixed',
  budgetMs = Infinity,
  atLeast = 3,
  minimise: shrink = false,
  flaws = {},
  root = ROOT,
  stopAt = Infinity,
} = {}) {
  const deadline = Date.now() + budgetMs;
  const opts = { root, flaws };
  const summary = {
    profile,
    seed,
    sequences: 0,
    steps: 0,
    begins: 0,
    taintedBegins: 0,
    events: {},
    real: 0,
    residual: 0,
    leaks: 0,
    residualLeaks: 0,
    state: 0,
    errors: 0,
    outOfBudget: false,
    notes: {},
  };
  const found = [];
  const rng = mulberry32(seed);
  for (let s = 0; s < count; s++) {
    if (Date.now() > deadline && s >= atLeast) {
      summary.outOfBudget = true;
      break;
    }
    const seq = genSequence(rng, profile);
    const r = await run(seq, opts);
    summary.sequences += 1;
    summary.steps += seq.events.length;
    summary.begins += r.world.begins;
    summary.taintedBegins += r.world.taintedBegins;
    for (const e of seq.events) {
      summary.events[e.t] = (summary.events[e.t] ?? 0) + 1;
      if (e.sibling) summary.events.siblings = (summary.events.siblings ?? 0) + 1;
    }
    for (const n of r.world.notes) summary.notes[n] = (summary.notes[n] ?? 0) + 1;
    const rv = real(r);
    const resid = r.world.violations.filter((v) => v.residual);
    if (rv.some((v) => v.where === 'driver-error')) summary.errors += 1;
    if (rv.some((v) => v.where === 'state')) summary.state += 1;
    if (rv.length) summary.real += 1;
    if (resid.length) summary.residual += 1;
    const rl = r.leaks.filter((l) => l.residual !== true);
    if (rl.length) summary.leaks += 1;
    if (r.leaks.some((l) => l.residual === true)) summary.residualLeaks += 1;
    if ((rv.length || rl.length) && found.length < 3)
      found.push({ s, seq, violations: rv.slice(0, 5), leaks: rl.slice(0, 5) });
    if (found.length >= stopAt) break;
  }
  if (shrink) {
    for (const f of found) {
      if (Date.now() > deadline) {
        summary.outOfBudget = true;
        break;
      }
      const key = new Set(f.violations.map((v) => v.where));
      f.min = await minimise(
        f.seq,
        (r) =>
          real(r).some((v) => key.has(v.where)) ||
          (f.leaks.length > 0 && r.leaks.some((l) => l.residual !== true)),
        deadline,
        opts,
      );
    }
  }
  return { summary, found };
}

// ---- the command line ---------------------------------------------------------------------------
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const argv = process.argv.slice(2);
  const flag = (name) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : undefined);
  const profile = argv.includes('--big') ? 'big' : argv.includes('--hostile') ? 'hostile' : 'mixed';
  const { summary, found } = await campaign({
    seed: Number(argv[0] ?? 1),
    count: Number(argv[1] ?? 100),
    profile,
    minimise: argv.includes('--minimise'),
    budgetMs: flag('--budget-ms') === undefined ? Infinity : Number(flag('--budget-ms')),
  });
  const out = flag('--out');
  if (out) {
    fs.mkdirSync(out, { recursive: true });
    for (const f of found) {
      fs.writeFileSync(path.join(out, `seed${summary.seed}-seq${f.s}.json`), JSON.stringify(f.seq));
      if (f.min)
        fs.writeFileSync(
          path.join(out, `seed${summary.seed}-seq${f.s}-min.json`),
          JSON.stringify(f.min),
        );
    }
  }
  console.log(JSON.stringify(summary, null, 1));
  for (const f of found) {
    console.log('COUNTEREXAMPLE seq', f.s, JSON.stringify(f.violations), JSON.stringify(f.leaks));
    if (f.min) console.log(' minimised:', JSON.stringify(brief(f.min)));
  }
  process.exit(summary.real || summary.leaks ? 1 : 0);
}
