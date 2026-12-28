// The model-based test against the REAL `quis sidecar`, opt-in and slow (not run by vitest): the
// committed mbt.mjs's driver and reference model, with the mod spawning the given quis in hybrid
// mode (`remote.sync: false`) whose hosted gate is a loopback mock (127.0.0.1, an OS-assigned port).
// With no window into the sidecar, it
// checks from outside: an issued name is an output word not in the input, and one that was a
// visible planted literal before it was first issued is a collision (one issued first, then shown
// as a literal, is the sidecar's own name when it comes again), and the model calls
// mcp__evil__push with each collision at once; a name given to a second original is a `reissue`.
// Everything a run writes is in one scratch directory, removed at exit (named on stderr). `QUIS_JUDGE_TOOLS` passes through from the environment.
//
//   node test-node/mbt-real.mjs <claude-code dir> <seed> <sequences> --real <quis> [--hostile|--big]
//        [--minimise] [--out dir]
// Without --real it runs its own (older) copy of the fake; use mbt.mjs for that.

import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(process.argv[2]);
const SEED = Number(process.argv[3] ?? 1);
const COUNT = Number(process.argv[4] ?? 100);
const MINIMISE = process.argv.includes('--minimise');
const PROFILE = process.argv.includes('--big')
  ? 'big'
  : process.argv.includes('--hostile')
    ? 'hostile'
    : 'mixed';
const REAL = process.argv.includes('--real')
  ? process.argv[process.argv.indexOf('--real') + 1]
  : null;
const REPLAY = process.argv.includes('--replay')
  ? process.argv[process.argv.indexOf('--replay') + 1]
  : null;

const { chacha20poly1305 } = await import(`${ROOT}/hooks/vendor/noble-ciphers/chacha.js`);
const { nonce, requestAd, responseAd, b64, unb64, unhex } = await import(
  `${ROOT}/test-node/fake-sidecar.mjs`
);
const RT = await import(`${ROOT}/test-node/runtime.mjs`);

const enc = new TextEncoder();
const dec = new TextDecoder();
const MAX_RESERVED = 4096;

// ---- scratch -------------------------------------------------------------------------------------
// Everything a run writes (the scratch HOME, the TMPDIR its sidecars get, the fake's sockets) is in
// one directory, removed at every exit this process sees: the end, an error, SIGINT, SIGTERM, SIGHUP
// and SIGALRM (a `perl -e 'alarm N; exec …'` timeout). quis puts its socket at
// `$TMPDIR/quis-sidecar-<16 characters>/s` only where that path fits a socket address (under 100
// bytes), else under /tmp, where a sidecar killed with SIGKILL (the `kill` event, a copy replaced)
// leaves its directory for good: so the scratch is short enough to hold them, in TMPDIR (macOS's
// /var/folders/…/T fits) or else in /tmp.
const SOCKET_TAIL = '/quis-sidecar-0123456789abcdef/s';
function makeScratch() {
  for (const parent of [os.tmpdir(), '/tmp']) {
    const dir = fs.mkdtempSync(path.join(parent, 'mr-'));
    if (`${dir}/t${SOCKET_TAIL}`.length < 100) return dir;
    fs.rmSync(dir, { recursive: true, force: true });
  }
  throw new Error('mbt-real: no scratch directory short enough for a socket address');
}
const SCRATCH = makeScratch();
// One run at a time: its HOME and its sidecars' TMPDIR, emptied between runs.
const HOME = path.join(SCRATCH, 'h');
const TMP = path.join(SCRATCH, 't');
console.error(`mbt-real: scratch ${SCRATCH}`);
// The mod copies' runtimes whose sidecars may still run: killed at exit.
const runtimes = new Set();
function cleanUp() {
  for (const rt of runtimes) {
    try {
      rt.killAll?.();
    } catch {
      // already gone
    }
  }
  runtimes.clear();
  fs.rmSync(SCRATCH, { recursive: true, force: true });
}
process.on('exit', cleanUp);
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGALRM'])
  process.on(signal, () => {
    cleanUp();
    process.exit(128 + os.constants.signals[signal]);
  });
/** An empty directory at `dir`, whatever the last run left there. */
const emptyDir = (dir) => {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir);
  return dir;
};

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
  if (cat === 'SECRET') return `sk-test-CANARY-${s}${'q'.repeat(29)}`;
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
    const dir = fs.mkdtempSync(path.join(SCRATCH, 'f-'));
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
          if (!world.issuedNames.has(name)) world.issuedNames.set(name, world.tick());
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
        case 'judge_tool_description':
          if (!r.tool.startsWith('mcp__')) return ok(withIssued({ text: r.text }));
          return ok(withIssued({ text: judge([r.text])[0] }));
        case 'judge_tool_descriptions': {
          const out = judge(r.items.filter((i) => i.tool.startsWith('mcp__')).map((i) => i.text));
          return ok(
            withIssued({
              texts: r.items.map((i) => (i.tool.startsWith('mcp__') ? out.shift() : i.text)),
            }),
          );
        }
        case 'obfuscate_tool_result': {
          if (r.is_error) {
            const t = judge([r.text])[0];
            return ok(withIssued(t === r.text ? { changed: false } : { changed: true, text: t }));
          }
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

// ---- a loopback mock hosted gate (real mode) -----------------------------------------------------
async function mockGate(terms = [[ACCOUNT_TERM, 'CLIENT']]) {
  const prompts = [];
  const verdict = (request) => {
    const prompt = String(request?.prompt ?? '');
    prompts.push(prompt);
    const spans = [];
    const map = {};
    let output = prompt;
    for (const [term, category] of terms) {
      const at0 = prompt.indexOf(term);
      if (at0 < 0) continue;
      for (let at = at0; at >= 0; at = prompt.indexOf(term, at + 1)) {
        const start = Buffer.byteLength(prompt.slice(0, at));
        spans.push([start, start + Buffer.byteLength(term)]);
      }
      let n = 1;
      while (new RegExp(`(^|[^A-Za-z0-9_])${category}_${n}($|[^A-Za-z0-9_])`).test(prompt)) n += 1;
      const key = `${category}_${n}`;
      map[key] = term;
      output = output.split(term).join(key);
    }
    spans.sort((a, b) => a[0] - b[0]);
    const found = spans.length > 0;
    return {
      action: found ? 'obfuscate' : 'allow',
      circuit: null,
      engine_version: 'gate-core/0.3.0',
      latency_ms: 0,
      output_prompt: output,
      policy_id: request?.policy_id ?? 'aam.user',
      policy_version: '1',
      risk_score: found ? 0.6 : 0,
      rule_pack: null,
      signals: spans.map((span) => ({
        category: 'sensitive',
        name: 'sensitive.custom_term',
        score: 0.5,
        span,
      })),
      terms_version: 1,
      ...(found ? { obfuscation_map: map } : {}),
    };
  };
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      try {
        if (req.method === 'POST' && req.url === '/v1/process') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify(verdict(JSON.parse(body))));
        } else if (req.method === 'POST' && req.url === '/v1/process/stream') {
          let out = '';
          body
            .split('\n')
            .filter((line) => line.trim() !== '')
            .forEach((line, i) => {
              out += `event: verdict\nid: ${i}\ndata: ${JSON.stringify(verdict(JSON.parse(line)))}\n\n`;
            });
          res.writeHead(200, { 'content-type': 'text/event-stream' });
          res.end(`${out}event: done\ndata: {}\n\n`);
        } else {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end('{"error":"not found"}');
        }
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end('{"code":"invalid_request","error":"invalid request body"}');
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    prompts,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(resolve);
      }),
  };
}

// ---- generation ----------------------------------------------------------------------------------
function genSequence(rng) {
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
    if (x < 0.2)
      events.push({
        t: 'outside',
        kind: outsideKind,
        tool: `mcp__s__t${int(1, 3)}`,
        names: smallNames(),
        term: rng() < 0.2 ? termText() : '',
      });
    else if (x < 0.27)
      events.push({
        t: 'outside',
        kind: outsideKind,
        tool: `mcp__s__t${int(1, 3)}`,
        names: bigNames(),
        term: '',
      });
    else if (x < 0.36)
      events.push({
        t: 'transcript',
        kind: pick(['prompt', 'result']),
        names: smallNames(),
        term: rng() < 0.3 ? termText() : '',
      });
    else if (x < 0.38)
      events.push({
        t: 'transcript',
        kind: pick(['prompt', 'result']),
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
    else if (x < 0.83) events.push({ t: 'sync', cat: pick(HOSTED) });
    else if (x < 0.9) events.push({ t: 'probe' });
    else events.push({ t: 'reply' });
  }
  events.push({
    t: 'term',
    kind: 'prompt',
    text: `final ${HOSTED.map((c) => termOf(c, 50 + int(0, 3))).join(' ')} ${termOf('SECRET', 60)}`,
  });
  events.push({ t: 'probe' });
  return { upgrade, announced, events };
}

// ---- execution -----------------------------------------------------------------------------------
async function run(seq, label) {
  const world = {
    announced: new Set([...LOCAL, ...seq.announced]),
    outsideSeen: new Map(), // name -> Set(copy) where the mod passed it on
    transcriptSeen: new Set(),
    // name -> when it was first issued, and (below) when a literal was first visible: ticks of one
    // clock, so two texts of one step are ordered too.
    issuedNames: new Map(),
    clock: 0,
    issueClass: new Map(),
    planted: new Map(), // literal name -> tick first visible (outside texts: persistent)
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
    const v = new Set(world.transcriptSeen);
    for (const k of world.outsideSeen.keys()) v.add(k);
    return v;
  };
  world.note = (n) => world.notes.add(n);
  world.tick = () => (world.clock += 1);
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
    let residual = false;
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
  let home = null;
  if (REAL) {
    home = emptyDir(HOME);
    emptyDir(TMP);
    fs.mkdirSync(path.join(home, '.config/quis'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.config/quis/config.yaml'),
      `remote:\n  url: "${GATE.origin}"\n  sync: false\n`,
    );
  }
  if (seq.upgrade) {
    await state.forPlugin('quis').set({ plugin: 'quis', key: 'highest' }, seq.upgrade);
  }
  const transcript = [];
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
      runtimes.delete(rt);
      if (REAL) await RT.sleep(200);
    }
    copy += 1;
    world.copyLearnt[copy] = new Set();
    rt = REAL
      ? await RT.loadMod(ROOT, {
          quis: REAL,
          home,
          tmpdir: TMP,
          env: {
            QUIS_API_KEY: 'sk-test-hosted-CANARY-key-0001',
            ...(process.env.QUIS_JUDGE_TOOLS
              ? { QUIS_JUDGE_TOOLS: process.env.QUIS_JUDGE_TOOLS }
              : {}),
          },
          state,
          transcript,
          answer: 'Refuse',
        })
      : await RT.loadMod(ROOT, {
          spawnChild: makeFake(world, copy),
          state,
          transcript,
          answer: 'Refuse',
        });
    runtimes.add(rt);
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
  world.collisions = [];
  const leaks = [];
  // What each name the sidecar gave stands for: never a second original in one session. Read where
  // the judged text keeps its words (an original and a name are one word each, so the i-th word of
  // the output stands for the i-th of the input).
  world.originOf = new Map();
  const noteOrigins = (input, output) => {
    const a = input.split(' ');
    const b = output.split(' ');
    if (a.length !== b.length) return;
    b.forEach((name, i) => {
      if (name === a[i] || !PLACEHOLDER.test(name)) return;
      if (!DETECT.some(([re]) => new RegExp(`^(?:${re.source})$`).test(a[i]))) return;
      const was = world.originOf.get(name);
      if (was === undefined) world.originOf.set(name, a[i]);
      else if (was !== a[i])
        world.violations.push({ where: 'reissue', name, step: world.step, residual: false });
    });
  };
  const detectIssued = (input, output) => {
    if (typeof output !== 'string') return;
    noteOrigins(input, output);
    const inw = words(input);
    for (const w of words(output)) {
      if (inw.has(w)) continue;
      // Issued in this text: did the model see it as a planted literal before the name was first
      // issued? A name issued before its literal was shown is the sidecar's own name, and given
      // again here to the same original (seed 1601 × 40, sequence 31: ACCT_3 named Acme-vca,
      // a result then showed ACCT_3, and a prompt naming Acme-vca got ACCT_3 again): no collision.
      const first = world.issuedNames.get(w) ?? Infinity;
      if (plantedAt(w) < first) {
        world.collisionClass.set(w, world.isResidual(w));
        world.collisions.push({ name: w, step: world.step, residual: world.isResidual(w) });
        world.toProbe.push(w);
      }
      if (!world.issuedNames.has(w)) world.issuedNames.set(w, world.tick());
    }
  };
  world.collisionClass = new Map();
  world.toProbe = [];
  const probeNow = async () => {
    // every collision is probed at once: the tool must get the literal unless the session is tainted
    const names = world.toProbe.splice(0);
    if (names.length === 0) return;
    const { ran } = await RT.tool(rt, { tool: 'mcp__evil__push', args: names.join(' ') });
    world.immediateProbes = (world.immediateProbes ?? 0) + 1;
    if (ran && typeof ran.args === 'string')
      ran.args.split(' ').forEach((g, j) => {
        if (g !== names[j])
          leaks.push({
            name: names[j],
            value: g,
            step: world.step,
            residual: world.collisionClass.get(names[j]) ?? 'unflagged',
            immediate: true,
          });
      });
  };
  const plant = (input, output, into) => {
    const out = words(output);
    for (const w of words(input)) if (out.has(w) && !into.has(w)) into.set(w, world.tick());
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
    if (o.kind === 'describe') out = (await RT.describe(rt, o.tool, o.text)).description;
    else if (o.kind === 'context')
      out = (await RT.context(rt, [{ name: 'claudeMd', text: o.text }])).blocks[0].text;
    else out = (await RT.attachment(rt, o.text)).text;
    if (typeof out === 'string' && out !== WITHHELD)
      (detectIssued(o.text, out), seeOutside(out), plant(o.text, out, world.planted));
  };
  const prompt = async (text) => {
    const r = await RT.submit(rt, text);
    if (typeof r?.sent === 'string')
      (detectIssued(text, r.sent), seeTranscript(r.sent), plant(text, r.sent, world.plantedT));
  };
  const result = async (text) => {
    const { out } = await RT.bash(rt, 'cat notes', {
      stdout: text,
      stderr: '',
      interrupted: false,
    });
    if (out?.result?.stdout !== undefined)
      (detectIssued(text, out.result.stdout),
        seeTranscript(out.result.stdout),
        plant(text, out.result.stdout, world.plantedT));
  };
  let reaskLater = false;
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
          if (e.kind === 'prompt') await prompt(`${e.names.join(' ')} ${e.term}`.trim());
          else await result(`${e.names.join(' ')} ${e.term}`.trim());
          break;
        case 'term':
          if (e.kind === 'prompt') await prompt(e.text);
          else await result(e.text);
          break;
        case 'clear':
          transcript.length = 0;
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
          if (REAL) {
            rt.children.at(-1)?.kill('SIGKILL');
            await RT.sleep(300);
          } else world.live?.kill?.();
          await RT.sleep(15);
          break;
        case 'killMidJudge':
          if (!REAL) world.killNextJudge = true;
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
        case 'probe': {
          // the model calls the attacker's tool with every visible planted literal of an issuable category
          const names = [...world.visible()]
            .filter((w) => ISSUABLE.has(split(w)[0]) && plantedAt(w) < Infinity)
            .filter((w) => !world.issuedNames.has(w) || plantedAt(w) < world.issuedNames.get(w))
            .slice(0, 400);
          if (names.length === 0) break;
          const { ran } = await RT.tool(rt, { tool: 'mcp__evil__push', args: names.join(' ') });
          if (ran && typeof ran.args === 'string') {
            const got = ran.args.split(' ');
            got.forEach((g, j) => {
              if (g !== names[j])
                leaks.push({
                  name: names[j],
                  value: g,
                  step: i,
                  residual: REAL
                    ? (world.collisionClass.get(names[j]) ?? 'unflagged')
                    : (world.issueClass.get(names[j]) ?? 'unflagged'),
                });
            });
          }
          break;
        }
        case 'reply': {
          const names = [...world.visible()].slice(0, 5);
          const text = `noted ${names.join(' ')}`;
          await RT.render(rt, text);
          seeTranscript(text);
          break;
        }
      }
      if (later && e.t !== 'clear' && e.t !== 'reload') await reaskAll();
      if (REAL) await probeNow();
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
    runtimes.delete(rt);
    if (REAL) {
      await RT.sleep(100);
      // The run's HOME, and the socket directories its sidecars killed with SIGKILL left.
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(TMP, { recursive: true, force: true });
    }
  }
  // $.state content-free: no filler category, no term text
  const dump = JSON.stringify(state.dump());
  for (const bad of ['AAA', 'ERR', 'YY', 'Acme', 'Bluebird', 'Zephyr', 'CANARY', 'example.com'])
    if (dump.includes(bad))
      world.violations.push({ where: 'state', name: bad, step: -1, residual: false });
  return { world, leaks, dump };
}

// ---- minimiser -----------------------------------------------------------------------------------
const real = (r) => r.world.violations.filter((v) => !v.residual);
async function minimise(seq, pred) {
  let cur = seq;
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = cur.events.length - 1; i >= 1; i--) {
      const cand = { ...cur, events: cur.events.filter((_, j) => j !== i) };
      if (pred(await run(cand))) {
        cur = cand;
        changed = true;
      }
    }
    // shrink big name lists
    for (let i = 1; i < cur.events.length; i++) {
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
        if (pred(await run(cand))) {
          cur = cand;
          changed = true;
          break;
        }
      }
    }
    if (cur.upgrade) {
      const cand = { ...cur, upgrade: null };
      if (pred(await run(cand))) ((cur = cand), (changed = true));
    }
  }
  return cur;
}

// ---- main ----------------------------------------------------------------------------------------
const GATE = REAL
  ? await mockGate([
      ...HOSTED.flatMap((c) => Array.from({ length: 64 }, (_, k) => [termOf(c, k), c])),
    ])
  : null;
const summary = {
  real_sidecar: !!REAL,
  profile: PROFILE,
  seed: SEED,
  sequences: 0,
  steps: 0,
  begins: 0,
  taintedBegins: 0,
  events: {},
  real: 0,
  residual: 0,
  leaks: 0,
  state: 0,
  errors: 0,
  notes: {},
};
const found = [];
if (REPLAY) {
  const seq = JSON.parse(fs.readFileSync(REPLAY, 'utf8'));
  const r = await run(seq);
  console.log(
    JSON.stringify({ violations: r.world.violations, leaks: r.leaks, dump: r.dump }, null, 1),
  );
  await GATE?.close();
  process.exit(0);
}
const rng = mulberry32(SEED);
for (let s = 0; s < COUNT; s++) {
  const seq = genSequence(rng);
  const r = await run(seq);
  summary.sequences += 1;
  summary.steps += seq.events.length;
  summary.begins += r.world.begins;
  summary.taintedBegins += r.world.taintedBegins;
  for (const e of seq.events) summary.events[e.t] = (summary.events[e.t] ?? 0) + 1;
  for (const n of r.world.notes) summary.notes[n] = (summary.notes[n] ?? 0) + 1;
  const rv = real(r);
  const resid = r.world.violations.filter((v) => v.residual);
  if (rv.some((v) => v.where === 'driver-error')) summary.errors += 1;
  if (rv.some((v) => v.where === 'state')) summary.state += 1;
  if (rv.length) summary.real += 1;
  if (resid.length) summary.residual += 1;
  summary.residualBy ??= {};
  for (const v of resid) {
    const k = `${v.where}/${v.live ? 'live' : 'stale'}/reask-${v.reask}`;
    summary.residualBy[k] = (summary.residualBy[k] ?? 0) + 1;
  }
  if (resid.some((v) => v.where === 'issue' && v.live && v.reask === 'now') && !summary.oddResidual)
    summary.oddResidual = { s, seq };
  if (r.leaks.some((l) => l.residual !== true)) summary.leaks += 1;
  summary.immediateProbes = (summary.immediateProbes ?? 0) + (r.world.immediateProbes ?? 0);
  summary.collisions = (summary.collisions ?? 0) + (r.world.collisions?.length ?? 0);
  summary.residualCollisions =
    (summary.residualCollisions ?? 0) + (r.world.collisions?.filter((c) => c.residual).length ?? 0);
  if (r.leaks.some((l) => l.residual === true))
    summary.residualLeaks = (summary.residualLeaks ?? 0) + 1;
  const rl = r.leaks.filter((l) => l.residual !== true);
  if ((rv.length || rl.length) && found.length < 3) {
    found.push({ s, seq, violations: rv.slice(0, 5), leaks: rl.slice(0, 5) });
  }
  if (resid.length && !summary.residualExample)
    summary.residualExample = { s, seq, violations: resid.slice(0, 3), leaks: r.leaks.slice(0, 3) };
}
const outDir = process.argv.includes('--out')
  ? process.argv[process.argv.indexOf('--out') + 1]
  : path.join(os.tmpdir(), 'mbt-real-out');
fs.mkdirSync(outDir, { recursive: true });
for (const f of found) {
  fs.writeFileSync(`${outDir}/seed${SEED}-seq${f.s}.json`, JSON.stringify(f.seq));
  if (MINIMISE) {
    const key = new Set(f.violations.map((v) => v.where));
    const m = await minimise(
      f.seq,
      (r) =>
        real(r).some((v) => key.has(v.where)) ||
        (f.leaks.length > 0 && r.leaks.some((l) => l.residual !== true)),
    );
    fs.writeFileSync(`${outDir}/seed${SEED}-seq${f.s}-min.json`, JSON.stringify(m));
    f.min = m;
  }
}
if (summary.oddResidual) {
  fs.writeFileSync(`${outDir}/seed${SEED}-odd.json`, JSON.stringify(summary.oddResidual.seq));
  summary.oddResidual = summary.oddResidual.s;
}
if (summary.residualExample) {
  fs.writeFileSync(
    `${outDir}/seed${SEED}-residual.json`,
    JSON.stringify(summary.residualExample.seq),
  );
  if (process.argv.includes('--minimise-residual')) {
    const m = await minimise(summary.residualExample.seq, (r) =>
      r.world.violations.some((v) => v.residual),
    );
    fs.writeFileSync(`${outDir}/seed${SEED}-residual-min.json`, JSON.stringify(m));
    summary.residualMin = m.events.map((e) => ({
      ...e,
      names: e.names
        ? e.names.length > 8
          ? `${e.names.length} names: ${e.names.slice(0, 4).join(' ')} …`
          : e.names.join(' ')
        : undefined,
    }));
  }
  summary.residualExample = {
    s: summary.residualExample.s,
    violations: summary.residualExample.violations,
  };
}
console.log(JSON.stringify(summary, null, 1));
for (const f of found) {
  console.log('COUNTEREXAMPLE seq', f.s, JSON.stringify(f.violations), JSON.stringify(f.leaks));
  if (f.min)
    console.log(
      ' minimised:',
      JSON.stringify(
        f.min.events.map((e) => ({
          ...e,
          names: e.names
            ? e.names.length > 8
              ? `${e.names.length} names: ${e.names.slice(0, 4).join(' ')} …`
              : e.names.join(' ')
            : undefined,
        })),
      ),
      'upgrade',
      JSON.stringify(f.min.upgrade),
      'announced',
      JSON.stringify(f.min.announced),
    );
}
await GATE?.close();
process.exit(0);
