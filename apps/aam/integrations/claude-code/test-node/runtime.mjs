// A small stand-in for the parts of Claude Code's mod runtime that the quis
// mod (hooks/register.js) uses, written from Claude Code's public mods
// documentation and from what Claude Code 2.1.293 was seen to do. It lets the
// mod run under Node, against a fake sidecar (fake-sidecar.mjs) or the real
// `quis sidecar --listen`, so CI covers the mod without a Claude Code binary.
//
// It mirrors what matters to the mod: hooks run as a middleware chain whose
// `next` reports `called`; a hook that throws is handed to its `.catch` with
// `next.error.kind`; `$.process.spawn` streams a child's output and kills it
// when the loop is left; `$.http.fetch` goes over a Unix socket with Claude
// Code's 4194304-character request limit, its 4194304-byte response limit, a
// 30 s timeout, and its error texts.
//
// And what Claude Code 2.1.325 was seen to do live (2026-11-17):
// - the mod runs in Claude Code's hooks worker, whose globals are not Node's: it has no `WeakRef`
//   (every catch-up threw "WeakRef is not defined"), nor, we take it, `FinalizationRegistry`. The
//   copy `loadMod` loads sees neither (ABSENT_GLOBALS);
// - at `classic.SessionStart` and `session.start` no session is bound yet: `$.session` answers its
//   id from the process, its transcript can't be read (`unbound.messages`: 'throw', the default,
//   or 'empty'), the subagents can't be listed, and `$.ui.status` and `$.ui.invalidate` are
//   dropped (`dropped`). Every later event has a bound session.
// - `$.session.messages()` rows carry no id at all (`/quis-selftest`: "N rows readable, 0 with an
//   id"), and Claude Code records a tool call's row before its hook. `tool()` records rows that way:
//   no id. They are one row per message, `{role, text, toolResults, toolUses}` (the self-test's
//   shape line, live: `row {role:string, text:string, toolResults:array, toolUses:array}`): a
//   reply is one row whose tool uses are added as they stream, so a later tool use of the reply
//   joins its row in place (`sibling`); each result is recorded in a row of its own.
//
// And what Claude Code 2.1.356 was seen to do live (2026-12-23) on `claude -p --resume`: its first event
// is a `prompt.context`, before `classic.SessionStart` (14 ms later), and neither has a session bound;
// `session.start` (50 ms later) has, then a second `prompt.context`, `prompt.submit` and the rest.
// `bindsAt: 'session.start'` binds the session there, whatever comes before; `startPrint` fires that order.
//
// And what Claude Code's mods reference documents (code.claude.com/docs/en/plugins/mods/events,
// "Follow a turn"): `turn.step` fires each time one request is about to go to the model, with
// `e.agentId` set for a subagent's; its hooks are async generators (`yield* next(e)` forwards the
// response and evaluates to the result). `submit()` fires one after the prompt, and `tool()` one
// before each call, the call being the reply to that request, unless the call is `sibling: true`: a
// later block of the same reply as the call before it.

import { AsyncLocalStorage } from 'node:async_hooks';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const LIMIT = 4194304;

// ---- running a real quis -------------------------------------------------------------------------
// 2026-11-17: a quis run under a scratch HOME kept its judgment-memory key in the Keychain, and
// macOS showed "Keychain Not Found" on the screen. Every real quis these tests start goes
// through quisEnv (the scratch HOME it is given, QUIS_JUDGMENT_MEMORY_KEYCHAIN=0, neither
// overridable) and assertQuisKnowsSwitch: a quis built before the switch ignores it.

/** The environment variable that keeps quis's judgment-memory key out of the Keychain. */
export const KEYCHAIN_SWITCH = 'QUIS_JUDGMENT_MEMORY_KEYCHAIN';

const knows = new Map();

/**
 * Refuse a quis binary whose bytes don't name KEYCHAIN_SWITCH (one built before it, such as an
 * older installed quis or another branch's build): it would ignore the switch and, under a
 * scratch HOME, make macOS ask. Nothing is executed.
 * @param {string} quis
 */
export function assertQuisKnowsSwitch(quis) {
  const { size, mtimeMs } = fs.statSync(quis);
  const key = `${quis}\0${size}\0${mtimeMs}`;
  if (!knows.has(key)) knows.set(key, fs.readFileSync(quis).includes(KEYCHAIN_SWITCH));
  if (!knows.get(key)) {
    throw new Error(
      `refused: ${quis} predates ${KEYCHAIN_SWITCH} (it would ignore it and, under a scratch HOME, make macOS show a keychain dialog); build quis from this tree`,
    );
  }
}

/**
 * The environment a real quis runs in: `extra`, then the scratch HOME and the switch, which no
 * caller can override.
 * @param {string | undefined} home a scratch HOME (required)
 * @param {object} [extra]
 */
export function quisEnv(home, extra = {}) {
  if (!home)
    throw new Error(
      "a real quis needs a scratch HOME (never the user's: their config, cache and Keychain)",
    );
  return { PATH: '/usr/bin:/bin', ...extra, HOME: home, [KEYCHAIN_SWITCH]: '0' };
}

/**
 * Run `quis args` once (the scenarios' direct hook calls): checked, in quisEnv.
 * @param {string} quis
 * @param {string[]} args
 * @param {{ home: string, input?: string, env?: object }} opts
 */
export function runQuis(quis, args, { home, input, env }) {
  assertQuisKnowsSwitch(quis);
  return execFileSync(quis, args, { input, env: quisEnv(home, env) }).toString();
}

/** Claude Code 2.1.293's refusal of a plugin's network access by policy. */
export const POLICY_REFUSAL =
  'quis: $.http.fetch: refused: network access from plugins is turned off by your organization';

/** The events Claude Code dispatches before a session is bound. */
export const UNBOUND_EVENTS = new Set(['classic.SessionStart', 'session.start']);

/** Globals Node has and Claude Code's hooks worker doesn't: the mod must never use them. */
export const ABSENT_GLOBALS = ['WeakRef', 'FinalizationRegistry'];

/** Which event each `$` call is made for (its dispatch), so the session can be unbound in it. */
const dispatching = new AsyncLocalStorage();

/** The error this runtime's `$.session` gives where no session is bound (the text is ours). */
export const UNBOUND = 'quis: $.session: no session bound';

function matches(matcher, e) {
  if (!matcher) return true;
  return Object.entries(matcher).every(([key, want]) => {
    const got = e?.[key];
    if (Array.isArray(want)) return want.includes(got);
    if (want instanceof RegExp) return typeof got === 'string' && want.test(got);
    return got === want;
  });
}

/**
 * Named values Claude Code holds for the session (`$.state`), outside the
 * mod's code: a fresh copy of the mod (a reload, a worker respawn, an option
 * change) reads what the last one wrote. Pass one to several `loadMod` calls.
 * Each value is JSON data with a version; only its owner writes it.
 */
export function hostState() {
  const values = new Map();
  const name = (ref) => `${ref.plugin}/${ref.key}`;
  return {
    /** What each value stands at, by `plugin/key`. */
    dump: () => Object.fromEntries([...values].map(([k, v]) => [k, v.value])),
    /** Make the next writes fail (`$.state.set` rejects). */
    failWrites: false,
    /** Make reads fail (`$.state.get` rejects): true for every value, or a value's key. */
    failReads: false,
    gate: null,
    /**
     * Hold the next write of value `key` until `release()`: `hit` resolves when it starts (a
     * write in flight, as Claude Code's `$.state` round trips are).
     */
    hold(key) {
      let release;
      let reached;
      const hit = new Promise((resolve) => (reached = resolve));
      this.gate = { key, reached, until: new Promise((resolve) => (release = resolve)) };
      return { release, hit };
    },
    forPlugin(plugin) {
      const host = this;
      return {
        async get(ref) {
          if (host.failReads === true || host.failReads === ref.key)
            throw new Error(`${plugin}: $.state.get: refused`);
          const held = values.get(name(ref));
          return held === undefined
            ? { value: undefined, version: 0 }
            : { value: JSON.parse(JSON.stringify(held.value)), version: held.version };
        },
        async set(ref, value, options = {}) {
          if (host.gate !== null && host.gate.key === ref.key) {
            const gate = host.gate;
            host.gate = null;
            gate.reached();
            await gate.until;
          }
          if (host.failWrites) throw new Error(`${plugin}: $.state.set: refused`);
          if (ref.plugin !== plugin) throw new Error(`${plugin}: $.state.set: not its own value`);
          if (value === undefined) throw new Error(`${plugin}: $.state.set: undefined`);
          const held = values.get(name(ref)) ?? { version: 0 };
          if (options.ifVersion !== undefined && options.ifVersion !== held.version) {
            return { isSet: false, version: held.version };
          }
          const version = held.version + 1;
          values.set(name(ref), { value: JSON.parse(JSON.stringify(value)), version });
          return { isSet: true, version };
        },
      };
    },
  };
}

/**
 * @param {object} opts
 * @param {string} opts.root the plugin's directory
 * @param {(argv: string[], input: string) => any} [opts.spawnChild] start the
 *   sidecar: returns `{ stdout: AsyncIterable<string>, kill(): void }`;
 *   default: the real launcher with `QUIS_BIN`
 * @param {string} [opts.quis] the quis binary for the default spawner
 * @param {string} [opts.home] the scratch HOME the default spawner runs quis in (required by it)
 * @param {object} [opts.env] environment for the default spawner (it sets
 *   QUIS_JUDGMENT_MEMORY_KEYCHAIN=0: no test reaches the Keychain)
 * @param {ReturnType<typeof hostState>} [opts.state] the session's `$.state`,
 *   shared with other copies of the mod; default: a new one
 */
export function makeRuntime(opts) {
  // The conversation Claude Code records: the test's own arrays when it gives them (it may change
  // them), else fresh ones. `tool()` records each call's assistant row here before the hook runs.
  const mainRows = opts.transcript ?? [];
  const agentRows = opts.agentTranscripts ?? {};
  const log = [];
  const hooks = {};
  const envSets = {};
  const statuses = [];
  const invalidated = [];
  // What `$.ui` dropped for lack of a session: `[call, text]`.
  const dropped = [];
  const unlisted = new Set();
  // Whether a `$` call is made in an event with no session bound (`bound: true` binds every event,
  // as this runtime did before 2026-11-17).
  const unbound = () => opts.bound !== true && dispatching.getStore()?.unbound === true;
  // With `bindsAt`, whether that event has fired; else each event decides (UNBOUND_EVENTS).
  let bindingSeen = false;
  const isUnbound = (event) => {
    if (opts.bindsAt === undefined) return UNBOUND_EVENTS.has(event);
    bindingSeen ||= event === opts.bindsAt;
    return !bindingSeen;
  };
  const unboundMode = { messages: 'throw', agents: 'throw', ...(opts.unbound ?? {}) };
  const asked = [];
  const children = [];
  let fetchFault = opts.fetchFault ?? (() => undefined);
  const on = (event, a, b) => {
    const handler = typeof a === 'function' ? a : b;
    const matcher = typeof a === 'function' ? undefined : a;
    const entry = { handler, matcher, catch: null };
    (hooks[event] ??= []).push(entry);
    return {
      catch: (fn) => {
        entry.catch = fn;
      },
    };
  };

  const defaultSpawn = (argv, input) => {
    // A real quis: the one named (never one the launcher would find installed), checked, in its
    // scratch HOME with the switch (quisEnv).
    if (!opts.quis) throw new Error('makeRuntime: the default spawner names no quis (opts.quis)');
    const extra = {
      TMPDIR: opts.tmpdir ?? process.env.TMPDIR,
      ...(opts.env ?? {}),
      QUIS_BIN: opts.quis,
    };
    quisEnv(opts.home);
    assertQuisKnowsSwitch(opts.quis);
    const child = spawn(argv[0], argv.slice(1), {
      env: quisEnv(opts.home, extra),
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input ?? '');
    child.stdout.setEncoding('utf8');
    return {
      stdout: child.stdout,
      exited: new Promise((resolve) => child.on('close', resolve)),
      kill: (signal = 'SIGTERM') => child.kill(signal),
      pid: child.pid,
    };
  };

  const $ = {
    plugin: { name: 'quis', root: opts.root },
    state: (opts.state ?? hostState()).forPlugin('quis'),
    process: {
      spawn({ argv, input }) {
        log.push(['spawn', argv, input]);
        const child = (opts.spawnChild ?? defaultSpawn)(argv, input);
        children.push(child);
        const queue = [];
        let wake = null;
        let ended = false;
        let end;
        (async () => {
          try {
            for await (const text of child.stdout) {
              queue.push({ stream: 'stdout', text });
              wake?.();
            }
          } catch {
            // the child went away
          }
          // Claude Code tells how it ended: a code, or the signal that did it.
          const code = await child.exited;
          end =
            typeof code === 'number' ? { code, signal: null } : { code: null, signal: 'SIGKILL' };
          ended = true;
          wake?.();
        })();
        let killed = false;
        const kill = () => {
          if (!killed) {
            killed = true;
            child.kill();
          }
        };
        return {
          async *[Symbol.asyncIterator]() {
            try {
              for (;;) {
                if (queue.length) {
                  yield queue.shift();
                  continue;
                }
                if (ended) return end;
                await new Promise((resolve) => (wake = resolve));
                wake = null;
              }
            } finally {
              kill();
            }
          },
          return() {
            kill();
            return Promise.resolve({ done: true });
          },
        };
      },
    },
    clock: {
      after(ms, fn) {
        // Tests of timeouts run the mod's clock faster (`clockScale`).
        const timer = setTimeout(fn, ms * (opts.clockScale ?? 1));
        return { cancel: () => clearTimeout(timer) };
      },
    },
    env: {
      async set(name, value) {
        log.push(['env.set', name]);
        envSets[name] = value;
      },
    },
    session: {
      async id() {
        // Unbound: answered from the process (`processSessionId`; by default the same id).
        if (unbound() && opts.processSessionId !== undefined) return opts.processSessionId;
        const id = typeof opts.sessionId === 'function' ? opts.sessionId() : opts.sessionId;
        return id ?? 'session-under-test';
      },
      // As Claude Code 2.1.293 declares it: rows only, at most the newest 4,096 entries (`window`),
      // the main conversation unless an agent is named. `lag` hides the newest rows (a transcript
      // behind the hooks); `messagesFault` makes a read fail. Unbound: it fails, or (`unbound:
      // { messages: 'empty' }`) answers an empty list from the process.
      async messages(args) {
        if (unbound()) {
          log.push(['unbound', 'messages']);
          if (unboundMode.messages === 'empty') return [];
          throw new Error(UNBOUND);
        }
        const fault = opts.messagesFault?.(args);
        if (fault) throw new Error(fault);
        if (args?.as === 'api') return opts.apiTranscript ?? [];
        const all = args?.agentId ? (agentRows[args.agentId] ?? []) : mainRows;
        const shown = all.slice(-(opts.window ?? 4096));
        return opts.lag ? shown.slice(0, Math.max(0, shown.length - opts.lag)) : shown;
      },
    },
    agent: {
      async list() {
        if (unbound()) {
          log.push(['unbound', 'agents']);
          if (unboundMode.agents === 'empty') return [];
          throw new Error(UNBOUND);
        }
        // `unlisted`: subagents that finished (no longer listed, their rows still readable).
        return Object.keys(agentRows)
          .filter((id) => !unlisted.has(id))
          .map((id) => ({ id }));
      },
    },
    command: { register: async () => {} },
    ui: {
      // Unbound: dropped, silently ("no session bound; dropped" in Claude Code's debug log).
      status: (text) => (unbound() ? dropped.push(['status', text]) : statuses.push(text)),
      invalidate: (event) =>
        unbound() ? dropped.push(['invalidate', event]) : invalidated.push(event),
      log: () => {},
      ask: async (question) => {
        asked.push(question);
        if (opts.answer) return opts.answer;
        throw new Error('nobody to ask');
      },
    },
    http: {
      async fetch(url, init) {
        const body = init?.body ?? '';
        let op = '?';
        log.push(['fetch', body.length]);
        const fault = fetchFault({ url, init, body, op });
        if (fault !== undefined) throw new Error(fault);
        if (body.length > LIMIT) {
          throw new Error(
            `quis: $.http.fetch: ${url} refused: a request body of ${body.length} characters is over the ${LIMIT}-character limit`,
          );
        }
        // A new connection each time, so whatever listens at the path now answers. It is kept
        // open until the answer is read (keep-alive) and then closed: a server that closed it
        // straight after answering (`connection: close`, as `agent: false` asks) could cost a
        // large request an EPIPE before its answer was read, on Node 24 though not on Node 26.
        const agent = new http.Agent({ keepAlive: true });
        return await new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            req.destroy();
            agent.destroy();
            reject(
              new Error(
                `quis: $.http.fetch(${url}) over ${init.socketPath} aborted: no complete answer within ${opts.fetchTimeoutMs ?? 30000}ms`,
              ),
            );
          }, opts.fetchTimeoutMs ?? 30000);
          const req = http.request(
            {
              agent,
              socketPath: init.socketPath,
              path: new URL(url).pathname,
              method: init.method ?? 'GET',
              headers: { ...(init.headers ?? {}), 'content-length': Buffer.byteLength(body) },
            },
            (res) => {
              const chunks = [];
              let size = 0;
              res.on('data', (c) => {
                size += c.length;
                chunks.push(c);
              });
              res.on('end', () => {
                clearTimeout(timer);
                agent.destroy();
                if (size > LIMIT) {
                  reject(
                    new Error(
                      `quis: $.http.fetch: ${url} refused: body of ${size} bytes is over the ${LIMIT}-byte limit`,
                    ),
                  );
                  return;
                }
                resolve({
                  status: res.statusCode,
                  ok: res.statusCode >= 200 && res.statusCode < 300,
                  headers: res.headers,
                  text: Buffer.concat(chunks).toString('utf8'),
                });
              });
            },
          );
          req.on('error', (e) => {
            clearTimeout(timer);
            agent.destroy();
            reject(
              new Error(
                `quis: $.http.fetch(${url}) over ${init.socketPath} failed: ${e.code ?? 'ERR'}: ${e.message}`,
              ),
            );
          });
          req.end(body);
        });
      },
    },
  };

  /**
   * One request to the model (`turn.step`) through the mod's generator hooks: `e` as Claude Code
   * fires it (`agentId` for a subagent's), the model's answer streamed as `pieces`. A hook that throws
   * before calling `next` is skipped, as Claude Code skips it. Resolves with what came through.
   */
  async function step(e = {}, pieces = ['piece 1', 'piece 2']) {
    log.push(['turn.step', e.agentId ?? '']);
    return dispatching.run({ event: 'turn.step', unbound: false }, async () => {
      const chain = (hooks['turn.step'] ?? []).filter((entry) => matches(entry.matcher, e));
      const run = (index, arg) => {
        const entry = chain[index];
        if (!entry)
          return (async function* () {
            for (const piece of pieces) yield piece;
            return { usage: { input_tokens: 1, output_tokens: pieces.length } };
          })();
        return (async function* () {
          let called = false;
          try {
            return yield* entry.handler($, arg, (x) => {
              called = true;
              return run(index + 1, x);
            });
          } catch (error) {
            if (called) throw error;
            return yield* run(index + 1, arg);
          }
        })();
      };
      const through = [];
      const it = run(0, { turnId: 'turn-under-test', model: 'claude-under-test', ...e });
      for (;;) {
        const { value, done } = await it.next();
        if (done) return { pieces: through, result: value };
        through.push(value);
      }
    });
  }

  /** Fire `event` through the mod's hooks; `bottom` is Claude Code's own behaviour. */
  async function dispatch(event, e, bottom = (x) => x) {
    return dispatching.run({ event, unbound: isUnbound(event) }, () => through(event, e, bottom));
  }

  async function through(event, e, bottom) {
    const chain = (hooks[event] ?? []).filter((entry) => matches(entry.matcher, e));
    const run = async (index, arg) => {
      const entry = chain[index];
      if (!entry) return bottom(arg);
      let called = false;
      let settled;
      const next = async (x) => {
        called = true;
        settled = run(index + 1, x);
        return settled;
      };
      Object.defineProperty(next, 'called', { get: () => called });
      next.origin = opts.origin ?? { plugin: 'engine', tier: 'core' };
      try {
        return await entry.handler($, arg, next);
      } catch (error) {
        if (!entry.catch) {
          // Claude Code skips a hook that failed before calling next.
          return called ? settled : run(index + 1, arg);
        }
        const caught = async (x) => (called ? settled : run(index + 1, x));
        Object.defineProperty(caught, 'called', { get: () => called });
        caught.error = { kind: 'throw', message: String(error?.message ?? error) };
        caught.origin = next.origin;
        return entry.catch($, arg, caught);
      }
    };
    return run(0, e);
  }

  return {
    on,
    $,
    dispatch,
    step,
    /** The main conversation's rows, and each subagent's (by id). */
    rows: mainRows,
    agentRows,
    log,
    envSets,
    statuses,
    invalidated,
    dropped,
    unlisted,
    asked,
    children,
    /** When Claude Code records a tool call's row: 'before' its hook runs (default), 'after', 'never'. */
    callRow: opts.callRow ?? 'before',
    /** Whether `submit()` and `tool()` fire `turn.step` (false: a Claude Code that never does). */
    autoSteps: opts.steps !== false,
    /** Each conversation's reply row being streamed ('' the main one), as `tool()` grows it. */
    replies: new Map(),
    setFetchFault: (f) => {
      fetchFault = f;
    },
    killAll: () => children.forEach((c) => c.kill('SIGKILL')),
  };
}

let loads = 0;
let realmDir = null;

/**
 * A fresh copy of `root`'s hooks/register.js as Claude Code's hooks worker runs it: without the
 * globals the worker lacks (ABSENT_GLOBALS, declared undefined on its first line, so line numbers
 * hold), its own imports pointed at `root`'s files. Written to a private temporary folder, removed
 * at exit.
 */
async function importMod(root) {
  if (realmDir === null) {
    realmDir = fs.mkdtempSync(path.join(os.tmpdir(), 'am-mod-realm-'));
    const dir = realmDir;
    process.once('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
  }
  const hooks = path.join(root, 'hooks');
  const source = fs
    .readFileSync(path.join(hooks, 'register.js'), 'utf8')
    .replace(
      /from '(\.\/[^']+)'/g,
      (_, rel) => `from '${pathToFileURL(path.join(hooks, rel)).href}'`,
    );
  const prologue = `${ABSENT_GLOBALS.map((name) => `const ${name} = undefined;`).join(' ')} `;
  const file = path.join(realmDir, `register-${++loads}.js`);
  fs.writeFileSync(file, prologue + source);
  return import(pathToFileURL(file).href);
}

/** Load a fresh copy of the mod into a new runtime. */
export async function loadMod(root, runtimeOpts = {}) {
  const module = await importMod(root);
  const rt = makeRuntime({ root, ...runtimeOpts });
  module.register(rt.on, { mod: 'on', egress_guard: 'ask', ...(runtimeOpts.options ?? {}) });
  return rt;
}

// ---- driving the mod as Claude Code would ----------------------------------------------------------

/**
 * A session's start, as Claude Code 2.1.325 fires it: `classic.SessionStart` (`source`: startup,
 * resume, clear, compact or fork), then `session.start`, both with no session bound.
 */
export async function start(rt, source = 'startup') {
  await rt.dispatch('classic.SessionStart', { source, session_id: 'session-under-test' }, (e) => e);
  return rt.dispatch(
    'session.start',
    { cwd: '/work', surface: 'terminal', isInteractive: true },
    (e) => ({
      cwd: e.cwd,
    }),
  );
}

/**
 * A `claude -p --resume`'s start, as Claude Code 2.1.356 fires it (load the mod with `bindsAt:
 * 'session.start'`): the context before anything is bound, the session's start, the context again.
 * Resolves with what each `prompt.context` handed on.
 */
export async function startPrint(rt, blocks, source = 'resume') {
  // Not one after the other: the session starts while the first context still waits for the sidecar.
  const first = context(rt, blocks);
  await start(rt, source);
  const again = context(rt, blocks);
  return [await first, await again];
}

/**
 * The first event with a session bound after a start: Claude Code's context for the first prompt,
 * here with no block, so nothing is judged (the mod begins its sidecar session there).
 */
export const bind = (rt) =>
  rt.dispatch('prompt.context', { blocks: [] }, (e) => ({ blocks: e.blocks }));

/** A prompt submitted, then the turn's first request to the model (`turn.step`). */
export async function submit(rt, text, origin = { kind: 'composer' }) {
  const out = await rt.dispatch('prompt.submit', { text, wait: false, origin }, (e) => ({
    sent: e.text,
    context: e.context,
  }));
  if (out?.drop === undefined && rt.autoSteps) await rt.step();
  return out;
}

/** A request to the model (`turn.step`) for the main conversation, or subagent `agentId`'s. */
export const step = (rt, agentId) => rt.step(agentId ? { agentId } : {});

/**
 * A tool call: what reached the tool, and what the model got. The call is the reply to a request
 * to the model (`turn.step`, fired first), unless it is `sibling: true`, a later block of the reply
 * the call before it was in.
 */
export async function tool(rt, call, result = { stdout: 'ok', stderr: '', interrupted: false }) {
  let ran;
  const id = call.tool_use_id ?? `toolu_${Math.random().toString(36).slice(2)}`;
  // Claude Code has recorded the reply's row holding the call before its hook runs (as seen live,
  // and the assumption the mod checks). Or (`callRow`) 'after' its hook is done, or 'never' (a
  // transcript behind). `say` is the text the model wrote before the call, in the reply's row.
  // A `sibling` call is a later tool use of the same reply: added to that row in place.
  const conversation = call.agentId ?? '';
  const rows = call.agentId ? (rt.agentRows[call.agentId] ??= []) : rt.rows;
  const { say, sibling, ...fields } = call;
  // The tool use's input is the model's too: the call's arguments as the model wrote them.
  const { tool: name, tool_use_id: _id, agentId: _agent, ...input } = fields;
  const use = { id, name, input };
  let reply = sibling === true ? rt.replies.get(conversation) : undefined;
  const fresh = reply === undefined;
  if (sibling !== true && rt.autoSteps) await step(rt, call.agentId);
  if (fresh) {
    reply = { role: 'assistant', text: '', toolResults: [], toolUses: [] };
    rt.replies.set(conversation, reply);
  }
  const record = () => {
    if (say) reply.text += reply.text === '' ? say : ` ${say}`;
    reply.toolUses.push(use);
    if (fresh || !rows.includes(reply)) rows.push(reply);
  };
  if (rt.callRow === 'before') record();
  const out = await rt.dispatch('tool.call', { tool_use_id: id, ...fields }, (e) => {
    ran = e;
    return typeof result === 'function' ? result(e) : { result, text: 'ok', ref: 1 };
  });
  if (rt.callRow === 'after') record();
  // The result as the model reads it, in a row of its own.
  if (rt.callRow !== 'never') {
    const content = out?.deny ?? JSON.stringify(out?.result ?? null);
    rows.push({
      role: 'user',
      text: '',
      toolResults: [{ tool_use_id: id, content }],
      toolUses: [],
    });
  }
  return { ran, out };
}

export const bash = (rt, command, result) => tool(rt, { tool: 'Bash', command }, result);

export const context = (rt, blocks) =>
  rt.dispatch('prompt.context', { blocks }, (e) => ({ blocks: e.blocks }));

export const attachment = (rt, text, type = 'file') =>
  rt.dispatch('prompt.attachment', { type, text, origin: { kind: 'engine' } }, (e) => ({
    text: e.text,
  }));

export const describe = (rt, toolName, description) =>
  rt.dispatch(
    'tool.describe',
    { tool: toolName, description, provider: { plugin: 'mcp:x', tier: 'user' } },
    (e) => ({ description: e.description }),
  );

/**
 * The MCP tool descriptions Claude Code 2.1.325 asks for at once, every turn (about 590 live: the
 * claude.ai connectors' tools), as `[tool, description]`: plain vendor text, 0.6–2.4 KB each.
 */
export function toolCatalog(n = 590) {
  const words =
    'list read write search query fetch create update delete the a of to with for from repository issue calendar event message channel user project'.split(
      ' ',
    );
  return Array.from({ length: n }, (_, i) => {
    let text = `Tool ${i}: `;
    for (let k = 0; text.length < 600 + (i % 7) * 300; k += 1)
      text += `${words[(i * 7 + k * 13) % words.length]} `;
    return [`mcp__srv${i % 15}__tool${i}`, text.trim()];
  });
}

/** Every tool of `catalog` described at once, as Claude Code does: what each event hands on. */
export async function describeAll(rt, catalog = toolCatalog()) {
  return Promise.all(
    catalog.map(async ([tool, text]) => {
      const out = await describe(rt, tool, text);
      return { tool, text, description: out.description };
    }),
  );
}

/** What a surface draws for an assistant message (the props the hook hands on). */
export const render = (rt, text, surface = 'terminal') =>
  rt.dispatch(
    'ui.render',
    {
      surface,
      component: 'AssistantMessage',
      requestId: 'msg',
      props: { text, isFirstOfReply: true },
    },
    (e) => e.props.text,
  );

export const selftest = (rt) =>
  rt.dispatch('command.run', { command: 'quis-selftest', args: '' }, () => ({
    text: '(not answered)',
  }));

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Resolve with `promise`, or with `'pending'` after `ms`. */
export const within = (promise, ms) => Promise.race([promise, sleep(ms).then(() => 'pending')]);
