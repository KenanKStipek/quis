// A pi session in a team (conformance/aam/team.json, `commands`): what quis answers holds in it, a change
// too, and what nobody answered isn't taken for freedom. A stand-in program answers, never a real quis.

import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';

import { Hybrid, resolveConfig } from '@archangelmichael/aam';
import { TEAM_PROTOCOL, loadEngine } from '@archangelmichael/aam/node';
import { MockHostedGate, MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { PiMessage } from '../src/index.js';
import { harness, user, type HarnessOptions } from './harness.js';

const { commands } = JSON.parse(
  readFileSync(new URL('../../../conformance/aam/team.json', import.meta.url), 'utf8'),
) as { commands: Record<string, any> };
const WORD = 'Plover CANARY Ridge';
/** In a team that has a word of its own, and leaves phone numbers to this person, who turned them off. */
const TEAM = { ...commands.engine, words: [{ value: WORD, category: 'CODENAME' }], say: [] };
const NUMBERS = commands.engine.say[0];

const scratch: string[] = [];
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
});
const tempDir = () => {
  const d = mkdtempSync(join(tmpdir(), 'aam-pi-team-'));
  chmodSync(d, 0o700);
  scratch.push(d);
  return d;
};

/** Where quis keeps that this computer is in a team. */
const joined = () => {
  const folder = tempDir();
  writeFileSync(join(folder, 'joined.json'), '{}');
  return folder;
};

/** A stand-in for quis. `now` changes what it answers; `body` how. */
function quis(answer: unknown, body = 'cat "$0.json"') {
  const path = join(tempDir(), 'quis');
  const now = (next: unknown, how = 'cat "$0.json"') => {
    writeFileSync(`${path}.next`, JSON.stringify(next));
    renameSync(`${path}.next`, `${path}.json`);
    writeFileSync(`${path}.body`, how);
  };
  now(answer, body);
  writeFileSync(
    path,
    `#!/bin/sh\n# speaks ${TEAM_PROTOCOL}\necho "$*" >> "$0.log"\n[ "$2" = told ] && { echo '{"v":1,"ok":true,"changed":true}'; exit 0; }\n. "$0.body"\n`,
    { mode: 0o700 },
  );
  const asked = () =>
    existsSync(`${path}.log`) ? readFileSync(`${path}.log`, 'utf8').trim().split('\n') : [];
  return { path, now, asked, gone: () => rmSync(path) };
}

interface Options extends HarnessOptions {
  every?: number;
  /** Where quis's folder for a team is, or would be; unset: there is one, of a computer in a team. */
  folder?: string;
  /** How long quis has for an answer: long, unless a test is about one that doesn't come. */
  timeoutMs?: number;
}
async function session(q: { path: string }, options: Options = {}) {
  const { every, folder = joined(), timeoutMs = 30_000, ...rest } = options;
  const team = { quis: q.path, everyMs: every, folder, timeoutMs };
  const h = await harness({ team, ...rest });
  await h.emit('session_start', { reason: 'startup' });
  /** What goes to the model for these texts. */
  const send = async (...texts: string[]) => {
    const out = await h.emit('context', { messages: texts.map((t) => user(t)) });
    return out.messages.map((m: PiMessage) => m.content) as string[];
  };
  const type = async (text: string) => (await h.emit('input', { text })).action as string;
  return { ...h, send, type };
}
const until = (check: () => void | Promise<void>) =>
  vi.waitFor(check, { timeout: 25_000, interval: 10 });

describe('a session in a team', () => {
  it('keeps the team’s words and its fail mode from the first prompt on', async () => {
    const engine = new MockObfuscatingEngine();
    const h = await session(quis(TEAM), { engine, failMode: 'open' });
    expect(await h.type(`about ${WORD}`)).toBe('continue');
    expect(await h.send(`about ${WORD}`)).toEqual(['about CODENAME_1']);
    expect(engine.requests.every((r) => r.signalsOff?.join() === 'sensitive.phone')).toBe(true);
    engine.failWith = new Error('broken');
    expect(await h.type('anything')).toBe('handled');
    const reply = await h.emit('message_end', {
      message: { role: 'assistant', content: [{ type: 'text', text: 'CODENAME_1 it is' }] },
    });
    expect(reply.message.content[0].text).toBe(`${WORD} it is`);
  });

  it('judges with the real engine by what the team asks', async () => {
    const h = await session(quis({ ...TEAM, signals_off: [] }), { engine: await loadEngine() });
    expect(await h.send(`${WORD}, 415-555-0123`)).toEqual(['CODENAME_1, PHONE_1']);
  });

  it('follows a change while it runs, and keeps its placeholders', async () => {
    const q = quis(TEAM);
    const h = await session(q, { every: 40 });
    expect(await h.send(`about ${WORD} and Osprey`)).toEqual(['about CODENAME_1 and Osprey']);
    q.now({ ...TEAM, words: [{ value: 'Osprey', category: 'CODENAME' }] });
    await until(async () =>
      expect(await h.send(`about ${WORD} and Osprey`)).toEqual(['about CODENAME_1 and CODENAME_2']),
    );
    // Taken out of the team: the person's own settings hold again.
    q.now(commands.engine_in_no_team);
    await until(async () => expect(await h.send('Osprey')).toEqual(['CODENAME_2']));
    await until(async () => {
      const kestrel = `Kestrel ${Math.random()}`;
      expect(await h.send(kestrel)).toEqual([kestrel]);
      expect((h.engine.requests.at(-1)?.customTerms ?? []).length).toBe(0);
    });
    await h.emit('session_shutdown', {});
    const n = q.asked().length;
    await new Promise((r) => setTimeout(r, 200));
    expect(q.asked().length).toBeLessThanOrEqual(n + 1);
  });

  it('asks at each session’s start and every five minutes, in one place for the whole process', async () => {
    const q = quis(TEAM);
    const h = await session(q);
    const child = await session(q, { role: 'subagent', session: { id: 'child' } });
    expect(await child.send(WORD)).toEqual(['CODENAME_1']);
    expect(q.asked()).toEqual(['team engine --protocol aam-team/1']);
    await h.emit('session_start', { reason: 'new' });
    expect(await h.send(WORD)).toEqual(['CODENAME_1']);
    await until(() => expect(q.asked()).toHaveLength(2));
    const { TEAM_EVERY_MS } = await import('../src/index.js');
    expect(TEAM_EVERY_MS).toBe(300_000);
  });
});

describe('a session in a team, further', () => {
  it('waits for the first answer before a system prompt too, where that is judged', async () => {
    const config = resolveConfig({ file: { judge_system: true } });
    const h = await harness({ team: { quis: quis(TEAM).path, folder: joined() }, config });
    const started = h.emit('session_start', { reason: 'startup' });
    expect(await h.emit('before_agent_start', { systemPrompt: `about ${WORD}` })).toEqual({
      systemPrompt: 'about CODENAME_1',
    });
    await started;
    const held = await session(quis(commands.engine_refused), { config });
    expect(await held.emit('before_agent_start', { systemPrompt: 'hello' })).toBeUndefined();
    expect(held.engine.requests).toEqual([]);
  });

  it('waits for no answer once it had one', async () => {
    const q = quis(TEAM);
    const h = await session(q);
    expect(await h.send(WORD)).toEqual(['CODENAME_1']);
    q.now(TEAM, 'exec sleep 30');
    void h.emit('session_start', { reason: 'new' });
    await until(() => expect(q.asked()).toHaveLength(2));
    const began = performance.now();
    expect(await h.type(WORD)).toBe('continue');
    expect(await h.send(WORD)).toEqual(['CODENAME_1']);
    expect(performance.now() - began).toBeLessThan(20_000);
  });

  it('counts by the team’s fail mode', async () => {
    const dir = join(tempDir(), 'activity');
    const gate = new MockHostedGate();
    gate.failWith = 'hosted.unreachable';
    const hybrid = new Hybrid({ gate });
    const h = await session(quis(TEAM), { hybrid, failMode: 'open', activity: { dir } });
    expect(await h.type('hello')).toBe('handled');
    await until(() => {
      const [live] = readdirSync(join(dir, 'live')).filter((f) => f.endsWith('.json'));
      expect(JSON.parse(readFileSync(join(dir, 'live', live), 'utf8'))).toMatchObject({
        state: 'failing',
        prompts: 'refused',
      });
    });
  });

  it('says of terms that aren’t synced what the team’s fail mode makes of it', async () => {
    const hybrid = new Hybrid({ gate: new MockHostedGate(), sync: true });
    const h = await session(quis(TEAM), { hybrid, failMode: 'open' });
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toContain('custom terms are not synced, so nothing is sent');
  });

  it('asks for no session that another copy protects', async () => {
    const q = quis(TEAM);
    const id = 'both';
    const own = await session(q, { every: 30, session: { id } });
    const child = await session(q, { role: 'subagent', session: { id } });
    await own.emit('context', { messages: [user('x')] }); // it stands aside from here on
    await child.emit('session_shutdown', {});
    await new Promise((r) => setTimeout(r, 100));
    const n = q.asked().length;
    await new Promise((r) => setTimeout(r, 200));
    expect(q.asked()).toHaveLength(n);
  });
});

describe('a quis that says no team, or can’t', () => {
  it('changes nothing', async () => {
    const old = quis(TEAM);
    writeFileSync(old.path, '#!/bin/sh\necho no >> "$0.log"\n', { mode: 0o700 });
    for (const q of [quis(commands.engine_in_no_team), old, { path: '/nowhere/quis' }]) {
      const h = await session(q, { engine: new MockObfuscatingEngine() });
      expect(await h.type(`about ${WORD}`)).toBe('continue');
      expect(await h.send(`about ${WORD}`)).toEqual([`about ${WORD}`]);
      expect(h.engine.requests.every((r) => r.signalsOff === undefined)).toBe(true);
      expect(h.notices).toEqual([]);
    }
    expect(old.asked()).toEqual([]);
  });

  it('is asked by no caller that didn’t want it', async () => {
    const h = await harness();
    await h.emit('session_start', {});
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.join()).not.toMatch(/team/i);
  });
});

describe('a quis that falls silent', () => {
  it.each([
    ['cut short', TEAM, 'head -c 60 "$0.json"'],
    ['another protocol', { ...TEAM, v: 2 }, undefined],
    ['exit 1', TEAM, 'cat "$0.json"; exit 1'],
    ['nothing in time', TEAM, 'exec sleep 30'],
    ['10 MB', TEAM, 'head -c 10485760 /dev/zero'],
  ])(
    '%s: the last rules stay, and first of all nothing is sent',
    async (_name, answer, body) => {
      const q = quis(TEAM);
      const timeoutMs = body === 'exec sleep 30' ? 4_000 : undefined;
      const h = await session(q, { every: 50, timeoutMs });
      expect(await h.send(WORD)).toEqual(['CODENAME_1']);
      q.now(answer, body);
      const n = q.asked().length;
      await until(() => expect(q.asked().length).toBeGreaterThan(n + 1));
      expect(await h.send(`${WORD} again`)).toEqual(['CODENAME_1 again']);
      await h.emit('session_shutdown', {});

      // The first answer of a process, where there is a folder for a team: nobody knows what holds.
      const first = quis(answer, body);
      const closed = await session(first, { timeoutMs });
      expect(await closed.type('hello')).toBe('handled');
      expect(closed.notices.at(-1)).toBe(
        'Archangel Michael blocked this prompt. It never reached the model.\nquis didn’t say whether this computer follows a team. Run quis team in a terminal, then try again.',
      );
      const out = await closed.emit('context', { messages: [user('hello')] });
      expect([JSON.stringify(out).includes('hello'), closed.aborts()]).toEqual([false, 1]);
      // It answers at last: nobody has to start pi again.
      first.now(TEAM);
      vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 60_000);
      expect(await closed.type(`hello ${WORD}`)).toBe('continue');
      expect(await closed.send(WORD)).toEqual(['CODENAME_1']);
      expect(JSON.stringify([closed.notices, h.notices])).not.toContain('CANARY');
    },
    180_000,
  );

  /** A quis that never answers, and what a session does then: the four cases. */
  const silent = (folder: string, failMode: 'open' | 'closed') =>
    session(quis('', 'exit 1'), { failMode, folder });
  it('refuses in a team under fail_mode: closed, and says so in /aam', async () => {
    const h = await silent(joined(), 'closed');
    expect(await h.type('hello')).toBe('handled');
    expect(h.statuses.at(-1)).toBe('🛡 ⚠ your team’s guardrails');
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toMatch(/^Team: quis didn’t say/m);
  });

  it('goes on in a team under fail_mode: open, as a check that nobody can make does', async () => {
    const h = await silent(joined(), 'open');
    expect(await h.type('hello')).toBe('continue');
    expect(await h.send('hello')).toEqual(['hello']);
  });

  it.each([
    ['closed', 'nothing there', () => join(tempDir(), 'team')],
    ['open', 'nothing there', () => join(tempDir(), 'team')],
    ['closed', 'taken out, and not told yet', () => tempDir()],
  ] as const)('stops nobody who is in no team (%s, %s)', async (mode, _, folder) => {
    const h = await silent(folder(), mode);
    expect(await h.type('hello')).toBe('continue');
    expect(await h.send('hello')).toEqual(['hello']);
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices).toEqual([expect.stringMatching(/^Team: none$/m)]);
  });

  it('costs nobody in no team any time, though it hangs', async () => {
    const q = quis(TEAM, 'exec sleep 30');
    const folder = join(tempDir(), 'team');
    const began = performance.now();
    const h = await session(q, { folder });
    await until(() => expect(q.asked()).toHaveLength(1));
    for (let i = 0; i < 20; i++) {
      expect(await h.type(`hello ${i}`)).toBe('continue');
      await h.emit('before_agent_start', { systemPrompt: 'be kind' });
      expect(await h.send(`hello ${i}`)).toEqual([`hello ${i}`]);
    }
    // It has 30 s to answer here, and 5 outside these tests.
    expect(performance.now() - began).toBeLessThan(20_000);
    await until(() => expect(q.asked()).toHaveLength(1));
  });

  it('is gone: the rules stay as long as this pi runs', async () => {
    const q = quis(TEAM);
    const h = await session(q, { every: 30 });
    expect(await h.send(WORD)).toEqual(['CODENAME_1']);
    q.gone();
    await new Promise((r) => setTimeout(r, 200));
    await h.emit('session_start', { reason: 'new' });
    expect(await h.send(WORD)).toEqual(['CODENAME_1']);
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toMatch(/^Team: .*the last ones stay/m);
  });
});

describe('prompts: refused', () => {
  const reason = commands.engine_refused.reason as string;
  it('refuses every send with quis’s sentence, until quis has the copy back', async () => {
    const q = quis(commands.engine_refused);
    const compact = vi.fn();
    const h = await session(q, {
      every: 40,
      failMode: 'open',
      summarizers: { compact, generateBranchSummary: compact },
    });
    expect(await h.type('hello')).toBe('handled');
    expect(h.notices).toEqual([
      `Archangel Michael blocked this prompt. It never reached the model.\n${reason}`,
    ]);
    const context = await h.emit('context', { messages: [user('hello')] });
    expect(JSON.stringify(context)).not.toContain('hello');
    const system = await h.emit('context_with_system', {
      messages: [{ role: 'system', content: 'hello' }],
    });
    expect(JSON.stringify(system)).not.toContain('hello');
    expect(h.aborts()).toBe(2);
    const preparation = {
      messagesToSummarize: [user('hello')],
      turnPrefixMessages: [],
      firstKeptEntryId: 'x',
      tokensBefore: 1,
    };
    expect(await h.emit('session_before_compact', { preparation })).toEqual({ cancel: true });
    expect(h.notices.at(-1)).toBe(
      `Archangel Michael cancelled the compaction. Nothing was sent.\n${reason}`,
    );
    const tree = {
      userWantsSummary: true,
      entriesToSummarize: [{ type: 'message', message: user('hello') }],
    };
    expect(
      await h.emit('session_before_tree', {
        preparation: tree,
        signal: new AbortController().signal,
      }),
    ).toEqual({ cancel: true });
    expect(compact).not.toHaveBeenCalled();
    expect(h.engine.requests).toEqual([]);
    expect(h.statuses.at(-1)).toBe('🛡 ⚠ your team’s guardrails');
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toContain(reason);

    q.now(TEAM);
    // Without a send.
    await until(() => expect(h.statuses.at(-1)).not.toContain('⚠'));
    expect(await h.type('hello')).toBe('continue');
    expect(await h.send(WORD)).toEqual(['CODENAME_1']);
  });

  it('asks again when a send is held back: the person did what it says, and doesn’t wait for the next look', async () => {
    const q = quis(commands.engine_refused);
    // As outside these tests: the next look comes in five minutes.
    const h = await session(q);
    expect(await h.type('hello')).toBe('handled');
    q.now(TEAM);
    // Not for each of many sends: once in three seconds.
    for (let i = 0; i < 3; i++) expect(await h.type(`hello ${i}`)).toBe('handled');
    expect(q.asked()).toHaveLength(1);
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 4_000);
    expect(await h.type('hello')).toBe('continue');
    expect(await h.send(WORD)).toEqual(['CODENAME_1']);
    expect(q.asked()).toHaveLength(2);
  });

  it('starts no subagent that nothing could protect', async () => {
    const h = await harness({
      team: { quis: quis(commands.engine_refused).path, folder: joined() },
      role: 'subagent',
      session: { id: 'child' },
    });
    await expect(h.emit('session_start', {})).rejects.toThrow(
      `Archangel Michael refused to start this subagent. ${reason}`,
    );
    const unknown = await harness({
      team: { quis: quis(TEAM, 'exit 1').path, folder: joined() },
      role: 'subagent',
      session: { id: 'child-2' },
    });
    await expect(unknown.emit('session_start', {})).rejects.toThrow(/quis didn’t say/);
  });

  it('is counted as a time when nothing could be checked', async () => {
    const dir = join(tempDir(), 'activity');
    const q = quis(commands.engine_refused);
    const h = await session(q, { every: 40, activity: { dir } });
    const lines = () =>
      readdirSync(dir, { recursive: true, withFileTypes: true })
        .filter((e) => e.isFile() && e.name.endsWith('.jsonl'))
        .flatMap((e) => readFileSync(join(e.parentPath, e.name), 'utf8').trim().split('\n'))
        .map((l) => JSON.parse(l))
        .map((e) => `${e.what} ${e.why ?? ''}`.trim());
    await h.type('hello');
    await h.type('hello');
    q.now(TEAM);
    await until(async () => expect(await h.type('hello')).toBe('continue'));
    await h.emit('session_shutdown', {});
    await until(() =>
      expect(lines().filter((l, i, all) => !l.startsWith('judged') && l !== all[i - 1])).toEqual([
        'failing team',
        'blocked not_judged',
        'recovered team',
      ]),
    );
  }, 120_000);
});

describe('what a person is told', () => {
  const told = (q: { asked: () => string[] }) => q.asked().filter((a) => a.includes('told'));
  it('once, at a session’s start, and quis hears that it was read', async () => {
    const changed = commands.status.say[0];
    const q = quis({ ...TEAM, say: [NUMBERS, changed] });
    const h = await session(q, { mode: 'tui' });
    await until(() => expect(told(q)).toHaveLength(2));
    expect(h.notices).toEqual([NUMBERS.text, changed.text]);
    expect(told(q).sort()).toEqual([`team told ${changed.id}`, 'team told numbers']);
    await h.emit('session_start', { reason: 'new' });
    await until(() => expect(q.asked().filter((a) => a.includes('engine'))).toHaveLength(2));
    await new Promise((r) => setTimeout(r, 100));
    expect([h.notices.length, told(q).length]).toEqual([2, 2]);
  });

  it('nobody, where nobody reads: a print, a program, a subagent', async () => {
    const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    for (const options of [
      { mode: 'print' },
      { mode: 'json' },
      { mode: 'rpc' },
      { mode: 'tui', role: 'subagent', session: { id: 's' } },
    ] as const) {
      const q = quis({ ...TEAM, say: [NUMBERS] });
      const h = await session(q, options);
      expect(await h.send(WORD)).toEqual(['CODENAME_1']);
      await new Promise((r) => setTimeout(r, 50));
      expect([h.notices, told(q)], JSON.stringify(options)).toEqual([[], []]);
    }
    expect(stderr).not.toHaveBeenCalled();
  });
});

describe('the team’s words', () => {
  it('are in nothing that a session shows, logs or writes', async () => {
    const dir = tempDir();
    const activity = join(dir, 'activity');
    const memory = join(dir, 'judgments');
    const file = join(dir, 'session.jsonl');
    writeFileSync(file, '{"type":"session","id":"s1"}\n');
    const logged: string[] = [];
    for (const c of ['log', 'info', 'warn', 'error', 'debug'] as const)
      vi.spyOn(console, c).mockImplementation((...a) => void logged.push(inspect(a, { depth: 9 })));
    vi.spyOn(process.stderr, 'write').mockImplementation((c) => (logged.push(String(c)), true));
    vi.spyOn(process, 'emitWarning').mockImplementation((w) => void logged.push(String(w)));
    const q = quis({ ...TEAM, say: [NUMBERS] });
    const engine = await loadEngine();
    const h = await session(q, {
      engine,
      every: 40,
      activity: { dir: activity },
      memory: { dir: memory, quis: null, engineBuild: 'test' },
      session: { id: 's1', file },
    });
    expect(await h.type(`tell me about ${WORD}`)).toBe('continue');
    expect(await h.send(`tell me about ${WORD}`)).toEqual(['tell me about CODENAME_1']);
    await h.commands.get('aam')!('', h.ctx);
    q.now({ ...TEAM, words: [{ value: `${WORD} West`, category: 'CODENAME' }, { value: 'bad' }] });
    await new Promise((r) => setTimeout(r, 200));
    vi.spyOn(engine, 'judge').mockRejectedValue(new Error(`failed on ${WORD}`));
    await h.type(`more about ${WORD}`);
    await h.emit('session_shutdown', {});
    const kept = Symbol.for('archangel-michael.aam-pi.team.v1');
    const globals = inspect((globalThis as Record<symbol, unknown>)[kept], {
      depth: 9,
      showHidden: true,
    });
    expect(globals).toContain('Team');
    const written = readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter((e) => e.isFile())
      .map((e) => readFileSync(join(e.parentPath, e.name), 'latin1'));
    expect(written.length).toBeGreaterThan(2);
    for (const surface of [
      ...logged,
      ...h.notices,
      ...h.statuses,
      ...written,
      globals,
      JSON.stringify(q.asked()),
    ])
      expect(surface ?? '').not.toContain('CANARY');
    expect(h.notices.at(-1)).toContain('engine.error');
  });
});

describe('/aam', () => {
  it('says whether a team is followed, in one line', async () => {
    const line = async (q: { path: string }, config = resolveConfig()) => {
      const h = await session(q, { config });
      await h.send('x');
      await h.commands.get('aam')!('', h.ctx);
      return h.notices
        .at(-1)!
        .split('\n')
        .filter((l) => l.startsWith('Team'));
    };
    expect(await line(quis(TEAM))).toEqual([
      'Team: this session keeps your team’s guardrails (quis team shows them)',
    ]);
    expect(await line(quis(commands.engine_in_no_team))).toEqual(['Team: none']);
    expect(await line({ path: '/nowhere/quis' })).toEqual([
      'Team: none; there is no quis here that knows teams',
    ]);
  });
});
