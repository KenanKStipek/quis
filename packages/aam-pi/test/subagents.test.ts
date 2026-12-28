// Subagents started from a protected pi session are protected too.
//
// pi-subagents (0.90.0) starts its children without the parent's extensions; its host API,
// `registerRequiredChildExtensions` (`pi-subagents/required-child-extensions`), names extension
// files every child of a session must load. aam-pi registers its subagent entry (`subagent.ts`, the
// same extension in its subagent role) for its session at every session start, for every runner
// (`requireForAllRunners`), and disposes it when the session ends. A registration that fails blocks
// pi-subagents' launch tools; a child that can't be protected refuses to start (pi-subagents then
// refuses the launch). Placeholders never cross the boundary: a child's are literals to the parent.
//
// The last block runs pi-subagents' real registration API, copied from the installed package into a
// scratch directory (skipped when pi-subagents isn't installed). No model is called; no quis runs.

import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { KEYCHAIN_ENV, loadEngine } from '@archangelmichael/aam/node';
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SUBAGENT_EXTENSION,
  SUBAGENT_EXTENSION_ID,
  createAamExtension,
  type PiAPI,
  type PiMessage,
  type RequiredChildExtensionsInput,
} from '../src/index.js';
import { MIN_PI_SUBAGENTS, atLeast } from '../src/subagents.js';
import { harness, user } from './harness.js';

const KEY = 'sk-test-CANARY-5ab001';

const scratch: string[] = [];
function tempDir(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'am-pisub-')));
  scratch.push(d);
  return d;
}
const exported = process.env[KEYCHAIN_ENV];
beforeEach(() => {
  process.env[KEYCHAIN_ENV] = '0'; // never the Keychain, whatever runs
});
afterEach(() => {
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
  if (exported === undefined) delete process.env[KEYCHAIN_ENV];
  else process.env[KEYCHAIN_ENV] = exported;
});

/** A stand-in for pi-subagents' registration: records every input and disposal. */
function fakeRegistry(opts: { fail?: string } = {}) {
  const calls: RequiredChildExtensionsInput[] = [];
  const disposed: number[] = [];
  const register = (input: RequiredChildExtensionsInput) => {
    if (opts.fail !== undefined) throw new Error(opts.fail);
    calls.push(input);
    const i = calls.length - 1;
    return { dispose: () => void disposed.push(i) };
  };
  return {
    calls,
    disposed,
    locate: async () => ({ kind: 'found' as const, register }),
  };
}

const start = (h: { emit: (e: string, p: unknown) => Promise<unknown> }, reason = 'startup') =>
  h.emit('session_start', { type: 'session_start', reason });
const toolCall = (h: { emit: (e: string, p: unknown) => Promise<unknown> }, toolName: string) =>
  h.emit('tool_call', {
    type: 'tool_call',
    toolCallId: 'c1',
    toolName,
    input: { agent: 'worker', task: 'go' },
  }) as Promise<{ block?: boolean; reason?: string } | undefined>;

describe('registration: every child of a protected session loads aam-pi', () => {
  it('registers the subagent entry for the session, for every runner', async () => {
    const reg = fakeRegistry();
    const h = await harness({ session: { id: 'parent-1' }, subagents: { locate: reg.locate } });
    await start(h);
    expect(reg.calls).toEqual([
      {
        sessionId: 'parent-1',
        extensions: [{ id: SUBAGENT_EXTENSION_ID, path: SUBAGENT_EXTENSION }],
        requireForAllRunners: true,
      },
    ]);
    // The entry is this package's own file, next to the extension: src/subagent.ts here,
    // dist/subagent.js when built.
    expect(basename(SUBAGENT_EXTENSION)).toBe('subagent.ts');
    expect(existsSync(SUBAGENT_EXTENSION)).toBe(true);
    expect(SUBAGENT_EXTENSION_ID).toMatch(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/);
    // A launch through the subagent tool goes ahead.
    expect(await toolCall(h, 'subagent')).toBeUndefined();
  });

  it('a new session (resume, fork, /new, reload) registers anew and drops the old one; shutdown drops it', async () => {
    const reg = fakeRegistry();
    const h = await harness({ session: { id: 's1' }, subagents: { locate: reg.locate } });
    await start(h);
    h.ctx.sessionManager!.getSessionId = () => 's2';
    await start(h, 'fork');
    expect(reg.calls.map((c) => c.sessionId)).toEqual(['s1', 's2']);
    expect(reg.disposed).toEqual([0]);
    await h.emit('session_shutdown', { type: 'session_shutdown' });
    expect(reg.disposed).toEqual([0, 1]);
  });

  it('a launch under another session id than the one registered registers for that one, and drops the old', async () => {
    // pi changing the session id without a session_start: the old registration must not wave the
    // launch through, since pi-subagents looks the launch's own session id up.
    const reg = fakeRegistry();
    const h = await harness({ session: { id: 's1' }, subagents: { locate: reg.locate } });
    await start(h);
    h.ctx.sessionManager!.getSessionId = () => 's2';
    expect(await toolCall(h, 'subagent')).toBeUndefined();
    expect(reg.calls.map((c) => c.sessionId)).toEqual(['s1', 's2']);
    expect(reg.disposed).toEqual([0]);
  });

  it('a caller-built extension names its own child entry', async () => {
    const reg = fakeRegistry();
    const h = await harness({
      session: { id: 'p' },
      subagents: { locate: reg.locate, extension: '/opt/my-aam/child.mjs' },
    });
    await start(h);
    expect(reg.calls[0].extensions).toEqual([
      { id: SUBAGENT_EXTENSION_ID, path: '/opt/my-aam/child.mjs' },
    ]);
  });

  it('protection follows the session, not the folder: a child in an excluded folder is launched protected', async () => {
    // A person's own pi may leave aam-pi out in some folders; a protected session that delegates into
    // one keeps protecting its child (the registration has no folder in it).
    const reg = fakeRegistry();
    const h = await harness({ session: { id: 'p' }, subagents: { locate: reg.locate } });
    await start(h);
    const r = await h.emit('tool_call', {
      type: 'tool_call',
      toolCallId: 'c1',
      toolName: 'subagent',
      input: { agent: 'worker', task: 'go', cwd: '/srv/work/excluded/x' },
    });
    expect(r).toBeUndefined();
    expect(Object.keys(reg.calls[0]).sort()).toEqual([
      'extensions',
      'requireForAllRunners',
      'sessionId',
    ]);
  });

  it('/aam says the subagents are protected', async () => {
    const reg = fakeRegistry();
    const h = await harness({ session: { id: 'p' }, subagents: { locate: reg.locate } });
    await start(h);
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toContain(
      'Subagents: protected (pi-subagents loads Archangel Michael in every child of this session',
    );
  });
});

describe('fail closed: a session whose children would run unprotected launches none', () => {
  it('a registration that throws: a notice, and pi-subagents’ launch tools are blocked; other tools run', async () => {
    const reg = fakeRegistry({
      fail: "Required child extensions are already registered for session 'p'",
    });
    const h = await harness({ session: { id: 'p' }, subagents: { locate: reg.locate } });
    await start(h);
    expect(h.notices.at(-1)).toContain('Archangel Michael can’t protect this session’s subagents');
    expect(h.notices.at(-1)).toContain('already registered');
    // pi-subagents 0.90.0's commands that start a child with no tool call (`/subagents-refine`
    // launches a proposal child through the same slash path as `/run`); it has no /chain or /parallel.
    expect(h.notices.at(-1)).toContain('/run, /prompt-workflow, /subagents-refine');
    expect(h.notices.at(-1)).not.toMatch(/\/chain|\/parallel/);
    for (const tool of ['subagent', 'subagent_launch']) {
      const r = await toolCall(h, tool);
      expect(r?.block, tool).toBe(true);
      expect(r?.reason).toContain('Archangel Michael blocked this subagent launch');
      expect(r?.reason).toContain('already registered');
    }
    expect(await toolCall(h, 'bash')).toBeUndefined();
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toContain('Subagents: not protected');
    expect(h.notices.at(-1)).toContain('/run, /prompt-workflow, /subagents-refine');
  });

  describe('every tool of pi-subagents but those known to start nothing', () => {
    /** Tools of these names, from pi-subagents, from another package, and pi's own. */
    function world(theirs: string[], others: string[] = []) {
      const dir = tempDir();
      const from = (pkg: string) => {
        mkdirSync(join(dir, pkg, 'src', 'extension'), { recursive: true });
        writeFileSync(join(dir, pkg, 'package.json'), JSON.stringify({ name: pkg }));
        const path = join(dir, pkg, 'src', 'extension', 'index.js');
        writeFileSync(path, '');
        return (name: string) => ({ name, sourceInfo: { source: `npm:${pkg}`, path } });
      };
      return [
        ...theirs.map(from('pi-subagents')),
        ...others.map(from('pi-other')),
        { name: 'bash', sourceInfo: { source: 'builtin', path: '<builtin:bash>' } },
      ];
    }
    /** The tools of pi-subagents 0.91.0 that start a child, wake one, open a pi, or ask a model. */
    const starts = [
      ...['subagent', 'subagent_launch', 'subagent_workflow', 'subagent_schedule'],
      ...['subagent_resume', 'subagent_steer', 'subagent_refine', 'subagent_project'],
      'subagent_watchdog',
    ];
    const harmless = [
      ...['subagent_agents', 'subagent_status', 'subagent_wait', 'subagent_stop', 'subagent_reply'],
      ...['subagent_dismiss', 'subagent_worktree', 'subagent_lane', 'subagent_mission'],
      ...['subagent_inspector', 'subagent_child_command', 'subagent_spawn_budget'],
      ...['subagent_agent_edit', 'contact_supervisor'],
    ];
    const unprotected = (tools: unknown[] | undefined) =>
      harness({
        session: { id: 'p' },
        ...(tools ? { tools } : {}),
        subagents: { locate: fakeRegistry({ fail: 'no' }).locate },
      });

    it('is blocked while the children can’t be protected, one that nobody knows yet too', async () => {
      const unknown = ['subagent_new_in_0_92', 'delegate'];
      const h = await unprotected(world([...starts, ...harmless, ...unknown], ['subagent_other']));
      await start(h);
      for (const tool of [...starts, ...unknown])
        expect((await toolCall(h, tool))?.reason, tool).toContain('blocked this subagent launch');
      for (const tool of [...harmless, 'subagent_other', 'bash'])
        expect(await toolCall(h, tool), tool).toBeUndefined();
    });

    it('goes ahead once they are', async () => {
      const h = await harness({
        session: { id: 'p' },
        tools: world(starts),
        subagents: { locate: fakeRegistry().locate },
      });
      await start(h);
      for (const tool of starts) expect(await toolCall(h, tool), tool).toBeUndefined();
    });

    it('is told by its name where pi doesn’t say whose a tool is', async () => {
      const h = await unprotected(undefined);
      await start(h);
      expect((await toolCall(h, 'subagent_workflow'))?.block).toBe(true);
      expect((await toolCall(h, 'subagent_new_in_0_92'))?.block).toBe(true);
      for (const tool of ['subagent_status', 'bash', 'my_subagent'])
        expect(await toolCall(h, tool), tool).toBeUndefined();
    });
  });

  it('pi-subagents unusable (found, no API): a notice and blocked launches', async () => {
    const h = await harness({
      session: { id: 'p' },
      subagents: {
        locate: async () => ({
          kind: 'unusable',
          why: 'pi-subagents 0.60.0 has no registration API',
        }),
      },
    });
    await start(h);
    expect(h.notices.at(-1)).toContain('pi-subagents 0.60.0 has no registration API');
    expect((await toolCall(h, 'subagent'))?.block).toBe(true);
  });

  it('pi-subagents absent: no notice; a launch tool appearing later is registered for first, else blocked', async () => {
    let found = false;
    const reg = fakeRegistry();
    const h = await harness({
      session: { id: 'p' },
      subagents: {
        locate: async () => (found ? reg.locate() : { kind: 'absent' }),
      },
    });
    await start(h);
    expect(h.notices).toEqual([]);
    const blocked = await toolCall(h, 'subagent');
    expect(blocked?.block).toBe(true);
    expect(blocked?.reason).toContain('pi-subagents');
    found = true; // e.g. a tool registered after the session started
    expect(await toolCall(h, 'subagent')).toBeUndefined();
    expect(reg.calls.map((c) => c.sessionId)).toEqual(['p']);
  });

  it('no session id: nothing can be registered, so launches are blocked', async () => {
    const reg = fakeRegistry();
    const h = await harness({ subagents: { locate: reg.locate } }); // no session manager
    await start(h);
    expect(reg.calls).toEqual([]);
    const r = await toolCall(h, 'subagent');
    expect(r?.block).toBe(true);
    expect(r?.reason).toContain('session id');
  });

  it('a caller-built extension that did not ask for subagent protection: a notice naming what stays open, and blocked launches', async () => {
    const h = await harness({ session: { id: 'p' }, subagents: undefined });
    await start(h);
    // The same notice as a failed registration: the commands, schedules and RPC launches stay open.
    expect(h.notices.at(-1)).toContain('Archangel Michael can’t protect this session’s subagents');
    expect(h.notices.at(-1)).toContain('createAamExtension’s subagents option');
    expect(h.notices.at(-1)).toContain('/run, /prompt-workflow, /subagents-refine');
    expect(h.notices.at(-1)).toContain('scheduled runs');
    const r = await toolCall(h, 'subagent');
    expect(r?.block).toBe(true);
    expect(r?.reason).toContain('subagents');
  });

  it('subagents: false registers nothing and blocks nothing (the caller protects children itself)', async () => {
    const h = await harness({ session: { id: 'p' }, subagents: false });
    await start(h);
    expect(await toolCall(h, 'subagent')).toBeUndefined();
  });
});

describe('the subagent role (what pi-subagents loads in each child)', () => {
  it('registers nothing and blocks nothing: nested children inherit the parent’s requirement', async () => {
    let located = 0;
    const h = await harness({
      session: { id: 'child-1' },
      role: 'subagent',
      subagents: {
        locate: async () => {
          located++;
          return { kind: 'absent' };
        },
      },
    });
    await start(h);
    expect(located).toBe(0);
    expect(await toolCall(h, 'subagent')).toBeUndefined();
    await h.commands.get('aam')!('', h.ctx);
    expect(h.notices.at(-1)).toContain(
      'Subagent: this session is a subagent of a protected pi session',
    );
  });

  it('a child that loads both entries (aam-pi installed as a package): one instance judges, in either start order; no false block', async () => {
    // A background child loads the required subagent entry and, as an installed package, the
    // ambient session-role extension too. The session-role copy stands aside for that session.
    for (const order of ['subagent first', 'session first'] as const) {
      const sid = `both-${order.split(' ')[0]}`;
      const child = await harness({ session: { id: sid }, role: 'subagent' });
      const ambient = await harness({
        session: { id: sid },
        subagents: { locate: async () => ({ kind: 'absent' as const }) },
      });
      const [first, second] = order === 'subagent first' ? [child, ambient] : [ambient, child];
      await start(first);
      await start(second);
      const typed = `use ${KEY} now`;
      expect(await ambient.emit('input', { text: typed, source: 'interactive' })).toEqual({
        action: 'continue',
      });
      const sent = (await child.emit('context', { messages: [user(typed)] }))
        .messages as PiMessage[];
      expect(sent[0].content).toBe('use SECRET_1 now');
      // pi hands the next handler what the first one returned; the copy standing aside changes nothing.
      expect(await ambient.emit('context', { messages: sent })).toBeUndefined();
      expect(ambient.engine.requests, order).toHaveLength(0);
      const reply: PiMessage = {
        role: 'assistant',
        content: [{ type: 'text', text: 'SECRET_1 used.' }],
      };
      expect(await ambient.emit('message_end', { message: reply })).toBeUndefined();
      // Its guard doesn't block the child's nested launch (the grandchild inherits the requirement).
      expect(await toolCall(ambient, 'subagent'), order).toBeUndefined();
      await ambient.commands.get('aam')!('', ambient.ctx);
      expect(ambient.notices.at(-1)).toContain('stands aside');
      await child.emit('session_shutdown', { type: 'session_shutdown' });
      await ambient.emit('session_shutdown', { type: 'session_shutdown' });
    }
    // Once the subagent entry's session ends, a session-role copy for that id judges again.
    const later = await harness({ session: { id: 'both-subagent' }, subagents: false });
    await start(later);
    await later.emit('context', { messages: [user(`use ${KEY} now`)] });
    expect(later.engine.requests.length).toBeGreaterThan(0);
  });

  it('judges like the parent: the task obfuscated, the reply restored before pi-subagents reads it', async () => {
    const h = await harness({
      session: { id: 'child-1' },
      role: 'subagent',
      engine: await loadEngine(),
    });
    await start(h);
    const sent = (await h.emit('context', { messages: [user(`rotate ${KEY} now`)] }))
      .messages as PiMessage[];
    expect(sent[0].content).toBe('rotate SECRET_1 now');
    const reply: PiMessage = {
      role: 'assistant',
      content: [{ type: 'text', text: 'Rotated SECRET_1; SECRET_9 is unknown.' }],
    };
    const restored = (await h.emit('message_end', { message: reply })).message as PiMessage;
    expect((restored.content as { text: string }[])[0].text).toBe(
      `Rotated ${KEY}; SECRET_9 is unknown.`,
    );
  });

  it('refuses to start when it can’t protect the child (an invalid configuration)', async () => {
    const dir = tempDir();
    const file = join(dir, 'config.yaml');
    writeFileSync(file, 'fail_mode: sideways\n');
    const saved = process.env.QUIS_CONFIG;
    process.env.QUIS_CONFIG = file;
    try {
      const handlers = new Map<string, (e: any, c: any) => unknown>();
      const pi: PiAPI = {
        on: (event, handler) => void handlers.set(event, handler),
        registerCommand: () => undefined,
      };
      await createAamExtension({ engine: new MockObfuscatingEngine(), role: 'subagent' })(pi);
      const ctx = { hasUI: false, ui: { notify: () => undefined, setStatus: () => undefined } };
      await expect(
        Promise.resolve(handlers.get('session_start')!({ reason: 'startup' }, ctx)),
      ).rejects.toThrow(/Archangel Michael refused to start this subagent.*fail_mode/s);
    } finally {
      if (saved === undefined) delete process.env.QUIS_CONFIG;
      else process.env.QUIS_CONFIG = saved;
    }
  });

  it('the parent role keeps blocking every send on an invalid configuration (it does not throw)', async () => {
    const dir = tempDir();
    const file = join(dir, 'config.yaml');
    writeFileSync(file, 'fail_mode: sideways\n');
    const saved = process.env.QUIS_CONFIG;
    process.env.QUIS_CONFIG = file;
    try {
      const handlers = new Map<string, (e: any, c: any) => unknown>();
      const notices: string[] = [];
      const pi: PiAPI = {
        on: (event, handler) => void handlers.set(event, handler),
        registerCommand: () => undefined,
      };
      await createAamExtension({ engine: new MockObfuscatingEngine(), subagents: false })(pi);
      const ctx = {
        hasUI: true,
        ui: { notify: (m: string) => void notices.push(m), setStatus: () => undefined },
      };
      await handlers.get('session_start')!({ reason: 'startup' }, ctx);
      expect(notices.at(-1)).toContain('config.invalid');
    } finally {
      if (saved === undefined) delete process.env.QUIS_CONFIG;
      else process.env.QUIS_CONFIG = saved;
    }
  });

  it('the subagent entry file is the default extension in its subagent role', () => {
    const source = readFileSync(SUBAGENT_EXTENSION, 'utf8');
    expect(source).toContain("createAamExtension({ role: 'subagent' })");
  });
});

describe('placeholders across the boundary: a child’s are literals to the parent', () => {
  const toolResult = (text: string): PiMessage => ({
    role: 'toolResult',
    toolCallId: 'c1',
    toolName: 'subagent',
    content: [{ type: 'text', text }],
    isError: false,
    timestamp: 1,
  });
  const textOf = (m: PiMessage) => (m.content as { text: string }[])[0].text;

  it('the subagent tool call is restored before it runs: the child is told the value and judges it itself', async () => {
    const h = await harness({ session: { id: 'p' }, subagents: false, engine: await loadEngine() });
    await start(h);
    const sent = (await h.emit('context', { messages: [user(`deploy with ${KEY}`)] }))
      .messages as PiMessage[];
    expect(sent[0].content).toBe('deploy with SECRET_1');
    const reply: PiMessage = {
      role: 'assistant',
      content: [
        {
          type: 'toolCall',
          id: 'c1',
          name: 'subagent',
          arguments: { agent: 'worker', task: 'deploy with SECRET_1' },
        },
      ],
    };
    const restored = (await h.emit('message_end', { message: reply })).message as PiMessage;
    expect((restored.content as unknown as { arguments: unknown }[])[0].arguments).toEqual({
      agent: 'worker',
      task: `deploy with ${KEY}`,
    });
  });

  it('a child’s placeholders in its answer are reserved: the parent numbers past them and restores none', async () => {
    const h = await harness({ session: { id: 'p' }, subagents: false, engine: await loadEngine() });
    await start(h);
    const transcript: PiMessage[] = [
      user(`deploy with ${KEY}`),
      {
        role: 'assistant',
        content: [
          {
            type: 'toolCall',
            id: 'c1',
            name: 'subagent',
            arguments: { agent: 'worker', task: `deploy with ${KEY}` },
          },
        ],
      },
      // A partial (or tainted) answer still holds the child's own names.
      toolResult('Child: deployed with SECRET_1; the backup key is SECRET_2.'),
    ];
    const sent = (await h.emit('context', { messages: transcript })).messages as PiMessage[];
    expect(sent[0].content).toBe('deploy with SECRET_3');
    expect(
      (sent[1].content as unknown as { arguments: { task: string } }[])[0].arguments.task,
    ).toBe('deploy with SECRET_3');
    expect(textOf(sent[2])).toBe('Child: deployed with SECRET_1; the backup key is SECRET_2.');
    expect(JSON.stringify(sent)).not.toContain(KEY);
    const reply: PiMessage = {
      role: 'assistant',
      content: [{ type: 'text', text: 'The child used SECRET_1 and SECRET_2; yours is SECRET_3.' }],
    };
    const restored = (await h.emit('message_end', { message: reply })).message as PiMessage;
    expect(textOf(restored)).toBe(`The child used SECRET_1 and SECRET_2; yours is ${KEY}.`);
  });

  it('a schedule keeps its placeholders: pi-subagents would write the task into the project folder', async () => {
    const h = await harness({ session: { id: 'p' }, subagents: false, engine: await loadEngine() });
    await start(h);
    await h.emit('context', { messages: [user(`every night, deploy with ${KEY}`)] });
    const script =
      '```js workflow\nreturn runs.run("d", { agent: "worker", task: "deploy with SECRET_1" });\n```';
    const reply: PiMessage = {
      role: 'assistant',
      content: [
        { type: 'text', text: `Scheduling it:\n${script}` },
        {
          type: 'toolCall',
          id: 'c1',
          name: 'subagent',
          arguments: {
            action: 'schedule.create',
            workflow: true,
            options: { every: 'day', at: '02:00' },
          },
        },
      ],
    };
    // Nothing in the reply is restored: its script and arguments are what the schedule stores.
    expect(await h.emit('message_end', { message: reply })).toBeUndefined();
    expect(h.notices.at(-1)).toContain('kept the placeholders in this schedule');
    // Other subagent actions are restored as before.
    await h.emit('context', { messages: [user(`deploy with ${KEY}`)] });
    const now: PiMessage = {
      role: 'assistant',
      content: [
        {
          type: 'toolCall',
          id: 'c2',
          name: 'subagent',
          arguments: { agent: 'worker', task: 'deploy with SECRET_1' },
        },
      ],
    };
    const restored = (await h.emit('message_end', { message: now })).message as PiMessage;
    expect(JSON.stringify(restored)).toContain(KEY);
  });

  it('a child’s restored answer holding the value is judged again by the parent, with the parent’s names', async () => {
    const h = await harness({ session: { id: 'p' }, subagents: false, engine: await loadEngine() });
    await start(h);
    const sent = (
      await h.emit('context', {
        messages: [user('ask the worker'), toolResult(`The key in .env is ${KEY}.`)],
      })
    ).messages as PiMessage[];
    expect(textOf(sent[1])).toBe('The key in .env is SECRET_1.');
  });
});

describe('judgment memory: each child keeps its own, and reads its parent’s', () => {
  function sessionFile(dir: string, id: string, parent?: string): string {
    const file = join(dir, `${id}.jsonl`);
    const header = {
      type: 'session',
      version: 3,
      id,
      timestamp: 't',
      cwd: '/',
      ...(parent ? { parentSession: parent } : {}),
    };
    writeFileSync(file, `${JSON.stringify(header)}\n{"type":"message"}\n`);
    return file;
  }
  const piFiles = (dir: string) => readdirSync(dir).filter((n) => /^pi-[0-9a-f]{64}\.jm$/.test(n));

  it('a live parent and its child in one store: the child judges only what is new, each writes its own file', async () => {
    const store = tempDir();
    const files = tempDir();
    const parentFile = sessionFile(files, 'parent-s');
    const memory = { dir: store, quis: null, engineBuild: 'mock-engine' } as const;
    const parent = await harness({
      session: { id: 'parent-s', file: parentFile },
      memory,
      subagents: false,
    });
    await start(parent);
    await parent.emit('context', { messages: [user('please refactor the parser')] });
    // The parent's record is appended off the hot path; a child that loads before it is on disk
    // judges that text once more (no harm). Wait for it here, at most 20 s.
    const deadline = Date.now() + 20_000;
    for (;;) {
      await parent.commands.get('aam')!('', parent.ctx);
      if (/ 1 written/.test(parent.notices.at(-1)!) || Date.now() > deadline) break;
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(parent.notices.at(-1)).toMatch(/ 1 written/);
    // pi-subagents gives the child a session file whose header names the parent's.
    const childFile = sessionFile(files, 'child-s', parentFile);
    const child = await harness({
      session: { id: 'child-s', file: childFile, parentSession: parentFile },
      memory,
      role: 'subagent',
    });
    await start(child);
    // A fork child sees the parent's history; a fresh one only its task.
    await child.emit('context', {
      messages: [user('please refactor the parser'), user('and add a test')],
    });
    const judged = child.engine.requests.filter((r) => r.text !== '').map((r) => r.text);
    expect(judged).toEqual(['and add a test']);
    await child.emit('session_shutdown', { type: 'session_shutdown' });
    await parent.emit('context', { messages: [user('please refactor the parser'), user('more')] });
    await parent.emit('session_shutdown', { type: 'session_shutdown' });
    expect(piFiles(store)).toHaveLength(2);
    const bytes = piFiles(store).map((f) => readFileSync(join(store, f)));
    for (const text of ['refactor the parser', 'add a test', 'more'])
      expect(bytes.some((b) => b.includes(Buffer.from(text)))).toBe(false);
  });
});

// pi-subagents' own registration, copied from the installed package (read-only) into a scratch
// directory, as pi would have loaded it: its tool's source file inside the package.
const INSTALLED = join(
  process.env.PI_CODING_AGENT_DIR ?? join(homedir(), '.pi', 'agent'),
  'npm',
  'node_modules',
  'pi-subagents',
);
const installed = existsSync(join(INSTALLED, 'package.json'));
const REGISTRY = Symbol.for('pi-subagents.required-child-extensions.v1');

/** Copy the package's manifest and the registration API's bundle (with the chunks it imports). */
function copyPiSubagents(to: string): string {
  const root = join(to, 'node_modules', 'pi-subagents');
  mkdirSync(join(root, 'bundle'), { recursive: true });
  copyFileSync(join(INSTALLED, 'package.json'), join(root, 'package.json'));
  const pending = ['required-child-extensions.js'];
  const seen = new Set<string>();
  while (pending.length > 0) {
    const name = pending.pop()!;
    if (seen.has(name)) continue;
    seen.add(name);
    const source = readFileSync(join(INSTALLED, 'bundle', name), 'utf8');
    writeFileSync(join(root, 'bundle', name), source);
    for (const m of source.matchAll(/from\s+["']\.\/([^"']+)["']/g)) pending.push(m[1]);
  }
  writeFileSync(join(root, 'index.js'), 'export default function () {}\n');
  return root;
}

const registryMap = () =>
  (globalThis as Record<symbol, { bySession: Map<string, unknown> }>)[REGISTRY].bySession;

/** A host with billion-context 0.1.216's registration: its own entry at session start, first wins. */
function firstWinsHost(sid: string, path: string) {
  const g = globalThis as Record<symbol, { version: 1; bySession: Map<string, unknown> }>;
  const root = (g[REGISTRY] ??= { version: 1, bySession: new Map() });
  const snapshot = Object.freeze([Object.freeze({ id: 'bili', path })]);
  const registered = !root.bySession.has(sid);
  if (registered) root.bySession.set(sid, snapshot);
  return {
    registered,
    snapshot,
    dispose() {
      if (root.bySession.get(sid) === snapshot) root.bySession.delete(sid);
    },
  };
}

/** pi-subagents' internal functions from the copy's bundle chunk (what it does at launch). */
async function apiOf(root: string) {
  const chunk = readdirSync(join(root, 'bundle')).find((n) => n.startsWith('chunk-'))!;
  return (await import(pathToFileURL(join(root, 'bundle', chunk)).href)) as {
    resolveRequiredChildExtensions(id: string): unknown;
    snapshotRequiredChildExtensions(value: unknown, label?: string): unknown;
    assertRequiredChildExtensionsAdmitted(
      s: unknown[],
      l: { agent: string; runnerType?: string; machine?: string },
    ): void;
  };
}

describe.skipIf(!installed)(
  'pi-subagents’ real registration API (scratch copy of the installed one)',
  () => {
    // What aam-pi relies on, in whatever version is installed: the oldest it trusts or a newer one, the
    // API under its package export, what a registration returns, and the registry it composes with.
    it('the installed version is one aam-pi trusts, and its API has the shape aam-pi uses', async () => {
      const root = copyPiSubagents(tempDir());
      const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
      expect(atLeast(manifest.version, MIN_PI_SUBAGENTS), manifest.version).toBe(true);
      expect(manifest.exports).toHaveProperty(['./required-child-extensions']);
      const api = await import(
        pathToFileURL(join(root, 'bundle', 'required-child-extensions.js')).href
      );
      expect(api.registerRequiredChildExtensions).toBeTypeOf('function');
      const file = join(tempDir(), 'child-ext.mjs');
      writeFileSync(file, 'export default () => {};\n');
      const registration = api.registerRequiredChildExtensions({
        sessionId: 'shape-parent',
        extensions: [{ id: 'shape', path: file }],
        requireForAllRunners: true,
      });
      expect(registration.dispose).toBeTypeOf('function');
      const registry = (globalThis as Record<symbol, unknown>)[REGISTRY];
      expect(registry).toMatchObject({ version: 1, bySession: expect.any(Map) });
      expect(registryMap().get('shape-parent')).toEqual([
        { id: 'shape', path: realpathSync(file), requireForAllRunners: true },
      ]);
      registration.dispose();
      expect(registryMap().has('shape-parent')).toBe(false);
    });

    it('found through the subagent tool’s source; registered in the process-wide registry; refused for external runners; disposed', async () => {
      const root = copyPiSubagents(tempDir());
      const tools = [
        {
          name: 'subagent',
          sourceInfo: { path: join(root, 'index.js'), source: 'npm:pi-subagents' },
        },
      ];
      const h = await harness({ session: { id: 'real-parent' }, subagents: {}, tools });
      await start(h);
      expect(h.notices).toEqual([]);
      const registry = (globalThis as Record<symbol, { bySession: Map<string, unknown> }>)[
        REGISTRY
      ];
      const snapshot = registry.bySession.get('real-parent');
      expect(snapshot).toEqual([
        {
          id: SUBAGENT_EXTENSION_ID,
          path: realpathSync(SUBAGENT_EXTENSION),
          requireForAllRunners: true,
        },
      ]);
      expect(Object.isFrozen(snapshot)).toBe(true);
      // What pi-subagents does with it at launch.
      const chunk = readdirSync(join(root, 'bundle')).find((n) => n.startsWith('chunk-'))!;
      const api = (await import(pathToFileURL(join(root, 'bundle', chunk)).href)) as {
        resolveRequiredChildExtensions(id: string): unknown;
        assertRequiredChildExtensionsAdmitted(
          s: unknown[],
          l: { agent: string; runnerType?: string; machine?: string },
        ): void;
      };
      expect(api.resolveRequiredChildExtensions('real-parent')).toBe(snapshot);
      expect(() =>
        api.assertRequiredChildExtensionsAdmitted([snapshot], {
          agent: 'worker',
          runnerType: 'pi',
        }),
      ).not.toThrow();
      expect(() =>
        api.assertRequiredChildExtensionsAdmitted([snapshot], {
          agent: 'claude-code',
          runnerType: 'claude-code',
        }),
      ).toThrow(/cannot run on runner.type='claude-code'.*archangel-michael/);
      expect(() =>
        api.assertRequiredChildExtensionsAdmitted([snapshot], { agent: 'worker', machine: 'box' }),
      ).toThrow(/cannot run on machine 'box'/);

      await h.emit('session_shutdown', { type: 'session_shutdown' });
      expect(registry.bySession.has('real-parent')).toBe(false);
    });

    it('another host registered through the API first: aam-pi composes; that host’s entry stays as it registered it', async () => {
      const root = copyPiSubagents(tempDir());
      const { registerRequiredChildExtensions } = (await import(
        pathToFileURL(join(root, 'bundle', 'required-child-extensions.js')).href
      )) as {
        registerRequiredChildExtensions: (i: RequiredChildExtensionsInput) => { dispose(): void };
      };
      const otherFile = join(tempDir(), 'other-ext.mjs');
      writeFileSync(otherFile, 'export default () => {};\n');
      const other = registerRequiredChildExtensions({
        sessionId: 'taken-parent',
        extensions: [{ id: 'other-host', path: otherFile }],
      });
      const before = registryMap().get('taken-parent');
      const tools = [{ name: 'subagent', sourceInfo: { path: join(root, 'index.js') } }];
      const h = await harness({ session: { id: 'taken-parent' }, subagents: {}, tools });
      await start(h);
      expect(h.notices).toEqual([]);
      expect(registryMap().get('taken-parent')).toEqual([
        { id: 'other-host', path: realpathSync(otherFile) },
        {
          id: SUBAGENT_EXTENSION_ID,
          path: realpathSync(SUBAGENT_EXTENSION),
          requireForAllRunners: true,
        },
      ]);
      expect(await toolCall(h, 'subagent')).toBeUndefined();
      await h.emit('session_shutdown', { type: 'session_shutdown' });
      expect(registryMap().get('taken-parent')).toBe(before);
      other.dispose(); // pi-subagents' own disposal works again
      expect(registryMap().has('taken-parent')).toBe(false);
    });

    it('a first-wins host (billion-context’s logic) registered first: a child gets both entries; disposal in either order keeps the other entry intact', async () => {
      const root = copyPiSubagents(tempDir());
      const api = await apiOf(root);
      const tools = [{ name: 'subagent', sourceInfo: { path: join(root, 'index.js') } }];
      for (const order of ['aam-pi stops first', 'the other host stops first'] as const) {
        const sid = `bili-${order.split(' ')[0]}`;
        const otherFile = join(tempDir(), 'bili-child.mjs');
        writeFileSync(otherFile, 'export default () => {};\n');
        const other = firstWinsHost(sid, realpathSync(otherFile));
        expect(other.registered).toBe(true);
        const h = await harness({ session: { id: sid }, subagents: {}, tools });
        await start(h);
        expect(h.notices, order).toEqual([]);
        const snapshot = api.resolveRequiredChildExtensions(sid) as readonly object[];
        expect(snapshot).toEqual([
          { id: 'bili', path: realpathSync(otherFile) },
          {
            id: SUBAGENT_EXTENSION_ID,
            path: realpathSync(SUBAGENT_EXTENSION),
            requireForAllRunners: true,
          },
        ]);
        expect(snapshot[0]).toBe(other.snapshot[0]); // the other host's entry, verbatim
        expect(Object.isFrozen(snapshot) && snapshot.every((e) => Object.isFrozen(e))).toBe(true);
        // What a background child gets: the snapshot serialized into its launch, validated again.
        expect(
          api.snapshotRequiredChildExtensions(JSON.parse(JSON.stringify(snapshot)), 'retained'),
        ).toEqual(snapshot);
        expect(() =>
          api.assertRequiredChildExtensionsAdmitted([snapshot], { agent: 'w', runnerType: 'pi' }),
        ).not.toThrow();
        expect(() =>
          api.assertRequiredChildExtensionsAdmitted([snapshot], {
            agent: 'claude-code',
            runnerType: 'claude-code',
          }),
        ).toThrow(/archangel-michael/);
        expect(await toolCall(h, 'subagent')).toBeUndefined();
        if (order === 'aam-pi stops first') {
          await h.emit('session_shutdown', { type: 'session_shutdown' });
          expect(registryMap().get(sid)).toBe(other.snapshot);
          other.dispose();
          expect(registryMap().has(sid)).toBe(false);
        } else {
          other.dispose(); // finds aam-pi's composed snapshot, not its own: leaves it (no child loses aam-pi)
          expect(registryMap().get(sid)).toBe(snapshot);
          await h.emit('session_shutdown', { type: 'session_shutdown' });
          // The other host's entry is back exactly as it wrote it (its own later disposal or re-registration finds it).
          expect(registryMap().get(sid)).toBe(other.snapshot);
          other.dispose();
          expect(registryMap().has(sid)).toBe(false);
        }
      }
    });

    it('aam-pi registered first: a first-wins host yields (billion-context 0.1.216 does), a composing host keeps both', async () => {
      const root = copyPiSubagents(tempDir());
      const tools = [{ name: 'subagent', sourceInfo: { path: join(root, 'index.js') } }];
      const otherFile = join(tempDir(), 'bili-child.mjs');
      writeFileSync(otherFile, 'export default () => {};\n');
      // First-wins: it finds aam-pi's entry and yields; children load aam-pi only (documented).
      const h = await harness({ session: { id: 'aam-first' }, subagents: {}, tools });
      await start(h);
      expect(firstWinsHost('aam-first', realpathSync(otherFile)).registered).toBe(false);
      expect(registryMap().get('aam-first')).toEqual([
        {
          id: SUBAGENT_EXTENSION_ID,
          path: realpathSync(SUBAGENT_EXTENSION),
          requireForAllRunners: true,
        },
      ]);
      await h.emit('session_shutdown', { type: 'session_shutdown' });
      expect(registryMap().has('aam-first')).toBe(false);
      // A host that composes as aam-pi does gets both entries, and aam-pi's shutdown leaves its own.
      const h2 = await harness({ session: { id: 'aam-first-2' }, subagents: {}, tools });
      await start(h2);
      const mine = registryMap().get('aam-first-2') as readonly object[];
      const composed = Object.freeze([
        ...mine,
        Object.freeze({ id: 'bili', path: realpathSync(otherFile) }),
      ]);
      registryMap().set('aam-first-2', composed);
      await h2.emit('session_shutdown', { type: 'session_shutdown' });
      expect(registryMap().get('aam-first-2')).toBe(composed); // not aam-pi's to remove
      registryMap().delete('aam-first-2');
    });

    it('a registry pi-subagents doesn’t know (another version) is never composed: the registration fails and launches are blocked', async () => {
      const root = copyPiSubagents(tempDir());
      const tools = [{ name: 'subagent', sourceInfo: { path: join(root, 'index.js') } }];
      const g = globalThis as Record<symbol, unknown>;
      const saved = g[REGISTRY];
      g[REGISTRY] = { version: 2, bySession: new Map([['odd-parent', []]]) };
      try {
        const h = await harness({ session: { id: 'odd-parent' }, subagents: {}, tools });
        await start(h);
        expect(h.notices.at(-1)).toContain('Malformed or unsupported');
        expect((await toolCall(h, 'subagent'))?.block).toBe(true);
      } finally {
        g[REGISTRY] = saved;
      }
    });

    it('pi-subagents older than 0.82.0 is unusable (a child could start without aam-pi): launches blocked', async () => {
      const root = copyPiSubagents(tempDir());
      const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
      writeFileSync(join(root, 'package.json'), JSON.stringify({ ...manifest, version: '0.81.0' }));
      const tools = [{ name: 'subagent', sourceInfo: { path: join(root, 'index.js') } }];
      const h = await harness({ session: { id: 'old-parent' }, subagents: {}, tools });
      await start(h);
      expect(h.notices.at(-1)).toContain('pi-subagents 0.81.0 is older than 0.82.0');
      expect(registryMap().has('old-parent')).toBe(false);
      expect((await toolCall(h, 'subagent'))?.block).toBe(true);
    });

    it('a reloaded aam-pi (a second instance, same session, same process) takes the registration over', async () => {
      const root = copyPiSubagents(tempDir());
      const tools = [{ name: 'subagent', sourceInfo: { path: join(root, 'index.js') } }];
      const registry = () =>
        (globalThis as Record<symbol, { bySession: Map<string, unknown> }>)[REGISTRY].bySession;
      const first = await harness({ session: { id: 'reload-parent' }, subagents: {}, tools });
      await start(first);
      const second = await harness({ session: { id: 'reload-parent' }, subagents: {}, tools });
      await start(second, 'reload');
      expect(second.notices).toEqual([]);
      expect(await toolCall(second, 'subagent')).toBeUndefined();
      // The old instance ending late drops nothing of the new one's.
      await first.emit('session_shutdown', { type: 'session_shutdown' });
      expect(registry().has('reload-parent')).toBe(true);
      await second.emit('session_shutdown', { type: 'session_shutdown' });
      expect(registry().has('reload-parent')).toBe(false);
    });

    it('a subagent tool that is not pi-subagents’: nothing is registered, and its launches are blocked', async () => {
      const dir = tempDir();
      mkdirSync(join(dir, 'other'), { recursive: true });
      writeFileSync(
        join(dir, 'other', 'package.json'),
        JSON.stringify({ name: 'other-subagents' }),
      );
      writeFileSync(join(dir, 'other', 'index.js'), '');
      const tools = [{ name: 'subagent', sourceInfo: { path: join(dir, 'other', 'index.js') } }];
      const h = await harness({ session: { id: 'other-parent' }, subagents: {}, tools });
      await start(h);
      expect(h.notices.at(-1)).toContain('not pi-subagents');
      expect((await toolCall(h, 'subagent'))?.block).toBe(true);
    });

    it('found through its commands when the tool is not registered yet', async () => {
      const root = copyPiSubagents(tempDir());
      const piCommands = [
        { name: 'run', source: 'extension', sourceInfo: { path: join(root, 'index.js') } },
      ];
      const h = await harness({ session: { id: 'cmd-parent' }, subagents: {}, piCommands });
      await start(h);
      const registry = (globalThis as Record<symbol, { bySession: Map<string, unknown> }>)[
        REGISTRY
      ];
      expect(registry.bySession.has('cmd-parent')).toBe(true);
      await h.emit('session_shutdown', { type: 'session_shutdown' });
      expect(registry.bySession.has('cmd-parent')).toBe(false);
      expect(dirname(root)).toContain('node_modules');
    });
  },
);
