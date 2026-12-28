// What a team asks of this computer, from the local quis (team-node.ts): `commands` of
// conformance/aam/team.json, from a stand-in program that prints exactly those lines, and wrong ones.
// Only stand-ins under a scratch HOME are ever run here, never a real quis.

import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';

import { inForce, ownSettings, resolveConfig } from '../src/index.js';
import {
  KEY_PROTOCOL,
  MAX_TEAM_ANSWER_BYTES,
  TEAM_PROTOCOL,
  askTeam,
  isInTeamMaybe,
  readTeamAnswer,
  speaksKeyProtocol,
  teamFolder,
  teamInForce,
  toldTeam,
} from '../src/node.js';

const { commands, win_cases } = JSON.parse(
  readFileSync(new URL('../../../conformance/aam/team.json', import.meta.url), 'utf8'),
) as { commands: Record<string, any>; win_cases: any[] };

const scratch: string[] = [];
function tempDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'am-team-node-'));
  chmodSync(d, 0o700);
  scratch.push(d);
  return d;
}
afterEach(() => {
  for (const d of scratch.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** A stand-in for quis: it notes its arguments and process, then runs `body`; `answer.json` is beside it. */
function standIn(answer: unknown, body = 'cat "$0.json"', marker = true) {
  const dir = tempDir();
  const path = join(dir, 'quis');
  writeFileSync(
    `${path}.json`,
    typeof answer === 'string' ? answer : `${JSON.stringify(answer)}\n`,
  );
  writeFileSync(
    path,
    `#!/bin/sh\n${marker ? `# speaks ${TEAM_PROTOCOL}` : '# an older quis'}\nprintf '%s\\n' "$$ $*" >> "$0.log"\n${body}\n`,
    { mode: 0o700 },
  );
  const log = () => (existsSync(`${path}.log`) ? readFileSync(`${path}.log`, 'utf8') : '');
  const asked = () =>
    log()
      .trim()
      .split('\n')
      .map((l) => l.replace(/^\d+ /, ''));
  return { dir, path, log, asked, env: { PATH: '/usr/bin:/bin', HOME: dir } };
}
const ask = (s: ReturnType<typeof standIn>, more = {}) =>
  askTeam({ quis: s.path, env: s.env, ...more });

describe('what quis answers', () => {
  it('is asked by the protocol’s name, and takes each line of the contract', async () => {
    const s = standIn(commands.engine);
    const got = await ask(s);
    expect(s.asked()).toEqual(['team engine --protocol aam-team/1']);
    expect(got).toEqual({
      is: 'followed',
      say: commands.engine.say,
      rules: {
        signalsOff: ['sensitive.phone'],
        failMode: 'closed',
        judgeTools: 'mcp',
        words: commands.engine.words,
      },
    });
    expect(await ask(standIn(commands.engine_in_no_team))).toEqual({ is: 'no_team', say: [] });
    expect(await ask(standIn(commands.status_after_a_removal))).toEqual({
      is: 'no_team',
      say: commands.status_after_a_removal.say,
    });
    expect(await ask(standIn(commands.engine_refused))).toEqual({
      is: 'refused',
      say: [],
      reason: commands.engine_refused.reason,
    });
  });

  it('is silence when it is wrong, and nothing of it is told', async () => {
    const engine = commands.engine;
    const text = JSON.stringify(engine);
    const word = (w: object) => ({ ...engine, words: [w] });
    for (const wrong of [
      '',
      'error: unrecognized subcommand',
      text.slice(0, -40), // cut short
      `${text}\n${text}`,
      '[]',
      'null',
      { ...engine, v: 2 },
      { ...engine, joined: 'yes' },
      { v: 1 },
      { ...engine, prompts: 'new' },
      { ...engine, prompts: undefined },
      { ...engine, fail_mode: 'ajar' },
      { ...engine, judge_tools: null },
      { ...engine, signals_off: 'sensitive.phone' },
      { ...engine, signals_off: [1] },
      { ...engine, words: undefined },
      { ...engine, say: {} },
      { ...engine, say: [{ id: 'x' }] },
      word({ value: 'CANARY Falcon' }),
      word({ value: '', category: 'CODENAME' }),
      word({ value: 'CANARY\0', category: 'CODENAME' }),
      word({ value: 'é'.repeat(129), category: 'CODENAME' }),
      word({ value: 'CANARY Falcon', category: 'code name' }),
      word({ value: 'CANARY Falcon', category: 'C'.repeat(257) }),
      { ...engine, words: Array.from({ length: 1001 }, () => engine.words[0]) },
    ]) {
      const got = readTeamAnswer(
        Buffer.from(typeof wrong === 'string' ? wrong : JSON.stringify(wrong)),
      );
      expect(got, inspect(wrong).slice(0, 200)).toBeUndefined();
    }
    // A word that isn't UTF-8 would be another one here than there.
    const bytes = Buffer.from(JSON.stringify(word({ value: '?', category: 'CODENAME' })));
    expect(readTeamAnswer(bytes)).toBeDefined();
    bytes[bytes.indexOf('"?"') + 1] = 0xff;
    expect(readTeamAnswer(bytes)).toBeUndefined();
    const got = await ask(standIn(word({ value: 'CANARY Falcon', category: 'x' })));
    expect(got).toEqual({ is: 'silent', why: 'quis gave no answer in the protocol’s form' });
  });

  it('takes what a newer quis adds, and only sentences a terminal should have', () => {
    const read = (o: object) => readTeamAnswer(Buffer.from(JSON.stringify(o)));
    const full = {
      ...commands.engine,
      new: 'field',
      words: Array.from({ length: 1000 }, (_, i) => ({
        value: `${'w'.repeat(250)}${i}`,
        category: 'C'.repeat(256),
      })),
    };
    expect(read(full)).toMatchObject({ is: 'followed' });
    const said = read({
      ...commands.engine,
      say: [
        { id: 'numbers', text: 'one\u001b[2J\ntwo\u202e' },
        { id: 'changed-1798146060000', text: 'x'.repeat(5000) },
        // What `quis team told` could take for something else.
        { id: '--help', text: 'no' },
        { id: 'removed; rm', text: 'no' },
        // A newer quis may have more to say.
        { id: 'joined', text: 'yes' },
      ],
    });
    expect(said?.say.map((s) => [s.id, s.text.length])).toEqual([
      ['numbers', 11],
      ['changed-1798146060000', 1000],
      ['joined', 3],
    ]);
    expect(said?.say[0].text).toBe('one [2J two');
    expect(read({ ...commands.engine_refused, reason: undefined })).toMatchObject({
      is: 'refused',
      reason: expect.stringMatching(/^Nothing is sent/),
    });
  });

  it('is silence when it doesn’t come: an exit code, a signal, half a minute, ten megabytes', async () => {
    for (const [body, why, timeoutMs] of [
      ['cat "$0.json"; exit 1', 'quis answered with exit code 1', 30_000],
      ['kill -9 $$', 'quis answered with exit code none', 30_000],
      ['sleep 30; cat "$0.json"', 'quis did not answer in time', 700],
      ['head -c 10485760 /dev/zero', 'quis answered too much', 30_000],
    ] as const) {
      const s = standIn(commands.engine, body);
      const began = performance.now();
      expect(await ask(s, { timeoutMs }), body).toEqual({ is: 'silent', why });
      expect(performance.now() - began).toBeLessThan(25_000);
      const pid = Number(s.log().split(' ')[0]);
      await new Promise((r) => setTimeout(r, 100));
      expect(() => process.kill(-pid, 0), `${body}: its group still runs`).toThrow();
    }
    expect(MAX_TEAM_ANSWER_BYTES).toBeGreaterThan(2 * 1024 * 1024);
    expect(MAX_TEAM_ANSWER_BYTES).toBeLessThan(10 * 1024 * 1024);
  });
});

describe('which quis is asked', () => {
  it('none that is older than the protocol, none in an unsafe place, and none when there is none', async () => {
    const old = standIn(commands.engine, undefined, false);
    expect(await ask(old)).toEqual({ is: 'no_quis' });
    expect(old.log()).toBe('');
    // It speaks the other protocol, and was asked for that before.
    writeFileSync(old.path, `#!/bin/sh\n# ${KEY_PROTOCOL}\necho no >> "$0.log"\n`, { mode: 0o700 });
    expect(await speaksKeyProtocol(old.path)).toBe(true);
    expect(await ask(old)).toEqual({ is: 'no_quis' });
    const open = standIn(commands.engine);
    chmodSync(open.path, 0o777);
    expect(await ask(open)).toEqual({ is: 'no_quis' });
    expect(open.log()).toBe('');
    expect(await askTeam({ quis: null })).toEqual({ is: 'no_quis' });
    expect(await ask(open, { quis: join(open.dir, 'gone') })).toEqual({ is: 'no_quis' });
    // Under vitest nothing is looked for: no test runs a quis it didn't name.
    const named = standIn(commands.engine);
    expect(await askTeam({ env: { ...named.env, PATH: named.dir } })).toEqual({ is: 'no_quis' });
    expect(named.log()).toBe('');
  });

  it('the first that knows teams: an older one before it doesn’t hide the team', async () => {
    const old = standIn('', undefined, false);
    const s = standIn(commands.engine);
    const vitest = process.env.VITEST;
    delete process.env.VITEST;
    try {
      const env = { ...s.env, PATH: `/usr/bin:/bin:${s.dir}` };
      expect(await askTeam({ env, candidates: [old.path] })).toMatchObject({ is: 'followed' });
      expect(old.log()).toBe('');
      const nested = join(s.dir, 'node_modules/.bin');
      mkdirSync(nested, { recursive: true });
      writeFileSync(join(nested, 'quis'), readFileSync(s.path), { mode: 0o700 });
      expect(await askTeam({ env: { ...env, PATH: nested }, candidates: [] })).toEqual({
        is: 'no_quis',
      });
    } finally {
      process.env.VITEST = vitest;
    }
  });

  it('also where the Keychain is switched off, which has nothing to do with a team', async () => {
    const s = standIn(commands.engine);
    const env = { ...s.env, QUIS_JUDGMENT_MEMORY_KEYCHAIN: '0' };
    expect(await ask(s, { env })).toMatchObject({ is: 'followed' });
  });
});

describe('what was read', () => {
  it('is told to quis by its id', async () => {
    const s = standIn(commands.done);
    expect(await toldTeam('changed-1798146060000', { quis: s.path, env: s.env })).toBe(true);
    expect(s.asked()).toEqual(['team told changed-1798146060000']);
    expect(await toldTeam('--help', { quis: s.path, env: s.env })).toBe(false);
    expect(await toldTeam('removed', { quis: null })).toBe(false);
    expect(s.asked()).toHaveLength(1);
  });
});

describe('where a team’s folder would be', () => {
  it('is looked at and never into', () => {
    const home = tempDir();
    const folder = join(home, '.config/quis/team');
    expect(teamFolder({ HOME: home, XDG_CONFIG_HOME: '/elsewhere' })).toBe(folder);
    expect(isInTeamMaybe(folder)).toBe(false);
    mkdirSync(join(home, '.config'));
    writeFileSync(join(home, '.config/quis'), ''); // a file where a folder would be
    expect(isInTeamMaybe(folder)).toBe(false);
    rmSync(join(home, '.config/quis'));
    mkdirSync(join(home, '.config/quis'));
    // Anything at its place, a link to nothing too, is quis's to judge.
    symlinkSync('/nowhere', folder);
    expect(isInTeamMaybe(folder)).toBe(true);
    rmSync(folder);
    writeFileSync(folder, '');
    expect(isInTeamMaybe(folder)).toBe(true);
    rmSync(folder);
    mkdirSync(folder, { mode: 0o000 });
    expect(isInTeamMaybe(folder)).toBe(true);
    chmodSync(folder, 0o700);
    // What quis still has to say after this computer was taken out is no team.
    writeFileSync(join(folder, 'state.json'), '{}');
    expect(isInTeamMaybe(folder)).toBe(false);
    writeFileSync(join(folder, 'joined.json'), '{}');
    expect(isInTeamMaybe(folder)).toBe(true);
    // It can't be told.
    chmodSync(join(home, '.config/quis'), 0o000);
    expect(isInTeamMaybe(folder)).toBe(true);
    chmodSync(join(home, '.config/quis'), 0o700);
    expect(isInTeamMaybe(undefined)).toBe(false);
    // Under vitest the real home's is never looked at.
    expect(teamFolder({ HOME: userInfo().homedir })).toBeUndefined();
  });
});

describe('what is in force', () => {
  /** What `quis team engine` answers in a `win_cases`' place: it decides kinds, the fail mode and the tools itself. */
  const answered = ({ team, expected }: any) =>
    readTeamAnswer(
      Buffer.from(
        JSON.stringify({
          ...commands.engine,
          signals_off: expected.signals_off,
          fail_mode: expected.fail_mode,
          judge_tools: expected.judge_tools,
          words: team.words,
        }),
      ),
    );
  it.each(win_cases.filter((c) => c.team !== null))('$name', (c) => {
    const { own, expected } = c;
    const answer = answered(c);
    if (answer?.is !== 'followed') throw new Error('it is a right answer');
    const config = {
      ...resolveConfig(),
      policies: { user: own.user, document: own.document },
      failMode: own.fail_mode,
      judgeTools: own.judge_tools,
      names: own.names,
      customTerms: own.words,
    };
    if (own.hybrid) config.remote = { ...config.remote, url: 'https://api.example.com' };
    const got = teamInForce(answer.rules, config);
    expect({
      user: got.policies.user,
      document: got.policies.document,
      fail_mode: got.failMode,
      judge_tools: got.judgeTools,
      names: got.names,
      signals_off: got.signalsOff,
      words: got.words,
    }).toEqual({ ...expected, off: undefined });
  });

  it('is never looser than either: what pi is set to, or a kind of which only a part is off', () => {
    const config = { ...resolveConfig(), failMode: 'closed' as const };
    const rules = {
      signalsOff: ['sensitive.iban', 'sensitive.secret', 'pattern.instruction_override'],
      failMode: 'open' as const,
      judgeTools: 'all' as const,
      words: [],
    };
    const own = inForce({ pii: [], holdWhenFailing: true, words: [] }, ownSettings(config));
    expect(teamInForce(rules, config)).toEqual({ ...own, judgeTools: 'all' });
  });
});
