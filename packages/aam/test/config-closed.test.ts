// An invalid configuration fails closed — nothing is judged and every send is blocked with a
// notice that lists the problems (never values) until the configuration is fixed.

import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

import { Aam, ConfigError, WITHHELD_TEXT } from '../src/index.js';
import { loadAam, loadConfig } from '../src/node.js';
import { MockObfuscatingEngine } from '../src/testing.js';

const TERM = 'Acme Corp';

async function configFile(body: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'aam-cfg-'));
  const path = join(dir, 'config.yaml');
  await writeFile(path, body);
  return path;
}

describe('restore keys in the shared config.yaml (§7)', () => {
  it('a file with tool_calls, categories and taint loads without error', async () => {
    const path = await configFile(
      'restore:\n  tool_calls: all\n  categories: { SECRET: prose_only, EMAIL: all }\n  taint: false\n',
    );
    const aam = await loadAam({ path, env: {}, engine: new MockObfuscatingEngine() });
    expect(aam.configProblems).toEqual([]);
    expect(aam.config.restore).toEqual({
      taint: false,
      toolCalls: 'all',
      categories: { SECRET: 'prose_only', EMAIL: 'all' },
    });
  });

  it('an invalid restore value fails closed with config.invalid', async () => {
    const path = await configFile('restore:\n  tool_calls: sometimes\n');
    const aam = await loadAam({ path, env: {}, engine: new MockObfuscatingEngine() });
    const r = await aam.user('hello', { newest: true });
    expect(r).toMatchObject({ kind: 'rejected', signals: ['config.invalid'] });
    if (r.kind === 'rejected')
      expect(r.reply).toContain('restore.tool_calls must be one of all, prose_only (line 2)');
  });
});

describe('invalid configuration fails closed', () => {
  it('loadConfig reports every failure as a ConfigError', async () => {
    await expect(
      loadConfig({ path: '/nonexistent/aam/config.yaml', env: {} }),
    ).rejects.toBeInstanceOf(ConfigError);
    const broken = await configFile('custom_terms: [ {');
    await expect(loadConfig({ path: broken, env: {} })).rejects.toBeInstanceOf(ConfigError);
  });

  it('loadAam blocks every send, judges nothing, and lists the problems without values', async () => {
    // the shorthand mapping `{ "Acme Corp": ORG }` is a schema error; fail_mode: open must not open it
    const path = await configFile(`fail_mode: sometimes\ncustom_terms:\n  - { "${TERM}": ORG }\n`);
    const engine = new MockObfuscatingEngine();
    const aam = await loadAam({ path, env: {}, engine });
    expect(aam.configProblems.length).toBeGreaterThan(0);

    const r = await aam.user('hello', { newest: true });
    expect(r.kind).toBe('rejected');
    if (r.kind !== 'rejected') return;
    expect(r.signals).toEqual(['config.invalid']);
    expect(r.reply).toBe(
      [
        'Archangel Michael blocked this prompt. It never reached the model.',
        'Signals: config.invalid',
        'Problems: fail_mode must be one of closed, open (line 1); custom_terms[0] has an unknown key (allowed: value, category) (line 3); custom_terms[0].value must be a non-empty string (line 3); custom_terms[0].category must match ^[A-Z][A-Z0-9_]*$ (line 3)',
        'Fix these settings and try again.',
      ].join('\n'),
    );
    expect(r.reply).toContain('custom_terms[0]');
    expect(r.reply).not.toContain(TERM);
    expect(await aam.user('older turn')).toEqual({ kind: 'text', text: WITHHELD_TEXT });
    expect(await aam.document('tool output')).toBe(WITHHELD_TEXT);
    expect(engine.requests).toHaveLength(0);
  });

  it("a YAML parse error is one problem with a line and without the parser's message; env problems are listed too", async () => {
    const path = await configFile(
      `fail_mode: closed\ncustom_terms: [ { value: "${TERM}", category: ORG }\n  nope: [\n`,
    );
    const err = await loadConfig({
      path,
      env: { QUIS_JUDGE_TOOLS: 'some', QUIS_FAIL_MODE: 'maybe' },
    }).catch((e) => e);
    expect(err).toBeInstanceOf(ConfigError);
    expect(err.problems).toEqual([
      expect.stringMatching(/^config file is not valid YAML \(line \d+\)$/),
      'QUIS_JUDGE_TOOLS must be mcp, all or none',
      'QUIS_FAIL_MODE must be closed or open',
    ]);
    expect(err.message).not.toContain(TERM);
    expect(err.message).not.toContain(path);
  });

  it('file problems carry line numbers; unknown keys are located but never named', async () => {
    const path = await configFile(
      `policies:\n  user: aam.user\n  ${TERM}: x\njudge_tools: everything\n`,
    );
    const err = await loadConfig({ path, env: {} }).catch((e) => e);
    expect(err.problems).toEqual([
      'policies has an unknown key (allowed: user, document) (line 3)',
      'judge_tools must be one of mcp, all, none (line 4)',
    ]);
  });

  it('judge_tools: file and QUIS_JUDGE_TOOLS (env wins)', async () => {
    const path = await configFile('judge_tools: all\n');
    expect((await loadConfig({ path, env: {} })).judgeTools).toBe('all');
    expect((await loadConfig({ path, env: { QUIS_JUDGE_TOOLS: 'none' } })).judgeTools).toBe('none');
    expect((await loadConfig({ path: await configFile('{}\n'), env: {} })).judgeTools).toBe('mcp');
  });

  it('a valid configuration loads normally', async () => {
    const path = await configFile(`custom_terms:\n  - { value: "${TERM}", category: ORG }\n`);
    const aam = await loadAam({ path, env: {}, engine: new MockObfuscatingEngine() });
    expect(aam.configProblems).toEqual([]);
    expect(await aam.user(`ship it to ${TERM}`, { newest: true })).toEqual({
      kind: 'text',
      text: 'ship it to ORG_1',
    });
  });

  it('Aam with configProblems never consults the engine', async () => {
    const engine = new MockObfuscatingEngine();
    const aam = new Aam({ engine, configProblems: ['fail_mode must be "closed" or "open"'] });
    expect((await aam.user('x', { newest: true })).kind).toBe('rejected');
    expect(engine.requests).toHaveLength(0);
  });
});
