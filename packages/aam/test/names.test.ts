// The `names` setting (docs/aam-plugin.md §7): personal names are an experimental opt-in, off by
// default. Off changes nothing; on gives gate-core's measured behaviour (`signals.names: on`):
// PERSON placeholders under `aam.user` and `aam.document`, restored in the reply.
import { readFileSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import { Aam, ConfigError, DEFAULT_CONFIG, resolveConfig, type WasmEngine } from '../src/index.js';
import { loadConfig, loadEngine } from '../src/node.js';
import { MockObfuscatingEngine } from '../src/testing.js';

const PROMPT = 'Can you email Jennifer about the launch?';

let engine: WasmEngine;
beforeAll(async () => {
  engine = await loadEngine();
});

describe('names (experimental opt-in, off by default)', () => {
  it('is off by default: the engine and the pipeline leave a name alone', async () => {
    expect(DEFAULT_CONFIG.names).toBe(false);
    expect(resolveConfig().names).toBe(false);
    for (const policy of ['aam.user', 'aam.document']) {
      const v = await engine.judge({ text: PROMPT, policy });
      expect(v.outputPrompt).toBe(PROMPT);
      expect(v.obfuscationMap).toBeNull();
      expect(v.signals.map((s) => s.name)).not.toContain('sensitive.person');
    }
    const aam = new Aam({ engine });
    expect(await aam.user(PROMPT, { newest: true })).toEqual({ kind: 'text', text: PROMPT });
  });

  it('on gives PERSON placeholders, as measured', async () => {
    for (const policy of ['aam.user', 'aam.document']) {
      const v = await engine.judge({ text: PROMPT, policy, names: true });
      expect(v.action).toBe('obfuscate');
      expect(v.outputPrompt).toBe('Can you email PERSON_1 about the launch?');
      expect(v.obfuscationMap).toEqual({ PERSON_1: 'Jennifer' });
      expect(v.signals.map((s) => s.name)).toContain('sensitive.person');
    }
  });

  it('round-trips a name through a request and its reply', async () => {
    const aam = new Aam({ engine, config: resolveConfig({ flags: { names: true } }) });
    const request = aam.request();
    const sent = await request.user(PROMPT, { newest: true });
    expect(sent).toEqual({ kind: 'text', text: 'Can you email PERSON_1 about the launch?' });
    expect(request.restore().text('Drafted a note to PERSON_1.')).toBe(
      'Drafted a note to Jennifer.',
    );
  });

  it('reaches the engine only when on', async () => {
    const mock = new MockObfuscatingEngine();
    await new Aam({ engine: mock }).user('a', { newest: true });
    await new Aam({ engine: mock, config: resolveConfig({ flags: { names: true } }) }).user('b', {
      newest: true,
    });
    expect(mock.requests.map((r) => r.names)).toEqual([false, true]);
  });

  it('parses QUIS_NAMES as conformance/aam/config_env.json says', () => {
    const cases = JSON.parse(
      readFileSync(
        join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_env.json'),
        'utf8',
      ),
    ).cases as {
      name: string;
      QUIS_NAMES: string | null;
      file_names: boolean | null;
      expected: boolean | 'error';
    }[];
    expect(cases.length).toBeGreaterThan(10);
    for (const c of cases) {
      const input = {
        file: c.file_names === null ? {} : { names: c.file_names },
        env: c.QUIS_NAMES === null ? {} : { QUIS_NAMES: c.QUIS_NAMES },
      };
      if (c.expected === 'error') {
        let problems: readonly string[] = [];
        try {
          resolveConfig(input);
        } catch (e) {
          problems = (e as ConfigError).problems;
        }
        expect(problems, c.name).toHaveLength(1);
        expect(problems[0], c.name).toContain('QUIS_NAMES');
        expect(problems[0], c.name).not.toContain('CANARY');
      } else {
        expect(resolveConfig(input).names, c.name).toBe(c.expected);
      }
    }
  });

  it('reads names from the file, QUIS_NAMES and flags', async () => {
    expect(resolveConfig({ file: { names: true } }).names).toBe(true);
    expect(resolveConfig({ file: { names: true }, env: { QUIS_NAMES: 'false' } }).names).toBe(
      false,
    );
    expect(
      resolveConfig({ file: { names: true }, env: { QUIS_NAMES: 'no' }, flags: { names: true } })
        .names,
    ).toBe(true);
    expect(() => resolveConfig({ file: { names: 'sk-test-CANARY-names' } })).toThrow(ConfigError);
    let problems: readonly string[] = [];
    try {
      resolveConfig({ file: { names: 'sk-test-CANARY-names' }, env: { QUIS_NAMES: 'maybe' } });
    } catch (e) {
      problems = (e as ConfigError).problems;
    }
    expect(problems).toEqual([
      'names must be true or false',
      'QUIS_NAMES must be true, false, 1, 0, yes or no',
    ]);
    const dir = await mkdtemp(join(tmpdir(), 'aam-names-'));
    const path = join(dir, 'config.yaml');
    await writeFile(path, 'names: true\n');
    expect((await loadConfig({ path, env: {} })).names).toBe(true);
  });
});
