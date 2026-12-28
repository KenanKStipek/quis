import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it, vi } from 'vitest';

import {
  ConfigError,
  DEFAULT_CONFIG,
  parseEnvConfig,
  resolveConfig,
  type AamConfig,
} from '../src/index.js';
import { FILE_KEYS } from '../src/config.js';
import { defaultConfigPath, loadConfig } from '../src/node.js';

// The user-database lookup (`os.userInfo()`), stubbed: no test reads the real home. Null: no entry.
const systemHome = vi.hoisted(() => ({ dir: null as string | null }));
vi.mock('node:os', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:os')>()),
  userInfo: () => {
    if (systemHome.dir === null) throw new Error('no user database entry');
    return { username: 'test', uid: 501, gid: 20, shell: null, homedir: systemHome.dir };
  },
}));

// hybrid.json supersedes the legacy cases that pin the refusal of a set remote URL (hybrid mode is
// built here): they are skipped, as aam-core and quis skip them.
const SUPERSEDED: readonly string[] = (
  JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/hybrid.json'),
      'utf8',
    ),
  ) as { supersedes: string[] }
).supersedes;
const superseded = (file: string, section: string, name: string) =>
  SUPERSEDED.includes(`${file}#${section}/${name}`);

const YAML = `
policies:
  user: aam.user
  document: aam.document
judge_system: true
fail_mode: open
custom_terms:
  - { value: "Project Falcon", category: CODENAME }
  - { value: "Acme Corp", category: ORG }
remote:
  url: null
  api_key_env: QUIS_API_KEY
`;

describe('config file top-level keys (conformance/aam/config_file.json)', () => {
  it('are the shared ones, so the readers cannot drift', () => {
    const body = JSON.parse(
      readFileSync(
        join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_file.json'),
        'utf8',
      ),
    ) as { top_level_keys: { shared: string[]; quis_only: string[] } };
    expect([...FILE_KEYS].sort()).toEqual([...body.top_level_keys.shared].sort());
  });
});

describe('config file string keys (conformance/aam/config_file.json)', () => {
  const body = JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_file.json'),
      'utf8',
    ),
  ) as {
    string_cases: { name: string; yaml: string; expected: string }[];
    file_cases: { name: string; file: string; expected: 'ok' | 'error' }[];
    term_set_cases: {
      name: string;
      file: string;
      expected:
        | 'error'
        | {
            custom_terms: [string, string][];
            named_sets: number;
            named_terms: number;
            warnings: string[];
          };
    }[];
    term_length_cases: { name: string; file: string; expected: 'ok' | { problem: string } }[];
  };
  const problemsOf = async (path: string): Promise<readonly string[] | null> => {
    try {
      await loadConfig({ path, env: {} });
      return null;
    } catch (e) {
      return (e as ConfigError).problems;
    }
  };
  for (const c of body.string_cases) {
    it(c.name, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-str-'));
      const path = join(dir, 'c.yaml');
      await writeFile(path, `custom_terms:\n  - value: ${c.yaml}\n    category: CODENAME\n`);
      if (c.expected === 'error') {
        const problems = await problemsOf(path);
        expect(problems?.join(' ')).toContain('custom_terms[0].value');
      } else {
        const cfg = await loadConfig({ path, env: {} });
        expect(cfg.customTerms.map((t) => t.value)).toEqual([c.expected]);
      }
    });
  }
  for (const c of body.term_set_cases) {
    it(`named term sets: ${c.name}`, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-sets-'));
      const path = join(dir, 'c.yaml');
      await writeFile(path, c.file);
      if (c.expected === 'error') {
        expect((await problemsOf(path))?.length).toBeGreaterThan(0);
      } else {
        const cfg = await loadConfig({ path, env: {} });
        expect(cfg.customTerms.map((t) => [t.value, t.category])).toEqual(c.expected.custom_terms);
        expect(cfg.namedTermSets.length).toBe(c.expected.named_sets);
        expect(cfg.namedTermSets.reduce((n, s) => n + s.terms.length, 0)).toBe(
          c.expected.named_terms,
        );
        expect(cfg.warnings).toEqual(c.expected.warnings);
      }
    });
  }
  // A term over 1,024 bytes once NFKC-normalised, with the problem every port gives
  // (this one adds the line it is on).
  it('has the term length cases', () =>
    expect(body.term_length_cases.length).toBeGreaterThanOrEqual(9));
  for (const c of body.term_length_cases) {
    it(`term lengths: ${c.name}`, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-len-'));
      const path = join(dir, 'c.yaml');
      await writeFile(path, c.file);
      const problems = await problemsOf(path);
      if (c.expected === 'ok') expect(problems).toBeNull();
      else {
        const word = c.expected.problem.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        expect(problems).toEqual([
          expect.stringMatching(new RegExp(`^${word}( \\(line \\d+\\))?$`)),
        ]);
      }
    });
  }
  it('skips exactly the superseded file case', () =>
    expect(
      body.file_cases.filter((c) => superseded('config_file.json', 'file_cases', c.name)),
    ).toHaveLength(1));
  for (const c of body.file_cases.filter(
    (c) => !superseded('config_file.json', 'file_cases', c.name),
  )) {
    it(c.name, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-file-'));
      const path = join(dir, 'c.yaml');
      await writeFile(path, c.file);
      const problems = await problemsOf(path);
      if (c.expected === 'error') expect(problems?.length).toBeGreaterThan(0);
      else expect(problems).toBeNull();
    });
  }
});

describe('activity (conformance/aam/config_file.json activity_cases)', () => {
  const { activity_cases: cases } = JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_file.json'),
      'utf8',
    ),
  ) as { activity_cases: { name: string; file: string; expected: 'error' | { local: boolean } }[] };
  it('has the cases', () => expect(cases.length).toBeGreaterThan(10));
  for (const c of cases) {
    it(c.name, async () => {
      const path = join(await mkdtemp(join(tmpdir(), 'aam-activity-')), 'c.yaml');
      await writeFile(path, c.file);
      const got = await loadConfig({ path, env: {} }).then(
        (config) => config.activity,
        () => 'error',
      );
      expect(got).toEqual(c.expected);
    });
  }
});

describe('egress_guard (conformance/aam/config_file.json egress_guard_cases)', () => {
  const { egress_guard_cases: cases } = JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_file.json'),
      'utf8',
    ),
  ) as { egress_guard_cases: { name: string; file: string; expected: string }[] };
  it('has the cases', () => expect(cases.length).toBeGreaterThan(10));
  for (const c of cases) {
    it(c.name, async () => {
      const path = join(await mkdtemp(join(tmpdir(), 'aam-guard-')), 'c.yaml');
      await writeFile(path, c.file);
      const got = await loadConfig({ path, env: {} }).then(
        (config) => config.egressGuard,
        (e: unknown) => {
          const { problems } = e as ConfigError;
          expect(problems).toHaveLength(1);
          expect(problems[0]).not.toContain('CANARY');
          if (c.name !== 'a_key_appears_once') expect(problems[0]).toContain('egress_guard');
          return 'error';
        },
      );
      expect(got).toBe(c.expected);
    });
  }
  it('a flag wins over the environment and the file', () => {
    const c = resolveConfig({
      file: { egress_guard: 'off' },
      env: { QUIS_EGRESS_GUARD: 'ask' },
      flags: { egressGuard: 'deny' },
    });
    expect(c.egressGuard).toBe('deny');
  });
});

describe('judgment_memory (conformance/aam/config_file.json judgment_memory_cases)', () => {
  const cases = (
    JSON.parse(
      readFileSync(
        join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_file.json'),
        'utf8',
      ),
    ) as {
      judgment_memory_cases: {
        name: string;
        file: string;
        expected:
          | 'error'
          | { enabled: boolean | null; dir: string | null; ttl_days: number; max_bytes: number };
      }[];
    }
  ).judgment_memory_cases;
  const problemsOf = async (path: string): Promise<readonly string[] | null> => {
    try {
      await loadConfig({ path, env: {} });
      return null;
    } catch (e) {
      return (e as ConfigError).problems;
    }
  };
  it('has the cases', () => expect(cases.length).toBeGreaterThan(20));
  for (const c of cases) {
    it(c.name, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-jm-'));
      const path = join(dir, 'c.yaml');
      await writeFile(path, c.file);
      if (c.expected === 'error') {
        const problems = await problemsOf(path);
        expect(problems?.length).toBeGreaterThan(0);
      } else {
        const m = (await loadConfig({ path, env: {} })).judgmentMemory;
        expect({
          enabled: m.enabled,
          dir: m.dir,
          ttl_days: m.ttlDays,
          max_bytes: m.maxBytes,
        }).toEqual(c.expected);
      }
    });
  }
});

describe('config file YAML 1.2', () => {
  it('reads a custom term written `value: no` as the string "no", as every port does', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'aam-yaml12-'));
    const path = join(dir, 'c.yaml');
    await writeFile(
      path,
      'custom_terms:\n  - { value: no, category: CODENAME }\n  - { value: On, category: CODENAME }\n',
    );
    const cfg = await loadConfig({ path, env: {} });
    expect(cfg.customTerms.map((t) => t.value)).toEqual(['no', 'On']);
  });
});

describe('config file booleans (conformance/aam/config_file.json)', () => {
  const cases = (
    JSON.parse(
      readFileSync(
        join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_file.json'),
        'utf8',
      ),
    ) as { cases: { name: string; yaml: string; expected: boolean | 'error' }[] }
  ).cases;
  for (const c of cases) {
    it(c.name, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-bool-'));
      const path = join(dir, 'c.yaml');
      await writeFile(
        path,
        `judge_system: ${c.yaml}\nnames: ${c.yaml}\nrestore:\n  taint: ${c.yaml}\n`,
      );
      if (c.expected === 'error') {
        let problems: readonly string[] = [];
        try {
          await loadConfig({ path, env: {} });
        } catch (e) {
          problems = (e as ConfigError).problems;
        }
        expect(problems).toHaveLength(3);
        expect(problems.join(' ')).not.toContain('CANARY');
      } else {
        const cfg = await loadConfig({ path, env: {} });
        expect([cfg.judgeSystem, cfg.names, cfg.restore.taint]).toEqual([
          c.expected,
          c.expected,
          c.expected,
        ]);
      }
    });
  }
});

describe('config file location (conformance/aam/config_env.json path_cases)', () => {
  const body = JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_env.json'),
      'utf8',
    ),
  ) as {
    path_files: Record<string, string>;
    path_dirs: string[];
    path_links: Record<string, string>;
    path_cases: {
      name: string;
      env: Record<string, string>;
      system_home?: string | null;
      expected: string;
      problem?: string;
    }[];
  };
  // `~` with HOME empty or unset and no user-database entry: no default location, said once.
  const warnings = vi.spyOn(process, 'emitWarning').mockImplementation(() => undefined);
  afterAll(() => {
    warnings.mockRestore();
    systemHome.dir = null;
  });
  for (const c of body.path_cases) {
    it(c.name, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-path-'));
      for (const [rel, label] of Object.entries(body.path_files)) {
        await mkdir(dirname(join(dir, rel)), { recursive: true });
        await writeFile(join(dir, rel), `custom_terms:\n  - { value: Acme, category: ${label} }\n`);
      }
      for (const rel of body.path_dirs) await mkdir(join(dir, rel));
      for (const [rel, target] of Object.entries(body.path_links)) {
        await mkdir(dirname(join(dir, rel)), { recursive: true });
        await symlink(target, join(dir, rel));
      }
      systemHome.dir = c.system_home?.replaceAll('{T}', dir) ?? null;
      const env = Object.fromEntries(
        Object.entries(c.env).map(([k, v]) => [k, v.replaceAll('{T}', dir)]),
      );
      if (c.expected === 'error') {
        const err: unknown = await loadConfig({ env }).then(
          () => undefined,
          (e: unknown) => e,
        );
        expect(err).toBeInstanceOf(ConfigError);
        if (c.problem !== undefined) expect((err as ConfigError).problems).toEqual([c.problem]);
      } else {
        const cfg = await loadConfig({ env });
        expect(cfg.customTerms.map((t) => t.category)).toEqual(
          c.expected === 'none' ? [] : [c.expected],
        );
      }
    });
  }
  it('says once that there is no default location', () => {
    // (Other tests' warnings, the named term sets', may land in the same spy.)
    const noHome = warnings.mock.calls.filter((c) => String(c[0]).startsWith('no home directory'));
    expect(noHome).toEqual([
      [
        'no home directory (HOME is empty or unset, and the user database has none for this user), so no default config file is read; set QUIS_CONFIG or XDG_CONFIG_HOME',
      ],
    ]);
  });
});

describe('the environment layer (conformance/aam/config_env.json variable_cases)', () => {
  const body = JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam/config_env.json'),
      'utf8',
    ),
  ) as {
    variable_cases: {
      name: string;
      env: Record<string, string>;
      file: unknown;
      expected: Record<string, unknown> | 'error';
      problem?: string | null;
    }[];
  };
  const setting = (c: AamConfig, key: string): unknown =>
    ({
      'policies.user': c.policies.user,
      'policies.document': c.policies.document,
      judge_system: c.judgeSystem,
      judge_tools: c.judgeTools,
      fail_mode: c.failMode,
      names: c.names,
      'restore.tool_calls': c.restore.toolCalls,
      'restore.taint': c.restore.taint,
      egress_guard: c.egressGuard,
      'remote.url': c.remote.url,
      'remote.api_key_env': c.remote.apiKeyEnv,
      'judgment_memory.enabled': c.judgmentMemory.enabled,
      'judgment_memory.dir': c.judgmentMemory.dir,
      'judgment_memory.ttl_days': c.judgmentMemory.ttlDays,
      'judgment_memory.max_bytes': c.judgmentMemory.maxBytes,
    })[key];
  it('skips exactly the superseded variable case', () =>
    expect(
      body.variable_cases.filter((c) => superseded('config_env.json', 'variable_cases', c.name)),
    ).toHaveLength(1));
  for (const c of body.variable_cases.filter(
    (c) => !superseded('config_env.json', 'variable_cases', c.name),
  )) {
    it(c.name, async () => {
      const dir = await mkdtemp(join(tmpdir(), 'aam-env-'));
      const env: Record<string, string> = { HOME: dir, ...c.env };
      if (c.file !== null) {
        await writeFile(join(dir, 'c.yaml'), JSON.stringify(c.file));
        env.QUIS_CONFIG = join(dir, 'c.yaml');
      }
      if (c.expected === 'error') {
        const error = await loadConfig({ env }).then(
          () => undefined,
          (e: unknown) => e as ConfigError,
        );
        if (c.problem === null) {
          // A problem in the file, worded as this implementation words them.
          expect(error?.problems).toHaveLength(1);
          expect(error?.problems[0]).not.toContain('CANARY');
        } else expect(error?.problems).toEqual([c.problem]);
      } else {
        const cfg = await loadConfig({ env });
        const got = Object.fromEntries(Object.keys(c.expected).map((k) => [k, setting(cfg, k)]));
        expect(got).toEqual(c.expected);
      }
    });
  }
});

describe('config', () => {
  it('defaults match §7', () => {
    const c = resolveConfig();
    expect(c).toEqual({
      policies: { user: 'aam.user', document: 'aam.document' },
      judgeSystem: false,
      judgeTools: 'mcp',
      failMode: 'closed',
      customTerms: [],
      namedTermSets: [],
      warnings: [],
      names: false,
      restore: { taint: true, toolCalls: 'all', categories: {} },
      remote: { url: null, apiKeyEnv: 'QUIS_API_KEY', timeoutMs: 5000, sync: true },
      judgmentMemory: { enabled: null, dir: null, ttlDays: 30, maxBytes: 268435456 },
      activity: { local: true },
      egressGuard: 'ask',
    });
    expect(DEFAULT_CONFIG.failMode).toBe('closed');
  });

  it('restore.tool_calls and restore.categories (§4.5, §7): file, QUIS_RESTORE_TOOL_CALLS, flags', () => {
    const file = {
      restore: {
        tool_calls: 'prose_only',
        categories: { EMAIL: 'all', API_KEY: 'prose_only' },
        taint: false,
      },
    };
    expect(resolveConfig({ file }).restore).toEqual({
      taint: false,
      toolCalls: 'prose_only',
      categories: { EMAIL: 'all', API_KEY: 'prose_only' },
    });
    expect(resolveConfig({ file, env: { QUIS_RESTORE_TOOL_CALLS: 'all' } }).restore.toolCalls).toBe(
      'all',
    );
    expect(
      resolveConfig({
        env: { QUIS_RESTORE_TOOL_CALLS: 'all' },
        flags: { restoreToolCalls: 'prose_only' },
      }).restore.toolCalls,
    ).toBe('prose_only');
    const problems = (input: Parameters<typeof resolveConfig>[0]) => {
      try {
        resolveConfig(input);
        return [];
      } catch (e) {
        return (e as ConfigError).problems;
      }
    };
    // Invalid values and keys are problems (fail closed), named by position — never the user's words.
    expect(problems({ file: { restore: { tool_calls: 'some' } } })).toEqual([
      'restore.tool_calls must be one of all, prose_only',
    ]);
    expect(problems({ env: { QUIS_RESTORE_TOOL_CALLS: 'none' } })).toEqual([
      'QUIS_RESTORE_TOOL_CALLS must be all or prose_only',
    ]);
    expect(problems({ file: { restore: { categories: ['SECRET'] } } })).toEqual([
      'restore.categories must be a mapping',
    ]);
    const bad = problems({
      file: { restore: { categories: { SECRET: 'all', 'my-secret-word': 'all', EMAIL: 'never' } } },
    });
    expect(bad).toEqual([
      'restore.categories key #2 must match [A-Z][A-Z0-9_]* (e.g. SECRET)',
      'restore.categories entry #3 must be one of all, prose_only',
    ]);
    expect(bad.join(' ')).not.toContain('my-secret-word');
  });

  it('restore.taint: file < QUIS_RESTORE_TAINT < flags, default true (§4.5, §7)', () => {
    expect(resolveConfig({ file: { restore: {} } }).restore.taint).toBe(true);
    expect(resolveConfig({ file: { restore: { taint: false } } }).restore.taint).toBe(false);
    // `on` is not one of the env booleans (true/1/yes, false/0/no): a problem, never applied.
    expect(() =>
      resolveConfig({ file: { restore: { taint: false } }, env: { QUIS_RESTORE_TAINT: 'on' } }),
    ).toThrow('QUIS_RESTORE_TAINT must be true, false, 1, 0, yes or no');
    expect(
      resolveConfig({ file: { restore: { taint: false } }, env: { QUIS_RESTORE_TAINT: 'yes' } })
        .restore.taint,
    ).toBe(true);
    expect(resolveConfig({ env: { QUIS_RESTORE_TAINT: '0' } }).restore.taint).toBe(false);
    expect(
      resolveConfig({ env: { QUIS_RESTORE_TAINT: '0' }, flags: { restoreTaint: true } }).restore
        .taint,
    ).toBe(true);
    const problems = (input: Parameters<typeof resolveConfig>[0]) => {
      try {
        resolveConfig(input);
        return [];
      } catch (e) {
        return (e as ConfigError).problems;
      }
    };
    expect(problems({ file: { restore: { taint: 'nope' } } })).toEqual([
      'restore.taint must be true or false',
    ]);
    expect(problems({ file: { restore: true } })).toEqual(['restore must be a mapping']);
    expect(problems({ file: { restore: { taint: true, secret_key: 1 } } })).toEqual([
      'restore has an unknown key (allowed: tool_calls, categories, taint)',
    ]);
    expect(problems({ env: { QUIS_RESTORE_TAINT: 'maybe' } })).toEqual([
      'QUIS_RESTORE_TAINT must be true, false, 1, 0, yes or no',
    ]);
  });

  it('file < env < flags', () => {
    const file = { fail_mode: 'open', judge_system: true, remote: { api_key_env: 'FILE_KEY' } };
    const env = { QUIS_FAIL_MODE: 'closed', QUIS_REMOTE_API_KEY_ENV: 'ENV_KEY' };
    const c = resolveConfig({ file, env, flags: { remoteApiKeyEnv: 'FLAG_KEY' } });
    expect(c.failMode).toBe('closed');
    expect(c.judgeSystem).toBe(true);
    expect(c.remote.apiKeyEnv).toBe('FLAG_KEY');
    expect(resolveConfig({ file, env }).remote.apiKeyEnv).toBe('ENV_KEY');
  });

  it('takes remote.url from the file, QUIS_REMOTE_URL or a flag, checked the same way (hybrid mode)', () => {
    const problems = (input: Parameters<typeof resolveConfig>[0]) => {
      try {
        resolveConfig(input);
        return [];
      } catch (e) {
        return (e as ConfigError).problems;
      }
    };
    const rule =
      'must be an https:// URL (http:// only to this machine) with a host and no user name, password, query or fragment';
    expect(resolveConfig({ file: { remote: { url: 'https://CANARY.example' } } }).remote).toEqual({
      url: 'https://CANARY.example',
      apiKeyEnv: 'QUIS_API_KEY',
      timeoutMs: 5000,
      sync: true,
    });
    expect(resolveConfig({ env: { QUIS_REMOTE_URL: 'http://127.0.0.1:9' } }).remote.url).toBe(
      'http://127.0.0.1:9',
    );
    expect(
      resolveConfig({
        file: { remote: { url: 'https://a.example', timeout_ms: 900, sync: false } },
        flags: { remoteUrl: 'https://b.example', remoteTimeoutMs: 300, remoteSync: true },
      }).remote,
    ).toEqual({ url: 'https://b.example', apiKeyEnv: 'QUIS_API_KEY', timeoutMs: 300, sync: true });
    // Problems never quote the URL.
    expect(problems({ file: { remote: { url: 'http://CANARY.example' } } })).toEqual([
      `remote.url ${rule}`,
    ]);
    expect(problems({ env: { QUIS_REMOTE_URL: 'http://CANARY.example' } })).toEqual([
      `QUIS_REMOTE_URL ${rule}`,
    ]);
    expect(problems({ flags: { remoteUrl: 'ftp://CANARY.example' } })).toEqual([
      `remoteUrl ${rule}`,
    ]);
    expect(problems({ flags: { remoteTimeoutMs: 99 } })).toEqual([
      'remoteTimeoutMs must be a whole number of milliseconds from 100 to 60000',
    ]);
    expect(problems({ file: { remote: { timeout_ms: 60001 } } })).toEqual([
      'remote.timeout_ms must be a whole number of milliseconds from 100 to 60000',
    ]);
    // A policy that only reports sensitive data would let it leave the machine.
    expect(
      problems({
        file: { remote: { url: 'https://a.example' } },
        flags: { policyDocument: 'default' },
      }),
    ).toEqual([
      'remote.url is set, but policies.document is a policy that masks nothing, so private values would leave this computer: use aam.user or aam.document',
    ]);
    // Null, and an empty QUIS_REMOTE_URL (unset), are off.
    expect(
      resolveConfig({ file: { remote: { url: null } }, env: { QUIS_REMOTE_URL: '' } }).remote.url,
    ).toBeNull();
  });

  it('reads remote.timeout_ms only as a YAML integer (not 5000.0 or 1e3)', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'aam-timeout-'));
    const path = join(dir, 'c.yaml');
    for (const [value, ok] of [
      ['2500', true],
      ['5000.0', false],
      ['1e3', false],
      ['"5000"', false],
    ] as const) {
      await writeFile(path, `remote:\n  timeout_ms: ${value}\n`);
      const got = await loadConfig({ path, env: {} }).then(
        (c) => c.remote.timeoutMs,
        (e: unknown) => (e as ConfigError).problems,
      );
      expect(got, value).toEqual(
        ok
          ? Number(value)
          : ['remote.timeout_ms must be a whole number of milliseconds from 100 to 60000 (line 2)'],
      );
    }
  });

  it('never reads custom terms from the environment; env booleans take any case', () => {
    expect(resolveConfig({ env: { QUIS_JUDGE_SYSTEM: 'YES' } }).judgeSystem).toBe(true);
    let problems: readonly string[] = [];
    try {
      resolveConfig({ env: { QUIS_CUSTOM_TERMS: '[{"value":"Acme CANARY","category":"ORG"}]' } });
    } catch (e) {
      problems = (e as ConfigError).problems;
    }
    expect(problems).toEqual([
      'QUIS_CUSTOM_TERMS is set, but custom terms belong in the config file (environment variables reach the processes quis starts)',
    ]);
  });

  it('rejects a term category over 256 bytes (gate-core’s limit) in every form', () => {
    const long = 'C'.repeat(257);
    for (const [file, where] of [
      [{ custom_terms: [{ value: 'CANARY-term', category: long }] }, 'custom_terms[0].category'],
      [
        { custom_terms: { default: [{ value: 'CANARY-term', category: long }] } },
        'custom_terms.default[0].category',
      ],
      [
        { custom_terms: { s: [{ value: 'CANARY-term', category: long }] } },
        'custom_terms.s[0].category',
      ],
    ] as const) {
      let problems: string[] = [];
      try {
        resolveConfig({ file });
      } catch (e) {
        problems = (e as ConfigError).problems;
      }
      expect(problems, where).toContain(`${where} is over 256 bytes`);
      expect(problems.join(' ')).not.toContain('CANARY-term');
    }
    const ok = resolveConfig({
      file: { custom_terms: [{ value: 'x', category: 'C'.repeat(256) }] },
    });
    expect(ok.customTerms[0].category.length).toBe(256);
  });

  it('rejects bad values with problems that never echo term values', () => {
    const bad = {
      fail_mode: 'sometimes',
      custom_terms: [{ value: 'TOP-SECRET-LITERAL', category: 'lowercase' }],
      extra: 1,
    };
    try {
      resolveConfig({ file: bad });
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(ConfigError);
      const message = (e as Error).message;
      expect(message).toContain('fail_mode');
      expect(message).toContain('custom_terms[0].category');
      expect(message).toContain('config has an unknown key');
      expect(message).not.toContain('extra'); // user-written keys are never echoed
      expect(message).not.toContain('TOP-SECRET-LITERAL');
    }
  });

  it('loads YAML from disk, treats a missing default file as defaults, never writes', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'aam-config-'));
    const path = join(dir, 'config.yaml');
    await writeFile(path, YAML);
    const c = await loadConfig({ path, env: {} });
    expect(c.failMode).toBe('open');
    expect(c.customTerms).toEqual([
      { value: 'Project Falcon', category: 'CODENAME' },
      { value: 'Acme Corp', category: 'ORG' },
    ]);
    const missing = await loadConfig({ env: { XDG_CONFIG_HOME: join(dir, 'nothing') } });
    expect(missing).toEqual(resolveConfig());
    await expect(loadConfig({ path: join(dir, 'nope.yaml'), env: {} })).rejects.toThrow(
      'not found',
    );
    expect(defaultConfigPath({ XDG_CONFIG_HOME: '/x' })).toBe('/x/quis/config.yaml');
  });

  it('does not leak file content through YAML parse errors', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'aam-config-'));
    const path = join(dir, 'config.yaml');
    await writeFile(path, "custom_terms: [ {value: 'sk-test-CANARY-1234' \n  : : bad");
    const error = await loadConfig({ path, env: {} }).then(
      () => undefined,
      (e: unknown) => e as Error,
    );
    expect(error).toBeInstanceOf(Error);
    expect(error!.message).not.toContain('CANARY');
  });
});

describe('parseEnvConfig', () => {
  it('leaves no key for an unset or empty variable, so the layer can be spread', () => {
    expect(parseEnvConfig({ QUIS_FAIL_MODE: 'open', QUIS_NAMES: '' })).toEqual({
      failMode: 'open',
    });
    expect(Object.keys(parseEnvConfig({}))).toEqual([]);
  });
});
