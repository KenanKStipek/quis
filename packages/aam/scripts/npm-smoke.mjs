// Installs the tarballs npm-pack.mjs made into a new scratch project, as the packages' READMEs say, and uses them with the real engine:
//
//   node packages/aam/scripts/npm-smoke.mjs <dir with the three .tgz>
//
// - @archangelmichael/aam (and /node): the bundled wasm loads, a fake key is obfuscated on the way out and
//   restored in the reply;
// - @archangelmichael/aam-ai-sdk with `ai` (its peer) and a mock model: the model never sees the key, the
//   reply comes back restored;
// - @archangelmichael/aam-pi: the entry point pi loads (`pi.extensions`) is the extension factory;
// - the packed type declarations compile for a consumer with `moduleResolution: node16`.
//
// npm installs the rest from the registry (yaml, ai, typescript and types; `ai`'s declarations need
// @types/json-schema), so it needs the network. The scratch
// project and its config folder are temporary and removed at the end; no config file of the user's
// is read. Exit 0: everything worked; 1: something did not.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const dir = resolve(process.argv[2] ?? '');
const tarballs = readdirSync(dir)
  .filter((f) => /^archangelmichael-aam(?:-ai-sdk|-pi)?-\d[\w.-]*\.tgz$/.test(f))
  .map((f) => join(dir, f));
if (tarballs.length !== 3) {
  console.error(`npm-smoke: expected the three AAM tarballs in ${dir}, found ${tarballs.length}`);
  process.exit(2);
}

const scratch = mkdtempSync(join(tmpdir(), 'aam-npm-smoke-'));
try {
  writeFileSync(
    join(scratch, 'package.json'),
    JSON.stringify({ name: 'aam-npm-smoke', private: true, type: 'module' }),
  );
  const npm = (...args) =>
    execFileSync('npm', [...args, '--no-audit', '--no-fund', '--ignore-scripts'], {
      cwd: scratch,
      stdio: ['ignore', 'ignore', 'inherit'],
    });
  npm('install', ...tarballs, 'ai@^7', 'typescript@^5', '@types/node@^22', '@types/json-schema');

  writeFileSync(
    join(scratch, 'smoke.mjs'),
    `
import assert from 'node:assert/strict';
import { generateText } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';
import { Aam, WasmEngine } from '@archangelmichael/aam';
import { loadAam, loadEngine } from '@archangelmichael/aam/node';
import { withArchangel } from '@archangelmichael/aam-ai-sdk';
import { createAamExtension } from '@archangelmichael/aam-pi';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';

const KEY = 'sk-test-CANARY-npm-smoke-0001';
const env = { XDG_CONFIG_HOME: process.env.SMOKE_CONFIG_HOME };

const aam = await loadAam({ env });
assert.ok(aam instanceof Aam);
assert.deepEqual(aam.configProblems ?? [], []);
const request = aam.request();
const sent = await request.user('deploy with ' + KEY + ' today', { newest: true });
assert.equal(sent.kind, 'text');
assert.ok(!sent.text.includes(KEY), 'the key left the machine');
assert.match(sent.text, /SECRET_1/);
assert.equal(request.restore().text('use SECRET_1'), 'use ' + KEY);
console.log('ok   @archangelmichael/aam: the bundled engine (' + (await loadEngine()).name + ') obfuscates and restores');

const wasm = createRequire(import.meta.url).resolve('@archangelmichael/aam/engine.wasm');
assert.ok((await WasmEngine.create(await readFile(wasm))) instanceof WasmEngine);
console.log('ok   @archangelmichael/aam/engine.wasm resolves to the engine');

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};
const mock = new MockLanguageModelV4({
  doGenerate: {
    content: [{ type: 'text', text: 'I will use SECRET_1.' }],
    finishReason: { unified: 'stop', raw: 'stop' },
    usage,
    warnings: [],
  },
});
const result = await generateText({
  model: withArchangel(mock, { aam: await loadAam({ env }) }),
  prompt: 'deploy with ' + KEY,
});
assert.ok(!JSON.stringify(mock.doGenerateCalls[0].prompt).includes(KEY), 'the model saw the key');
assert.equal(result.text, 'I will use ' + KEY + '.');
console.log('ok   @archangelmichael/aam-ai-sdk: the model saw a placeholder, the reply was restored');

assert.equal(typeof createAamExtension, 'function');
const pkg = JSON.parse(await readFile(new URL('./node_modules/@archangelmichael/aam-pi/package.json', import.meta.url), 'utf8'));
const entry = await import(new URL('./node_modules/@archangelmichael/aam-pi/' + pkg.pi.extensions[0], import.meta.url).href);
assert.equal(typeof entry.default, 'function');
console.log('ok   @archangelmichael/aam-pi: pi.extensions names the extension factory');
`,
  );
  writeFileSync(
    join(scratch, 'consumer.ts'),
    `import { Aam, type Verdict } from '@archangelmichael/aam';
import { loadAam } from '@archangelmichael/aam/node';
import { archangelMiddleware } from '@archangelmichael/aam-ai-sdk';
import { createAamExtension, type PiAPI } from '@archangelmichael/aam-pi';
export const used: [typeof Aam, Verdict | null, typeof loadAam, typeof archangelMiddleware, typeof createAamExtension, PiAPI | null] =
  [Aam, null, loadAam, archangelMiddleware, createAamExtension, null];
`,
  );
  writeFileSync(
    join(scratch, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        strict: true,
        module: 'node16',
        moduleResolution: 'node16',
        target: 'es2022',
        noEmit: true,
        types: ['node'],
      },
      files: ['consumer.ts'],
    }),
  );
  const config = mkdtempSync(join(tmpdir(), 'aam-npm-smoke-config-'));
  try {
    execFileSync(process.execPath, ['smoke.mjs'], {
      cwd: scratch,
      stdio: 'inherit',
      env: { ...process.env, SMOKE_CONFIG_HOME: config },
    });
  } finally {
    rmSync(config, { recursive: true, force: true });
  }
  execFileSync(process.execPath, [join(scratch, 'node_modules/typescript/bin/tsc'), '-p', '.'], {
    cwd: scratch,
    stdio: 'inherit',
  });
  console.log('ok   the type declarations compile for a node16 consumer');
  console.log('npm-smoke: the packed packages install and work');
} catch (e) {
  console.error(`npm-smoke: FAILED: ${e instanceof Error ? e.message : e}`);
  process.exitCode = 1;
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
