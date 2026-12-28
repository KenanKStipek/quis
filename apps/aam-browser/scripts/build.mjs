// Builds the unpacked extension directories:
//   dist/chrome    Chrome / Chromium (MV3 service worker)
//   dist/firefox   Firefox (MV3 event page + gecko id)
// `--e2e` adds the local fixture page to the content-script matches and, through the
// __AAM_E2E__ define, its site adapter (src/sites/index.ts; shipped builds have only chatgpt
// and claude); it is only for scripts/e2e.mjs and writes to dist/e2e/ instead. The e2e build
// runs the real gate-core engine. `--out <dir>` writes elsewhere (tests). Every target carries
// NOTICE: gate-core's personal-name lexicon ships in the engine, with its attributions; and
// THIRD_PARTY_NOTICES, the notices of the engine's crates and of any bundled npm package (generated
// by packaging/notices/notices.py; test/notice.test.ts checks it lists what esbuild bundles).
import { build } from 'esbuild';
import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { icon } from './icons.mjs';
import { manifest } from './manifest.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const e2e = process.argv.includes('--e2e');
const outArg = process.argv.indexOf('--out');
const out =
  outArg === -1 ? join(root, e2e ? 'dist/e2e' : 'dist') : resolve(process.argv[outArg + 1]);
const pkg = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
const wasm = join(root, 'node_modules/@archangelmichael/aam/wasm/aam_engine.wasm');
const notice = join(root, 'node_modules/@archangelmichael/aam/NOTICE');
const thirdParty = join(root, 'THIRD_PARTY_NOTICES');

async function bundle(dir) {
  const common = {
    bundle: true,
    format: 'iife',
    target: 'es2022',
    minify: false,
    sourcemap: false,
    logLevel: 'warning',
    define: { __AAM_E2E__: String(e2e) },
    // The bundles name their sources relative to this folder (comments): the same bytes from any
    // working directory, so a store reviewer's rebuild matches (scripts/package.mjs).
    absWorkingDir: root,
  };
  await build({
    ...common,
    entryPoints: [join(root, 'src/content/index.ts')],
    outfile: join(dir, 'content.js'),
  });
  await build({
    ...common,
    entryPoints: [join(root, 'src/background.ts')],
    outfile: join(dir, 'background.js'),
  });
  await build({
    ...common,
    entryPoints: [join(root, 'src/popup/popup.ts')],
    outfile: join(dir, 'popup.js'),
  });
}

await rm(out, { recursive: true, force: true }); // a normal build also clears dist/e2e
for (const target of ['chrome', 'firefox']) {
  const dir = join(out, target);
  await mkdir(join(dir, 'icons'), { recursive: true });
  await bundle(dir);
  await cp(join(root, 'static/popup.html'), join(dir, 'popup.html'));
  await cp(join(root, 'static/popup.css'), join(dir, 'popup.css'));
  await cp(wasm, join(dir, 'aam_engine.wasm'));
  await cp(notice, join(dir, 'NOTICE'));
  await cp(thirdParty, join(dir, 'THIRD_PARTY_NOTICES'));
  for (const size of [16, 32, 48, 128])
    await writeFile(join(dir, 'icons', `${size}.png`), icon(size));
  await writeFile(
    join(dir, 'manifest.json'),
    JSON.stringify(
      manifest(target, { version: pkg.version, homepage: pkg.homepage, e2e }),
      null,
      2,
    ) + '\n',
  );
  console.log(`built ${dir}`);
}
