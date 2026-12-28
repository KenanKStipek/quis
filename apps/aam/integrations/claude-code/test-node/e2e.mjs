// `node test-node/e2e.mjs <quis>`: the quis mod against the real sidecar.
// quis's own tests (quis/tests/claude_plugin.rs) run it with the quis they built.
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { runAll } from './scenarios.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const quis = process.argv[2] ?? process.env.QUIS_BIN;
if (!quis) {
  console.error('usage: node test-node/e2e.mjs <path to quis>');
  process.exit(2);
}
const failed = await runAll(root, quis);
process.exit(failed === 0 ? 0 : 1);
