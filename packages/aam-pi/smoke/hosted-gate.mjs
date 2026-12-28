// The repository's mock hosted gate (packages/aam/src/testing-node.ts, compiled by smoke/subagents.sh
// into a scratch directory) on a loopback port, for smoke/subagents.sh's hybrid scenario:
//   node hosted-gate.mjs <compiled dir> <port file> <seen file>
// Writes its origin's port to <port file>, and every request it saw (method, path, whether the
// Authorization header carried the expected key, the body) to <seen file>, rewritten every 100 ms.
// The key it expects is AAM_SMOKE_GATE_KEY's (a fake). It exits on its own after 15 minutes (a
// bound; the smoke stops it by PID).
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [dir, portFile, seenFile] = process.argv.slice(2);
const key = process.env.AAM_SMOKE_GATE_KEY ?? '';
const { startMockHostedGate } = await import(pathToFileURL(join(dir, 'testing-node.js')).href);
const gate = await startMockHostedGate();
writeFileSync(portFile, new URL(gate.origin).port);
let written = -1;
const dump = () => {
  if (gate.seen.length === written) return;
  written = gate.seen.length;
  const seen = gate.seen.map((s) => ({
    method: s.method,
    path: s.path,
    keyed: s.headers.authorization === `Bearer ${key}`,
    body: s.body,
  }));
  writeFileSync(seenFile, `${JSON.stringify(seen)}\n`);
};
setInterval(dump, 100);
setTimeout(() => process.exit(0), 15 * 60 * 1000).unref();
