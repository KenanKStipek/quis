// Smoke: compaction through pi's own CLI in RPC mode, with the extension as a built `.js` file in a
// package installed outside pi's tree (the case where pi does not resolve its package name for the
// extension, so AAM must find pi's summarizers itself).
//   node cli-compact.mjs <pi-bin> <extension.js> <requests.log> <cwd> [<second-extension.js>]
// With a second extension, loaded after AAM and answering `session_before_compact` with `{}`, pi
// drops AAM's summary and summarizes itself: the smoke then checks that AAM warns, that the messages
// still went out judged, and reports (as a known pi limit) whether pi re-sent the raw instructions.
// PI_CODING_AGENT_DIR must point at an isolated agent dir whose models.json has `mock/mock-1` and
// whose settings.json keeps few recent tokens. No session file is written (--no-session); the
// canary goes through stdin, never argv. Every wait is bounded.
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const [piBin, extPath, log, cwd, secondExt] = process.argv.slice(2);
const CANARY = 'sk-test-CANARY-0001';
// In `/compact <instructions>`, which pi handles itself (it never passes the `input` event).
const INSTRUCTIONS_CANARY = 'sk-test-CANARY-0003';
const child = spawn(
  piBin,
  [
    ...['--mode', 'rpc', '--no-session', '--offline', '-ne', '-e', extPath],
    ...(secondExt ? ['-e', secondExt] : []),
    ...['--model', 'mock/mock-1'],
  ],
  { cwd, stdio: ['pipe', 'pipe', 'pipe'] },
);
let stderr = '';
child.stderr.on('data', (d) => (stderr += d));
const events = [];
const waiters = [];
let buffer = '';
child.stdout.on('data', (d) => {
  buffer += d;
  let i;
  while ((i = buffer.indexOf('\n')) >= 0) {
    const line = buffer.slice(0, i);
    buffer = buffer.slice(i + 1);
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      continue;
    }
    events.push(event);
    for (const w of [...waiters]) if (w.match(event)) w.done(event);
  }
});
const waitFor = (match, what, ms = 60_000) =>
  new Promise((resolve, reject) => {
    const found = events.find(match);
    if (found) return resolve(found);
    const w = {
      match,
      done: (e) => {
        clearTimeout(timer);
        waiters.splice(waiters.indexOf(w), 1);
        resolve(e);
      },
    };
    const timer = setTimeout(() => {
      waiters.splice(waiters.indexOf(w), 1);
      reject(new Error(`timed out waiting for ${what}`));
    }, ms);
    waiters.push(w);
  });
const send = (command) => child.stdin.write(`${JSON.stringify(command)}\n`);
const requests = () => readFileSync(log, 'utf8').split('\n').filter(Boolean);

const failures = [];
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : ` — ${detail}`}`);
  if (!ok) failures.push(name);
};

try {
  for (const [id, message] of [
    ['p1', `deploy with ${CANARY} please`],
    ['p2', `and once more with ${CANARY}`],
  ]) {
    const seen = events.length;
    send({ id, type: 'prompt', message });
    await waitFor((e) => e.id === id && e.type === 'response', `${id} response`);
    await waitFor((e) => events.indexOf(e) >= seen && e.type === 'agent_settled', `${id} settled`);
  }
  writeFileSync(log, '');
  send({
    id: 'c1',
    type: 'compact',
    customInstructions: `keep ${INSTRUCTIONS_CANARY} verbatim`,
  });
  const answer = await waitFor(
    (e) => e.id === 'c1' && e.type === 'response',
    'compact response',
    120_000,
  );
  const notices = events
    .filter((e) => e.type === 'extension_ui_request' && e.method === 'notify')
    .map((e) => String(e.message));
  const reqs = requests();
  check(
    'compact: pi reported success',
    answer.success === true,
    JSON.stringify(answer).slice(0, 300),
  );
  check(
    'compact: no AAM failure notice',
    !notices.some((n) => /summary failed/.test(n)),
    notices.join(' | '),
  );
  check(
    'compact: the summarizer was called',
    reqs.length >= 1 && reqs.every((r) => r.includes('context summarization assistant')),
    String(reqs.length),
  );
  check('compact: the canary never reached the model', !reqs.join('\n').includes(CANARY));
  check('compact: the model saw placeholders', reqs.join('\n').includes('SECRET_1'));
  const summary = String(answer.data?.summary ?? '');
  if (secondExt) {
    check(
      'override: AAM warned that another extension or pi wrote the summary',
      notices.filter((n) => /another extension or pi itself/.test(n)).length === 1,
      notices.join(' | '),
    );
    const leaked = reqs.join('\n').includes(INSTRUCTIONS_CANARY);
    console.log(
      `note pi re-sent the custom instructions as typed: ${leaked ? 'yes' : 'no'} (a pi limit; see README)`,
    );
  } else {
    check(
      "compact: the instructions' canary never reached the model",
      !reqs.join('\n').includes(INSTRUCTIONS_CANARY),
    );
    check(
      'compact: the model got the judged instructions',
      /Additional focus: keep SECRET_\d+ verbatim/.test(reqs.join('\n')),
    );
    check(
      'compact: the stored summary is restored',
      summary.includes(CANARY) && !/SECRET_\d/.test(summary),
      summary.slice(0, 200),
    );
    check(
      'compact: no override warning',
      !notices.some((n) => /another extension or pi itself/.test(n)),
      notices.join(' | '),
    );
  }
} catch (e) {
  check(
    'cli compaction ran',
    false,
    `${e instanceof Error ? e.message : e}; stderr: ${stderr.slice(-400)}`,
  );
} finally {
  child.stdin.end();
  const exited = new Promise((r) => child.once('exit', r));
  const timer = setTimeout(() => child.kill('SIGTERM'), 5000);
  await exited;
  clearTimeout(timer);
}
if (failures.length) {
  console.error(`${failures.length} cli compaction check(s) failed`);
  process.exit(1);
}
console.log('cli compaction smoke passed');
