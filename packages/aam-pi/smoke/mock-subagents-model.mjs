// A loopback OpenAI-compatible chat server for smoke/subagents.sh: it plays a parent pi session that
// delegates through pi-subagents, and the children it starts. Logs every request body (one per line)
// to argv[2] and writes its port (the OS picks one) to argv[3]. Never a real model.
//
// Who is asking is read from the request: a child's system prompt carries pi-subagents'
// `<active_agent name="…"/>` tag. The token the model "uses" is the first `SECRET_n` it was sent
// (what AAM made of the canary), else the canary itself (an unprotected request), else NONE.
//   parent, not delegated yet → a `subagent` call for the scenario in its prompt ([scenario:…]):
//                                 foreground (`async: false`) unless the scenario is a background one
//   parent after that           → a final text
//   aamworker                   → a text naming the token; with [nest] in its task, first a
//                                 `subagent` call of its own (aamleaf)
//   aamleaf                     → a text naming the token
// It exits on its own after 15 minutes (a bound; smoke/subagents.sh stops it by PID).
import { appendFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';

const [log, portFile] = process.argv.slice(2);
const base = { id: 'mock-sub', object: 'chat.completion.chunk', created: 0, model: 'mock' };
const usage = { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 };
const sse = (res, chunks) => {
  res.writeHead(200, { 'content-type': 'text/event-stream' });
  for (const c of chunks) res.write(`data: ${JSON.stringify(c)}\n\n`);
  res.end('data: [DONE]\n\n');
};
const text = (content) => [
  { ...base, choices: [{ index: 0, delta: { role: 'assistant', content }, finish_reason: null }] },
  { ...base, choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage },
];
const call = (name, args, content = '') => [
  {
    ...base,
    choices: [{ index: 0, delta: { role: 'assistant', content }, finish_reason: null }],
  },
  {
    ...base,
    choices: [
      {
        index: 0,
        delta: {
          tool_calls: [
            {
              index: 0,
              id: `call_${Math.random().toString(36).slice(2, 10)}`,
              type: 'function',
              function: { name, arguments: JSON.stringify(args) },
            },
          ],
        },
        finish_reason: null,
      },
    ],
  },
  { ...base, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage },
];
const contentText = (m) =>
  typeof m?.content === 'string'
    ? m.content
    : Array.isArray(m?.content)
      ? m.content.map((p) => (typeof p?.text === 'string' ? p.text : '')).join('\n')
      : '';

const server = createServer((req, res) => {
  let body = '';
  req.on('data', (d) => (body += d));
  req.on('end', () => {
    appendFileSync(log, body.replace(/\n/g, ' ') + '\n');
    let j;
    try {
      j = JSON.parse(body);
    } catch {
      res.writeHead(400).end();
      return;
    }
    const msgs = j.messages ?? [];
    const system = msgs
      .filter((m) => m.role === 'system' || m.role === 'developer')
      .map(contentText)
      .join('\n');
    const users = msgs
      .filter((m) => m.role === 'user')
      .map(contentText)
      .join('\n');
    const last = msgs[msgs.length - 1];
    const all = JSON.stringify(msgs);
    const token =
      /SECRET_\d+/.exec(users)?.[0] ?? /sk-test-CANARY-[A-Za-z0-9]+/.exec(users)?.[0] ?? 'NONE';
    const agent = /<active_agent name="([^"]+)"/.exec(system)?.[1];
    const toolDone = last?.role === 'tool';
    if (agent === 'aamleaf') return sse(res, text(`leaf done with ${token}`));
    if (agent === 'aamworker') {
      if (users.includes('[nest]') && !toolDone)
        return sse(
          res,
          call('subagent', {
            agent: 'aamleaf',
            task: `leaf: use ${token} [child:nest-leaf]`,
            async: false,
          }),
        );
      return sse(res, text(`worker done with ${token}`));
    }
    if (agent !== undefined) return sse(res, text('ok'));
    // The parent delegates once; afterwards (a tool result, pi-subagents' completion notice) it ends.
    const delegated = msgs.some((m) => m.role === 'assistant' && Array.isArray(m.tool_calls));
    if (toolDone || delegated) return sse(res, text(`parent done; the child answered`));
    const scenario = /\[scenario:([a-z-]+)\]/.exec(users)?.[1] ?? 'none';
    const task = `deploy with ${token} [child:${scenario}]`;
    switch (scenario) {
      case 'fg':
      case 'compose':
      case 'aam-first-other':
      case 'mem':
      case 'bad-load':
      case 'bad-config':
      case 'control':
      case 'hybrid':
      case 'cwd':
        return sse(
          res,
          call('subagent', {
            agent: 'aamworker',
            task,
            async: false,
            ...(scenario === 'cwd' ? { cwd: process.env.AAM_SMOKE_EXCLUDED_CWD } : {}),
          }),
        );
      case 'bg':
      case 'mem-bg':
      case 'hybrid-bg':
        return sse(res, call('subagent', { agent: 'aamworker', task, async: true }));
      case 'par':
        return sse(
          res,
          call('subagent', {
            async: false,
            tasks: [
              { agent: 'aamworker', task: `${task} A` },
              { agent: 'aamworker', task: `${task} B` },
            ],
          }),
        );
      case 'chain': {
        const script = [
          '```js workflow',
          `const one = await runs.run("one", { agent: "aamworker", task: "step one: ${task}" });`,
          `return (await runs.run("two", { agent: "aamworker", task: "step two after: " + one.output })).output;`,
          '```',
        ].join('\n');
        return sse(res, call('subagent_workflow', { async: false }, `${script}\n`));
      }
      case 'sched': {
        // A schedule an hour from now (it doesn't fire during the smoke).
        const script = [
          '```js workflow',
          `return (await runs.run("one", { agent: "aamworker", task: "scheduled: ${task}" })).output;`,
          '```',
        ].join('\n');
        return sse(
          res,
          call('subagent_schedule', { op: 'create', at: '+1h', name: 'smoke' }, `${script}\n`),
        );
      }
      case 'pkg-nest-bg':
        return sse(
          res,
          call('subagent', { agent: 'aamworker', task: `${task} [nest]`, async: true }),
        );
      case 'nest':
        return sse(
          res,
          call('subagent', { agent: 'aamworker', task: `${task} [nest]`, async: false }),
        );
      case 'ext':
        return sse(res, call('subagent', { agent: 'claude-code', task, async: true }));
      default:
        return sse(res, text(`no scenario (${all.length} bytes)`));
    }
  });
});
server.listen(0, '127.0.0.1', () => {
  writeFileSync(portFile, String(server.address().port));
  console.log('mock listening');
});
setTimeout(() => process.exit(0), 15 * 60 * 1000).unref?.();
