// A loopback OpenAI-compatible chat server for the pi smoke. Logs every request body (one per line)
// to argv[2] and writes the port it listens on (port 0: the OS picks one) to argv[3].
//   summarization requests (pi's summarizer system prompt) → a text-only summary naming the placeholder
//   last message is a tool result             → a final text answer
//   otherwise                                 → some text and a bash tool call
import { createServer } from 'node:http';
import { appendFileSync, writeFileSync } from 'node:fs';
const [log, portFile] = process.argv.slice(2);
const sse = (res, chunks) => {
  res.writeHead(200, { 'content-type': 'text/event-stream' });
  for (const c of chunks) res.write(`data: ${JSON.stringify(c)}\n\n`);
  res.end('data: [DONE]\n\n');
};
const base = { id: 'mock-1', object: 'chat.completion.chunk', created: 0, model: 'mock' };
const usage = { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 };
const text = (content, finish = 'stop') => [
  { ...base, choices: [{ index: 0, delta: { role: 'assistant', content }, finish_reason: null }] },
  { ...base, choices: [{ index: 0, delta: {}, finish_reason: finish }], usage },
];
const server = createServer((req, res) => {
  let body = '';
  req.on('data', (d) => (body += d));
  req.on('end', () => {
    appendFileSync(log, body + '\n');
    let j;
    try {
      j = JSON.parse(body);
    } catch {
      res.writeHead(400).end();
      return;
    }
    const msgs = j.messages ?? [];
    const last = msgs[msgs.length - 1];
    const all = JSON.stringify(msgs);
    const ph = /SECRET_\d+/.exec(all)?.[0] ?? 'NONE';
    if (all.includes('context summarization assistant')) {
      sse(res, text(`## Goal\nDeploy with ${ph}.`));
    } else if (last?.role === 'tool') {
      sse(res, text(`All done, ${ph} is handled.`));
    } else {
      const args = JSON.stringify({ command: `echo token=${ph}` });
      sse(res, [
        {
          ...base,
          choices: [
            {
              index: 0,
              delta: { role: 'assistant', content: `Using ${ph} now. ` },
              finish_reason: null,
            },
          ],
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
                    id: 'call_1',
                    type: 'function',
                    function: { name: 'bash', arguments: args },
                  },
                ],
              },
              finish_reason: null,
            },
          ],
        },
        { ...base, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage },
      ]);
    }
  });
});
server.listen(0, '127.0.0.1', () => {
  writeFileSync(portFile, String(server.address().port));
  console.log('mock listening');
});
