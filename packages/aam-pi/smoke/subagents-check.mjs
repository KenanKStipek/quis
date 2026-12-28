// Checks one smoke/subagents.sh scenario from what the mock model (and the mock hosted gate) saw:
//   node subagents-check.mjs <scenario> <requests.log> <claude-invoked file> [<gate seen file> <from>]
// (the gate's requests from index <from> on are this scenario's).
// Prints one line; exits 1 when the scenario's expectation fails. A request's agent is read from
// pi-subagents' `<active_agent name="…"/>` tag in its system prompt (none: the parent).
import { existsSync, readFileSync, readdirSync } from 'node:fs';

const [scenario, log, claudeFile, gateFile, from] = process.argv.slice(2);
const CANARY = 'sk-test-CANARY';
const requests = readFileSync(log, 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((line) => {
    const j = JSON.parse(line);
    const system = (j.messages ?? [])
      .filter((m) => m.role === 'system' || m.role === 'developer')
      .map((m) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)))
      .join('\n');
    const tools = (j.messages ?? [])
      .filter((m) => m.role === 'tool')
      .map((m) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)))
      .join('\n');
    return {
      agent: /<active_agent name="([^"]+)"/.exec(system)?.[1] ?? 'parent',
      canary: line.includes(CANARY),
      line,
      tools,
    };
  });
const by = {};
for (const r of requests) by[r.agent] = (by[r.agent] ?? 0) + 1;
const canary = requests.filter((r) => r.canary).length;
const children = requests.filter((r) => r.agent !== 'parent');
const toolText = requests.map((r) => r.tools).join('\n');
const claude = existsSync(claudeFile);
const gate = (
  gateFile && existsSync(gateFile) ? JSON.parse(readFileSync(gateFile, 'utf8')) : []
).slice(Number(from ?? 0));

const problems = [];
const expect = (ok, what) => {
  if (!ok) problems.push(what);
};
const protectedChildren = (workers, leaves = 0) => {
  expect((by.aamworker ?? 0) >= workers, `at least ${workers} aamworker request(s)`);
  expect((by.aamleaf ?? 0) >= leaves, `at least ${leaves} aamleaf request(s)`);
  expect(canary === 0, 'no request with the canary');
  expect(
    children.every((r) => /SECRET_\d+/.test(r.line)),
    "every child's request holds its own placeholder",
  );
};
const refused = (text) => {
  expect(children.length === 0, 'no child request');
  expect(canary === 0, 'no request with the canary');
  expect(toolText.includes(text), `the tool result says: ${text}`);
};
switch (scenario) {
  case 'fg':
  case 'bg':
    protectedChildren(1);
    break;
  case 'par':
  case 'chain':
    protectedChildren(2);
    break;
  case 'nest':
    protectedChildren(1, 1);
    break;
  case 'cwd':
    protectedChildren(1);
    expect(
      children.some((r) => r.line.includes('excluded/x')),
      'the child ran in the excluded folder',
    );
    break;
  case 'ext':
    refused("cannot run on runner.type='external-cli'");
    expect(!claude, 'the external CLI never started');
    break;
  case 'bad-load':
    refused('Required child extension failed to load');
    break;
  case 'bad-config':
    refused('Required child extension failed during startup');
    expect(
      toolText.includes('Archangel Michael refused to start this subagent'),
      "the child's reason reaches the parent",
    );
    break;
  case 'hybrid':
  case 'hybrid-bg': {
    protectedChildren(1);
    const terms = gate.filter((s) => s.method === 'GET' && s.path === '/v1/terms');
    expect(terms.length >= 2, 'the parent and the child each synced the terms');
    expect(gate.length > 0 && gate.every((s) => s.keyed), 'every gate request carried the key');
    expect(
      gate.some((s) => s.method === 'POST' && s.body.includes(`[child:${scenario}]`)),
      "the child's task went to the hosted gate",
    );
    expect(!gate.some((s) => s.body.includes(CANARY)), 'the gate never saw the canary');
    break;
  }
  case 'compose':
  case 'aam-first-other': {
    // A host with billion-context's first-wins registration, loaded before aam-pi (compose: the
    // child loads both) or after it (it yields: the child loads aam-pi only, as documented).
    protectedChildren(1);
    const marker = process.env.AAM_SMOKE_MARKER ?? '';
    const loads = existsSync(marker)
      ? readFileSync(marker, 'utf8').split('\n').filter(Boolean).length
      : 0;
    if (scenario === 'compose')
      expect(loads >= 1, "the child loaded the other host's extension too");
    else expect(loads === 0, 'the first-wins host yielded (its extension is not in the child)');
    expect(!toolText.includes('Archangel Michael blocked'), 'no launch was blocked');
    break;
  }
  case 'sched': {
    // pi-subagents writes the schedule into the project folder: it must hold the placeholder.
    const dir = `${process.env.AAM_SMOKE_WORK ?? ''}/.pi/subagents/schedules`;
    const files = existsSync(dir)
      ? readdirSync(dir, { recursive: true })
          .map(String)
          .filter((f) => f.endsWith('schedule.json'))
          .map((f) => readFileSync(`${dir}/${f}`, 'utf8'))
      : [];
    expect(files.length === 1, 'one schedule.json in the project folder');
    expect(
      files.every((f) => !f.includes(CANARY)),
      'the schedule holds no canary',
    );
    expect(
      files.some((f) => /SECRET_\d+/.test(f)),
      'the schedule holds the placeholder',
    );
    expect(canary === 0, 'no request with the canary');
    break;
  }
  case 'pkg-nest-bg':
    // aam-pi and pi-subagents as installed packages: the background child loads aam-pi twice (the
    // subagent entry and the ambient package); the package copy stands aside, so its guard doesn't
    // block the nested launch, and the grandchild is protected.
    protectedChildren(1, 1);
    expect(
      !requests.some((r) => r.line.includes('Archangel Michael blocked')),
      'no nested launch was blocked',
    );
    break;
  case 'mem':
  case 'mem-bg': {
    // A clean task (no map) is remembered: the parent and the child each add a conversation.
    expect((by.aamworker ?? 0) >= 1, 'an aamworker request');
    const store = process.env.AAM_SMOKE_STORE ?? '';
    const now = existsSync(store)
      ? readdirSync(store).filter((n) => /^pi-[0-9a-f]{64}\.jm$/.test(n)).length
      : 0;
    const before = Number(process.env.AAM_SMOKE_STORE_BEFORE ?? 0);
    expect(
      now - before === 2,
      `two new conversations in the store (the parent's and the child's), not ${now - before}`,
    );
    break;
  }
  case 'control':
    // The parent built with `subagents: false`: its child is unprotected, and the smoke sees it.
    expect((by.aamworker ?? 0) >= 1, 'an aamworker request');
    expect(
      children.some((r) => r.canary),
      "the unprotected child's request holds the canary",
    );
    break;
  default:
    problems.push(`unknown scenario ${scenario}`);
}
const summary = `${scenario}: requests ${JSON.stringify(by)}, with the canary ${canary}${gate.length ? `, gate requests ${gate.length}` : ''}`;
if (problems.length > 0) {
  console.log(`FAIL ${summary}: expected ${problems.join('; ')}`);
  process.exit(1);
}
console.log(`ok   ${summary}`);
