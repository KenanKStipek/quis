// An Agent SDK host for test_live.py: `node sdk_host.mjs <sdk.mjs> <claude> <cwd> <mode> <prompt>...`.
// It runs one query per prompt, passing its own environment at call time, as pi's Claude connection
// does (`env: ccChildEnv(process.env)`), so the Claude Code it starts is its child.
//
//   inherit  the environment as given (a marker set by another process: a script or a runner pi started)
//   main     AAM for pi's window around every call: AAM_PROTECTED_BY=aam-pi:<this pid>
//   window   the window around the first call only, closed before the next, which stands for a
//            foreground subagent's call that pi makes in the same process after the reply
const [, , sdkPath, claude, cwd, mode, ...prompts] = process.argv;
const { query } = await import(sdkPath);

for (const [i, prompt] of prompts.entries()) {
  const open = mode === 'main' || (mode === 'window' && i === 0);
  if (open) process.env.AAM_PROTECTED_BY = `aam-pi:${process.pid}`;
  try {
    const q = query({
      prompt,
      options: {
        cwd,
        pathToClaudeCodeExecutable: claude,
        env: { ...process.env },
        settingSources: ['user'],
        maxTurns: 1,
        permissionMode: 'default',
      },
    });
    for await (const m of q) {
      if (m.type === 'result')
        console.log(`result ${i} ${m.subtype} ${JSON.stringify(m.result ?? '')}`);
      else if (m.type === 'system' && typeof m.content === 'string')
        console.log(`system ${i} ${m.content}`);
    }
  } finally {
    if (open) delete process.env.AAM_PROTECTED_BY;
  }
}
