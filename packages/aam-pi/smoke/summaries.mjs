// Smoke: /tree branch summaries and compaction through the installed pi's SDK, offline.
//   node summaries.mjs <pi-package-dir> <extension.ts> <requests.log> <cwd>
// PI_CODING_AGENT_DIR must point at an isolated agent dir whose models.json has `mock/mock-1`.
// The session is in memory (nothing is written to disk); the extension is loaded by pi's own
// loader, which finds pi's summarizers as it would in the CLI (smoke/packed.sh runs it on the
// packed extension, with pi found through PI_MANAGED_INSTALL_ROOT).
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [piDir, extPath, log, cwd] = process.argv.slice(2);
const CANARY = 'sk-test-CANARY-0001';
// In the custom summary instructions, which never pass pi's `input` event.
const INSTRUCTIONS_CANARY = 'sk-test-CANARY-0003';
const pi = await import(join(piDir, 'dist/index.js'));
const {
  createAgentSession,
  DefaultResourceLoader,
  ModelRuntime,
  SessionManager,
  SettingsManager,
  getAgentDir,
} = pi;

const agentDir = getAgentDir();
const settingsManager = SettingsManager.inMemory({ compaction: { keepRecentTokens: 1 } });
const resourceLoader = new DefaultResourceLoader({
  cwd,
  agentDir,
  settingsManager,
  additionalExtensionPaths: [extPath],
  noSkills: true,
  noPromptTemplates: true,
  noContextFiles: true,
});
await resourceLoader.reload();
const modelRuntime = await ModelRuntime.create();
const model = modelRuntime.getModel('mock', 'mock-1');
const { session } = await createAgentSession({
  cwd,
  agentDir,
  model,
  modelRuntime,
  resourceLoader,
  settingsManager,
  sessionManager: SessionManager.inMemory(cwd),
});
const notices = [];
await session.bindExtensions({
  uiContext: undefined,
  onError: (e) => notices.push(String(e?.error ?? e)),
});

const requests = () => readFileSync(log, 'utf8').split('\n').filter(Boolean);
const failures = [];
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : ` — ${detail}`}`);
  if (!ok) failures.push(name);
};

try {
  await session.prompt(`deploy with ${CANARY} please`);
  const firstUser = session.sessionManager
    .getEntries()
    .find((e) => e.type === 'message' && e.message.role === 'user');
  await session.prompt(`and once more with ${CANARY}`);

  writeFileSync(log, '');
  const tree = await session.navigateTree(firstUser.id, {
    summarize: true,
    customInstructions: `mention ${INSTRUCTIONS_CANARY}`,
  });
  const branchSummary = session.sessionManager
    .getEntries()
    .find((e) => e.type === 'branch_summary');
  const treeReqs = requests();
  check('tree: navigation went through', tree.cancelled === false, JSON.stringify(tree));
  check(
    'tree: the summarizer was called once',
    treeReqs.length === 1 && treeReqs[0].includes('context summarization assistant'),
    String(treeReqs.length),
  );
  check('tree: the canary never reached the model', !treeReqs.join('\n').includes(CANARY));
  check(
    "tree: the instructions' canary never reached the model",
    !treeReqs.join('\n').includes(INSTRUCTIONS_CANARY) &&
      /Additional focus: mention SECRET_\d+/.test(treeReqs.join('\n')),
  );
  check('tree: the model saw placeholders', treeReqs.join('\n').includes('SECRET_1'));
  check(
    'tree: the stored summary is restored',
    branchSummary?.summary.includes(CANARY) && !/SECRET_\d/.test(branchSummary.summary),
    branchSummary?.summary,
  );

  await session.prompt(`a new branch with ${CANARY}`);
  await session.prompt('and a follow-up');
  writeFileSync(log, '');
  await session.compact(`keep ${INSTRUCTIONS_CANARY} verbatim`);
  const compaction = session.sessionManager.getEntries().find((e) => e.type === 'compaction');
  const compactReqs = requests();
  check(
    'compact: the summarizer was called',
    compactReqs.length >= 1 &&
      compactReqs.every((r) => r.includes('context summarization assistant')),
    String(compactReqs.length),
  );
  check('compact: the canary never reached the model', !compactReqs.join('\n').includes(CANARY));
  check(
    "compact: the instructions' canary never reached the model",
    !compactReqs.join('\n').includes(INSTRUCTIONS_CANARY) &&
      /Additional focus: keep SECRET_\d+ verbatim/.test(compactReqs.join('\n')),
  );
  check(
    'compact: the stored summary is restored',
    compaction?.summary.includes(CANARY) && !/SECRET_\d/.test(compaction.summary),
    compaction?.summary,
  );
} finally {
  session.dispose();
}
if (notices.length) console.log(`extension errors: ${notices.length}`);
if (failures.length) {
  console.error(`${failures.length} summary check(s) failed`);
  process.exit(1);
}
console.log('summaries smoke passed');
