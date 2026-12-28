// Popup: counts only. It asks the active tab's content script for its status (which runs the
// adapter self-test again); nothing is read from or written to storage, and no value ever reaches
// this page. "Copy diagnostics" copies the self-test and versions as JSON (diagnostics.ts).

import { describeGroup, GROUPS } from '../content/selftest.js';
import { ext } from '../shared/api.js';
import { SHORT } from '../shared/groups.js';
import type { TabStatus } from '../shared/messages.js';
import { browserInfo, buildDiagnostics } from './diagnostics.js';

const $ = (id: string) => document.getElementById(id)!;

function row(label: string, value: string | number, tone?: string): HTMLElement {
  const li = document.createElement('li');
  const l = document.createElement('span');
  l.textContent = label;
  const v = document.createElement('span');
  v.className = 'mono' + (tone ? ` ${tone}` : '');
  v.textContent = String(value);
  li.append(l, v);
  return li;
}

const NOT_PROTECTED: Record<Exclude<TabStatus['protection'], 'protected' | 'idle'>, string> = {
  'no-composer':
    "the message box was not found. Sends from a box it doesn't recognise are blocked where it can tell",
  'no-send-button': 'the send button was not found. Sends from the message box are held back',
  'no-rewrite':
    "the message box does not take Archangel Michael's edits. Sends from the message box are held back",
  'rewrite-refused':
    'the message box refused one of its edits. Prompts that need placeholders are held back',
};

/** One row per self-test group (our labels and pass / fail / pending), then each failure in words. */
export function renderSelfTest(status: TabStatus | undefined, list: HTMLElement) {
  list.replaceChildren();
  if (!status) return;
  const { groups } = status.selfTest;
  for (const g of GROUPS) {
    const { state, required } = groups[g];
    const tone = state === 'fail' ? (required ? 'ruby' : 'topaz') : state === 'pass' ? '' : 'dim';
    list.append(row(SHORT[g] + (required ? '' : ' (optional)'), state, tone));
  }
  for (const g of status.selfTest.failing) {
    const li = document.createElement('li');
    li.className = 'warn';
    li.textContent = `${describeGroup(g)[0].toUpperCase()}${describeGroup(g).slice(1)}.`;
    list.append(li);
  }
}

export function render(status: TabStatus | undefined, list: HTMLElement, state: HTMLElement) {
  list.replaceChildren();
  if (!status) {
    state.textContent = "Open ChatGPT or Claude to see this tab's counts.";
    return;
  }
  const obfuscated = Object.entries(status.obfuscated);
  const total = obfuscated.reduce((n, [, c]) => n + c, 0);
  const site =
    status.site === 'chatgpt' ? 'ChatGPT' : status.site === 'claude' ? 'Claude' : status.site;
  state.textContent =
    status.protection === 'protected'
      ? `Watching ${site}. Judged on this device.`
      : status.protection === 'idle'
        ? `Watching ${site}. No message box on this page: nothing to judge here.`
        : `This page is not protected: ${NOT_PROTECTED[status.protection]}.`;
  list.append(
    row('Prompts judged', status.judged),
    row('Rejected', status.rejected, status.rejected ? 'ruby' : ''),
    row('Censored', status.censored, status.censored ? 'topaz' : ''),
    row('Redacted', status.redacted, status.redacted ? 'topaz' : ''),
    row('Values obfuscated', total, total ? 'sapphire' : ''),
  );
  for (const [category, n] of obfuscated) list.append(row(`  ${category}`, n, 'sapphire'));
  list.append(row('Restored on screen', status.restored));
  if (status.engineErrors) list.append(row('Engine errors', status.engineErrors, 'topaz'));
  for (const [kind, n] of Object.entries(status.engine?.failures ?? {}))
    if (n) list.append(row(`  ${kind}`, n, 'topaz'));
  if (status.engine?.compileMs != null)
    list.append(row('Engine start (ms)', Math.round(status.engine.compileMs)));
  if (status.engine?.lastJudgeMs != null)
    list.append(row('Last judgment (ms)', Math.round(status.engine.lastJudgeMs)));
  if (status.restoreUnavailable) {
    const note = document.createElement('li');
    note.className = 'warn';
    note.textContent =
      "Some placeholders on this page can't be restored: their originals were lost on reload (never stored).";
    list.append(note);
  }
  if (!status.selectorsVerified) {
    const warn = document.createElement('li');
    warn.className = 'warn';
    warn.textContent =
      "This site's page selectors have not been confirmed against the live site yet.";
    list.append(warn);
  }
}

async function fetchStatus(): Promise<TabStatus | undefined> {
  const api = ext();
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  if (tab?.id === undefined) return undefined;
  try {
    return await api.tabs.sendMessage<{ kind: 'aam.status' }, TabStatus | undefined>(tab.id, {
      kind: 'aam.status',
    });
  } catch {
    return undefined; // no content script on this page
  }
}

async function main() {
  const api = ext();
  let status = await fetchStatus();
  const show = () => {
    render(status, $('counts'), $('state'));
    renderSelfTest(status, $('groups'));
  };
  show();
  $('run').addEventListener('click', () => {
    void fetchStatus().then((s) => {
      status = s;
      show();
      $('copied').textContent = s ? 'Self-test run again.' : 'No supported tab to test.';
    });
  });
  $('copy').addEventListener('click', () => {
    void (async () => {
      const diagnostics = buildDiagnostics(status, {
        extensionVersion: api.runtime.getManifest().version,
        browser: await browserInfo(api, navigator),
      });
      const json = JSON.stringify(diagnostics, null, 2);
      const box = $('diagnostics') as HTMLTextAreaElement;
      box.value = json;
      try {
        await navigator.clipboard.writeText(json);
        $('copied').textContent = 'Diagnostics copied: no page text, no prompts.';
      } catch {
        ($('details') as HTMLDetailsElement).open = true;
        box.select();
        $('copied').textContent = 'Copy the diagnostics below (Cmd/Ctrl+C).';
      }
    })();
  });
}

if (typeof document !== 'undefined' && document.getElementById('counts')) void main();
