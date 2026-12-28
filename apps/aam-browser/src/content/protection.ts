// Watches the adapter self-test (selftest.ts) as the page changes, and keeps the "not protected"
// banner up while a required group fails: no composer, text in the composer but no send button,
// or an insert-text path that is missing or refused a rewrite. While one fails, sends from the
// message box are held back (intercept.ts). A grace period keeps the banner from flashing while a
// single-page app renders; optional groups (restore only) get a longer one, and never the banner.
// Once a failure has outlasted its grace period — or a settled one clears — `onSettled` is told
// which groups fail (the toolbar badge); never before the first failure, never twice in a row the same.

import type { Banner } from './banner.js';
import { REQUIRED, type GroupName, type SelfTestReport } from './selftest.js';

export type Protection =
  'protected' | 'idle' | 'no-composer' | 'no-send-button' | 'no-rewrite' | 'rewrite-refused';

export interface SettledSelfTest {
  failing: GroupName[];
  blocking: boolean;
}

export interface ProtectionMonitor {
  dispose(): void;
}

export function protectionOf(report: SelfTestReport): Protection {
  const { composer, submit, editor } = report.groups;
  if (composer.state === 'fail') return 'no-composer';
  if (composer.state === 'pending') return 'idle';
  if (submit.state === 'fail') return 'no-send-button';
  if (editor.state === 'fail') return editor.usable ? 'rewrite-refused' : 'no-rewrite';
  return 'protected';
}

const BANNER: Record<Exclude<Protection, 'protected' | 'idle'>, string> = {
  'no-composer':
    "It can't find this site's message box, so it can't judge what you send here — the site may have changed. " +
    "Sending from a box it doesn't recognise is blocked where it can tell; anything else goes out unjudged. Reload the page, or update the extension.",
  'no-send-button':
    "It can't find this site's send button — the site may have changed — so sends from the message box are held back. " +
    'Reload the page, or update the extension.',
  'no-rewrite':
    "This site's message box does not take its edits, so it can't replace secrets with placeholders, and sends from the message box are held back. " +
    'Reload the page, or update the extension.',
  'rewrite-refused':
    "This site's message box refused one of its edits, so prompts that need placeholders are held back; others still go out after judging. " +
    'Reload the page, or update the extension.',
};

/** Optional groups only affect restore: wait this many grace periods before reporting them. */
const OPTIONAL_GRACE = 4;

export function watchProtection(
  doc: Document,
  selfTest: () => SelfTestReport,
  banner: Banner,
  delayMs = 2500,
  onSettled?: (settled: SettledSelfTest) => void,
): ProtectionMonitor {
  const win = doc.defaultView!;
  const since = new Map<GroupName, number>();
  let reported = '';
  let shown: Protection = 'protected';
  let wake: ReturnType<typeof setTimeout> | undefined;
  let scheduled: ReturnType<typeof setTimeout> | undefined;

  const graceOf = (g: GroupName) => (REQUIRED.includes(g) ? delayMs : delayMs * OPTIONAL_GRACE);

  const check = () => {
    scheduled = undefined;
    clearTimeout(wake);
    wake = undefined;
    const report = selfTest();
    const now = Date.now();
    for (const g of since.keys()) if (!report.failing.includes(g)) since.delete(g);
    let next = Infinity;
    const settled: GroupName[] = [];
    for (const g of report.failing) {
      if (!since.has(g)) since.set(g, now);
      const due = since.get(g)! + graceOf(g);
      if (due <= now) settled.push(g);
      else next = Math.min(next, due);
    }
    if (next !== Infinity) wake = setTimeout(check, next - now);

    const state = protectionOf(report);
    const blocking = settled.some((g) => REQUIRED.includes(g));
    const show = blocking && state !== 'idle' ? state : 'protected';
    if (show !== shown || (show !== 'protected' && !banner.shown())) {
      shown = show;
      if (show === 'protected') banner.hide();
      else banner.show('This page is not protected by Archangel Michael.', BANNER[show]);
    }

    const key = settled.join(',');
    if (key !== reported) {
      reported = key;
      onSettled?.({ failing: settled, blocking });
    }
  };
  const schedule = () => {
    if (scheduled === undefined) scheduled = setTimeout(check, 100);
  };

  const observer = new win.MutationObserver(schedule);
  observer.observe(doc.documentElement, { childList: true, subtree: true, characterData: true });
  win.addEventListener('input', schedule, true);
  schedule();
  return {
    dispose() {
      observer.disconnect();
      win.removeEventListener('input', schedule, true);
      clearTimeout(wake);
      clearTimeout(scheduled);
      banner.hide();
    },
  };
}
