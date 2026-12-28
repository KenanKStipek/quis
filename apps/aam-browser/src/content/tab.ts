// One tab = one AAM session, in this content script's memory only. Wiring for a page whose
// adapter is known; `bootstrap` in index.ts supplies the real engine and `chrome.runtime`.

import { Aam, resolveConfig, type Engine } from '@archangelmichael/aam';

import type { ContentRequest, EngineDiagnostics, TabStatus } from '../shared/messages.js';
import type { SiteAdapter } from '../sites/index.js';
import { queryFirst } from '../sites/index.js';
import { createBanner } from './banner.js';
import { createConversationRecords, type ConversationRecords } from './conversation.js';
import { createNotice } from './notice.js';
import { protectionOf, watchProtection, type SettledSelfTest } from './protection.js';
import { createRestorer } from './restore.js';
import { installInterception } from './intercept.js';
import { rewriteHold, runSelfTest, sendHold } from './selftest.js';

export interface Tab {
  aam: Aam;
  /** What this tab emitted into each conversation (memory only, §4.5); DOM restore uses only this. */
  conversations: ConversationRecords;
  status(): TabStatus;
  respond(request: ContentRequest): TabStatus | undefined;
  dispose(): void;
}

export interface TabOptions {
  /** Grace period before the "not protected" banner appears (a single-page app is still rendering). */
  bannerDelayMs?: number;
  /** Notice text for an engine failure (the background engine reports what kind). */
  engineErrorMessage?: () => string;
  /** Largest prompt judged (UTF-8 bytes, §6); larger ones are rejected unjudged. Default 1 MiB. */
  maxSegmentBytes?: number;
  /**
   * How often the URL is checked while the tab is visible (ms, default 200). A single-page app can
   * change the URL twice without re-rendering; every change must reach the conversation record so a
   * new chat's pending record moves to the id the site gave it, not to a later one.
   */
  urlPollMs?: number;
  /**
   * How long after a send from a new chat its pending record may move to the conversation id the
   * site assigns (ms; default `DEFAULT_PENDING_WINDOW_MS`, 10 s). See conversation.ts.
   */
  pendingWindowMs?: number;
  /** Engine failure kinds and timings for the popup (counts only). */
  diagnostics?: () => EngineDiagnostics;
  /**
   * The self-test's failing groups once a failure has outlasted its grace period, and again when
   * that changes (the toolbar badge). Group names only.
   */
  onSelfTest?: (settled: SettledSelfTest) => void;
}

export function startTab(
  doc: Document,
  adapter: SiteAdapter,
  engine: Engine,
  options: TabOptions = {},
): Tab {
  // The browser has no config file: defaults (fail closed, aam.user / aam.document, no custom terms,
  // names off: the extension has no setting for the experimental opt-in yet).
  const aam = new Aam({
    engine,
    config: resolveConfig(),
    maxSegmentBytes: options.maxSegmentBytes,
  });
  const notice = createNotice(doc, () => {
    const c = queryFirst(doc, adapter.selectors.composer);
    return (c?.closest('form') as HTMLElement | null) ?? c;
  });
  const win = doc.defaultView;
  const conversations = createConversationRecords(aam, {
    conversationId: () => (win ? adapter.conversationId(win.location.pathname) : undefined),
    href: () => win?.location.href ?? '',
    newestUserText: () => {
      // Only the conversation's own messages: a look-alike elsewhere (a sidebar preview) is not one.
      const root = queryFirst(doc, adapter.selectors.conversation);
      if (!root) return undefined;
      for (const selector of adapter.selectors.userMessage) {
        const all = root.querySelectorAll(selector);
        if (all.length > 0) return all[all.length - 1].textContent ?? '';
      }
      return undefined;
    },
    windowMs: options.pendingWindowMs,
  });
  let refused = false;
  // A send attempted with no recognised composer fails the composer group until one is found.
  let sendWithoutComposer = false;
  const selfTest = () => {
    if (sendWithoutComposer && queryFirst(doc, adapter.selectors.composer))
      sendWithoutComposer = false;
    return runSelfTest(doc, adapter, {
      refused: () => refused,
      sendWithoutComposer: () => sendWithoutComposer,
      engine: options.diagnostics,
    });
  };
  let restoreUnavailable = false;
  const restorer = createRestorer(doc, adapter, conversations, {
    onUnavailable: () => {
      restoreUnavailable = true;
      notice.unavailable();
    },
  });
  const interception = installInterception({
    doc,
    adapter,
    aam,
    notice,
    engineErrorMessage: options.engineErrorMessage,
    // Before every send: while a required self-test group fails, nothing goes out (fail closed).
    heldBack: () => sendHold(selfTest()),
    onRewrite: (ok) => void (ok || (refused = true)),
    rewriteHeld: () => rewriteHold(selfTest()),
    onSendWithoutComposer: () => void (sendWithoutComposer = true),
    onEmitted: (emitted, sent) => conversations.add(emitted, sent),
    // The user's own message and the reply render after sending: restore whatever is on screen now.
    onSent: () => setTimeout(() => restorer.scan(), 50),
  });
  restorer.start();
  // Every URL change reaches the record: back and forward (popstate), pushState/replaceState (no
  // event — polled while visible), on top of sends and DOM mutations. The re-render that follows
  // a navigation restores the conversation now on screen.
  let lastHref = win?.location.href;
  const checkUrl = () => {
    if (!win || win.location.href === lastHref) return;
    lastHref = win.location.href;
    conversations.version();
  };
  const poll = () => {
    if (doc.visibilityState !== 'hidden') checkUrl();
  };
  win?.addEventListener('popstate', checkUrl);
  doc.addEventListener('visibilitychange', poll);
  const urlTimer = win ? win.setInterval(poll, options.urlPollMs ?? 200) : undefined;
  const protection = watchProtection(
    doc,
    selfTest,
    createBanner(doc),
    options.bannerDelayMs,
    options.onSelfTest,
  );

  const status = (): TabStatus => {
    const s = aam.stats();
    const report = selfTest();
    return {
      site: adapter.id,
      adapterVersion: adapter.version,
      verified: { ...adapter.verified },
      composerFound: queryFirst(doc, adapter.selectors.composer) !== null,
      protection: protectionOf(report),
      selectorsVerified: Object.values(adapter.verified).every(Boolean),
      selfTest: report,
      judged: s.judged,
      rejected: s.byAction.reject ?? 0,
      censored: s.byAction.censor ?? 0,
      redacted: s.byAction.redact ?? 0,
      obfuscated: aam.session.counts().byCategory,
      restored: restorer.restoredCount(),
      engineErrors: s.engineErrors,
      restoreUnavailable,
      ...(options.diagnostics ? { engine: options.diagnostics() } : {}),
    };
  };

  return {
    aam,
    conversations,
    status,
    respond(request) {
      // Every status runs the self-test afresh (the popup's "Run self-test" asks for one).
      if (request.kind === 'aam.status') return status();
      if (request.kind === 'aam.clear') {
        aam.clear(); // the session and the judgment cache
        conversations.clear();
        return status();
      }
      return undefined;
    },
    dispose() {
      interception.dispose();
      protection.dispose();
      restorer.stop();
      win?.removeEventListener('popstate', checkUrl);
      doc.removeEventListener('visibilitychange', poll);
      if (urlTimer !== undefined) win?.clearInterval(urlTimer);
      notice.hide();
    },
  };
}
