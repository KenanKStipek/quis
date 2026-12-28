// Content script entry (chatgpt.com, claude.ai), injected at document_start so its listeners sit
// ahead of the page's. Picks the site adapter by hostname, starts the tab session, warms the engine
// host, answers the popup's count-only status requests (each runs the adapter self-test), and
// reports the self-test's failing groups for the toolbar badge.

import { adapterFor } from '../sites/index.js';
import { ext } from '../shared/api.js';
import type { BackgroundRequest, ContentRequest } from '../shared/messages.js';
import { createBanner } from './banner.js';
import { BackgroundEngine, engineFailureMessage, extensionAlive } from './remote-engine.js';
import { startTab } from './tab.js';

function main() {
  const adapter = adapterFor(location.hostname);
  if (!adapter) return;
  const engine = new BackgroundEngine();
  const tab = startTab(document, adapter, engine, {
    engineErrorMessage: () => engineFailureMessage(engine.lastFailure ?? 'transport'),
    diagnostics: () => engine.diagnostics(),
    // The toolbar badge: the background sets it on this tab (group names only).
    // An orphaned content script (extension updated or reloaded) can't reach it: the orphan banner
    // below covers that case.
    onSelfTest: ({ failing, blocking }) => {
      try {
        void ext()
          .runtime.sendMessage<BackgroundRequest>({ kind: 'aam.selftest', failing, blocking })
          .catch(() => undefined);
      } catch {
        // context invalidated
      }
    },
  });
  void engine.warm(); // wake the background and compile the engine before the first prompt
  ext().runtime.onMessage.addListener((message: ContentRequest, sender, sendResponse) => {
    if (sender.id !== ext().runtime.id) return false;
    const response = tab.respond(message);
    if (response === undefined) return false;
    sendResponse(response);
    return false;
  });

  // After an extension update or reload this script is orphaned: it can no longer reach the engine,
  // so every send is held back. Say so as soon as the user comes back to the tab.
  const orphanBanner = createBanner(document);
  const checkOrphaned = () => {
    if (extensionAlive()) return;
    orphanBanner.show(
      'Archangel Michael was updated or reloaded.',
      'Reload this page to stay protected. Until then every prompt is held back.',
    );
  };
  document.addEventListener('visibilitychange', checkOrphaned);
  window.addEventListener('focus', checkOrphaned);
}

main();
