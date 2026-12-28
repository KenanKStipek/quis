// The adapter for the local fixture page used by the real-browser e2e run (scripts/e2e.mjs).
// Only compiled into e2e builds; the shipped extension does not match any local host.

import type { SiteAdapter } from './types.js';

export const fixture: SiteAdapter = {
  id: 'fixture',
  version: 'e2e',
  hostnames: ['127.0.0.1', 'localhost'],
  selectors: {
    composer: ['#composer'],
    submit: ['#send'],
    conversation: ['main'],
    userMessage: ['.turn.user'],
    busy: ['#stop'],
  },
  verified: { composer: true, submit: true, conversation: true, userMessage: true, busy: true },
  sendKeys: ['Enter', 'Ctrl+Enter', 'Alt+Enter', 'Meta+Enter'],
  conversationId: (pathname) => /^\/c\/([^/]+)\/?$/.exec(pathname)?.[1],
};
