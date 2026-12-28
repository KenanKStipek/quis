// claude.ai — every selector for this site is in this file.
//
// UNVERIFIED: reconstructed from the public DOM as last seen (ProseMirror composer carrying
// `data-testid="chat-input"`, a send button labelled "Send message"). Not checked against a live,
// signed-in session. See test/fixtures/claude.html for the reconstruction the tests run against.

import type { SiteAdapter } from './types.js';

export const claude: SiteAdapter = {
  id: 'claude',
  version: '2026-10-03',
  hostnames: ['claude.ai'],
  selectors: {
    composer: [
      '[data-testid="chat-input"]',
      'div.ProseMirror[contenteditable="true"]',
      'div[contenteditable="true"][role="textbox"]',
    ],
    submit: [
      'button[aria-label="Send message"]',
      'button[aria-label="Send Message"]',
      'fieldset button[type="submit"]',
    ],
    conversation: ['main'],
    userMessage: ['[data-testid="user-message"]'],
    busy: ['button[aria-label="Stop response"]', 'button[aria-label="Stop Response"]'],
  },
  verified: {
    composer: false,
    submit: false,
    conversation: false,
    userMessage: false,
    busy: false,
  },
  sendKeys: ['Enter', 'Ctrl+Enter', 'Alt+Enter', 'Meta+Enter'],
  // `/chat/<uuid>`.
  conversationId: (pathname) => /^\/chat\/([^/]+)\/?$/.exec(pathname)?.[1],
};
