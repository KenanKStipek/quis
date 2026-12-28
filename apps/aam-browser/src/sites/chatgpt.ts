// chatgpt.com — every selector for this site is in this file.
//
// UNVERIFIED: reconstructed from the public DOM as last seen (ProseMirror composer with id
// `prompt-textarea`, `data-testid` hooks on the buttons). Not checked against a live, signed-in
// session. See test/fixtures/chatgpt.html for the reconstruction the tests run against.

import type { SiteAdapter } from './types.js';

export const chatgpt: SiteAdapter = {
  id: 'chatgpt',
  version: '2026-10-03',
  hostnames: ['chatgpt.com', 'chat.openai.com'],
  selectors: {
    composer: [
      '#prompt-textarea', // ProseMirror contenteditable div (or the fallback textarea)
      'div.ProseMirror[contenteditable="true"]',
      'textarea[name="prompt-textarea"]',
    ],
    submit: [
      'button[data-testid="send-button"]',
      '#composer-submit-button',
      'button[aria-label="Send prompt"]',
    ],
    conversation: ['main'],
    userMessage: ['[data-message-author-role="user"]'],
    busy: ['button[data-testid="stop-button"]', 'button[aria-label="Stop streaming"]'],
  },
  verified: {
    composer: false,
    submit: false,
    conversation: false,
    userMessage: false,
    busy: false,
  },
  sendKeys: ['Enter', 'Ctrl+Enter', 'Alt+Enter', 'Meta+Enter'],
  // `/c/<id>`, also inside a GPT: `/g/<gpt>/c/<id>`.
  conversationId: (pathname) => /^(?:\/g\/[^/]+)?\/c\/([^/]+)\/?$/.exec(pathname)?.[1],
};
