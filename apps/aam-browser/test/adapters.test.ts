// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';

import { readComposerText } from '../src/content/composer.js';
import { adapterFor, chatgpt, claude, queryFirst } from '../src/sites/index.js';
import { loadFixture } from './helpers.js';

describe('site adapters against the saved fixtures', () => {
  it.each([
    ['chatgpt', chatgpt],
    ['claude', claude],
  ] as const)('%s: finds composer, send button and conversation root', (name, adapter) => {
    loadFixture(name);
    const composer = queryFirst(document, adapter.selectors.composer);
    expect(composer, 'composer').not.toBeNull();
    expect(composer!.getAttribute('contenteditable')).toBe('true');
    expect(readComposerText(composer!)).toBe(''); // ProseMirror trailing break is not content
    const send = queryFirst(document, adapter.selectors.submit);
    expect(send, 'send button').not.toBeNull();
    expect(send!.tagName).toBe('BUTTON');
    expect(queryFirst(document, adapter.selectors.conversation)!.contains(composer)).toBe(true);
    expect(
      queryFirst(document, adapter.selectors.userMessage)?.textContent?.trim(),
      'user message',
    ).toBe('Hello there');
  });

  it('picks the adapter by hostname', () => {
    expect(adapterFor('chatgpt.com')).toBe(chatgpt);
    expect(adapterFor('chat.openai.com')).toBe(chatgpt);
    expect(adapterFor('claude.ai')).toBe(claude);
    expect(adapterFor('example.com')).toBeUndefined();
    expect(adapterFor('127.0.0.1')).toBeUndefined(); // the fixture adapter exists only in e2e builds
  });

  it('send keys are explicit, Enter-based, and never a newline (Shift+Enter)', () => {
    for (const adapter of [chatgpt, claude]) {
      expect(adapter.sendKeys, adapter.id).toEqual([
        'Enter',
        'Ctrl+Enter',
        'Alt+Enter',
        'Meta+Enter',
      ]);
      for (const k of adapter.sendKeys) expect(k).toMatch(/^(Ctrl\+)?(Alt\+)?(Meta\+)?Enter$/);
    }
  });

  it('every selector is marked unverified until someone checks it on the live site', () => {
    for (const adapter of [chatgpt, claude]) {
      expect(Object.values(adapter.verified), adapter.id).toEqual([
        false,
        false,
        false,
        false,
        false,
      ]);
    }
  });
});
