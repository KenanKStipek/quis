// @vitest-environment jsdom
// The adapter self-test (docs/aam-plugin.md §8.2): per selector group, which of our selectors
// matched, counts, element kinds and booleans — never page text — and pass / fail / pending. The
// composer, the send button and the insert-text path are required: when one fails, sends from the
// page are held back (test/selftest-gate.test.ts).
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { readComposerText } from '../src/content/composer.js';
import { runSelfTest, type SelfTestContext } from '../src/content/selftest.js';
import { chatgpt, claude, queryFirst, type SiteAdapter } from '../src/sites/index.js';
import { installEditingShim, loadFixture, type } from './helpers.js';

const CHAT = '/chat/0b5a8f8e-1c2d-4e5f-8a9b-0c1d2e3f4a5b';

let uninstall: () => void = () => {};
const ctx = (over: Partial<SelfTestContext> = {}): SelfTestContext => ({ ...over });

beforeEach(() => {
  history.replaceState({}, '', '/new');
});
afterEach(() => {
  uninstall();
  history.replaceState({}, '', '/');
});

describe.each([
  ['chatgpt', chatgpt],
  ['claude', claude],
] as const)('%s fixture', (name, adapter: SiteAdapter) => {
  beforeEach(() => {
    loadFixture(name);
    uninstall = installEditingShim();
  });

  it('passes every required group on the saved fixture', () => {
    const r = runSelfTest(document, adapter, ctx());
    expect(r.blocking).toBe(false);
    expect(r.failing).toEqual([]);
    const g = r.groups;
    expect(g.composer).toMatchObject({
      state: 'pass',
      required: true,
      index: 0,
      selector: adapter.selectors.composer[0],
      count: 1,
      kind: 'contenteditable',
      proseMirror: true,
    });
    expect(g.submit).toMatchObject({ state: 'pass', required: true, index: 0, count: 1 });
    expect(g.editor).toMatchObject({
      state: 'pass',
      required: true,
      path: 'execCommand',
      insertText: true,
      insertParagraph: true,
      delete: true,
      selection: true,
      usable: true,
      refused: false,
    });
    expect(g.conversation).toMatchObject({
      state: 'pass',
      required: false,
      count: 1,
      containsComposer: true,
    });
    expect(g.userMessage).toMatchObject({ state: 'pass', required: false, found: true });
    expect(g.conversationId).toEqual({ state: 'pending', required: false, parsed: false });
    expect(g.engine).toMatchObject({ state: 'pending', required: false, ready: false });
  });
});

describe('claude.ai: each group can fail on its own', () => {
  beforeEach(() => {
    loadFixture('claude');
    uninstall = installEditingShim();
  });
  const run = (over?: Partial<SelfTestContext>) => runSelfTest(document, claude, ctx(over));

  it('composer missing and nothing editable on the page: pending (decision b), not blocking', () => {
    queryFirst(document, claude.selectors.composer)!.remove();
    document.querySelector('nav')!.insertAdjacentHTML('beforeend', '<input type="search">');
    const r = run();
    expect(r.groups.composer).toMatchObject({
      state: 'pending',
      index: null,
      selector: null,
      count: 0,
      kind: null,
      otherEditor: false,
    });
    expect(r.groups.editor).toMatchObject({ state: 'pending', path: null });
    expect(r.failing).toEqual([]);
    expect(r.blocking).toBe(false);
  });

  it.each([
    ['a textarea', '<textarea></textarea>'],
    ['a contenteditable', '<div contenteditable="true" class="tiptap"></div>'],
  ])('composer missing, %s the adapter does not recognise: fails, whatever the URL', (_, html) => {
    queryFirst(document, claude.selectors.composer)!.remove();
    document.querySelector('main')!.insertAdjacentHTML('beforeend', html);
    const r = run();
    expect(r.groups.composer).toMatchObject({ state: 'fail', otherEditor: true, count: 0 });
    expect(r.groups.submit.state).toBe('pass'); // the button is still there
    expect(r.failing).toEqual(['composer']);
    expect(r.blocking).toBe(true);
  });

  it('composer missing and a send attempted: fails', () => {
    queryFirst(document, claude.selectors.composer)!.remove();
    expect(run({ sendWithoutComposer: () => true }).groups.composer.state).toBe('fail');
  });

  it("our own notice and banner are not editors the adapter doesn't know", () => {
    queryFirst(document, claude.selectors.composer)!.remove();
    document.body.insertAdjacentHTML(
      'beforeend',
      '<aam-notice data-aam-ignore><div contenteditable="true"></div></aam-notice>',
    );
    expect(run().groups.composer.state).toBe('pending');
  });

  it('composer found by a fallback selector: passes and says which one', () => {
    document.querySelector('[data-testid="chat-input"]')!.removeAttribute('data-testid');
    const r = run();
    expect(r.groups.composer).toMatchObject({
      state: 'pass',
      index: 1,
      selector: 'div.ProseMirror[contenteditable="true"]',
    });
  });

  it('composer selector matching two editors: fails, ambiguous', () => {
    document.querySelector('[data-testid="chat-input"]')!.removeAttribute('data-testid');
    document
      .querySelector('main')!
      .insertAdjacentHTML('afterbegin', '<div class="ProseMirror" contenteditable="true"></div>');
    const r = run();
    expect(r.groups.composer).toMatchObject({ state: 'fail', index: 1, count: 2 });
    expect(r.blocking).toBe(true);
  });

  it('composer selector matching something that is not an editor: fails', () => {
    const c = queryFirst(document, claude.selectors.composer)!;
    c.removeAttribute('contenteditable');
    const r = run();
    expect(r.groups.composer).toMatchObject({ state: 'fail', kind: 'other', count: 1 });
    expect(r.blocking).toBe(true);
  });

  it('send button missing while there is text: required, fails', () => {
    queryFirst(document, claude.selectors.submit)!.remove();
    type(claude, 'hello');
    const r = run();
    expect(r.groups.submit).toMatchObject({ state: 'fail', index: null, count: 0, enabled: null });
    expect(r.failing).toEqual(['submit']);
    expect(r.blocking).toBe(true);
  });

  it('send button missing with an empty composer: pending (the site may add it on input)', () => {
    queryFirst(document, claude.selectors.submit)!.remove();
    const r = run();
    expect(r.groups.submit.state).toBe('pending');
    expect(r.blocking).toBe(false);
  });

  it('reports whether the send button is enabled', () => {
    expect(run().groups.submit.enabled).toBe(false); // disabled in the fixture until there is text
    (queryFirst(document, claude.selectors.submit) as HTMLButtonElement).disabled = false;
    expect(run().groups.submit.enabled).toBe(true);
  });

  it('insert-text path unavailable: required, fails', () => {
    uninstall();
    const r = run();
    expect(r.groups.editor).toMatchObject({ state: 'fail', insertText: false });
    expect(r.blocking).toBe(true);
    uninstall = installEditingShim(document, { unsupported: ['insertParagraph'] });
    expect(run().groups.editor).toMatchObject({
      state: 'fail',
      insertText: true,
      insertParagraph: false,
    });
  });

  it('a rewrite the editor refused fails the insert-text path, for the rest of the page', () => {
    const r = run({ refused: () => true });
    expect(r.groups.editor).toMatchObject({ state: 'fail', usable: true, refused: true });
    expect(r.blocking).toBe(true);
  });

  it('a textarea composer takes the value path', () => {
    const c = queryFirst(document, claude.selectors.composer)!;
    const ta = document.createElement('textarea');
    ta.setAttribute('data-testid', 'chat-input');
    c.replaceWith(ta);
    uninstall(); // no editing commands needed for a textarea
    const r = run();
    expect(r.groups.composer).toMatchObject({ state: 'pass', kind: 'textarea' });
    expect(r.groups.editor).toMatchObject({ state: 'pass', path: 'value' });
  });

  it('conversation root missing: fails, but is not required (restore fails safe)', () => {
    const main = document.querySelector('main')!;
    const div = document.createElement('div');
    div.append(...Array.from(main.childNodes));
    main.replaceWith(div);
    const r = run();
    expect(r.groups.conversation).toMatchObject({ state: 'fail', count: 0 });
    expect(r.groups.userMessage.state).toBe('pending');
    expect(r.failing).toEqual(['conversation']);
    expect(r.blocking).toBe(false);
  });

  it('no user message on a conversation page: fails (not required); on a new chat: pending', () => {
    document.querySelector('[data-testid="user-message"]')!.remove();
    expect(run().groups.userMessage).toMatchObject({ state: 'pending', found: false });
    history.replaceState({}, '', CHAT);
    const r = run();
    expect(r.groups.conversationId).toEqual({ state: 'pass', required: false, parsed: true });
    expect(r.groups.userMessage).toMatchObject({ state: 'fail', found: false });
    expect(r.blocking).toBe(false);
  });

  it('engine: ready once warm, failing after a failure, never required', () => {
    const diag = {
      failures: { timeout: 0, transport: 0, host: 0, invalid: 0, orphaned: 0 },
      compileMs: 21.5,
      lastJudgeMs: null,
      lastHostMs: null,
      lastFailure: null,
    };
    expect(run({ engine: () => diag }).groups.engine).toEqual({
      state: 'pass',
      required: false,
      ready: true,
      compileMs: 21.5,
      failures: 0,
      lastFailure: null,
    });
    const failed = run({
      engine: () => ({
        ...diag,
        failures: { ...diag.failures, timeout: 2 },
        lastFailure: 'timeout' as const,
      }),
    });
    expect(failed.groups.engine).toMatchObject({
      state: 'fail',
      failures: 2,
      lastFailure: 'timeout',
    });
    expect(failed.blocking).toBe(false);
  });

  it('never touches the draft, and reports no page text', () => {
    history.replaceState({}, '', CHAT);
    const c = type(claude, 'my draft sk-test-CANARY-selftest');
    let events = 0;
    c.addEventListener('input', () => events++);
    const before = c.innerHTML;
    const r = run();
    expect(c.innerHTML).toBe(before);
    expect(readComposerText(c)).toBe('my draft sk-test-CANARY-selftest');
    expect(events).toBe(0);
    expect(document.getSelection()?.rangeCount ?? 0).toBe(0);
    const json = JSON.stringify(r);
    for (const text of ['draft', 'CANARY', 'Hello there', 'Hi!', 'Release checklist', '0b5a8f8e'])
      expect(json).not.toContain(text);
  });
});
