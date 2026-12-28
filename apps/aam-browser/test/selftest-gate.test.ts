// @vitest-environment jsdom
// Fail closed when the self-test fails (docs/aam-plugin.md §8.2): while a required group fails — no
// composer, no send button once there is text, an insert-text path that is missing or refused a
// rewrite — nothing goes out from the message box. The user sees the "not protected" banner, an
// inline notice on every attempt, and the toolbar badge (fed by `onSelfTest`).
import type { JudgeRequest, Verdict } from '@archangelmichael/aam';
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { SettledSelfTest } from '../src/content/protection.js';
import { startTab, type Tab, type TabOptions } from '../src/content/tab.js';
import { chatgpt, claude, queryFirst, type SiteAdapter } from '../src/sites/index.js';
import {
  budget,
  eventually,
  fakeSite,
  installEditingShim,
  loadFixture,
  press,
  sleep,
  type FakeSite,
  type,
} from './helpers.js';

const KEY = 'sk-test-CANARY-0002';
const noticeText = () => document.querySelector('aam-notice')?.shadowRoot?.textContent ?? '';
const bannerText = () => document.querySelector('aam-banner')?.shadowRoot?.textContent ?? '';

describe.each([
  ['chatgpt', chatgpt],
  ['claude', claude],
] as const)('%s', (name, adapter: SiteAdapter) => {
  let tab: Tab;
  let site: FakeSite;
  let engine: MockObfuscatingEngine;
  let uninstall: () => void;
  const start = (options: TabOptions = {}, shim?: Parameters<typeof installEditingShim>[1]) => {
    uninstall = installEditingShim(document, shim);
    engine = new MockObfuscatingEngine();
    site = fakeSite(adapter);
    tab = startTab(document, adapter, engine, { bannerDelayMs: 20, ...options });
  };
  const sendButton = () => queryFirst(document, adapter.selectors.submit)!;
  const composer = () => queryFirst(document, adapter.selectors.composer)!;

  beforeEach(() => loadFixture(name));
  afterEach(() => {
    tab?.dispose();
    site?.dispose();
    uninstall?.();
  });

  describe('message box not found: every send path is held', () => {
    let editor: HTMLElement;
    let sentByPage: string[];
    beforeEach(() => {
      // The site swapped its editor for one the adapter doesn't recognise, but kept the send
      // button's label: the button is still recognised, the composer is not.
      editor = document.createElement('div');
      editor.setAttribute('contenteditable', 'true');
      editor.className = 'tiptap';
      composer().replaceWith(editor);
      const button = sendButton() as HTMLButtonElement;
      button.disabled = false;
      sentByPage = [];
      // The page's own handlers: whatever reaches them is sent, unjudged.
      button.addEventListener('click', () => sentByPage.push(`click:${editor.textContent}`));
      editor.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && !(e.shiftKey && !e.metaKey && !e.ctrlKey))
          sentByPage.push(`key:${editor.textContent}`);
      });
      uninstall = installEditingShim(document);
      engine = new MockObfuscatingEngine();
      tab = startTab(document, adapter, engine, { bannerDelayMs: 20 });
      editor.innerHTML = `<p>deploy ${KEY}</p>`;
      editor.dispatchEvent(new InputEvent('input', { bubbles: true }));
    });

    it('a click on the still-recognised send button sends nothing, with the notice', async () => {
      expect(tab.status().selfTest.blocking).toBe(true);
      sendButton().click();
      await sleep(50); // nothing goes out meanwhile
      expect(sentByPage).toEqual([]);
      expect(engine.requests).toHaveLength(0);
      expect(noticeText()).toMatch(/message box was not found/);
      expect(noticeText()).not.toContain(KEY);
    });

    it.each([
      {},
      { metaKey: true },
      { ctrlKey: true },
      { altKey: true },
      { shiftKey: true, metaKey: true },
      { ctrlKey: true, shiftKey: true },
    ])('Enter %o in the unrecognised editor is held', (mods) => {
      expect(press(editor, mods).defaultPrevented).toBe(true);
      expect(sentByPage).toEqual([]);
      expect(engine.requests).toHaveLength(0);
      // not "send it from the main message box": there is none
      expect(noticeText()).toMatch(/message box was not found/);
    });

    it('Shift+Enter is a newline: never touched', () => {
      expect(press(editor, { shiftKey: true }).defaultPrevented).toBe(false);
    });

    it('a send-like click on another button by the editor is held; Cancel goes through', () => {
      const clicked: string[] = [];
      for (const label of ['Send', 'Cancel']) {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = label;
        b.addEventListener('click', () => clicked.push(label));
        editor.parentElement!.append(b);
        b.click();
      }
      expect(clicked).toEqual(['Cancel']);
    });

    it('a form submit around the editor, or around the recognised send button, is held', () => {
      const form = document.createElement('form');
      editor.replaceWith(form);
      form.append(editor);
      const submit = new Event('submit', { bubbles: true, cancelable: true });
      form.dispatchEvent(submit);
      expect(submit.defaultPrevented).toBe(true);
      editor.textContent = '';
      form.append(sendButton());
      const again = new Event('submit', { bubbles: true, cancelable: true });
      form.dispatchEvent(again);
      expect(again.defaultPrevented).toBe(true);
    });

    it('an edit-and-resend editor elsewhere is still blocked', () => {
      document
        .querySelector('main')!
        .insertAdjacentHTML(
          'afterbegin',
          `<article><textarea id="ed">edited ${KEY}</textarea><button id="resend">Send</button></article>`,
        );
      let resent = 0;
      document.getElementById('resend')!.addEventListener('click', () => resent++);
      document.getElementById('resend')!.click();
      expect(press(document.getElementById('ed')!).defaultPrevented).toBe(true);
      expect(resent).toBe(0);
    });
  });

  describe('the primary composer selector drifts and a fallback matches two editors', () => {
    let real: HTMLElement;
    let edit: HTMLElement;
    let sentByPage: string[];
    beforeEach(() => {
      real = composer();
      real.removeAttribute(adapter.id === 'claude' ? 'data-testid' : 'id'); // the primary selector drifts
      real.classList.add('ProseMirror');
      real.setAttribute('contenteditable', 'true');
      // an edit-and-resend box open on an earlier message: ProseMirror too, earlier in the page
      edit = document.createElement('div');
      edit.className = 'ProseMirror';
      edit.setAttribute('contenteditable', 'true');
      document.querySelector('main')!.prepend(edit);
      const button = sendButton() as HTMLButtonElement;
      button.disabled = false;
      sentByPage = [];
      button.addEventListener('click', () => sentByPage.push(`click:${real.textContent}`));
      for (const el of [real, edit])
        el.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' && !e.defaultPrevented && !(e.shiftKey && !e.metaKey && !e.ctrlKey))
            sentByPage.push(`key:${el.textContent}`);
        });
      uninstall = installEditingShim(document);
      engine = new MockObfuscatingEngine();
      tab = startTab(document, adapter, engine, { bannerDelayMs: 20 });
    });
    const fill = (el: HTMLElement, text: string) => {
      el.innerHTML = text ? `<p>${text}</p>` : '';
      el.dispatchEvent(new InputEvent('input', { bubbles: true }));
    };

    it('the self-test fails the composer group: more than one match is not our composer', () => {
      const g = tab.status().selfTest.groups.composer;
      expect(g).toMatchObject({ state: 'fail', count: 2 });
      expect(tab.status().selfTest.blocking).toBe(true);
    });

    it.each([
      ['an edit box with text', 'older message being edited'],
      ['an empty edit box', ''],
    ])('with %s, nothing from the real box goes out', async (_, editText) => {
      fill(edit, editText);
      fill(real, `deploy ${KEY}`);
      for (const mods of [
        {},
        { metaKey: true },
        { ctrlKey: true },
        { ctrlKey: true, shiftKey: true },
      ])
        expect(press(real, mods).defaultPrevented, JSON.stringify(mods)).toBe(true);
      sendButton().click();
      const form = document.createElement('form');
      real.replaceWith(form);
      form.append(real);
      const submit = new Event('submit', { bubbles: true, cancelable: true });
      form.dispatchEvent(submit);
      await sleep(80); // nothing goes out meanwhile
      expect(submit.defaultPrevented).toBe(true);
      expect(sentByPage).toEqual([]);
      expect(engine.requests).toHaveLength(0);
      expect(noticeText()).not.toContain(KEY);
      expect(press(real, { shiftKey: true }).defaultPrevented).toBe(false);
    });

    it('nothing from the edit box goes out either', () => {
      fill(edit, `edited ${KEY}`);
      expect(press(edit).defaultPrevented).toBe(true);
      expect(press(edit, { metaKey: true }).defaultPrevented).toBe(true);
      expect(sentByPage).toEqual([]);
      expect(engine.requests).toHaveLength(0);
    });
  });

  describe('a reply is streaming: the send button is replaced by a stop button', () => {
    const STOP: Record<string, string> = {
      chatgpt: '<button data-testid="stop-button" aria-label="Stop streaming">■</button>',
      claude: '<button aria-label="Stop response">■</button>',
    };
    let onSelfTest: ReturnType<typeof vi.fn<(settled: SettledSelfTest) => void>>;
    beforeEach(() => {
      onSelfTest = vi.fn<(settled: SettledSelfTest) => void>();
      start({ onSelfTest });
      sendButton().insertAdjacentHTML('afterend', STOP[name]);
      sendButton().remove();
    });

    it('typing the next prompt raises no badge and no banner', async () => {
      type(adapter, 'and also, what about tests?');
      await sleep(250); // past the self-test's grace period: still nothing
      expect(onSelfTest).not.toHaveBeenCalled();
      expect(bannerText()).toBe('');
      expect(tab.status().selfTest.groups.submit).toMatchObject({ state: 'pending', busy: true });
      expect(tab.status().protection).toBe('protected');
    });

    it('Enter is held with a plain "wait for the reply" notice, not the self-test one', async () => {
      const c = type(adapter, `next ${KEY}`);
      expect(press(c).defaultPrevented).toBe(true);
      await sleep(60); // nothing is judged or sent meanwhile
      expect(engine.requests).toHaveLength(0);
      expect(site.sent).toEqual([]);
      expect(noticeText()).toMatch(/wait for the reply to finish/i);
      expect(noticeText()).not.toMatch(/self-test failed/);
    });

    // chatgpt's stop selector doesn't depend on the label (claude's are labels, so a foreign label
    // would not match them at all: the runbook asks what the live label is).
    it.runIf(name === 'chatgpt').each([
      ['labelled in another language', 'Arrêter la génération', ''],
      ['icon only', null, '<svg></svg>'],
    ])('a stop button %s is never blocked either', (_, label, inner) => {
      const stop = queryFirst(document, adapter.selectors.busy)!;
      // the element the adapter matches, with a label HARMLESS doesn't know
      stop.removeAttribute('aria-label');
      if (label) stop.setAttribute('aria-label', label);
      stop.innerHTML = inner;
      type(adapter, `next ${KEY}`);
      let stopped = 0;
      stop.addEventListener('click', () => stopped++);
      stop.click();
      expect(stopped).toBe(1);
    });

    it('the stop button itself is never blocked', () => {
      type(adapter, 'draft');
      let stopped = 0;
      const stop = queryFirst(document, adapter.selectors.busy)!;
      stop.addEventListener('click', () => stopped++);
      stop.click();
      expect(stopped).toBe(1);
    });
  });

  describe('pages with no message box (decision b): the badge goes by what is on the page', () => {
    let onSelfTest: ReturnType<typeof vi.fn<(settled: SettledSelfTest) => void>>;
    beforeEach(() => {
      // A /recents-like page: no composer, a single-line search box, the send button gone too.
      composer().remove();
      document
        .querySelector('nav')!
        .insertAdjacentHTML('beforeend', '<input id="q" type="search">');
      onSelfTest = vi.fn<(settled: SettledSelfTest) => void>();
      uninstall = installEditingShim(document);
      engine = new MockObfuscatingEngine();
      tab = startTab(document, adapter, engine, { bannerDelayMs: 20, onSelfTest });
    });

    it('nothing editable (a search box does not count): pending, no badge, no banner', async () => {
      const q = document.getElementById('q') as HTMLInputElement;
      q.value = 'release notes';
      expect(press(q).defaultPrevented).toBe(false); // single-line inputs are left alone
      await sleep(250); // past the self-test's grace period: still nothing
      expect(onSelfTest).not.toHaveBeenCalled();
      expect(bannerText()).toBe('');
      expect(tab.status().protection).toBe('idle');
      expect(tab.status().selfTest.groups.composer.state).toBe('pending');
    });

    it('an editor the adapter does not know: red, and Enter in it is blocked', async () => {
      const ed = document.createElement('div');
      ed.setAttribute('contenteditable', 'true');
      ed.innerHTML = `<p>notes ${KEY}</p>`;
      document.querySelector('main')!.append(ed);
      expect(press(ed).defaultPrevented).toBe(true);
      await eventually(() =>
        expect(onSelfTest).toHaveBeenLastCalledWith({ failing: ['composer'], blocking: true }),
      );
      expect(bannerText()).toMatch(/not protected/i);
      expect(engine.requests).toHaveLength(0);
    });

    it('a send attempted with no composer: held, then red', async () => {
      const b = document.createElement('button');
      b.setAttribute('aria-label', adapter.id === 'claude' ? 'Send message' : 'Send prompt');
      b.setAttribute('data-testid', 'send-button');
      let clicks = 0;
      b.addEventListener('click', () => clicks++);
      document.querySelector('main')!.append(b);
      b.click();
      expect(clicks).toBe(0);
      expect(noticeText()).toMatch(/message box was not found/);
      await eventually(() =>
        expect(onSelfTest).toHaveBeenLastCalledWith({ failing: ['composer'], blocking: true }),
      );
    });

    it('pending or failing changes only the badge and banner, never what is blocked', () => {
      const b = document.createElement('button');
      b.setAttribute('aria-label', adapter.id === 'claude' ? 'Send message' : 'Send prompt');
      b.setAttribute('data-testid', 'send-button');
      document.querySelector('main')!.append(b);
      const outcome = () => {
        const click = new MouseEvent('click', { bubbles: true, cancelable: true });
        b.dispatchEvent(click);
        const q = document.getElementById('q')!;
        return { send: click.defaultPrevented, search: press(q).defaultPrevented };
      };
      expect(tab.status().selfTest.groups.composer.state).toBe('pending');
      const pending = outcome();
      const ed = document.createElement('textarea');
      document.querySelector('main')!.append(ed);
      expect(tab.status().selfTest.groups.composer.state).toBe('fail');
      expect(outcome()).toEqual(pending);
      expect(pending).toEqual({ send: true, search: false });
    });
  });

  describe('send keys: explicit per adapter; other Enter combinations might send', () => {
    it.each([
      { shiftKey: true, metaKey: true },
      { ctrlKey: true, shiftKey: true },
    ])(
      '%o on a healthy page is left to the page, unjudged (the runbook asks what the site does)',
      async (mods) => {
        start();
        const c = type(adapter, `deploy ${KEY}`);
        expect(press(c, mods).defaultPrevented).toBe(false);
        await sleep(40); // nothing is judged meanwhile
        expect(engine.requests).toHaveLength(0);
      },
    );

    it.each([
      { shiftKey: true, metaKey: true },
      { ctrlKey: true, shiftKey: true },
      { ctrlKey: true, altKey: true },
    ])('%o is held while sends are held', (mods) => {
      start();
      sendButton().remove();
      const c = type(adapter, `deploy ${KEY}`);
      expect(press(c, mods).defaultPrevented).toBe(true);
      expect(noticeText()).toMatch(/send button was not found/);
    });

    it('Shift+Enter is a newline, never a send, even while sends are held', () => {
      start();
      sendButton().remove();
      const c = type(adapter, `deploy ${KEY}`);
      expect(press(c, { shiftKey: true }).defaultPrevented).toBe(false);
      expect(noticeText()).toBe('');
    });

    it.each(adapter.sendKeys)('%s is judged and sent', async (combo) => {
      start();
      const c = type(adapter, `deploy ${KEY}`);
      const mods = {
        ctrlKey: combo.includes('Ctrl+'),
        altKey: combo.includes('Alt+'),
        metaKey: combo.includes('Meta+'),
      };
      expect(press(c, mods).defaultPrevented).toBe(true);
      await eventually(() => expect(site.sent).toEqual(['deploy SECRET_1']));
    });
  });

  describe('send button not found', () => {
    beforeEach(() => {
      start();
      sendButton().remove();
    });

    it('Enter in the composer is held back, unjudged, with a notice saying why', async () => {
      const c = type(adapter, `deploy ${KEY}`);
      expect(press(c).defaultPrevented).toBe(true);
      await sleep(60); // nothing is judged or sent meanwhile
      expect(engine.requests).toHaveLength(0);
      expect(site.sent).toEqual([]);
      expect(noticeText()).toMatch(/self-test failed/);
      expect(noticeText()).toMatch(/send button was not found/);
      expect(noticeText()).not.toContain(KEY);
    });

    it("a click on another button by the composer (the site's renamed send button) is held back", () => {
      const clicked: string[] = [];
      const add = (id: string, label: string) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.id = id;
        b.textContent = label;
        b.addEventListener('click', () => clicked.push(id));
        composer().parentElement!.append(b);
        return b;
      };
      type(adapter, `deploy ${KEY}`);
      add('renamed-send', 'Send').click();
      add('cancel', 'Cancel').click();
      const elsewhere = document.createElement('button');
      elsewhere.id = 'sidebar';
      elsewhere.addEventListener('click', () => clicked.push('sidebar'));
      document.querySelector('nav')!.append(elsewhere);
      elsewhere.click();
      expect(clicked).toEqual(['cancel', 'sidebar']);
      expect(noticeText()).toMatch(/self-test failed/);
    });

    it('with an empty composer nothing is held back (the site may add the button on input)', () => {
      const b = document.createElement('button');
      b.type = 'button';
      let clicks = 0;
      b.addEventListener('click', () => clicks++);
      composer().parentElement!.append(b);
      b.click();
      expect(clicks).toBe(1);
    });

    it('the banner says the page is not protected and that sends are held back', async () => {
      type(adapter, 'hello');
      await eventually(() => expect(bannerText()).toMatch(/not protected/i));
      expect(bannerText()).toMatch(/held back/);
      expect(tab.status().protection).toBe('no-send-button');
      expect(tab.status().selfTest.blocking).toBe(true);
    });
  });

  it('an insert-text path the browser does not offer holds every send back', async () => {
    start({}, { unsupported: ['insertParagraph'] });
    type(adapter, 'What is 2+2?');
    sendButton().click();
    await sleep(60); // nothing is judged or sent meanwhile
    expect(engine.requests).toHaveLength(0);
    expect(site.sent).toEqual([]);
    expect(noticeText()).toMatch(/does not take Archangel Michael's edits/);
    expect(tab.status().protection).toBe('no-rewrite');
  });

  describe('after the editor refused a rewrite (decision a: narrowed)', () => {
    /** The mock, with detection switchable off: then only the session's forward mapping rewrites. */
    class Blindable extends MockObfuscatingEngine {
      blind = false;
      override async judge(request: JudgeRequest): Promise<Verdict> {
        if (!this.blind) return super.judge(request);
        this.requests.push(request);
        const { text, policy } = request;
        const base = { riskScore: 0, policyId: policy, policyVersion: 'mock' };
        return { ...base, action: 'allow', signals: [], outputPrompt: text, obfuscationMap: null };
      }
    }
    let blindable: Blindable;
    const refuse: string[] = [];
    beforeEach(async () => {
      refuse.length = 0;
      uninstall = installEditingShim(document, { refuse });
      blindable = new Blindable();
      engine = blindable;
      site = fakeSite(adapter);
      tab = startTab(document, adapter, blindable, { bannerDelayMs: 20 });
      type(adapter, `deploy ${KEY}`); // taken: KEY is SECRET_1 in this conversation now
      sendButton().click();
      await eventually(() => expect(site.sent).toHaveLength(1));
      refuse.push('insertText');
      type(adapter, 'mail jane@example.com');
      sendButton().click();
      await sleep(80); // nothing goes out meanwhile
      await eventually(() => expect(noticeText()).toMatch(/could not be rewritten safely/));
    });

    it('the banner says which prompts are held back', async () => {
      await eventually(() => expect(bannerText()).toMatch(/not protected/i));
      expect(bannerText()).toMatch(/prompts that need placeholders are held back/);
    });

    it('the refused prompt was not sent, and the page is flagged red', () => {
      expect(site.sent).toEqual([`deploy SECRET_1`]);
      expect(noticeText()).toMatch(/could not be rewritten safely/);
      expect(tab.status().selfTest.groups.editor).toMatchObject({ refused: true, state: 'fail' });
      expect(tab.status().selfTest.blocking).toBe(true);
      expect(tab.status().protection).toBe('rewrite-refused');
    });

    it('a prompt judged and unchanged still goes out', async () => {
      type(adapter, 'What is 2+2?');
      sendButton().click();
      await eventually(() => expect(site.sent).toEqual([`deploy SECRET_1`, 'What is 2+2?']));
    });

    it('a prompt that needs a rewrite is judged, then held without touching the editor', async () => {
      const c = type(adapter, `token ${KEY}2`);
      const before = engine.requests.length;
      press(c);
      await sleep(80); // nothing goes out, and the editor is not touched, meanwhile
      await eventually(() => expect(noticeText()).toMatch(/refused an edit/));
      expect(engine.requests.length).toBe(before + 1);
      expect(site.sent).toEqual([`deploy SECRET_1`]);
      expect(c.textContent).toBe(`token ${KEY}2`);
      expect(noticeText()).not.toContain(KEY);
    });

    it(
      'so is one that only forward mapping rewrites (an original already obfuscated here)',
      async () => {
        blindable.blind = true; // the engine flags nothing; the session still maps KEY → SECRET_1
        type(adapter, `repeat ${KEY} please`);
        sendButton().click();
        await sleep(80); // nothing goes out meanwhile
        await eventually(() => expect(noticeText()).toMatch(/refused an edit/));
        expect(site.sent).toEqual([`deploy SECRET_1`]);
        type(adapter, 'What is 2+2?');
        sendButton().click();
        await eventually(() => expect(site.sent).toEqual([`deploy SECRET_1`, 'What is 2+2?']));
      },
      budget(2, 80),
    );
  });

  it('a healthy page records no refusal and sends', async () => {
    start();
    type(adapter, `deploy ${KEY}`);
    sendButton().click();
    await eventually(() => expect(site.sent).toEqual(['deploy SECRET_1']));
    expect(tab.status().selfTest.groups.editor).toMatchObject({ refused: false, usable: true });
    expect(tab.status().selfTest.blocking).toBe(false);
  });

  describe('the toolbar badge feed (onSelfTest)', () => {
    it(
      'reports required failures after the grace period, and the recovery',
      async () => {
        const onSelfTest = vi.fn();
        start({ onSelfTest });
        await sleep(60);
        expect(onSelfTest).not.toHaveBeenCalled(); // nothing failing: no message at all
        const button = sendButton();
        const parent = button.parentElement!;
        button.remove();
        type(adapter, 'hello');
        await sleep(10);
        expect(onSelfTest).not.toHaveBeenCalled(); // still within the grace period
        await eventually(() =>
          expect(onSelfTest).toHaveBeenLastCalledWith({ failing: ['submit'], blocking: true }),
        );
        parent.append(button);
        await eventually(() =>
          expect(onSelfTest).toHaveBeenLastCalledWith({ failing: [], blocking: false }),
        );
        expect(onSelfTest).toHaveBeenCalledTimes(2);
      },
      budget(2, 70),
    );

    it('reports an optional failure later, without the banner', async () => {
      const onSelfTest = vi.fn();
      start({ onSelfTest });
      const main = document.querySelector('main')!;
      const div = document.createElement('div');
      div.append(...Array.from(main.childNodes));
      main.replaceWith(div);
      await sleep(40);
      expect(onSelfTest).not.toHaveBeenCalled(); // optional groups wait longer
      await eventually(() =>
        expect(onSelfTest).toHaveBeenLastCalledWith({ failing: ['conversation'], blocking: false }),
      );
      expect(bannerText()).toBe('');
    });
  });
});
