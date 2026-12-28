// @vitest-environment jsdom
// Every send path is intercepted, and the rewrite can't be bypassed.
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { readComposerText } from '../src/content/composer.js';
import { startTab, type Tab } from '../src/content/tab.js';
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

const KEY = 'sk-test-CANARY-0001';

const noticeText = () => document.querySelector('aam-notice')?.shadowRoot?.textContent ?? '';
const noticeKind = () =>
  document
    .querySelector('aam-notice')
    ?.shadowRoot?.querySelector('.panel')
    ?.getAttribute('data-kind');
const bannerText = () => document.querySelector('aam-banner')?.shadowRoot?.textContent ?? '';

describe.each([
  ['chatgpt', chatgpt],
  ['claude', claude],
] as const)('%s', (name, adapter: SiteAdapter) => {
  let tab: Tab;
  let site: FakeSite;
  let uninstall: () => void;
  const start = (siteOptions: { enableDelayMs?: number } = {}) => {
    site = fakeSite(adapter, siteOptions);
    tab = startTab(document, adapter, new MockObfuscatingEngine(), { bannerDelayMs: 20 });
  };
  const send = () => queryFirst(document, adapter.selectors.submit)!.click();

  beforeEach(() => {
    loadFixture(name);
    uninstall = installEditingShim();
  });
  afterEach(() => {
    tab?.dispose();
    site?.dispose();
    uninstall();
  });

  describe('every send path is intercepted or blocked', () => {
    it.each([{ metaKey: true }, { ctrlKey: true }, { altKey: true }])(
      'Enter with %o is judged too',
      async (mods) => {
        start();
        const c = type(adapter, `token ${KEY}`);
        expect(press(c, mods).defaultPrevented).toBe(true);
        await eventually(() => expect(site.sent).toEqual(['token SECRET_1']));
      },
    );

    it("shows a persistent 'not protected' banner while the composer cannot be found", async () => {
      start();
      await sleep(60); // a healthy page: no banner
      expect(bannerText()).toBe('');
      // An editor the adapter doesn't recognise (with nothing editable, the page is idle: no banner)
      const other = document.createElement('div');
      other.setAttribute('contenteditable', 'true');
      queryFirst(document, adapter.selectors.composer)!.replaceWith(other);
      await eventually(() => expect(bannerText()).toMatch(/not protected/i));
      expect(tab.status().protection).toBe('no-composer');
    });

    it('shows the banner when there is text but the send button cannot be found', async () => {
      start();
      queryFirst(document, adapter.selectors.submit)!.remove();
      type(adapter, 'hello');
      await eventually(() => expect(bannerText()).toMatch(/not protected/i));
      expect(tab.status().protection).toBe('no-send-button');
    });

    describe('an edit-and-resend editor (or any editor the adapter does not know)', () => {
      let sentByPage: string[];
      beforeEach(() => {
        start();
        sentByPage = [];
        document.querySelector('main')!.insertAdjacentHTML(
          'afterbegin',
          `<article id="edit"><div><textarea id="ed">edited with ${KEY}</textarea></div><div><button id="cancel">Cancel</button><button id="resend">Send</button></div></article>
           <form id="other"><textarea id="other-ed">form text ${KEY}</textarea><button id="other-send">Save</button></form>
           <nav><input id="search" type="text" value="search chats"></nav>`,
        );
        for (const id of ['cancel', 'resend', 'other-send']) {
          document.getElementById(id)!.addEventListener('click', () => sentByPage.push(id));
        }
        document
          .getElementById('other')!
          .addEventListener('submit', (e) => (e.preventDefault(), sentByPage.push('other-submit')));
      });

      it('blocks Enter, but not Shift+Enter, and says why', () => {
        const ed = document.getElementById('ed')!;
        expect(press(ed, { shiftKey: true }).defaultPrevented).toBe(false);
        expect(press(ed).defaultPrevented).toBe(true);
        expect(press(ed, { metaKey: true }).defaultPrevented).toBe(true);
        expect(noticeKind()).toBe('error');
        expect(noticeText()).toMatch(/not protected|can.t judge/i);
        expect(noticeText()).not.toContain(KEY);
      });

      it('blocks its send button but lets Cancel through', () => {
        document.getElementById('resend')!.click();
        document.getElementById('cancel')!.click();
        expect(sentByPage).toEqual(['cancel']);
      });

      it('blocks a form submit from it', () => {
        document.getElementById('other-send')!.click();
        const submit = new Event('submit', { bubbles: true, cancelable: true });
        document.getElementById('other')!.dispatchEvent(submit);
        expect(sentByPage).toEqual([]);
      });

      it('leaves single-line inputs alone', () => {
        expect(press(document.getElementById('search')!).defaultPrevented).toBe(false);
      });

      it('does not interfere once the editor is empty', () => {
        (document.getElementById('ed') as HTMLTextAreaElement).value = '';
        (document.getElementById('other-ed') as HTMLTextAreaElement).value = '';
        document.getElementById('resend')!.click();
        expect(sentByPage).toEqual(['resend']);
      });
    });
  });

  it('an oversized prompt is rejected without being judged (§6)', async () => {
    site = fakeSite(adapter);
    const engine = new MockObfuscatingEngine();
    tab = startTab(document, adapter, engine, { bannerDelayMs: 20, maxSegmentBytes: 64 });
    type(adapter, 'w'.repeat(65));
    send();
    await sleep(60); // nothing goes out meanwhile
    await eventually(() => expect(noticeText()).toContain('aam.segment_too_large'));
    expect(site.sent).toEqual([]);
    expect(engine.requests).toHaveLength(0);
  });

  describe('the rewrite cannot be bypassed', () => {
    it(
      're-reads the composer right before clicking: text typed while waiting is not sent',
      async () => {
        start({ enableDelayMs: 80 });
        type(adapter, `deploy ${KEY}`);
        const button = queryFirst(document, adapter.selectors.submit) as HTMLButtonElement;
        await eventually(() => expect(button.disabled).toBe(false)); // Send is enabled
        send();
        // Judged and rewritten at once (the mock engine needs no timer), so the site disables Send for
        // 80 ms. This wait ends inside that window, whatever the load: its timer is due first.
        await sleep(30);
        type(adapter, `typed meanwhile ${KEY}`);
        await sleep(250); // nothing goes out meanwhile
        await eventually(() => expect(noticeKind()).toBe('error'));
        expect(site.sent).toEqual([]);
      },
      budget(2, 280),
    );

    it('fails closed when the editor will not take the rewrite (no DOM-replacement fallback)', async () => {
      start();
      uninstall(); // no execCommand at all
      const c = type(adapter, `deploy ${KEY}`);
      send();
      await sleep(80); // nothing goes out meanwhile
      await eventually(() => expect(noticeKind()).toBe('error'));
      expect(site.sent).toEqual([]);
      expect(readComposerText(c)).toBe(`deploy ${KEY}`); // untouched: no DOM surgery behind the editor's back
    });
  });
});
