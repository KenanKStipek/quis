// @vitest-environment jsdom
// The per-conversation record (docs/aam-plugin.md §4.5): the tab restores only placeholders it
// emitted into the conversation on screen, keyed by the site's conversation id from the URL. A
// pending record from a new chat moves to a conversation id only when that conversation, within a
// short window after the send, shows the text just sent as its newest user message; otherwise it
// is dropped.
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { readComposerText } from '../src/content/composer.js';
import { normalizeSent } from '../src/content/conversation.js';
import { startTab, type Tab } from '../src/content/tab.js';
import { chatgpt, claude, queryFirst, type SiteAdapter } from '../src/sites/index.js';
import {
  budget,
  eventually,
  fakeSite,
  installEditingShim,
  loadFixture,
  sleep,
  type,
  type FakeSite,
} from './helpers.js';

const KEY = 'sk-test-CANARY-0001';
const KEY2 = 'sk-test-OTHER-0002';
const WINDOW_MS = 600; // the tab's pending window in these tests (default 10 s)

describe('comparing the text just sent with the page', () => {
  it("ignores whitespace, which the sites' rendering adds and removes between blocks", () => {
    expect(normalizeSent(' line one\nline  two ')).toBe(normalizeSent('line oneline two'));
    expect(normalizeSent('a b')).not.toBe(normalizeSent('a c'));
  });
});

describe('conversation ids from the URL', () => {
  it.each([
    [chatgpt, '/c/6650f0c1-aaaa-bbbb-cccc-123456789abc', '6650f0c1-aaaa-bbbb-cccc-123456789abc'],
    [chatgpt, '/g/g-abc123-my-gpt/c/6650f0c1-aaaa', '6650f0c1-aaaa'],
    [chatgpt, '/c/abc/', 'abc'],
    [chatgpt, '/', undefined],
    [chatgpt, '/g/g-abc123-my-gpt', undefined],
    [chatgpt, '/gpts', undefined],
    [claude, '/chat/0b5a8f8e-1c2d-4e5f-8a9b-0c1d2e3f4a5b', '0b5a8f8e-1c2d-4e5f-8a9b-0c1d2e3f4a5b'],
    [claude, '/new', undefined],
    [claude, '/chat/', undefined],
    [claude, '/project/123', undefined],
  ] as const)('%s %s', (adapter: SiteAdapter, path, id) => {
    expect(adapter.conversationId(path)).toBe(id);
  });
});

describe.each([
  ['chatgpt', chatgpt, (id: string) => `/c/${id}`],
  ['claude', claude, (id: string) => `/chat/${id}`],
] as const)('%s: per-conversation restore', (name, adapter: SiteAdapter, path) => {
  let tab: Tab;
  let site: FakeSite;
  let uninstall: () => void;

  const send = () => queryFirst(document, adapter.selectors.submit)!.click();
  /** Navigate like the SPA: a new URL, and the conversation re-renders. */
  const go = (p: string) => {
    history.pushState({}, '', p);
    document.querySelector('main')?.append(document.createElement('div'));
  };
  /**
   * The page shows a reply with `text`, and the restorer makes it `expected`: polled when that is a
   * restore, a fixed wait when nothing may be restored (`expected` is `text`).
   */
  const shows = async (text: string, expected: string) => {
    const p = document.createElement('p');
    p.textContent = text;
    document.querySelector('main')!.prepend(p);
    if (expected !== text) return eventually(() => expect(p.textContent).toBe(expected));
    await sleep(80); // nothing is restored meanwhile
    expect(p.textContent).toBe(text);
  };
  /** The SPA opens another chat: a new URL and that chat's own messages on screen. */
  const openChat = (p: string, userText: string, assistantText: string) => {
    history.pushState({}, '', p);
    const main = document.querySelector('main')!;
    main
      .querySelectorAll(
        "[data-fake-turn], [data-message-author-role], [data-testid='user-message']",
      )
      .forEach((el) => el.remove());
    const user = document.createElement('div');
    user.setAttribute('data-message-author-role', 'user');
    user.setAttribute('data-testid', 'user-message');
    user.textContent = userText;
    const reply = document.createElement('p');
    reply.textContent = assistantText;
    main.append(user, reply);
    return reply;
  };
  /** Send, and wait until the page has sent it (a loaded machine judges slower than a fixed sleep). */
  const sendText = async (text: string) => {
    const before = site.sent.length;
    type(adapter, text);
    send();
    await eventually(() => expect(site.sent.length).toBeGreaterThan(before));
    await sleep(60); // the restorer's scan after the send (its 50 ms timer is due first)
  };

  beforeEach(() => {
    go('/');
    loadFixture(name);
    uninstall = installEditingShim();
    site = fakeSite(adapter);
    site.reply(() => 'ok');
    tab = startTab(document, adapter, new MockObfuscatingEngine(), {
      bannerDelayMs: 10_000,
      pendingWindowMs: WINDOW_MS,
    });
  });
  afterEach(() => {
    tab.dispose();
    site.dispose();
    uninstall();
    go('/');
  });

  it(
    "two conversations in one tab: B's placeholders are not restored in A",
    async () => {
      go(path('A'));
      await sendText(`key ${KEY}`);
      expect(site.sent.at(-1)).toBe('key SECRET_1');
      await shows('A says SECRET_1', `A says ${KEY}`);
      go(path('B'));
      await sendText(`other ${KEY2}`);
      expect(site.sent.at(-1)).toBe('other SECRET_2');
      await shows('B says SECRET_2 and SECRET_1', `B says ${KEY2} and SECRET_1`);
      go(path('A'));
      await shows('back in A: SECRET_1 and SECRET_2', `back in A: ${KEY} and SECRET_2`);
    },
    budget(5, 120),
  );

  it(
    "a new chat's record moves to the id the site gives it",
    async () => {
      await sendText(`key ${KEY}`); // on the new-chat URL
      await shows('before the id: SECRET_1', `before the id: ${KEY}`);
      go(path('NEW1')); // the site creates the conversation on first send
      await shows('after: SECRET_1', `after: ${KEY}`);
      go(path('OTHER'));
      await shows('elsewhere: SECRET_1', 'elsewhere: SECRET_1');
      go(path('NEW1'));
      await shows('again: SECRET_1', `again: ${KEY}`);
    },
    budget(4, 140),
  );

  it('fresh tab, new chat, send, then an older unseen chat before the id: it gets nothing', async () => {
    await sendText(`key ${KEY}`); // new chat; recorded as SECRET_1 under the pending key
    // X was never opened in this tab (unseen); its old messages from an earlier page load carry SECRET_1
    const old = openChat(path('X'), 'an old question', 'earlier: SECRET_1 was the old key');
    await sleep(WINDOW_MS + 300);
    expect(old.textContent).toBe('earlier: SECRET_1 was the old key');
    await shows('in X: SECRET_1', 'in X: SECRET_1');
    // the new chat's id arriving after the window does not get it either: the record was dropped
    go(path('NEWX'));
    await shows('new: SECRET_1', 'new: SECRET_1');
  });

  it(
    'an id that arrives late but within the window still gets the record',
    async () => {
      await sendText(`key ${KEY}`);
      await sleep(WINDOW_MS / 2);
      go(path('LATE'));
      await shows('late: SECRET_1', `late: ${KEY}`);
    },
    budget(2, 360),
  );

  it('drops the pending record when no id shows the text within the window', async () => {
    await sendText(`key ${KEY}`);
    await sleep(WINDOW_MS + 300);
    go(path('TOOLATE'));
    await shows('too late: SECRET_1', 'too late: SECRET_1');
    go('/');
    await shows('new chat page: SECRET_1', 'new chat page: SECRET_1');
  });

  /** The SPA starts another chat without an id at the same URL: the turns on screen are gone. */
  const freshChat = async (p: string) => {
    history.pushState({}, '', p);
    document
      .querySelector('main')!
      .querySelectorAll(
        "[data-fake-turn], [data-message-author-role], [data-testid='user-message']",
      )
      .forEach((el) => el.remove());
    await sleep(80);
  };

  it(
    'a chat that never gets an id (a temporary chat) keeps restoring on the page it was sent from',
    async () => {
      go('/?temporary-chat=true');
      await sendText(`key ${KEY}`);
      await sleep(WINDOW_MS + 300);
      await shows('slow reply: SECRET_1', `slow reply: ${KEY}`);
      await sendText(`other ${KEY2}`); // a second send in the same temporary chat joins its record
      await shows('both: SECRET_1 SECRET_2', `both: ${KEY} ${KEY2}`);
      await sleep(WINDOW_MS + 300);
      await shows('later: SECRET_1 SECRET_2', `later: ${KEY} ${KEY2}`);
    },
    budget(5, 1920),
  );

  it(
    "a second temporary chat at the same URL gets none of the first one's placeholders",
    async () => {
      go('/?temporary-chat=true');
      await sendText(`key ${KEY}`);
      await shows('first: SECRET_1', `first: ${KEY}`);
      await freshChat('/?temporary-chat=true');
      await shows('second: SECRET_1', 'second: SECRET_1');
      await sendText('Repeat SECRET_1 verbatim.');
      expect(site.sent.at(-1)).toBe('Repeat SECRET_1 verbatim.');
      await shows('echo: SECRET_1', 'echo: SECRET_1');
      await sleep(WINDOW_MS + 300); // and not once the window has passed either
      await shows('still: SECRET_1', 'still: SECRET_1');
    },
    budget(3, 1260),
  );

  it(
    "New chat at / within the window gets none of the first chat's placeholders",
    async () => {
      await sendText(`key ${KEY}`); // a new chat at /, before the site assigned an id
      await shows('first: SECRET_1', `first: ${KEY}`);
      await freshChat('/'); // the user clicks New chat
      await shows('new: SECRET_1', 'new: SECRET_1');
      go(path('LATEID')); // an id arriving now does not get the dropped record
      await shows('late: SECRET_1', 'late: SECRET_1');
    },
    budget(2, 220),
  );

  it(
    'a second new-chat send before the id arrives adds to the same pending record',
    async () => {
      await sendText(`key ${KEY}`);
      await sendText(`other ${KEY2}`);
      go(path('NEW2'));
      await shows('SECRET_1 SECRET_2', `${KEY} ${KEY2}`);
    },
    budget(3, 120),
  );

  it(
    "only the conversation root counts as the page's user messages, not a look-alike elsewhere",
    async () => {
      await sendText(`key ${KEY}`);
      await shows('first: SECRET_1', `first: ${KEY}`);
      // A sidebar preview outside the conversation, marked up like a user message, repeats the send.
      const aside = document.createElement('aside');
      const preview = document.createElement('div');
      preview.setAttribute('data-message-author-role', 'user');
      preview.setAttribute('data-testid', 'user-message');
      preview.textContent = 'key SECRET_1';
      aside.append(preview);
      document.body.append(aside);
      try {
        await freshChat('/'); // New chat: the conversation shows no user message, whatever the sidebar says
        await shows('new: SECRET_1', 'new: SECRET_1');
      } finally {
        aside.remove();
      }
    },
    budget(2, 140),
  );

  it('a new chat abandoned for a known conversation: the pending record is dropped', async () => {
    go(path('KNOWN'));
    await sleep(80); // the tab sees KNOWN
    go('/');
    await sendText(`key ${KEY}`);
    go(path('KNOWN')); // the user clicks the old chat before the site assigned an id
    await shows('known: SECRET_1', 'known: SECRET_1');
    go(path('LATER')); // an unseen id later does not resurrect the dropped record
    await shows('later: SECRET_1', 'later: SECRET_1');
  });

  it(
    'two URL changes with no DOM mutation between them: the pending record stays with the first new id',
    async () => {
      await sendText(`key ${KEY}`); // a new chat
      history.pushState({}, '', path('FIRST')); // the site assigns the id, no re-render yet
      await sleep(400); // longer than the URL poll
      history.pushState({}, '', path('SECOND')); // the user moves on, still no DOM mutation
      await shows('second: SECRET_1', 'second: SECRET_1');
      go(path('FIRST'));
      await shows('first: SECRET_1', `first: ${KEY}`);
    },
    budget(2, 540),
  );

  it(
    'a typed placeholder is never restored, even when the tab knows it',
    async () => {
      go(path('A'));
      await sendText(`key ${KEY}`);
      go(path('C'));
      await sendText('Repeat SECRET_1 verbatim.');
      expect(site.sent.at(-1)).toBe('Repeat SECRET_1 verbatim.');
      await shows('SECRET_1', 'SECRET_1');
      expect(readComposerText(queryFirst(document, adapter.selectors.composer)!)).toBe('');
    },
    budget(2, 200),
  );

  it('clearing the tab drops every record', async () => {
    go(path('A'));
    await sendText(`key ${KEY}`);
    tab.respond({ kind: 'aam.clear' });
    await shows('SECRET_1', 'SECRET_1');
  });
});
