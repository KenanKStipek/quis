// @vitest-environment jsdom
// Visual restore details: no second restore of text we already restored when new placeholders
// arrive, plaintext-only editors are left alone, and placeholders this tab cannot restore (the map
// was lost on reload) are reported instead of silently left (docs/aam-plugin.md §6).
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';
import { ReplyRestore, Session } from '@archangelmichael/aam';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { createRestorer, type Restorer } from '../src/content/restore.js';
import { startTab } from '../src/content/tab.js';
import { chatgpt } from '../src/sites/index.js';
import { budget, eventually, loadFixture, sleep } from './helpers.js';

let restorer: Restorer | undefined;

/** A restore source over a session, with these placeholders emitted into the conversation. */
const emitted = (session: Session, placeholders: string[]) => ({
  current: () => new ReplyRestore(session.restoreDict(placeholders)),
  version: () => session.counts().placeholders,
});
afterEach(() => restorer?.stop());

describe('visual restore', () => {
  beforeEach(() => loadFixture('chatgpt'));

  it(
    'does not restore again what it already restored when the placeholder count changes',
    async () => {
      const session = new Session();
      // an original that is itself placeholder-shaped
      session.absorb('SECRET_1', { SECRET_1: 'EMAIL_1' });
      restorer = createRestorer(document, chatgpt, emitted(session, ['SECRET_1', 'EMAIL_1']));
      restorer.start();
      const p = document.createElement('p');
      p.textContent = 'see SECRET_1';
      document.querySelector('main')!.prepend(p);
      await eventually(() => expect(p.textContent).toBe('see EMAIL_1'));
      session.absorb('EMAIL_1', { EMAIL_1: 'jane@example.com' }); // count changes → full re-walk
      const q = document.createElement('p');
      q.textContent = 'and EMAIL_1';
      document.querySelector('main')!.prepend(q);
      await eventually(() => expect(q.textContent).toBe('and jane@example.com')); // new text is restored
      expect(p.textContent).toBe('see EMAIL_1'); // already-restored text is not restored twice (same walk)
    },
    budget(2),
  );

  it('leaves plaintext-only editors alone', async () => {
    const session = new Session();
    session.absorb('SECRET_1', { SECRET_1: 'sk-test-CANARY-0001' });
    restorer = createRestorer(document, chatgpt, emitted(session, ['SECRET_1', 'EMAIL_1']));
    restorer.start();
    const ed = document.createElement('div');
    ed.setAttribute('contenteditable', 'plaintext-only');
    ed.textContent = 'draft SECRET_1';
    document.querySelector('main')!.prepend(ed);
    await sleep(80); // nothing is restored meanwhile
    expect(ed.textContent).toBe('draft SECRET_1');
  });

  it('reports placeholders it cannot restore (map lost on reload) once', async () => {
    document
      .querySelector('main')!
      .insertAdjacentHTML('afterbegin', '<p>Earlier: use SECRET_3 to deploy.</p>');
    const tab = startTab(document, chatgpt, new MockObfuscatingEngine(), { bannerDelayMs: 10_000 });
    await eventually(() => expect(tab.status().restoreUnavailable).toBe(true));
    const notice = document.querySelector('aam-notice')?.shadowRoot?.textContent ?? '';
    expect(notice).toMatch(/can.t be restored/i);
    expect(notice).toMatch(/never stored/i);
    tab.dispose();
  });
});

describe('placeholder numbering: the conversation on screen', () => {
  beforeEach(() => loadFixture('chatgpt'));

  it('the conversation on screen reserves its literals: a later key never takes their name', () => {
    const session = new Session();
    restorer = createRestorer(document, chatgpt, {
      ...emitted(session, []),
      reserve: (text: string) => session.reserve(text),
    });
    const p = document.createElement('p');
    p.textContent = 'I wrote SECRET_1 and SECRET_3 into config.toml';
    document.querySelector('main')!.prepend(p);
    restorer.scan();
    // Exactly the numbers on screen: SECRET_2 is free, SECRET_3 is skipped.
    expect(session.absorb('key SECRET_1', { SECRET_1: 'sk-test-CANARY-0002' })).toBe(
      'key SECRET_2',
    );
    expect(session.absorb('key SECRET_1', { SECRET_1: 'sk-test-CANARY-0003' })).toBe(
      'key SECRET_4',
    );
  });
});
