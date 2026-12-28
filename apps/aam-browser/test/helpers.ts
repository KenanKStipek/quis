import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { vi } from 'vitest';

import type { SiteAdapter } from '../src/sites/index.js';
import { queryFirst } from '../src/sites/index.js';
import { readComposerText } from '../src/content/composer.js';

const here = dirname(fileURLToPath(import.meta.url));

export function loadFixture(name: 'chatgpt' | 'claude'): void {
  const html = readFileSync(join(here, 'fixtures', `${name}.html`), 'utf8');
  document.open();
  document.write(html);
  document.close();
}

export interface FakeSite {
  sent: string[];
  /** Reply text to render for the next message (placeholders as the model would write them). */
  reply(fn: (sent: string) => string): void;
  dispose(): void;
}

/**
 * jsdom has no `execCommand`. This stands in for the browser's editing commands the way the
 * composer rewrite uses them (select everything, then insertText / insertParagraph at the end).
 * Also stands in for `queryCommandSupported`, which the self-test asks (jsdom has neither).
 * `refuse` lists commands that are reported as supported but then refused, as an editor that
 * ignores them would. Returns an uninstaller. Real editing (ProseMirror) is covered by the browser
 * e2e.
 */
export function installEditingShim(
  doc: Document = document,
  options: { unsupported?: string[]; refuse?: string[] } = {},
): () => void {
  const paragraph = () => {
    const p = doc.createElement('p');
    p.appendChild(doc.createElement('br'));
    return p;
  };
  const shim = (command: string, _ui?: boolean, value?: string): boolean => {
    const range = doc.getSelection()?.rangeCount ? doc.getSelection()!.getRangeAt(0) : null;
    const node = range?.startContainer;
    const root = (node instanceof Element ? node : node?.parentElement)?.closest<HTMLElement>(
      '[contenteditable]',
    );
    if (!range || !root || options.refuse?.includes(command)) return false;
    if (!range.collapsed) {
      root.replaceChildren(paragraph());
      range.setStart(root.lastChild!, 0);
      range.collapse(true);
    }
    const last = root.lastElementChild ?? root.appendChild(paragraph());
    if (command === 'insertParagraph') root.appendChild(paragraph());
    else if (command === 'insertText') {
      last.querySelector('br')?.remove();
      last.appendChild(doc.createTextNode(value ?? ''));
    } else if (command !== 'delete') return false;
    root.dispatchEvent(
      new InputEvent('input', { bubbles: true, inputType: command, data: value ?? null }),
    );
    return true;
  };
  const supported = (command: string) =>
    ['insertText', 'insertParagraph', 'delete'].includes(command) &&
    !options.unsupported?.includes(command);
  const d = doc as unknown as { execCommand?: unknown; queryCommandSupported?: unknown };
  d.execCommand = shim;
  d.queryCommandSupported = supported;
  return () => {
    delete d.execCommand;
    delete d.queryCommandSupported;
  };
}

/** Plays the part of the site's own script: enable the button on input, send on click, render turns. */
export function fakeSite(adapter: SiteAdapter, options: { enableDelayMs?: number } = {}): FakeSite {
  const site: FakeSite = { sent: [], reply: () => {}, dispose: () => {} };
  let replyFn = (sent: string) => `You said: ${sent}`;
  site.reply = (fn) => {
    replyFn = fn;
  };
  const composer = () => queryFirst(document, adapter.selectors.composer)!;
  const button = () => queryFirst(document, adapter.selectors.submit) as HTMLButtonElement;
  const setDisabled = (disabled: () => boolean) => {
    const b = button();
    const c = composer();
    if (b && c) b.disabled = disabled();
  };
  const sync = () => {
    const empty = () => readComposerText(composer()).trim() === '';
    if (!options.enableDelayMs) return setDisabled(empty);
    setDisabled(() => true); // a site that enables Send a little later (e.g. after a React render)
    setTimeout(() => setDisabled(empty), options.enableDelayMs);
  };
  document.addEventListener('input', sync);
  site.dispose = () => document.removeEventListener('input', sync);
  button().addEventListener('click', () => {
    const text = readComposerText(composer());
    site.sent.push(text);
    const main = document.querySelector('main')!;
    const user = document.createElement('div');
    user.setAttribute('data-fake-turn', 'user');
    // both sites' user-message markup, so any adapter finds the newest user message
    user.setAttribute('data-message-author-role', 'user');
    user.setAttribute('data-testid', 'user-message');
    user.textContent = text;
    const assistant = document.createElement('div');
    assistant.setAttribute('data-fake-turn', 'assistant');
    const p = document.createElement('p');
    p.textContent = replyFn(text);
    assistant.appendChild(p);
    main.append(user, assistant); // newest last, as the sites render them
    composer().replaceChildren();
    sync();
  });
  return site;
}

export function type(adapter: SiteAdapter, text: string): HTMLElement {
  const c = queryFirst(document, adapter.selectors.composer)!;
  c.replaceChildren(
    ...text.split('\n').map((line) => {
      const p = document.createElement('p');
      if (line) p.textContent = line;
      else p.appendChild(document.createElement('br'));
      return p;
    }),
  );
  c.dispatchEvent(new InputEvent('input', { bubbles: true }));
  return c;
}

export function press(el: Element, init: KeyboardEventInit = {}): KeyboardEvent {
  const e = new KeyboardEvent('keydown', {
    key: 'Enter',
    bubbles: true,
    cancelable: true,
    ...init,
  });
  el.dispatchEvent(e);
  return e;
}

/**
 * A fixed wait. Only for a negative check (something did *not* happen: nothing was sent, nothing was
 * restored) or where the wait is itself the behaviour under test (a grace period, a window). To
 * check that something *did* happen, use `eventually`.
 */
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * A positive wait: resolves as soon as `check` stops throwing, and fails with its last error once
 * `timeout` ms have passed. A fixed sleep there is a race on a loaded machine: the content script's
 * steps are timers that start from one another (the editor's tick, the send, the restore 50 ms
 * later), so all of them can still be due when the sleep ends. 20 s, so it fails with the assertion
 * before vitest's 30 s test timeout does.
 */
export const eventually = <T>(check: () => T, timeout = 20_000): Promise<T> =>
  vi.waitFor(check, { timeout, interval: 10 });

/**
 * The timeout for a test with `polls` positive waits (`eventually`, each up to 20 s) and `sleepsMs` of
 * fixed waits: room for every poll to use its whole deadline, so a slow one fails with its own
 * assertion rather than vitest's generic 30 s test timeout.
 */
export const budget = (polls: number, sleepsMs = 0): number => polls * 20_000 + sleepsMs + 10_000;
