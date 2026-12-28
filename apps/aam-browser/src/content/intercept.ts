// Submit interception: judge the prompt before the page sees it.
//
//   One of the adapter's send keys (Enter, Ctrl/Alt/Cmd+Enter; not mid-IME) in the composer, a click
//   on the send button, or a submit of the composer's form
//     → stop the page's own handling
//     → read the composer, judge it (session placeholders, fail closed)
//     → rejected: show the inline notice, leave the composer for editing, send nothing
//     → otherwise: replace the composer text (if it changed) through the editor's own input
//       handling, let the editor re-render, re-read it, and only if it reads exactly the judged
//       text, click send
//
// Fallback guard: Enter, a send-like click or a form submit from any other multi-line editor with
// text in it (edit-and-resend editors, a composer whose selector drifted) is blocked with a notice:
// AAM cannot judge it, so it does not go out.
//
// Self-test gate: before every send, `heldBack` re-runs the adapter self-test. While a required
// group fails (no composer, send button not found, insert-text path missing) or a reply is still
// being written, nothing goes out from the composer — not even a prompt that would pass
// unchanged — and a send-like click on any other button by the composer (a send button whose
// selector drifted) is blocked too, with the notice. After the editor refused a rewrite, only
// prompts that need one are held (`rewriteHeld`, after judging).
//
// Listeners sit on the window in the capture phase and are installed at document_start, ahead of
// the page's own. Our own click on the send button carries `bypass` so it is not intercepted
// again. If anything is uncertain (judging failed, the rewrite did not take, the composer changed
// meanwhile) nothing is sent: fail closed.

import type { Aam } from '@archangelmichael/aam';

import { queryFirst, type SiteAdapter } from '../sites/index.js';
import { EDITABLE, readComposerText, writeComposerText } from './composer.js';
import type { Notice } from './notice.js';

export interface Interceptor {
  dispose(): void;
}

export interface InterceptOptions {
  doc: Document;
  adapter: SiteAdapter;
  aam: Aam;
  notice: Notice;
  /** How long to wait for the send button to enable after rewriting the composer. */
  enableTimeoutMs?: number;
  /** Text for the notice when judging failed with `engine.error` (e.g. names the failure kind). */
  engineErrorMessage?: () => string;
  /**
   * The placeholders AAM emitted into the composer (§4.5), called once the rewrite took — before
   * sending, so the user's own bubble and the reply can be restored as they render.
   */
  onEmitted?(emitted: ReadonlySet<string>, sent: string): void;
  onSent?(): void;
  /**
   * Runs before every send: a notice text when the page must not send (a required self-test group
   * fails), undefined otherwise.
   */
  heldBack?(): string | undefined;
  /** Whether the editor took a composer rewrite (true) or refused it (false). */
  onRewrite?(ok: boolean): void;
  /**
   * Runs after judging when the judged text differs from the box's: a notice text when the rewrite
   * must not even be tried (the editor already refused one on this page), undefined otherwise.
   */
  rewriteHeld?(): string | undefined;
  /**
   * A send was attempted while no composer is recognised (the self-test then fails the composer
   * group until one is found). Called before `heldBack`.
   */
  onSendWithoutComposer?(): void;
}

const BUTTON = 'button, [role="button"], input[type="submit"]';
/** Buttons that never send: let them through even next to an editor we cannot judge. */
const HARMLESS = /\b(cancel|close|dismiss|discard|stop|back|escape)\b/i;
/** How far up from a clicked button to look for the editor it belongs to. */
const SCOPE_DEPTH = 6;

class ChangedWhileSending extends Error {}

const tick = () => new Promise<void>((r) => setTimeout(r, 0));

/** What sent: the send button, or one of the adapter's send keys (`SiteAdapter.sendKeys`). */
type Trigger = { button: true } | { key: string };

/** `[Ctrl+][Alt+][Shift+][Meta+]Enter`, the form of `SiteAdapter.sendKeys`. */
function comboOf(e: KeyboardEvent): string {
  return `${e.ctrlKey ? 'Ctrl+' : ''}${e.altKey ? 'Alt+' : ''}${e.shiftKey ? 'Shift+' : ''}${e.metaKey ? 'Meta+' : ''}${e.key}`;
}

export function installInterception(options: InterceptOptions): Interceptor {
  const { doc, adapter, aam, notice } = options;
  const win = doc.defaultView!;
  const enableTimeoutMs = options.enableTimeoutMs ?? 1500;
  let bypass = false;
  let busy = false;

  const composer = () => queryFirst(doc, adapter.selectors.composer);
  const submitButton = () => queryFirst(doc, adapter.selectors.submit);
  const asElement = (target: EventTarget | null): Element | null =>
    target instanceof win.Element
      ? target
      : target instanceof win.Node
        ? target.parentElement
        : null;
  const inComposer = (target: EventTarget | null): boolean => {
    const c = composer();
    const el = asElement(target);
    return !!c && !!el && (c === el || c.contains(el));
  };
  /** The one composer the adapter queried, or inside it. Another match is an unknown editor. */
  const isRecognised = (el: Element) => {
    const c = composer();
    return !!c && c.contains(el);
  };
  const onSubmitButton = (target: EventTarget | null): boolean => {
    const el = asElement(target);
    return !!el && adapter.selectors.submit.some((s) => el.closest(s) !== null);
  };
  const onSubmitButtonIn = (root: Element): boolean =>
    adapter.selectors.submit.some((s) => root.querySelector(s) !== null);
  /** A multi-line editor the adapter does not know, with text in it. */
  const unknownEditor = (el: Element | null): HTMLElement | null => {
    if (!el || !el.matches(EDITABLE) || el.closest('[data-aam-ignore]') || isRecognised(el))
      return null;
    const text = readComposerText(el as HTMLElement);
    return text.trim() === '' ? null : (el as HTMLElement);
  };
  const unknownEditorIn = (root: Element): HTMLElement | null => {
    for (const el of Array.from(root.querySelectorAll(EDITABLE))) {
      const found = unknownEditor(el);
      if (found) return found;
    }
    return null;
  };
  /** Whether a clicked button sits by the composer: in its form or fieldset, or a few levels up. */
  const nearComposer = (button: Element, c: HTMLElement): boolean => {
    if (button.closest('form, fieldset')?.contains(c)) return true;
    let scope: Element | null = button.parentElement;
    for (let depth = 0; scope && depth < SCOPE_DEPTH; depth++, scope = scope.parentElement) {
      if (scope === doc.body || scope.tagName === 'MAIN') return false;
      if (scope.contains(c)) return true;
    }
    return false;
  };
  /** The unknown editor a clicked button acts on: within a few levels, never past the composer's area. */
  const editorNear = (button: Element): HTMLElement | null => {
    const form = button.closest('form');
    if (form) return form.contains(composer()) ? null : unknownEditorIn(form);
    let scope: Element | null = button.parentElement;
    for (let depth = 0; scope && depth < SCOPE_DEPTH; depth++, scope = scope.parentElement) {
      if (scope === doc.body || scope.tagName === 'MAIN') return null;
      const c = composer();
      if (c && scope.contains(c)) return null;
      const found = unknownEditorIn(scope);
      if (found) return found;
    }
    return null;
  };

  const block = (event: Event) => {
    event.preventDefault();
    event.stopImmediatePropagation();
    notice.error(
      "Archangel Michael can't judge text sent from this box (only the main message box is protected), so it was not sent. Send it from the main message box instead.",
    );
  };
  /** A send with no recognised composer: never let it through; say why. */
  const holdWithoutComposer = (event: Event) => {
    event.preventDefault();
    event.stopImmediatePropagation();
    options.onSendWithoutComposer?.();
    notice.error(
      options.heldBack?.() ??
        "Its self-test failed on this page: this site's message box was not found. Reload the page.",
    );
  };

  async function sendNow(trigger: Trigger, expected: string) {
    const deadline = Date.now() + enableTimeoutMs;
    await tick(); // let the editor apply the rewrite to its own state and re-render
    let button = submitButton();
    while (button && (button as HTMLButtonElement).disabled && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
      button = submitButton();
    }
    // Immediately before sending: the composer must hold exactly the judged text. Anything typed
    // since, or an editor that did not take the rewrite, is not sent.
    const c = composer();
    if (!c || readComposerText(c) !== expected) throw new ChangedWhileSending();
    bypass = true;
    try {
      if (button && !(button as HTMLButtonElement).disabled) button.click();
      else if ('key' in trigger) {
        // the send key that was pressed (one of the adapter's)
        const k = trigger.key;
        c.dispatchEvent(
          new win.KeyboardEvent('keydown', {
            key: 'Enter',
            code: 'Enter',
            keyCode: 13,
            which: 13,
            ctrlKey: k.includes('Ctrl+'),
            altKey: k.includes('Alt+'),
            metaKey: k.includes('Meta+'),
            bubbles: true,
            cancelable: true,
          }),
        );
      } else throw new Error('send button unavailable');
    } finally {
      bypass = false;
    }
  }

  async function handle(trigger: Trigger) {
    const c = composer();
    if (!c) return;
    const original = readComposerText(c);
    try {
      const request = aam.request();
      const result = await request.user(original, { newest: true });
      if (result.kind === 'rejected') {
        if (result.signals.includes('engine.error')) {
          notice.error(
            options.engineErrorMessage?.() ??
              'The judging engine did not answer, so the prompt is held back (fail closed).',
          );
        } else notice.rejected(result.signals);
        return;
      }
      const current = composer();
      if (!current || readComposerText(current) !== original) {
        notice.error('The prompt changed while it was being judged. Press send again.');
        return;
      }
      if (result.text !== original) {
        const held = options.rewriteHeld?.();
        if (held) {
          notice.error(held);
          return;
        }
        const took = writeComposerText(current, result.text);
        options.onRewrite?.(took);
        if (!took) {
          notice.error('The prompt could not be rewritten safely, so it was not sent.');
          return;
        }
      }
      options.onEmitted?.(request.emitted, result.text);
      const counts = aam.session.counts();
      if (result.text !== original && counts.placeholders > 0) notice.obfuscated(counts.byCategory);
      else notice.hide();
      await sendNow(trigger, result.text);
      options.onSent?.();
    } catch (e) {
      if (e instanceof ChangedWhileSending)
        notice.error(
          'The prompt changed before it could be sent, so it was not sent. Press send again.',
        );
      else notice.error('Archangel Michael is unavailable. Reload the page and try again.');
    }
  }

  function intercept(event: Event, trigger: Trigger) {
    const c = composer();
    if (!c) return holdWithoutComposer(event);
    if (readComposerText(c).trim() === '') {
      // Nothing to judge in our composer. If the self-test says hold (e.g. the composer is
      // ambiguous and the page may send another box), hold; otherwise let the page do what it does.
      const held = options.heldBack?.();
      if (!held) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      notice.error(held);
      return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
    if (busy) return;
    const held = options.heldBack?.();
    if (held) {
      notice.error(held);
      return;
    }
    busy = true;
    void handle(trigger).finally(() => {
      busy = false;
    });
  }

  const onKeydown = (event: KeyboardEvent) => {
    if (event.key !== 'Enter' || event.isComposing || bypass) return;
    const combo = comboOf(event);
    if (combo === 'Shift+Enter') return; // a newline: never a send, never touched
    if (inComposer(event.target)) {
      if (adapter.sendKeys.includes(combo)) return intercept(event, { key: combo });
      // Another combination might send (Shift+Cmd+Enter…): held while sends are held, else the
      // page's. Never judged and sent by us: that could turn a newline into a send.
      const c = composer();
      if (!c || readComposerText(c).trim() === '') return;
      const held = options.heldBack?.();
      if (!held) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      notice.error(held);
      return;
    }
    const target = asElement(event.target);
    if (!unknownEditor(target?.closest(EDITABLE) ?? null)) return;
    if (composer()) block(event);
    else holdWithoutComposer(event);
  };
  const onClick = (event: MouseEvent) => {
    if (bypass) return;
    if (onSubmitButton(event.target)) return intercept(event, { button: true });
    const button = asElement(event.target)?.closest(BUTTON);
    if (!button || button.closest('[data-aam-ignore]')) return;
    // The site's stop button (adapter.selectors.busy) never sends, whatever its label.
    if (adapter.selectors.busy.some((sel) => button.closest(sel) !== null)) return;
    const label = `${button.getAttribute('aria-label') ?? ''} ${button.textContent ?? ''}`;
    if (HARMLESS.test(label)) return;
    if (editorNear(button)) return composer() ? block(event) : holdWithoutComposer(event);
    const c = composer();
    if (!c || readComposerText(c).trim() === '' || !nearComposer(button, c)) return;
    const held = options.heldBack?.();
    if (!held) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    notice.error(held);
  };
  const onFormSubmit = (event: Event) => {
    if (bypass) return;
    const form = asElement(event.target);
    if (!form) return;
    const c = composer();
    if (c && form.contains(c)) intercept(event, { button: true });
    else if (!c && (unknownEditorIn(form) || onSubmitButtonIn(form))) holdWithoutComposer(event);
    else if (unknownEditorIn(form)) block(event);
  };
  const onInput = (event: Event) => {
    if (inComposer(event.target) && !busy) notice.hide();
  };

  win.addEventListener('keydown', onKeydown, true);
  win.addEventListener('click', onClick, true);
  win.addEventListener('submit', onFormSubmit, true);
  win.addEventListener('input', onInput, true);
  return {
    dispose() {
      win.removeEventListener('keydown', onKeydown, true);
      win.removeEventListener('click', onClick, true);
      win.removeEventListener('submit', onFormSubmit, true);
      win.removeEventListener('input', onInput, true);
    },
  };
}
