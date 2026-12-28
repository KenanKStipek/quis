// The adapter self-test (docs/aam-plugin.md §8.2): checks that every selector and editor hook the
// adapter needs is found and usable on this page, per group, and reports counts, element kinds and
// booleans — never page text, never the conversation id. It reads the page and changes nothing: it
// never touches the draft, the selection or the editor.
//
// Groups and what a failure means:
//   composer        required  the match is not an editor, or the selector matches more than one
//                             element (a fallback selector that also matches an edit-and-resend
//                             box: which is ours is unknown); or no match while the page has an editor
//                             (textarea, contenteditable) the adapter doesn't recognise, or after a
//                             send was attempted without one. With no match and nothing editable
//                             (single-line inputs don't count) it is pending: a page with no message
//                             box (recents, settings) is idle, not broken. Sends are blocked the
//                             same either way (intercept.ts); only the banner and badge differ.
//   submit          required  text in the composer but no send button (pending while it is empty:
//                             the site may only render the button once there is text, and while
//                             the site's stop button shows: a reply is being written)
//   editor          required  the insert-text path is unavailable (every send is held), or the
//                             editor refused a rewrite on this page (until reload, only prompts that
//                             need a rewrite are held; one judged and unchanged still goes out)
//   conversation    optional  no conversation root: placeholders are not restored on screen
//   userMessage     optional  a conversation page with no user message: a new chat's record never
//                             moves to its id, so its replies keep their placeholders (fail safe)
//   conversationId  optional  never fails; pending on a new chat or any page that is not one chat
//   engine          optional  the engine host failed; every prompt is held back anyway
// A failing required group makes the report `blocking`: sends from this page are held back
// (intercept.ts) and the "not protected" banner and the toolbar badge say so.

import { GROUPS, REQUIRED, type GroupName } from '../shared/groups.js';
import type { EngineDiagnostics, EngineFailure } from '../shared/messages.js';
import type { SiteAdapter } from '../sites/index.js';
import { EDITABLE, isTextControl, readComposerText } from './composer.js';

export type GroupState = 'pass' | 'fail' | 'pending';
export { GROUPS, REQUIRED, type GroupName };

interface Group {
  state: GroupState;
  required: boolean;
}
/** Which of the adapter's own selectors matched: its index and string, and how many elements. */
interface Match {
  index: number | null;
  selector: string | null;
  count: number;
}
export type ComposerKind = 'contenteditable' | 'textarea' | 'input' | 'other';

export interface SelfTestReport {
  /** A required group fails: sends from this page are held back. */
  blocking: boolean;
  /** The groups whose state is `fail`, in GROUPS order. */
  failing: GroupName[];
  groups: {
    composer: Group &
      Match & {
        kind: ComposerKind | null;
        proseMirror: boolean;
        /** The page has a multi-line editor the adapter doesn't recognise. */
        otherEditor: boolean;
      };
    submit: Group & Match & { enabled: boolean | null; busy: boolean };
    editor: Group & {
      path: 'execCommand' | 'value' | null;
      insertText: boolean;
      insertParagraph: boolean;
      delete: boolean;
      selection: boolean;
      /** The insert-text path is there (the commands and the selection, or a textarea's value). */
      usable: boolean;
      /** The editor refused a rewrite on this page (sticks until reload). */
      refused: boolean;
    };
    conversation: Group & Match & { containsComposer: boolean };
    /** Whether user messages were found (not how many: that counts the user's turns). */
    userMessage: Group & Omit<Match, 'count'> & { found: boolean };
    conversationId: Group & { parsed: boolean };
    engine: Group & {
      ready: boolean;
      compileMs: number | null;
      failures: number;
      lastFailure: EngineFailure | null;
    };
  };
}

export interface SelfTestContext {
  /** Whether the editor refused a composer rewrite on this page. */
  refused?: () => boolean;
  /** Whether a send was attempted while no composer was recognised (until one is found). */
  sendWithoutComposer?: () => boolean;
  /** The engine host's counts and timings (absent in tests without one). */
  engine?: () => EngineDiagnostics;
}

interface Found extends Match {
  el: HTMLElement | null;
}

function match(root: ParentNode | null, selectors: string[]): Found {
  if (root)
    for (let index = 0; index < selectors.length; index++) {
      const all = root.querySelectorAll<HTMLElement>(selectors[index]);
      if (all.length > 0)
        return { el: all[0], index, selector: selectors[index], count: all.length };
    }
  return { el: null, index: null, selector: null, count: 0 };
}

const strip = ({ index, selector, count }: Found): Match => ({ index, selector, count });

function composerKind(el: HTMLElement): ComposerKind {
  if (el.tagName === 'TEXTAREA') return 'textarea';
  if (el.tagName === 'INPUT') return 'input';
  const ce = el.getAttribute('contenteditable');
  return ce !== null && ce !== 'false' ? 'contenteditable' : 'other';
}

function supported(doc: Document, command: string): boolean {
  try {
    return typeof doc.execCommand === 'function' && doc.queryCommandSupported(command);
  } catch {
    return false;
  }
}

export function runSelfTest(
  doc: Document,
  adapter: SiteAdapter,
  ctx: SelfTestContext,
): SelfTestReport {
  const { selectors } = adapter;
  const composer = match(doc, selectors.composer);
  const kind = composer.el ? composerKind(composer.el) : null;
  // Exactly one match: with two, the first in the page may be an edit box, and the real one would
  // be treated as known.
  const composerOk = kind !== null && kind !== 'other' && composer.count === 1;
  const otherEditor = Array.from(doc.querySelectorAll(EDITABLE)).some(
    (el) => !el.closest('[data-aam-ignore]') && !(composer.el && composer.el.contains(el)),
  );
  const composerState: GroupState = composerOk
    ? 'pass'
    : composer.el || otherEditor || ctx.sendWithoutComposer?.()
      ? 'fail'
      : 'pending';
  const hasText = composerOk && readComposerText(composer.el!).trim() !== '';

  const submit = match(doc, selectors.submit);
  const button = submit.el as HTMLButtonElement | null;
  const busy = !button && match(doc, selectors.busy).el !== null;

  const win = doc.defaultView;
  const textControl = composerOk && isTextControl(composer.el!);
  const commands = {
    insertText: supported(doc, 'insertText'),
    insertParagraph: supported(doc, 'insertParagraph'),
    delete: supported(doc, 'delete'),
  };
  const selection =
    typeof win?.getSelection === 'function' && typeof doc.createRange === 'function';
  const refused = ctx.refused?.() ?? false;
  const editorUsable =
    textControl ||
    (commands.insertText && commands.insertParagraph && commands.delete && selection);

  const conversation = match(doc, selectors.conversation);
  const userMessage = match(conversation.el, selectors.userMessage);
  const parsed = win ? adapter.conversationId(win.location.pathname) !== undefined : false;
  const engine = ctx.engine?.();
  const failures = engine ? Object.values(engine.failures).reduce((n, c) => n + c, 0) : 0;

  const groups: SelfTestReport['groups'] = {
    composer: {
      state: composerState,
      required: true,
      ...strip(composer),
      kind,
      proseMirror: !!composer.el?.classList.contains('ProseMirror'),
      otherEditor,
    },
    submit: {
      state: button ? 'pass' : hasText && !busy ? 'fail' : 'pending',
      required: true,
      ...strip(submit),
      enabled: button ? !button.disabled && button.getAttribute('aria-disabled') !== 'true' : null,
      busy,
    },
    editor: {
      state: !composerOk ? 'pending' : editorUsable && !refused ? 'pass' : 'fail',
      required: true,
      path: !composerOk ? null : textControl ? 'value' : 'execCommand',
      ...commands,
      selection,
      usable: editorUsable,
      refused,
    },
    conversation: {
      state: conversation.el ? 'pass' : 'fail',
      required: false,
      ...strip(conversation),
      containsComposer: !!conversation.el && !!composer.el && conversation.el.contains(composer.el),
    },
    userMessage: {
      state: userMessage.el ? 'pass' : conversation.el && parsed ? 'fail' : 'pending',
      required: false,
      index: userMessage.index,
      selector: userMessage.selector,
      found: userMessage.el !== null,
    },
    conversationId: { state: parsed ? 'pass' : 'pending', required: false, parsed },
    engine: {
      state: engine?.lastFailure ? 'fail' : engine?.compileMs != null ? 'pass' : 'pending',
      required: false,
      ready: engine?.compileMs != null,
      compileMs: engine?.compileMs ?? null,
      failures,
      lastFailure: engine?.lastFailure ?? null,
    },
  };
  const failing = GROUPS.filter((g) => groups[g].state === 'fail');
  return { blocking: failing.some((g) => groups[g].required), failing, groups };
}

const LABELS: Record<GroupName, string> = {
  composer: "this site's message box was not found",
  submit: "this site's send button was not found",
  editor: "this site's message box does not take Archangel Michael's edits",
  conversation: 'the conversation was not found, so placeholders are not restored on screen',
  userMessage: 'your messages were not found in the conversation, so a new chat is not restored',
  conversationId: '',
  engine: 'the judging engine failed',
};

/** Plain words for a failing group (for the banner, the notice and the popup). */
export function describeGroup(group: GroupName): string {
  return LABELS[group];
}

/**
 * Whether a send from the composer must be held back before it is judged, and the notice that says
 * why: a failing required group, or a reply still being written (the stop button shows instead of
 * the send button). Undefined when the send may go ahead.
 */
export function sendHold(report: SelfTestReport): string | undefined {
  // A refused rewrite alone holds only the prompts that need one (`rewriteHold`), after judging.
  const holding = report.failing.filter(
    (g) => REQUIRED.includes(g) && !(g === 'editor' && report.groups.editor.usable),
  );
  if (holding.length) return heldBackMessage(report);
  if (report.groups.submit.state === 'pending' && report.groups.submit.busy)
    return 'A reply is still being written. Wait for the reply to finish, then send again.';
  return undefined;
}

/**
 * After judging: whether a prompt whose judged text differs from what is in the box (a placeholder,
 * forward mapping) must be held back, because the editor already refused a rewrite on this page.
 */
export function rewriteHold(report: SelfTestReport): string | undefined {
  return report.groups.editor.refused
    ? 'The message box refused an edit on this page earlier, so a prompt that needs placeholders is held back. Reload the page.'
    : undefined;
}

/** The inline notice when a send is held back because a required group fails ("Nothing was sent" follows). */
export function heldBackMessage(report: SelfTestReport): string {
  const first = report.failing.find((g) => REQUIRED.includes(g)) ?? report.failing[0];
  return (
    `Its self-test failed on this page: ${describeGroup(first)}. ` +
    'Reload the page. If it keeps failing, the site has changed and the extension needs an update.'
  );
}
