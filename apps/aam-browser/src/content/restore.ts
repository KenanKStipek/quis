// Visual restore: placeholders in the rendered conversation (SECRET_1 …) are turned back into the
// originals on screen, in this tab only — and only those this tab emitted into the conversation on
// screen (its conversation record, §4.5), never one the user merely typed. The session is in memory;
// after a reload the old messages' placeholders cannot be restored, and that is reported
// ("unavailable") rather than anything being persisted (docs/aam-plugin.md §6).
//
// Text nodes are rewritten in place, never replaced, so the site's framework keeps its references.
// A node we rewrote is never restored again until the site changes it (an original can itself look
// like a placeholder); a node with nothing to restore is revisited when new placeholders arrive.

import type { ReplyRestore } from '@archangelmichael/aam';

import { queryFirst, type SiteAdapter } from '../sites/index.js';

export interface Restorer {
  /** Restore everything currently rendered. */
  scan(): void;
  start(): void;
  stop(): void;
  restoredCount(): number;
}

/** What can be restored on screen now: the conversation record's restore (see conversation.ts). */
export interface RestoreSource {
  current(): ReplyRestore;
  /** Changes whenever `current()` would restore a different set. */
  version(): number;
  /**
   * Reserve a text on screen for the session (`Session.reserve`): the model reads the conversation,
   * so a placeholder-shaped word in it (a reply's own `SECRET_7`) is never a later secret's name.
   */
  reserve?(text: string): void;
}

export interface RestorerOptions {
  /** Called once when the page shows placeholder-shaped tokens this session cannot restore. */
  onUnavailable?(): void;
}

/** Placeholder-shaped tokens (§4.1) standing on their own (§4.2 boundary rule). */
const TOKEN = /(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]*_[1-9][0-9]*(?![A-Za-z0-9_])/g;

export function createRestorer(
  doc: Document,
  adapter: SiteAdapter,
  source: RestoreSource,
  options: RestorerOptions = {},
): Restorer {
  const restoredNodes = new WeakMap<Text, string>(); // nodes we rewrote → what we wrote
  let visited = new WeakMap<Text, string>(); // nodes with nothing to restore → their text then
  let unavailableReported = false;
  let seenVersion = -1;
  let restore: ReplyRestore | undefined; // for `seenVersion`
  let restored = 0;
  let observer: MutationObserver | undefined;
  let pending = new Set<Node>();
  let timer: ReturnType<typeof setTimeout> | undefined;

  const skip = (node: Node): boolean => {
    const el = node.nodeType === 1 ? (node as Element) : node.parentElement;
    if (!el) return true;
    if (
      el.closest(
        "[data-aam-ignore], script, style, textarea, input, [contenteditable='true'], [contenteditable=''], [contenteditable='plaintext-only']",
      )
    ) {
      return true;
    }
    return false;
  };

  /** The restore for what is on screen; rebuilt only when the record or the conversation changed. */
  const sync = (): { restore: ReplyRestore; changed: boolean } => {
    const now = source.version();
    if (restore && now === seenVersion) return { restore, changed: false };
    seenVersion = now;
    restore = source.current();
    return { restore, changed: true };
  };

  const reportUnknown = (data: string, restore: ReplyRestore) => {
    if (unavailableReported || !options.onUnavailable) return;
    for (const m of data.matchAll(TOKEN)) {
      if (!restore.has(m[0])) {
        unavailableReported = true;
        options.onUnavailable();
        return;
      }
    }
  };

  const restoreText = (text: Text, restore: ReplyRestore) => {
    if (restoredNodes.get(text) === text.data || visited.get(text) === text.data) return;
    source.reserve?.(text.data);
    reportUnknown(text.data, restore);
    const { text: out, count } = restore.counting(text.data);
    if (count > 0) {
      text.data = out;
      restored += count;
      restoredNodes.set(text, out);
    } else visited.set(text, text.data);
  };

  const walk = (root: Node, restore: ReplyRestore) => {
    if (root.nodeType === 3) {
      if (!skip(root)) restoreText(root as Text, restore);
      return;
    }
    if (root.nodeType !== 1 || skip(root)) return;
    const walker = doc.createTreeWalker(root, 4 /* SHOW_TEXT */);
    for (let n = walker.nextNode(); n; n = walker.nextNode())
      if (!skip(n)) restoreText(n as Text, restore);
  };

  const conversation = (): HTMLElement | null => queryFirst(doc, adapter.selectors.conversation);

  const flush = () => {
    timer = undefined;
    const nodes = pending;
    pending = new Set();
    const root = conversation();
    if (!root) return;
    const { restore, changed } = sync();
    if (changed) {
      visited = new WeakMap(); // new placeholders (or another conversation) may match text that had nothing to restore before
      walk(root, restore);
      return;
    }
    for (const node of nodes) if (node.isConnected && root.contains(node)) walk(node, restore);
  };

  const schedule = () => {
    if (timer === undefined) timer = setTimeout(flush, 30);
  };

  return {
    scan() {
      pending = new Set();
      const root = conversation();
      if (root) {
        const { restore, changed } = sync();
        if (changed) visited = new WeakMap();
        walk(root, restore);
      }
    },
    start() {
      if (observer) return;
      const View = doc.defaultView;
      if (!View) return;
      observer = new View.MutationObserver((records) => {
        for (const r of records) {
          if (r.type === 'characterData') pending.add(r.target);
          else r.addedNodes.forEach((n) => pending.add(n));
        }
        schedule();
      });
      observer.observe(doc.documentElement, {
        childList: true,
        characterData: true,
        subtree: true,
      });
      // whatever is already on screen (a reloaded conversation) is checked once too
      const root = conversation();
      if (root) pending.add(root);
      schedule();
    },
    stop() {
      observer?.disconnect();
      observer = undefined;
      clearTimeout(timer);
      timer = undefined;
    },
    restoredCount: () => restored,
  };
}
