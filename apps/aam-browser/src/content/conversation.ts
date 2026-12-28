// The tab's record of what it emitted into each conversation (docs/aam-plugin.md §4.5). The sites
// keep the conversation on their servers and never re-send it through AAM, so "the traffic being
// answered" is this record: the union of the placeholders each send emitted, keyed by the site's
// conversation id from the URL. Visual restore uses only the record of the conversation on screen,
// so a placeholder the user typed — or one emitted into another conversation — is never restored.
//
// A send from a new chat (no id in the URL yet) goes to a pending record. It moves to a conversation
// id only when that conversation, within `windowMs` of the last send, shows the text just sent as its
// newest user message — and the id is not one this tab already knows. Unseenness alone is never
// enough: after a page load every older chat in the sidebar is unseen too. Otherwise the record is
// dropped: on a known conversation at once, on any other page once the window has passed. A chat that
// never gets an id (a temporary chat) keeps its pending record while the tab stays on the page it
// was sent from, but it can no longer move. The record also ends with its chat: once one of its
// sends has been shown, a page with no user message, or whose newest user message is none of the
// record's sends, is another chat at the same URL (a new temporary chat, New chat), so the record
// is dropped.
//
// RADIOACTIVE by association: placeholder names only, but in this content script's memory only —
// never storage (§6). A reloaded tab starts empty and restore reports "unavailable".

import type { Aam, ReplyRestore } from '@archangelmichael/aam';

/**
 * Default window for a new chat's id to show up. The sites put the new conversation's id in the URL
 * as soon as their server has created it, normally within one to three seconds of the send; ten
 * seconds leaves room for a slow network. The window only bounds how long a pending record may wait;
 * what decides the move is the page showing the text just sent.
 */
export const DEFAULT_PENDING_WINDOW_MS = 10_000;

/**
 * Text compared with what the page shows, without whitespace: the sites' rendering adds and removes
 * it (paragraphs become blocks whose `textContent` has no line break between them).
 */
export function normalizeSent(text: string): string {
  return text.replace(/\s+/g, '');
}

export interface ConversationPage {
  /** The conversation id in the URL now, or undefined for a new chat. */
  conversationId(): string | undefined;
  /** The URL now (a pending record that can no longer move stays only on the page it was sent from). */
  href(): string;
  /** The text of the newest user message on screen, if any. */
  newestUserText(): string | undefined;
  now?: () => number;
  windowMs?: number;
}

export interface ConversationRecords {
  /** Record what one send emitted into the conversation on screen now; `sent` is the text sent. */
  add(emitted: Iterable<string>, sent: string): void;
  /** The restore for the conversation on screen now. */
  current(): ReplyRestore;
  /** Changes whenever `current()` would restore a different set (navigation, new placeholders). */
  version(): number;
  /** Reserve a text on screen for the session (`Session.reserve`). */
  reserve(text: string): void;
  /** Forget every record (with the session, e.g. when the user clears the tab). */
  clear(): void;
}

/** Most sends a pending record remembers (the newest are the ones a page can show as newest). */
const PENDING_SENDS_MAX = 32;

interface Pending {
  placeholders: Set<string>;
  /** The text of the last send, as sent (with placeholders). */
  sent: string;
  /** The record's sends, as sent, newest last. */
  sends: string[];
  /** Whether the page has shown one of them as its newest user message. */
  shown: boolean;
  deadline: number;
  href: string;
}

export function createConversationRecords(aam: Aam, page: ConversationPage): ConversationRecords {
  const now = page.now ?? (() => Date.now());
  const windowMs = page.windowMs ?? DEFAULT_PENDING_WINDOW_MS;
  const records = new Map<string, Set<string>>();
  const seen = new Set<string>(); // conversation ids this tab has been on (or recorded into)
  let pending: Pending | undefined; // a new chat's sends, before the site gave it an id
  let onScreen: string | undefined;
  let version = 0;

  const drop = () => {
    if (pending) version += 1;
    pending = undefined;
  };

  /** Whether the page shows `sent` as `text` (as sent, or restored on screen). */
  const isSend = (p: Pending, sent: string, text: string): boolean =>
    text === normalizeSent(sent) ||
    text === normalizeSent(aam.restoreFor(p.placeholders).text(sent));

  /** Whether the page shows the pending send as its newest user message. */
  const showsPendingSend = (p: Pending): boolean => {
    const shown = page.newestUserText();
    return shown !== undefined && isSend(p, p.sent, normalizeSent(shown));
  };

  /** A pending record ends with its chat: once shown, the page must keep showing one of its sends. */
  const followChat = (p: Pending) => {
    const shown = page.newestUserText();
    const ours =
      shown !== undefined && p.sends.some((sent) => isSend(p, sent, normalizeSent(shown)));
    if (ours) p.shown = true;
    else if (p.shown) drop(); // no user message, or another chat's: the user left this chat
  };

  /** Bring the records in line with the page: move or drop a pending record, note the id as seen. */
  const observe = (): Set<string> | undefined => {
    const id = page.conversationId();
    if (id !== onScreen) {
      onScreen = id;
      version += 1;
    }
    if (pending && id === undefined) followChat(pending);
    const open = pending !== undefined && now() <= pending.deadline;
    if (pending && !open && (id !== undefined || page.href() !== pending.href)) drop();
    if (id === undefined) return pending?.placeholders;
    if (seen.has(id)) {
      drop(); // a conversation this tab already knows is never the new chat
      return records.get(id);
    }
    if (!pending) {
      seen.add(id);
      return records.get(id);
    }
    if (showsPendingSend(pending)) {
      records.set(id, pending.placeholders);
      seen.add(id);
      pending = undefined;
      version += 1;
      return records.get(id);
    }
    // Not (yet) this chat's page: nothing restores here, and the id stays open to the pending record
    // until the window closes (the page may still be rendering).
    return undefined;
  };

  return {
    add(emitted, sent) {
      observe();
      const id = page.conversationId();
      let record: Set<string>;
      if (id === undefined) {
        record = pending?.placeholders ?? new Set();
        const sends = [...(pending?.sends ?? []), sent].slice(-PENDING_SENDS_MAX);
        pending = {
          placeholders: record,
          sent,
          sends,
          shown: pending?.shown ?? false,
          deadline: now() + windowMs,
          href: page.href(),
        };
      } else {
        drop(); // a send in a conversation with an id: the new chat, if any, was left
        seen.add(id);
        record = records.get(id) ?? new Set();
        records.set(id, record);
      }
      for (const placeholder of emitted) {
        if (!record.has(placeholder)) {
          record.add(placeholder);
          version += 1;
        }
      }
    },
    current: () => aam.restoreFor(observe() ?? []),
    reserve: (text) => aam.session.reserve(text),
    version() {
      observe();
      return version;
    },
    clear() {
      records.clear();
      seen.clear();
      pending = undefined;
      onScreen = undefined;
      version += 1;
    },
  };
}
