// A site adapter is data: every selector for one site lives in that site's module and nowhere
// else, so a site redesign means editing one small file (and its saved fixture).

export interface SiteSelectors {
  /** The prompt composer: a contenteditable (ProseMirror) or a textarea. First match wins. */
  composer: string[];
  /** The send button. Clicked programmatically after the prompt has been judged and rewritten. */
  submit: string[];
  /** Where the conversation renders; placeholders are restored in text under it (never in the composer). */
  conversation: string[];
  /**
   * A user message in the conversation; the last match is the newest. A new chat's record moves to
   * a conversation id only when that conversation shows the text just sent here (§4.5).
   */
  userMessage: string[];
  /**
   * The control a site shows instead of the send button while a reply is being written (a stop
   * button). While one is present a missing send button is `pending`, not a failure.
   */
  busy: string[];
}

export interface SiteAdapter {
  id: string;
  /**
   * The revision of this adapter's selectors, as the date they were last changed. Bump it with
   * every selector change: the diagnostics report it, so a report says which selectors it tested.
   */
  version: string;
  /** Hostnames this adapter serves (exact match). */
  hostnames: string[];
  selectors: SiteSelectors;
  /**
   * Which selector groups have been confirmed against the live site. We cannot sign in to these
   * sites from CI, so everything starts `false` and is flipped by a person with a session — the
   * saved fixture only proves the code against our best reconstruction of the DOM.
   */
  verified: Record<keyof SiteSelectors, boolean>;
  /**
   * The key combinations that send from the composer, each `[Ctrl+][Alt+][Meta+]Enter`; every one
   * is judged before it goes out. Shift+Enter is a newline and never one. Any other Enter
   * combination (Shift+Cmd+Enter, Ctrl+Alt+Enter…) might send: it is held while sends are held,
   * and left to the page otherwise (unverified on the live sites; the README's live check asks).
   */
  sendKeys: string[];
  /**
   * The site's conversation id in a URL path, or undefined for a new chat (or any page that is not
   * one conversation). Keys the tab's record of what it emitted into each conversation (§4.5).
   */
  conversationId(pathname: string): string | undefined;
}
