// The adapter self-test's group names (src/content/selftest.ts), shared with the background
// (toolbar badge) and the popup. Names and our own short labels only.

export type GroupName =
  'composer' | 'submit' | 'editor' | 'conversation' | 'userMessage' | 'conversationId' | 'engine';

export const GROUPS: readonly GroupName[] = [
  'composer',
  'submit',
  'editor',
  'conversation',
  'userMessage',
  'conversationId',
  'engine',
];

/** A failing required group holds back every send from the page (fail closed). */
export const REQUIRED: readonly GroupName[] = ['composer', 'submit', 'editor'];

/** Short labels for the toolbar title and the popup. */
export const SHORT: Record<GroupName, string> = {
  composer: 'message box',
  submit: 'send button',
  editor: 'editing',
  conversation: 'conversation',
  userMessage: 'your messages',
  conversationId: 'conversation id',
  engine: 'engine',
};

export const isGroupName = (v: unknown): v is GroupName =>
  typeof v === 'string' && (GROUPS as readonly string[]).includes(v);
