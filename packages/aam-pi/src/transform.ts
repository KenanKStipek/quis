// Message transforms for pi (docs/aam-plugin.md §5), as pure functions over pi's `AgentMessage`
// shapes. Structural types only: this package does not import pi at runtime, and pi's own
// transcript objects are never mutated here — callers get copies.
//
//   user                         judge with aam.user → absorb → forward (newest turn may reject)
//   toolResult / bashExecution   judge with aam.document → absorb → forward
//   custom / *Summary            judge with aam.document (they carry file, tool and chat content)
//   a fetched page               a toolResult or custom message of a tool that fetches or searches the
//                                web (page-tools.ts): as a document, every HTML comment censored
//   assistant text               forward only
//   assistant tool calls         as the model wrote them: pi's transcript holds the restored values
//   system                       forward only (judged only with judge_system), sections included;
//                                tool declarations (toolsAdded) per judge_tools: MCP ones are documents
//   assistant thinking, images   untouched (signatures must survive)
//   unknown block types / roles  withheld when they carry text, untouched when binary (§5)
//
// The transforms take one LLM call's `AamRequest` (`aam.request()`), which records the placeholders
// that call emits; its reply is restored with exactly those (§4.5).

import {
  WITHHELD_TEXT,
  needsWithholding,
  isMcpToolName,
  mapDescriptions,
  type AamRequest,
  type ReplyRestore,
} from '@archangelmichael/aam';

import { isPageMessage, isPageResult } from './page-tools.js';

export interface TextBlock {
  type: 'text';
  text: string;
  [k: string]: unknown;
}
export interface OtherBlock {
  type: string;
  [k: string]: unknown;
}
export type Block = TextBlock | OtherBlock;

export interface PiMessage {
  role: string;
  content?: string | Block[];
  [k: string]: unknown;
}

const isText = (b: Block): b is TextBlock =>
  b.type === 'text' && typeof (b as TextBlock).text === 'string';

/** A tool call's id, which tells it from another with the same strings. */
export const callId = (b: Block): string => (typeof b.id === 'string' ? b.id : '');

export interface TransformResult {
  messages: PiMessage[];
  /** The newest user turn would have been rejected (it was replaced with the withheld marker). */
  rejected?: { signals: string[]; reply: string };
}

type Judge = (text: string) => Promise<string>;

/** How a tool result's or an extension's message is judged: as a page or as a document. */
function outside(aam: AamRequest, m: PiMessage | PiEntry): Judge {
  const page = m.role === 'toolResult' ? isPageResult(m) : isPageMessage(m.customType);
  return (text) => (page ? aam.page(text) : aam.document(text));
}

const withheldBlock = (): TextBlock => ({ type: 'text', text: WITHHELD_TEXT });

/** A block type this transform does not know: withheld whole unless it holds nothing but a type name. */
const unknownBlock = (block: Block): Block => (needsWithholding(block) ? withheldBlock() : block);

async function mapContent(
  content: string | Block[] | undefined,
  judge: Judge,
): Promise<string | Block[] | undefined> {
  if (typeof content === 'string') return judge(content);
  if (!Array.isArray(content)) return content;
  const out: Block[] = [];
  for (const block of content) {
    if (isText(block)) out.push({ ...block, text: await judge(block.text) });
    else if (block.type === 'image') out.push(block);
    else out.push(unknownBlock(block));
  }
  return out;
}

/**
 * Everything that will be sent to the model for the next LLM call. With `summary`, the messages
 * are input to a summarizer: no user turn is the newest, so none rejects (it is withheld instead).
 */
export async function transformContext(
  aam: AamRequest,
  messages: readonly PiMessage[],
  options: { summary?: boolean } = {},
): Promise<TransformResult> {
  let newest = -1;
  if (!options.summary) {
    messages.forEach((m, i) => {
      if (m.role === 'user') newest = i;
    });
  }
  const document: Judge = (text) => aam.document(text);
  const out: PiMessage[] = [];
  let rejected: TransformResult['rejected'];

  for (let i = 0; i < messages.length; i++) {
    const m = messages[i];
    switch (m.role) {
      case 'user': {
        const judge: Judge = async (text) => {
          const r = await aam.user(text, { newest: i === newest });
          if (r.kind === 'rejected') {
            rejected = { signals: r.signals, reply: r.reply };
            return WITHHELD_TEXT; // the model never sees the original; the caller tells the user
          }
          return r.text;
        };
        out.push({ ...m, content: await mapContent(m.content, judge) });
        break;
      }
      case 'assistant': {
        if (!Array.isArray(m.content)) {
          out.push({ ...m });
          break;
        }
        const content: Block[] = [];
        for (const b of m.content) {
          if (isText(b)) content.push({ ...b, text: aam.history(b.text) });
          else if (b.type === 'toolCall' && b.arguments && typeof b.arguments === 'object') {
            // pi's transcript holds the values that were restored: the model gets back what it wrote.
            content.push({ ...b, arguments: await aam.historyCall(b.arguments, callId(b)) });
          } else if (b.type === 'thinking') {
            // Signed: untouched, but the model reads it, so its literals are reserved.
            const thinking = (b as { thinking?: unknown }).thinking;
            if (typeof thinking === 'string') aam.reserve(thinking);
            content.push(b);
          } else content.push(b.type === 'toolCall' ? b : unknownBlock(b));
        }
        out.push({ ...m, content });
        break;
      }
      case 'toolResult':
      case 'custom':
        out.push({ ...m, content: await mapContent(m.content, outside(aam, m)) });
        break;
      case 'bashExecution':
        if (m.excludeFromContext) out.push(m);
        else {
          out.push({
            ...m,
            command: typeof m.command === 'string' ? await document(m.command) : m.command,
            output: typeof m.output === 'string' ? await document(m.output) : m.output,
          });
        }
        break;
      case 'branchSummary':
      case 'compactionSummary':
        out.push({
          ...m,
          summary:
            typeof m.summary === 'string'
              ? await aam.document(m.summary, { context: true })
              : m.summary,
        });
        break;
      case 'system':
        out.push(await systemMessage(aam, m));
        break;
      default:
        out.push(unknownMessage(m));
    }
  }
  return { messages: out, rejected };
}

/**
 * A system message: content and sections forward only (judged only with judge_system); tool
 * declarations (`toolsAdded`) per judge_tools — MCP ones (`mcp__<server>__<tool>`) are documents,
 * the others stay the same objects, byte-identical.
 */
async function systemMessage(aam: AamRequest, m: PiMessage): Promise<PiMessage> {
  const system: Judge = (text) => aam.system(text);
  const document: Judge = (text) => aam.document(text, { context: true });
  const sections =
    m.sections && typeof m.sections === 'object'
      ? Object.fromEntries(
          await Promise.all(
            Object.entries(m.sections as Record<string, unknown>).map(
              async ([k, v]): Promise<[string, unknown]> => [
                k,
                typeof v === 'string' ? await system(v) : v,
              ],
            ),
          ),
        )
      : m.sections;
  const toolsAdded = Array.isArray(m.toolsAdded)
    ? await Promise.all(
        (m.toolsAdded as Array<Record<string, unknown>>).map((t) =>
          aam.judgesTool(isMcpToolName(t?.name))
            ? mapDescriptions(t, document)
            : Promise.resolve(t),
        ),
      )
    : m.toolsAdded;
  return {
    ...m,
    content: await mapContent(m.content, system),
    ...(m.sections === undefined ? {} : { sections }),
    ...(m.toolsAdded === undefined ? {} : { toolsAdded }),
  };
}

/**
 * pi's `context_with_system` view: the full transcript after `context` handlers ran. Only the
 * system messages (prompt, sections, tool declarations) are transformed here; the conversation
 * was already transformed by `context`.
 */
export async function transformSystemMessages(
  aam: AamRequest,
  messages: readonly PiMessage[],
): Promise<PiMessage[]> {
  const out: PiMessage[] = [];
  for (const m of messages) out.push(m.role === 'system' ? await systemMessage(aam, m) : m);
  return out;
}

/** System messages withheld (fail closed), the conversation left as the `context` handler made it. */
export function withholdSystemMessages(messages: readonly PiMessage[]): PiMessage[] {
  return messages.map((m) => (m.role === 'system' ? withholdAll([m])[0] : m));
}

/** An MCP tool declaration with every description withheld (fail-closed fallback). */
function stripDescriptions(value: Record<string, unknown>): Record<string, unknown> {
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk);
    if (v === null || typeof v !== 'object') return v;
    return Object.fromEntries(
      Object.entries(v).map(([k, x]) => [
        k,
        k === 'description' && typeof x === 'string' ? WITHHELD_TEXT : walk(x),
      ]),
    );
  };
  return walk(value) as Record<string, unknown>;
}

/** A role this transform does not know: never forwarded unjudged (pi itself drops unknown roles today). */
function unknownMessage(m: PiMessage): PiMessage {
  const { role, timestamp, ...rest } = m;
  if (!needsWithholding(rest)) return m;
  return {
    role,
    ...(timestamp === undefined ? {} : { timestamp }),
    content: typeof m.content === 'string' ? WITHHELD_TEXT : [withheldBlock()],
  };
}

/** A pi session entry (structural): `message`, `custom_message`, `branch_summary`, `compaction`, … */
export interface PiEntry {
  type: string;
  [k: string]: unknown;
}

/** A `context_edit` entry with a replacement (pi 1.5.2): new content for an earlier entry. */
interface ContextEdit extends PiEntry {
  type: 'context_edit';
  targetId: unknown;
  replacement: { content: PiMessage['content'] } & Record<string, unknown>;
}

const isContextEdit = (e: PiEntry): e is ContextEdit =>
  e.type === 'context_edit' &&
  e.replacement !== null &&
  typeof e.replacement === 'object' &&
  'content' in e.replacement;

/**
 * The roles a context edit's replacement is judged as (pi's `projectContextEntry` edits these). An
 * assistant message's replacement is an extension's text, not the model's: a document.
 */
const EDITABLE = new Set(['user', 'toolResult', 'custom']);

/**
 * Session entries about to be summarized (/tree branch summaries), as copies with every text that
 * reaches the summarizer transformed: messages as in `transformContext` (no turn may reject — it is
 * withheld instead), custom messages and earlier summaries as documents. A context edit's
 * replacement, which pi's summary puts in place of its target's content, is transformed as that
 * target's content (an assistant message's, or a target not among the entries, as a custom message:
 * a document). Other
 * entries are kept.
 */
export async function transformEntries(
  aam: AamRequest,
  entries: readonly PiEntry[],
): Promise<PiEntry[]> {
  const targets = new Map<unknown, PiMessage>();
  for (const e of entries) {
    if (e.type === 'message' && e.message) targets.set(e.id, e.message as PiMessage);
    else if (e.type === 'custom_message')
      targets.set(e.id, { role: 'custom', customType: e.customType });
  }
  const messages: PiMessage[] = [];
  for (const e of entries) {
    if (e.type === 'message') messages.push(e.message as PiMessage);
    else if (isContextEdit(e)) {
      // As its target with the new content: an edited tool result is still that tool's.
      const target = targets.get(e.targetId);
      const as = target !== undefined && EDITABLE.has(target.role) ? target : { role: 'custom' };
      messages.push({ ...as, content: e.replacement.content });
    }
  }
  const { messages: sent } = await transformContext(aam, messages, { summary: true });
  let next = 0;
  const out: PiEntry[] = [];
  for (const e of entries) {
    switch (e.type) {
      case 'message':
        out.push({ ...e, message: sent[next++] });
        break;
      case 'custom_message':
        out.push({
          ...e,
          content: await mapContent(e.content as PiMessage['content'], outside(aam, e)),
        });
        break;
      case 'branch_summary':
      case 'compaction':
        out.push({
          ...e,
          summary:
            typeof e.summary === 'string'
              ? await aam.document(e.summary, { context: true })
              : e.summary,
        });
        break;
      default:
        if (isContextEdit(e)) {
          out.push({ ...e, replacement: { ...e.replacement, content: sent[next++].content } });
        } else out.push(e);
    }
  }
  return out;
}

/**
 * Fail-closed fallback if a transform throws: pi ignores a failing `context` handler and would
 * send the transcript as is, so we hand back a copy with every judged text replaced.
 */
export function withholdAll(messages: readonly PiMessage[]): PiMessage[] {
  const hide = (content: PiMessage['content']): PiMessage['content'] =>
    Array.isArray(content)
      ? content.map((b) =>
          isText(b)
            ? { ...b, text: WITHHELD_TEXT }
            : b.type === 'toolCall'
              ? { ...b, arguments: {} }
              : b.type === 'image' || b.type === 'thinking'
                ? b
                : unknownBlock(b),
        )
      : content === undefined
        ? content
        : WITHHELD_TEXT;
  return messages.map((m) => {
    switch (m.role) {
      case 'user':
      case 'toolResult':
      case 'custom':
      case 'assistant':
        return { ...m, content: hide(m.content) };
      case 'bashExecution':
        return { ...m, command: WITHHELD_TEXT, output: WITHHELD_TEXT };
      case 'branchSummary':
      case 'compactionSummary':
        return { ...m, summary: WITHHELD_TEXT };
      case 'system':
        return {
          ...m,
          content: hide(m.content),
          ...(m.sections === undefined ? {} : { sections: {} }),
          ...(Array.isArray(m.toolsAdded)
            ? {
                toolsAdded: (m.toolsAdded as Array<Record<string, unknown>>).map((t) =>
                  isMcpToolName(t?.name) ? stripDescriptions(t) : t,
                ),
              }
            : {}),
        };
      default:
        return unknownMessage(m);
    }
  });
}

/**
 * Restore an assistant message's text and tool-call arguments with the restore of the call that
 * produced it (taint applies to the arguments). Returns a copy, or undefined when nothing changed.
 * Thinking blocks are never touched.
 */
export function restoreAssistantMessage(
  restore: ReplyRestore,
  message: PiMessage,
): PiMessage | undefined {
  if (message.role !== 'assistant' || !Array.isArray(message.content)) return undefined;
  let changed = false;
  const content = message.content.map((b): Block => {
    if (isText(b)) {
      const text = restore.text(b.text);
      if (text !== b.text) changed = true;
      return text === b.text ? b : { ...b, text };
    }
    if (b.type === 'toolCall' && b.arguments && typeof b.arguments === 'object') {
      // Asked where nothing is restored too: the session remembers what the model wrote.
      const restored = restore.toolJson(b.arguments, callId(b));
      if (JSON.stringify(restored) !== JSON.stringify(b.arguments)) {
        changed = true;
        return { ...b, arguments: restored };
      }
    }
    return b;
  });
  return changed ? { ...message, content } : undefined;
}
