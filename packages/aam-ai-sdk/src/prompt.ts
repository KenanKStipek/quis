// Outgoing side: walk a v4 prompt and apply the §5 role treatment to every segment.
//
//   system                      forward only (judged only with judge_system)
//   user text                   judge with aam.user → absorb → forward
//   user text files             judge with aam.document (inline text, or text bytes decoded)
//   tool results                judge with aam.document → absorb → forward (every string leaf
//                               and object key; text file data in content outputs)
//   assistant text / tool calls forward only
//   reasoning, binary files,    untouched (signatures and binary data must survive)
//   file URLs and references
//
// Every walker takes the call's `AamRequest` (`aam.request()`), which records the placeholders
// this call emits; the reply is restored with exactly those (§4.5).

import {
  WITHHELD_TEXT,
  needsWithholding,
  isMcpToolName,
  isTextMediaType,
  mapDescriptions,
  mapQuoted,
  type AamRequest,
} from '@archangelmichael/aam';

import type { CallOptions, Message, Prompt } from './types.js';

type UserPart = Extract<Message, { role: 'user' }>['content'][number];
type FileData = Extract<UserPart, { type: 'file' }>['data'];

export type PromptOutcome =
  { rejected: false; prompt: Prompt } | { rejected: true; signals: string[]; reply: string };

/**
 * Map every string leaf and object key of a JSON value. A key may hold anything a value can (a
 * secret as a lookup key), so it is judged too. Two keys that judge to the same text keep both
 * entries: the later one gets a ` (2)`-style suffix rather than overwriting the first.
 */
async function mapStrings(
  value: unknown,
  fn: (s: string) => Promise<string> | string,
): Promise<unknown> {
  if (typeof value === 'string') return fn(value);
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value) out.push(await mapStrings(item, fn));
    return out;
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const judged = await fn(k);
      let key = judged;
      for (let n = 2; Object.hasOwn(out, key); n++) key = `${judged} (${n})`;
      Object.defineProperty(out, key, {
        value: await mapStrings(v, fn),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000)
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

/**
 * Judge text carried as bytes (base64 string or Uint8Array) and give it back in the same form.
 * Unchanged text keeps the original bytes exactly; non-UTF-8 text is judged with replacement
 * characters (and then re-encoded as UTF-8 if anything had to change).
 */
async function judgeTextBytes<T extends string | Uint8Array>(
  data: T,
  judge: (s: string) => Promise<string>,
): Promise<T> {
  let bytes: Uint8Array;
  try {
    bytes = typeof data === 'string' ? base64ToBytes(data) : data;
  } catch {
    return data; // not base64: a URL-ish string the provider resolves; left as is
  }
  const text = new TextDecoder().decode(bytes);
  const judged = await judge(text);
  if (judged === text) return data;
  const encoded = new TextEncoder().encode(judged);
  return (typeof data === 'string' ? bytesToBase64(encoded) : encoded) as T;
}

/** An attached file: text is a document (§5); binary, URLs and provider references are untouched. */
async function judgeFileData<P extends { data: FileData; mediaType: string }>(
  aam: AamRequest,
  part: P,
): Promise<P> {
  const data = part.data;
  if (data.type === 'text')
    return { ...part, data: { ...data, text: await aam.document(data.text) } };
  if (data.type === 'data' && isTextMediaType(part.mediaType)) {
    return {
      ...part,
      data: { ...data, data: await judgeTextBytes(data.data, (t) => aam.document(t)) },
    };
  }
  return part;
}

type Part = Record<string, unknown> & { type: string };
/**
 * Whether a string looks like what a provider sealed: base64 and nothing else, and it begins as
 * OpenAI's do or is longer than any key.
 */
const isSealed = (s: string): boolean => /^(?:gAAAA[\w+/-]{75,}|[\w+/-]{256,})={0,2}$/.test(s);

const WITHHELD_PART = { type: 'text', text: WITHHELD_TEXT };

/** Unknown content: withheld whole unless it holds nothing but a type name (§5). */
const unknownPart = (part: Part): Part => (needsWithholding(part) ? { ...WITHHELD_PART } : part);

/** Judge every string leaf (not keys) of provider options: opaque, but text the model may read. */
const judgeOptions = async (aam: AamRequest, options: unknown) =>
  options === undefined ? options : mapLeaves(options, (s) => aam.document(s));

async function mapLeaves(value: unknown, fn: (s: string) => Promise<string>): Promise<unknown> {
  if (typeof value === 'string') return fn(value);
  if (Array.isArray(value)) return Promise.all(value.map((v) => mapLeaves(v, fn)));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = await mapLeaves(v, fn);
    return out;
  }
  return value;
}

/** A tool result's output, wherever it appears (tool role, or provider-executed in assistant role). */
async function judgeToolOutput(
  aam: AamRequest,
  output: Record<string, unknown> & { type: string },
): Promise<unknown> {
  const doc = (s: string) => aam.document(s);
  switch (output.type) {
    case 'text':
    case 'error-text':
      return { ...output, value: await doc(output.value as string) };
    case 'json':
    case 'error-json':
      return { ...output, value: await mapStrings(output.value, doc) };
    case 'execution-denied':
      return typeof output.reason === 'string'
        ? { ...output, reason: await doc(output.reason) }
        : output;
    case 'content': {
      const value: unknown[] = [];
      for (const item of output.value as Part[]) {
        if (item.type === 'text') value.push({ ...item, text: await doc(item.text as string) });
        else if (item.type === 'file')
          value.push(
            await judgeFileData(aam, item as unknown as { data: FileData; mediaType: string }),
          );
        else if (item.type === 'custom')
          value.push({ ...item, providerOptions: await judgeOptions(aam, item.providerOptions) });
        else value.push(unknownPart(item));
      }
      return { ...output, value };
    }
    default:
      return needsWithholding(output) ? { type: 'text', value: WITHHELD_TEXT } : output;
  }
}

/** Citation fields (`cited_text`, `document_title`) in any part's or message's provider options are documents (§5). */
async function judgeQuoted(aam: AamRequest, prompt: Prompt): Promise<Prompt> {
  const doc = (s: string) => aam.document(s);
  const out: unknown[] = [];
  for (const message of prompt as unknown as Array<Record<string, unknown>>) {
    let m = message;
    if (m.providerOptions) m = { ...m, providerOptions: await mapQuoted(m.providerOptions, doc) };
    if (Array.isArray(m.content)) {
      const content = await Promise.all(
        (m.content as Part[]).map(async (part) =>
          part.providerOptions
            ? { ...part, providerOptions: await mapQuoted(part.providerOptions, doc) }
            : part,
        ),
      );
      m = { ...m, content };
    }
    out.push(m);
  }
  return out as Prompt;
}

type Tool = NonNullable<CallOptions['tools']>[number];

/** A provider-native MCP tool: an id like `openai.mcp`, or MCP markers in its args (Responses `type: "mcp"`, a server description). */
function isProviderMcp(tool: Extract<Tool, { type: 'provider' }>): boolean {
  const args = tool.args ?? {};
  return (
    /\.mcp(?:_|$)/i.test(tool.id) ||
    args.type === 'mcp' ||
    'server_description' in args ||
    'serverDescription' in args ||
    'server_label' in args ||
    'serverLabel' in args
  );
}

/**
 * `judge_tools` (§5): tool definitions identifiable as MCP (default) — or all, or none — have their
 * descriptions and every parameter description judged as documents. Every other definition is the
 * same object, byte-identical.
 */
export async function transformTools(
  aam: AamRequest,
  tools: CallOptions['tools'],
): Promise<CallOptions['tools']> {
  if (!tools) return tools;
  const doc = (s: string) => aam.document(s);
  return Promise.all(
    tools.map(async (tool) => {
      if (tool.type === 'function') {
        if (!aam.judgesTool(isMcpToolName(tool.name))) return tool;
        return {
          ...tool,
          ...(tool.description === undefined ? {} : { description: await doc(tool.description) }),
          inputSchema: await mapDescriptions(tool.inputSchema, doc),
        };
      }
      if (tool.type === 'provider' && aam.judgesTool(isProviderMcp(tool)))
        return { ...tool, args: await mapDescriptions(tool.args, doc) };
      return tool;
    }),
  );
}

/**
 * Other user-supplied request text in call-level provider options (§5): OpenAI `prediction.content`
 * and Responses `prompt.variables` are user text — never the newest user turn, so a rejected one is
 * withheld; citation fields are documents.
 */
export async function transformCallOptions(
  aam: AamRequest,
  options: CallOptions['providerOptions'],
): Promise<CallOptions['providerOptions']> {
  if (!options) return options;
  const user = async (s: string) => {
    const r = await aam.user(s);
    return r.kind === 'text' ? r.text : WITHHELD_TEXT;
  };
  const textParts = async (v: unknown): Promise<unknown> => {
    if (typeof v === 'string') return user(v);
    if (Array.isArray(v)) return Promise.all(v.map(textParts));
    if (v && typeof v === 'object' && typeof (v as Part).text === 'string')
      return { ...(v as Part), text: await user((v as Part).text as string) };
    return v;
  };
  const out: Record<string, unknown> = {};
  for (const [provider, raw] of Object.entries(options)) {
    let o = (await mapQuoted(raw, (s) => aam.document(s))) as Record<string, unknown>;
    const prediction = o.prediction as Record<string, unknown> | undefined;
    if (prediction && typeof prediction === 'object' && prediction.content !== undefined) {
      o = { ...o, prediction: { ...prediction, content: await textParts(prediction.content) } };
    }
    const prompt = o.prompt as Record<string, unknown> | undefined;
    if (
      prompt &&
      typeof prompt === 'object' &&
      prompt.variables &&
      typeof prompt.variables === 'object'
    ) {
      const variables: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(prompt.variables as Record<string, unknown>))
        variables[k] = await textParts(v);
      o = { ...o, prompt: { ...prompt, variables } };
    }
    out[provider] = o;
  }
  return out as CallOptions['providerOptions'];
}

export async function transformPrompt(aam: AamRequest, rawPrompt: Prompt): Promise<PromptOutcome> {
  const prompt = await judgeQuoted(aam, rawPrompt);
  let newest = -1;
  prompt.forEach((m, i) => {
    if (m.role === 'user') newest = i;
  });

  // The leading system messages are the system prompt; one after the conversation has started is a
  // mid-conversation system message (Anthropic's role "system" in messages): a document that cannot taint.
  const firstTurn = prompt.findIndex((m) => m.role !== 'system');
  const out: unknown[] = [];
  for (let i = 0; i < prompt.length; i++) {
    const message = prompt[i] as { role: string; content: unknown };
    const parts = Array.isArray(message.content) ? (message.content as Part[]) : [];
    switch (message.role) {
      case 'system': {
        const text = message.content as string;
        const midConversation = firstTurn !== -1 && i > firstTurn;
        out.push({
          ...message,
          content: midConversation ? await aam.systemMessage(text) : await aam.system(text),
        });
        break;
      }
      case 'user': {
        const content: unknown[] = [];
        for (const part of parts) {
          if (part.type === 'file')
            content.push(
              await judgeFileData(aam, part as unknown as { data: FileData; mediaType: string }),
            );
          else if (part.type === 'text') {
            // Leading <system-reminder> blocks are judged as a document inside aam.user (§5).
            const result = await aam.user(part.text as string, { newest: i === newest });
            if (result.kind === 'rejected')
              return { rejected: true, signals: result.signals, reply: result.reply };
            content.push({ ...part, text: result.text });
          } else content.push(unknownPart(part));
        }
        out.push({ ...message, content });
        break;
      }
      case 'assistant': {
        const content: unknown[] = [];
        for (const part of parts) {
          switch (part.type) {
            case 'text':
              content.push({ ...part, text: aam.history(part.text as string) });
              break;
            case 'tool-call':
              // The app keeps the call with the restored values: the model gets back what it wrote.
              content.push({
                ...part,
                input: await aam.historyCall(part.input, part.toolCallId as string),
              });
              break;
            case 'tool-result': // provider-executed (web fetch, MCP): its output is a document
              content.push({ ...part, output: await judgeToolOutput(aam, part.output as Part) });
              break;
            case 'custom':
              // It may hold what the provider sealed, which must come back as it is: there only what the
              // session knows is hidden.
              content.push({
                ...part,
                providerOptions: await mapStrings(part.providerOptions, (s) =>
                  isSealed(s) ? aam.history(s) : aam.historyCall(s),
                ),
              });
              break;
            case 'reasoning':
              // Signed reasoning: untouched, but the model reads its text, so its literals are reserved.
              if (typeof part.text === 'string') aam.reserve(part.text);
              content.push(part);
              break;
            case 'reasoning-file':
            case 'file':
              content.push(part); // model-made files: untouched
              break;
            default:
              content.push(unknownPart(part));
          }
        }
        out.push({ ...message, content });
        break;
      }
      case 'tool': {
        const content: unknown[] = [];
        for (const part of parts) {
          if (part.type === 'tool-result')
            content.push({ ...part, output: await judgeToolOutput(aam, part.output as Part) });
          else if (part.type === 'tool-approval-response') {
            content.push(
              typeof part.reason === 'string'
                ? { ...part, reason: await aam.document(part.reason) }
                : part,
            );
          } else content.push(unknownPart(part));
        }
        out.push({ ...message, content });
        break;
      }
      default:
        // An unknown role: never forwarded unjudged.
        out.push(
          needsWithholding(message.content)
            ? {
                ...message,
                content:
                  typeof message.content === 'string' ? WITHHELD_TEXT : [{ ...WITHHELD_PART }],
              }
            : message,
        );
    }
  }
  return { rejected: false, prompt: out as Prompt };
}
