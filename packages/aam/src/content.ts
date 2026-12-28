// Content-shape helpers for the integrations' payload walkers (docs/aam-plugin.md §5): unknown
// content types or roles that carry text are withheld, never forwarded unjudged; unknown binary is
// left untouched. `carriesText` decides which is which, failing towards "text": any string leaf
// counts unless its key only ever names, identifies, types or locates something, or it is the
// payload of a non-text media type.

/** Keys whose string values are identifiers, types or locations, not content. */
const NON_TEXT_KEYS = new Set([
  'type',
  'kind',
  'id',
  'role',
  'name',
  'mediaType',
  'mimeType',
  'media_type',
  'mime_type',
  'url',
  'uri',
  'filename',
  'toolCallId',
  'toolName',
  'tool_call_id',
  'tool_use_id',
  'toolUseId',
  'approvalId',
  'signature',
  'thinkingSignature',
  'encoding',
  'providerId',
  'timestamp',
]);

const TEXT_MEDIA =
  /^(text(\/|$)|application\/(json|xml|yaml|x-yaml|toml|csv|javascript|x-sh|sql|graphql|ld\+json)$)|\+(json|xml)$/i;

/** Whether a media type is text a model reads (and a secret can hide in). */
export function isTextMediaType(mediaType: string): boolean {
  return TEXT_MEDIA.test(mediaType.split(';')[0].trim());
}

/** Whether an (unknown) content part carries text that would reach the model. */
export function carriesText(value: unknown, depth = 0): boolean {
  if (depth > 32) return true; // pathological nesting: assume text
  if (typeof value === 'string') return value !== '';
  if (Array.isArray(value)) return value.some((v) => carriesText(v, depth + 1));
  if (
    value === null ||
    typeof value !== 'object' ||
    ArrayBuffer.isView(value) ||
    value instanceof ArrayBuffer
  )
    return false;
  const record = value as Record<string, unknown>;
  const media = [record.mediaType, record.mimeType, record.media_type, record.mime_type].find(
    (m): m is string => typeof m === 'string',
  );
  for (const [key, v] of Object.entries(record)) {
    if (NON_TEXT_KEYS.has(key)) continue;
    if (key === 'data' && typeof v === 'string' && media !== undefined && !isTextMediaType(media))
      continue; // binary payload
    if (carriesText(v, depth + 1)) return true;
  }
  return false;
}

/**
 * Whether a string reads as an API type name, not text or a token (the same rule as Rust's and
 * Python's `shape_name`): lowercase words joined by single underscores, digits only after an
 * underscore, at most 48 characters, and no run of 8 or more hex characters holding a letter.
 */
export function isShapeName(s: string): boolean {
  if (s.length > 48 || !/^[a-z]+(?:_[a-z0-9]+)*$/.test(s)) return false;
  return (s.match(/[0-9a-f]{8,}/g) ?? []).every((run) => /^[0-9]+$/.test(run));
}

/**
 * Whether a value of an unknown shape must be withheld (as Rust's and Python's
 * `withheld_shape`): any non-empty string, and any object other than one holding only a `type`
 * that reads as a type name ({@link isShapeName}). Key names, ids, names, nested objects — binary-
 * looking or not — can all hold text or a token, so none of them makes a value safe to forward.
 */
export function needsWithholding(value: unknown): boolean {
  if (typeof value === 'string') return value !== '';
  if (Array.isArray(value)) return value.some(needsWithholding);
  if (value === null || typeof value !== 'object') return false;
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return true;
  const entries = Object.entries(value as Record<string, unknown>);
  return !entries.every(([k, v]) => k === 'type' && typeof v === 'string' && isShapeName(v));
}

/**
 * Context a tool injects at the start of a user message, matched by exact shape: one or more
 * Claude Code `<system-reminder>…</system-reminder>` blocks (and the whitespace after them: ASCII
 * space, tab, CR and LF only, §5 — not `\s`, which also takes U+FEFF and Unicode spaces).
 */
export const INJECTED_CONTEXT = /^(?:<system-reminder>[\s\S]*?<\/system-reminder>[ \t\r\n]*)+/;

/** Claude Code / pi naming for MCP tools: `mcp__<server>__<tool>`. */
export const isMcpToolName = (name: unknown): boolean =>
  typeof name === 'string' && name.startsWith('mcp__');

/** Keys whose string values are descriptions in a tool definition (JSON Schema or provider args). */
const DESCRIPTION_KEYS = new Set(['description', 'server_description', 'serverDescription']);

/**
 * A copy of a tool definition (or its JSON Schema) with every description — the tool's, the MCP
 * server's, and every parameter's at any depth — mapped through `judge`. Nothing else changes.
 */
export async function mapDescriptions<T>(
  value: T,
  judge: (text: string) => Promise<string>,
): Promise<T> {
  if (Array.isArray(value))
    return (await Promise.all(value.map((v) => mapDescriptions(v, judge)))) as T;
  if (value === null || typeof value !== 'object' || ArrayBuffer.isView(value)) return value;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] =
      DESCRIPTION_KEYS.has(k) && typeof v === 'string'
        ? await judge(v)
        : await mapDescriptions(v, judge);
  }
  return out as T;
}

/** Citation fields: text quoted from outside sources, re-sent in history in any role (§5). */
const QUOTED_KEYS = new Set(['cited_text', 'citedText', 'document_title', 'documentTitle']);

/** A copy of `value` with every citation field (at any depth) mapped through `judge`. */
export async function mapQuoted<T>(value: T, judge: (text: string) => Promise<string>): Promise<T> {
  if (Array.isArray(value)) return (await Promise.all(value.map((v) => mapQuoted(v, judge)))) as T;
  if (value === null || typeof value !== 'object' || ArrayBuffer.isView(value)) return value;
  let changed = false;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] =
      QUOTED_KEYS.has(k) && typeof v === 'string' ? await judge(v) : await mapQuoted(v, judge);
    if (out[k] !== v) changed = true;
  }
  return changed ? (out as T) : value;
}
