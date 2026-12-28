// Restore for one reply (docs/aam-plugin.md §4.5). Built from the placeholders the plugin emitted
// into the traffic being answered — this request's payload, or the browser's conversation record —
// never from the whole session map, so a placeholder only a caller typed is never restored. Text,
// the stream restorer and tool-call JSON all derive from this one dictionary. The tool-call side
// keeps an entry only when the mode (`restore.tool_calls`, `restore.categories`) of every one of its
// member categories is `all` (a union carries its members', not only its name's) and taint does not
// withhold it (no member is a SECRET); prose is unaffected.
//
// RADIOACTIVE: holds originals. Console and JSON views show counts only (§6).

import type { ToolCallRestore } from './config.js';
import { memberMode } from './members.js';
import {
  KeySet,
  findMatches,
  mapStrings,
  restoreJson,
  scanReplace,
  scanReplaceNoting,
} from './scan.js';
import { placeholderCategory } from './session.js';
import { JsonArgsRestorer, StreamRestorer } from './stream.js';
import type { WrittenCalls } from './written.js';

/** Categories a tainted session no longer restores into tool-call arguments (§4.5). */
export const TAINT_CATEGORIES: readonly string[] = Object.freeze(['SECRET']);

/** Injection signals (pattern, structural and classifier heuristics) — what taints a session. */
export function isInjectionSignal(name: string): boolean {
  return (
    name.startsWith('pattern.') || name.startsWith('structural.') || name.startsWith('classifier.')
  );
}

/** What decides the tool-call dictionary (§4.5, §7). Omitted fields: `all`, no overrides, untainted. */
export interface ToolCallPolicy {
  tainted?: boolean;
  /**
   * The literal taint (`PLACEHOLDER_LITERALS_SIGNAL`): the session saw more placeholder-shaped
   * literals than it reserves, so no placeholder of any category is restored into tool calls.
   */
  literalsTainted?: boolean;
  toolCalls?: ToolCallRestore;
  categories?: Readonly<Record<string, ToolCallRestore>>;
  /**
   * A placeholder's member categories (`Session.categoriesOf`): its own, and its union's other
   * members'. Default: its own only.
   */
  categoriesOf?: (placeholder: string) => Iterable<string>;
  /** Where the session remembers what the model wrote in its calls (§4.4). */
  written?: WrittenCalls;
}

/**
 * Why a placeholder stays out of tool calls: the `restore` settings, the literal taint, or the taint
 * of an injection signal.
 */
export type KeptBack = 'settings' | 'literals' | 'taint';

/** `value` as it stands in a text, and as an address and base64 spell it (`ReplyRestore.hide`). */
function spellings(value: string): string[] {
  const forms = [value];
  try {
    forms.push(encodeURIComponent(value));
  } catch {
    // half a character (a lone surrogate): no address spells it
  }
  let bytes = '';
  for (const byte of new TextEncoder().encode(value)) bytes += String.fromCharCode(byte);
  const base64 = btoa(bytes);
  return [...forms, base64, base64.replace(/=+$/, '')].filter((form) => form !== '');
}

export class ReplyRestore {
  readonly #text: ReadonlyMap<string, string>;
  readonly #tools: ReadonlyMap<string, string>;
  /** Each map's keys, compiled at its first scan for every text and value after. */
  #textKeys: KeySet | undefined;
  #toolKeys: KeySet | undefined;
  readonly #keptBack: (placeholder: string) => KeptBack | undefined;
  readonly #written: WrittenCalls | undefined;
  /** By the id of a tool call, the placeholders whose values went into it. */
  readonly #put = new Map<string, Set<string>>();

  /** `dict` is placeholder → original for the restorable set; `policy` decides the tool-call side. */
  constructor(dict: ReadonlyMap<string, string>, policy: ToolCallPolicy = {}) {
    this.#text = new Map(dict);
    this.#written = policy.written;
    const { tainted = false, literalsTainted = false, toolCalls = 'all', categories = {} } = policy;
    const categoriesOf = policy.categoriesOf ?? ((p: string) => [placeholderCategory(p)]);
    // Both taints are read once, here, as the reply starts (Rust's reply_restore does the same;
    // Python reads them at each tool call): every name in the restore set was issued before the
    // reply, so a taint set later would not have changed which names could collide.
    this.#keptBack = (placeholder) => {
      if (literalsTainted) return 'literals';
      const members = [...categoriesOf(placeholder)];
      if (members.some((c) => memberMode(c, toolCalls, categories) !== 'all')) return 'settings';
      return tainted && members.some((c) => TAINT_CATEGORIES.includes(c)) ? 'taint' : undefined;
    };
    const tools = [...dict].filter(([placeholder]) => this.#keptBack(placeholder) === undefined);
    this.#tools = tools.length === dict.size ? this.#text : new Map(tools);
  }

  /** How many placeholders this reply can restore. */
  get size(): number {
    return this.#text.size;
  }

  has(placeholder: string): boolean {
    return this.#text.has(placeholder);
  }

  /** Prose (§4.5, text). */
  text(text: string): string {
    if (this.#text.size === 0) return text;
    this.#textKeys ??= new KeySet(this.#text.keys());
    return scanReplace(text, this.#text, undefined, this.#textKeys);
  }

  /** Prose, with how many placeholders were replaced (for count-only status). */
  counting(text: string): { text: string; count: number } {
    if (this.#text.size === 0) return { text, count: 0 };
    this.#textKeys ??= new KeySet(this.#text.keys());
    return {
      text: scanReplace(text, this.#text, undefined, this.#textKeys),
      count: findMatches(text, this.#text, this.#textKeys).length,
    };
  }

  /** A stream restorer for one content block or choice. */
  stream(): StreamRestorer {
    return new StreamRestorer(this.#text);
  }

  /**
   * The arguments of the tool call with the id `call`, as a parsed JSON value: every string value and
   * object key. The session remembers what the model wrote, for when the client sends the call back
   * (`AamRequest.historyCall`).
   */
  toolJson(value: unknown, call = ''): unknown {
    if (this.#tools.size === 0 && this.#written === undefined) return value;
    const keys = (this.#toolKeys ??= new KeySet(this.#tools.keys()));
    const restored = mapStrings(value, (s) => {
      const { text, placed } = scanReplaceNoting(s, this.#tools, keys);
      this.#written?.remember(call, text, placed);
      if (placed.length > 0) {
        const put = this.#put.get(call) ?? new Set<string>();
        for (const { name } of placed) put.add(name);
        this.#put.set(call, put);
      }
      return text;
    });
    return this.#tools.size === 0 ? value : restored;
  }

  /** The placeholders whose values `toolJson` put into the tool call with the id `call`. Names only. */
  putInto(call = ''): ReadonlySet<string> {
    return this.#put.get(call) ?? new Set();
  }

  /**
   * `text` with the names in place of the values, for a person to read: wherever a value stands, inside
   * a longer word too, and as an address (`%20`) or base64 spells it. Unlike the forward mapping, it may
   * take the same letters elsewhere for a value, so it is never what a tool or a model gets.
   */
  hide(text: string): string {
    const names = new Map<string, string>();
    for (const [name, value] of this.#text)
      for (const form of spellings(value)) if (!names.has(form)) names.set(form, name);
    if (names.size === 0) return text;
    const longestFirst = [...names.keys()].sort((a, b) => b.length - a.length);
    const any = longestFirst.map((form) => form.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&')).join('|');
    return text.replace(new RegExp(any, 'g'), (form) => names.get(form)!);
  }

  /**
   * The placeholders of `text` this reply could restore in prose, each with why it stays out of tool
   * calls (undefined: it goes in). In arguments already restored, those left are the ones that
   * would be used by name. Names only.
   */
  placeholders(text: string): Map<string, KeptBack | undefined> {
    const found = new Map<string, KeptBack | undefined>();
    if (this.#text.size === 0) return found;
    this.#textKeys ??= new KeySet(this.#text.keys());
    for (const name of findMatches(text, this.#text, this.#textKeys))
      found.set(name, this.#keptBack(name));
    return found;
  }

  /**
   * Those of `placeholders` whose value `text` holds, where it would be replaced (not as part of a
   * longer word, or of a longer value). One reading of `text`. Names only.
   */
  heldBy(text: string, placeholders: Iterable<string>): Set<string> {
    const names = new Map<string, string>();
    for (const placeholder of placeholders) {
      const value = this.#text.get(placeholder);
      if (value !== undefined) names.set(value, placeholder);
    }
    return new Set(findMatches(text, names).map((value) => names.get(value)!));
  }

  /**
   * Every place of `text` where one of these placeholders stands, by its name or as its value, in order:
   * by name, whether each is the value. Never a value itself.
   */
  standsAsValue(text: string): Map<string, boolean[]> {
    const names = new Map<string, string>();
    for (const [placeholder, value] of this.#text)
      names.set(value, placeholder).set(placeholder, placeholder);
    const out = new Map<string, boolean[]>();
    for (const key of findMatches(text, names)) {
      const name = names.get(key)!;
      const places = out.get(name) ?? [];
      if (places.push(key !== name) === 1) out.set(name, places);
    }
    return out;
  }

  /** `toolJson` for these `placeholders` alone, whatever keeps them out of other tool calls. */
  toolJsonOnly(value: unknown, placeholders: ReadonlySet<string>): unknown {
    const dict = new Map([...this.#text].filter(([p]) => placeholders.has(p)));
    return restoreJson(value, dict, new KeySet(dict.keys()));
  }

  /** Tool-call arguments as a JSON text stream: buffered whole, restored at the end of the call. */
  toolArgs(call = ''): JsonArgsRestorer {
    return new JsonArgsRestorer(this.#tools, (value) => this.toolJson(value, call));
  }

  toJSON(): { placeholders: number } {
    return { placeholders: this.#text.size };
  }

  toString(): string {
    return `[ReplyRestore ${this.#text.size} placeholders]`;
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return this.toString();
  }
}
