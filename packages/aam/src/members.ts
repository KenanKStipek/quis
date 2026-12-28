// The member categories of a map entry (docs/aam-plugin.md §4.5): overlapping sensitive matches are
// replaced as one union, named by its highest-priority member, but a union is restored into
// tool-call arguments only if every member's category allows it, and taint withholds it if any
// member is a SECRET. A local entry's members are the ones the engine reports for its placeholder
// (`beyondOwn`). Otherwise (a hosted entry, or an engine that reports none) they come from the
// verdict that made the entry (`members`): the sensitive signals on its span, and the plugin's own
// custom terms whose value occurs in its original. Category names only — never an original — and
// held in memory beside the session's map, never stored or sent.

import type { CustomTerm } from './engine.js';
import { REMOVED_BEFORE_MATCHING } from './invisibles.js';
import { placeholderCategory } from './session.js';

/** The categories of gate-core's built-in detectors: every other category is a custom term's. */
export const BUILT_IN_CATEGORIES: readonly string[] = Object.freeze([
  'SECRET',
  'EMAIL',
  'PHONE',
  'CARD',
  'IBAN',
  'SSN',
  'ACCOUNT',
  'ROUTING',
  'PASSPORT',
  'LICENSE',
  'TAXID',
  'DOB',
  'RECORD',
  'NATIONALID',
  'PERSON',
]);

/**
 * The member category of a custom term whose category can't be told here: a hosted one
 * (`sensitive.custom_term` from the hosted gate: the account's term is the gate's), or a local one
 * matched in another spelling than its value (full-width, split by an invisible: the engine matches
 * the normalized text). It takes the most restrictive of every mode configured for a category that
 * is not built-in and `restore.tool_calls`. Not a category name.
 */
export const UNKNOWN_TERM = '?term';

/** Placeholder → the categories of its members beyond its own. */
export type Members = Readonly<Record<string, readonly string[]>>;

/**
 * The members the engine reports for each placeholder (every member's category, its own included)
 * as a judgment keeps them: beyond the placeholder's own category, sorted, where it has any.
 */
export function beyondOwn(reported: Readonly<Record<string, readonly string[]>>): Members {
  const out: Record<string, readonly string[]> = {};
  for (const [placeholder, categories] of Object.entries(reported)) {
    const own = placeholder.slice(0, placeholder.lastIndexOf('_'));
    const rest = [...new Set(categories.filter((c) => c !== own))].sort();
    if (rest.length > 0) out[placeholder] = rest;
  }
  return out;
}

/** A built-in sensitive signal's category (`sensitive.secret.openai_key` → SECRET), else undefined. */
export function signalCategory(name: string): string | undefined {
  if (name === 'sensitive.secret' || name.startsWith('sensitive.secret.')) return 'SECRET';
  return {
    'sensitive.email': 'EMAIL',
    'sensitive.phone': 'PHONE',
    'sensitive.card': 'CARD',
    'sensitive.iban': 'IBAN',
    'sensitive.ssn': 'SSN',
    'sensitive.bank_account': 'ACCOUNT',
    'sensitive.routing_number': 'ROUTING',
    'sensitive.passport': 'PASSPORT',
    'sensitive.driver_license': 'LICENSE',
    'sensitive.tax_id': 'TAXID',
    'sensitive.date_of_birth': 'DOB',
    'sensitive.medical_record': 'RECORD',
    'sensitive.national_id': 'NATIONALID',
    'sensitive.person': 'PERSON',
  }[name];
}

/** gate-core's `placeholder_category`: a custom term's category as its placeholders spell it. */
export function termCategory(category: string): string {
  const out = Array.from(category, (c) => {
    const u = c.toUpperCase();
    return /^[A-Z0-9_]$/.test(u) && u.length === 1 ? u : '_';
  })
    .join('')
    .replace(/_+$/, '');
  return /^[A-Z]/.test(out) ? out : 'TERM';
}

/** The member categories a span can carry, as bits: the built-ins', then `UNKNOWN_TERM`. */
const SPAN_CATEGORIES: readonly string[] = [...BUILT_IN_CATEGORIES, UNKNOWN_TERM];

/**
 * The span texts the "lies in the original" search compiles, in bytes, at most this many per byte
 * of the judged text plus `SPAN_TEXT_BASE`. Honest verdicts give disjoint union spans, well within
 * it; past it (a hostile hosted answer's nested spans) every entry takes every category of a span
 * no longer than its original, which only restricts more.
 */
const SPAN_TEXT_PER_BYTE = 8;
const SPAN_TEXT_BASE = 4096;

/**
 * Whether `original` is already in the form gate-core matches custom terms in: NFKC leaves it
 * unchanged and it holds no character the engine removes first. Elsewhere a term may have matched in
 * another spelling than its value, so a term signal on it stays `UNKNOWN_TERM` beside the terms
 * found by their values. (Interim: gate-core is to report each placeholder's member categories
 * itself.)
 */
export function inTermForm(original: string): boolean {
  return !REMOVED_BEFORE_MATCHING.test(original) && original.normalize('NFKC') === original;
}

/**
 * An Aho–Corasick automaton over bytes, with no boundary rule: which of its patterns occur in a
 * text, each reported once per `begin()`, in time linear in the text plus the patterns reported.
 */
class Substrings {
  /** The root's transitions, by byte (0: none). */
  readonly #root = new Int32Array(256);
  /** Each other state's first child, the next child of its parent, and the byte into it (-1: none). */
  readonly #first: number[] = [-1];
  readonly #sibling: number[] = [-1];
  readonly #byte: number[] = [0];
  readonly #fail: number[] = [0];
  /** Whether a pattern ends at each state. */
  readonly #ends: boolean[] = [false];
  /** The nearest state on each state's failure chain (itself excluded) where a pattern ends, or -1. */
  readonly #out: number[] = [-1];
  /** The search each state was last reported in. */
  #seen: Uint32Array;
  #search = 0;
  /** The state each pattern ends at (the root for an empty one, which is never reported). */
  readonly nodes: number[] = [];

  constructor(patterns: Iterable<Uint8Array>) {
    for (const pattern of patterns) {
      let state = 0;
      for (const byte of pattern) {
        let child = this.#goto(state, byte);
        if (child === 0) {
          child = this.#fail.length;
          this.#first.push(-1);
          this.#byte.push(byte);
          this.#fail.push(0);
          this.#ends.push(false);
          this.#out.push(-1);
          if (state === 0) {
            this.#root[byte] = child;
            this.#sibling.push(-1);
          } else {
            this.#sibling.push(this.#first[state]);
            this.#first[state] = child;
          }
        }
        state = child;
      }
      if (state !== 0) this.#ends[state] = true;
      this.nodes.push(state);
    }
    const queue: number[] = [];
    for (const child of this.#root) if (child !== 0) queue.push(child);
    for (let head = 0; head < queue.length; head++) {
      const state = queue[head];
      for (let child = this.#first[state]; child !== -1; child = this.#sibling[child]) {
        const byte = this.#byte[child];
        let f = this.#fail[state];
        let target = this.#goto(f, byte);
        while (target === 0 && f !== 0) {
          f = this.#fail[f];
          target = this.#goto(f, byte);
        }
        this.#fail[child] = target;
        this.#out[child] = this.#ends[target] ? target : this.#out[target];
        queue.push(child);
      }
    }
    this.#seen = new Uint32Array(this.#fail.length);
  }

  /** The state after `byte` from `state`, or 0 (no transition, or back to the root). */
  #goto(state: number, byte: number): number {
    if (state === 0) return this.#root[byte];
    for (let child = this.#first[state]; child !== -1; child = this.#sibling[child])
      if (this.#byte[child] === byte) return child;
    return 0;
  }

  get size(): number {
    return this.#fail.length;
  }

  /** Start a search: each pattern's state is reported once until the next. */
  begin(): void {
    this.#search += 1;
  }

  /**
   * Report the end state of each pattern occurring in `text[from, to)` (and not yet reported in
   * this search). A state reported has had every state on its output chain reported too, so the
   * walk stops at the first one seen.
   */
  scan(text: Uint8Array, from: number, to: number, report: (state: number) => void): void {
    let state = 0;
    for (let i = from; i < to; i++) {
      const byte = text[i];
      let next = this.#goto(state, byte);
      while (next === 0 && state !== 0) {
        state = this.#fail[state];
        next = this.#goto(state, byte);
      }
      state = next;
      let k = this.#ends[state] ? state : this.#out[state];
      while (k !== -1 && this.#seen[k] !== this.#search) {
        this.#seen[k] = this.#search;
        report(k);
        k = this.#out[k];
      }
    }
  }
}

/** A signal as the member functions read it: its name and its UTF-8 span in the text judged. */
type Spanned = { readonly name: string; readonly span: readonly [number, number] | null };

/**
 * The distinct originals of a map, each with the span categories (bits of `SPAN_CATEGORIES`) that
 * `signals` found over it: see `members`.
 */
function signalsOver(
  text: string,
  signals: readonly Spanned[],
  entries: readonly (readonly [string, string])[],
): { index: Map<string, number>; originals: Uint8Array[]; found: number[] } {
  const encoder = new TextEncoder();
  const bytes = encoder.encode(text);
  // Each category's spans (bit i: SPAN_CATEGORIES[i]).
  const spans: [number, number, number][] = [];
  for (const s of signals) {
    if (!s.name.startsWith('sensitive.') || !Array.isArray(s.span)) continue;
    const category = s.name === 'sensitive.custom_term' ? UNKNOWN_TERM : signalCategory(s.name);
    if (category === undefined) continue;
    const [a, b] = s.span;
    if (a >= 0 && a < b && b <= bytes.length)
      spans.push([a, b, 1 << SPAN_CATEGORIES.indexOf(category)]);
  }
  const present = spans.reduce((m, s) => m | s[2], 0);
  // The distinct originals, each with the span categories found for it.
  const index = new Map<string, number>();
  const originals: Uint8Array[] = [];
  for (const [, original] of entries)
    if (!index.has(original)) {
      index.set(original, originals.length);
      originals.push(encoder.encode(original));
    }
  const found = new Array<number>(originals.length).fill(0);
  if (present !== 0) {
    // The span texts no longer than the longest original (only those can lie in one), within their
    // budget (the distinct spans' bytes); past it, every category of a span no longer than an
    // original is its member.
    const longest = originals.reduce((m, o) => Math.max(m, o.length), 0);
    const fits = spans.filter((s) => s[1] - s[0] <= longest);
    const distinct = new Set<number>();
    let size = 0;
    for (const [a, b] of fits) {
      const key = a * (bytes.length + 1) + b;
      if (!distinct.has(key)) {
        distinct.add(key);
        size += b - a;
      }
    }
    const texts: [Uint8Array, number][] = [];
    if (size <= SPAN_TEXT_PER_BYTE * bytes.length + SPAN_TEXT_BASE) {
      // Each byte offset's UTF-16 index in `text` (a span inside a character keys on its bytes).
      const unit = new Int32Array(bytes.length + 1).fill(-1);
      for (let i = 0, at = 0; i <= text.length; i++) {
        unit[at] = i;
        const c = text.codePointAt(i) ?? 0;
        if (c > 0xffff) i++;
        at += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
      }
      const [at, atBytes] = [new Map<string, number>(), new Map<string, number>()];
      for (const [a, b, bits] of fits) {
        const under = bytes.subarray(a, b);
        const whole = unit[a] >= 0 && unit[b] >= 0;
        const key = whole ? text.slice(unit[a], unit[b]) : under.join(',');
        const keys = whole ? at : atBytes;
        let k = keys.get(key);
        if (k === undefined) {
          k = texts.length;
          keys.set(key, k);
          texts.push([under, 0]);
        }
        texts[k][1] |= bits;
      }
    } else {
      const shortest = new Array<number>(SPAN_CATEGORIES.length).fill(Infinity);
      for (const [a, b, bits] of fits) {
        const bit = 31 - Math.clz32(bits);
        shortest[bit] = Math.min(shortest[bit], b - a);
      }
      originals.forEach((original, i) => {
        shortest.forEach((length, bit) => {
          if (length <= original.length) found[i] |= 1 << bit;
        });
      });
    }
    // One automaton over the originals and those span texts.
    const automaton = new Substrings([...originals, ...texts.map(([under]) => under)]);
    const textBits = new Uint16Array(automaton.size);
    texts.forEach(([, bits], k) => (textBits[automaton.nodes[originals.length + k]] |= bits));
    // The span holds the original: each category's merged spans, read by the automaton (an empty
    // original lies in every span).
    const nodeBits = new Uint16Array(automaton.size);
    for (let bit = 0; bit < SPAN_CATEGORIES.length; bit++) {
      const own = spans.filter((s) => s[2] === 1 << bit).sort((x, y) => x[0] - y[0] || x[1] - y[1]);
      if (own.length === 0) continue;
      automaton.begin();
      let [from, to] = own[0];
      const mark = (node: number) => (nodeBits[node] |= 1 << bit);
      for (let k = 1; k <= own.length; k++) {
        const [a, b] = k < own.length ? own[k] : [Infinity, Infinity];
        if (a < to) {
          to = Math.max(to, b);
          continue;
        }
        automaton.scan(bytes, from, to, mark);
        [from, to] = [a, b];
      }
    }
    // The span lies in the original: the span texts the automaton finds in each original.
    originals.forEach((original, i) => {
      found[i] |= original.length === 0 ? present : nodeBits[automaton.nodes[i]];
      if (texts.length > 0) {
        automaton.begin();
        automaton.scan(original, 0, original.length, (k) => (found[i] |= textBits[k]));
      }
    });
  }
  return { index, originals, found };
}

/** `text` without the characters at its ends that the engine removes before it matches terms. */
function visible(text: string): string {
  const chars = Array.from(text);
  let [from, to] = [0, chars.length];
  while (from < to && REMOVED_BEFORE_MATCHING.test(chars[from])) from++;
  while (from < to && REMOVED_BEFORE_MATCHING.test(chars[to - 1])) to--;
  return chars.slice(from, to).join('');
}

/**
 * The placeholders of `map` that stand for an own word (a custom term, the person's or their team's)
 * and for nothing else that would name them so. They are counted as own words, whatever category the
 * list files them under (whoever writes the list could else learn from the counts who uses a word).
 * `signals`: those of the verdict on `text`, without those that are off; one without a span may lie over
 * any of them.
 *
 * Where the word stands decides, not what else in the text holds it: `jane`, filed under EMAIL, is an
 * own word beside `jane@example.com`. So first come the signals whose span is the original: one of the
 * placeholder's own category, then a term's. An original that is no span (one that grew over the rest of
 * a word) goes by those that lie over it. aam-core's `own_words`.
 */
export function ownWords(
  text: string,
  signals: readonly Spanned[],
  map: Readonly<Record<string, string>>,
): string[] {
  const entries = Object.entries(map);
  if (entries.length === 0 || !signals.some((s) => s.name === 'sensitive.custom_term')) return [];
  const categoryOf = (name: string) =>
    name === 'sensitive.custom_term' ? UNKNOWN_TERM : signalCategory(name);
  const anywhere = new Set(signals.map((s) => (s.span === null ? signalCategory(s.name) : '')));
  const bytes = new TextEncoder().encode(text);
  const decoder = new TextDecoder();
  const exact = new Map<string, Set<string>>();
  for (const { name, span } of signals) {
    const category = categoryOf(name);
    if (category === undefined || !Array.isArray(span)) continue;
    const texts = exact.get(category) ?? new Set();
    exact.set(category, texts.add(visible(decoder.decode(bytes.subarray(span[0], span[1])))));
  }
  const { index, found } = signalsOver(text, signals, entries);
  return entries
    .filter(([placeholder, original]) => {
      const category = placeholderCategory(placeholder);
      const is = (of: string) => exact.get(of)?.has(visible(original)) === true;
      const liesOver = (of: string) => {
        const bit = SPAN_CATEGORIES.indexOf(of);
        return bit >= 0 && (found[index.get(original)!] & (1 << bit)) !== 0;
      };
      if (anywhere.has(category) || is(category)) return false;
      if (is(UNKNOWN_TERM)) return true;
      // An attack's phrase and a name give theirs to nothing that a word lies in: it was filed under them.
      return category === 'FLAGGED' || category === 'PERSON'
        ? liesOver(UNKNOWN_TERM)
        : !liesOver(category);
    })
    .map(([placeholder]) => placeholder);
}

/**
 * The members of each entry of `map` (placeholder → original) beyond its own category, where it
 * has any, that `signals` found in `text` (the
 * text the verdict judged; spans are UTF-8 byte offsets into it): every sensitive signal whose span
 * holds the entry's original or lies inside it, and every term of `terms` whose value occurs in
 * the original. `hosted`: the verdict is the hosted gate's, whose custom terms are its own.
 *
 * In time linear in the text, the originals and the terms (plus the members found), never by
 * comparing every entry with every signal: one automaton over the originals and the span texts
 * reads each category's merged spans (overlapping spans of one category joined: the span holds the
 * original) and each original (the span lies in it), and one over the term values reads each
 * original. Merging can only find more members than the spans one by one, which only restricts
 * more.
 */
export function members(
  text: string,
  signals: readonly { name: string; span: readonly [number, number] | null }[],
  map: Readonly<Record<string, string>>,
  terms: readonly CustomTerm[],
  hosted = false,
): Record<string, string[]> {
  const entries = Object.entries(map);
  if (entries.length === 0) return {};
  const encoder = new TextEncoder();
  const { index, originals, found } = signalsOver(text, signals, entries);
  // The local terms whose value occurs in each original, by one automaton over the values.
  const named = originals.map(() => new Set<string>());
  const values = terms.filter((t) => t.value !== '');
  if (values.length > 0) {
    const automaton = new Substrings(values.map((t) => encoder.encode(t.value)));
    const categories = new Map<number, string[]>();
    values.forEach((t, k) => {
      const node = automaton.nodes[k];
      const list = categories.get(node);
      if (list) list.push(termCategory(t.category));
      else categories.set(node, [termCategory(t.category)]);
    });
    originals.forEach((original, i) => {
      automaton.begin();
      automaton.scan(original, 0, original.length, (node) => {
        for (const category of categories.get(node) ?? []) named[i].add(category);
      });
    });
  }
  const out: Record<string, string[]> = {};
  for (const [placeholder, original] of entries) {
    const i = index.get(original)!;
    const categories = new Set(SPAN_CATEGORIES.filter((_, bit) => (found[i] & (1 << bit)) !== 0));
    // A local term found by its value is its category; a term signal no value explains (or the
    // hosted gate's) stays unknown, and so does one on an original the engine matched in another
    // form: there another term may have matched in another spelling than its value.
    if (named[i].size > 0) {
      for (const category of named[i]) categories.add(category);
      if (!hosted && inTermForm(original)) categories.delete(UNKNOWN_TERM);
    }
    categories.delete(placeholderCategory(placeholder));
    if (categories.size > 0) out[placeholder] = [...categories].sort();
  }
  return out;
}

/**
 * The tool-call restore mode of a member category: its own (`categories`, else `toolCalls`); an
 * unknown term's (`UNKNOWN_TERM`) is the most restrictive of every mode configured for a category
 * that is not built-in and `toolCalls`: its category may be one not configured at all.
 */
export function memberMode(
  category: string,
  toolCalls: 'all' | 'prose_only',
  categories: Readonly<Record<string, 'all' | 'prose_only'>>,
): 'all' | 'prose_only' {
  if (category !== UNKNOWN_TERM)
    return Object.hasOwn(categories, category) ? categories[category] : toolCalls;
  const modes = Object.entries(categories)
    .filter(([c]) => !BUILT_IN_CATEGORIES.includes(c))
    .map(([, mode]) => mode);
  return toolCalls === 'prose_only' || modes.includes('prose_only') ? 'prose_only' : 'all';
}
