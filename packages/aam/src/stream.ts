// Stream restorers (docs/aam-plugin.md §4.5). Mirrors conformance/aam/reference.py StreamRestorer:
// for every chunking of an input, the concatenated push() output plus finish() equals the
// non-streaming restore. Text is held back only while a placeholder could still be forming at the
// end of the buffer, or a complete one still needs the next character to confirm its right boundary.

import { EDGE_REACH, EMPHASIS_MARKS, beginsWord } from './escapes.js';
import { KeySet, codePoints, isWord, toMap, type Dict, restoreJson } from './scan.js';

const isHighSurrogate = (ch: string) => ch.length === 1 && ch >= '\ud800' && ch <= '\udbff';

/** Whether nothing but `_` stands from `at` on. */
function onlyMarks(text: readonly string[], at: number): boolean {
  while (at < text.length && text[at] === '_') at++;
  return at === text.length;
}

/** Over the map it is given: `ReplyRestore.stream()` hands it the emitted set only; a caller may pass its own map. */
export class StreamRestorer {
  readonly #map: ReadonlyMap<string, string>;
  readonly #keys: KeySet;
  #text: string[] = []; // the raw text: the end of what has gone on, then what is held back
  #from = 0; // where what is held back starts in it
  #carry = ''; // a high surrogate split from its low half across chunks

  constructor(reverseMap: Dict) {
    this.#map = new Map(toMap(reverseMap)); // snapshot
    this.#keys = new KeySet(this.#map.keys());
  }

  /** Index up to which the buffer can be emitted now. */
  #cut(): number {
    const text = this.#text;
    for (let j = this.#from; j < text.length; j++) {
      const tail = text.length - j;
      let begins: boolean | undefined;
      for (const key of this.#keys.candidates(text[j])) {
        const k = key.cps;
        const behind = tail - k.length;
        if (behind > EMPHASIS_MARKS) continue;
        let i = 1;
        while (i < tail && i < k.length && text[j + i] === k[i]) i++;
        if (i < tail && i < k.length) continue;
        // Whether a word ends at a key's end, the one to three `_` behind it may leave open.
        if (behind > 0 && !(isWord(k[k.length - 1]) && onlyMarks(text, j + k.length))) continue;
        // The left boundary applies only to keys that start with a word character (§4.2).
        if (isWord(k[0]) && !(begins ??= beginsWord(text, j))) continue;
        return j; // a (possibly complete) key still forming, or awaiting its right boundary
      }
    }
    return text.length;
  }

  #drain(limit: number, final: boolean): string {
    const text = this.#text;
    let out = '';
    let pos = this.#from;
    while (pos < limit) {
      const key = this.#keys.matchAt(text, pos, final);
      if (key === undefined) {
        out += text[pos];
        pos += 1;
      } else {
        out += this.#map.get(key.text)!;
        pos += key.cps.length;
      }
    }
    // Of what went on, only what decides whether a word begins behind it is kept.
    this.#text = text.slice(Math.max(0, pos - EDGE_REACH));
    this.#from = Math.min(pos, EDGE_REACH);
    return out;
  }

  push(chunk: string): string {
    let text = this.#carry + chunk;
    this.#carry = '';
    if (text.length > 0 && isHighSurrogate(text[text.length - 1])) {
      this.#carry = text[text.length - 1]!;
      text = text.slice(0, -1);
    }
    for (const cp of codePoints(text)) this.#text.push(cp);
    return this.#drain(this.#cut(), false);
  }

  /** Flush at block end. The restorer can be reused afterwards for a new block. */
  finish(): string {
    for (const cp of codePoints(this.#carry)) this.#text.push(cp);
    this.#carry = '';
    const out = this.#drain(this.#text.length, true);
    this.#text = [];
    this.#from = 0;
    return out;
  }
}

/**
 * Tool-call arguments (§4.5, JSON): buffer the whole argument stream of one call, parse, restore
 * inside every string value and object key, re-serialize, and emit once at the end of that call.
 * Never replaces textually inside JSON text: a value put back there would need its own escapes.
 * Over the map it is given (see `StreamRestorer`);
 * `ReplyRestore.toolArgs()` hands it the tool-call dict.
 */
export class JsonArgsRestorer {
  readonly #map: ReadonlyMap<string, string>;
  readonly #restore: ((value: unknown) => unknown) | undefined;
  #buffer = '';

  /** `restore`: how the parsed arguments are restored with the map, where that is more than a scan. */
  constructor(reverseMap: Dict, restore?: (value: unknown) => unknown) {
    this.#map = new Map(toMap(reverseMap));
    this.#restore = restore;
  }

  /** Buffers; nothing is emitted until `finish()`. */
  push(fragment: string): void {
    this.#buffer += fragment;
  }

  /**
   * The restored, re-serialized arguments. Empty input stays empty; unparseable input is returned
   * unchanged (a truncated call is never rewritten textually).
   */
  finish(): string {
    const text = this.#buffer;
    this.#buffer = '';
    if ((this.#map.size === 0 && !this.#restore) || text.trim() === '') return text;
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch {
      return text;
    }
    const restored = this.#restore ? this.#restore(value) : restoreJson(value, this.#map);
    return this.#map.size === 0 ? text : JSON.stringify(restored);
  }
}
