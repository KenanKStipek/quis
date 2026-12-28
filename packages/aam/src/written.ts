// What the model wrote in the tool calls of its replies, where the client got something else
// (docs/aam-plugin.md §4.4): the client keeps a call with the values restore put in and sends it with
// every later request, and the model gets back what it wrote.
//
// By a digest of each string as the client got it: where which placeholder had stood in it, nothing
// for a string that went on as it was. Never a value, never a text. In memory only, for the session;
// past the budget the oldest strings go first, and a call nobody remembers follows the rule of
// `Aam`'s `historyCall`. Rust (`aam-core`'s `ArgumentMemory`) and Python do the same.

import { digest } from './judgment-cache.js';

/** Where restore put a value, in code units of its result, and the placeholder that stood there. */
export interface Placed {
  readonly at: number;
  readonly length: number;
  readonly name: string;
}

/** The most memory a session's written calls take, roughly in bytes, as Rust's default. */
export const WRITTEN_BYTES = 16 * 1024 * 1024;
/** What one string, one way it was written and one place in it cost beyond their names (measured, rounded up). */
const STRING = 320;
const WAY = 80;
const PLACE = 64;
/** The ways of writing one string told apart by their calls; past them the first stands for the rest. */
const MAX_WAYS = 64;

interface Way {
  readonly call: string;
  placed: readonly Placed[];
}

const cost = (placed: readonly Placed[]): number =>
  placed.reduce((n, p) => n + PLACE + p.name.length, 0);

const same = (a: readonly Placed[], b: readonly Placed[]): boolean =>
  a.length === b.length &&
  a.every((p, i) => p.at === b[i].at && p.length === b[i].length && p.name === b[i].name);

const isSpace = (c: number): boolean => c === 32 || c === 9 || c === 13 || c === 10;

/** Where `text` starts and ends without the white space around it, which clients cut off or add. */
export function core(text: string): [start: number, end: number] {
  let end = text.length;
  while (end > 0 && isSpace(text.charCodeAt(end - 1))) end--;
  let start = 0;
  while (start < end && isSpace(text.charCodeAt(start))) start++;
  return [start, end];
}

/** `text` with the names of `places` in them, in order. */
export function replaced(text: string, places: readonly Placed[]): string {
  let out = '';
  let from = 0;
  for (const p of places) {
    out += text.slice(from, p.at) + p.name;
    from = p.at + p.length;
  }
  return out + text.slice(from);
}

/** How `call` wrote a string: as remembered for it, else as the first call did that got a value, else as it is. */
const wayOf = (ways: readonly Way[], call: string): readonly Placed[] =>
  (ways.find((w) => w.call === call) ?? ways.find((w) => w.placed.length > 0) ?? ways[0]).placed;

export class WrittenCalls {
  /** By digest, oldest first (a map keeps the order its keys came in). */
  readonly #strings = new Map<string, Way[]>();
  readonly #budget: number;
  #bytes = 0;

  constructor(budget = WRITTEN_BYTES) {
    this.#budget = budget;
  }

  /** The client gets `text` in the call `call`, where the model had written the names of `placed`. */
  remember(call: string, text: string, placed: readonly Placed[]): void {
    const [start, end] = core(text);
    // A value that reaches into the white space around the text: nothing to find it by.
    if (start === end || placed.some((p) => p.at < start || p.at + p.length > end)) return;
    const moved = start === 0 ? placed : placed.map((p) => ({ ...p, at: p.at - start }));
    const key = digest([text.slice(start, end)]);
    let ways = this.#strings.get(key);
    if (ways === undefined) {
      this.#strings.set(key, (ways = []));
      this.#bytes += STRING;
    }
    const own = ways.find((w) => w.call === call);
    if (own !== undefined) {
      // An id used again (some servers count from 0 in each reply): what holds a name stands, or its
      // value would go out.
      if (moved.length > 0) {
        this.#bytes += cost(moved) - cost(own.placed);
        own.placed = moved;
      }
    } else if (ways.length === 0 || (ways.length < MAX_WAYS && !same(wayOf(ways, call), moved))) {
      ways.push({ call, placed: moved });
      this.#bytes += WAY + call.length + cost(moved);
    }
    for (const [oldest, gone] of this.#strings) {
      if (this.#bytes <= this.#budget) break;
      this.#strings.delete(oldest);
      this.#bytes -= STRING + gone.reduce((n, w) => n + WAY + w.call.length + cost(w.placed), 0);
    }
  }

  /**
   * What the model wrote where the client now sends `text` in the call `call`, with the names in it
   * whose values the client got; undefined when no reply of this session held the string, or `knows`
   * doesn't know one of the names any more.
   */
  recall(
    call: string,
    text: string,
    knows: (name: string) => boolean,
  ): { text: string; names: string[] } | undefined {
    if (this.#strings.size === 0) return undefined;
    const [start, end] = core(text);
    const ways = this.#strings.get(digest([text.slice(start, end)]));
    if (ways === undefined) return undefined;
    const placed = wayOf(ways, call);
    if (!placed.every((p) => knows(p.name))) return undefined;
    const back = text.slice(0, start) + replaced(text.slice(start), placed);
    return { text: back, names: placed.map((p) => p.name) };
  }

  clear(): void {
    this.#strings.clear();
    this.#bytes = 0;
  }

  /** Counts only, for tests and the memory bound. */
  usage(): { strings: number; bytes: number; budget: number } {
    return { strings: this.#strings.size, bytes: this.#bytes, budget: this.#budget };
  }
}
