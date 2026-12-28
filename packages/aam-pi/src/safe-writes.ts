// A tool call never writes AAM's own text into a file or a command unnoticed.
//
// What the model reads differs from the file it came from in two ways: a private value is a
// placeholder (`SECRET_2`), and an attack AAM cut out is a mark (`[REDACTED]`). A reply's tool calls
// normally get the values back (`message_end`). When one doesn't (the session is tainted, or the
// settings keep a category out of tool calls), or when it holds a mark, pi would write AAM's own text
// over the user's, so the call is blocked at `tool_call` with a reason the model can act on:
// - placeholders: only names AAM issued count, and not one the target file, or another file read in
//   the session, holds as its own text;
// - marks: `[REDACTED]` is an everyday word in code that scrubs logs, so one counts only when the
//   words beside it are those that stood beside a mark AAM made (`Marks`). They are kept as short
//   keyed fingerprints, in this process's memory, never as text.
//
// A private value also never goes where a text's own word stood: a file may hold the very word
// `EMAIL_1`. Each place of such a word in a call is told by the words beside it, as marks are; where
// they don't tell, the call is blocked.
//
// One exception to taint: a secret goes back into the file that holds it already, which adds nothing to
// it, so that a tainted session can still edit that file.
//
// The file a call writes is read here, by the process that holds the map; what it holds is never
// reported. As quis does it for Claude Code (apps/aam/quis/src/safe_writes.rs).

import { createHmac, randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute, resolve } from 'node:path';

import {
  CENSOR_MARKER,
  eachWordAmong,
  placeholderWords,
  type KeptBack,
} from '@archangelmichael/aam';

import type { PiMessage } from './transform.js';

/** The largest file read to see what a call's target holds. */
export const MAX_TARGET_BYTES = 8 * 1024 * 1024;
/** The placeholders a message names; more are counted. */
const NAMED = 5;

/** pi's tools that write the file their `path` names. */
const WRITERS: ReadonlySet<string> = new Set(['write', 'edit']);
/** pi's shells: they run their `command`. */
export const SHELLS: ReadonlySet<string> = new Set(['bash', 'powershell']);
/** The tools whose results show what files hold. */
export const FILE_READERS: ReadonlySet<string> = new Set(['read', 'grep', ...SHELLS]);

/** Whether a call of `tool` gives all of the file it writes. */
export const writesWhole = (tool: string): boolean => tool === 'write';

function strings(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (value === null || typeof value !== 'object') return [];
  return Object.values(value).flatMap(strings);
}

/** `value` with `f` applied to every string value in it. */
export function mapStrings(value: unknown, f: (text: string) => string): unknown {
  if (typeof value === 'string') return f(value);
  if (Array.isArray(value)) return value.map((v) => mapStrings(v, f));
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, mapStrings(v, f)]));
}

/**
 * The texts of a call that end up in a file or a command: every string of a file writer's arguments,
 * a shell's `command`. None for any other tool.
 */
export function writtenTexts(tool: string, input: Record<string, unknown>): string[] {
  if (WRITERS.has(tool)) return strings(input);
  return SHELLS.has(tool) && typeof input.command === 'string' ? [input.command] : [];
}

/** What a call of `tool` would have done, as it is counted. */
export const callKind = (tool: string): 'file' | 'command' | 'other' =>
  WRITERS.has(tool) ? 'file' : SHELLS.has(tool) ? 'command' : 'other';

/** The file a file writer's call names, as pi resolves it; undefined where that isn't plain. */
export function targetPath(
  tool: string,
  input: Record<string, unknown>,
  cwd: string | undefined,
): string | undefined {
  const path = input.path;
  // pi expands `~` and file URLs itself: not followed here.
  if (!WRITERS.has(tool) || typeof path !== 'string' || /^(~|file:)/.test(path)) return undefined;
  if (isAbsolute(path)) return resolve(path);
  return cwd !== undefined && isAbsolute(cwd) ? resolve(cwd, path) : undefined;
}

/**
 * The text of the file at `path`, as the tool that is about to write it will find it: a regular file
 * (no symlink, device or pipe) of at most `MAX_TARGET_BYTES`, line ends as `\n`. Undefined for
 * anything else.
 */
export async function readTarget(path: string): Promise<string | undefined> {
  try {
    // O_NONBLOCK: opening a pipe must not wait for its other end. (Windows has neither flag: 0.)
    const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = constants;
    const file = await open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    try {
      const stat = await file.stat();
      if (!stat.isFile() || stat.size > MAX_TARGET_BYTES) return undefined;
      const bytes = await file.readFile();
      if (bytes.length > MAX_TARGET_BYTES) return undefined;
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
        .decode(bytes)
        .replaceAll('\r\n', '\n');
    } finally {
      await file.close();
    }
  } catch {
    return undefined;
  }
}

/** How many words on each side of a mark are compared. */
const SIDE = 3;
/**
 * The most marks remembered, AAM's and the texts' own each (past it, the oldest go), and the most of one
 * text that are looked at.
 */
export const MAX_MARKS = 4096;

/** How far from a mark its words are looked for: past a long run of the same mark there are none. */
const REACH = 64;
/** The most names of one text that are both AAM's and its own for which the text is read again. */
const MAX_BOTH = 64;

/**
 * The words beside one mark, nearest first, at most `SIDE` a side, as keyed hashes. A mark is a
 * `[REDACTED]`, or a placeholder's name (`what` tells which, hashed too).
 */
interface Beside {
  what: string;
  left: string[];
  right: string[];
}

const words = (m: Beside): number => m.left.length + m.right.length;
const same = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((w, i) => w === b[i]);

/** How many words next to the mark are the same in both, both sides together. */
function shared(a: Beside, b: Beside): number {
  const run = (x: readonly string[], y: readonly string[]): number => {
    let n = 0;
    while (n < x.length && n < y.length && x[n] === y[n]) n += 1;
    return n;
  };
  return run(a.left, b.left) + run(a.right, b.right);
}

/**
 * The most words `mark`, one of a call, shares with one of `made` it stands at; undefined: with none.
 * `whole`: the call's text is all of a file.
 */
function closest(mark: Beside, made: Iterable<Beside>, whole: boolean): number | undefined {
  let best: number | undefined;
  for (const m of made) {
    const n = shared(mark, m);
    // Three words beside it are the same; or the call shows only two and both are; or, in a whole
    // file, both have the same few words and no others (a part of one shows too little:
    // `[REDACTED]` alone is what someone who means the word puts in a value's place).
    const stands =
      n >= 3 ||
      (n === 2 && words(mark) === 2) ||
      (whole && same(mark.left, m.left) && same(mark.right, m.right));
    if (stands && (best === undefined || n > best)) best = n;
  }
  return best;
}

// A word: a run of letters, digits and `_`; in a script written without spaces, one character.
const SPACELESS = String.raw`[\u2E80-\uD7FF\u{20000}-\u{3FFFF}]`;
const LETTER = String.raw`[\p{Alphabetic}\p{N}_]`;
const WORD = new RegExp(`(?=${LETTER})${SPACELESS}|(?:(?!${SPACELESS})${LETTER})+`, 'gu');

/** Whether the word at `at` of `text` is a `[REDACTED]`'s. */
const isMarker = (text: string, at: number): boolean =>
  text.startsWith(CENSOR_MARKER, at - 1) && at > 0;

/** The first `SIDE` words of `text`, `what` and every `[REDACTED]` passed over. */
function firstWords(text: string, what: string): string[] {
  const out: string[] = [];
  let looked = 0;
  for (const { 0: word, index } of text.matchAll(WORD)) {
    if (word !== what && !isMarker(text, index) && out.push(word) === SIDE) break;
    if (++looked === REACH) break;
  }
  return out;
}

/** The last ones, last first: read from the end of `text`, further back only as needed. */
function lastWords(text: string, what: string): string[] {
  for (let size = 256; ; size *= 4) {
    const from = Math.max(0, text.length - size);
    const tail = text.slice(from);
    // One that starts where the reading did may be cut short.
    const all = [...tail.matchAll(WORD)].filter(({ index }) => from === 0 || index > 0);
    const found = all
      .slice(-REACH)
      .filter(({ 0: word, index }) => word !== what && !isMarker(tail, index))
      .map(([word]) => word);
    if (from === 0 || found.length >= SIDE || all.length >= REACH)
      return found.slice(-SIDE).reverse();
  }
}

/** What a placeholder's name in a call stands for: a word of the text's own, AAM's value, or can't tell. */
export type Stands = 'own' | 'value' | 'unclear';

/** The placeholders AAM issued: which they are, and a text with their values back (`but` one). */
export interface Names {
  has(name: string): boolean;
  restore(text: string, but: string): string;
}

/** A bounded set of places, oldest out first, by what stands there. */
class Recent {
  readonly #all = new Map<string, Beside>();
  readonly #of = new Map<string, Map<string, Beside>>();

  get size(): number {
    return this.#all.size;
  }

  of(what: string): Iterable<Beside> {
    return this.#of.get(what)?.values() ?? [];
  }

  /** Add `place`; the one that had to go for it, if any. */
  add(place: Beside): Beside | undefined {
    const key = `${place.what}|${place.left.join()}|${place.right.join()}`;
    if (this.#all.has(key)) return undefined;
    this.#all.set(key, place);
    let same = this.#of.get(place.what);
    if (same === undefined) this.#of.set(place.what, (same = new Map<string, Beside>()));
    same.set(key, place);
    if (this.#all.size <= MAX_MARKS) return undefined;
    const [first, oldest] = this.#all.entries().next().value!;
    this.#all.delete(first);
    this.#of.get(oldest.what)?.delete(first);
    return oldest;
  }
}

/** Where a placeholder's name stands in a text, and what for. */
export interface Place {
  at: number;
  name: string;
  stands: Stands;
}

/**
 * The marks of one session: where AAM wrote `[REDACTED]` or a placeholder, and where the texts it
 * judged had the same word of their own. Keyed hashes of the words beside each (a random key per
 * session), never the words.
 */
export class Marks {
  readonly #key = randomBytes(32);
  readonly #made = new Recent();
  readonly #own = new Recent();
  /** The placeholders some of whose own places were forgotten (`MAX_MARKS`). */
  readonly #forgotten = new Set<string>();
  /** The texts noted already (keyed digests): pi hands over the whole transcript before every call. */
  readonly #noted = new Set<string>();

  /**
   * Remember the `[REDACTED]` of `output`, what the model reads for `input`. `restored`: `output` with
   * its placeholders put back, so that the text's own marks stand beside the same words in both.
   */
  note(input: string, output: string, restored: () => string): void {
    if (!output.includes(CENSOR_MARKER) || !this.#isNew('mark', input, output)) return;
    const read = this.#markPlaces(output);
    if (input.includes(CENSOR_MARKER))
      this.#sort(read, this.#markPlaces(input), () => this.#markPlaces(restored()));
    else for (const place of read) this.#made.add(place);
  }

  /**
   * Remember where the placeholders of `output` stand. `showsFiles`: `input` is what files hold, so a
   * name in it is a text's own word; elsewhere it may be the model's own, and says nothing.
   *
   * Each text is read once for all its names (a file may hold thousands); but for the names whose
   * places a value beside them makes unlike the file's, `output` is read again, `MAX_BOTH` times at
   * most.
   */
  noteNames(input: string, output: string, names: Names, showsFiles: boolean): void {
    const issued = new Set<string>();
    placeholderWords(output, issued);
    for (const name of issued) if (!names.has(name)) issued.delete(name);
    if (issued.size === 0 || !this.#isNew(`names ${showsFiles}`, input, output)) return;
    const own = new Set<string>();
    placeholderWords(input, own);
    const both = new Set([...issued].filter((name) => own.has(name)));
    const made = new Set([...issued].filter((name) => !own.has(name)));
    for (const [, place] of this.#namePlaces(output, made)) this.#made.add(place);
    if (!showsFiles || both.size === 0) return;
    const read = this.#namePlaces(output, both);
    // More than are looked at: what the rest stand for isn't known.
    if (read.length === MAX_MARKS) for (const name of both) this.#forgotten.add(this.#hash(name));
    const [inOutput, inInput] = [byName(read), byName(this.#namePlaces(input, both))];
    let again = 0;
    for (const name of [...both].sort())
      this.#sort(inOutput.get(name) ?? [], inInput.get(name) ?? [], () => {
        if (again === MAX_BOTH) {
          this.#forgotten.add(this.#hash(name));
          return undefined;
        }
        again += 1;
        // The other values back in: this name stays, to be told by the words beside it.
        const back = this.#namePlaces(names.restore(output, name), new Set([name]));
        return back.map(([, place]) => place);
      });
  }

  /** Whether this pair of texts wasn't noted before. */
  #isNew(kind: string, input: string, output: string): boolean {
    const hmac = createHmac('sha256', this.#key).update(`${kind} ${input.length} `);
    const digest = hmac.update(input).update(output).digest('base64');
    if (this.#noted.has(digest)) return false;
    if (this.#noted.size >= MAX_MARKS) this.#noted.clear();
    this.#noted.add(digest);
    return true;
  }

  /**
   * Remember the places of one word in what the model read: the text's own where `own`, that word's
   * places in the text it was made of, know it, as read or in `restored` (the same places, with the
   * values beside them put back; asked for only if needed), AAM's where they don't. Where `restored`
   * can't be had, those are left out.
   */
  #sort(
    read: readonly Beside[],
    own: readonly Beside[],
    restored: () => readonly Beside[] | undefined,
  ): void {
    // One of the text's own has the same words on one side at least: a cut or a value beside it
    // changes the other. Read as sent too: a `SECRET_1` of the text's own is no value.
    const lefts = new Set(own.map((m) => m.left.join()));
    const rights = new Set(own.map((m) => m.right.join()));
    const known = (m: Beside): boolean => lefts.has(m.left.join()) || rights.has(m.right.join());
    const back = read.every(known) ? read : restored();
    read.forEach((place, i) => {
      if (known(place) || (back !== undefined && (back.length !== read.length || known(back[i])))) {
        const oldest = this.#own.add(place);
        if (oldest !== undefined) this.#forgotten.add(oldest.what);
      } else if (back !== undefined) this.#made.add(place);
    });
  }

  /**
   * Whether `text`, part of a call as the model wrote it, holds a `[REDACTED]` AAM made: one that
   * stands beside the words one of AAM's stood beside, and not (as closely) beside those of a text's
   * own. `whole`: `text` is all of a file (`writesWhole`).
   */
  holdsOurs(text: string, whole: boolean): boolean {
    if (this.#made.size === 0 || !text.includes(CENSOR_MARKER)) return false;
    return this.#markPlaces(text).some((m) => this.#told(m, whole, false) === 'value');
  }

  /**
   * Where the placeholders `names` stand in `text`, part of a call as the model wrote it, and what each
   * stands for there. One reading of `text`, however many names.
   */
  places(text: string, names: ReadonlySet<string>, whole: boolean): Place[] {
    const out: Place[] = [];
    // Where the scan finds them, behind an escape and in emphasis too.
    const isOne = (word: string) => names.has(word);
    eachWordAmong(text, isOne, (at, name) => {
      // Past the bound a place isn't looked at: nothing is put there unseen.
      const seen = out.length < MAX_MARKS;
      const stands = seen ? this.#told(this.#beside(text, at, name), whole, true) : 'unclear';
      out.push({ at, name, stands });
    });
    return out;
  }

  #told(place: Beside, whole: boolean, isName: boolean): Stands {
    const made = closest(place, this.#made.of(place.what), whole);
    const own = closest(place, this.#own.of(place.what), whole);
    if (own !== undefined && (made === undefined || made < own)) return 'own';
    if (made === undefined || own === made) return 'unclear';
    return isName && own === undefined && this.#forgotten.has(place.what) ? 'unclear' : 'value';
  }

  /** The words beside each `[REDACTED]` of `text`, in order, `MAX_MARKS` at most. */
  #markPlaces(text: string): Beside[] {
    const out: Beside[] = [];
    for (let i = text.indexOf(CENSOR_MARKER); i >= 0; i = text.indexOf(CENSOR_MARKER, i + 1))
      if (out.push(this.#beside(text, i, CENSOR_MARKER)) === MAX_MARKS) break;
    return out;
  }

  /** The words beside each of `names` in `text`, in order, `MAX_MARKS` at most. */
  #namePlaces(text: string, names: ReadonlySet<string>): [name: string, beside: Beside][] {
    const out: [string, Beside][] = [];
    if (names.size === 0) return out;
    const isOne = (word: string) => out.length < MAX_MARKS && names.has(word);
    eachWordAmong(text, isOne, (at, name) => out.push([name, this.#beside(text, at, name)]));
    return out;
  }

  #beside(text: string, at: number, what: string): Beside {
    return {
      what: this.#hash(what),
      left: lastWords(text.slice(0, at), what).map((word) => this.#hash(word)),
      right: firstWords(text.slice(at + what.length), what).map((word) => this.#hash(word)),
    };
  }

  #hash(word: string): string {
    return createHmac('sha256', this.#key).update(word).digest('base64').slice(0, 11);
  }
}

/** `places` by the word that stands there, each word's in order. */
function byName(places: readonly [string, Beside][]): Map<string, Beside[]> {
  const out = new Map<string, Beside[]>();
  for (const [name, place] of places) {
    const same = out.get(name);
    if (same === undefined) out.set(name, [place]);
    else same.push(place);
  }
  return out;
}

/**
 * Every text of `messages` (as pi has them) beside what is sent for it (`sent`, the same shape), and
 * whether it shows what files hold.
 */
export function* readTexts(
  messages: readonly PiMessage[],
  sent: readonly PiMessage[],
): Generator<[given: string, sent: string, showsFiles: boolean]> {
  for (const [i, m] of messages.entries()) {
    if (m.role === 'assistant') continue;
    const files =
      m.role === 'toolResult' && typeof m.toolName === 'string' && FILE_READERS.has(m.toolName);
    const to = sent[i] as PiMessage | undefined;
    for (const [a, b] of [
      [m.content, to?.content],
      [m.output, to?.output],
      [m.summary, to?.summary],
    ]) {
      if (typeof a === 'string' && typeof b === 'string') yield [a, b, files];
      else if (Array.isArray(a) && Array.isArray(b))
        for (const [k, block] of a.entries()) {
          const given = (block as { text?: unknown } | null)?.text;
          const text = (b[k] as { text?: unknown } | undefined)?.text;
          if (typeof given === 'string' && typeof text === 'string') yield [given, text, files];
        }
    }
  }
}

/** Why a placeholder is still in a call: `KeptBack`, or its reply creates a schedule (nothing in it is restored). */
export type Why = KeptBack | 'schedule';

const BECAUSE: Record<Why, string> = {
  taint:
    'for the rest of this session, because something read in it could be an attack (an HTML comment is enough)',
  literals:
    "for the rest of this session, because the session holds text that looks like Archangel Michael's own placeholders",
  settings: "because the user's Archangel Michael settings say so",
  schedule: 'in a reply that also creates a schedule',
};
/** The reason told when a call's placeholders have several: the one that holds longest. */
const ORDER: readonly Why[] = ['taint', 'literals', 'settings', 'schedule'];

/** `A`, `A and B`, `A, B and C`, or the first five `and N more`. */
export function list(names: readonly string[]): string {
  const parts = names.slice(0, NAMED);
  if (names.length > NAMED) parts.push(`${names.length - NAMED} more`);
  return parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}`;
}

/** How every reason starts. */
export const NOT_RUN = 'Archangel Michael did not run this ';

/**
 * The placeholders AAM's own refusals in `messages` name. pi stores values, not placeholders, but a
 * refusal stays as it was: once the session is continued, a name in one is from before.
 */
export function refusedNames(messages: readonly PiMessage[]): Set<string> {
  const names = new Set<string>();
  for (const m of messages) {
    if (m.role !== 'toolResult' || m.isError !== true || !Array.isArray(m.content)) continue;
    for (const block of m.content) {
      const text = (block as { text?: unknown }).text;
      if (typeof text === 'string' && text.startsWith(NOT_RUN)) placeholderWords(text, names);
    }
  }
  return names;
}

/** The reason a call that holds placeholders from before the session was continued was not run, for the model. */
export function earlierRefusal(tool: string, earlier: readonly string[]): string {
  const names = [...earlier].sort();
  const one = names.length === 1;
  return [
    `${NOT_RUN}${tool} call, and nothing was changed. It holds ${list(names)}, ${
      one ? 'a placeholder' : 'placeholders'
    } from before this session was continued, and Archangel Michael no longer has the ${
      one ? 'private value for it' : 'private values for them'
    }.`,
    `The same call will be refused again. Read the file ${one ? 'it' : 'they'} came from again, and use the ${
      one ? 'placeholder' : 'placeholders'
    } that this read shows. If you can't, refer to the ${one ? 'value' : 'values'} by variable name, or ask the user to make this change.`,
  ].join(' ');
}

/** The line the person sees for it, once per session. */
export function earlierNotice(earlier: readonly string[]): string {
  return `Archangel Michael: refused a tool call that held ${list([...earlier].sort())} from before this session was continued`;
}

/** The reason a call that holds placeholders AAM keeps back was not run, for the model. */
export function placeholderRefusal(tool: string, kept: ReadonlyMap<string, Why>): string {
  const names = [...kept.keys()].sort();
  const one = names.length === 1;
  const reasons = new Set(kept.values());
  const why = ORDER.find((w) => reasons.has(w)) ?? 'taint';
  return [
    `${NOT_RUN}${tool} call, and nothing was changed. It holds ${list(names)}, ${
      one ? 'a placeholder' : 'placeholders'
    } Archangel Michael put in place of ${one ? 'a private value' : 'private values'}.`,
    `Archangel Michael keeps ${one ? 'that value' : 'those values'} out of tool calls ${BECAUSE[why]}, so the ${
      one ? "placeholder's name" : "placeholders' names"
    } would have been used instead of the ${one ? 'value' : 'values'}.${
      why === 'taint' && WRITERS.has(tool)
        ? ` Only a file that already holds the ${one ? 'value gets it' : 'values gets them'} back.`
        : ''
    }`,
    why === 'schedule'
      ? 'Make this call again in a reply that creates no schedule.'
      : `The same call will be refused again. Leave the lines that hold ${one ? 'it' : 'them'} as they are and change only other lines, refer to the ${
          one ? 'value' : 'values'
        } by variable name, or ask the user to make this change.`,
  ].join(' ');
}

/** The line the person sees for it, once per session. */
export function placeholderNotice(kept: ReadonlyMap<string, Why>): string {
  return `Archangel Michael: refused a tool call that held ${list([...kept.keys()].sort())} instead of the real value`;
}

/**
 * The reason a call was not run that holds a placeholder's name which is a text's own word too, and may
 * be either here, for the model.
 */
export function unclearRefusal(tool: string, unclear: readonly string[]): string {
  const names = [...unclear].sort();
  const one = names.length === 1;
  return [
    `${NOT_RUN}${tool} call, and nothing was changed. It holds ${list(names)}, ${
      one ? 'a placeholder' : 'placeholders'
    } Archangel Michael put in place of ${one ? 'a private value' : 'private values'}, and also ${
      one ? 'a word' : 'words'
    } of its own in a file you read.`,
    `Archangel Michael can't tell which one is meant here, and will not guess. The same call will be refused again. You can search for the word with the grep tool.`,
    'To copy text that holds the word, copy the file with a shell command and edit the copy. To change a file, change only other lines, or include more of the text around the word, just as the file has it.',
    'To use the private value, refer to it by variable name, or ask the user to make this change.',
  ].join(' ');
}

/** The line the person sees for it, once per session. */
export function unclearNotice(unclear: readonly string[]): string {
  return `Archangel Michael: refused a tool call that held ${list([...unclear].sort())}, which is also a word of its own in a file`;
}

/** The reason a call that holds a mark AAM made was not run, for the model. */
export function markRefusal(tool: string): string {
  return [
    `${NOT_RUN}${tool} call, and nothing was changed. It holds ${CENSOR_MARKER} where Archangel Michael cut text out of what you read.`,
    'The file it came from still has that text, so this call would have written the mark in its place.',
    'The same call will be refused again. Change only other lines, in an edit that leaves the marked line out, or copy the file with a shell command and edit the copy.',
    'If the text should go, leave the mark out too and tell the user what you left out.',
  ].join(' ');
}

/** The line the person sees for it, once per session. */
export function markNotice(): string {
  return `Archangel Michael: refused a tool call that would have written ${CENSOR_MARKER} over text it had cut`;
}
