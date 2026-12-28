// What AAM counts about its own work on this machine: the lines and the live file one process
// writes, as plain data. The TypeScript twin of quis's `aam-activity` crate (`book.rs`, `format.rs`):
// `conformance/aam/activity.json` pins both to the same bytes. `activity-node.ts` writes them.
//
// Counts and types only: never text, a value, a placeholder with its number, a file name, a path, a
// command, a session id, a custom term, or the name of a custom category (recorded as CUSTOM).
//
// `judged` and `masked` are added up per calendar minute. The others are written as they happen, 60 a
// minute; what comes past those is added up too, with an `n`.

import { WEAK_SIGNALS, type Count, type CountPlace } from './count.js';
import { openPasses } from './hosted.js';

/** Which protected tool a line is about. */
export type ActivityTool = 'claude-code' | 'codex' | 'claude-code-proxy' | 'pi';
/** Where a text came from, in the order a minute's sums are written. */
export const PLACES = ['prompt', 'tool_result', 'context', 'system'] as const;
export const KINDS = [
  'ACCOUNT',
  'CARD',
  'CUSTOM',
  'DOB',
  'EMAIL',
  'IBAN',
  'LICENSE',
  'NATIONALID',
  'PASSPORT',
  'PERSON',
  'PHONE',
  'RECORD',
  'ROUTING',
  'SECRET',
  'SSN',
  'TAXID',
] as const;
export type Kind = (typeof KINDS)[number];
export type CutKind = 'pattern' | 'statistical' | 'structural';
/** `own_word`: a word of the person's own list, or of their team's, and nothing else is the reason. */
export type BlockedWhy = 'attack' | 'sensitive' | 'own_word' | 'not_judged';
export type CallKind = 'file' | 'command' | 'other';
export type StoppedWhy =
  'kept_back' | 'earlier_session' | 'mark' | 'own_word' | 'secret' | 'not_judged';
export type HeldBackWhy =
  | 'hidden_comment'
  | 'attack_in_text'
  | 'placeholder_words'
  | 'long_conversation'
  | 'unreadable_conversation'
  | 'other';
/** `team`: this computer's copy of its team's guardrails doesn't hold. No signal says so. */
export type FailingWhy =
  'gate_unreachable' | 'gate_refused' | 'gate_limited' | 'no_plan' | 'config' | 'team' | 'other';

/** What becomes of prompts while judging fails: they go out (`failMode: 'open'`), or are refused. */
export type PromptsFate = 'pass' | 'refused';

/** The longest line, its newline included; days kept, today's among them; lines a minute; the largest count. */
export const LINE_BYTES = 400;
export const DAYS = 30;
export const LINES_A_MINUTE = 60;
/** The most kinds in one line of masked values: all of them at once would be longer than a line may be. */
const LINE_KINDS = 7;
const MAX_COUNT = Number.MAX_SAFE_INTEGER;
/** The most lines kept for a disk that doesn't take them; past it the oldest go. */
const MAX_WAITING = 4096;

/** Something that happened, by count and type. */
export type Note =
  | { what: 'judged'; n: number; hosted: number }
  | { what: 'masked'; place: CountPlace; kind: Kind; n: number }
  | { what: 'cut'; place: CountPlace; kind: CutKind; n: number }
  | { what: 'blocked'; why: BlockedWhy }
  | { what: 'stopped'; call: CallKind; why: StoppedWhy }
  | { what: 'held_back'; why: HeldBackWhy }
  /** The conversation begins afresh, or is over: nothing is held back in it. */
  | { what: 'new_conversation' }
  /** `prompts`: refused when absent. */
  | { what: 'failing'; why: FailingWhy; prompts?: PromptsFate }
  | { what: 'recovered' };

/** A placeholder's category as it is recorded; undefined for `FLAGGED`, which is no value. */
export function kindOf(category: string): Kind | undefined {
  if (category === 'FLAGGED') return undefined;
  return KINDS.find((k) => k === category) ?? 'CUSTOM';
}

const COMMENT = 'structural.comment_smuggling';
const ATTACK = ['pattern.', 'structural.', 'statistical.', 'classifier.'];

/** What was cut from a text whose attack text was taken out: one kind a text, the most telling. */
export function cutKindOf(signals: readonly string[]): CutKind | undefined {
  for (const weak of [false, true]) {
    const any = (prefix: string) =>
      signals.some((s) => s.startsWith(prefix) && WEAK_SIGNALS.has(s) === weak);
    if (any('pattern.')) return 'pattern';
    if (any('structural.')) return 'structural';
    if (any('statistical.') || any('classifier.')) return 'statistical';
  }
  return undefined;
}

/** A term of the person's own (or of their team's), and a text with more of them than the engine looks through. */
const OWN: ReadonlySet<string> = new Set(['sensitive.custom_term', 'sensitive.term.saturated']);

/**
 * Why a prompt was not sent, by its rejection's signals. An own word is the reason only where nothing
 * else is one: a weak signal does nothing by itself, so beside an own word it doesn't make the prompt an
 * attack.
 */
export function blockedWhyOf(signals: readonly string[]): BlockedWhy {
  const own = signals.some((s) => OWN.has(s));
  const rest = signals.filter((s) => !OWN.has(s) && !(own && WEAK_SIGNALS.has(s)));
  const saturated = (s: string) => s.startsWith('sensitive.') && s.endsWith('.saturated');
  if (rest.some((s) => ATTACK.some((p) => s.startsWith(p)))) return 'attack';
  if (rest.some((s) => s.startsWith('sensitive.') && !saturated(s))) return 'sensitive';
  return own && rest.every(saturated) ? 'own_word' : 'not_judged';
}

/** Why values stay out of tool calls after a document with these signals, if they do. */
export function heldBackWhyOf(signals: readonly string[]): HeldBackWhy | undefined {
  const injection = signals.filter((s) =>
    ['pattern.', 'structural.', 'classifier.'].some((p) => s.startsWith(p)),
  );
  if (injection.length === 0) return undefined;
  return injection.every((s) => s === COMMENT) ? 'hidden_comment' : 'attack_in_text';
}

const FAILING: Readonly<Record<string, FailingWhy>> = {
  'hosted.timeout': 'gate_unreachable',
  'hosted.unreachable': 'gate_unreachable',
  'hosted.unavailable': 'gate_unreachable',
  'hosted.sync_unavailable': 'gate_unreachable',
  'hosted.unauthorized': 'gate_refused',
  'hosted.sync_forbidden': 'gate_refused',
  'hosted.blocked': 'gate_refused',
  'hosted.refused': 'gate_refused',
  'hosted.rate_limited': 'gate_limited',
  'hosted.no_plan': 'no_plan',
  'hosted.paused': 'no_plan',
  'hosted.invalid': 'other',
  'config.invalid': 'config',
};

/** Why judging fails, by a failure's signal; undefined for a failure of the one text only. */
export function failingWhyOf(signal: string): FailingWhy | undefined {
  return Object.hasOwn(FAILING, signal) ? FAILING[signal] : undefined;
}

/**
 * An `Aam`'s count (`AamOptions.count`) as notes. `prompts`: what becomes of them without the hosted
 * gate, by its `failMode`; after a failure that `open` doesn't pass (`openPasses`), and with a
 * configuration that can't be used, they are refused.
 */
export function notesOf(count: Count, prompts: PromptsFate = 'refused'): Note[] {
  switch (count.what) {
    case 'judged':
      return [count];
    case 'masked': {
      const kind = kindOf(count.category);
      return kind === undefined ? [] : [{ what: 'masked', place: count.place, kind, n: count.n }];
    }
    case 'cut': {
      const kind = cutKindOf(count.signals);
      return kind === undefined ? [] : [{ what: 'cut', place: count.place, kind, n: 1 }];
    }
    case 'held_back':
      return [
        {
          what: 'held_back',
          why:
            count.signals === null
              ? 'placeholder_words'
              : (heldBackWhyOf(count.signals) ?? 'other'),
        },
      ];
    case 'gate': {
      if (count.failed === null) return [{ what: 'recovered' }];
      const why = failingWhyOf(count.failed);
      return why === undefined
        ? []
        : [{ what: 'failing', why, prompts: openPasses(count.failed) ? prompts : 'refused' }];
    }
    case 'blocked':
      return [{ what: 'blocked', why: blockedWhyOf(count.signals) }];
  }
}

const DAY_MS = 86_400_000;

/** The first millisecond of the day `YYYY-MM-DD`; undefined for a name that is no day. */
export function dayStart(day: string): number | undefined {
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(day)) return undefined;
  const ms = Date.parse(`${day}T00:00:00Z`);
  // A date that doesn't exist (2026-02-30) is none, or lands on another.
  return Number.isNaN(ms) || new Date(ms).toISOString().slice(0, 10) !== day ? undefined : ms;
}

/** Whether the day folder `name` is deleted on `today` (both `YYYY-MM-DD`), as `format::day_goes`. */
export function dayGoes(name: string, today: string): boolean {
  const [day, now] = [dayStart(name), dayStart(today)];
  if (day === undefined || now === undefined) return false;
  const age = (now - day) / DAY_MS;
  return age >= DAYS || age < -1;
}

/** `YYYY-MM-DDTHH:MM:SSZ`. */
export function timeText(at: number): string {
  const first = -62_167_219_200;
  const last = 253_402_300_799;
  return `${new Date(Math.min(Math.max(at, first), last) * 1000).toISOString().slice(0, 19)}Z`;
}

/** A finished line and the UTC day (`YYYY-MM-DD`) it belongs to; the text has its newline. */
export interface Line {
  day: string;
  text: string;
}

type Counts = Map<string, number>;

function add(to: Counts, key: string, n: number): void {
  to.set(key, Math.min((to.get(key) ?? 0) + n, MAX_COUNT));
}

const sorted = (counts: Counts): Record<string, number> =>
  Object.fromEntries([...counts].sort(([a], [b]) => (a < b ? -1 : 1)));

interface Over {
  at: number;
  tool: string;
  fields: Record<string, unknown>;
  n: number;
  kinds: Counts | undefined;
}

type Shown =
  | { state: 'protected'; why: null }
  | { state: 'held_back'; why: HeldBackWhy }
  | { state: 'failing'; why: FailingWhy; prompts: PromptsFate };

/** What one process has to write: notes go in, lines and the live file's content come out. */
export class Book {
  readonly #pid: number;
  readonly #start: number;
  #tool: ActivityTool;
  #minute: number;
  #judged = new Map<string, { at: number; n: number; hosted: number }>();
  #masked = new Map<string, { at: number; tool: string; place: CountPlace; kinds: Counts }>();
  #written = 0;
  #over = new Map<string, Over>();
  #lines: Line[] = [];
  /** The conversations that hold values back, the last to be used last. */
  readonly #held = new Map<number, HeldBackWhy>();
  #failing: { why: FailingWhy; prompts: PromptsFate } | undefined;
  #shown: Shown = { state: 'protected', why: null };
  #since: number;
  readonly #counts = { masked: new Map<string, number>(), cut: 0, blocked: 0, stopped: 0 };
  #ended = false;

  /** The book of the process `pid` that began at `start` (Unix seconds), opened at `at`. */
  constructor(tool: ActivityTool, pid: number, start: number, at: number) {
    this.#tool = tool;
    this.#pid = pid;
    this.#start = start;
    this.#minute = Math.floor(at / 60);
    this.#since = at;
  }

  /** Note what happened at `at` in `conversation` (a number told apart in memory only). */
  note(at: number, conversation: number, tool: ActivityTool, note: Note): void {
    this.#turn(at);
    this.#tool = tool;
    const held = this.#held.get(conversation);
    if (held !== undefined) {
      this.#held.delete(conversation);
      this.#held.set(conversation, held);
    }
    switch (note.what) {
      case 'judged': {
        if (note.n === 0 && note.hosted === 0) break;
        const sum = this.#judged.get(tool) ?? { at, n: 0, hosted: 0 };
        sum.n = Math.min(sum.n + note.n, MAX_COUNT);
        sum.hosted = Math.min(sum.hosted + note.hosted, MAX_COUNT);
        this.#judged.set(tool, sum);
        break;
      }
      case 'masked': {
        if (note.n === 0) break;
        const key = `${tool} ${note.place}`;
        const sum = this.#masked.get(key) ?? { at, tool, place: note.place, kinds: new Map() };
        add(sum.kinds, note.kind, note.n);
        this.#masked.set(key, sum);
        add(this.#counts.masked, note.kind, note.n);
        break;
      }
      case 'cut':
        if (note.n === 0) break;
        this.#counts.cut = Math.min(this.#counts.cut + note.n, MAX_COUNT);
        this.#event(at, tool, { what: 'cut', in: note.place }, new Map([[note.kind, note.n]]));
        break;
      case 'blocked':
        this.#counts.blocked += 1;
        this.#event(at, tool, { what: 'blocked', why: note.why });
        break;
      case 'stopped':
        this.#counts.stopped += 1;
        this.#event(at, tool, {
          what: 'stopped',
          in: 'tool_call',
          call: note.call,
          why: note.why,
        });
        break;
      case 'held_back':
        if (held !== undefined) break;
        this.#held.set(conversation, note.why);
        this.#event(at, tool, { what: 'held_back', why: note.why });
        break;
      case 'new_conversation':
        this.#held.delete(conversation);
        break;
      case 'failing':
        if (this.#failing?.why !== note.why)
          this.#event(at, tool, { what: 'failing', why: note.why });
        this.#failing = { why: note.why, prompts: note.prompts ?? 'refused' };
        break;
      case 'recovered':
        if (this.#failing === undefined) break;
        this.#event(at, tool, { what: 'recovered', why: this.#failing.why });
        this.#failing = undefined;
        break;
    }
    this.#show(at);
  }

  /** Time passed: a minute that is over is written. */
  tick(at: number): void {
    this.#turn(at);
  }

  /** The process ends: what is added up is written, and the live file goes. */
  end(at: number): void {
    this.#turn(at);
    this.#close();
    this.#ended = true;
  }

  /** The finished lines, in order, each once. */
  takeLines(): Line[] {
    return this.#lines.splice(0);
  }

  get hasLines(): boolean {
    return this.#lines.length > 0;
  }

  /** Whether something is being added up, to be written when the minute is over. */
  get isAdding(): boolean {
    return this.#judged.size + this.#masked.size + this.#over.size > 0;
  }

  /** The live file's content now; null once the process ended. */
  live(): string | null {
    if (this.#ended) return null;
    const { masked, cut, blocked, stopped } = this.#counts;
    return `${JSON.stringify({
      v: 1,
      pid: this.#pid,
      start: this.#start,
      tool: this.#tool,
      state: this.#shown.state,
      why: this.#shown.why,
      ...(this.#shown.state === 'failing' ? { prompts: this.#shown.prompts } : {}),
      since: timeText(this.#since),
      counts: { masked: sorted(masked), cut, blocked, stopped },
    })}\n`;
  }

  /** Close the minute when `at` is in another one (a clock set back too). */
  #turn(at: number): void {
    const minute = Math.floor(at / 60);
    if (minute === this.#minute) return;
    this.#close();
    this.#minute = minute;
  }

  #show(at: number): void {
    const held = [...this.#held.values()].at(-1);
    const shown: Shown =
      this.#failing !== undefined
        ? { state: 'failing', ...this.#failing }
        : held !== undefined
          ? { state: 'held_back', why: held }
          : { state: 'protected', why: null };
    const fate = (s: Shown) => (s.state === 'failing' ? s.prompts : undefined);
    const before = this.#shown;
    if (shown.state === before.state && shown.why === before.why && fate(shown) === fate(before))
      return;
    this.#shown = shown;
    this.#since = at;
  }

  #event(at: number, tool: string, fields: Record<string, unknown>, kinds?: Counts): void {
    if (this.#written < LINES_A_MINUTE) {
      this.#written += 1;
      this.#write(at, tool, kinds === undefined ? fields : { ...fields, kinds: sorted(kinds) });
      return;
    }
    const key = JSON.stringify([tool, fields]);
    const over: Over = this.#over.get(key) ?? {
      at,
      tool,
      fields,
      n: 0,
      kinds: kinds && new Map(),
    };
    over.n += 1;
    for (const [kind, n] of kinds ?? []) add(over.kinds!, kind, n);
    this.#over.set(key, over);
  }

  /** Write what the minute added up: what was judged, what was masked by place, then the rest. */
  #close(): void {
    for (const [tool, j] of this.#judged)
      this.#write(j.at, tool, { what: 'judged', n: j.n, n_hosted: j.hosted });
    const masked = [...this.#masked.values()].sort(
      (a, b) => PLACES.indexOf(a.place) - PLACES.indexOf(b.place),
    );
    for (const m of masked) {
      const kinds = Object.entries(sorted(m.kinds));
      for (let i = 0; i < kinds.length; i += LINE_KINDS)
        this.#write(m.at, m.tool, {
          what: 'masked',
          in: m.place,
          kinds: Object.fromEntries(kinds.slice(i, i + LINE_KINDS)),
        });
    }
    for (const o of this.#over.values())
      this.#write(o.at, o.tool, {
        ...o.fields,
        ...(o.kinds === undefined ? {} : { kinds: sorted(o.kinds) }),
        ...(o.n > 1 ? { n: o.n } : {}),
      });
    this.#judged.clear();
    this.#masked.clear();
    this.#over.clear();
    this.#written = 0;
  }

  #write(at: number, tool: string, fields: Record<string, unknown>): void {
    const t = timeText(at);
    if (this.#lines.length >= MAX_WAITING) this.#lines.shift();
    this.#lines.push({
      day: t.slice(0, 10),
      text: `${JSON.stringify({ v: 1, t, tool, ...fields })}\n`,
    });
  }
}
