// What a person's team asks of this computer, for a program that checks prompts by itself (aam-pi): asked
// of the local quis, `quis team engine --protocol aam-team/1` (conformance/aam/team.json, `commands`).
// quis does the rest: it joins, asks the gate, checks signatures and keeps the copy. Nothing here reads its
// folder: whether there is one at all is one look at its place. Node only: exported from `@archangelmichael/aam/node`.
//
// RADIOACTIVE: the answer holds the team's own words. They come over a pipe and stay in memory: no error,
// reason or log of this module repeats anything of an answer.

import { lstatSync } from 'node:fs';
import { userInfo } from 'node:os';
import { join } from 'node:path';

import type { AamConfig, FailMode, JudgeTools } from './config.js';
import { MAX_TERM_CATEGORY_BYTES, utf8Bytes, type CustomTerm } from './engine.js';
import { quisCandidates, runQuis, safeQuis, safeQuises, speaksProtocol } from './memory-node.js';
import { PII_KINDS, inForce, ownSettings, type InForce } from './team.js';

/** The protocol of `quis team engine`: a quis whose bytes don't hold this name is never asked. */
export const TEAM_PROTOCOL = 'aam-team/1';
/** How long quis may take to answer. It waits about 3 s for the gate at most. */
export const TEAM_TIMEOUT_MS = 5_000;
/** The most of an answer that is read: a team's document is at most 2 MiB, its words among it. */
export const MAX_TEAM_ANSWER_BYTES = 4 * 1024 * 1024;

const MAX_WORDS = 1000;
const MAX_WORD_BYTES = 256;
/** The longest sentence of quis's that is shown. */
const SENTENCE = 1000;

/** One sentence for the person, by the id that marks it as read (`toldTeam`). */
export interface TeamSay {
  readonly id: string;
  readonly text: string;
}

/** What has to be kept here, as quis worked it out from the team's and the person's own settings. */
export interface TeamRulesHere {
  /** The signals of the kinds this person turned off, where the team leaves that to them. */
  readonly signalsOff: readonly string[];
  readonly failMode: FailMode;
  readonly judgeTools: JudgeTools;
  /** The team's own words. */
  readonly words: readonly CustomTerm[];
}

export type TeamAnswer =
  | { readonly is: 'no_team'; readonly say: readonly TeamSay[] }
  | { readonly is: 'followed'; readonly say: readonly TeamSay[]; readonly rules: TeamRulesHere }
  /** No prompt may be sent, and why: one sentence that says what to do. */
  | { readonly is: 'refused'; readonly say: readonly TeamSay[]; readonly reason: string };

export type TeamLook =
  | TeamAnswer
  /** No quis here that knows teams. */
  | { readonly is: 'no_quis' }
  /** There is one, and it gave no answer that could be used. */
  | { readonly is: 'silent'; readonly why: string };

export interface TeamOptions {
  /**
   * The quis to ask: a path; null asks none; unset, the first in its install places or a safe `PATH`
   * folder that speaks the protocol. Never one that a test didn't name (`VITEST` set).
   */
  quis?: string | null;
  /** The install places looked in before `PATH` (default `quisCandidates(env)`). */
  candidates?: readonly string[];
  /** The environment quis runs in (default `process.env`). */
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
}

/**
 * The quis that knows teams, or null. An older one that comes first is passed over: it says nothing of a
 * team that a newer one beside it has joined.
 */
async function quisWithTeams(options: TeamOptions, env: NodeJS.ProcessEnv): Promise<string | null> {
  if (options.quis === null) return null;
  const all =
    options.quis !== undefined
      ? [options.quis].filter(safeQuis)
      : process.env.VITEST !== undefined
        ? []
        : safeQuises(env, options.candidates ?? quisCandidates(env));
  for (const quis of all) if (await speaksProtocol(quis, TEAM_PROTOCOL)) return quis;
  return null;
}

/** The user's home in the user database, if it has one. */
function systemHome(): string | undefined {
  try {
    return userInfo().homedir || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Where quis keeps what a team asks, `~/.config/quis/team`: `quis team join` takes no other place. Under
 * vitest never the real home's.
 */
export function teamFolder(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const home = env.HOME || systemHome();
  if (home === undefined || !home.startsWith('/')) return undefined;
  if (process.env.VITEST !== undefined && systemHome() === home) return undefined;
  return join(home, '.config/quis/team');
}

/**
 * Whether this computer may be in a team: quis's place for one has a `joined.json`, or is anything but a
 * folder (nothing is read). A folder without that file is what quis keeps until it has told its person that
 * this computer is in no team any more. Only for when quis itself doesn't say.
 */
export function isInTeamMaybe(folder: string | undefined): boolean {
  if (folder === undefined) return false;
  try {
    if (lstatSync(folder).isDirectory()) lstatSync(join(folder, 'joined.json'));
    return true;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code !== 'ENOENT' && code !== 'ENOTDIR';
  }
}

/** Ask the local quis what holds here. Never throws. */
export async function askTeam(options: TeamOptions = {}): Promise<TeamLook> {
  const env = options.env ?? process.env;
  const quis = await quisWithTeams(options, env);
  if (quis === null) return { is: 'no_quis' };
  const answer = await runQuis(quis, ['team', 'engine', '--protocol', TEAM_PROTOCOL], {
    env,
    timeoutMs: options.timeoutMs ?? TEAM_TIMEOUT_MS,
    maxBytes: MAX_TEAM_ANSWER_BYTES,
  });
  if ('why' in answer) return { is: 'silent', why: answer.why };
  const read = readTeamAnswer(answer.out);
  answer.out.fill(0);
  return read ?? { is: 'silent', why: 'quis gave no answer in the protocol’s form' };
}

/** `quis team told <id>`: the person has read what it said under this id. Whether quis noted it. */
export async function toldTeam(id: string, options: TeamOptions = {}): Promise<boolean> {
  const env = options.env ?? process.env;
  const quis = SAY_ID.test(id) ? await quisWithTeams(options, env) : null;
  if (quis === null) return false;
  const answer = await runQuis(quis, ['team', 'told', id], {
    env,
    timeoutMs: options.timeoutMs ?? TEAM_TIMEOUT_MS,
    maxBytes: 4096,
  });
  return 'out' in answer;
}

/** `say_ids`, and those of a newer quis: one word that is no option. */
const SAY_ID = /^[a-z][a-z0-9-]{0,63}$/;
const CATEGORY = /^[A-Z][A-Z0-9_]*$/;
const REFUSED =
  'Nothing is sent until you run quis team: this computer’s copy of your team’s guardrails doesn’t hold.';

const record = (value: unknown): Record<string, unknown> | undefined =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
const listOf = <T>(value: unknown, read: (item: unknown) => T | undefined): T[] | undefined => {
  if (!Array.isArray(value)) return undefined;
  const out = value.map(read);
  return out.every((item) => item !== undefined) ? out : undefined;
};

/** A sentence as a terminal may have it: one line, no control or direction marks, and not endless. */
const sentence = (text: string): string =>
  text
    .replace(/[\p{Cc}\p{Zl}\p{Zp}\s]+/gu, ' ')
    .replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
    .trim()
    .slice(0, SENTENCE);

function readSay(value: unknown): TeamSay | undefined {
  const say = record(value);
  return typeof say?.id === 'string' && typeof say.text === 'string'
    ? { id: say.id, text: sentence(say.text) }
    : undefined;
}

function readWord(value: unknown): CustomTerm | undefined {
  const word = record(value);
  if (typeof word?.value !== 'string' || typeof word.category !== 'string') return undefined;
  const fits =
    word.value !== '' &&
    !word.value.includes('\0') &&
    utf8Bytes(word.value) <= MAX_WORD_BYTES &&
    utf8Bytes(word.category) <= MAX_TERM_CATEGORY_BYTES &&
    CATEGORY.test(word.category);
  return fits ? { value: word.value, category: word.category } : undefined;
}

/** An answer of `quis team engine`, or undefined: one that is wrong in any part is no answer. */
export function readTeamAnswer(bytes: Uint8Array): TeamAnswer | undefined {
  let a: Record<string, unknown> | undefined;
  try {
    a = record(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)));
  } catch {
    return undefined; // the parser's own message quotes the answer
  }
  if (a?.v !== 1) return undefined;
  const all = a.say === undefined ? [] : listOf(a.say, readSay);
  if (all === undefined) return undefined;
  // Only what can be marked as read is shown.
  const say = all.filter((s) => SAY_ID.test(s.id) && s.text !== '');
  if (a.joined === false) return { is: 'no_team', say };
  if (a.joined !== true) return undefined;
  if (a.prompts === 'refused') {
    const reason = typeof a.reason === 'string' ? sentence(a.reason) : '';
    return { is: 'refused', say, reason: reason || REFUSED };
  }
  const { fail_mode: failMode, judge_tools: judgeTools } = a;
  const signalsOff = listOf(a.signals_off, (s) => (typeof s === 'string' ? s : undefined));
  const words = listOf(a.words, readWord);
  if (
    a.prompts !== 'checked' ||
    (failMode !== 'open' && failMode !== 'closed') ||
    (judgeTools !== 'none' && judgeTools !== 'mcp' && judgeTools !== 'all') ||
    signalsOff === undefined ||
    words === undefined ||
    words.length > MAX_WORDS
  )
    return undefined;
  return { is: 'followed', say, rules: { signalsOff, failMode, judgeTools, words } };
}

/**
 * The settings in force (`inForce`, team.ts) from quis's answer and this program's own configuration. quis
 * answers by its configuration, and this program's may differ (a flag, a variable): the stricter of both
 * holds. A kind of PII is off only where quis turned off all of its signals.
 */
export function teamInForce(rules: TeamRulesHere, config: AamConfig): InForce {
  const off = PII_KINDS.filter((k) => k.signals.every((s) => rules.signalsOff.includes(s)));
  const now = inForce(
    {
      pii: PII_KINDS.filter((k) => !off.includes(k)).map((k) => k.kind),
      holdWhenFailing: rules.failMode === 'closed',
      words: rules.words,
    },
    ownSettings(
      config,
      off.map((k) => k.kind),
    ),
  );
  return rules.judgeTools === 'all' ? { ...now, judgeTools: 'all' } : now;
}
