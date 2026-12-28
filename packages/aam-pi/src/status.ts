// pi's status bar for AAM: `🛡 10.5%`, the share of the texts judged this session that AAM changed
// or stopped, with one decimal place, because it is often under 1%. A problem replaces the number.
// `/aam` prints the full breakdown: this line's meaning, then `aam.summary()` one part a line.
// Counts only, as `summary()` (§6).

import type { AamStats } from '@archangelmichael/aam';

export const SHIELD = '🛡';

/**
 * What the status shows instead of the share, most serious first: an invalid configuration
 * (every send is blocked), a team's guardrails that don't hold here (the same), the account's custom terms not synced (hybrid), an engine failure, a
 * hosted failure (hybrid: no usable verdict, whether the gate was unreachable, refused the key,
 * was paused or busy, or answered wrong).
 */
export type StatusProblem = 'config' | 'team' | 'terms' | 'engine' | 'gate';

const PROBLEM: Readonly<Record<StatusProblem, string>> = {
  config: '⚠ config',
  team: '⚠ your team’s guardrails',
  terms: '⚠ terms not synced',
  engine: '⚠ engine error',
  gate: '⚠ gate error',
};

export interface StatusState {
  /** Texts judged this session (`stats().judged`, and those whose judgment memory remembered). */
  judged: number;
  /** Of those, the ones AAM changed or stopped (`flaggedCount`). */
  flagged: number;
  problem?: StatusProblem;
  /**
   * `fail_mode: open`: the text of an engine's or a gate's failure went out all the same, or judging
   * goes on without the terms.
   */
  sent?: boolean;
  /** `team`: why nothing is sent, in quis's sentence. */
  why?: string;
}

/** The actions that change or stop a text: everything but `allow`. */
const FLAGGING = ['censor', 'redact', 'obfuscate', 'reject'] as const;

/**
 * The texts AAM changed or stopped: censored, redacted, obfuscated or rejected by the local
 * engine (or by judgment memory's record of it), or allowed by it and then changed or stopped by
 * the hosted gate (hybrid mode).
 */
export function flaggedCount(stats: AamStats): number {
  // A remembered judgment that changed or stopped its text counts as one judged anew would.
  let n = stats.hostedFlagged + stats.rememberedFlagged;
  for (const action of FLAGGING) n += stats.byAction[action] ?? 0;
  return n;
}

/**
 * The share, to one decimal place: `10.5%`, `0.4%`; `<0.1%` for a share that would show as 0.0,
 * `>99.9%` for one that would show as 100.0; `0%` and `100%` only when exact; '' with nothing
 * judged.
 */
export function shareText(judged: number, flagged: number): string {
  if (judged <= 0) return '';
  if (flagged <= 0) return '0%';
  if (flagged >= judged) return '100%';
  const p = ((flagged / judged) * 100).toFixed(1);
  if (p === '0.0') return '<0.1%';
  if (p === '100.0') return '>99.9%';
  return `${p}%`;
}

/** The status bar's text: `🛡 10.5%`, `🛡` before anything is judged, `🛡 ⚠ config`… */
export function statusText(state: StatusState): string {
  if (state.problem) return `${SHIELD} ${PROBLEM[state.problem]}`;
  const share = shareText(state.judged, state.flagged);
  return share === '' ? SHIELD : `${SHIELD} ${share}`;
}

/** The share in words, for `/aam`. */
function shareLine(state: StatusState): string {
  if (state.judged <= 0) return 'nothing judged yet';
  const texts = state.judged === 1 ? 'text' : 'texts';
  return `${shareText(state.judged, state.flagged)}: ${state.flagged} of ${state.judged} judged ${texts} changed or stopped`;
}

function why(problem: StatusProblem, sent: boolean, team = 'nothing is sent'): string {
  switch (problem) {
    case 'team':
      return team;
    case 'config':
      return 'the configuration is invalid, so every send is blocked';
    case 'terms':
      return sent
        ? "the account's custom terms are not synced; judging goes on without them"
        : "the account's custom terms are not synced, so nothing is sent";
    case 'engine':
      return `the engine failed on the last text, so it was ${sent ? 'sent unjudged' : 'not sent'}`;
    case 'gate':
      return `the hosted gate gave no usable verdict on the last call, so ${sent ? 'the local verdict was sent' : 'it was not sent'}`;
  }
}

/** `/aam`'s text: what the status shows and why, then `summary` (`aam.summary()`) one part a line. */
export function breakdown(state: StatusState, summary: string): string {
  const head = state.problem
    ? [
        `Archangel Michael ${statusText(state)}: ${why(state.problem, state.sent === true, state.why)}`,
        shareLine(state),
      ]
    : [`Archangel Michael ${SHIELD}${state.judged <= 0 ? ':' : ''} ${shareLine(state)}`];
  return [...head, ...summary.split(' · ')].join('\n');
}

/**
 * Which problem the status shows. The configuration and the terms are states, shown as long as
 * they last. An engine or a hosted failure is shown from the update that saw it until a later one
 * shows the engine judged again (`judged` grew) or the hosted gate answered a call (`hostedCalls`
 * grew), with no new failure.
 */
export class StatusTracker {
  #last = { engineErrors: 0, judged: 0, hostedErrors: 0, hostedCalls: 0 };
  #engine = false;
  #gate = false;
  #refused = { engine: 0, gate: 0 };
  #engineSent = false;
  #gateSent = false;
  /** Whether the last answer's `engine` or `gate` failure refused no text (`fail_mode: open`). */
  sent = false;

  problem(
    stats: AamStats,
    state: { config: boolean; terms: boolean; team?: boolean },
  ): StatusProblem | undefined {
    const last = this.#last;
    const refused = {
      engine: stats.engineErrors - stats.engineErrorsSent,
      gate: stats.hostedErrors - stats.hostedErrorsSent,
    };
    if (stats.engineErrors > last.engineErrors) {
      this.#engine = true;
      this.#engineSent = refused.engine === this.#refused.engine;
    } else if (stats.judged > last.judged) this.#engine = false;
    if (stats.hostedErrors > last.hostedErrors) {
      this.#gate = true;
      this.#gateSent = refused.gate === this.#refused.gate;
    } else if (stats.hostedCalls > last.hostedCalls) this.#gate = false;
    this.#last = {
      engineErrors: stats.engineErrors,
      judged: stats.judged,
      hostedErrors: stats.hostedErrors,
      hostedCalls: stats.hostedCalls,
    };
    this.#refused = refused;
    this.sent = this.#engine ? this.#engineSent : this.#gateSent;
    if (state.config) return 'config';
    if (state.team) return 'team';
    if (state.terms) return 'terms';
    if (this.#engine) return 'engine';
    if (this.#gate) return 'gate';
    return undefined;
  }
}
