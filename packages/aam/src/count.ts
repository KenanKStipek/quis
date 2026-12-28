// What an Aam tells whoever counts AAM's own work (`AamOptions.count`): numbers, categories and
// signal names, as each thing happens. Never text, a value or a placeholder. aam-core's `tally`.
//
// A text judged before in the session counts for nothing again, and one whose judgment came from
// judgment memory only as checked.

import type { LocalJudgment } from './hosted.js';

/** What a text is in the request. */
export type CountPlace = 'prompt' | 'tool_result' | 'context' | 'system';

/** What an own word is counted as: whoever files it under a category learns nothing from the counts. */
export const OWN_WORD = 'CUSTOM';

export type Count =
  /** Texts checked, and how many the hosted gate checked too (which may come later, on their own). */
  | { what: 'judged'; n: number; hosted: number }
  /** New values obfuscated, by placeholder category; an own word (a custom term) as `OWN_WORD`, whatever its category. */
  | { what: 'masked'; place: CountPlace; category: string; n: number }
  /** Attack text was taken out of a text with these signals. */
  | { what: 'cut'; place: CountPlace; signals: readonly string[] }
  /**
   * Values stay out of tool calls from now on: a text with these signals tainted the session, or
   * (null) its reserved placeholder numbers overflowed. Once each a session.
   */
  | { what: 'held_back'; signals: readonly string[] | null }
  /**
   * The hosted gate was asked: the signal judging fails with, or null when it judges. Not said while
   * it failed on one text only.
   */
  | { what: 'gate'; failed: string | null }
  /** The newest user turn was rejected, with these signals. */
  | { what: 'blocked'; signals: readonly string[] };

/** Signals ordinary code and documents have too (gate-core's weak ones). */
export const WEAK_SIGNALS: ReadonlySet<string> = new Set([
  'structural.comment_smuggling',
  'statistical.repetition',
  'statistical.length_outlier',
  'statistical.entropy_spike',
]);

/**
 * Whether `judgment` of a text took attack text out of it, by what the engine reports: its action and
 * its signals, never the texts, so a large result costs no more than a small one. A `page` is what a
 * tool brought back from the web, `user` what a person typed.
 *
 * `censor` and `redact` say it by themselves. `obfuscate` may be for private values alone: then an
 * attack was cut too when one of its signals gets an action under the built-in policies. A signal
 * ordinary code has too never does, but for a comment in a page, nor does a phrase (`pattern.…`) in what
 * a person typed, which is left alone short of a rejection; every other one does (aam-core's `cut_from`
 * and its tests, which hold the engine to it).
 */
export function cutFrom(
  { action, signals }: Pick<LocalJudgment, 'action' | 'signals'>,
  role: 'user' | 'document' | 'page' | 'call',
): boolean {
  const attack = signals.filter((s) => !s.startsWith('sensitive.'));
  if (action === 'censor' || action === 'redact') return attack.length > 0;
  return (
    action === 'obfuscate' &&
    attack.some((s) =>
      role === 'user' && s.startsWith('pattern.')
        ? false
        : !WEAK_SIGNALS.has(s) || (role === 'page' && s === 'structural.comment_smuggling'),
    )
  );
}
