// A team's guardrails on a person's computer: who wins (conformance/aam/team.json's
// `win_cases`). The TypeScript twin of aam-core's `team.rs`.
//
// The team sets a floor: the stricter of the team's and the person's own settings holds, so nobody can
// switch protection off on somebody else's computer. This module only decides; `Aam.applyTeam` puts the
// answer in force, in a running session too.

import type { AamConfig, FailMode, JudgeTools } from './config.js';
import type { CustomTerm } from './engine.js';

/** The eight kinds of PII that have a switch, in the order everything lists them. */
export type PiiKind =
  | 'emails'
  | 'phones'
  | 'cards'
  | 'social_security'
  | 'birth_dates'
  | 'passports_licenses'
  | 'medical_tax'
  | 'bank_accounts';

export interface PiiKindInfo {
  readonly kind: PiiKind;
  /** How it is named to a person. */
  readonly name: string;
  /** The engine's signals for it. */
  readonly signals: readonly string[];
  /** The placeholder categories it is counted under. */
  readonly categories: readonly string[];
}

const info = (
  kind: PiiKind,
  name: string,
  signals: readonly string[],
  categories: readonly string[],
): PiiKindInfo =>
  Object.freeze({
    kind,
    name,
    signals: Object.freeze(signals.map((s) => `sensitive.${s}`)),
    categories: Object.freeze([...categories]),
  });

export const PII_KINDS: readonly PiiKindInfo[] = Object.freeze([
  info('emails', 'emails', ['email'], ['EMAIL']),
  info('phones', 'phone numbers', ['phone'], ['PHONE']),
  info('cards', 'card numbers', ['card'], ['CARD']),
  info('social_security', 'Social Security numbers', ['ssn'], ['SSN']),
  info('birth_dates', 'dates of birth', ['date_of_birth'], ['DOB']),
  info(
    'passports_licenses',
    'passport and driver’s license numbers',
    ['passport', 'driver_license'],
    ['PASSPORT', 'LICENSE'],
  ),
  info(
    'medical_tax',
    'medical and tax numbers',
    ['medical_record', 'tax_id', 'national_id'],
    ['RECORD', 'TAXID', 'NATIONALID'],
  ),
  info(
    'bank_accounts',
    'bank account numbers',
    ['iban', 'bank_account', 'routing_number'],
    ['IBAN', 'ACCOUNT', 'ROUTING'],
  ),
]);

/** What the team asks for: the part of its document that decides what holds here. */
export interface TeamRules {
  /** The kinds that are on for everyone. */
  pii: readonly PiiKind[];
  /** When a check fails, nothing is sent, for everyone. */
  holdWhenFailing: boolean;
  /** The team's own words. */
  words: readonly CustomTerm[];
}

/** The person's own settings on this computer, after flags, environment and file. */
export interface OwnSettings {
  policies: { user: string; document: string };
  failMode: FailMode;
  judgeTools: JudgeTools;
  names: boolean;
  /** Our cloud checks too (`remote.url` is set). */
  hybrid: boolean;
  /** `custom_terms`. */
  words: readonly CustomTerm[];
  /** The kinds this person has said yes to turning off here. Only a team has them. */
  off: readonly PiiKind[];
}

/** The settings in force (`inForce`). */
export interface InForce {
  policies: { user: string; document: string };
  failMode: FailMode;
  judgeTools: JudgeTools;
  names: boolean;
  /** The signals of the kinds that are off: the engine finds them and leaves them alone. Sorted. */
  signalsOff: readonly string[];
  words: readonly CustomTerm[];
  /** What of `OwnSettings.off` is still the person's choice; the rest is forgotten as one. */
  off: readonly PiiKind[];
}

/** `config`'s part of who wins, with the kinds that this person turned `off` here. */
export function ownSettings(config: AamConfig, off: readonly PiiKind[] = []): OwnSettings {
  return {
    policies: config.policies,
    failMode: config.failMode,
    judgeTools: config.judgeTools,
    names: config.names === true,
    hybrid: config.remote?.url != null,
    words: config.customTerms,
    off,
  };
}

/**
 * The settings in force: the stricter of the team's and the person's own; without a team (`null`), the
 * person's own. What a document doesn't say, or says in a way this build doesn't know, is on: without a
 * list of kinds, or with a kind that is none of `PII_KINDS`, every kind is.
 */
export function inForce(team: TeamRules | null, own: OwnSettings): InForce {
  const terms = (words: readonly CustomTerm[]) =>
    words.map((w) => ({ value: w.value, category: w.category }));
  if (team === null)
    return {
      policies: { user: own.policies.user, document: own.policies.document },
      failMode: own.failMode,
      judgeTools: own.judgeTools,
      names: own.names,
      signalsOff: [],
      words: terms(own.words),
      off: [],
    };
  // A document as it came, before anything checked it, may lack any of its fields.
  const said: Partial<Record<keyof TeamRules, unknown>> = team ?? {};
  const known = (kind: unknown) => PII_KINDS.some((k) => k.kind === kind);
  const pii = Array.isArray(said.pii) && said.pii.every(known) ? team.pii : null;
  const off = PII_KINDS.filter(
    (k) => own.off.includes(k.kind) && pii !== null && !pii.includes(k.kind),
  );
  const words = terms(own.words);
  // The person named a word first: its category stays theirs.
  const named = new Set(words.map((w) => w.value));
  for (const word of terms(Array.isArray(said.words) ? team.words : [])) {
    if (named.has(word.value)) continue;
    named.add(word.value);
    words.push(word);
  }
  return {
    // What they type: `aam.user` leaves an attack phrase standing. Whoever chose another policy had it removed.
    policies: {
      user: own.policies.user === 'aam.user' ? 'aam.user' : 'aam.document',
      document: 'aam.document',
    },
    failMode: said.holdWhenFailing === false ? own.failMode : 'closed',
    judgeTools: own.judgeTools === 'all' ? 'all' : 'mcp',
    names: own.names,
    // In hybrid mode all of it stays masked: nothing goes to our cloud that this computer kept back before.
    signalsOff: own.hybrid ? [] : off.flatMap((k) => k.signals).sort(),
    words,
    // What the team asks for is forgotten as a choice: should the team let go of it again, it stays masked.
    off: off.map((k) => k.kind),
  };
}
