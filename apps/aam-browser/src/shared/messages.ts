// The extension's in-memory message protocol. Nothing here is stored: messages go
// content script ⇄ background (the engine host) and popup → content script, and are gone once
// delivered. Verdict maps travel in these messages and nowhere else.

import type { JudgeRequest, Verdict } from '@archangelmichael/aam';

import type { SelfTestReport } from '../content/selftest.js';
import type { SiteSelectors } from '../sites/types.js';
import type { GroupName } from './groups.js';

export type BackgroundRequest =
  | { kind: 'aam.judge'; request: JudgeRequest }
  | { kind: 'aam.warm' }
  /** The self-test's settled failing groups, for this tab's toolbar badge. Group names only. */
  | { kind: 'aam.selftest'; failing: GroupName[]; blocking: boolean };
export type BackgroundResponse =
  | { ok: true; verdict: Verdict; /** host-side judge time */ ms?: number }
  | {
      ok: true;
      warm: true;
      /** time to fetch and compile the wasm (0 when already warm) */ compileMs: number;
    }
  | { ok: false; error: string };

/** Why the engine could not judge — a kind, never text. */
export type EngineFailure = 'timeout' | 'transport' | 'host' | 'invalid' | 'orphaned';

/** Counts and timings only. */
export interface EngineDiagnostics {
  failures: Record<EngineFailure, number>;
  compileMs: number | null;
  lastJudgeMs: number | null;
  lastHostMs: number | null;
  /** The kind of the last judgment's failure; null once a judgment succeeds. */
  lastFailure: EngineFailure | null;
}

export type ContentRequest = { kind: 'aam.status' } | { kind: 'aam.clear' };

/** Counts only — safe to show in the popup. */
export interface TabStatus {
  site: string;
  /** The adapter's selector revision (`SiteAdapter.version`). */
  adapterVersion: string;
  /** Which selector groups have been confirmed against the live site. */
  verified: Record<keyof SiteSelectors, boolean>;
  /** The adapter found the composer on this page. */
  composerFound: boolean;
  /** Whether sends on this page can be judged ("not protected" banner and held-back sends otherwise). */
  protection:
    'protected' | 'idle' | 'no-composer' | 'no-send-button' | 'no-rewrite' | 'rewrite-refused';
  /** The adapter self-test, run for this status: counts, kinds and booleans per group, no page text. */
  selfTest: SelfTestReport;
  /** Whether the site's selectors have been confirmed against the live site. */
  selectorsVerified: boolean;
  judged: number;
  rejected: number;
  censored: number;
  redacted: number;
  /** Distinct values replaced by placeholders this tab, by category. */
  obfuscated: Record<string, number>;
  /** Placeholders turned back into originals on screen. */
  restored: number;
  engineErrors: number;
  /** Failure kinds and timings of the background engine (absent in tests without one). */
  engine?: EngineDiagnostics;
  /** The conversation shows placeholders this tab cannot restore (the map was lost on reload). */
  restoreUnavailable: boolean;
}
