// Policy sync (`remote.sync`, docs/aam-plugin.md §6): the account's custom terms, fetched on start
// and every 5 minutes (every 15 s while there is no usable copy) with an ETag, applied locally
// before anything leaves, and kept in memory only. Nothing is ever uploaded. As quis's `Syncer`
// (apps/aam/quis/src/hybrid.rs):
//
// - a key without the `sync` scope (403), or a refused key (401), is a configuration problem:
//   closed refuses to start; open warns and goes on judging on the hosted gate with the terms in
//   force;
// - a transient failure, or a list over the hosted API's limits, keeps the last copy; with none,
//   closed judging sends nothing (`hosted.sync_unavailable`, or `hosted.rate_limited` when the
//   rate limit refused the read to the end of its retries) until a sync succeeds, and open goes
//   on with the terms in force. A warning comes when the state changes, not on every sync.
//
// The account's policies are read for status only (counts), never applied to local judging.

import type { FailMode } from './config.js';
import { HOSTED_ADVICE, type HostedErrorSignal, type Hybrid } from './hosted.js';
import { HostedFailure, type HttpHostedGate } from './hosted-http.js';

/** How often the terms are re-synced once synced… */
export const SYNC_INTERVAL_MS = 300_000;
/** …and while there is no usable copy (closed judging waits for one). */
export const SYNC_RETRY_MS = 15_000;
/**
 * The first waits while there is no usable copy (a first sync lost to a rate limit
 * is tried again soon), before every `SYNC_RETRY_MS`.
 */
export const SYNC_BACKOFF_MS = [1000, 2000, 4000, 8000] as const;
/** Sync failures that need the user (a refused key, no `sync` scope, paused): every `SYNC_RETRY_MS`. */
const NEEDS_THE_USER = new Set<string>([
  'hosted.unauthorized',
  'hosted.sync_forbidden',
  'hosted.blocked',
  'hosted.paused',
  'hosted.no_plan',
]);

/** What one sync did: whether it needs the user. */
export type Synced =
  | { kind: 'current' }
  /** A transient failure: the last copy stands, or judging waits for one. */
  | { kind: 'retry'; error: HostedErrorSignal }
  /** A failure that needs the user: a key without the `sync` scope, or a refused key. */
  | { kind: 'problem'; error: HostedErrorSignal };

/** The configuration problem for a sync failure that needs the user (as quis words it). */
export function syncProblem(error: HostedErrorSignal): string {
  if (error === 'hosted.sync_forbidden')
    return "remote.sync is on, but the API key may not sync the account's custom terms: create a key with policy sync allowed, or set remote.sync: false";
  // An HTTP 403 the gate did not write (an edge's HTML page).
  if (error === 'hosted.blocked')
    return "something between this machine and the hosted gate refused the sync of the account's custom terms (an HTTP 403 that is not the gate's own answer: a proxy, a firewall, or the gate's IP allowlist); the API key was not refused: check the network and remote.url";
  return "the hosted gate refused the API key while syncing the account's custom terms: check the key in the variable remote.api_key_env names";
}

export interface TermsSyncerOptions {
  client: Pick<HttpHostedGate, 'fetchTerms' | 'fetchPolicies'>;
  hybrid: Hybrid;
  failMode: FailMode;
  /** Where warnings go (setting names and kinds only). */
  warn: (message: string) => void;
}

/** Keeps one `Hybrid`'s synced terms current. Holds the client (and its key) and the last ETag. */
export class TermsSyncer {
  readonly #client: TermsSyncerOptions['client'];
  readonly #hybrid: Hybrid;
  readonly #failMode: FailMode;
  readonly #warn: (message: string) => void;
  #etag: string | null = null;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #stopped = false;
  /** Syncs in a row without a usable copy (the backoff's step). */
  #misses = 0;
  /** The last sync problem warned about (a warning when the state changes). */
  #warned: HostedErrorSignal | null = null;
  /** The account's policies at the last sync, as counts (status only; never applied). */
  policies: { count: number; published: number } | null = null;

  constructor(options: TermsSyncerOptions) {
    this.#client = options.client;
    this.#hybrid = options.hybrid;
    this.#failMode = options.failMode;
    this.#warn = options.warn;
  }

  /** Fetch the account's terms once and apply them. */
  async syncOnce(): Promise<Synced> {
    const hadCopy = this.#hybrid.termsVersion !== null;
    let outcome: Synced;
    try {
      const fetched = await this.#client.fetchTerms(hadCopy ? this.#etag : null);
      if (fetched.notModified) {
        this.#hybrid.syncedTermsCurrent();
        outcome = { kind: 'current' };
      } else if (
        this.#hybrid.applySyncedTerms(fetched.termsVersion, fetched.terms) === 'hosted.invalid'
      ) {
        // A list the hosted API could not have sent: nothing of it applies, the last copy stays.
        if (this.#hybrid.syncState !== 'synced') this.#hybrid.syncFailed('hosted.sync_unavailable');
        outcome = { kind: 'retry', error: 'hosted.invalid' };
      } else {
        this.#etag = fetched.etag;
        outcome = { kind: 'current' };
      }
    } catch (e) {
      const error = e instanceof HostedFailure ? e.signal : 'hosted.unreachable';
      if (
        error === 'hosted.sync_forbidden' ||
        error === 'hosted.unauthorized' ||
        error === 'hosted.blocked'
      ) {
        this.#hybrid.syncFailed(error);
        outcome = { kind: 'problem', error };
      } else if (error === 'hosted.paused' || error === 'hosted.no_plan') {
        // 402 hosted_paused (a trial used up) or plan_required (no plan and no trial): hosted
        // judging is refused for the account, whatever copy there is. Closed refuses with its
        // advice; the sync retries, so a subscription resumes it.
        this.#hybrid.syncFailed(error);
        outcome = { kind: 'retry', error };
      } else {
        // A first sync lost to the rate limit (429 to the end of its retries) names it; a copy
        // stands (conformance/aam/hybrid.json `sync_cases`).
        if (this.#hybrid.syncState !== 'synced')
          this.#hybrid.syncFailed(
            error === 'hosted.rate_limited' ? 'hosted.rate_limited' : 'hosted.sync_unavailable',
          );
        outcome = { kind: 'retry', error };
      }
    }
    if (outcome.kind === 'current') {
      try {
        // For status only: synced policies never change local judging.
        const policies = await this.#client.fetchPolicies();
        this.policies = {
          count: policies.length,
          published: policies.filter((p) => p.publishedVersion !== null).length,
        };
      } catch {
        // status only
      }
    }
    return outcome;
  }

  /** Warn when the sync state changes (a problem appears, changes or clears). Kinds only. */
  #note(problem: HostedErrorSignal | null): void {
    if (problem === this.#warned) return;
    if (problem !== null)
      this.#warn(
        `the account's custom terms are not synced (${problem}); fail_mode: ${this.#failMode} ${this.#failMode === 'open' ? 'goes on judging on the hosted gate with the terms in force' : 'sends nothing until a sync succeeds'}`,
      );
    else if (this.#warned !== null) this.#warn("the account's custom terms are synced again");
    this.#warned = problem;
  }

  /**
   * The first sync, before anything is judged. A string: a problem the user must fix, under
   * `fail_mode: closed` (the caller refuses to start); under open it is a warning and judging
   * goes on on the hosted gate with the terms in force.
   */
  async firstSync(): Promise<string | undefined> {
    const outcome = await this.syncOnce();
    // This start message is the warning for the state it leaves.
    this.#warned = this.#hybrid.snapshot().problem;
    if (outcome.kind === 'problem') {
      if (this.#failMode === 'closed') return syncProblem(outcome.error);
      this.#warn(
        `${syncProblem(outcome.error)} (fail_mode: open, so the hosted gate judges with the local custom terms)`,
      );
    } else if (
      outcome.kind === 'retry' &&
      (outcome.error === 'hosted.paused' || outcome.error === 'hosted.no_plan')
    ) {
      this.#warn(`${HOSTED_ADVICE[outcome.error]} (${outcome.error})`);
    } else if (outcome.kind === 'retry') {
      this.#warn(
        this.#failMode === 'open'
          ? `could not sync the account's custom terms (${outcome.error}); fail_mode: open, so the hosted gate judges with the local ones until a sync succeeds`
          : `could not sync the account's custom terms (${outcome.error}); nothing is judged until a sync succeeds (fail_mode: closed)`,
      );
    }
    return undefined;
  }

  /**
   * Re-sync for as long as this runs: every `SYNC_INTERVAL_MS`, or, while there is no usable copy,
   * after `SYNC_BACKOFF_MS` and then every `SYNC_RETRY_MS`, until `stop()`. The timer never keeps
   * the process alive.
   */
  start(): void {
    if (this.#stopped || this.#timer !== undefined) return;
    let wait: number = SYNC_INTERVAL_MS;
    const problem = this.#hybrid.snapshot().problem;
    if (this.#hybrid.syncState === 'synced') this.#misses = 0;
    else if (NEEDS_THE_USER.has(problem ?? '')) wait = SYNC_RETRY_MS;
    else {
      wait = SYNC_BACKOFF_MS[this.#misses] ?? SYNC_RETRY_MS;
      this.#misses += 1;
    }
    this.#timer = setTimeout(() => {
      this.#timer = undefined;
      void this.syncOnce()
        .then(() => this.#note(this.#hybrid.snapshot().problem))
        .finally(() => this.start());
    }, wait);
    (this.#timer as { unref?: () => void }).unref?.();
  }

  stop(): void {
    this.#stopped = true;
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    this.#timer = undefined;
  }

  toJSON(): { sync: string } {
    return { sync: this.#hybrid.syncState };
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return `[TermsSyncer ${this.#hybrid.syncState}]`;
  }
}
