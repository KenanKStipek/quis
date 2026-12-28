// The content script's `Engine`: forwards `judge` to the background engine host over the
// extension's in-memory messaging. Any failure — including an invalidated extension context after
// an update or reload, or a timeout — is an engine error, which the pipeline turns into a
// fail-closed block (`EngineUnavailable` where no engine answered, the only kind that `failMode:
// 'open'` would pass). Failures are counted by kind (no text): the notice, the popup and the e2e
// output name the kind, so a hold-back can be told apart from the next one.

import {
  EngineError,
  EngineUnavailable,
  type Engine,
  type JudgeRequest,
  type Verdict,
} from '@archangelmichael/aam';

import { ext } from '../shared/api.js';
import type {
  BackgroundRequest,
  BackgroundResponse,
  EngineDiagnostics,
  EngineFailure,
} from '../shared/messages.js';

export type Send = (message: BackgroundRequest) => Promise<BackgroundResponse | undefined>;

const defaultSend: Send = (message) =>
  ext().runtime.sendMessage<BackgroundRequest, BackgroundResponse | undefined>(message);

/**
 * Whether this content script still belongs to a live extension. After an update or reload the old
 * content script stays in the page with the API object still present but `runtime.id` gone.
 */
export function extensionAlive(): boolean {
  const g = globalThis as { browser?: typeof chrome; chrome?: typeof chrome };
  const api = g.browser ?? g.chrome;
  if (!api) return true; // not running as an extension script (tests)
  try {
    return api.runtime?.id !== undefined;
  } catch {
    return false;
  }
}

export function engineFailureMessage(kind: EngineFailure): string {
  switch (kind) {
    case 'orphaned':
      return 'Archangel Michael was updated or reloaded. Reload this page to stay protected; the prompt was held back.';
    case 'timeout':
      return 'The judging engine did not answer in time (timeout), so the prompt is held back (fail closed).';
    case 'transport':
      return 'The judging engine could not be reached (transport), so the prompt is held back (fail closed).';
    case 'host':
      return 'The judging engine reported an error (host), so the prompt is held back (fail closed).';
    case 'invalid':
      return 'The judging engine gave an unusable answer (invalid), so the prompt is held back (fail closed).';
  }
}

/** No engine answered: nothing a text can cause. */
class Away extends EngineUnavailable {
  constructor(readonly kind: 'orphaned' | 'timeout' | 'transport') {
    super(kind === 'timeout' ? 'engine timed out' : 'engine unavailable');
  }
}

/** The engine failed on the text, or something unforeseen did. */
class Failure extends EngineError {
  constructor(readonly kind: EngineFailure) {
    super('engine unavailable');
  }
}

const orphanedError = (e: unknown) => e instanceof Error && /context invalidated/i.test(e.message);

function looksLikeVerdict(v: unknown): v is Verdict {
  const x = v as Partial<Verdict> | null;
  return (
    typeof x === 'object' &&
    x !== null &&
    typeof x.action === 'string' &&
    Array.isArray(x.signals) &&
    (x.outputPrompt === null || typeof x.outputPrompt === 'string') &&
    typeof x.policyId === 'string' &&
    typeof x.policyVersion === 'string'
  );
}

export class BackgroundEngine implements Engine {
  readonly name = 'gate-core/wasm (background)';
  lastFailure: EngineFailure | undefined;
  readonly #failures: Record<EngineFailure, number> = {
    timeout: 0,
    transport: 0,
    host: 0,
    invalid: 0,
    orphaned: 0,
  };
  #compileMs: number | null = null;
  #lastJudgeMs: number | null = null;
  #lastHostMs: number | null = null;

  constructor(
    private readonly send: Send = defaultSend,
    private readonly timeoutMs = 10_000,
    private readonly retryDelayMs = 150,
    private readonly alive: () => boolean = extensionAlive,
  ) {}

  /**
   * The background may be (re)starting — a service worker is killed when idle and woken by the
   * next message, and just after install the listener may not be registered yet — so a transport
   * failure ("Receiving end does not exist") is retried briefly before it counts as an error.
   * A host-reported error is final; so is an orphaned content script.
   */
  private async deliver(message: BackgroundRequest): Promise<BackgroundResponse | undefined> {
    let last: unknown;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt > 0) await new Promise((r) => setTimeout(r, this.retryDelayMs * attempt));
      if (!this.alive()) throw new Away('orphaned');
      try {
        return await this.send(message);
      } catch (e) {
        if (orphanedError(e)) throw new Away('orphaned');
        last = e;
      }
    }
    void last;
    throw new Away('transport');
  }

  /** Wake the background and compile the engine ahead of the first prompt. Never throws. */
  async warm(): Promise<void> {
    try {
      const r = await this.deliver({ kind: 'aam.warm' });
      if (r && r.ok && 'warm' in r) this.#compileMs = r.compileMs;
    } catch {
      // the first judge will retry and report
    }
  }

  async judge(request: JudgeRequest): Promise<Verdict> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const started = performance.now();
    try {
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Away('timeout')), this.timeoutMs);
      });
      const response = await Promise.race([this.deliver({ kind: 'aam.judge', request }), timeout]);
      if (!response) throw new Away('transport');
      if (!response.ok) throw new Failure(response.error === 'bad request' ? 'invalid' : 'host');
      if (!('verdict' in response) || !looksLikeVerdict(response.verdict))
        throw new Failure('invalid');
      this.#lastHostMs = response.ms ?? null;
      this.#lastJudgeMs = performance.now() - started;
      this.lastFailure = undefined;
      return response.verdict;
    } catch (e) {
      // Error text can carry the prompt; only the kind leaves this method.
      const failure = e instanceof Away || e instanceof Failure ? e : new Failure('transport');
      this.lastFailure = failure.kind;
      this.#failures[failure.kind] += 1;
      throw failure;
    } finally {
      clearTimeout(timer);
    }
  }

  diagnostics(): EngineDiagnostics {
    return {
      failures: { ...this.#failures },
      compileMs: this.#compileMs,
      lastJudgeMs: this.#lastJudgeMs,
      lastHostMs: this.#lastHostMs,
      lastFailure: this.lastFailure ?? null,
    };
  }
}
