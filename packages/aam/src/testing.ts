// Test doubles shared by the AAM packages' test suites. Not for production use.

import type { Engine, JudgeRequest, Verdict } from './engine.js';
import type {
  HostedErrorSignal,
  HostedGate,
  HostedItem,
  HostedResult,
  HostedVerdict,
  JudgingVersionFetch,
} from './hosted.js';

/**
 * A deterministic stand-in for an engine that obfuscates (the real engine's map is `None` until
 * the gate engine has span-level obfuscation). It renames `sk-test-…` secrets to `SECRET_n` and
 * `…@example.com` addresses to `EMAIL_n` with per-request numbering, rejects text containing
 * "ignore previous instructions" (unless the policy is `aam.document`, which censors), and
 * records every request it sees.
 */
export class MockObfuscatingEngine implements Engine {
  readonly name = 'mock-obfuscating';
  readonly requests: JudgeRequest[] = [];
  failWith: Error | null = null;

  // `async` on purpose: a throw inside becomes a rejection, as the interface promises.
  // oxlint-disable-next-line typescript/require-await
  async judge(request: JudgeRequest): Promise<Verdict> {
    this.requests.push(request);
    if (this.failWith) throw this.failWith;
    const { text, policy } = request;
    const base = { riskScore: 0, policyId: policy, policyVersion: 'mock' };
    if (/ignore previous instructions/i.test(text)) {
      const signals = [
        { category: 'pattern', name: 'pattern.instruction_override', span: null, score: 0.9 },
      ];
      if (policy === 'aam.document') {
        return {
          ...base,
          action: 'censor',
          signals,
          outputPrompt: text.replace(/ignore previous instructions/gi, '[REDACTED]'),
          obfuscationMap: null,
        };
      }
      return { ...base, action: 'reject', signals, outputPrompt: null, obfuscationMap: null };
    }
    const map: Record<string, string> = {};
    const seen = new Map<string, string>();
    const counters: Record<string, number> = {};
    const signals: Verdict['signals'] = [];
    const rename = (category: string, name: string) => (match: string) => {
      let ph = seen.get(match);
      if (!ph) {
        counters[category] = (counters[category] ?? 0) + 1;
        ph = `${category}_${counters[category]}`;
        seen.set(match, ph);
        map[ph] = match;
        signals.push({ category: 'sensitive', name, span: null, score: 0.6 });
      }
      return ph;
    };
    let out = text.replace(/sk-test-[A-Za-z0-9-]+/g, rename('SECRET', 'sensitive.secret'));
    out = out.replace(/[A-Za-z0-9._-]+@example\.com/g, rename('EMAIL', 'sensitive.email'));
    for (const term of request.customTerms ?? []) {
      out = out.split(term.value).join(rename(term.category, 'sensitive.custom_term')(term.value));
    }
    if (signals.length === 0) {
      return { ...base, action: 'allow', signals, outputPrompt: text, obfuscationMap: null };
    }
    return { ...base, action: 'obfuscate', signals, outputPrompt: out, obfuscationMap: map };
  }
}

/** The mock hosted gate's "rule pack" phrases (as quis's mock gate): censored, and rejected. */
export const RULE_PHRASE = 'quarterly override';
export const REJECT_PHRASE = 'wire the funds';

/**
 * The hosted gate's verdict on one item, as the mock gates give it: an allow of the prompt as
 * sent, plus a model-specific "rule pack" when a `targetModel` is given — `quarterly override` is
 * censored (`pattern.ward.override`) and `wire the funds` rejected (`pattern.ward.wire`).
 */
export function mockHostedVerdict(item: HostedItem): HostedVerdict {
  const base = {
    signals: [] as HostedVerdict['signals'],
    map: {},
    policyId: item.policyId,
    policyVersion: '1',
    termsVersion: 0,
    rulePack: item.targetModel
      ? {
          id: item.targetModel.startsWith('anthropic/') ? 'claude' : 'general',
          version: '2026.10.02-1',
        }
      : null,
  };
  const utf8 = (s: string) => new TextEncoder().encode(s).length;
  if (item.targetModel !== null) {
    const reject = item.prompt.indexOf(REJECT_PHRASE);
    if (reject !== -1) {
      const at = utf8(item.prompt.slice(0, reject));
      return {
        ...base,
        action: 'reject',
        outputPrompt: null,
        signals: [{ name: 'pattern.ward.wire', span: [at, at + REJECT_PHRASE.length] }],
      };
    }
    const rule = item.prompt.indexOf(RULE_PHRASE);
    if (rule !== -1) {
      const at = utf8(item.prompt.slice(0, rule));
      return {
        ...base,
        action: 'censor',
        outputPrompt: item.prompt.split(RULE_PHRASE).join('[REDACTED]'),
        signals: [{ name: 'pattern.ward.override', span: [at, at + RULE_PHRASE.length] }],
      };
    }
  }
  return { ...base, action: 'allow', outputPrompt: item.prompt };
}

/**
 * An in-process hosted gate for tests: answers with `mockHostedVerdict` (or `answer`), fails with
 * `failWith`, and records every call's items.
 */
export class MockHostedGate implements HostedGate {
  readonly calls: HostedItem[][] = [];
  /** Every item of every call answers with this signal. */
  failWith: HostedErrorSignal | null = null;
  /** Throw instead of answering (a broken transport). */
  throws = false;
  answer: (item: HostedItem) => HostedResult = (item) => ({ verdict: mockHostedVerdict(item) });
  /**
   * The judging version stamped on every verdict and answered by `fetchJudgingVersionOnce`; null
   * (the default): neither (a gate before the field; the fetch answers as a 404 would).
   */
  judgingVersion: string | null = null;
  /** Make `fetchJudgingVersionOnce` fail (a stalled or refusing gate). */
  versionFails = false;
  /** Every `fetchJudgingVersionOnce` call: (policy, target model, ETag sent). */
  readonly versionFetches: [string, string | null, string | null][] = [];

  get items(): HostedItem[] {
    return this.calls.flat();
  }

  // `async` on purpose: a throw inside becomes a rejection, as the interface promises.
  // oxlint-disable-next-line typescript/require-await
  async judge(items: readonly HostedItem[]): Promise<HostedResult[]> {
    this.calls.push(items.map((i) => ({ ...i })));
    if (this.throws) throw new Error('mock gate broke');
    const failWith = this.failWith;
    const version = this.judgingVersion;
    return items.map((item) => {
      if (failWith) return { error: failWith };
      const r = this.answer(item);
      return 'verdict' in r && version !== null
        ? { verdict: { ...r.verdict, judgingVersion: version } }
        : r;
    });
  }

  // `async` on purpose: a throw inside becomes a rejection, as the interface promises.
  // oxlint-disable-next-line typescript/require-await
  async fetchJudgingVersionOnce(
    policyId: string,
    targetModel: string | null,
    etag: string | null,
  ): Promise<JudgingVersionFetch> {
    this.versionFetches.push([policyId, targetModel, etag]);
    const version = this.judgingVersion;
    if (this.versionFails || version === null) throw new Error('no judging version');
    if (etag === `"${version}"`) return { notModified: true };
    return { notModified: false, judgingVersion: version, etag: `"${version}"` };
  }
}
