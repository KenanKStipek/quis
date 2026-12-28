// Compaction and /tree summaries with no summarizers injected: AAM loads pi's own from the running
// pi (here a fake install laid out like pi's, the package name unresolvable as in pi 1.5.2's CLI),
// passes what pi's own summary path passes, and says why a summary failed. A failure cancels:
// pi never summarizes itself, because its summary would keep placeholders (numbering.test.ts).

import { describe, expect, it } from 'vitest';

import { failureReason, summarySettings, type PiSummarizers } from '../src/extension.js';
import { fakePiInstall } from './fake-pi.js';
import { NO_PI, harness, user } from './harness.js';

const KEY = 'sk-test-CANARY-0001';
const PI_DEFAULT_RETRY = {
  enabled: true,
  maxRetries: 3,
  baseDelayMs: 2000,
  maxAgentDelayMs: 60000,
};

const compactEvent = (messages: unknown[]) => ({
  type: 'session_before_compact',
  preparation: {
    firstKeptEntryId: 'k',
    messagesToSummarize: messages,
    turnPrefixMessages: [],
    isSplitTurn: false,
    tokensBefore: 10,
    previousSummary: undefined as string | undefined,
    fileOps: {},
    settings: { reserveTokens: 1000 },
  },
  customInstructions: 'focus on deploys',
  signal: new AbortController().signal,
});

const treeEvent = (entries: unknown[]) => ({
  type: 'session_before_tree',
  preparation: {
    targetId: 'x',
    oldLeafId: 'y',
    commonAncestorId: null,
    entriesToSummarize: entries,
    userWantsSummary: true,
    customInstructions: 'short',
    replaceInstructions: false,
  },
  signal: new AbortController().signal,
});
const entry = (id: string, m: unknown) => ({
  type: 'message',
  id,
  parentId: null,
  timestamp: 't',
  message: m,
});

/** The fake pi found the way pi 1.5.2 runs: through process.argv[1], the specifier unresolvable. */
const runningFrom = (bin: string) => ({ ...NO_PI, entry: bin });

describe("pi's summarizers from the running pi", () => {
  it('compaction: loads them from a fake pi install, sends judged text, stores the restored summary', async () => {
    const pi = await fakePiInstall();
    const h = await harness({ piLocator: runningFrom(pi.bin) });
    const original = user(`deploy with ${KEY}`);
    const result = await h.emit('session_before_compact', compactEvent([original]));

    expect(result).toEqual({
      compaction: {
        summary: `Summary: the user deployed with ${KEY}.`,
        firstKeptEntryId: 'k',
        tokensBefore: 10,
        details: { readFiles: [], modifiedFiles: [] },
      },
    });
    const [args] = pi.calls().compact;
    expect(JSON.stringify(args[0])).not.toContain(KEY);
    expect((args[0] as any).messagesToSummarize[0].content).toBe('deploy with SECRET_1');
    expect(args[1]).toBe(h.ctx.model);
    expect(args[2]).toBeUndefined(); // auth: the registry resolves it at request time
    expect(args[4]).toBe('focus on deploys');
    expect(args[6]).toBe('off');
    expect(args[9]).toEqual(PI_DEFAULT_RETRY); // no getSettings (an older pi): pi's defaults
    expect(typeof (args[10] as any).onRetryScheduled).toBe('function');
    expect(original.content).toBe(`deploy with ${KEY}`);
  });

  it("compaction: passes pi's retry settings, and the provider retries and timeout through the registry", async () => {
    const pi = await fakePiInstall();
    const h = await harness({
      piLocator: runningFrom(pi.bin),
      settings: {
        retry: {
          enabled: true,
          maxRetries: 6,
          baseDelayMs: 500,
          provider: { maxRetries: 2, maxRetryDelayMs: 9000 },
        },
        httpIdleTimeoutMs: 45000,
      },
    });
    const streamed: any[] = [];
    h.ctx.modelRegistry.streamSimple = (...a: any[]) => (
      streamed.push(a),
      { result: async () => ({}) }
    );
    await h.emit('session_before_compact', compactEvent([user('hi')]));
    const [args] = pi.calls().compact;
    expect(args[9]).toEqual({
      enabled: true,
      maxRetries: 6,
      baseDelayMs: 500,
      maxAgentDelayMs: 60000,
    });
    (args[7] as (m: unknown, c: unknown, o: unknown) => unknown)('m', 'c', {
      signal: 's',
      maxRetries: 1,
    });
    expect(streamed).toEqual([
      ['m', 'c', { timeoutMs: 45000, maxRetries: 1, maxRetryDelayMs: 9000, signal: 's' }],
    ]);
  });

  it('/tree: loads them too and passes the thinking level, the token reserve and the retry settings', async () => {
    const pi = await fakePiInstall();
    const h = await harness({
      piLocator: runningFrom(pi.bin),
      settings: { branchSummary: { reserveTokens: 4096 }, retry: { enabled: false } },
    });
    h.ctx.thinkingLevel = 'high';
    const result = await h.emit('session_before_tree', treeEvent([entry('1', user(`try ${KEY}`))]));

    expect(result.summary.summary).toBe(`Branch: tried ${KEY}.`);
    const [call] = pi.calls().branch;
    expect(JSON.stringify(call.entries)).not.toContain(KEY);
    expect(call.options).toMatchObject({
      model: h.ctx.model,
      customInstructions: 'short',
      replaceInstructions: false,
      thinkingLevel: 'high',
      reserveTokens: 4096,
      retry: { ...PI_DEFAULT_RETRY, enabled: false },
    });
    expect(typeof call.options.streamFn).toBe('function');
  });

  it('a pi that updated (current-version names another release) still gives them', async () => {
    const pi = await fakePiInstall({ version: '1.6.0', compactSummary: 'from 1.6.0' });
    // The entry point is not pi (an SDK host, say): the managed install's current release.
    const h = await harness({
      piLocator: { ...NO_PI, entry: undefined, env: { PI_MANAGED_INSTALL_ROOT: pi.root } },
    });
    const result = await h.emit('session_before_compact', compactEvent([user('hi')]));
    expect(result.compaction.summary).toBe('from 1.6.0');
  });
});

describe('a failed summary cancels and says why', () => {
  it("compaction: pi's summarizer could not be loaded, and pi is not left to summarize", async () => {
    const h = await harness(); // NO_PI: nothing to load
    const event = compactEvent([user(`deploy with ${KEY}`)]);
    const result = await h.emit('session_before_compact', event);
    expect(result).toEqual({ cancel: true });
    expect(h.notices).toEqual([
      "Archangel Michael: the compaction summary failed (pi's summarizer could not be loaded), so compaction was cancelled.",
    ]);
    // Should pi summarize anyway, it reads the judged copy.
    expect(JSON.stringify(event.preparation)).not.toContain(KEY);
  });

  it('a failed load is tried again on the next summary, and a good one is kept', async () => {
    let imports = 0;
    const pi = {
      compact: async (p: any) => ({
        summary: 'ok',
        firstKeptEntryId: p.firstKeptEntryId,
        tokensBefore: p.tokensBefore,
      }),
      generateBranchSummary: async () => ({ summary: 'ok' }),
    };
    const h = await harness({
      piLocator: {
        ...NO_PI,
        importSpecifier: async () => {
          if (imports++ === 0) throw new Error('transient');
          return pi; // an alias that answers from the second try on
        },
      },
    });
    expect(await h.emit('session_before_compact', compactEvent([user('hi')]))).toEqual({
      cancel: true,
    });
    expect(
      (await h.emit('session_before_compact', compactEvent([user('hi')]))).compaction.summary,
    ).toBe('ok');
    expect(
      (await h.emit('session_before_compact', compactEvent([user('hi')]))).compaction.summary,
    ).toBe('ok');
    expect(imports).toBe(2); // loaded once it worked
  });

  it("/tree: pi's summarizer could not be loaded", async () => {
    const h = await harness();
    const result = await h.emit('session_before_tree', treeEvent([entry('1', user('hi'))]));
    expect(result).toEqual({ cancel: true });
    expect(h.notices).toEqual([
      "Archangel Michael: the branch summary failed (pi's summarizer could not be loaded), so navigation was cancelled.",
    ]);
  });

  const failing = (compactError: unknown, branchError: string): PiSummarizers => ({
    compact: async () => {
      throw compactError;
    },
    generateBranchSummary: async () => ({ error: branchError }),
  });

  it("compaction: the provider's error, first line only, never the request", async () => {
    const h = await harness({
      summarizers: failing(
        new Error(
          'Summarization failed: 529 overloaded_error\n<conversation>[User]: deploy with SECRET_1',
        ),
        '',
      ),
    });
    expect(await h.emit('session_before_compact', compactEvent([user('hi')]))).toEqual({
      cancel: true,
    });
    expect(h.notices).toEqual([
      'Archangel Michael: the compaction summary failed (Summarization failed: 529 overloaded_error), so compaction was cancelled.',
    ]);
  });

  it("/tree: pi's error result is the reason", async () => {
    const h = await harness({
      summarizers: failing(new Error('x'), 'Branch summarization failed: rate limited'),
    });
    expect(await h.emit('session_before_tree', treeEvent([entry('1', user('hi'))]))).toEqual({
      cancel: true,
    });
    expect(h.notices).toEqual([
      'Archangel Michael: the branch summary failed (Branch summarization failed: rate limited), so navigation was cancelled.',
    ]);
  });

  it('says nothing when the user aborted', async () => {
    const controller = new AbortController();
    const h = await harness({
      summarizers: {
        compact: async () => {
          controller.abort();
          throw new Error('aborted');
        },
        generateBranchSummary: async () => ({ aborted: true }),
      },
    });
    const event = { ...compactEvent([user('hi')]), signal: controller.signal };
    expect(await h.emit('session_before_compact', event)).toEqual({ cancel: true });
    expect(h.notices).toEqual([]);
  });
});

describe('helpers', () => {
  it('failureReason: one short line, no control characters', () => {
    expect(failureReason(new Error(`a\tb\u0007c\nsecond line`))).toBe('a b c');
    expect(failureReason(new Error('x'.repeat(300)))).toHaveLength(120);
    expect(failureReason(undefined)).toBe('unknown error');
    expect(failureReason(new Error('   '))).toBe('unknown error');
  });

  it("summarySettings: pi's defaults, and pi's settings where they are valid", () => {
    expect(summarySettings(undefined)).toEqual({
      retry: PI_DEFAULT_RETRY,
      request: { timeoutMs: 300000, maxRetryDelayMs: 60000 },
      branchReserveTokens: 16384,
    });
    expect(
      summarySettings({
        retry: { maxRetries: -1, baseDelayMs: 'x', provider: { timeoutMs: 1000 } },
        httpIdleTimeoutMs: 'disabled',
      }),
    ).toEqual({
      retry: PI_DEFAULT_RETRY,
      request: { timeoutMs: 1000, maxRetryDelayMs: 60000 },
      branchReserveTokens: 16384,
    });
    expect(summarySettings({ httpIdleTimeoutMs: 'disabled' }).request.timeoutMs).toBe(2147483647);
    expect(summarySettings({ httpIdleTimeoutMs: '30000' }).request.timeoutMs).toBe(30000);
  });
});
