// pi keeps only the last result of `session_before_compact` / `session_before_tree`. An extension
// loaded after AAM that returns anything but a cancel (`{}` for compaction, `{ label }` for /tree)
// makes pi drop AAM's summary and summarize itself: with the custom instructions as typed (pi reads
// its own copy) and a stored summary that keeps placeholders. AAM can't prevent that, so it warns
// once after the fact, when the summary pi stored (`session_compact`, `session_tree`) isn't AAM's.

import { describe, expect, it } from 'vitest';

import type { PiSummarizers } from '../src/extension.js';
import { harness, user } from './harness.js';

const KEY = 'sk-test-CANARY-0001';
const WARNING = /another extension or pi itself.*instructions were not judged/i;

const summarizers: PiSummarizers = {
  async compact(preparation) {
    const p = preparation as { firstKeptEntryId: string; tokensBefore: number };
    return {
      summary: 'Deploy with SECRET_1.',
      firstKeptEntryId: p.firstKeptEntryId,
      tokensBefore: p.tokensBefore,
    };
  },
  async generateBranchSummary() {
    return { summary: 'Branch: tried SECRET_1.' };
  },
};

const compactEvent = () => ({
  type: 'session_before_compact',
  preparation: {
    firstKeptEntryId: 'k',
    messagesToSummarize: [user(`deploy with ${KEY}`)],
    turnPrefixMessages: [],
    isSplitTurn: false,
    tokensBefore: 10,
    fileOps: {},
  },
  customInstructions: 'keep it short',
  signal: new AbortController().signal,
});
const treeEvent = () => ({
  type: 'session_before_tree',
  preparation: {
    targetId: 'x',
    oldLeafId: 'y',
    commonAncestorId: null,
    entriesToSummarize: [
      { type: 'message', id: '1', parentId: null, timestamp: 't', message: user(`try ${KEY}`) },
    ],
    userWantsSummary: true,
    customInstructions: 'keep it short',
  },
  signal: new AbortController().signal,
});

/** AAM plus, optionally, a second extension loaded after it; pi's handling of the results. */
async function pi(second?: { compact?: unknown; tree?: unknown }) {
  const h = await harness({ summarizers });
  if (second) {
    h.handlers.get('session_before_compact')!.push(() => second.compact);
    h.handlers.get('session_before_tree')!.push(() => second.tree);
  }
  /** pi 1.5.2: the last result wins; without a summary in it, pi summarizes itself. */
  const compact = async () => {
    const result = await h.emit('session_before_compact', compactEvent());
    if (result?.cancel) return result;
    const fromExtension = result?.compaction !== undefined;
    const summary = fromExtension ? result.compaction.summary : 'Deploy with SECRET_1.';
    await h.emit('session_compact', {
      type: 'session_compact',
      compactionEntry: { type: 'compaction', id: 'c', summary },
      fromExtension,
      reason: 'manual',
      willRetry: false,
    });
    return summary;
  };
  const tree = async () => {
    const result = await h.emit('session_before_tree', treeEvent());
    if (result?.cancel) return result;
    const fromExtension = result?.summary !== undefined;
    const summary = fromExtension ? result.summary.summary : 'Branch: tried SECRET_1.';
    await h.emit('session_tree', {
      type: 'session_tree',
      newLeafId: 'n',
      oldLeafId: 'y',
      summaryEntry: { type: 'branch_summary', id: 'b', summary },
      fromExtension,
    });
    return summary;
  };
  return { h, compact, tree };
}

describe("a later extension's result overrides AAM's summary", () => {
  it('AAM alone: its own summaries are stored, no warning', async () => {
    const { h, compact, tree } = await pi();
    expect(await compact()).toBe(`Deploy with ${KEY}.`);
    expect(await tree()).toBe(`Branch: tried ${KEY}.`);
    expect(h.notices).toEqual([]);
  });

  it('compaction: a second extension returning {} makes pi summarize, and AAM warns once', async () => {
    const { h, compact } = await pi({ compact: {} });
    expect(await compact()).toBe('Deploy with SECRET_1.');
    expect(h.notices).toHaveLength(1);
    expect(h.notices[0]).toMatch(WARNING);
    expect(h.notices[0]).toMatch(/compaction/);
  });

  it("compaction: another extension's own summary is not AAM's either", async () => {
    const { h, compact } = await pi({
      compact: { compaction: { summary: 'theirs', firstKeptEntryId: 'k', tokensBefore: 1 } },
    });
    expect(await compact()).toBe('theirs');
    expect(h.notices).toHaveLength(1);
    expect(h.notices[0]).toMatch(WARNING);
  });

  it('/tree: a second extension returning { label } makes pi summarize, and AAM warns once', async () => {
    const { h, tree } = await pi({ tree: { label: 'mine' } });
    expect(await tree()).toBe('Branch: tried SECRET_1.');
    expect(h.notices).toHaveLength(1);
    expect(h.notices[0]).toMatch(WARNING);
    expect(h.notices[0]).toMatch(/branch summary/);
  });

  it("/tree: another extension's own summary is not AAM's either", async () => {
    const { h, tree } = await pi({ tree: { summary: { summary: 'theirs' } } });
    expect(await tree()).toBe('theirs');
    expect(h.notices).toHaveLength(1);
    expect(h.notices[0]).toMatch(WARNING);
  });

  it("compaction: pi's own summary is pi's even when it reads the same as AAM's", async () => {
    // No secret in the transcript, so AAM's restored summary and pi's own are the same text; pi's
    // still went out with the instructions as typed (fromExtension: false).
    const h = await harness({ summarizers });
    h.handlers.get('session_before_compact')!.push(() => ({}));
    const event = { ...compactEvent(), preparation: { ...compactEvent().preparation } };
    event.preparation.messagesToSummarize = [user('deploy please')];
    expect(await h.emit('session_before_compact', event)).toEqual({});
    await h.emit('session_compact', {
      type: 'session_compact',
      compactionEntry: { type: 'compaction', id: 'c', summary: 'Deploy with SECRET_1.' },
      fromExtension: false,
      reason: 'manual',
      willRetry: false,
    });
    expect(h.notices).toHaveLength(1);
    expect(h.notices[0]).toMatch(WARNING);
  });

  it('the warning is about the one override: the next summary AAM writes is quiet', async () => {
    const { h, compact } = await pi({ compact: {} });
    await compact();
    // The second extension stops answering (returns nothing): AAM's summary is stored again.
    h.handlers.get('session_before_compact')!.pop();
    expect(await compact()).toBe(`Deploy with ${KEY}.`);
    expect(h.notices).toHaveLength(1);
  });

  it('a /tree navigation without a summary is quiet', async () => {
    const { h } = await pi();
    await h.emit('session_tree', { type: 'session_tree', newLeafId: 'n', oldLeafId: 'y' });
    expect(h.notices).toEqual([]);
  });
});
