// Conformance (docs/aam-plugin.md §4.5): the conversation-scope vectors of requests.json — case (d),
// `conversation_record` — driven through the browser's own record, `createConversationRecords`, so the
// vector checks what the extension restores, not a union built by the test.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Aam, type Engine, type JudgeRequest, type Verdict } from '@archangelmichael/aam';
import { describe, expect, it } from 'vitest';

import { createConversationRecords } from '../src/content/conversation.js';

type Judged = {
  role: 'user' | 'document' | 'system';
  raw: string;
  action: Verdict['action'];
  output_prompt: string;
  map: Record<string, string>;
  signals: string[];
};
type Segment = Judged | { role: 'history'; text: string };
type Step = {
  conversation: string | null;
  segments: Segment[];
  reply: { text: string };
  expected_sent: string[];
  expected_emitted: string[];
  expected_restorable: string[];
  expected_reply: { text: string };
};
type Case = { name: string; scope: 'request' | 'conversation'; requests: Step[] };

const dir = join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam');
const cases = (JSON.parse(readFileSync(join(dir, 'requests.json'), 'utf8')).cases as Case[]).filter(
  (c) => c.scope === 'conversation',
);

/** The vectors' deterministic engine: one judgment per (policy, raw text), as the case gives it. */
class VectorEngine implements Engine {
  readonly name = 'vectors';
  readonly #judgments = new Map<string, Judged>();
  constructor(steps: Step[]) {
    for (const step of steps)
      for (const seg of step.segments)
        if (seg.role !== 'history')
          this.#judgments.set(`${seg.role === 'user' ? 'user' : 'document'}\u0000${seg.raw}`, seg);
  }
  async judge(request: JudgeRequest): Promise<Verdict> {
    const seg = this.#judgments.get(
      `${request.policy === 'aam.user' ? 'user' : 'document'}\u0000${request.text}`,
    );
    if (!seg) throw new Error('no judgment in the vectors for this segment');
    const mapped = Object.keys(seg.map).length > 0;
    return {
      action: seg.action,
      riskScore: 0,
      signals: seg.signals.map((name) => ({
        category: name.split('.')[0],
        name,
        span: null,
        score: 0.5,
      })),
      outputPrompt: seg.action === 'reject' ? null : seg.output_prompt,
      obfuscationMap: mapped ? seg.map : null,
      policyId: request.policy,
      policyVersion: 'vectors',
    };
  }
}

describe('conformance: requests.json conversation scope through the browser record', () => {
  it('has the conversation-record case', () => {
    expect(cases.map((c) => c.name)).toContain('conversation_record');
  });

  for (const c of cases) {
    it(c.name, async () => {
      const aam = new Aam({ engine: new VectorEngine(c.requests) });
      // The page: each vector request is sent from its conversation's own URL, as the site shows it.
      let conversation = '';
      const shown = new Map<string, string>(); // conversation id → newest user message on screen
      const records = createConversationRecords(aam, {
        conversationId: () => conversation,
        href: () => `https://chatgpt.com/c/${conversation}`,
        newestUserText: () => shown.get(conversation),
      });
      const everyPlaceholder = new Set(c.requests.flatMap((r) => r.expected_emitted));
      for (const [i, r] of c.requests.entries()) {
        const where = `${c.name} #${i}`;
        conversation = r.conversation!;
        const request = aam.request();
        const sent: string[] = [];
        for (const seg of r.segments) {
          expect(seg.role, where).toBe('user'); // the browser judges what the user typed into the composer
          const out = await request.user((seg as Judged).raw, { newest: true });
          expect(out.kind, where).toBe('text');
          if (out.kind === 'text') sent.push(out.text);
        }
        expect(sent, where).toEqual(r.expected_sent);
        expect([...request.emitted].sort(), where).toEqual(r.expected_emitted);
        records.add(request.emitted, sent.join(''));
        shown.set(conversation, sent.join(''));

        const restore = records.current();
        for (const placeholder of everyPlaceholder) {
          expect(restore.has(placeholder), `${where} ${placeholder}`).toBe(
            r.expected_restorable.includes(placeholder),
          );
        }
        expect(restore.text(r.reply.text), where).toBe(r.expected_reply.text);
        const stream = restore.stream();
        expect(
          Array.from(r.reply.text)
            .map((ch) => stream.push(ch))
            .join('') + stream.finish(),
          where,
        ).toBe(r.expected_reply.text);
      }
    });
  }
});
