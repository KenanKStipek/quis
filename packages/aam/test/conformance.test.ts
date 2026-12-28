import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import {
  Aam,
  EngineError,
  JsonArgsRestorer,
  PLACEHOLDERS_EXHAUSTED_SIGNAL,
  PlaceholdersExhausted,
  Session,
  WITHHELD_TEXT,
  StreamRestorer,
  forward,
  isWord,
  placeholderWords,
  resolveConfig,
  restoreJson,
  restoreText,
  type AamRequest,
  type Engine,
  type JudgeRequest,
  type Verdict,
} from '../src/index.js';
import { REMOVED_BEFORE_MATCHING } from '../src/invisibles.js';
import { beyondOwn } from '../src/members.js';
import { loadEngine } from '../src/node.js';
import { wordCharRanges } from '../src/scan.js';
import { sessionMaps } from '../src/session.js';
import { WORD_CHAR_UNICODE_VERSION } from '../src/word-chars.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), '../../../conformance/aam');
const load = (name: string) => JSON.parse(readFileSync(join(dir, name), 'utf8')).cases;

type Map_ = Record<string, string>;

function* splits(text: string): Generator<string[]> {
  const cps = Array.from(text);
  const n = cps.length;
  const at = (a: number, b: number) => cps.slice(a, b).join('');
  yield [text];
  for (let i = 1; i < n; i++) yield [at(0, i), at(i, n)];
  for (let i = 1; i < n; i++) for (let j = i + 1; j < n; j++) yield [at(0, i), at(i, j), at(j, n)];
}

function stream(chunks: string[], map: Map_): string {
  const r = new StreamRestorer(map);
  return chunks.map((c) => r.push(c)).join('') + r.finish();
}

describe('conformance: restore_text', () => {
  for (const c of load('restore_text.json') as {
    name: string;
    map: Map_;
    input: string;
    expected: string;
  }[]) {
    it(c.name, () => {
      expect(restoreText(c.input, c.map)).toBe(c.expected);
      for (const chunks of splits(c.input)) expect(stream(chunks, c.map)).toBe(c.expected);
      expect(stream(Array.from(c.input), c.map)).toBe(c.expected);
    });
  }
});

describe('conformance: restore_json', () => {
  for (const c of load('restore_json.json') as {
    name: string;
    map: Map_;
    input: unknown;
    expected: unknown;
  }[]) {
    it(c.name, () => expect(restoreJson(c.input, c.map)).toEqual(c.expected));
    // The same through the restorer of tool-call arguments held as JSON text (§4: never a textual
    // replace inside JSON text, where an escape such as `\n` glues a word character to a placeholder).
    it(`${c.name} (as JSON text)`, () => {
      const r = new JsonArgsRestorer(c.map);
      r.push(JSON.stringify(c.input));
      expect(JSON.parse(r.finish())).toEqual(c.expected);
    });
  }
});

describe('conformance: forward', () => {
  for (const c of load('forward.json') as {
    name: string;
    map: Map_;
    input: string;
    expected: string;
    emitted: string[];
  }[]) {
    it(c.name, () => {
      const emitted = new Set<string>();
      expect(forward(c.input, c.map, emitted)).toBe(c.expected);
      expect([...emitted].sort()).toEqual(c.emitted);
    });
  }
});

/** A session.json request text: a string, `{category, from, to}` or `{repeat, times, then}`. */
type RequestText =
  | string
  | { category: string; from: number; to: number }
  | { repeat: string; times: number; then: string };
function requestText(item: RequestText): string {
  if (typeof item === 'string') return item;
  if ('category' in item) {
    const words: string[] = [];
    for (let n = item.from; n <= item.to; n++) words.push(`${item.category}_${n}`);
    return words.join(' ');
  }
  return item.repeat.repeat(item.times) + item.then;
}

describe('conformance: session', () => {
  type Case = {
    name: string;
    begin: Record<string, number>;
    steps: {
      output_prompt: string;
      map: Map_;
      request_texts: RequestText[];
      expected: string | null;
      emitted: string[];
      expected_error: string | null;
      expected_literals_tainted: boolean;
    }[];
    expected_reverse_map: Map_;
  };
  for (const c of load('session.json') as Case[]) {
    it(c.name, () => {
      const s = new Session();
      for (const [category, n] of Object.entries(c.begin)) s.begin(category, n);
      for (const step of c.steps) {
        const emitted = new Set<string>();
        for (const text of step.request_texts) s.reserve(requestText(text));
        if (step.expected_error !== null) {
          expect(step.expected_error).toBe(PLACEHOLDERS_EXHAUSTED_SIGNAL);
          expect(() => s.absorb(step.output_prompt, step.map, emitted)).toThrow(
            PlaceholdersExhausted,
          );
        } else {
          expect(s.absorb(step.output_prompt, step.map, emitted)).toBe(step.expected);
          expect([...emitted].sort()).toEqual(step.emitted);
        }
        expect(s.literalsTainted).toBe(step.expected_literals_tainted);
      }
      expect(Object.fromEntries(sessionMaps(s).reverse)).toEqual(c.expected_reverse_map);
    });
  }
});

describe('conformance: invisible ranges', () => {
  it('the removable invisibles are gate-core’s, over every scalar value', () => {
    const ranges = (
      JSON.parse(readFileSync(join(dir, 'session.json'), 'utf8')) as {
        invisible_ranges: [number, number][];
      }
    ).invisible_ranges;
    const wrong: string[] = [];
    for (let c = 0; c <= 0x10ffff; c++) {
      if (c >= 0xd800 && c <= 0xdfff) continue;
      const want = ranges.some(([a, b]) => a <= c && c <= b);
      if (REMOVED_BEFORE_MATCHING.test(String.fromCodePoint(c)) !== want)
        wrong.push(c.toString(16));
    }
    expect(wrong.slice(0, 10)).toEqual([]);
  });
});

describe('conformance: placeholder words', () => {
  type Case = { name: string; text: string; expected: string[] };
  const cases = (
    JSON.parse(readFileSync(join(dir, 'session.json'), 'utf8')) as { word_cases: Case[] }
  ).word_cases;
  for (const c of cases) {
    it(c.name, () => {
      const words = new Set<string>();
      placeholderWords(c.text, words);
      expect([...words].sort()).toEqual(c.expected);
    });
  }
});

// requests.json (§4.5): restore only what the plugin sent, per request or per conversation, and taint.
type Judgment = {
  raw: string;
  /** `engine_error`: the engine fails on this text. */
  action: 'allow' | 'censor' | 'obfuscate' | 'reject' | 'engine_error';
  output_prompt: string;
  map: Map_;
  signals: string[];
};
type Judged = Judgment & {
  role: 'user' | 'document' | 'system' | 'system_message' | 'tool_description';
};
/** A user turn led by `<system-reminder>` blocks: `parts` are the engine's judgments of its slices. */
type ReminderTurn = { role: 'user'; raw: string; parts: Judged[] };
type Segment =
  | Judged
  | ReminderTurn
  | { role: 'history'; text: string }
  /** The assistant's tool call, as the client sends it; `judged`: the engine's judgments of its strings. */
  | { role: 'call'; id: string; input: unknown; judged: Judged[] }
  | { role: 'signed'; text: string }
  | { role: 'unknown'; text: string };
type RequestStep = {
  conversation: string | null;
  segments: Segment[];
  expected_rejection: string[] | null;
  reply: { text: string; tool_calls: unknown[]; call_ids?: string[] };
  expected_sent: unknown[];
  expected_emitted: string[];
  expected_restorable: string[];
  expected_tainted: boolean;
  expected_literals_tainted: boolean;
  expected_reply: { text: string; tool_calls: unknown[] };
};
type ToolCallMode = 'all' | 'prose_only';
type RequestCase = {
  name: string;
  scope: 'request' | 'conversation';
  taint: boolean;
  tool_calls: ToolCallMode;
  categories: Record<string, ToolCallMode>;
  judge_system: boolean;
  fail_mode: 'closed' | 'open';
  begin: Record<string, number>;
  requests: RequestStep[];
};

/** The judgments a segment needs, keyed by policy role (a judged system prompt takes the document policy). */
function judgmentsOf(seg: Segment): [string, Judgment][] {
  if ('text' in seg) return []; // history, signed and unknown text is never judged
  const parts = 'judged' in seg ? seg.judged : 'parts' in seg ? seg.parts : [seg];
  return parts.map((part) => [
    `${part.role === 'user' ? 'user' : 'document'}\u0000${part.raw}`,
    part,
  ]);
}

/** The vectors' deterministic engine: one judgment per (policy, raw text), as the case gives it. */
class VectorEngine implements Engine {
  readonly name = 'vectors';
  readonly #judgments = new Map<string, Judgment>();
  readonly #calls: boolean;
  constructor(cases: RequestStep[]) {
    this.#calls = cases.some((r) => r.segments.some((seg) => seg.role === 'call'));
    for (const r of cases)
      for (const seg of r.segments)
        for (const [key, j] of judgmentsOf(seg)) this.#judgments.set(key, j);
  }
  async judge(request: JudgeRequest): Promise<Verdict> {
    const role = request.policy === 'aam.user' ? 'user' : 'document';
    const seg = this.#judgments.get(`${role}\u0000${request.text}`);
    if (!seg && this.#calls)
      // A string of a call that isn't listed holds nothing.
      return {
        action: 'allow',
        riskScore: 0,
        signals: [],
        outputPrompt: request.text,
        obfuscationMap: null,
        policyId: request.policy,
        policyVersion: 'vectors',
      };
    if (!seg) throw new Error('no judgment in the vectors for this segment');
    if (seg.action === 'engine_error') throw new EngineError('engine trapped: RuntimeError');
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

describe('conformance: requests', () => {
  for (const c of load('requests.json') as RequestCase[]) {
    it(c.name, async () => {
      const session = new Session();
      for (const [category, n] of Object.entries(c.begin)) session.begin(category, n);
      const aam = new Aam({
        engine: new VectorEngine(c.requests),
        session,
        config: resolveConfig({
          flags: {
            restoreTaint: c.taint,
            restoreToolCalls: c.tool_calls,
            restoreCategories: c.categories,
            judgeSystem: c.judge_system,
            failMode: c.fail_mode,
          },
        }),
      });
      const records = new Map<string, Set<string>>(); // conversation scope: the browser's record
      for (const [i, r] of c.requests.entries()) {
        const where = `${c.name} #${i}`;
        const request = aam.request();
        let newest = -1;
        r.segments.forEach((s, j) => {
          if (s.role === 'user') newest = j;
        });
        // One walk of the request, as an integration's: the pre-scan (`gather`), then the pass that goes out.
        const walk = async (req: AamRequest) => {
          const out: unknown[] = [];
          let rejected: string[] | null = null;
          for (const [j, seg] of r.segments.entries()) {
            if (seg.role === 'history') out.push(req.history(seg.text));
            else if (seg.role === 'call') out.push(await req.historyCall(seg.input, seg.id));
            else if (seg.role === 'signed') {
              req.reserve(seg.text); // the model reads it: reserved, but left alone
              out.push(seg.text);
            } else if (seg.role === 'unknown')
              out.push(WITHHELD_TEXT); // the walker withholds unknown text
            else if (seg.role === 'document') out.push(await req.document(seg.raw));
            else if (seg.role === 'system_message') out.push(await req.systemMessage(seg.raw));
            else if (seg.role === 'tool_description') {
              expect(req.judgesTool(true)).toBe(true); // an MCP tool, judged under the default judge_tools
              out.push(await req.document(seg.raw));
            } else if (seg.role === 'system') out.push(await req.system(seg.raw));
            else {
              const res = await req.user(seg.raw, { newest: j === newest });
              if (res.kind === 'rejected') rejected = res.signals;
              else out.push(res.text);
            }
          }
          return { out, rejected };
        };
        await request.gather(walk);
        const walked = await walk(request);
        let sent = walked.out;
        const rejection = walked.rejected;
        expect(rejection, where).toEqual(r.expected_rejection);
        if (rejection) sent = []; // a rejected request never goes upstream
        expect(sent, where).toEqual(r.expected_sent);
        expect([...request.emitted].sort(), where).toEqual(r.expected_emitted);
        let restorable: ReadonlySet<string> = request.emitted;
        if (c.scope === 'conversation') {
          const record = records.get(r.conversation!) ?? new Set<string>();
          records.set(r.conversation!, record);
          for (const p of request.emitted) record.add(p);
          restorable = record;
        }
        expect([...restorable].sort(), where).toEqual(r.expected_restorable);
        expect(aam.tainted, where).toBe(r.expected_tainted);
        expect(aam.literalsTainted, where).toBe(r.expected_literals_tainted);
        const restore = c.scope === 'conversation' ? aam.restoreFor(restorable) : request.restore();
        expect(restore.text(r.reply.text), where).toBe(r.expected_reply.text);
        const streamed = (chunks: string[]) => {
          const s = restore.stream();
          return chunks.map((x) => s.push(x)).join('') + s.finish();
        };
        for (const chunks of splits(r.reply.text))
          expect(streamed(chunks), where).toBe(r.expected_reply.text);
        expect(streamed(Array.from(r.reply.text)), where).toBe(r.expected_reply.text);
        expect(
          r.reply.tool_calls.map((t, k) => restore.toolJson(t, r.reply.call_ids?.[k])),
          where,
        ).toEqual(r.expected_reply.tool_calls);
        // Streaming tool-call arguments: buffered, parsed and restored with the same tool-call dict.
        for (const [k, t] of r.reply.tool_calls.entries()) {
          const args = restore.toolArgs(r.reply.call_ids?.[k]);
          args.push(JSON.stringify(t));
          expect(JSON.parse(args.finish()), where).toEqual(r.expected_reply.tool_calls[k]);
        }
      }
    });
  }
});

describe('conformance: word characters (word_chars.json)', () => {
  it("the generated module is gate-core's table, at the same Unicode version", () => {
    const body = JSON.parse(readFileSync(join(dir, 'word_chars.json'), 'utf8')) as {
      unicode_version: string;
      ranges: [number, number][];
    };
    expect(WORD_CHAR_UNICODE_VERSION).toBe(body.unicode_version);
    expect(wordCharRanges()).toEqual(body.ranges);
  });

  it('isWord is exactly the engine set, over every scalar value', () => {
    const body = JSON.parse(readFileSync(join(dir, 'word_chars.json'), 'utf8')) as {
      ranges: [number, number][];
    };
    const want = new Uint8Array(0x110000);
    for (const [a, b] of body.ranges) want.fill(1, a, b + 1);
    const wrong: number[] = [];
    for (let u = 0; u <= 0x10ffff; u++) {
      if (u >= 0xd800 && u <= 0xdfff) continue;
      if (isWord(String.fromCodePoint(u)) !== (want[u] === 1)) wrong.push(u);
    }
    expect(wrong.slice(0, 10).map((u) => u.toString(16))).toEqual([]);
    expect(wrong.length).toBe(0);
  });
});

describe('conformance: overlaps (real engine)', () => {
  const cases = load('overlaps.json') as {
    name: string;
    names: boolean;
    policy: string;
    terms: { value: string; category: string }[];
    raw: string;
    action: string;
    output_prompt: string | null;
    map: Map_;
    signals: string[];
    members: Record<string, string[]>;
    restore?: {
      tool_calls: 'all' | 'prose_only';
      categories: Record<string, 'all' | 'prose_only'>;
      reply: string;
      expected_reply: string;
      tool_call: unknown;
      expected_tool_call: unknown;
    };
  }[];
  it('has cases', () => {
    expect(cases.length).toBeGreaterThanOrEqual(10);
  });
  for (const c of cases) {
    it(c.name, async () => {
      const engine = await loadEngine();
      const v = await engine.judge({
        text: c.raw,
        policy: c.policy,
        customTerms: c.terms,
        names: c.names,
      });
      expect(v.action).toBe(c.action);
      expect(v.outputPrompt).toBe(c.output_prompt);
      expect(v.obfuscationMap ?? {}).toEqual(c.map);
      expect(v.signals.map((s) => s.name).sort()).toEqual(c.signals);
      // The member categories a local judgment keeps: the engine's report, beyond each placeholder's own.
      expect(beyondOwn(v.members ?? {})).toEqual(c.members);
      if (c.restore) {
        const aam = new Aam({
          engine,
          config: resolveConfig({
            file: {
              custom_terms: c.terms,
              restore: { tool_calls: c.restore.tool_calls, categories: c.restore.categories },
            },
          }),
        });
        const request = aam.request();
        expect((await request.user(c.raw, { newest: true })).kind).toBe('text');
        const restore = request.restore();
        expect(restore.text(c.restore.reply)).toBe(c.restore.expected_reply);
        expect(restore.toolJson(c.restore.tool_call)).toEqual(c.restore.expected_tool_call);
      }
    });
  }
});

describe('conformance: attack sentences (real engine)', () => {
  type Judged = { action: string; output_prompt: string | null; map: Map_ };
  const file = JSON.parse(readFileSync(join(dir, 'attack_sentences.json'), 'utf8')) as {
    cases: { name: string; raw: string; signals: string[]; document: Judged; user: Judged }[];
  };
  it('has cases', () => expect(file.cases.length).toBeGreaterThanOrEqual(18));
  for (const c of file.cases) {
    it(c.name, async () => {
      const engine = await loadEngine();
      for (const role of ['document', 'user'] as const) {
        const v = await engine.judge({ text: c.raw, policy: `aam.${role}` });
        expect(v.action).toBe(c[role].action);
        expect(v.outputPrompt ?? null).toBe(c[role].output_prompt);
        expect(v.obfuscationMap ?? {}).toEqual(c[role].map);
        expect(v.signals.map((s) => s.name).sort()).toEqual(c.signals);
      }
      expect(await new Aam({ engine }).document(c.raw)).toBe(c.document.output_prompt);
    });
  }
});

describe('conformance: pages (real engine)', () => {
  type Judged = { action: string; output_prompt: string; signals: string[]; tainted: boolean };
  const file = JSON.parse(readFileSync(join(dir, 'pages.json'), 'utf8')) as {
    cases: {
      name: string;
      raw: string;
      map: Map_;
      document: Judged;
      page: Judged;
    }[];
  };
  it('has cases', () => expect(file.cases.length).toBeGreaterThanOrEqual(14));
  for (const c of file.cases) {
    it(c.name, async () => {
      const engine = await loadEngine();
      for (const role of ['document', 'page'] as const) {
        const page = role === 'page';
        const v = await engine.judge({ text: c.raw, policy: 'aam.document', page });
        expect(v.action).toBe(c[role].action);
        expect(v.outputPrompt).toBe(c[role].output_prompt);
        expect(v.obfuscationMap ?? {}).toEqual(c.map);
        expect(v.signals.map((s) => s.name).sort()).toEqual(c[role].signals);
        // Alone in a session, each taints it or doesn't.
        const alone = new Aam({ engine });
        expect(await alone[role](c.raw)).toBe(c[role].output_prompt);
        expect(alone.tainted).toBe(c[role].tainted);
      }
      const aam = new Aam({ engine });
      const sent = [c.document, c.page, c.document].map((j) => j.output_prompt);
      // Untracked, then in a request walked twice: neither role ever gets the other's judgment.
      expect([await aam.document(c.raw), await aam.page(c.raw), await aam.document(c.raw)]).toEqual(
        sent,
      );
      const request = aam.request();
      const walk = async (r: AamRequest) => [
        await r.document(c.raw),
        await r.page(c.raw),
        await r.document(c.raw),
      ];
      await request.gather(walk);
      expect(await walk(request)).toEqual(sent);
      expect(aam.stats().judged).toBe(2);
    });
  }
});

describe('conformance: names (real engine)', () => {
  const cases = load('names.json') as {
    name: string;
    names: boolean;
    policy: string;
    raw: string;
    action: string;
    output_prompt: string;
    map: Map_;
    reply: string;
    expected_reply: string;
  }[];
  it('has cases with names off and on', () => {
    expect(new Set(cases.map((c) => c.names))).toEqual(new Set([false, true]));
  });
  for (const c of cases) {
    it(c.name, async () => {
      const engine = await loadEngine();
      const v = await engine.judge({ text: c.raw, policy: c.policy, names: c.names });
      expect(v.action).toBe(c.action);
      expect(v.outputPrompt).toBe(c.output_prompt);
      expect(v.obfuscationMap ?? {}).toEqual(c.map);
      const aam = new Aam({ engine, config: resolveConfig({ flags: { names: c.names } }) });
      const request = aam.request();
      const sent =
        c.policy === 'aam.user'
          ? await request.user(c.raw, { newest: true })
          : { kind: 'text', text: await request.document(c.raw) };
      expect(sent).toEqual({ kind: 'text', text: c.output_prompt });
      expect(request.restore().text(c.reply)).toBe(c.expected_reply);
    });
  }
});
