// The values in a string of the assistant's own tool call (docs/aam-plugin.md §4.4), from the
// engine's verdict on it as a document: only values. What the model wrote is no outside text, and a
// phrase cut out of a call would change what it did. aam-core has a policy for that; the engine here
// takes a built-in one by its name, so where it cut something else too, the values are read from the
// places its signals name.
//
// RADIOACTIVE: holds originals.

import { EngineError, type CustomTerm, type Verdict } from './engine.js';
import { byteIndexer, type LocalJudgment } from './hosted.js';
import {
  BUILT_IN_CATEGORIES,
  beyondOwn,
  members,
  signalCategory,
  termCategory,
} from './members.js';
import { placeholderCategory, placeholderWords } from './session.js';

/** A value's place in a text, and its placeholder in the judgment's map. */
export interface Found {
  start: number;
  end: number;
  placeholder: string;
}

/**
 * Where in `text` the values of `j` stand, in order; undefined when its output isn't the text with
 * only those replaced.
 */
export function foundIn(
  text: string,
  j: Pick<LocalJudgment, 'output' | 'map'>,
): Found[] | undefined {
  const keys = Object.keys(j.map).sort((a, b) => b.length - a.length);
  if (keys.length === 0) return text === j.output ? [] : undefined;
  const found: Found[] = [];
  let [at, from] = [0, 0];
  for (const m of j.output.matchAll(new RegExp(`(?:${keys.join('|')})(?![0-9])`, 'g'))) {
    const original = j.map[m[0]];
    const start = at + m.index - from;
    if (text.slice(at, start) !== j.output.slice(from, m.index)) return undefined;
    // The text's own: a name glued to a word (`MY_SECRET_1`), which the engine doesn't take for one.
    if (!text.startsWith(original, start)) continue;
    at = start + original.length;
    from = m.index + m[0].length;
    found.push({ start, end: at, placeholder: m[0] });
  }
  return text.slice(at) === j.output.slice(from) ? found : undefined;
}

/**
 * `verdict` on `text` (judged as a document with `terms`) as a judgment that hides its values and
 * changes nothing else. `hides`: whether the document policy replaces values at all. `off`: the signals
 * that a person turned off, which name no value to hide. Throws an `EngineError` where there is none to go by.
 */
export function valuesOnly(
  verdict: Verdict,
  text: string,
  terms: readonly CustomTerm[],
  hides: boolean,
  off: readonly string[] = [],
): LocalJudgment {
  if (verdict.action === 'reject' || typeof verdict.outputPrompt !== 'string')
    throw new EngineError('no output for a tool call');
  const given = { output: verdict.outputPrompt, map: verdict.obfuscationMap ?? {} };
  if (!hides) return { action: 'allow', signals: [], output: text, map: {} };
  const signals = verdict.signals.filter((s) => !off.includes(s.name));
  let { output, map } = given;
  if (foundIn(text, given) === undefined)
    ({ output, map } = bySpans({ ...verdict, signals }, text, terms));
  const values = Object.keys(map).length > 0;
  const j: LocalJudgment = { action: values ? 'obfuscate' : 'allow', signals: [], output, map };
  const own = map === given.map && verdict.members !== undefined;
  const more = own ? beyondOwn(verdict.members!) : members(text, signals, map, terms);
  if (Object.keys(more).length > 0) j.members = more;
  return j;
}

/** `text` with each value replaced that a sensitive signal or the verdict's map names. */
function bySpans(
  verdict: Verdict,
  text: string,
  terms: readonly CustomTerm[],
): { output: string; map: Record<string, string> } {
  const index = byteIndexer(text);
  const spans: { start: number; end: number; category: string }[] = [];
  for (const { name, span } of verdict.signals) {
    if (!name.startsWith('sensitive.') || span === null) continue;
    const [start, end] = [index(span[0]), index(span[1])];
    if (start === null || end === null || start >= end) continue;
    const value = text.slice(start, end);
    const term = terms.find((t) => value.includes(t.value));
    const category = signalCategory(name) ?? termCategory(term?.category ?? '');
    spans.push({ start, end, category });
  }
  // What the engine replaced without a signal of its own (a repeat), and an engine without places.
  for (const [placeholder, value] of Object.entries(verdict.obfuscationMap ?? {}))
    for (let at = text.indexOf(value); at !== -1; at = text.indexOf(value, at + value.length))
      if (!spans.some((s) => s.start <= at && at + value.length <= s.end))
        spans.push({
          start: at,
          end: at + value.length,
          category: placeholderCategory(placeholder),
        });
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  // Those that overlap or touch are one, named by the built-in kind that comes first.
  const rank = (category: string) => BUILT_IN_CATEGORIES.indexOf(category) + 1 || 99;
  const merged: typeof spans = [];
  for (const s of spans) {
    const last = merged.at(-1);
    if (last === undefined || s.start > last.end) merged.push(s);
    else {
      last.end = Math.max(last.end, s.end);
      if (rank(s.category) < rank(last.category)) last.category = s.category;
    }
  }
  const taken = new Set<string>();
  placeholderWords(text, taken);
  const names = new Map<string, string>();
  const next = new Map<string, number>();
  let output = '';
  let from = 0;
  for (const { start, end, category } of merged) {
    const value = text.slice(start, end);
    let name = names.get(value);
    if (name === undefined) {
      let n = next.get(category) ?? 1;
      while (taken.has(`${category}_${n}`)) n++;
      next.set(category, n + 1);
      name = `${category}_${n}`;
      names.set(value, name);
    }
    output += text.slice(from, start) + name;
    from = end;
  }
  return {
    output: output + text.slice(from),
    map: Object.fromEntries([...names].map(([value, name]) => [name, value])),
  };
}
