// The engine host. Content scripts cannot compile WebAssembly on pages whose CSP forbids it (a
// strict site CSP blocks `WebAssembly.compile` in a content script — checked in Chrome 154), so
// the gate-core wasm runs here, under the extension's own CSP (`wasm-unsafe-eval`), still on this
// machine. The background is stateless: it judges and answers; sessions and maps live in the tab.
//
// RADIOACTIVE: this file never logs, never stores (no storage permission is even requested), and
// keeps nothing between messages except the compiled engine. A killed service worker loses only
// the compiled engine, which is rebuilt on the next message.

import { WasmEngine, type CustomTerm, type Engine, type JudgeRequest } from '@archangelmichael/aam';

import { ext } from './shared/api.js';
import { isGroupName, SHORT } from './shared/groups.js';
import type { BackgroundResponse } from './shared/messages.js';

let enginePromise: Promise<Engine> | undefined;
let compileMs = 0;

async function loadEngine(): Promise<Engine> {
  const started = performance.now();
  const response = await fetch(ext().runtime.getURL('aam_engine.wasm'));
  const real = await WasmEngine.create(await response.arrayBuffer());
  compileMs = performance.now() - started;
  return real;
}

function engine(): Promise<Engine> {
  enginePromise ??= loadEngine().catch((e) => {
    enginePromise = undefined; // retry on the next message
    throw e;
  });
  return enginePromise;
}

const POLICIES = new Set(['aam.user', 'aam.document']);

function validRequest(request: unknown): request is JudgeRequest {
  if (typeof request !== 'object' || request === null) return false;
  const r = request as Record<string, unknown>;
  if (typeof r.text !== 'string' || typeof r.policy !== 'string' || !POLICIES.has(r.policy))
    return false;
  // `names` (personal names, the experimental opt-in): a boolean when present, off when absent. The
  // extension has no setting for it yet, so its tabs never send `true`.
  if (r.names !== undefined && typeof r.names !== 'boolean') return false;
  if (r.customTerms === undefined) return true;
  return (
    Array.isArray(r.customTerms) &&
    r.customTerms.every(
      (t: CustomTerm) => typeof t?.value === 'string' && typeof t?.category === 'string',
    )
  );
}

export async function handle(message: unknown): Promise<BackgroundResponse | undefined> {
  const m = message as { kind?: string; request?: unknown } | null;
  if (m?.kind === 'aam.warm') {
    try {
      await engine();
      return { ok: true, warm: true, compileMs };
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.name : 'error' };
    }
  }
  if (m?.kind !== 'aam.judge') return undefined;
  if (!validRequest(m.request)) return { ok: false, error: 'bad request' };
  try {
    const e = await engine();
    const started = performance.now();
    const verdict = await e.judge(m.request);
    return { ok: true, verdict, ms: performance.now() - started };
  } catch (e) {
    // Error text can echo input; send the class name only.
    return { ok: false, error: e instanceof Error ? e.name : 'error' };
  }
}

const BADGE_RED = '#ff5d73'; // ruby: not protected, sends are held back
const BADGE_AMBER = '#f2b544'; // topaz: restore may not work on this page

/**
 * The toolbar badge for one tab, from its self-test's failing groups (group names only, checked).
 * `action.setBadgeText`, `setBadgeBackgroundColor` and `setTitle` act on our own toolbar button
 * and need no permission; the tab id comes from the sender. Both browsers clear a tab's badge
 * when it loads a new page, and the content script reports again if that page fails too.
 */
export function badge(message: unknown, tabId: number): boolean {
  const m = message as { failing?: unknown; blocking?: unknown };
  if (!Array.isArray(m.failing) || !m.failing.every(isGroupName)) return false;
  if (typeof m.blocking !== 'boolean') return false;
  const failing = m.failing;
  const action = ext().action;
  const named = failing.map((g) => SHORT[g]).join(', ');
  const title = !failing.length
    ? 'Archangel Michael'
    : m.blocking
      ? `Archangel Michael: this page is not protected. Self-test failed: ${named}`
      : `Archangel Michael: placeholders may not be restored on this page. Self-test failed: ${named}`;
  void action.setBadgeText({ tabId, text: failing.length ? '!' : '' }).catch(() => undefined);
  if (failing.length)
    void action
      .setBadgeBackgroundColor({ tabId, color: m.blocking ? BADGE_RED : BADGE_AMBER })
      .catch(() => undefined);
  void action.setTitle({ tabId, title }).catch(() => undefined);
  return true;
}

if (
  typeof chrome !== 'undefined' ||
  typeof (globalThis as { browser?: unknown }).browser !== 'undefined'
) {
  ext().runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== ext().runtime.id) return false; // our own extension's scripts only
    const kind = (message as { kind?: string } | null)?.kind;
    if (kind === 'aam.selftest') {
      // From a content script in a tab: the badge of that tab only.
      if (typeof sender.tab?.id === 'number' && badge(message, sender.tab.id))
        sendResponse({ ok: true });
      return false;
    }
    if (kind !== 'aam.judge' && kind !== 'aam.warm') return false;
    void handle(message).then(sendResponse);
    return true; // async response
  });
  // Compile as soon as the worker starts (install, browser start, wake-up), not on the first prompt:
  // a cold fetch + compile of the 1.2 MB engine under load was the likely e2e timeout.
  void engine().catch(() => undefined);
}
