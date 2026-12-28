// The diagnostics blob the popup copies (docs/aam-plugin.md §8.2): the extension's and the
// adapter's versions, the browser and its version, and the tab's self-test. Counts, booleans, our
// own selectors and enums only — no page text, no prompt, no placeholder or map, no conversation
// id, no verdict counts, and no count or timing that describes the prompts (rewrites, user
// messages, judgment times). Built by picking fields from the tab's status, never by copying it, so
// a field added to the status later does not end up here by accident (test/privacy.test.ts walks
// every string in the blob).

import type { SelfTestReport } from '../content/selftest.js';
import type { EngineDiagnostics, TabStatus } from '../shared/messages.js';

export const DIAGNOSTICS_SCHEMA = 'archangel-michael.browser-diagnostics/1';

export interface BrowserInfo {
  name: string;
  version: string;
  /** `runtime.getPlatformInfo().os` (mac, win, linux, …), when the browser offers it. */
  os: string | null;
}

/** The engine's health in the diagnostics: failures by kind and the compile time, no judgment timings. */
export interface DiagnosticsEngine {
  failures: EngineDiagnostics['failures'];
  compileMs: number | null;
  lastFailure: EngineDiagnostics['lastFailure'];
}

export interface Diagnostics {
  schema: typeof DIAGNOSTICS_SCHEMA;
  extension: { version: string };
  browser: BrowserInfo;
  /** Whether the active tab is a supported site whose content script answered. */
  tab: 'supported' | 'none';
  adapter: { id: string; version: string; verified: TabStatus['verified'] } | null;
  protection: TabStatus['protection'] | null;
  selfTest: SelfTestReport | null;
  engine: DiagnosticsEngine | null;
}

export interface DiagnosticsEnv {
  extensionVersion: string;
  browser: BrowserInfo;
}

/**
 * The self-test, copied field by field: a field added to the report is a type error here until it
 * is reviewed, and test/privacy.test.ts pins the resulting keys.
 */
function pickSelfTest(r: SelfTestReport): SelfTestReport {
  const { composer, submit, editor, conversation, userMessage, conversationId, engine } = r.groups;
  return {
    blocking: r.blocking,
    failing: [...r.failing],
    groups: {
      composer: {
        state: composer.state,
        required: composer.required,
        index: composer.index,
        selector: composer.selector,
        count: composer.count,
        kind: composer.kind,
        proseMirror: composer.proseMirror,
        otherEditor: composer.otherEditor,
      },
      submit: {
        state: submit.state,
        required: submit.required,
        index: submit.index,
        selector: submit.selector,
        count: submit.count,
        enabled: submit.enabled,
        busy: submit.busy,
      },
      editor: {
        state: editor.state,
        required: editor.required,
        path: editor.path,
        insertText: editor.insertText,
        insertParagraph: editor.insertParagraph,
        delete: editor.delete,
        selection: editor.selection,
        usable: editor.usable,
        refused: editor.refused,
      },
      conversation: {
        state: conversation.state,
        required: conversation.required,
        index: conversation.index,
        selector: conversation.selector,
        count: conversation.count,
        containsComposer: conversation.containsComposer,
      },
      userMessage: {
        state: userMessage.state,
        required: userMessage.required,
        index: userMessage.index,
        selector: userMessage.selector,
        found: userMessage.found,
      },
      conversationId: {
        state: conversationId.state,
        required: conversationId.required,
        parsed: conversationId.parsed,
      },
      engine: {
        state: engine.state,
        required: engine.required,
        ready: engine.ready,
        compileMs: engine.compileMs,
        failures: engine.failures,
        lastFailure: engine.lastFailure,
      },
    },
  };
}

export function buildDiagnostics(status: TabStatus | undefined, env: DiagnosticsEnv): Diagnostics {
  const v = status?.verified;
  return {
    schema: DIAGNOSTICS_SCHEMA,
    extension: { version: env.extensionVersion },
    browser: { name: env.browser.name, version: env.browser.version, os: env.browser.os },
    tab: status ? 'supported' : 'none',
    adapter:
      status && v
        ? {
            id: status.site,
            version: status.adapterVersion,
            verified: {
              composer: v.composer,
              submit: v.submit,
              conversation: v.conversation,
              userMessage: v.userMessage,
              busy: v.busy,
            },
          }
        : null,
    protection: status?.protection ?? null,
    selfTest: status ? pickSelfTest(status.selfTest) : null,
    engine: status?.engine
      ? {
          failures: { ...status.engine.failures },
          compileMs: status.engine.compileMs,
          lastFailure: status.engine.lastFailure,
        }
      : null,
  };
}

const VERSION = /^\d+(?:\.\d+){0,3}$/;
const NAME = /^[A-Za-z][A-Za-z ]{0,30}$/;
const OS = /^[a-z-]{1,16}$/;

interface Brand {
  brand: string;
  version: string;
}
interface NavigatorLike {
  userAgent: string;
  userAgentData?: { getHighEntropyValues(hints: string[]): Promise<{ fullVersionList?: Brand[] }> };
}
interface RuntimeLike {
  runtime: {
    getBrowserInfo?: () => Promise<{ name: string; version: string }>;
    getPlatformInfo?: () => Promise<{ os: string }>;
  };
}

/** Prefer a named browser over the engine's brand, and skip the GREASE brand ("Not A;Brand"). */
function pickBrand(list: Brand[]): Brand | undefined {
  const real = list.filter((b) => !/not.a.brand/i.test(b.brand));
  return real.find((b) => b.brand !== 'Chromium') ?? real[0];
}

/**
 * The browser's name and version: `runtime.getBrowserInfo` in Firefox, `userAgentData`'s full
 * version list in Chromium browsers, the user agent otherwise. None of these needs a permission.
 * Only name- and version-shaped values are kept.
 */
export async function browserInfo(api: RuntimeLike, nav: NavigatorLike): Promise<BrowserInfo> {
  let name: string | undefined;
  let version: string | undefined;
  try {
    const info = await api.runtime.getBrowserInfo?.();
    if (info) ({ name, version } = info);
  } catch {
    // not Firefox
  }
  if (name === undefined) {
    try {
      const values = await nav.userAgentData?.getHighEntropyValues(['fullVersionList']);
      const brand = pickBrand(values?.fullVersionList ?? []);
      if (brand) ({ brand: name, version } = brand);
    } catch {
      // no client hints
    }
  }
  if (name === undefined) {
    const firefox = /Firefox\/([\d.]+)/.exec(nav.userAgent);
    const chrome = /Chrome\/([\d.]+)/.exec(nav.userAgent);
    if (firefox) [name, version] = ['Firefox', firefox[1]];
    else if (chrome) [name, version] = ['Chromium', chrome[1]];
  }
  let os: string | null = null;
  try {
    const platform = await api.runtime.getPlatformInfo?.();
    if (platform && OS.test(platform.os)) os = platform.os;
  } catch {
    // unavailable
  }
  return {
    name: name && NAME.test(name) ? name : 'unknown',
    version: version && VERSION.test(version) ? version : 'unknown',
    os,
  };
}
