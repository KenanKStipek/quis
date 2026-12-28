// @vitest-environment jsdom
// The popup's self-test list and its diagnostics (docs/aam-plugin.md §8.2): the browser's name and
// version come from APIs that need no permission, and the blob is built from the tab's status by
// picking fields — never by copying the status (privacy.test.ts proves no page text gets in).
import { afterEach, describe, expect, it } from 'vitest';

import { runSelfTest } from '../src/content/selftest.js';
import { browserInfo, buildDiagnostics, DIAGNOSTICS_SCHEMA } from '../src/popup/diagnostics.js';
import { render, renderSelfTest } from '../src/popup/popup.js';
import type { TabStatus } from '../src/shared/messages.js';
import { claude, queryFirst } from '../src/sites/index.js';
import { installEditingShim, loadFixture, type } from './helpers.js';

const env = {
  extensionVersion: '0.0.1',
  browser: { name: 'Firefox', version: '131.0', os: 'linux' },
};

let uninstall = () => {};
afterEach(() => uninstall());

function status(): TabStatus {
  return {
    site: 'claude',
    adapterVersion: claude.version,
    verified: { ...claude.verified },
    composerFound: true,
    protection: 'protected',
    selectorsVerified: false,
    selfTest: runSelfTest(document, claude, {}),
    judged: 3,
    rejected: 1,
    censored: 0,
    redacted: 0,
    obfuscated: { SECRET: 1 },
    restored: 2,
    engineErrors: 0,
    restoreUnavailable: false,
  };
}

describe('diagnostics', () => {
  it('without a supported tab: extension and browser only', () => {
    expect(buildDiagnostics(undefined, env)).toEqual({
      schema: DIAGNOSTICS_SCHEMA,
      extension: { version: '0.0.1' },
      browser: env.browser,
      tab: 'none',
      adapter: null,
      protection: null,
      selfTest: null,
      engine: null,
    });
  });

  it('with a tab: adapter, protection, self-test and engine timings — no verdict counts', () => {
    loadFixture('claude');
    uninstall = installEditingShim();
    const d = buildDiagnostics(status(), env);
    expect(d.tab).toBe('supported');
    expect(d.adapter).toEqual({ id: 'claude', version: claude.version, verified: claude.verified });
    expect(d.protection).toBe('protected');
    expect(d.selfTest?.groups.composer.selector).toBe(claude.selectors.composer[0]);
    expect(Object.keys(d)).not.toContain('judged');
    expect(JSON.stringify(d)).not.toContain('SECRET');
  });
});

describe('browser and version (no permission needed)', () => {
  it('Firefox: runtime.getBrowserInfo and getPlatformInfo', async () => {
    const api = {
      runtime: {
        getBrowserInfo: async () => ({ name: 'Firefox', vendor: 'Mozilla', version: '131.0.2' }),
        getPlatformInfo: async () => ({ os: 'mac', arch: 'aarch64' }),
      },
    };
    expect(await browserInfo(api, { userAgent: 'ignored' })).toEqual({
      name: 'Firefox',
      version: '131.0.2',
      os: 'mac',
    });
  });

  it('Chrome: the full version from userAgentData, the brand that is not GREASE', async () => {
    const nav = {
      userAgent: 'Mozilla/5.0 … Chrome/154.0.0.0 Safari/537.36',
      userAgentData: {
        getHighEntropyValues: async () => ({
          fullVersionList: [
            { brand: 'Not)A;Brand', version: '99.0.0.0' },
            { brand: 'Chromium', version: '154.0.7000.12' },
            { brand: 'Google Chrome', version: '154.0.7000.12' },
          ],
        }),
      },
    };
    const api = { runtime: { getPlatformInfo: async () => ({ os: 'win', arch: 'x86-64' }) } };
    expect(await browserInfo(api, nav)).toEqual({
      name: 'Google Chrome',
      version: '154.0.7000.12',
      os: 'win',
    });
  });

  it('falls back to the user agent, and keeps only version-shaped values', async () => {
    const api = { runtime: {} };
    expect(
      await browserInfo(api, { userAgent: 'Mozilla/5.0 (X11) Gecko/20100101 Firefox/131.0' }),
    ).toEqual({ name: 'Firefox', version: '131.0', os: null });
    expect(await browserInfo(api, { userAgent: 'Mozilla/5.0 Chrome/154.0.0.0 Safari' })).toEqual({
      name: 'Chromium',
      version: '154.0.0.0',
      os: null,
    });
    const odd = {
      runtime: {
        getBrowserInfo: async () => ({ name: 'Fire<fox> sk-test-x', version: 'nightly build 7' }),
      },
    };
    expect(await browserInfo(odd, { userAgent: '' })).toEqual({
      name: 'unknown',
      version: 'unknown',
      os: null,
    });
  });
});

describe('popup state line', () => {
  it.each([
    [
      'no-composer',
      /message box was not found\. Sends from a box it doesn't recognise are blocked where it can tell/,
    ],
    ['no-send-button', /send button was not found\. Sends from the message box are held back/],
    [
      'no-rewrite',
      /does not take Archangel Michael's edits\. Sends from the message box are held back/,
    ],
    ['rewrite-refused', /refused one of its edits\. Prompts that need placeholders are held back/],
  ] as const)('%s', (protection, expected) => {
    loadFixture('claude');
    const s = { ...status(), protection };
    const list = document.createElement('ul');
    const state = document.createElement('p');
    render(s, list, state);
    expect(state.textContent).toMatch(expected);
    if (protection === 'no-composer') expect(state.textContent).not.toMatch(/message box are held/);
  });
});

describe('popup self-test list', () => {
  it('one row per group with its state, and the groups that fail in plain words', () => {
    loadFixture('claude');
    uninstall = installEditingShim();
    queryFirst(document, claude.selectors.submit)!.remove();
    type(claude, 'hello');
    const s = status();
    s.selfTest = runSelfTest(document, claude, {});
    const el = document.createElement('ul');
    renderSelfTest(s, el);
    expect(el.children.length).toBe(7 + 1); // seven groups and one plain-words line
    expect(el.textContent).toMatch(/message box\s*pass/);
    expect(el.textContent).toMatch(/send button\s*fail/);
    expect(el.textContent).toMatch(/send button was not found/);
    expect(el.textContent).not.toContain('hello');
    renderSelfTest(undefined, el);
    expect(el.children.length).toBe(0);
  });
});
