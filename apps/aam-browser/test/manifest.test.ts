import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { SITES, manifest } from '../scripts/manifest.mjs';

const opts = { version: '0.0.1', homepage: 'https://archangelmichael.app' };

describe('manifest', () => {
  it('requests no permissions — in particular no storage, tabs or host access beyond the two sites', () => {
    for (const target of ['chrome', 'firefox'] as const) {
      const m = manifest(target, opts) as Record<string, any>;
      expect(m.manifest_version).toBe(3);
      expect(m.permissions).toEqual([]);
      // Firefox MV3 treats host access (content scripts included) as opt-in; declaring the two
      // sites lets Firefox ask at install time instead of leaving them silently unprotected.
      expect(m.host_permissions).toEqual(target === 'firefox' ? SITES : undefined);
      expect(m.optional_permissions).toBeUndefined();
      expect(JSON.stringify(m)).not.toMatch(/storage|"tabs"|unlimitedStorage|cookies/);
      expect(m.homepage_url).toBe('https://archangelmichael.app');
    }
  });

  it('matches only the two supported sites (and 127.0.0.1 solely in e2e builds)', () => {
    const m = manifest('chrome', opts) as Record<string, any>;
    expect(m.content_scripts[0].matches).toEqual(SITES);
    expect(
      SITES.every((s) => /^https:\/\/(chatgpt\.com|chat\.openai\.com|claude\.ai)\/\*$/.test(s)),
    ).toBe(true);
    expect(
      (manifest('chrome', { ...opts, e2e: true }) as Record<string, any>).content_scripts[0]
        .matches,
    ).toContain('http://127.0.0.1/*');
  });

  it('is Chrome-first and Firefox-compatible', () => {
    const chrome = manifest('chrome', opts) as Record<string, any>;
    const firefox = manifest('firefox', opts) as Record<string, any>;
    expect(chrome.background).toEqual({ service_worker: 'background.js' });
    expect(firefox.background).toEqual({ scripts: ['background.js'] });
    expect(firefox.browser_specific_settings.gecko.id).toMatch(/@archangelmichael\.app$/);
    // AMO requires new extensions to declare their data collection (Firefox 140+): none.
    expect(firefox.browser_specific_settings.gecko.data_collection_permissions).toEqual({
      required: ['none'],
    });
    expect(firefox.browser_specific_settings.gecko.strict_min_version).toBe('140.0');
    expect(chrome.browser_specific_settings).toBeUndefined();
    expect(chrome.content_security_policy.extension_pages).toContain("'wasm-unsafe-eval'");
    // Listeners must be in place before the page's own scripts
    expect(chrome.content_scripts[0].run_at).toBe('document_start');
  });
});

describe('WebExtension APIs the source calls', () => {
  it('are only ones that need no permission (the badge included)', () => {
    // runtime.*: messaging, our own URLs and manifest, browser and platform info. tabs.query and
    // tabs.sendMessage: without the "tabs" permission a tab has no url or title, which we never
    // read. action.*: our own toolbar button. navigator.clipboard.writeText: from the popup's click
    // (a user gesture); where the browser refuses, the popup shows the JSON to copy by hand.
    const allowed = new Set([
      'runtime.id',
      'runtime.getURL',
      'runtime.getManifest',
      'runtime.getBrowserInfo',
      'runtime.getPlatformInfo',
      'runtime.onMessage',
      'runtime.sendMessage',
      'tabs.query',
      'tabs.sendMessage',
      'action.setBadgeText',
      'action.setBadgeBackgroundColor',
      'action.setTitle',
      'clipboard.writeText',
    ]);
    const root = join(dirname(fileURLToPath(import.meta.url)), '../src');
    const used = new Set<string>();
    const walk = (dir: string) => {
      for (const f of readdirSync(dir)) {
        const p = join(dir, f);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith('.ts'))
          for (const m of readFileSync(p, 'utf8').matchAll(
            /\b(runtime|tabs|action|storage|scripting|cookies|webRequest|downloads|history|bookmarks|notifications|alarms|contextMenus|declarativeNetRequest|permissions|identity|offscreen|sidePanel|windows|clipboard)\??\s*\.\s*(\w+)/g,
          ))
            used.add(`${m[1]}.${m[2]}`);
      }
    };
    walk(root);
    expect([...used].filter((u) => !allowed.has(u))).toEqual([]);
    expect(used).toContain('action.setBadgeText');
  });
});
