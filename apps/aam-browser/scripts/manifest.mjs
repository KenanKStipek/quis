// The extension manifest, one source for both browsers (and for the manifest tests).

export const SITES = ['https://chatgpt.com/*', 'https://chat.openai.com/*', 'https://claude.ai/*'];

/** @param {"chrome" | "firefox"} target */
export function manifest(target, { version, homepage, e2e = false }) {
  const matches = e2e ? [...SITES, 'http://127.0.0.1/*'] : SITES;
  const m = {
    manifest_version: 3,
    name: 'Archangel Michael',
    version,
    description:
      'Judges your prompt on this device before ChatGPT or Claude sees it. Secrets become placeholders; replies get them back.',
    homepage_url: homepage,
    icons: { 16: 'icons/16.png', 32: 'icons/32.png', 48: 'icons/48.png', 128: 'icons/128.png' },
    action: {
      default_title: 'Archangel Michael',
      default_popup: 'popup.html',
      default_icon: { 16: 'icons/16.png', 32: 'icons/32.png' },
    },
    // document_start: our window-capture listeners are installed before the page's scripts run.
    content_scripts: [{ matches, js: ['content.js'], run_at: 'document_start' }],
    // No permissions on purpose: no storage, no tabs, no host access beyond the content-script matches.
    permissions: [],
    // The engine is WebAssembly, compiled in the background under this CSP.
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
  };
  if (target === 'firefox') {
    m.background = { scripts: ['background.js'] };
    // Firefox MV3 grants host access (content scripts included) only with the user's consent;
    // declared here, Firefox 127+ asks at install. The user can still withdraw it per site — then
    // the content script does not run and the page is NOT protected (README, Firefox caveat).
    m.host_permissions = matches;
    // data_collection_permissions: AMO requires every new extension to declare what it collects or
    // transmits (Firefox's built-in consent, Firefox 140+): nothing. Hence 140 as the minimum.
    m.browser_specific_settings = {
      gecko: {
        id: 'aam@archangelmichael.app',
        strict_min_version: '140.0',
        data_collection_permissions: { required: ['none'] },
      },
    };
  } else {
    m.background = { service_worker: 'background.js' };
  }
  return m;
}
