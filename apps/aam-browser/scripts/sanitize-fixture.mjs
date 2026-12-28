// Turns a page saved from claude.ai (or chatgpt.com) into a test fixture without anyone's chat in
// it (docs/aam-plugin.md §8.2; README "Live check"):
//
//   node scripts/sanitize-fixture.mjs <saved.html> <test/fixtures/claude-new.html>
//
// Allowlist, not denylist: only what is known to be structure is kept as it is.
// - Every text node becomes same-length placeholders (each non-space character an `x`).
// - Attribute values are kept only when they are structural and well-formed (`role`,
//   `contenteditable`, `type`, `dir`, `lang`, `tabindex`, boolean and enumerated `aria-*`,
//   `data-state` from a small enum…), or one of the exact pairs the site adapters match on
//   (`aria-label="Send message"`, `id="prompt-textarea"`). Class names and `data-testid` values
//   are kept only when every word in them is a known UI word; other class names become `c1`, `c2`…,
//   other test ids `t1`, `t2`…, and ids and id references (`id`, `for`, `aria-labelledby`…) become
//   `id1`, `id2`…, the same fake for the same value, so references still match. Every other value
//   becomes same-length placeholders, or a fake id when it is wholly a UUID or a long number.
// - URLs: queries, other hosts and non-http(s) schemes remove the attribute; fragments are dropped;
//   each path segment is percent-decoded and kept only when it is a known route word (`chat`,
//   `project`, `api`…), otherwise it becomes a fake id or placeholders.
// - Attribute names must be standard HTML, SVG or ARIA, or `data-*` made of known words; others are
//   removed. Custom elements (`<jane-doe-card>`) become `x-el1`, `x-el2`…, content kept.
// - `lang` is kept only as a well-formed BCP 47 tag from known subtags; numbers inside class names
//   and test ids may have at most 4 digits.
// - Removed: scripts, styles, links, frames, templates, comments, hidden inputs, every `<meta>`
//   but charset, inline event handlers, `style`, `srcset`, `srcdoc` and other token-bearing
//   attributes, `data-*` attributes whose name has a word that isn't a known one, and any
//   attribute holding a `data:` URL.
//
// It then checks its own output (`verify`), which applies the inverse: every attribute value must
// be ours, a placeholder or a fake id, and nothing may look like an email, a UUID, a JWT, a key or
// a URL query once percent-decoded. It refuses to write otherwise. It prints counts only.
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { JSDOM } from 'jsdom';

import { chatgpt } from '../src/sites/chatgpt.ts';
import { claude } from '../src/sites/claude.ts';

const REMOVE =
  'script, noscript, style, link, iframe, frame, frameset, object, embed, template, base, input[type="hidden" i]';
const URL_ATTRS = new Set([
  'href',
  'src',
  'action',
  'formaction',
  'poster',
  'cite',
  'data',
  'xlink:href',
  'background',
  'manifest',
]);
const DROP_ATTRS = new Set([
  'style',
  'nonce',
  'integrity',
  'srcset',
  'imagesrcset',
  'ping',
  'srcdoc',
]);
/** Attributes whose value is one id, or several, of another element. */
const ID_ATTRS = new Set([
  'id',
  'for',
  'aria-labelledby',
  'aria-describedby',
  'aria-controls',
  'aria-owns',
  'aria-activedescendant',
  'aria-details',
  'aria-errormessage',
  'aria-flowto',
  'headers',
  'list',
  'form',
  'popovertarget',
  'anchor',
]);
/** Attribute names with one of these words (`data-session-id`, `data-user-email`) are dropped. */
const SECRET_WORDS = new Set(
  'token csrf xsrf session sessionid auth secret password email signature sig nonce jwt org account user userid orgid'.split(
    ' ',
  ),
);
const HOSTS = /^(?:[a-z0-9-]+\.)*(?:claude\.ai|anthropic\.com|chatgpt\.com|openai\.com)$/i;

const ROLES = new Set(
  (
    'alert alertdialog application article banner blockquote button caption cell checkbox code ' +
    'columnheader combobox complementary contentinfo definition deletion dialog directory document ' +
    'emphasis feed figure form generic grid gridcell group heading img insertion link list listbox ' +
    'listitem log main marquee math menu menubar menuitem menuitemcheckbox menuitemradio meter ' +
    'navigation none note option paragraph presentation progressbar radio radiogroup region row ' +
    'rowgroup rowheader scrollbar search searchbox separator slider spinbutton status strong ' +
    'subscript superscript switch tab table tablist tabpanel term textbox time timer toolbar ' +
    'tooltip tree treegrid treeitem'
  ).split(' '),
);
const ARIA_ENUM = new Set(
  (
    'true false mixed undefined page step location date time menu listbox tree grid dialog polite ' +
    'assertive off on none both inline list horizontal vertical ascending descending other ' +
    'additions removals text all'
  ).split(' '),
);
/**
 * A well-formed BCP 47 tag from known subtags only: a two-letter language (or one of a
 * few three-letter ones), an optional script from a short list, an optional region (two letters or
 * three digits). Anything longer could carry a word; it is dropped.
 */
const LANG =
  /^(?:[a-z]{2}|fil|yue|haw|ast|ckb|gsw|kok|mai|sat)(?:-(?:Latn|Cyrl|Arab|Hans|Hant|Grek|Hebr|Deva|Beng|Jpan|Kore|Thai|Ethi|Taml))?(?:-(?:[A-Z]{2}|[a-z]{2}|\d{3}))?$/;

/** Structural attributes and what their values may be. */
const STRUCTURAL = {
  role: (v) => v.split(/\s+/).every((r) => ROLES.has(r)),
  contenteditable: (v) => ['', 'true', 'false', 'plaintext-only'].includes(v),
  type: (v) =>
    (
      'button submit reset text search email password checkbox radio file number url tel range ' +
      'image date color module'
    )
      .split(' ')
      .includes(v.toLowerCase()),
  dir: (v) => ['ltr', 'rtl', 'auto'].includes(v),
  lang: (v) => LANG.test(v),
  tabindex: (v) => /^-?\d{1,2}$/.test(v),
  charset: (v) => /^utf-8$/i.test(v),
  translate: (v) => ['yes', 'no'].includes(v),
  spellcheck: (v) => ['true', 'false', ''].includes(v),
  draggable: (v) => ['true', 'false'].includes(v),
  autocomplete: (v) => ['on', 'off'].includes(v),
  autocorrect: (v) => ['on', 'off'].includes(v),
  autocapitalize: (v) => ['on', 'off', 'none', 'sentences', 'words', 'characters'].includes(v),
  enterkeyhint: (v) => ['enter', 'done', 'go', 'next', 'previous', 'search', 'send'].includes(v),
  inputmode: (v) =>
    ['none', 'text', 'decimal', 'numeric', 'tel', 'search', 'email', 'url'].includes(v),
  rows: (v) => /^\d{1,3}$/.test(v),
  cols: (v) => /^\d{1,3}$/.test(v),
  width: (v) => /^\d{1,4}(?:\.\d+)?(?:px|%)?$/.test(v),
  height: (v) => /^\d{1,4}(?:\.\d+)?(?:px|%)?$/.test(v),
  viewbox: (v) => /^[\d.\s,-]+$/.test(v),
  'data-state': (v) =>
    (
      'open closed active inactive on off checked unchecked indeterminate visible hidden ' +
      'delayed-open instant-open selected unselected'
    )
      .split(' ')
      .includes(v),
};
const BOOLEAN_ATTRS = new Set(
  'disabled hidden readonly required checked selected multiple autofocus open inert novalidate'.split(
    ' ',
  ),
);
const structural = (name, value) =>
  (BOOLEAN_ATTRS.has(name) && (value === '' || value === name)) ||
  (name.startsWith('aria-') && !ID_ATTRS.has(name) && ARIA_ENUM.has(value)) ||
  (Object.hasOwn(STRUCTURAL, name) && STRUCTURAL[name](value));

/** Standard HTML, SVG and ARIA attribute names; `data-*` names are checked by word. */
const KNOWN_ATTRS = new Set(
  (
    'accept accept-charset accesskey action align allow alt as async autocapitalize autocomplete ' +
    'autocorrect autofocus autoplay background charset checked cite class color cols colspan ' +
    'content contenteditable controls coords crossorigin data datetime decoding default defer dir ' +
    'dirname disabled download draggable enctype enterkeyhint fetchpriority for form formaction ' +
    'formmethod formnovalidate formtarget headers height hidden high href hreflang http-equiv id ' +
    'inert inputmode integrity is itemprop itemscope itemtype kind label lang list loading loop low ' +
    'manifest max maxlength media method min minlength multiple muted name nonce novalidate open ' +
    'optimum pattern ping placeholder playsinline popover popovertarget popovertargetaction poster ' +
    'preload readonly referrerpolicy rel required reversed role rows rowspan sandbox scope selected ' +
    'shape size sizes slot span spellcheck src srcdoc srclang srcset imagesrcset start step style ' +
    'summary tabindex target title translate type usemap value width wrap xmlns xmlns:xlink ' +
    'xlink:href anchor ' +
    // SVG
    'viewbox fill fill-rule fill-opacity stroke stroke-width stroke-linecap stroke-linejoin ' +
    'stroke-miterlimit stroke-dasharray stroke-dashoffset stroke-opacity clip-rule clip-path d x y ' +
    'x1 x2 y1 y2 cx cy r rx ry points transform opacity preserveaspectratio focusable version ' +
    'gradientunits gradienttransform offset stop-color stop-opacity mask filter font-size ' +
    'font-family font-weight text-anchor dominant-baseline pathlength marker-end marker-start ' +
    'vector-effect shape-rendering overflow fx fy dx dy patternunits maskunits ' +
    // ARIA
    'aria-activedescendant aria-atomic aria-autocomplete aria-busy aria-checked aria-colcount ' +
    'aria-colindex aria-colspan aria-controls aria-current aria-describedby aria-description ' +
    'aria-details aria-disabled aria-errormessage aria-expanded aria-flowto aria-haspopup ' +
    'aria-hidden aria-invalid aria-keyshortcuts aria-label aria-labelledby aria-level aria-live ' +
    'aria-modal aria-multiline aria-multiselectable aria-orientation aria-owns aria-placeholder ' +
    'aria-posinset aria-pressed aria-readonly aria-relevant aria-required aria-roledescription ' +
    'aria-rowcount aria-rowindex aria-rowspan aria-selected aria-setsize aria-sort aria-valuemax ' +
    'aria-valuemin aria-valuenow aria-valuetext'
  ).split(' '),
);
const knownAttr = (lower) =>
  lower.startsWith('on') ||
  KNOWN_ATTRS.has(lower) ||
  (lower.startsWith('data-') && (lower === 'data-testid' || uiWordsName(lower)));
/** Custom elements become `x-el1`, `x-el2`…: their names are the page's own words. */
const FAKE_TAG = /^x-el\d+$/;

/** URL path segments that are routes, not content. */
const ROUTE_WORDS = new Set(
  (
    'chat chats new project projects recents settings c g api files file thumbnail preview ' +
    'organizations organization gpts gpt share library images image static assets public icons ' +
    'fonts upgrade profile search artifacts artifact download attachments uploads home u _next ' +
    'login logout'
  ).split(' '),
);
/** Words a class name or `data-testid` value may be made of. */
const UI_WORDS = new Set(
  (
    'prosemirror mirror trailing separator focused gapcursor widget tiptap editor composer input textarea textbox chat conversation turn ' +
    'thread message messages user assistant claude response font markdown prose whitespace pre ' +
    'wrap nowrap send stop button submit testid action actions toolbar menu item list group ' +
    'container wrapper content main nav sidebar header footer panel root layout page view scroll ' +
    'unified placeholder empty is has first last active disabled hidden visible open closed ' +
    'selected focus hover group peer dark light sr only not flex grid inline block contents table ' +
    'items center start end between around evenly justify self place stretch baseline gap space ' +
    'p px py pt pb pl pr ps pe m mx my mt mb ml mr ms me w h min max full screen auto fit size ' +
    'text bg border rounded shadow ring outline opacity transition duration ease in out linear ' +
    'delay animate spin pulse relative absolute fixed sticky static top bottom left right inset ' +
    'z overflow x y clip truncate break words all leading tracking tight normal wide wider ' +
    'semibold bold medium light thin extrabold black white gray grey slate zinc neutral stone ' +
    'red orange amber yellow lime green emerald teal cyan sky blue indigo violet purple fuchsia ' +
    'pink rose transparent current inherit primary secondary tertiary accent muted surface token ' +
    'sm md lg xl xs base cursor pointer select none resize appearance col row span order basis ' +
    'grow shrink wrap reverse object cover contain aspect square video underline italic uppercase ' +
    'lowercase capitalize decoration antialiased subpixel align middle sub super line clamp ' +
    'divide y icon svg avatar badge label title subtitle heading body caption code mono sans ' +
    'serif prose prompt reply new edit copy retry like dislike share more close back forward ' +
    'turn conversation author role'
  ).split(/\s+/),
);
// At most 4 digits: a longer number in a class name or test id can be a phone or account number.
const NUMERIC_WORD = /^\d{1,4}(?:\.\d{1,4})?(?:px|rem|em|%|vh|vw|ms|s|x)?$/;
const words = (value) => value.split(/[^A-Za-z0-9.%]+|(?<=[a-z])(?=[A-Z])/).filter(Boolean);
const uiWords = (value) =>
  words(value).every((w) => UI_WORDS.has(w.toLowerCase()) || NUMERIC_WORD.test(w));

const UUID = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const FAKE_UUID = /^00000000-0000-4000-8000-\d{12}$/;
const FAKE_DIGITS = /^0+\d{1,4}$/;
const FAKE = { id: /^id\d+$/, class: /^c\d+$/, testid: /^t\d+$/ };
const isUuid = (v) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
const isPlaceholder = (v) => /^[x\s]*$/.test(v);

/** Percent-decoded, or null when it does not decode. */
function decode(v) {
  try {
    return decodeURIComponent(v);
  } catch {
    return null;
  }
}

/** The attribute values the adapters match on: `[attr="v"]`, `#id` and `.class`. */
function adapterValues() {
  const pairs = new Set();
  const classes = new Set();
  for (const adapter of [chatgpt, claude])
    for (const selector of Object.values(adapter.selectors).flat()) {
      for (const m of selector.matchAll(/\[([\w:-]+)="([^"]*)"\]/g)) pairs.add(`${m[1]}=${m[2]}`);
      for (const m of selector.matchAll(/#([\w-]+)/g)) pairs.add(`id=${m[1]}`);
      for (const m of selector.matchAll(/\.([\w-]+)/g)) classes.add(m[1]);
    }
  return { pairs, classes };
}

const placeholder = (text) => text.replace(/\S/gu, 'x');

/**
 * @param {string} html a saved page
 * @returns {{ html: string, report: Record<string, number> }}
 */
export function sanitize(html) {
  const ours = adapterValues();
  const report = {
    textNodes: 0,
    attributesReplaced: 0,
    attributesRemoved: 0,
    elementsRemoved: 0,
    elementsRenamed: 0,
    commentsRemoved: 0,
    urlsRemoved: 0,
    idsReplaced: 0,
  };
  const fakes = {
    uuid: new Map(),
    digits: new Map(),
    id: new Map(),
    class: new Map(),
    testid: new Map(),
  };
  let uuids = 0;
  const fake = (kind, original) => {
    const map = fakes[kind];
    let f = map.get(original);
    if (f === undefined) {
      if (kind === 'uuid') f = `00000000-0000-4000-8000-${String(++uuids).padStart(12, '0')}`;
      else if (kind === 'digits')
        f = String(map.size + 1).padStart(Math.min(original.length, 5), '0');
      else f = `${kind === 'class' ? 'c' : kind === 'testid' ? 't' : 'id'}${map.size + 1}`;
      map.set(original, f);
    }
    report.idsReplaced++;
    return f;
  };
  /** A value that is wholly an id-like thing gets a consistent fake; anything else placeholders. */
  const opaque = (v) => {
    if (FAKE_UUID.test(v) || FAKE_DIGITS.test(v)) return v;
    if (isUuid(v)) return fake('uuid', v.toLowerCase());
    if (/^\d{8,}$/.test(v)) return fake('digits', v);
    return placeholder(v);
  };
  const idToken = (t) =>
    ours.pairs.has(`id=${t}`) || FAKE.id.test(t) || FAKE_UUID.test(t)
      ? t
      : isUuid(t)
        ? fake('uuid', t.toLowerCase())
        : fake('id', t);
  const segment = (s) => {
    const d = decode(s) ?? s;
    if (d === '' || d === '.' || d === '..' || ROUTE_WORDS.has(d.toLowerCase())) return d;
    if (FAKE_UUID.test(d) || FAKE_DIGITS.test(d) || FAKE.id.test(d)) return d;
    return opaque(d);
  };
  /** A URL kept as a same-site or allowed-host path, no query, no fragment, each segment checked. */
  const url = (value) => {
    let v = value.trim();
    if (v.includes('?') || /^(?![a-z][a-z0-9+.-]*:\/\/|\/\/)[a-z][a-z0-9+.-]*:/i.test(v))
      return null;
    v = v.split('#')[0];
    if (v === '') return null;
    let prefix = '';
    let path = v;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v) || v.startsWith('//')) {
      let parsed;
      try {
        parsed = new URL(v, 'https://claude.ai');
      } catch {
        return null;
      }
      if (!/^https?:$/.test(parsed.protocol) || !HOSTS.test(parsed.hostname)) return null;
      if (parsed.username || parsed.password) return null;
      prefix = `${parsed.protocol}//${parsed.hostname.toLowerCase()}`;
      path = parsed.pathname;
    }
    return prefix + path.split('/').map(segment).join('/');
  };

  const dom = new JSDOM(html);
  const doc = dom.window.document;
  const { NodeFilter } = dom.window;

  for (const el of Array.from(doc.querySelectorAll(REMOVE))) {
    el.remove();
    report.elementsRemoved++;
  }
  for (const el of Array.from(doc.querySelectorAll('meta'))) {
    if (el.hasAttribute('charset')) continue;
    el.remove();
    report.elementsRemoved++;
  }
  const comments = doc.createTreeWalker(
    doc,
    NodeFilter.SHOW_COMMENT | NodeFilter.SHOW_PROCESSING_INSTRUCTION,
  );
  const dead = [];
  while (comments.nextNode()) dead.push(comments.currentNode);
  for (const c of dead) c.remove();
  report.commentsRemoved = dead.length;

  const texts = doc.createTreeWalker(doc, NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) {
    const node = texts.currentNode;
    if (!/\S/.test(node.data)) continue;
    node.data = placeholder(node.data);
    report.textNodes++;
  }

  // Custom elements (`<jane-doe-card>`) keep their place and content under a fake name.
  const tags = new Map();
  for (const el of Array.from(doc.querySelectorAll('*'))) {
    const tag = el.localName;
    if (
      !tag.includes('-') ||
      FAKE_TAG.test(tag) ||
      el.namespaceURI !== el.ownerDocument.documentElement.namespaceURI
    )
      continue;
    if (!tags.has(tag)) tags.set(tag, `x-el${tags.size + 1}`);
    const renamed = doc.createElement(tags.get(tag));
    for (const { name, value } of Array.from(el.attributes)) renamed.setAttribute(name, value);
    renamed.append(...Array.from(el.childNodes));
    el.replaceWith(renamed);
    report.elementsRenamed++;
  }

  for (const el of Array.from(doc.querySelectorAll('*'))) {
    for (const { name, value } of Array.from(el.attributes)) {
      const lower = name.toLowerCase();
      const set = (v) => {
        if (v === value) return;
        if (v === null) {
          el.removeAttribute(name);
          report.attributesRemoved++;
        } else {
          el.setAttribute(name, v);
          report.attributesReplaced++;
        }
      };
      if (ours.pairs.has(`${lower}=${value}`)) continue;
      if (
        !knownAttr(lower) ||
        (lower === 'lang' && !LANG.test(value)) ||
        lower.startsWith('on') ||
        DROP_ATTRS.has(lower) ||
        lower.split(/[-_:]/).some((w) => SECRET_WORDS.has(w)) ||
        /data:/i.test(decode(value) ?? value) ||
        (lower.startsWith('data-') && lower !== 'data-testid' && !uiWordsName(lower))
      )
        set(null);
      else if (URL_ATTRS.has(lower)) {
        const v = url(value);
        if (v === null) report.urlsRemoved++;
        set(v);
      } else if (structural(lower, value)) continue;
      else if (lower === 'class')
        set(
          value
            .split(/\s+/)
            .filter(Boolean)
            .map((c) =>
              ours.classes.has(c) || FAKE.class.test(c) || uiWords(c) ? c : fake('class', c),
            )
            .join(' '),
        );
      else if (lower === 'data-testid')
        set(FAKE.testid.test(value) || uiWords(value) ? value : fake('testid', value));
      else if (ID_ATTRS.has(lower)) set(value.split(/\s+/).filter(Boolean).map(idToken).join(' '));
      else set(opaque(value));
    }
  }

  const header =
    '<!-- Sanitized by scripts/sanitize-fixture.mjs: every text is same-length placeholders; only structural attribute values kept; scripts, styles, comments, account ids, URL queries and fragments removed. -->';
  // No newline after </html>: a parser would move it into <body>, and a second run would differ.
  const out = `<!doctype html>\n${header}\n${doc.documentElement.outerHTML}`;
  return { html: out, report };
}

/** A `data-*` name made of known words (`data-testid`, `data-message-author-role`, `data-state`). */
function uiWordsName(name) {
  return name
    .slice(5)
    .split('-')
    .every(
      (w) =>
        UI_WORDS.has(w) ||
        [
          'testid',
          'state',
          'placeholder',
          'id',
          'type',
          'side',
          'align',
          'orientation',
          'theme',
          'index',
        ].includes(w),
    );
}

/**
 * What a fixture must not carry. Names only, never the matched text.
 * @param {string} html
 * @returns {string[]}
 */
export function verify(html) {
  const ours = adapterValues();
  const findings = new Set();
  const dom = new JSDOM(html);
  const doc = dom.window.document;
  if (
    doc.querySelector(
      'script, style, link, iframe, object, embed, template, input[type="hidden" i]',
    )
  )
    findings.add('script');
  const segmentOk = (s) => {
    const d = decode(s);
    return (
      d !== null &&
      (d === '' ||
        d === '.' ||
        d === '..' ||
        ROUTE_WORDS.has(d.toLowerCase()) ||
        FAKE_UUID.test(d) ||
        FAKE_DIGITS.test(d) ||
        FAKE.id.test(d) ||
        isPlaceholder(d))
    );
  };
  const urlFinding = (v) => {
    if (v.includes('?')) return 'url-query';
    if (v.includes('#')) return 'url-fragment';
    let path = v;
    if (/^[a-z][a-z0-9+.-]*:/i.test(v) || v.startsWith('//')) {
      let parsed;
      try {
        parsed = new URL(v, 'https://claude.ai');
      } catch {
        return 'url-path';
      }
      if (!/^https?:$/.test(parsed.protocol) || !HOSTS.test(parsed.hostname)) return 'url-host';
      path = parsed.pathname;
    }
    return path.split('/').every(segmentOk) ? null : 'url-path';
  };
  const decoded = [];
  for (const el of Array.from(doc.querySelectorAll('*'))) {
    if (el.localName.includes('-') && !FAKE_TAG.test(el.localName)) findings.add('tag-name');
    for (const { name, value } of Array.from(el.attributes)) {
      const lower = name.toLowerCase();
      const d = decode(value) ?? value;
      decoded.push(d);
      if (!knownAttr(lower)) findings.add('attribute-name');
      if (lower.startsWith('on')) findings.add('event-handler');
      if (/data:/i.test(d)) findings.add('data-url');
      if (ours.pairs.has(`${lower}=${value}`) || structural(lower, value)) continue;
      if (URL_ATTRS.has(lower)) {
        const f = urlFinding(value);
        if (f) findings.add(f);
        continue;
      }
      const tokens = value.split(/\s+/).filter(Boolean);
      const ok =
        lower === 'class'
          ? tokens.every((c) => ours.classes.has(c) || FAKE.class.test(c) || uiWords(c))
          : lower === 'data-testid'
            ? FAKE.testid.test(value) || uiWords(value)
            : ID_ATTRS.has(lower)
              ? tokens.every(
                  (t) => ours.pairs.has(`id=${t}`) || FAKE.id.test(t) || FAKE_UUID.test(t),
                )
              : isPlaceholder(value) || FAKE_UUID.test(value) || FAKE_DIGITS.test(value);
      if (!ok) findings.add('attribute');
    }
  }
  const all = `${decoded.join('\n')}\n${decode(html) ?? html.replace(/%40/gi, '@')}`;
  if (EMAIL.test(all)) findings.add('email');
  for (const m of all.match(UUID) ?? []) if (!FAKE_UUID.test(m)) findings.add('uuid');
  if (/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./.test(all)) findings.add('jwt');
  if (/\b(?:sk|rk|pk)[-_][A-Za-z0-9_-]{8,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(all))
    findings.add('key');
  const body = doc.documentElement.textContent ?? '';
  if (/[^\sx]/.test(body.replace(/^\s+|\s+$/g, ''))) findings.add('text');
  return [...findings];
}

function main(argv) {
  const [input, output] = argv;
  if (!input || !output) {
    console.error('usage: node scripts/sanitize-fixture.mjs <saved.html> <fixture.html>');
    return 2;
  }
  const inPath = realpathSync(resolve(input));
  let outPath = resolve(output);
  try {
    outPath = realpathSync(outPath);
  } catch {
    // a new file
  }
  if (inPath === outPath) {
    console.error('sanitize-fixture: the output must not be the saved page itself');
    return 2;
  }
  const { html, report } = sanitize(readFileSync(inPath, 'utf8'));
  const findings = verify(html);
  if (findings.length) {
    console.error(
      `sanitize-fixture: refusing to write, the result still has: ${findings.join(', ')}`,
    );
    return 1;
  }
  writeFileSync(outPath, html);
  console.error(
    `sanitized: ${report.textNodes} text nodes, ${report.attributesReplaced} attributes replaced, ` +
      `${report.attributesRemoved} removed (${report.urlsRemoved} URLs), ${report.elementsRemoved} elements and ` +
      `${report.commentsRemoved} comments removed, ${report.elementsRenamed} custom elements renamed, ${report.idsReplaced} ids replaced`,
  );
  return 0;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main(process.argv.slice(2));
