// @vitest-environment jsdom
// scripts/sanitize-fixture.mjs (docs/aam-plugin.md §8.2): turns a claude.ai (or chatgpt.com) page
// a maintainer saved into a test fixture. Every text node becomes same-length placeholders, scripts,
// styles, comments, tokens, account-identifying ids and URLs with query strings go, and the
// structure and the attributes the adapter needs stay — so the adapter and its self-test still work
// on the result. Checked on the existing (reconstructed) fixtures and on a dirty page.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

import { sanitize as run, verify as check } from '../scripts/sanitize-fixture.mjs';
import { readComposerText } from '../src/content/composer.js';
import { runSelfTest } from '../src/content/selftest.js';
import { chatgpt, claude, queryFirst, type SiteAdapter } from '../src/sites/index.js';
import { installEditingShim } from './helpers.js';

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, '../scripts/sanitize-fixture.mjs');
const fixture = (name: string) => readFileSync(join(here, 'fixtures', `${name}.html`), 'utf8');

const load = (html: string) => {
  document.open();
  document.write(html);
  document.close();
};
const tags = (html: string) => {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  return Array.from(doc.querySelectorAll('*')).map((e) => e.tagName);
};
const words = (html: string) => {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  return (doc.body.textContent ?? '').match(/[A-Za-z]{3,}/g) ?? [];
};

let uninstall = () => {};
afterEach(() => uninstall());

describe.each([
  ['chatgpt', chatgpt],
  ['claude', claude],
] as const)('the existing %s fixture', (name, adapter: SiteAdapter) => {
  const original = fixture(name);
  const { html, report } = run(original);

  it('keeps the structure, and the adapter and its self-test still work', () => {
    expect(tags(html)).toEqual(tags(original));
    load(html);
    uninstall = installEditingShim();
    const composer = queryFirst(document, adapter.selectors.composer)!;
    expect(composer).not.toBeNull();
    expect(readComposerText(composer)).toBe('');
    expect(composer.querySelector('br')!.className).toBe('ProseMirror-trailingBreak');
    expect(queryFirst(document, adapter.selectors.submit)).not.toBeNull();
    const r = runSelfTest(document, adapter, {});
    expect(r.failing).toEqual([]);
    expect(r.groups.composer.index).toBe(0);
    expect(r.groups.submit.index).toBe(0);
    // the user message is still there, its text same-length placeholders
    const user = queryFirst(document, adapter.selectors.userMessage)!;
    expect(user.textContent.trim()).toBe('xxxxx xxxxx'); // "Hello there"
  });

  it('leaves none of the page text, and none of the comments', () => {
    expect(words(original).length).toBeGreaterThan(3);
    const text = new DOMParser().parseFromString(html, 'text/html').documentElement.textContent;
    expect(text.trim()).toMatch(/^[x\s]+$/);
    for (const w of new Set(words(original))) expect(text, w).not.toContain(w);
    for (const phrase of ['Hello there', 'Release checklist', 'Planning notes', 'Hi!'])
      expect(html, phrase).not.toContain(phrase);
    expect(html).not.toContain('RECONSTRUCTION');
    expect(html).toMatch(/^<!doctype html>\n<!-- Sanitized by scripts\/sanitize-fixture\.mjs/i);
    expect(report.textNodes).toBeGreaterThan(0);
    expect(check(html)).toEqual([]);
  });

  it('is idempotent', () => {
    expect(run(html).html).toBe(html);
  });
});

const UUID = '3f2a9c1e-7b4d-4e8a-9c2f-1a2b3c4d5e6f';
const JWT = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJDQU5BUlkifQ.CANARY-not-a-signature';
const DIRTY = `<!doctype html>
<html lang="en" data-theme="dark"><head>
<meta charset="utf-8"><meta name="csrf-token" content="fake-csrf-0123456789abcdef">
<meta property="og:title" content="Jane's private chat">
<title>Jane's private chat - Claude</title>
<link rel="stylesheet" href="/_next/static/app.css?v=123">
<style>body { color: red }</style>
<script>window.__SESSION__ = { mail: "jane@example.com", t: "${JWT}" }</script>
<script src="https://cdn.example.com/app.js?sig=abc"></script>
</head><body class="font-ui" onload="boot()">
<!-- build 2026-10-07 for org ${UUID} -->
<nav aria-label="Sidebar"><a href="/chat/${UUID}" title="Release plan for jane@example.com">Release plan</a>
<a href="/settings?tab=account">Settings</a><a href="javascript:void(0)">Menu</a>
<img src="https://avatars.example.com/u/42.png?token=abc" alt="Jane Doe"></nav>
<input type="hidden" name="org" value="${UUID}">
<main data-org-id="${UUID}">
  <div data-testid="user-message" data-message-id="${UUID}" id="msg-0123456789abcdef0123">
    <p>my key is sk-test-CANARY-sanitizer and mail jane@example.com</p></div>
  <div data-auth="${JWT}" data-user-email="jane@example.com"><p>Sure.</p></div>
  <fieldset>
    <div data-testid="chat-input" class="ProseMirror" contenteditable="true" role="textbox" aria-label="Write your prompt to Claude"><p data-placeholder="How can I help you today?"><br class="ProseMirror-trailingBreak"></p></div>
    <button aria-label="Send message" type="button" onclick="send()">Send</button>
  </fieldset>
</main></body></html>`;

describe('a dirty saved page', () => {
  const { html, report } = run(DIRTY);

  it('the check finds the leftovers in the raw page (and names them only)', () => {
    expect(check(REVIEW_DIRTY).join(' ')).not.toMatch(/jane|acme/i);
    const findings = check(DIRTY);
    expect(findings).toEqual(
      expect.arrayContaining(['script', 'event-handler', 'email', 'uuid', 'jwt', 'url-query']),
    );
    expect(findings.join(' ')).not.toContain('jane');
  });

  it('strips scripts, styles, links, comments, hidden inputs, handlers and tokens', () => {
    for (const gone of [
      '<script',
      '<style',
      '<link',
      'csrf',
      'og:title',
      'onload',
      'onclick',
      'type="hidden"',
      'build 2026',
      JWT,
      'data-auth',
      'cdn.example.com',
    ])
      expect(html, gone).not.toContain(gone);
    expect(report.elementsRemoved).toBeGreaterThanOrEqual(7);
  });

  it('removes URLs with a query string, javascript: URLs, and other hosts', () => {
    expect(html).not.toContain('/settings');
    expect(html).not.toContain('avatars.example.com');
    expect(html).not.toContain('javascript:');
  });

  it('replaces account-identifying ids consistently, so links still parse', () => {
    expect(html).not.toContain(UUID);
    expect(html).not.toContain('0123456789abcdef0123');
    load(html);
    const href = document.querySelector('nav a')!.getAttribute('href')!;
    const id = claude.conversationId(href);
    expect(id).toMatch(/^00000000-0000-4000-8000-0000000000\d\d$/);
    expect(
      document.querySelector('[data-testid="user-message"]')!.getAttribute('data-message-id'),
    ).toBe(id);
  });

  it('turns text and text-bearing attributes into same-length placeholders, keeping what the adapter matches', () => {
    for (const leak of [
      'jane',
      'Jane',
      'CANARY',
      'Release plan',
      'How can I help',
      'Write your prompt',
    ])
      expect(html, leak).not.toContain(leak);
    load(html);
    expect(document.title).toBe('xxxxxx xxxxxxx xxxx x xxxxxx');
    expect(document.querySelector('button')!.getAttribute('aria-label')).toBe('Send message');
    expect(document.querySelector('nav')!.getAttribute('aria-label')).toBe('xxxxxxx');
    expect(document.querySelector('[data-testid="chat-input"]')!.getAttribute('aria-label')).toBe(
      'xxxxx xxxx xxxxxx xx xxxxxx',
    );
    expect(document.documentElement.getAttribute('data-theme')).toBe('xxxx'); // not on the allowlist
    expect(check(html)).toEqual([]);
    uninstall = installEditingShim();
    expect(runSelfTest(document, claude, {}).failing).toEqual([]);
  });
});

// The dirty page: every leak it found in the first version's output.
const REVIEW_DIRTY = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Acme merger plan - Claude</title>
<script id="__NEXT_DATA__" type="application/json">{"props":{"email":"jane@example.com","title":"Acme merger"}}</script>
<meta name="csrf-token" content="abcdef">
</head>
<body>
<nav>
 <a href="/chat/0b5a8f8e-1c2d-4e5f-8a9b-0c1d2e3f4a5b" data-conversation-title="AcmeMergerPlanQ3">Acme merger plan</a>
 <a href="/project/acme-merger-plan">Project</a>
 <a href="/u/jane%40example.com">me</a>
 <a href="https://claude.ai/chat/abc#jane-doe-salary-notes">frag</a>
 <div data-state='{"title":"AcmeMerger","owner":"JaneDoe"}'>x</div>
 <div data-title="Project-Falcon-Layoffs">x</div>
 <span data-initials="JD" data-display="Jane_Doe">JD</span>
 <img alt="avatar" data-src="data:image/png;base64,iVBORwKGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==">
 <img src="https://claude.ai/api/files/thumbnail/jane-passport-scan.png">
 <div data-aws="AKIAIOSFODNN7EXAMPLE">k</div>
 <h2 id="heading-acme-merger-closing-date">Heading</h2>
 <a href="#acme-merger-closing-date">toc</a>
 <svg aria-label="chart"><text>Revenue 12M</text><title>Secret chart</title><foreignObject><div>inner text</div></foreignObject></svg>
 <template><p>template text jane@example.com</p></template>
 <iframe srcdoc="<p>jane@example.com</p>"></iframe>
 <textarea name="draft">my draft text</textarea>
 <input type="text" value="typed value">
 <label for="heading-acme-merger-closing-date">l</label>
 <div class="user-jane-doe">c</div>
</nav>
<main><fieldset><div data-testid="chat-input" class="ProseMirror" contenteditable="true" role="textbox"><p>draft</p></div>
<button aria-label="Send message" type="button">Send</button></fieldset></main>
</body></html>
`;
const REVIEW_LEAKS = [
  'AcmeMergerPlanQ3',
  'Project-Falcon-Layoffs',
  'Jane_Doe',
  'AcmeMerger',
  'JaneDoe',
  'AKIAIOSFODNN7EXAMPLE',
  'acme-merger-plan',
  'jane-passport-scan',
  'jane-doe-salary-notes',
  'jane%40example.com',
  'heading-acme-merger-closing-date',
  'acme-merger-closing-date',
  'data:image',
  'iVBOR',
  'user-jane-doe',
];

describe('the dirty page', () => {
  const { html } = run(REVIEW_DIRTY);

  it.each(REVIEW_LEAKS)('%s is gone', (leak) => {
    expect(html).not.toContain(leak);
  });

  it('no word from the page survives anywhere, attributes included', () => {
    expect(html).not.toMatch(
      /jane|acme|falcon|layoff|passport|salary|merger|revenue|secret|draft|typed/i,
    );
    expect(html).not.toMatch(/#|%40|@/);
  });

  it('the self-check passes the result and refuses the raw page', () => {
    expect(check(html)).toEqual([]);
    expect(check(REVIEW_DIRTY).length).toBeGreaterThan(0);
  });

  it('keeps routes, fake ids, and what the adapter needs', () => {
    load(html);
    const links = Array.from(document.querySelectorAll('nav a')).map((a) => a.getAttribute('href'));
    expect(links[0]).toBe('/chat/00000000-0000-4000-8000-000000000001');
    expect(links[1]).toMatch(/^\/project\/x+$/);
    expect(document.querySelector('h2')!.id).toBe(document.querySelector('label')!.htmlFor);
    uninstall = installEditingShim();
    expect(runSelfTest(document, claude, {}).groups.composer.state).toBe('pass');
  });

  it('is idempotent', () => {
    expect(run(html).html).toBe(html);
  });
});

// The second dirty page: what still survived.
const REVIEW_DIRTY_2 = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="description" content="Jane Doe merger notes"><meta property="og:title" content="Acme layoffs">
<title>Acme merger plan - Claude</title>
<noscript><img src="https://claude.ai/pixel/jane-doe.gif">noscript jane</noscript>
<style>.x{background:url(https://evil.example/jane.png)}</style>
</head>
<body>
<main>
 <p title="Jane's salary 120k">a</p>
 <section alt="falcon project layoffs">b</section>
 <div placeholder="Ask about Acme merger">c</div>
 <span style="background-image:url('/files/jane-passport.png')">d</span>
 <div aria-describedby="note-jane-doe note-acme-merger"><span id="note-jane-doe">e</span><span id="note-acme-merger">f</span></div>
 <div id="5550100123">g</div>
 <div data-testid="message-15551230000">h</div>
 <div class="row-15551230000 p-4">i</div>
 <div data-testid="conversation-turn-3">j</div>
 <div class="message-falcon flex">k</div>
 <div class="chat-rose-amber">l</div>
 <div data-testid="user-message-jane">m</div>
 <a href="/chat/0b5a8f8e-1c2d-4e5f-8a9b-0c1d2e3f4a5b#jane">n</a>
 <a href="/project/acme-merger-plan">o</a>
 <a href="/u/jane%40example.com">p</a>
 <div data-conversation-title="AcmeMergerPlanQ3">q</div>
 <div data-state='{"title":"AcmeMerger"}'>r</div>
 <div data-aws="AKIAIOSFODNN7EXAMPLE">s</div>
 <h2 id="heading-acme-merger-closing-date">t</h2>
 <label for="heading-acme-merger-closing-date">u</label>
 <div lang="en-janedoe">v</div>
 <div janedoe-salary="">w</div>
 <jane-doe-card>x</jane-doe-card>
 <svg><style>.a{fill:url(#jane)}</style><desc>Jane chart</desc></svg>
 <fieldset><div data-testid="chat-input" class="ProseMirror" contenteditable="true" role="textbox"><p>draft</p></div>
 <button aria-label="Send message" type="button">Send</button></fieldset>
</main>
</body></html>
`;

describe('the second dirty page', () => {
  const { html } = run(REVIEW_DIRTY_2);

  it.each([
    ['a long number in a test id', '15551230000'],
    ['a name in a language tag', 'janedoe'],
    ['a custom tag name', 'jane-doe-card'],
    ['a non-standard attribute name', 'janedoe-salary'],
  ])('%s is gone', (_, leak) => {
    expect(html).not.toContain(leak);
  });

  it('no word from the page survives, and the self-check passes the result', () => {
    expect(html).not.toMatch(/jane|acme|falcon|layoff|passport|salary|merger|5551/i);
    expect(check(html)).toEqual([]);
  });

  it('a custom element keeps its place, under a fake name', () => {
    load(html);
    expect(document.querySelector('x-el1')?.textContent).toBe('x');
  });

  it('is idempotent', () => {
    expect(run(html).html).toBe(html);
  });
});

describe('verify refuses any attribute value that is not ours, a placeholder or a fake id', () => {
  const page = (body: string) =>
    `<!doctype html>\n<html lang="en"><head><meta charset="utf-8"></head><body>${body}</body></html>`;
  it.each([
    ['a single-word data value', '<div data-title="AcmeMerger">x</div>', 'attribute'],
    ['JSON state', `<div data-state='{"t":"x"}'>x</div>`, 'attribute'],
    ['an unknown class word', '<div class="user-acme">x</div>', 'attribute'],
    ['a text-derived id', '<h2 id="heading-acme">x</h2>', 'attribute'],
    ['a path slug', '<a href="/project/acme-plan">x</a>', 'url-path'],
    ['a fragment', '<a href="/chat/x#acme">x</a>', 'url-fragment'],
    ['a percent-encoded email', '<a href="/u/x%40example.com">x</a>', 'email'],
    ['a data: URL', '<img data-src="data:image/png;base64,AAAA">', 'data-url'],
    ['an AWS-style key', '<div data-k="AKIAIOSFODNN7EXAMPLE">x</div>', 'key'],
    ['a long number in a test id', '<div data-testid="message-15551230000">x</div>', 'attribute'],
    ['a long number in a class', '<div class="row-15551230000 p-4">x</div>', 'attribute'],
    ['a name in a language tag', '<div lang="en-janedoe">x</div>', 'attribute'],
    ['a script subtag that is a name', '<div lang="en-Jane">x</div>', 'attribute'],
    ['a non-standard attribute name', '<div janedoe-salary="">x</div>', 'attribute-name'],
    ['a data attribute named after content', '<div data-janedoe="">x</div>', 'attribute-name'],
    ['a custom tag name', '<jane-doe-card>x</jane-doe-card>', 'tag-name'],
  ])('%s', (_, body, finding) => {
    expect(check(page(body))).toContain(finding);
  });

  it.each([
    [
      'our structural values',
      '<div role="textbox" contenteditable="true" class="ProseMirror" dir="ltr">x</div>',
    ],
    [
      'placeholders and fake ids',
      '<div data-title="xxxx xx" id="id3"><a href="/chat/00000000-0000-4000-8000-000000000002">x</a></div>',
    ],
    [
      "the adapters' exact pairs",
      '<button aria-label="Send message" data-testid="send-button">x</button>',
    ],
    [
      'well-formed language tags, short numbers, a fake custom element',
      '<div lang="en-US"><p lang="zh-Hant-TW" class="p-4 w-1280">x</p><x-el2>x</x-el2></div>',
    ],
  ])('passes %s', (_, body) => {
    expect(check(page(body))).toEqual([]);
  });
});

describe('the command line', () => {
  let dir = '';
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('writes the fixture and prints counts only', () => {
    dir = mkdtempSync(join(tmpdir(), 'aam-sanitize-'));
    const input = join(dir, 'saved.html');
    const output = join(dir, 'claude-new.html');
    writeFileSync(input, DIRTY);
    const res = spawnSync('node', [script, input, output], { encoding: 'utf8' });
    expect(res.status).toBe(0);
    expect(readFileSync(output, 'utf8')).toBe(run(DIRTY).html);
    expect(res.stderr).toMatch(/text nodes/);
    expect(res.stdout + res.stderr).not.toMatch(/jane|CANARY|eyJ|3f2a9c1e/i);
  });

  it('refuses to overwrite its input, and explains its usage', () => {
    dir = mkdtempSync(join(tmpdir(), 'aam-sanitize-'));
    const input = join(dir, 'saved.html');
    writeFileSync(input, DIRTY);
    const same = spawnSync('node', [script, input, input], { encoding: 'utf8' });
    expect(same.status).toBe(2);
    expect(readFileSync(input, 'utf8')).toBe(DIRTY);
    const usage = spawnSync('node', [script], { encoding: 'utf8' });
    expect(usage.status).toBe(2);
    expect(usage.stderr).toMatch(/usage/i);
  });
});
