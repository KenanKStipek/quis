// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { readComposerText, readEditableText, writeComposerText } from '../src/content/composer.js';
import { installEditingShim } from './helpers.js';

let uninstall: () => void;
beforeEach(() => (uninstall = installEditingShim()));
afterEach(() => uninstall());

function editable(html: string): HTMLElement {
  document.body.innerHTML = `<div id="c" contenteditable="true">${html}</div>`;
  return document.getElementById('c')!;
}

describe('composer text', () => {
  it('reads paragraphs as lines and ignores the ProseMirror trailing break', () => {
    expect(
      readEditableText(
        editable('<p>one</p><p>two</p><p><br class="ProseMirror-trailingBreak"></p>'),
      ),
    ).toBe('one\ntwo');
    expect(readEditableText(editable('<p>a<br>b</p><p><br></p><p>c</p>'))).toBe('a\nb\n\nc');
    expect(readEditableText(editable('just text'))).toBe('just text');
    expect(readEditableText(editable('<p><br class="ProseMirror-trailingBreak"></p>'))).toBe('');
  });

  it('writes multi-line text into a contenteditable and reads it back', () => {
    const el = editable('<p>old</p>');
    expect(writeComposerText(el, 'line one\n\nline three')).toBe(true);
    expect(readComposerText(el)).toBe('line one\n\nline three');
  });

  it('fails closed, touching nothing, when the editing commands are unavailable', () => {
    uninstall();
    const el = editable('<p>old</p>');
    expect(writeComposerText(el, 'new')).toBe(false);
    expect(el.innerHTML).toBe('<p>old</p>');
  });

  it('fires an input event so the page notices the change', () => {
    const el = editable('<p>old</p>');
    let fired = 0;
    el.addEventListener('input', () => fired++);
    writeComposerText(el, 'new');
    expect(fired).toBeGreaterThan(0);
  });

  it('writes into a textarea through the native setter', () => {
    document.body.innerHTML = '<textarea id="t">old</textarea>';
    const t = document.getElementById('t') as HTMLTextAreaElement;
    let seen = '';
    t.addEventListener('input', () => (seen = t.value));
    expect(writeComposerText(t, 'new SECRET_1')).toBe(true);
    expect(readComposerText(t)).toBe('new SECRET_1');
    expect(seen).toBe('new SECRET_1');
  });
});
