// Reading and replacing the text of a prompt composer: a plain textarea, or a rich contenteditable
// (ProseMirror on both supported sites). Block elements become lines; ProseMirror's trailing
// <br> is not content.

const BLOCKS = new Set([
  'P',
  'DIV',
  'LI',
  'PRE',
  'BLOCKQUOTE',
  'H1',
  'H2',
  'H3',
  'H4',
  'H5',
  'H6',
  'UL',
  'OL',
]);

/** A multi-line editor: where a prompt can be typed (single-line inputs are not). */
export const EDITABLE = 'textarea, [contenteditable]:not([contenteditable="false"])';

export function isTextControl(el: Element): el is HTMLTextAreaElement | HTMLInputElement {
  return el.tagName === 'TEXTAREA' || el.tagName === 'INPUT';
}

export function readEditableText(root: Node): string {
  let out = '';
  const walk = (node: Node) => {
    for (const child of Array.from(node.childNodes)) {
      if (child.nodeType === 3) {
        out += (child as Text).data;
      } else if (child.nodeType === 1) {
        const el = child as Element;
        if (el.tagName === 'BR') {
          if (!el.classList.contains('ProseMirror-trailingBreak')) out += '\n';
        } else if (BLOCKS.has(el.tagName)) {
          if (out !== '' && !out.endsWith('\n')) out += '\n';
          walk(el);
          if (!out.endsWith('\n')) out += '\n';
        } else {
          walk(el);
        }
      }
    }
  };
  walk(root);
  return out.endsWith('\n') ? out.slice(0, -1) : out;
}

export function readComposerText(el: HTMLElement): string {
  return isTextControl(el) ? el.value : readEditableText(el);
}

function fireInput(el: HTMLElement, text: string) {
  const doc = el.ownerDocument;
  const View = doc.defaultView;
  const event = View?.InputEvent
    ? new View.InputEvent('input', { bubbles: true, inputType: 'insertText', data: text })
    : new Event('input', { bubbles: true });
  el.dispatchEvent(event);
}

/**
 * Replace the whole composer text through the editor's own input handling. Returns whether the
 * composer now reads back exactly `text`; the caller must not submit when it does not.
 *
 * Both sites send from editor state (ProseMirror / React), not from the DOM, so there is no
 * DOM-surgery fallback: rewriting nodes behind the editor's back could leave the raw text in its
 * state. If the editing commands are unavailable or refused, this fails closed. The caller still
 * re-reads the composer immediately before clicking send, after the editor has re-rendered.
 */
export function writeComposerText(el: HTMLElement, text: string): boolean {
  const doc = el.ownerDocument;
  el.focus();
  if (isTextControl(el)) {
    // React-controlled inputs track the value through the prototype's setter.
    const proto = Object.getPrototypeOf(el) as object;
    const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
    if (descriptor?.set) descriptor.set.call(el, text);
    else el.value = text;
    fireInput(el, text);
    return el.value === text;
  }
  // contenteditable: select everything and type the new text as the user would, a line at a
  // time, so the editor (ProseMirror) sees ordinary edits and updates its own state.
  const selection = doc.defaultView?.getSelection?.();
  if (!selection || typeof doc.createRange !== 'function' || typeof doc.execCommand !== 'function')
    return false;
  const range = doc.createRange();
  range.selectNodeContents(el);
  selection.removeAllRanges();
  selection.addRange(range);
  try {
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (i > 0 && !doc.execCommand('insertParagraph')) return false;
      if (line !== '' && !doc.execCommand('insertText', false, line)) return false;
      if (i === 0 && line === '' && !doc.execCommand('delete')) return false;
    }
  } catch {
    return false;
  }
  return readEditableText(el) === text;
}
