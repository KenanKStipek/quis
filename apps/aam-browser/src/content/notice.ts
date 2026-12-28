// The inline notice: a small Burnished panel (near-black glass, gilt edge, jewel verdict colors) in a shadow root, so
// the site's CSS cannot restyle it and ours cannot leak into the site. It shows signal names,
// placeholder categories and counts — never values.

const CSS = `
:host { all: initial; display: block; }
.panel {
  box-sizing: border-box; margin: 8px 0; padding: 10px 14px; max-width: 760px;
  font: 14px/1.5 Inter, ui-sans-serif, system-ui, sans-serif; color: #f4ecdc;
  background: #0e1016; border: 1px solid #3a3326; border-left: 3px solid var(--jewel);
  border-radius: 10px;
  box-shadow: inset 0 1px 0 rgb(255 255 255 / 0.07), 0 18px 40px -18px rgb(0 0 0 / 0.8);
}
.panel[data-kind="reject"] { --jewel: #ff5d73; }
.panel[data-kind="obfuscate"] { --jewel: #5cc8f5; }
.panel[data-kind="error"] { --jewel: #f2b544; }
.title { font-weight: 600; letter-spacing: 0.01em; }
.panel[data-kind="reject"] .title { color: #ff5d73; }
.panel[data-kind="obfuscate"] .title { color: #5cc8f5; }
.panel[data-kind="error"] .title { color: #f2b544; }
.body { color: #c9bea8; margin-top: 2px; }
.mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; color: #f3d58e; }
.brand { color: #9a917f; font-size: 12px; margin-top: 6px; }
@media (prefers-reduced-motion: no-preference) { .panel { animation: rise 160ms ease-out; } }
@keyframes rise { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: none; } }
`;

export type NoticeKind = 'reject' | 'obfuscate' | 'error';

export interface Notice {
  rejected(signals: readonly string[]): void;
  /** Placeholders on screen that this tab cannot restore (§6: "unavailable", nothing persisted). */
  unavailable(): void;
  obfuscated(byCategory: Readonly<Record<string, number>>): void;
  error(message: string): void;
  hide(): void;
}

export function createNotice(doc: Document, anchor: () => HTMLElement | null): Notice {
  let host: HTMLElement | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const ensureHost = (): HTMLElement => {
    if (host && host.isConnected) return host;
    host = doc.createElement('aam-notice');
    host.setAttribute('data-aam-ignore', '');
    host.attachShadow({ mode: 'open' });
    const place = anchor();
    if (place?.parentElement) place.parentElement.insertBefore(host, place);
    else {
      host.style.cssText =
        'position:fixed;left:50%;bottom:96px;transform:translateX(-50%);z-index:2147483647;width:min(760px,92vw)';
      doc.documentElement.appendChild(host);
    }
    return host;
  };

  const render = (
    kind: NoticeKind,
    title: string,
    lines: Array<string | { mono: string }>,
    autoHideMs?: number,
  ) => {
    const el = ensureHost();
    const root = el.shadowRoot!;
    root.replaceChildren();
    const style = doc.createElement('style');
    style.textContent = CSS;
    const panel = doc.createElement('div');
    panel.className = 'panel';
    panel.setAttribute('data-kind', kind);
    panel.setAttribute('role', kind === 'reject' ? 'alert' : 'status');
    const t = doc.createElement('div');
    t.className = 'title';
    t.textContent = title;
    panel.appendChild(t);
    for (const line of lines) {
      const b = doc.createElement('div');
      b.className = 'body';
      if (typeof line === 'string') b.textContent = line;
      else {
        const m = doc.createElement('span');
        m.className = 'mono';
        m.textContent = line.mono;
        b.appendChild(m);
      }
      panel.appendChild(b);
    }
    const brand = doc.createElement('div');
    brand.className = 'brand';
    brand.textContent = 'Archangel Michael · judged on this device';
    panel.appendChild(brand);
    root.append(style, panel);
    clearTimeout(timer);
    if (autoHideMs) timer = setTimeout(() => api.hide(), autoHideMs);
  };

  const api: Notice = {
    rejected(signals) {
      render('reject', 'Archangel Michael rejected this prompt.', [
        'It never reached the model. Edit the prompt and try again.',
        { mono: `Signals: ${signals.join(', ')}` },
      ]);
    },
    unavailable() {
      render(
        'obfuscate',
        "Some placeholders on this page can't be restored.",
        ['Their originals were never stored, so they were lost when this page was reloaded.'],
        10000,
      );
    },
    obfuscated(byCategory) {
      const parts = Object.entries(byCategory).map(([c, n]) => `${c} ×${n}`);
      render(
        'obfuscate',
        'Sensitive values were replaced before sending.',
        [{ mono: parts.join(', ') }],
        6000,
      );
    },
    error(message) {
      render('error', 'Archangel Michael could not judge this prompt.', [
        message,
        'Nothing was sent.',
      ]);
    },
    hide() {
      clearTimeout(timer);
      host?.remove();
      host = null;
    },
  };
  return api;
}
