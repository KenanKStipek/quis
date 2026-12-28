// The persistent "not protected" banner: shown while the adapter cannot find what it needs to
// intercept sends (the composer, or the send button once there is text), so a site redesign that
// breaks a selector is visible instead of silently letting raw text through. Same Burnished panel
// as the notice (the Burnished style: near-black glass, gilt edge, jewel verdict colors), in its own shadow root, pinned to the top.

const CSS = `
:host { all: initial; position: fixed; top: 8px; left: 50%; transform: translateX(-50%); z-index: 2147483647; width: min(760px, 94vw); display: block; }
.panel {
  box-sizing: border-box; padding: 8px 14px; font: 13px/1.45 Inter, ui-sans-serif, system-ui, sans-serif;
  color: #f4ecdc; background: #0e1016; border: 1px solid #3a3326; border-left: 3px solid #ff5d73; border-radius: 10px;
  box-shadow: inset 0 1px 0 rgb(255 255 255 / 0.07), 0 18px 40px -18px rgb(0 0 0 / 0.8);
}
.title { font-weight: 600; color: #ff5d73; }
.body { color: #c9bea8; }
`;

export interface Banner {
  show(title: string, body: string): void;
  hide(): void;
  shown(): boolean;
}

export function createBanner(doc: Document): Banner {
  let host: HTMLElement | null = null;
  return {
    show(title, body) {
      if (!host || !host.isConnected) {
        host = doc.createElement('aam-banner');
        host.setAttribute('data-aam-ignore', '');
        host.attachShadow({ mode: 'open' });
        (doc.body ?? doc.documentElement).appendChild(host);
      }
      const style = doc.createElement('style');
      style.textContent = CSS;
      const panel = doc.createElement('div');
      panel.className = 'panel';
      panel.setAttribute('role', 'alert');
      const t = doc.createElement('div');
      t.className = 'title';
      t.textContent = title;
      const b = doc.createElement('div');
      b.className = 'body';
      b.textContent = body;
      panel.append(t, b);
      host.shadowRoot!.replaceChildren(style, panel);
    },
    hide() {
      host?.remove();
      host = null;
    },
    shown: () => host !== null && host.isConnected,
  };
}
