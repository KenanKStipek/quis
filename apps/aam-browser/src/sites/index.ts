import { chatgpt } from './chatgpt.js';
import { claude } from './claude.js';
import { fixture } from './fixture.js';
import type { SiteAdapter } from './types.js';

export type { SiteAdapter, SiteSelectors } from './types.js';
export { chatgpt, claude };

declare const __AAM_E2E__: boolean | undefined;

export function adapters(): SiteAdapter[] {
  return typeof __AAM_E2E__ !== 'undefined' && __AAM_E2E__
    ? [chatgpt, claude, fixture]
    : [chatgpt, claude];
}

export function adapterFor(
  hostname: string,
  list: SiteAdapter[] = adapters(),
): SiteAdapter | undefined {
  return list.find((a) => a.hostnames.includes(hostname));
}

export function queryFirst(root: ParentNode, selectors: string[]): HTMLElement | null {
  for (const selector of selectors) {
    const el = root.querySelector<HTMLElement>(selector);
    if (el) return el;
  }
  return null;
}
