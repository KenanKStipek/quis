export const SITES: string[];
export function manifest(
  target: 'chrome' | 'firefox',
  options: { version: string; homepage: string; e2e?: boolean },
): Record<string, unknown>;
