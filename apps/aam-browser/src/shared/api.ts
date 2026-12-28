// Promise-style access to the WebExtension API in Chrome (`chrome`) and Firefox (`browser`).

type Ext = typeof chrome;

export function ext(): Ext {
  const g = globalThis as unknown as { browser?: Ext; chrome?: Ext };
  const api = g.browser ?? g.chrome;
  if (!api) throw new Error('no WebExtension API');
  return api;
}
