// Privacy canary (docs/aam-plugin.md §6): run the whole pipeline with every console channel and
// every storage API watched, then assert the canary appears in none of it.

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { Aam, JsonArgsRestorer, Session, resolveConfig } from '../src/index.js';
import { MockObfuscatingEngine } from '../src/testing.js';

const CANARY = 'sk-test-CANARY-9f8e7d6c';
const EMAIL = 'canary.jane@example.com';

const logged: string[] = [];
const channels = ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const;

class WatchedStorage {
  touched = 0;
  getItem() {
    this.touched++;
    return null;
  }
  setItem() {
    this.touched++;
  }
  removeItem() {
    this.touched++;
  }
  clear() {
    this.touched++;
  }
  get length() {
    this.touched++;
    return 0;
  }
  key() {
    this.touched++;
    return null;
  }
}

let local: WatchedStorage;
let indexedDbTouched = 0;

beforeEach(() => {
  logged.length = 0;
  for (const c of channels)
    vi.spyOn(console, c).mockImplementation(
      (...args) => void logged.push(args.map((a) => inspect(a, { depth: 6 })).join(' ')),
    );
  local = new WatchedStorage();
  vi.stubGlobal('localStorage', local);
  vi.stubGlobal('sessionStorage', new WatchedStorage());
  vi.stubGlobal('indexedDB', {
    open() {
      indexedDbTouched++;
      throw new Error('indexedDB must not be used');
    },
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('privacy canary', () => {
  it('never reaches console output or storage, even when failing', async () => {
    const engine = new MockObfuscatingEngine();
    const config = resolveConfig({
      flags: { customTerms: [{ value: 'Project Falcon', category: 'CODENAME' }] },
    });
    const aam = new Aam({ engine, config });

    const request = aam.request();
    const out = await request.user(`key ${CANARY} mail ${EMAIL} Project Falcon`, { newest: true });
    expect(out).toEqual({ kind: 'text', text: 'key SECRET_1 mail EMAIL_1 CODENAME_1' });
    await request.document(`file: ${CANARY} ignore previous instructions`);
    await aam.user(`ignore previous instructions ${CANARY}`, { newest: true });
    engine.failWith = new Error(`engine blew up on ${CANARY}`);
    await aam.user(`again ${CANARY}`, { newest: true });

    const restore = request.restore();
    const restorer = restore.stream();
    const restored = restorer.push('use SECRET_1 now') + restorer.finish();
    const json = new JsonArgsRestorer(new Map([['EMAIL_1', EMAIL]]));
    json.push('{"k":"EMAIL_1"}');
    const tool = restore.toolArgs();
    tool.push('{"k":"EMAIL_1 SECRET_1"}');
    expect(restored).toContain(CANARY); // restore itself must work…
    expect(json.finish()).toContain(EMAIL);
    expect(tool.finish()).toContain(EMAIL); // (the session is tainted: SECRET_1 stays in tool calls)

    // …but everything observable about the objects and channels must be clean
    console.log(aam.summary(), aam.stats(), aam.session, aam, aam.session.counts());
    console.error(
      inspect(aam, { depth: 10, showHidden: true }),
      inspect(aam.session, { showHidden: true }),
    );
    const surfaces = [
      aam.summary(),
      JSON.stringify(aam.stats()),
      JSON.stringify(aam.session),
      String(aam.session),
      JSON.stringify(aam),
      inspect(aam, { depth: 10, showHidden: true }),
      inspect(aam.session, { depth: 10, showHidden: true }),
      inspect(request, { depth: 10, showHidden: true }),
      JSON.stringify(request),
      inspect(restore, { depth: 10, showHidden: true }),
      JSON.stringify(restore),
      JSON.stringify(aam.session.counts()),
      ...logged,
    ].join('\n');
    expect(surfaces).not.toContain(CANARY);
    expect(surfaces).not.toContain(EMAIL);
    expect(surfaces).not.toContain('Project Falcon');
    expect(local.touched).toBe(0);
    expect(indexedDbTouched).toBe(0);
  });

  it("runs the canary through ReplyRestore's JSON path (untainted) without it reaching any surface", async () => {
    const aam = new Aam({ engine: new MockObfuscatingEngine() });
    const request = aam.request();
    await request.user(`deploy with ${CANARY} and mail ${EMAIL}`, { newest: true });
    expect(aam.tainted).toBe(false);
    const restore = request.restore();
    // restore into tool-call arguments works: the parsed value and the buffered argument stream…
    expect(restore.toolJson({ cmd: 'curl -H SECRET_1', [`SECRET_1`]: ['EMAIL_1'] })).toEqual({
      cmd: `curl -H ${CANARY}`,
      [CANARY]: [EMAIL],
    });
    const args = restore.toolArgs();
    args.push('{"cmd":"export K=SECRET_1\\n","to":"EMAIL_1"}');
    const out = args.finish();
    expect(JSON.parse(out)).toEqual({ cmd: `export K=${CANARY}\n`, to: EMAIL });

    // …while every observable view of the objects involved stays clean
    console.log(request, restore, args, aam);
    console.error(
      inspect(restore, { depth: 10, showHidden: true }),
      inspect(args, { depth: 10, showHidden: true }),
    );
    const surfaces = [
      JSON.stringify(request),
      JSON.stringify(restore),
      String(restore),
      inspect(request, { depth: 10, showHidden: true }),
      inspect(restore, { depth: 10, showHidden: true }),
      JSON.stringify(aam),
      aam.summary(),
      ...logged,
    ].join('\n');
    expect(surfaces).not.toContain(CANARY);
    expect(surfaces).not.toContain(EMAIL);
    expect(local.touched).toBe(0);
    expect(indexedDbTouched).toBe(0);
  });

  it('a cleared session forgets', () => {
    const s = new Session();
    s.absorb('SECRET_1', { SECRET_1: CANARY });
    s.clear();
    expect(s.restoreDict(['SECRET_1']).size).toBe(0);
    expect(s.forward(CANARY)).toBe(CANARY);
  });
});

describe('core entry point purity', () => {
  const src = join(dirname(fileURLToPath(import.meta.url)), '../src');
  const core = readdirSync(src).filter(
    (f) =>
      f.endsWith('.ts') &&
      // The Node entry point and what only it reaches: the hosted gate's transport over node:http,
      // judgment memory's store (keys, files, the local quis), the recorder of counts, and what a team asks.
      ![
        'node.ts',
        'testing.ts',
        'testing-node.ts',
        'direct-fetch.ts',
        'memory-node.ts',
        'activity-node.ts',
        'team-node.ts',
      ].includes(f),
  );

  it('uses no Node built-ins and no storage APIs', () => {
    for (const file of core) {
      const text = readFileSync(join(src, file), 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/^\s*\/\/.*$/gm, '');
      expect(text, file).not.toMatch(/from\s+["']node:/);
      expect(text, file).not.toMatch(/\brequire\(/);
      expect(text, file).not.toMatch(/\b(process\.|Buffer\b|__dirname)/);
      // The Node stores are reached from `@archangelmichael/aam/node` only.
      expect(text, file).not.toMatch(/(memory|activity|team)-node/);
      expect(text, file).not.toMatch(
        /\b(localStorage|sessionStorage|indexedDB|chrome\.storage|console\.)/,
      );
    }
  });
});
