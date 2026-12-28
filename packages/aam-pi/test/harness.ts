// A fake pi that records handlers/commands and plays the part of the agent loop.

import { resolveConfig, type AamConfig, type Engine } from '@archangelmichael/aam';
import { MockObfuscatingEngine } from '@archangelmichael/aam/testing';

import { createAamExtension, type AamPiOptions, type PiAPI, type PiMessage } from '../src/index.js';

type Handler = (event: any, ctx: any) => unknown;

export interface HarnessOptions {
  failMode?: 'closed' | 'open';
  config?: AamConfig;
  engine?: Engine;
  summarizers?: AamPiOptions['summarizers'];
  piLocator?: AamPiOptions['piLocator'];
  /** What `pi.getSettings()` returns; without it the fake pi has no `getSettings` (an older pi). */
  settings?: unknown;
  /** Hybrid mode's hosted gate (an in-process mock). */
  hybrid?: AamPiOptions['hybrid'];
  /** Judgment memory (a scratch directory, a stub quis or none). */
  memory?: AamPiOptions['memory'];
  /** Where AAM counts its own work (a scratch directory); unset: it doesn't. */
  activity?: AamPiOptions['activity'];
  /** The team this computer follows (a stand-in for quis); unset: none is asked for. */
  team?: AamPiOptions['team'];
  /** pi's run mode (`ctx.mode`); unset: an older pi, which has `hasUI` only. */
  mode?: 'tui' | 'rpc' | 'json' | 'print';
  /** pi's session manager as judgment memory reads it: the id, the file, a fork's parent file. */
  session?: { id: string; file?: string; parentSession?: string };
  /** Subagent protection (pi-subagents); unset: off. `undefined`: as a caller-built extension that didn't ask. */
  subagents?: AamPiOptions['subagents'];
  /** The extension's role: a pi session (default) or a subagent pi-subagents started. */
  role?: AamPiOptions['role'];
  /** What `pi.getAllTools()` / `pi.getCommands()` return; without them the fake pi has neither. */
  tools?: unknown[];
  piCommands?: unknown[];
  /**
   * The person at pi's dialogs: what they pick of the options (undefined: they close it). Unset: a
   * person who always says yes, this once. `null`: this pi has no dialogs.
   */
  person?: ((question: Question) => string | undefined | Promise<string | undefined>) | null;
}

/** A dialog as the person gets it. */
export interface Question {
  title: string;
  options: string[];
  opts: { signal?: AbortSignal; blockedKind?: string; timeout?: number } | undefined;
}

/** A locator that finds no pi (the tests never load the pi that may be running them). */
export const NO_PI: NonNullable<AamPiOptions['piLocator']> = {
  entry: undefined,
  env: {},
  resolve: () => {
    throw new Error('ERR_MODULE_NOT_FOUND');
  },
  importSpecifier: async () => {
    throw new Error('ERR_MODULE_NOT_FOUND');
  },
};

export async function harness(options: HarnessOptions = {}) {
  const engine = (options.engine ?? new MockObfuscatingEngine()) as MockObfuscatingEngine;
  const handlers = new Map<string, Handler[]>();
  const commands = new Map<string, (args: string, ctx: any) => Promise<void>>();
  const notices: string[] = [];
  const statuses: (string | undefined)[] = [];
  let aborts = 0;
  const questions: Question[] = [];
  const person = options.person === undefined ? () => 'Yes, this once' : options.person;
  const ctx = {
    hasUI: options.mode === undefined || options.mode === 'tui' || options.mode === 'rpc',
    ...(options.mode ? { mode: options.mode } : {}),
    ui: {
      notify: (m: string) => void notices.push(m),
      setStatus: (_k: string, t: string | undefined) => void statuses.push(t),
      ...(person === null
        ? {}
        : {
            select: async (title: string, choices: string[], opts?: Question['opts']) => {
              const question = { title, options: choices, opts };
              questions.push(question);
              return person(question);
            },
          }),
    },
    model: { provider: 'mock', id: 'mock-1' },
    thinkingLevel: 'off',
    modelRegistry: { streamSimple: () => ({ result: async () => ({}) }) },
    abort: () => void aborts++,
    ...(options.session
      ? {
          sessionManager: {
            getSessionId: () => options.session!.id,
            getSessionFile: () => options.session!.file,
            getHeader: () => ({ parentSession: options.session!.parentSession }),
          },
        }
      : {}),
  };
  const pi: PiAPI = {
    on(event, handler) {
      handlers.set(event, [...(handlers.get(event) ?? []), handler]);
    },
    registerCommand(name, opts) {
      commands.set(name, opts.handler);
    },
    ...('settings' in options ? { getSettings: () => structuredClone(options.settings) } : {}),
    ...(options.tools ? { getAllTools: () => options.tools! } : {}),
    ...(options.piCommands ? { getCommands: () => options.piCommands! } : {}),
  };
  const config =
    options.config ?? resolveConfig({ flags: { failMode: options.failMode ?? 'closed' } });
  await createAamExtension({
    engine,
    config,
    summarizers: options.summarizers,
    piLocator: options.piLocator ?? NO_PI,
    hybrid: options.hybrid,
    memory: options.memory,
    activity: options.activity,
    team: options.team,
    // Unset: off (a test about subagent protection says what it wants, `undefined` included).
    subagents: 'subagents' in options ? options.subagents : false,
    ...(options.role ? { role: options.role } : {}),
  })(pi);
  const emit = async (event: string, payload: any) => {
    let result: any;
    for (const h of handlers.get(event) ?? []) {
      result = (await h(payload, ctx)) ?? result;
      if (event === 'tool_call' && result?.block === true) break; // as pi's runner
    }
    return result;
  };
  return {
    engine,
    emit,
    commands,
    notices,
    statuses,
    questions,
    ctx,
    handlers,
    aborts: () => aborts,
  };
}

export const user = (text: string): PiMessage => ({ role: 'user', content: text, timestamp: 1 });
