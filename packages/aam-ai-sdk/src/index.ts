// @archangelmichael/aam-ai-sdk — Vercel AI SDK language-model middleware (ai v7, spec v4).
//
//   const model = withArchangel(openai("gpt-5"), { engine });
//
// Every prompt is judged locally before it leaves the process; flagged content is rejected,
// censored, redacted or obfuscated. Placeholders in replies — prose and tool-call arguments —
// are restored on the way back. A rejected prompt never reaches the model: the middleware answers
// with a synthesized assistant reply instead (docs/aam-plugin.md §5).
//
// Sessions: `{ aam }` makes the middleware one AAM session — every call through it shares one
// placeholder namespace and one set of originals. A module-level instance on a server therefore
// shares originals across users (user B's reply could be restored with user A's value). For a
// server, pass `{ session }` instead: a resolver from `providerOptions.archangel.session` (a key
// you choose per conversation) to an `Aam`, e.g. `sessionStore(...).get`; a call without the key
// is refused rather than sharing a session.
//
// Restore only what the middleware sent (§4.5): a reply is restored with the placeholders this call
// emitted into its prompt — the middleware re-sends history, so earlier turns' placeholders come
// back with it. A placeholder only typed by the caller is never restored. Taint (`restore.taint`,
// default on): after an injection signal in a tool result or a judged MCP tool definition, SECRET
// placeholders stay placeholders in tool-call arguments for the rest of the session. Taint does not
// stop an agent with a shell.
//
// Hybrid mode (docs/aam-plugin.md §1): an `Aam` with `hybrid` (from `loadAam()` or
// `attachHybrid()` in `@archangelmichael/aam/node`, when `remote.url` is set) judges each call locally,
// then sends the locally cleaned text — and the call's model as `target_model`
// (`anthropic/claude-…`, from the model's provider and id) — to the hosted gate, every new segment
// in one call. The stricter verdict wins; restore stays local.

import {
  Aam,
  CacheBudget,
  WITHHELD_TEXT,
  targetModel,
  type AamOptions,
  type AamRequest,
} from '@archangelmichael/aam';
import { wrapLanguageModel } from 'ai';

import { transformCallOptions, transformPrompt, transformTools } from './prompt.js';
import { restoreGenerateResult, restoreStream } from './restore.js';
import type { CallOptions, GenerateResult, Middleware, StreamResult } from './types.js';

export type { Middleware } from './types.js';

/**
 * The params objects transformParams returned for rejected prompts, with the reply to synthesize.
 * `ai` hands that same object to wrapGenerate / wrapStream; nothing in the prompt text can mark a
 * call as rejected, so a user cannot spoof one.
 */
const rejections = new WeakMap<object, string>();

export type ArchangelMiddlewareOptions =
  | {
      /** One session for every call: an existing pipeline, or the pieces to build one. */
      aam: Aam | AamOptions;
      session?: undefined;
    }
  | {
      /** The session for a call, from `providerOptions.archangel.session`. */
      session: (key: string) => Aam;
      aam?: undefined;
    };

/** Per call: the request that judged it (what it emitted), keyed by the params object `ai` passes on. */
const callRequests = new WeakMap<object, AamRequest>();

/**
 * What a `sessionStore`'s sessions may hold in judgment caches together, by default: 1 GiB, as
 * quis's `--memory`. Each session's own cache stays within `cacheBytes` (32 MiB); this bounds the
 * store whatever `max` is (1,000 sessions × 32 MiB would be about 32 GiB). Past it, the least
 * recently used sessions' oldest judgments go first.
 */
export const DEFAULT_STORE_CACHE_BYTES = 1 << 30;

/**
 * In-memory sessions keyed by your conversation id, least recently used first out (`max`), whose
 * judgment caches share one budget (`cacheBytesTotal`, default `DEFAULT_STORE_CACHE_BYTES`).
 * Pass `store.get` as `session`; `delete` a conversation when it ends.
 */
export function sessionStore(
  options: Omit<AamOptions, 'cacheBudget'> & { max?: number; cacheBytesTotal?: number },
) {
  const { max = 1000, cacheBytesTotal = DEFAULT_STORE_CACHE_BYTES, ...aamOptions } = options;
  const cacheBudget = new CacheBudget(cacheBytesTotal);
  const sessions = new Map<string, Aam>();
  return {
    get: (key: string): Aam => {
      let aam = sessions.get(key);
      if (aam) sessions.delete(key);
      else aam = new Aam({ ...aamOptions, cacheBudget, session: undefined });
      sessions.set(key, aam);
      while (sessions.size > max) {
        const oldest = sessions.keys().next().value!;
        sessions.get(oldest)!.clear(); // its cache's share goes back to the budget
        sessions.delete(oldest);
      }
      return aam;
    },
    delete: (key: string): void => {
      sessions.get(key)?.clear();
      sessions.delete(key);
    },
    get size() {
      return sessions.size;
    },
    /** The budget the sessions' judgment caches share. */
    cacheBudget,
  };
}

/**
 * `target_model` for a call (hybrid mode): the model's id, prefixed with its provider — the AI
 * SDK's provider id up to the first dot (`anthropic.messages` → `anthropic`) — and normalised as
 * every implementation does (`targetModel`). Null when it does not read as a model id.
 */
export function callTargetModel(model: { provider?: unknown; modelId?: unknown }): string | null {
  const provider = typeof model.provider === 'string' ? model.provider.split('.')[0] : '';
  return typeof model.modelId === 'string' ? targetModel(provider, model.modelId) : null;
}

function sessionKey(params: CallOptions): string | undefined {
  const value = (params.providerOptions?.archangel as { session?: unknown } | undefined)?.session;
  return typeof value === 'string' && value !== '' ? value : undefined;
}

const emptyUsage = {
  inputTokens: { total: 0, noCache: 0, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 0, text: 0, reasoning: 0 },
} as GenerateResult['usage'];

function rejectedGenerate(reply: string): GenerateResult {
  return {
    content: [{ type: 'text', text: reply }],
    finishReason: { unified: 'stop', raw: 'archangel-michael.rejected' },
    usage: emptyUsage,
    warnings: [],
  };
}

function rejectedStream(reply: string): StreamResult {
  const id = 'archangel-michael-rejection';
  return {
    stream: new ReadableStream({
      start(controller) {
        controller.enqueue({ type: 'stream-start', warnings: [] });
        controller.enqueue({ type: 'text-start', id });
        controller.enqueue({ type: 'text-delta', id, delta: reply });
        controller.enqueue({ type: 'text-end', id });
        controller.enqueue({
          type: 'finish',
          usage: emptyUsage,
          finishReason: { unified: 'stop', raw: 'archangel-michael.rejected' },
        });
        controller.close();
      },
    }),
  };
}

export function archangelMiddleware(
  options: ArchangelMiddlewareOptions,
): Middleware & { readonly aam: Aam | undefined } {
  const single =
    options.aam === undefined
      ? undefined
      : options.aam instanceof Aam
        ? options.aam
        : new Aam(options.aam);
  const resolve = (params: CallOptions): Aam => {
    if (single) return single;
    const key = sessionKey(params);
    if (key === undefined) {
      throw new Error(
        'archangel: this middleware resolves a session per call; set providerOptions.archangel.session',
      );
    }
    return options.session!(key);
  };

  // Params that did not come through transformParams emitted nothing, so nothing is restored.
  const replyRestore = (params: CallOptions) =>
    callRequests.get(params)?.restore() ?? resolve(params).restoreFor([]);

  return {
    specificationVersion: 'v4',
    aam: single,

    async transformParams({ params, model }) {
      const request = resolve(params).request({ targetModel: callTargetModel(model) });
      const walk = async (r: AamRequest) => {
        const outcome = await transformPrompt(r, params.prompt);
        if (outcome.rejected) return { outcome };
        return {
          outcome,
          tools: params.tools === undefined ? undefined : await transformTools(r, params.tools),
          providerOptions:
            params.providerOptions === undefined
              ? undefined
              : await transformCallOptions(r, params.providerOptions),
        };
      };
      // Hybrid mode: every new segment goes to the hosted gate in one call first.
      await request.gather(walk);
      const { outcome, tools, providerOptions } = await walk(request);
      if (outcome.rejected) {
        // Nothing of the original prompt survives: should anything still call the model with these
        // params, it only ever sees the withheld marker.
        const rejected: CallOptions = {
          ...params,
          prompt: [{ role: 'user', content: [{ type: 'text', text: WITHHELD_TEXT }] }],
        };
        rejections.set(rejected, outcome.reply);
        return rejected;
      }
      const transformed: CallOptions = {
        ...params,
        prompt: outcome.prompt,
        ...(params.tools === undefined ? {} : { tools }),
        ...(params.providerOptions === undefined ? {} : { providerOptions }),
      };
      callRequests.set(transformed, request);
      return transformed;
    },

    async wrapGenerate({ doGenerate, params }) {
      const reply = rejections.get(params);
      if (reply !== undefined) return rejectedGenerate(reply);
      return restoreGenerateResult(replyRestore(params), await doGenerate());
    },

    async wrapStream({ doStream, params }) {
      const reply = rejections.get(params);
      if (reply !== undefined) return rejectedStream(reply);
      const restore = replyRestore(params);
      const result = await doStream();
      return { ...result, stream: restoreStream(restore, result.stream) };
    },
  };
}

type WrapOptions = Parameters<typeof wrapLanguageModel>[0];

/** `wrapLanguageModel` with the AAM middleware applied. */
export function withArchangel(
  model: WrapOptions['model'],
  options: ArchangelMiddlewareOptions,
): ReturnType<typeof wrapLanguageModel> {
  return wrapLanguageModel({ model, middleware: archangelMiddleware(options) });
}
