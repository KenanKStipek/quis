// The engine adapter (docs/aam-plugin.md §2, §3): every call into gate-core goes through this
// module, so an engine change lands in one file. Today the engine is gate-core compiled to
// wasm32 (wasm/aam_engine.wasm) behind a JSON-in/JSON-out C ABI. The `Engine` interface is
// async; hybrid mode (§1) is a second stage after it — the hosted gate, fed the locally cleaned
// text — in the pipeline (aam.ts, hosted.ts), not in the engine.
//
// RADIOACTIVE: verdict maps are returned to the caller and nowhere else. This module never logs.

export type PolicyId = 'default' | 'aam.user' | 'aam.document' | (string & {});

export type Action = 'allow' | 'reject' | 'censor' | 'redact' | 'obfuscate';

export interface CustomTerm {
  value: string;
  category: string;
}

export interface Signal {
  category: string;
  name: string;
  /** UTF-8 byte span `[start, end)` into the prompt as sent, when the heuristic is span-based. */
  span: [number, number] | null;
  score: number;
}

export interface JudgeRequest {
  text: string;
  policy: PolicyId;
  customTerms?: readonly CustomTerm[];
  /** Personal names (`signals.names: on`): the experimental opt-in, off unless `true`. */
  names?: boolean;
  /**
   * `text` is what a tool brought back from the web: every HTML comment in it is censored too, as a
   * browser reads them (one that ends in `--!>`, and one that never ends, to the end of the text), since
   * a person reading the page sees none. Off unless `true`; an engine that can't must throw.
   */
  page?: boolean;
  /**
   * Signals of personal data (`PII_KINDS` in team.ts) that are found and left alone, whatever else the
   * text holds: a team leaves the kind to each person, and this one turned it off. Any other name is
   * ignored. An engine that can't do it masks them, which is the safe side.
   */
  signalsOff?: readonly string[];
}

export interface Verdict {
  action: Action;
  riskScore: number;
  signals: Signal[];
  /** `null` on reject. */
  outputPrompt: string | null;
  /** placeholder → original; non-null only when spans were obfuscated. Radioactive. */
  obfuscationMap: Record<string, string> | null;
  policyId: string;
  policyVersion: string;
  /**
   * placeholder → the categories of every match its original is the union of, its own included,
   * sorted, for each placeholder whose members are more than its own category (docs/aam-plugin.md
   * §4.5); one not listed is its own category alone. Names only, kept like the map. Absent from an
   * engine that doesn't report them.
   */
  members?: Record<string, string[]>;
}

/**
 * What a shell command does with what stands in it (gate-core's `look`, docs/aam-plugin.md §4.5). It never
 * says that a command is safe to run, only where it can send things.
 */
export interface Look {
  /** It sends nothing off this computer: the engine has read all of it and knows every program in it. */
  stays: boolean;
  /**
   * The other computers it names, as far as they are found, for a person to read. Where `lasting` is `to`,
   * those it goes to and no others: not an address that stands in the data.
   */
  hosts: string[];
  /**
   * What a yes for the rest of a session may hold for, beside the value it was given for: `to` where the
   * engine knows where every program in the command sends things, commands that `begin` with these words,
   * a database's program (`pg_dump`) as long as it works `here`, or this same command.
   */
  lasting: { to: string[] } | { begin: string } | { here: string } | 'same';
}

/**
 * What a command could take with it although no value stands in it (gate-core's `carries`,
 * docs/aam-plugin.md §4.5): `curl --data-binary @.env https://…` needs none. No file is opened.
 */
export interface Carries {
  /** It is recognised as reaching another computer. Where it isn't, only `scripts` is told. */
  network: boolean;
  /** The files and folders it names that hold secrets by their name or place. */
  files: string[];
  /** Such files that it only loads as settings (`source .env`). */
  loaded: string[];
  /**
   * Beside those: the programs it goes to other computers by, where the name of each says where (`aws`) and
   * nothing else in it could go anywhere.
   */
  services: string[];
  /** Other files it names, or what may be one: for whoever may look into them. */
  others: string[];
  /** Those of its arguments that count if they are a folder with a file of the list directly in it. */
  folders: string[];
  /** The names it leaves out of such a folder. */
  without: string[];
  /** The environment goes into it, whole. */
  environment: boolean;
  /** Whose login it reads. */
  logins: string[];
  /** The scripts it runs. */
  scripts: string[];
}

export interface Engine {
  /** Identifies the engine build, e.g. `gate-core/wasm abi1`. */
  readonly name: string;
  judge(request: JudgeRequest): Promise<Verdict>;
  /**
   * Look at a command as it will run, with the real values in it: one that bash, zsh or a POSIX shell gets.
   * `undefined`, or no such function: this engine reads no commands, and nothing is known of it.
   */
  look?(command: string): Look | undefined;
  /** What a command could take with it. `folder`: where it runs. `undefined`: as `look`. */
  carries?(command: string, folder?: string): Carries | undefined;
  /** Which of the files `names` hold secrets by their name, but for those that `without` leaves out. */
  secretNames?(names: readonly string[], without?: readonly string[]): string[];
}

/** The signal of a text the engine failed on: refused whatever `failMode` says. */
export const ENGINE_ERROR_SIGNAL = 'engine.error';

/**
 * The engine failed on a text (a trap, an answer that doesn't fit the text). Whatever an `Engine`
 * throws counts as this: the text is refused whatever `failMode` says, since the same text fails
 * every time, and `open` would let whoever finds one past judging.
 */
export class EngineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EngineError';
  }
}

/**
 * There is no engine to ask: it can't be loaded, can't be reached, or didn't answer in time. The
 * only failure of an `Engine` that `failMode: 'open'` passes a text after, so throw it for nothing
 * that a text can cause.
 */
export class EngineUnavailable extends EngineError {
  constructor(message: string) {
    super(message);
    this.name = 'EngineUnavailable';
  }
}

/** Where the wasm bytes come from. Node: see `loadEngine` in `@archangelmichael/aam/node`. */
export type WasmSource =
  | WebAssembly.Module
  | BufferSource
  | Response
  | PromiseLike<WebAssembly.Module | BufferSource | Response>;

const ABI_VERSION = 5;

/** One of the engine's functions: a request in linear memory, the length of its answer. */
type Ask = (this: void, ptr: number, len: number) => number;

interface Exports {
  memory: WebAssembly.Memory;
  aam_abi_version(): number;
  aam_alloc(len: number): number;
  aam_free(ptr: number, len: number): void;
  readonly aam_judge: Ask;
  /** Not in an engine from before 2026-12-26. */
  readonly aam_look?: Ask;
  readonly aam_carries?: Ask;
  aam_result_ptr(): number;
  aam_clear_result(): void;
  aam_build_id(): number;
}

/** `String.prototype.toWellFormed` (ES2024): lone surrogates become U+FFFD. What the engine judges. */
export function wellFormed(text: string): string {
  const s = text as string & { toWellFormed?: () => string };
  return typeof s.toWellFormed === 'function'
    ? s.toWellFormed()
    : text.replace(
        /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g,
        '\uFFFD',
      );
}

async function compile(source: WasmSource): Promise<WebAssembly.Module> {
  const resolved = await source;
  if (resolved instanceof WebAssembly.Module) return resolved;
  if (typeof Response !== 'undefined' && resolved instanceof Response) {
    return typeof WebAssembly.compileStreaming === 'function'
      ? WebAssembly.compileStreaming(resolved)
      : WebAssembly.compile(await resolved.arrayBuffer());
  }
  return WebAssembly.compile(resolved as BufferSource);
}

function instantiate(module: WebAssembly.Module): Exports {
  const instance = new WebAssembly.Instance(module, {});
  const exports = instance.exports as unknown as Exports;
  if (typeof exports.aam_abi_version !== 'function' || exports.aam_abi_version() !== ABI_VERSION) {
    throw new EngineError(`engine wasm ABI mismatch (expected ${ABI_VERSION})`);
  }
  return exports;
}

interface WireVerdict {
  action: Action;
  risk_score: number;
  signals: Signal[];
  output_prompt: string | null;
  obfuscation_map?: Record<string, string> | null;
  policy_id: string;
  policy_version: string;
  members?: Record<string, string[]>;
  error?: string;
}

/** gate-core's `MAX_CUSTOM_TERM_BYTES` for a term's category: no config may name a longer one. */
export const MAX_TERM_CATEGORY_BYTES = 256;

const utf8 = new TextEncoder();
/** A string's length in UTF-8 bytes, as gate-core counts its limits. */
export function utf8Bytes(text: string): number {
  return utf8.encode(text).length;
}

export class WasmEngine implements Engine {
  readonly name = `gate-core/wasm abi${ABI_VERSION}`;
  /** The input hash the binary was built from (packages/aam/scripts/wasm-stamp.mjs), or "dev". */
  readonly buildId: string;
  readonly #module: WebAssembly.Module;
  #exports: Exports;
  readonly #encoder = new TextEncoder();
  readonly #decoder = new TextDecoder('utf-8', { fatal: true });

  private constructor(module: WebAssembly.Module) {
    this.#module = module;
    this.#exports = instantiate(module);
    const ex = this.#exports;
    const len = ex.aam_build_id();
    this.buildId = new TextDecoder().decode(
      new Uint8Array(ex.memory.buffer, ex.aam_result_ptr(), len),
    );
    ex.aam_clear_result();
  }

  static async create(source: WasmSource): Promise<WasmEngine> {
    return new WasmEngine(await compile(source));
  }

  // `async` on purpose: a throw inside becomes a rejection, as the interface promises.
  // oxlint-disable-next-line typescript/require-await
  async judge(request: JudgeRequest): Promise<Verdict> {
    return this.judgeSync(request);
  }

  /** Synchronous judging (the wasm call is synchronous). */
  judgeSync(request: JudgeRequest): Verdict {
    // gate-core's term limit, which every config keeps: refused here for a config built in code
    // (categories are ASCII; the error names the rule, never a value).
    if ((request.customTerms ?? []).some((t) => utf8Bytes(t.category) > MAX_TERM_CATEGORY_BYTES))
      throw new EngineError(`a custom term category is over ${MAX_TERM_CATEGORY_BYTES} bytes`);
    // A lone surrogate would reach serde_json as an invalid `\ud83d` escape: judge it as U+FFFD.
    const body = this.#encoder.encode(
      JSON.stringify({
        text: wellFormed(request.text),
        policy: request.policy,
        custom_terms: (request.customTerms ?? []).map((t) => ({
          value: wellFormed(t.value),
          category: t.category,
        })),
        names: request.names === true,
        page: request.page === true,
        signals_off: request.signalsOff ?? [],
      }),
    );
    const wire = this.#ask(body, this.#exports.aam_judge) as WireVerdict;
    if (wire.error !== undefined) throw new EngineError(wire.error);
    return {
      action: wire.action,
      riskScore: wire.risk_score,
      signals: wire.signals,
      outputPrompt: wire.output_prompt,
      obfuscationMap: wire.obfuscation_map ?? null,
      policyId: wire.policy_id,
      policyVersion: wire.policy_version,
      ...(wire.members !== undefined ? { members: wire.members } : {}),
    };
  }

  look(command: string): Look | undefined {
    return this.#reads<Look>(this.#exports.aam_look, { command: wellFormed(command) });
  }

  carries(command: string, folder?: string): Carries | undefined {
    const request = {
      command: wellFormed(command),
      ...(folder === undefined ? {} : { folder: wellFormed(folder) }),
    };
    return this.#reads<Carries>(this.#exports.aam_carries, request);
  }

  secretNames(names: readonly string[], without: readonly string[] = []): string[] {
    const request = { names: names.map(wellFormed), without: without.map(wellFormed) };
    return this.#reads<{ secret: string[] }>(this.#exports.aam_carries, request)?.secret ?? [];
  }

  /** An answer about a command; `undefined` from an engine that reads none, or that failed on this one. */
  #reads<T>(fn: Ask | undefined, request: object): T | undefined {
    if (fn === undefined) return undefined;
    try {
      const wire = this.#ask(this.#encoder.encode(JSON.stringify(request)), fn) as T & {
        error?: string;
      };
      return wire.error === undefined ? wire : undefined;
    } catch {
      return undefined;
    }
  }

  /** What the engine answers to `body`, which is zeroed; a trap is an `EngineError`. */
  #ask(body: Uint8Array, fn: Ask): unknown {
    try {
      return this.#call(body, fn);
    } catch (e) {
      // A trap (panic = abort) leaves linear memory in an unknown state: start from a fresh instance.
      this.#exports = instantiate(this.#module);
      throw new EngineError(`engine trapped: ${e instanceof Error ? e.name : 'unknown error'}`);
    } finally {
      body.fill(0);
    }
  }

  #call(body: Uint8Array, fn: Ask): unknown {
    const ex = this.#exports;
    const ptr = ex.aam_alloc(body.length);
    try {
      new Uint8Array(ex.memory.buffer, ptr, body.length).set(body); // re-read: alloc may grow memory
      const len = fn(ptr, body.length);
      try {
        const out = new Uint8Array(ex.memory.buffer, ex.aam_result_ptr(), len);
        return JSON.parse(this.#decoder.decode(out));
      } finally {
        ex.aam_clear_result(); // zeroes the answer (a verdict's map included) in linear memory
      }
    } finally {
      ex.aam_free(ptr, body.length); // zeroes the request
    }
  }
}

export function createWasmEngine(source: WasmSource): Promise<WasmEngine> {
  return WasmEngine.create(source);
}
