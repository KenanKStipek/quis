// Quis ut Deus — the quis plugin's mod (Claude Code 2.1.287 or later, the CLI
// and the Desktop app's Code tab). It drives `quis sidecar`, which holds this
// session's placeholder map in its own memory, and judges what this session
// sends the model on the channels a mod can rewrite:
//
// - prompt.submit: the typed prompt becomes placeholders, or is dropped with
//   the rejection text (signal names only); one a program wrote is judged as a
//   document, its attack phrases cut and the rest sent on;
// - prompt.attachment and prompt.context: reminders and context are judged as
//   documents;
// - tool.describe: MCP tool descriptions are judged;
// - tool.call: placeholders in the arguments are restored before the tool
//   runs (by the restore policy), and the result is judged as a document
//   before the model reads it. A call that would write quis's own text into a
//   file or a command (a placeholder quis keeps back, or one from before a
//   resume or a restart, whose value is gone; a `[REDACTED]` quis made) is
//   not run, and the model is told why;
// - ui.render (AssistantMessage, UserMessage): placeholders are restored on
//   the terminal's screen only; the transcript keeps them, and a surface that
//   may draw elsewhere (the mobile app, the Desktop app, an editor) gets them
//   as they are.
//
// It covers those channels, not every byte of the outgoing request (a mod
// cannot change it), so there is no allowlist and no withheld-unknown rule as
// in the proxy. When the session is routed through a live quis proxy, which
// covers every byte, the mod stands down.
//
// It stands aside, doing nothing, where quis says so when the session starts:
// inside a host that already protects it (AAM for pi), in a folder quis's
// config excludes, or while quis is paused. Only the session's first sidecar
// is asked (`--session-start`); it answers and exits. The decision is kept,
// content-free, in Claude Code's `$.state`, so a fresh copy of this module
// never asks again, and a sidecar started again later never stands aside. A
// decision that cannot be read protects.
//
// Everything it sends the sidecar is sealed with ChaCha20-Poly1305 under a key
// made here for each sidecar and handed over once, on its standard input, so
// a process that takes the socket's place learns nothing and cannot answer;
// an answer that does not authenticate blocks the session. Binary data
// (images, PDFs, blobs) never leaves this process, and a text over the
// sidecar's max_segment_bytes is withheld here, as every AAM port does.
//
// No session is bound at a session's start: there the sidecar begins without
// the transcript, and a session that goes on with one begins again, with it,
// at the first event that has a session. What Claude Code asks for before
// that and asks again later (context) is judged meanwhile; nothing else is.
//
// It fails closed: with no sidecar (quis missing, stopped, a protocol
// mismatch, its connection refused or tampered with) a prompt is dropped,
// never sent raw; a tool call asks or is refused (egress_guard); a document is
// withheld. A sidecar that stops is started again once; after that the
// session stays blocked, with a notice. Placeholder names the model may hold
// are never issued again by a new sidecar. In Claude Code's own `$.state`,
// which outlives a reload of this code, the mod keeps the highest number of
// each category its sidecar issued (`issued`), the names in emittable
// categories of the texts it passed on outside the transcript (category and
// numbers, never text), and whether those ever overflowed their bound. Names
// in a category not learnt yet wait in its memory only. Every sidecar begins
// above the marks, reserves those names (kept and waiting) and the
// transcript's exactly, and is tainted for literals after an overflow; on
// every begin but the session's first, Claude Code is asked to re-ask what it
// cached. Nothing here keeps an original: restored text goes straight to the
// screen or the tool.

import { chacha20poly1305 } from './vendor/noble-ciphers/chacha.js';

const PROTOCOL = 2;
const WITHHELD = '[withheld by Archangel Michael]';
const TOO_LARGE = 'aam.segment_too_large';
// What quis writes over an attack it cuts out of a document (where it doesn't delete it).
const CENSORED = '[REDACTED]';
const MAX_RESTARTS = 1;
const HELLO_MS = 10000;
const PROMPT_MS = 8000;
// In hybrid mode (the sidecar's hello says so) its hosted calls end by the deadline given here, and
// a large payload takes time to upload: judging gets PROMPT_MS plus 1 s per 256 KiB of its UTF-8
// (quis's own size allowance), at most JUDGE_MAX_MS. Local judging keeps PROMPT_MS.
const ALLOWANCE_BYTES_PER_S = 256 * 1024;
const JUDGE_MAX_MS = 20000;
const RENDER_MS = 2000;
const END_MS = 1000;
const PING_MS = 1500;
// Time for the answer to come back beyond the sidecar's own deadline.
const GRACE_MS = 2000;
// Claude Code refuses a request body over 4194304 characters; stay below it.
const BODY_MAX = 4194304 - 1024;
// Text that may hold a placeholder (SECRET_1); the sidecar decides.
const MAYBE_PLACEHOLDER = /[A-Z0-9]_[1-9]/;
// A placeholder-shaped word (gate-core's placeholder_words): a whole run of ASCII word characters
// that is `NAME_N` ([A-Z][A-Z0-9_]*_[1-9][0-9]*), found at once (no word character on either
// side but the one to three `_` of Markdown's emphasis); and what every such run holds (`X_d`), so a
// reading without it has none. A catch-up reads whole windows of rows, so these are its cost.
const PLACEHOLDER_RUN =
  /(?<![A-Za-z0-9_])_{0,3}([A-Z][A-Z0-9_]*_[1-9][0-9]*)(?![A-Za-z0-9])_{0,3}(?![A-Za-z0-9_])/g;
// And one behind the end of an escape (`\\nSECRET_1`, `%0ASECRET_1`, a terminal's color), where the
// sidecar's restore finds it too: a superset of gate-core's escapes, whatever character each is for.
const BEHIND_ESCAPE = new RegExp(
  '(?:\\\\(?:[nrtf]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[0-3][0-7]{2})|%[0-9A-Fa-f]{2}|' +
    '(?:\\u001B|\\\\(?:x1[Bb]|u001[Bb]|u\\{0{0,4}1[Bb]\\}|033|[eE])|%1[Bb])\\[[0-9:;<=>?]{0,40}[A-Za-z])' +
    '_{0,3}([A-Z][A-Z0-9_]*_[1-9][0-9]*)(?![A-Za-z0-9])_{0,3}(?![A-Za-z0-9_])',
  'g',
);
const MAYBE_ESCAPE = /[\\%\u001B]/;
const MAYBE_WORD = /[A-Z0-9_]_[1-9]/;
// One session's range (999,999,999: nine digits) and reserved set (4,096), the sidecar's.
const MAX_NUMBER = 999_999_999;
const MAX_RESERVED = 4096;
// The sidecar's numbering contract: answers carry `issued`, begin takes exact `names`.
// 3: begin takes `taint`, every judging answer carries `categories`.
// 4: `reserve` takes the names of a text the sidecar never sees (the model's reply).
const NUMBERING = 4;
// gate-core's removable invisibles (is_invisible): the engine drops them, so `SECRET_<U+200B>1`
// goes out as `SECRET_1`; names are read in the text with them deleted too.
const INVISIBLES =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFFB\u{13430}-\u{1343F}\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/gu;
// Who typed it: these submissions are the person's own words and may be
// rejected; anything else (a notification, a peer, a channel) is judged as a
// document, censored and obfuscated but never dropped.
const PERSON = new Set(['composer', 'bridge', 'auto-continuation', 'slack-ping']);
// What a non-interactive Claude Code (`claude -p`, the Agent SDK) calls its own
// prompts, whoever started it: a program's text, often long and quoting
// anything, a test's attack phrase included. Dropping it over one phrase would
// leave the agent without its instructions, so it is judged as a document. A
// host that passes on what a person typed (an editor, pi) sends the same kind:
// its attacks are cut and its secrets replaced all the same.
const PROGRAM = 'sdk';
// Where restored originals may be drawn: the terminal, in this process. The
// mobile app draws far away (Remote Control); the Desktop app and editors are
// not yet confirmed to draw on this machine only.
const LOCAL_SURFACES = new Set(['terminal']);
const TURN_OFF =
  "set the plugin's option mod to off in /plugin → quis → configure (this session is then NOT protected), or disable the plugin";

const SELFTEST = 'quis-selftest';
const NOT_RUNNING = "quis's program for this session is not running";

/**
 * Whether an error's text is that of a shell command that ran and failed: Claude Code (2.1.356, live) begins it with
 * `Exit code 1`, and a refusal's with its own words.
 */
const failedCommand = (tool, text) =>
  tool === 'Bash' && typeof text === 'string' && /^Exit code \d+(?:\n|$)/.test(text);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let options = {};
// off | idle | starting | ready | routed | aside | lost | blocked
let mode = 'idle';
let reason = '';
let sidecar = null;
let starting = null;
let restarts = 0;
// Whether the last sidecar ended by itself, with exit code 0: that is no crash.
let endedItself = false;
// The streams this mod stopped: how those ended says nothing.
const stopped = new WeakSet();
let generation = 0;
// The highest placeholder number of each category a sidecar issued (its
// answers' `issued`): names and counts only, never a literal's number, so a
// literal planted at the top of the range is never one. Every sidecar begins above them. This
// copy's view of MARKS, which Claude Code holds for the session: a fresh copy
// of this module (a reload, a worker respawn, an option change) starts from
// what is there.
const highest = Object.create(null);
// The marks in `$.state` (declared in types/quis.d.ts).
const MARKS = { plugin: 'quis', key: 'issued' };
// Where an older mod kept the highest number of every text it passed on, literals included.
// Read once, at the upgrade (no `issued` yet), as a floor: that mod may have issued anywhere below.
const LEGACY_MARKS = { plugin: 'quis', key: 'highest' };
// The placeholder names in texts the mod passed on outside the transcript — tool descriptions,
// context blocks, attachments — as typed and as sent, so every later begin reserves them exactly
// (`begin` sends them with the transcript's as `names`). Only names in a category the engine can
// emit (the sidecar's `categories`): any other can never be issued, so it can never collide, and
// `$.state` holds category names and numbers only, never a word of text. Above the marks, at most
// MAX_RESERVED + 1 of them, lowest first. Kept in `$.state` too, so a fresh copy of this module has
// them.
const passed = new Map();
const NAMES = { plugin: 'quis', key: 'names' };
// The same for names in categories the sidecar hasn't named yet: module memory only (a category
// name of text never goes to $.state unless it can be issued), kept for good once one is named.
// Every begin sends them too (a hosted gate's account term is numbered by the session), to the
// sidecar only.
const pending = new Map();
// The categories some of whose waiting names were cut by the bound: module memory only. While any
// is unlearnt, every begin of this copy taints; one that is learnt sets the overflow, since its cut
// names can no longer be sent.
const truncated = new Set();
// Whether the kept names ever overflowed their bound, or a category with cut waiting names was
// learnt: then every later begin taints (`taint`). Content-free; never cleared for the Claude
// Code session.
let overflowed = false;
const NAMES_OVERFLOW = { plugin: 'quis', key: 'names_overflow' };
// The categories the sidecar's engine can emit (its hello's and begin's `categories`): only grows.
const emittable = new Set();
// What quis said at the session's start (types/quis.d.ts): `{ aside: reason }`
// or `{ aside: null }` (protected). Content-free.
const START = { plugin: 'quis', key: 'start' };
// Why this session stands aside (`aside` mode).
let asideReason = '';
// Whether `highest` rose since it was last written; the last write, and the
// chain that runs the writes one after another.
let unkept = false;
let written = Promise.resolve();
let keeping = Promise.resolve();

/** An event that fails closed, alone: the session goes on. */
class EventFailure extends Error {}
/** Too large for Claude Code to carry to the sidecar. */
class TooLarge extends EventFailure {}
/** No answer in time. */
class Late extends EventFailure {}

export function register(on, opts) {
  options = opts ?? {};
  mode = String(options.mod ?? 'on').toLowerCase() === 'off' ? 'off' : 'idle';

  // No session is bound at a session's start (Claude Code 2.1.325): its transcript can't be read
  // and what `$.ui` shows is dropped. The sidecar starts and begins here, without the transcript;
  // one that goes on with a transcript (a resume, /clear, a fork) begins again, with it, at the
  // first event that has a session (`settle`), before anything is numbered.
  on('session.start', async ($, e, next) => {
    await unboundly(() => ensure($, { atStart: true }));
    await $.command.register({
      name: SELFTEST,
      description:
        'Check quis in this session: whether it runs, and whether it masks a made-up key',
      immediate: true,
    });
    return next(e);
  });

  // Started here too, before the settings SessionStart hooks run, so the
  // plugin's own hooks see QUIS_MOD_SOCKET and leave this session's prompts
  // and tool results to the mod.
  on('classic.SessionStart', async ($, e, next) => {
    await unboundly(async () => {
      const running = mode === 'ready';
      await ensure($, { atStart: true, source: e.source });
      // A compaction rewrites the conversation: the next catch-up reads all of it.
      if (e.source === 'compact') cursors.delete('');
      // A resume, /clear or a fork of a running session: a new sidecar session now, for the hooks,
      // and again above every name of the transcript it goes on with, once that can be read.
      if (running && mode === 'ready' && GOES_ON.has(e.source)) {
        try {
          await beginAtStart($, true, true);
        } catch {
          lose();
        }
      }
    });
    return next(e);
  }).catch(async ($, e, next) => next(e));

  on('session.end', async ($, e, next) => {
    if (mode === 'ready') {
      // /clear and /resume (also /branch) go on in this process: drop the
      // map, keep the sidecar. Anything else ends it.
      const exit = !(e.reason === 'clear' || e.reason === 'resume');
      given.clear();
      try {
        await call($, 'end', { exit }, END_MS, { respawn: false });
      } catch {
        // It is gone already.
      }
      if (exit) {
        generation += 1;
        retire(sidecar);
        sidecar = null;
        mode = 'idle';
      }
    }
    return next(e);
  });

  on('prompt.submit', async ($, e, next) => {
    await ensure($);
    if (standsDown()) return next(e);
    if (mode !== 'ready') return { drop: notSent(reason) };
    const kind = e.origin?.kind;
    const person =
      kind === undefined || PERSON.has(kind) || (kind === 'plugin' && e.origin.asUser === true);
    // A reply never drawn (or drawn where the render failed) is in the transcript, the main one
    // or a subagent's: its names are reserved before anything of this turn is numbered.
    await caughtUp($);
    // The last turn's tool calls are in the transcript by now: one whose row never came taints.
    await overdue($);
    let text = e.text;
    if (person) {
      if (tooLarge(e.text)) return { drop: rejection([TOO_LARGE]) };
      try {
        const r = await marked($, await call($, 'judge_user', { text: e.text }, judgeMs([e.text])));
        if (r.verdict === 'reject') return { drop: r.message };
        text = r.text;
      } catch (error) {
        if (error instanceof TooLarge) return { drop: rejection([TOO_LARGE]) };
        throw error;
      }
    } else if (e.text !== '') {
      const program = kind === PROGRAM;
      if (program && tooLarge(e.text)) return { drop: rejection([TOO_LARGE]) };
      // The sidecar counts a program's prompt that isn't sent by the same two rules (`prompt`).
      text = (await documents($, [e.text], program ? { prompt: true } : {}))[0];
      // Withheld whole (it could not be judged): an agent must not run with the marker as its
      // instructions, so this prompt is not sent at all.
      if (program && text === WITHHELD && e.text !== WITHHELD) {
        return { drop: notSent('quis withheld all of it, because it could not be checked') };
      }
      // Nothing but the attack: with no letter or digit left outside the markers (a full stop, a
      // bullet), the agent would run on no instructions, so it is rejected, as the same prompt typed
      // would be.
      if (program && text !== e.text && !/[\p{L}\p{N}]/u.test(text.replaceAll(CENSORED, ''))) {
        return { drop: rejected('Nothing else was in it.') };
      }
    }
    let context = e.context;
    if (Array.isArray(e.context) && e.context.length > 0) {
      context = await documents($, [...e.context]);
    }
    // The prompt goes on: a request to the model follows it (`turn.step`, if delivered).
    promptUnasked = true;
    if (text === e.text && context === e.context) return next(e);
    return next({ ...e, text, ...(context === undefined ? {} : { context }) });
  }).catch(async ($, e, next) => {
    if (next.called) return next(e);
    if (mode === 'blocked') return { drop: notSent(reason) };
    if (mode !== 'ready') return { drop: notSent(reason || NOT_RUNNING) };
    return {
      drop: notSent(
        `quis could not check it (${failure(next.error)}). Try again; /${SELFTEST} shows how it stands`,
      ),
    };
  });

  on('prompt.attachment', async ($, e, next) => {
    const out = await next(e);
    await ensure($, { askedAgain: true });
    if (standsDown() || typeof out.text !== 'string' || out.text === '') return out;
    if (mode !== 'ready') return { ...out, text: WITHHELD };
    const [text] = await documents($, [out.text]);
    return text === out.text ? out : { ...out, text };
  }).catch(async ($, e, next) => {
    const out = await next(e);
    return standsDown() || typeof out.text !== 'string' || out.text === ''
      ? out
      : { ...out, text: WITHHELD };
  });

  on('prompt.context', async ($, e, next) => {
    const out = await next(e);
    await ensure($, { askedAgain: true });
    if (standsDown() || !Array.isArray(out.blocks) || out.blocks.length === 0) return out;
    if (mode !== 'ready') return { ...out, blocks: withheldBlocks(out.blocks) };
    const texts = await documents(
      $,
      out.blocks.map((b) => b.text),
    );
    if (texts.every((t, i) => t === out.blocks[i].text)) return out;
    return { ...out, blocks: out.blocks.map((b, i) => ({ ...b, text: texts[i] })) };
  }).catch(async ($, e, next) => {
    const out = await next(e);
    return standsDown() || !Array.isArray(out.blocks)
      ? out
      : { ...out, blocks: withheldBlocks(out.blocks) };
  });

  on('tool.describe', async ($, e, next) => {
    const out = await next(e);
    await ensure($, { askedAgain: true });
    if (standsDown()) return out;
    if (mode !== 'ready' || tooLarge(out.description)) return unjudgedDescription($, e, out);
    // Claude Code describes every tool at once (about 590 a turn): judged with the rest of the
    // burst, in batches, after one catch-up (`describeInBurst`).
    const description = await describeInBurst($, e.tool, out.description);
    return description === out.description ? out : { ...out, description };
  }).catch(async ($, e, next) => {
    const out = await next(e);
    return standsDown() ? out : unjudgedDescription($, e, out);
  });

  on('tool.call', async ($, e, next) => {
    // The mod's own question to the user ($.ui.ask) is a tool call too.
    if (next.origin?.plugin === $.plugin.name) return next(e);
    await ensure($);
    if (standsDown()) return next(e);
    if (mode !== 'ready') return unchecked($, e, next);
    const { tool, tool_use_id, agentId, consent, ...args } = e;
    // Before any value goes into this call, every conversation is read: an earlier call's row
    // that wasn't there when its result was judged, or a sibling block recorded after an earlier
    // call's hook, may hold the model's own literal of a name issued since (`arrived`, `siblings`).
    await caughtUp($, agentId);
    const conversation = typeof agentId === 'string' && agentId !== '' ? agentId : '';
    // Counted whether or not the session is tainted (`/quis-selftest`).
    if (!requests.has(conversation)) requestCounts.unseen += 1;
    // A main call after a prompt with no request event since: this Claude Code doesn't deliver
    // `turn.step` (it may not exist before 2.1.290). The late-sibling check below stands aside
    // until one comes, rather than tainting every read-then-use; the self-test says so.
    if (conversation === '' && promptUnasked) requestsMissing = true;
    // A tool result being judged now may be issuing the very names this call holds: its names are
    // known once it is (`judgingResults`), so the check below sees them.
    while (judgingResults.size > 0) await Promise.allSettled([...judgingResults]);
    const named = new Set();
    namesIn(args, named);
    // A row still awaited may hold this call's own literals (rows recorded at the turn's end, or
    // a parallel call's row after its sibling's hook): a name here issued since the call awaited
    // was numbered first may be one. Then no value goes in (names and numbers only, no text).
    if (!liveTainted && awaited.size > 0 && issuedSinceAwaited(named))
      await taintLive($, TAINT_BEHIND);
    // This call is the reply to its conversation's latest request to the model: a name in it that
    // a tool result issued after that request went (a sibling block's call, judged while the reply
    // streamed) is the model's own literal, never that result's value. Rows carry no id to tell a
    // late sibling block by (Claude Code 2.1.325); the request does. Names and numbers only.
    if (!liveTainted && !requestsMissing && newerThanRequest(named, conversation))
      await taintLive($, TAINT_NEWER);
    let restored;
    try {
      // Its id goes along: the hook asks the sidecar what went into this very call.
      restored = await call($, 'restore_tool_args', { tool, args, tool_use_id }, PROMPT_MS);
    } catch (error) {
      if (error instanceof TooLarge) {
        return {
          deny: 'quis could not check this tool call: its arguments are too large. It was not run.',
        };
      }
      throw error;
    }
    // It would write quis's own text in place of the user's: not run (an older quis never says so).
    if (restored.refused !== undefined) {
      showRefusal($, restored.refused);
      return { deny: String(restored.refused.message) };
    }
    const result = await next(restored.restored > 0 ? { ...e, ...restored.args } : e);
    if (result.deny !== undefined) return result;
    // The hook asked the person about this call (a password or key would go to another computer), and it ran: they said
    // yes, and it holds as the question said. No hook hears an answer, so the mod says it, over its sealed connection.
    // A command that failed ran too. Any other error may be the refusal itself, and says nothing here.
    if (restored.asks === true && (result.isError !== true || failedCommand(tool, result.text))) {
      await call($, 'ran', { tool_use_id }, PROMPT_MS).catch(() => undefined);
    }
    // A reply never drawn may precede this result, in any conversation: every one's names first.
    // And the row holding this very call should be in the caller's. A call with no id to look for
    // can't be checked: tainted (fail closed). A row not there yet (Claude Code may record it after
    // this hook) is looked for at the next catch-ups: what it holds that this session issued since
    // (the model's own literal, numbered meanwhile) taints, and so does a row still missing at
    // the next prompt.
    const rows = await caughtUp($, agentId);
    if (!liveTainted && rows !== null) {
      if (typeof tool_use_id !== 'string' || tool_use_id === '') await taintLive($, TAINT_BEHIND);
      else if (!holds(rows, tool_use_id)) await awaitRow($, tool_use_id, agentId);
    }
    if (result.isError === true) {
      if (typeof result.text !== 'string' || result.text === '') return result;
      if (tooLarge(result.text)) return { deny: WITHHELD };
      const r = await judgingResult(
        $,
        result.text,
        (answer) => answer.text,
        () =>
          call(
            $,
            'obfuscate_tool_result',
            { tool, is_error: true, text: result.text },
            judgeMs([result.text]),
          ),
      );
      // The model reads a deny as an error result, as it read the tool's own.
      return r.changed ? { deny: r.text } : result;
    }
    const prepared = prepareResult(tool, result.result);
    if (prepared === null) return result;
    const r = await judgingResult(
      $,
      prepared.value,
      (answer) => answer.result,
      () =>
        call(
          $,
          'obfuscate_tool_result',
          { tool, result: prepared.value },
          judgeMs([JSON.stringify(prepared.value) ?? '']),
        ),
    );
    if (!r.changed && !prepared.changed) return result;
    const judged = prepared.restore(r.changed ? r.result : prepared.value);
    return { result: judged, ...(result.context === undefined ? {} : { context: result.context }) };
  }).catch(async ($, e, next) => {
    if (next.called) {
      return {
        deny: 'quis could not check this tool result, so it was withheld from you. The tool ran.',
      };
    }
    const why = mode === 'blocked' ? reason : failure(next.error);
    return { deny: `quis could not check this tool call: ${why}. It was not run.` };
  });

  // Each request to the model (a subagent's has `e.agentId`): the marks then, so the calls of its
  // reply are told from a later reply's (`newerThanRequest`). Counts and marks only; the answer
  // streams through unchanged.
  on('turn.step', async function* ($, e, next) {
    requested(e?.agentId);
    return yield* next(e);
  });

  on('ui.render', { component: ['AssistantMessage', 'UserMessage'] }, async ($, e, next) => {
    const text = e.props?.text;
    // Read with removable invisibles deleted, as the engine sends them (`SECRET_<U+200B>1`).
    if (
      mode !== 'ready' ||
      typeof text !== 'string' ||
      !MAYBE_PLACEHOLDER.test(text.replace(INVISIBLES, ''))
    ) {
      flush($);
      return next(e);
    }
    await settle($);
    if (mode !== 'ready') return next(e);
    if (!LOCAL_SURFACES.has(e.surface) || tooLarge(text)) {
      // Nothing is restored here, but the model reads its reply again: its names (only those,
      // never the text) are reserved in the live session, so a later secret never takes one.
      const names = new Set();
      placeholderWords(text, names);
      await reserveNames($, names, { respawn: false, ms: RENDER_MS });
      return next(e);
    }
    const r = await call($, 'restore_display', { text }, RENDER_MS, { respawn: false });
    return r.text === text ? next(e) : next({ ...e, props: { ...e.props, text: r.text } });
  }).catch(async ($, e, next) => next(e));

  on('command.run', { command: SELFTEST }, async ($) => {
    await ensure($);
    return { text: await selftest($) };
  }).catch(async ($, e, next) => ({
    text: `quis: its test in this session failed (${failure(next.error)}). Prompts are blocked while it cannot check them.`,
  }));
}

// ---- small helpers --------------------------------------------------------

/** The mod does nothing: turned off, the proxy covers every byte, or quis stands aside. */
function standsDown() {
  return mode === 'off' || mode === 'routed' || mode === 'aside';
}

function isMcp(tool) {
  return typeof tool === 'string' && tool.startsWith('mcp__');
}

function withheldBlocks(blocks) {
  return blocks.map((b) => (b.text === '' ? b : { ...b, text: WITHHELD }));
}

function notSent(why) {
  return `quis: this prompt was not sent: ${why}.`;
}

function rejected(why) {
  return `Archangel Michael blocked this prompt. It never reached the model.\n${why}\nEdit the prompt and try again.`;
}

function rejection(signals) {
  return rejected(`Signals: ${signals.join(', ')}`);
}

/** Why a hook failed, in words that carry no value. */
function failure(error) {
  const message = String(error?.message ?? '');
  if (/too large/.test(message)) return 'too large to check';
  if (/in time/.test(message)) return 'no answer in time';
  return error?.kind ?? 'an error';
}

/** The deadline for judging `texts`: in hybrid mode PROMPT_MS plus the size allowance, at most JUDGE_MAX_MS. */
function judgeMs(texts) {
  if (sidecar?.hybrid !== true) return PROMPT_MS;
  let bytes = 0;
  for (const text of texts) if (typeof text === 'string') bytes += encoder.encode(text).length;
  return Math.min(JUDGE_MAX_MS, PROMPT_MS + Math.floor((bytes * 1000) / ALLOWANCE_BYTES_PER_S));
}

/** Whether `text` is over the sidecar's max_segment_bytes (UTF-8). */
function tooLarge(text) {
  if (typeof text !== 'string') return false;
  const max = sidecar?.maxSegment ?? 1024 * 1024;
  // A UTF-8 byte is at least a character, at most three per UTF-16 unit.
  if (text.length > max) return true;
  if (text.length * 3 <= max) return false;
  return encoder.encode(text).length > max;
}

/**
 * The placeholder-shaped words of `text` into `into`: whole runs of ASCII word
 * characters, as typed and as sent (removable invisibles deleted; a U+FE00 the
 * engine keeps after `0` also read as a boundary), as the sidecar reads them.
 */
function placeholderWords(text, into) {
  // A placeholder word holds `_`, and deleting invisibles makes none.
  if (!text.includes('_')) return;
  const readings = [text];
  const sent = text.replace(INVISIBLES, '');
  if (sent !== text) {
    readings.push(sent);
    if (text.includes('0\uFE00'))
      readings.push(text.replaceAll('0\uFE00', '0 ').replace(INVISIBLES, ''));
  }
  for (const reading of readings) {
    if (!MAYBE_WORD.test(reading)) continue;
    for (const [, word] of reading.matchAll(PLACEHOLDER_RUN)) into.add(word);
    if (!MAYBE_ESCAPE.test(reading)) continue;
    for (const [, word] of reading.matchAll(BEHIND_ESCAPE)) into.add(word);
  }
}

/** The placeholder-shaped words of every string (and object key) of `value`, decoded. */
function namesIn(value, into) {
  if (typeof value === 'string') placeholderWords(value, into);
  else if (Array.isArray(value)) for (const item of value) namesIn(item, into);
  else if (value !== null && typeof value === 'object')
    for (const [key, item] of Object.entries(value)) {
      placeholderWords(key, into);
      namesIn(item, into);
    }
}

/** Raise `highest` to a mark (one valid category and number); whether it rose. */
function raiseOne(category, n) {
  if (!/^[A-Z][A-Z0-9_]*$/.test(category) || !Number.isSafeInteger(n) || n < 1 || n > MAX_NUMBER)
    return false;
  if (highest[category] >= n) return false;
  highest[category] = n;
  return true;
}

/** Take the marks another copy of this module wrote into `highest`. */
function raise(marks) {
  if (marks === null || typeof marks !== 'object') return;
  for (const [category, n] of Object.entries(marks)) raiseOne(category, n);
}

/**
 * The names a sidecar's answer says it issued (`issued`), then `keep`: the marks
 * are Claude Code's before the answer's text goes on. Returns `answer`.
 */
async function marked($, answer) {
  noteTaint($, answer);
  const issued = answer?.issued;
  // A category the sidecar issued, or names as emittable now, is one: names of it kept in memory
  // only so far are kept for good (a term synced late, a hosted gate's account term).
  if (Array.isArray(answer?.categories)) for (const c of answer.categories) learn(c);
  if (issued !== null && typeof issued === 'object') for (const c of Object.keys(issued)) learn(c);
  if (issued !== null && typeof issued === 'object')
    for (const [category, n] of Object.entries(issued)) if (raiseOne(category, n)) unkept = true;
  await keep($);
  return answer;
}

/** The marks and the passed-on names Claude Code holds for this session, into this copy's. */
async function recall($) {
  const marks = (await $.state.get(MARKS)).value;
  if (marks === undefined || marks === null) {
    // The upgrade: only an older mod's marks. A floor, once; then this mod's own are kept.
    const legacy = (await $.state.get(LEGACY_MARKS)).value;
    if (legacy !== undefined && legacy !== null && typeof legacy === 'object') {
      for (const [category, n] of Object.entries(legacy)) if (raiseOne(category, n)) unkept = true;
    }
  } else raise(marks);
  if ((await $.state.get(NAMES_OVERFLOW)).value === true) overflowed = true;
  const names = (await $.state.get(NAMES)).value;
  if (names !== null && typeof names === 'object')
    for (const [category, numbers] of Object.entries(names))
      if (Array.isArray(numbers)) for (const n of numbers) addPassed(category, n);
  prunePassed();
}

/** One passed-on name, if it can collide: in an emittable category, in range, above the marks. */
function addPassed(category, n) {
  if (!/^[A-Z][A-Z0-9_]*$/.test(category) || category.length > 256) return false;
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_NUMBER || n <= (highest[category] ?? 0))
    return false;
  let set = passed.get(category);
  if (set === undefined) passed.set(category, (set = new Set()));
  if (set.has(n)) return false;
  set.add(n);
  return true;
}

/**
 * Drop kept names at or below the marks (the floor covers them); keep the lowest MAX_RESERVED + 1.
 * When that drops one, the overflow is remembered for the Claude Code session.
 */
function prunePassed() {
  if (bound(passed).size > 0) overflow();
}

/**
 * The overflow, remembered for the Claude Code session (content-free, never cleared): every later
 * begin taints, since the dropped names can no longer be sent and a later mark may prune the rest
 * below the cap. Never a floor (that would bring the refusal back).
 */
function overflow() {
  if (overflowed) return;
  overflowed = true;
  unkept = true;
}

/**
 * Keep `names` (category to numbers) to the names above the marks, the lowest MAX_RESERVED + 1.
 * Returns the categories that lost a name to the cap.
 */
function bound(names) {
  const all = [];
  for (const [category, set] of names)
    for (const n of set) if (n > (highest[category] ?? 0)) all.push([category, n]);
  all.sort(([a, m], [b, n]) => (a < b ? -1 : a > b ? 1 : m - n));
  const cut = new Set();
  for (const [category] of all.slice(MAX_RESERVED + 1)) cut.add(category);
  names.clear();
  for (const [category, n] of all.slice(0, MAX_RESERVED + 1)) {
    let set = names.get(category);
    if (set === undefined) names.set(category, (set = new Set()));
    set.add(n);
  }
  return cut;
}

/**
 * A category the engine can emit: names of it held in memory only (`pending`) are kept now. If
 * the bound cut some of them, the overflow is remembered: those can no longer be sent.
 */
function learn(category) {
  if (typeof category !== 'string' || emittable.has(category)) return;
  emittable.add(category);
  if (truncated.delete(category)) overflow();
  const waiting = pending.get(category);
  if (waiting === undefined) return;
  pending.delete(category);
  let added = false;
  for (const n of waiting) if (addPassed(category, n)) added = true;
  if (added) {
    prunePassed();
    unkept = true;
  }
}

/** Remember the emittable placeholder names of `texts`, which go on outside the transcript. */
function remember(texts) {
  const words = new Set();
  for (const text of texts) if (typeof text === 'string') placeholderWords(text, words);
  let added = false;
  let held = false;
  for (const word of words) {
    const cut = word.lastIndexOf('_');
    const category = word.slice(0, cut);
    const digits = word.slice(cut + 1);
    if (digits.length > 9 || encoder.encode(category).length > 256) continue;
    const n = Number(digits);
    if (emittable.has(category)) {
      if (addPassed(category, n)) added = true;
    } else {
      // Not emittable yet: in memory only, never in $.state, until a sidecar names the category.
      let set = pending.get(category);
      if (set === undefined) pending.set(category, (set = new Set()));
      if (!set.has(n)) {
        set.add(n);
        held = true;
      }
    }
  }
  // Waiting names past the bound (ERR_1 … ERR_4098, of a category no engine may ever emit) set no
  // overflow: their categories are noted, and one that is learnt later sets it.
  if (held) for (const category of bound(pending)) truncated.add(category);
  if (added) {
    prunePassed();
    unkept = true;
  }
}

/** The passed-on names as `$.state` keeps them: category to sorted numbers. */
function passedState() {
  const out = {};
  for (const [category, set] of [...passed].sort(([a], [b]) => (a < b ? -1 : 1)))
    if (set.size > 0) out[category] = [...set].sort((m, n) => m - n);
  return out;
}

/**
 * Write `highest` to `$.state`, one write after another, each holding what
 * was noted before it began. Rejects when the marks this hook noted may not
 * have been kept: the hook then fails closed, and the next write tries again.
 */
function keep($) {
  if (!unkept) return written;
  unkept = false;
  written = keeping.then(async () => {
    await recall($);
    // The flag first: set-only and content-free, it must never lag names it let be pruned.
    if (overflowed) await $.state.set(NAMES_OVERFLOW, true);
    await $.state.set(MARKS, { ...highest });
    await $.state.set(NAMES, passedState());
  });
  keeping = written.catch(() => {
    unkept = true;
  });
  return written;
}

/**
 * A tool description the sidecar did not judge (the session blocked, over the size limit, or the
 * judging failed): an MCP tool's is withheld; a built-in's goes on, and since no transcript scan
 * sees it, its names are kept all the same for every later begin (best effort: vendor text).
 */
async function unjudgedDescription($, e, out) {
  if (isMcp(e.tool)) return { ...out, description: WITHHELD };
  if (typeof out.description === 'string') {
    remember([out.description]);
    await keep($).catch(() => {});
  }
  return out;
}

/** Judge `texts` as documents: oversized ones withheld here, the rest by the sidecar. */
async function documents($, texts, more = {}) {
  const send = [];
  const where = [];
  const out = texts.map((text, i) => {
    if (typeof text !== 'string' || text === '') return text;
    if (tooLarge(text)) return WITHHELD;
    where.push(i);
    send.push(text);
    return text;
  });
  if (send.length === 0) return out;
  // A reply never drawn may precede these, in any conversation: every one's names first.
  await caughtUp($);
  let judged;
  try {
    const answer = await call($, 'judge_document', { texts: send, ...more }, judgeMs(send));
    // These go on outside the transcript (context, attachments): their names are kept.
    remember([...send, ...(Array.isArray(answer?.texts) ? answer.texts : [])]);
    judged = (await marked($, answer)).texts;
  } catch (error) {
    if (error instanceof TooLarge)
      return out.map((t) => (typeof t === 'string' && t !== '' ? WITHHELD : t));
    throw error;
  }
  where.forEach((index, k) => {
    out[index] = judged[k];
  });
  return out;
}

// ---- binary data stays home ----------------------------------------------

const MIME_KEYS = [
  'mimeType',
  'mime_type',
  'mediaType',
  'media_type',
  'contentType',
  'content_type',
];
const PAYLOAD_KEYS = new Set(['data', 'content', 'bytes', 'base64', 'image_data']);
// How much base64 data nobody says is a picture's goes to the sidecar with one result (it is judged
// there), and how much text in all leaves no room for any: a request holds about 3 MB.
const DATA_ROOM = 1_000_000;
const DATA_RUN = 4096;
const TEXT_ROOM = 2_000_000;

function isTextMime(mime) {
  const m = mime.toLowerCase();
  return (
    m.startsWith('text/') ||
    [
      'json',
      'xml',
      'yaml',
      'javascript',
      'ecmascript',
      'toml',
      'csv',
      'x-sh',
      'graphql',
      'markdown',
      'sql',
    ].some((t) => m.includes(t))
  );
}

const DATA_URL =
  /^data:[a-z0-9.+_*-]+\/[a-z0-9.+_*-]+(?: ?; ?[a-z0-9.+_*-]+=[a-z0-9.+_*-]+)*;base64,/i;

/**
 * Whether `text` is binary data written as base64 (or a `data:` URL of it), as quis tells it: one
 * line, or lines of one length but for the last. Words on lines of their own are made of the same
 * letters.
 */
function isBase64Data(text) {
  let data = text.replace(DATA_URL, '');
  let end = data.length;
  while (end > 0 && (data[end - 1] === '\n' || data[end - 1] === '\r')) end -= 1;
  data = data.slice(0, end);
  if (!/^[A-Za-z0-9+/=\-_\r\n]*$/.test(data)) return false;
  const lines = data.split(/\r?\n/);
  const last = lines.pop();
  if (lines.length === 0) return !last.includes('\r');
  const { length } = lines[0];
  return (
    length >= 32 &&
    last.length <= length &&
    lines.every((line) => line.length === length) &&
    !data.replaceAll('\r\n', '').includes('\r')
  );
}

/**
 * A tool result ready for the sidecar: its pictures and other binary data, where that is base64 (as
 * quis's own hooks and sidecar tell it: blobs, image/audio/video payloads, base64 sources, payloads
 * next to a binary MIME type, Bash image output), are
 * taken out and put back afterwards, their placeholder-shaped words sent in their
 * place to be reserved. So is other base64 data past `room`; up to there it is judged as text. A
 * text over max_segment_bytes is withheld. `null`:
 * nothing to judge (a Read of an image or a PDF).
 */
function prepareResult(tool, value, room = DATA_ROOM) {
  if (value === null || value === undefined) return null;
  if (tool === 'Read' && (value?.type === 'image' || value?.type === 'pdf')) return null;
  const kept = [];
  let changed = false;
  let left = room;
  let sent = 0;
  // A part kept home as binary data may still reach the model as text: its placeholder-shaped
  // words (never its content) go in its place, so the sidecar reserves them. One with more than a
  // session can reserve is withheld instead (fail closed).
  const keep = (path, v) => {
    const names = new Set();
    placeholderWords(v, names);
    if (names.size > MAX_RESERVED + 1) {
      changed = true;
      return WITHHELD;
    }
    kept.push([path, v]);
    return names.size === 0 ? '' : ` ${[...names].sort().join(' ')}`;
  };
  const visit = (v, inMedia, path, skip) => {
    if (typeof v === 'string') {
      const long = v.length >= DATA_RUN;
      if ((skip || long) && isBase64Data(v)) {
        if (skip || tooLarge(v) || v.length > left) return keep(path, v);
        left -= v.length;
      }
      if (tooLarge(v)) {
        changed = true;
        return WITHHELD;
      }
      sent += v.length;
      return v;
    }
    if (Array.isArray(v)) return v.map((x, i) => visit(x, inMedia, [...path, i], false));
    if (v === null || typeof v !== 'object') return v;
    const kind = typeof v.type === 'string' ? v.type : '';
    const mime = MIME_KEYS.map((k) => v[k]).find((m) => typeof m === 'string');
    const base64 = kind === 'base64' || v.encoding === 'base64';
    const media = inMedia || kind === 'image' || kind === 'audio' || kind === 'video';
    const binaryMime =
      mime !== undefined && (/^(image|audio|video)\//i.test(mime) || !isTextMime(mime));
    const binaryPayload = media || base64 || binaryMime;
    const binaryText = mime !== undefined && !isTextMime(mime);
    const out = {};
    for (const [key, x] of Object.entries(v)) {
      const payload = PAYLOAD_KEYS.has(key) && typeof x === 'string' && binaryPayload;
      const stub = key === 'blob' || payload || (key === 'text' && binaryText);
      out[key] = visit(x, media, [...path, key], stub && typeof x === 'string');
    }
    return out;
  };
  let prepared;
  if (
    tool === 'Bash' &&
    value?.isImage === true &&
    typeof value.stdout === 'string' &&
    isBase64Data(value.stdout)
  ) {
    const stdout = keep(['stdout'], value.stdout);
    prepared = { ...visit({ ...value, stdout: '' }, false, [], false), stdout };
  } else {
    prepared = visit(value, false, [], false);
  }
  if (sent > TEXT_ROOM && left < room) return prepareResult(tool, value, 0);
  const restore = (judged) => {
    let out = judged;
    for (const [path, original] of kept) {
      if (path.length === 0) {
        out = original;
        continue;
      }
      let at = out;
      let was = prepared;
      for (const step of path.slice(0, -1)) {
        at = at?.[renamed(was, at, step)];
        was = was[step];
      }
      if (at && typeof at === 'object') at[renamed(was, at, path.at(-1))] = original;
    }
    return out;
  };
  return { value: prepared, changed, restore };
}

/**
 * What the field `name` of `was` is called in `judged`, the same object with the names the sidecar
 * masked or cut: those come in the order they had.
 */
function renamed(was, judged, name) {
  if (Array.isArray(was) || judged === null || typeof judged !== 'object') return name;
  if (Object.hasOwn(judged, name)) return name;
  const gone = Object.keys(was).filter((key) => !Object.hasOwn(judged, key));
  const come = Object.keys(judged).filter((key) => !Object.hasOwn(was, key));
  return come[gone.indexOf(name)] ?? name;
}

// ---- the sealed channel ---------------------------------------------------

function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function fromBase64(text) {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** The 12-byte nonce: a direction byte (1 request, 2 response), then the counter. */
function nonce(direction, n) {
  const out = new Uint8Array(12);
  out[0] = direction;
  const view = new DataView(out.buffer);
  view.setUint32(4, Math.floor(n / 0x100000000));
  view.setUint32(8, n >>> 0);
  return out;
}

const requestAd = () => encoder.encode(`quis-sidecar/${PROTOCOL} request`);
const responseAd = (n) => encoder.encode(`quis-sidecar/${PROTOCOL} response ${n}`);

// ---- the sidecar ----------------------------------------------------------

function block(why) {
  mode = 'blocked';
  reason = why;
}

function parseLine(line) {
  try {
    const value = JSON.parse(line);
    return value !== null && typeof value === 'object' ? value : null;
  } catch {
    return null;
  }
}

/**
 * Start the sidecar, or say why the session is blocked. Never throws. `atStart`: in a session's
 * start hook (`source`: classic.SessionStart's), where no session is bound; anywhere else the
 * begin deferred from there runs first (`settle`). `askedAgain`: in an event Claude Code asks for
 * again (REASKED), which may come before the session is bound.
 */
async function ensure($, { atStart = false, source, askedAgain = false } = {}) {
  await launch($, atStart, source, askedAgain);
  if (atStart) return;
  await settle($, askedAgain);
  // A deferred begin that failed lost its sidecar: it is started again now, once, as a begin that
  // failed at the start was by the next event.
  if (mode === 'lost') await launch($, false);
}

/** Start the sidecar unless it runs, is blocked or stands down (one start at a time). */
async function launch($, atStart, source, askedAgain = false) {
  if (standsDown() || mode === 'ready' || mode === 'blocked') return;
  if (starting === null) {
    starting = start($, atStart, source, askedAgain)
      .catch(() => {
        if (mode === 'starting') {
          mode = 'lost';
          reason = "quis's program for this session did not start";
        }
      })
      .finally(() => {
        starting = null;
      });
  }
  await starting;
}

// ---- a session's start: nothing is bound yet --------------------------------------------------

// Claude Code 2.1.325 binds no session at `classic.SessionStart` and `session.start`: `$.session`
// answers its id from the process, but its transcript can't be read there (or reads empty), the
// subagents can't be listed, and `$.ui.status` and `$.ui.invalidate` are dropped. So nothing
// there reads a transcript, taints for one, or shows anything:
// - the sidecar session begins there without the transcript (`beginAtStart`): the marks and the
//   names kept, and the session's id, so the plugin's own SessionStart hook sees the mod judges;
// - a startup's transcript is empty by definition: that begin is the session's;
// - a session that goes on with a transcript (a resume, /clear, a fork, or a start whose source
//   isn't known) begins again, with every transcript's names, at the first event that has a
//   session (`settle`). Until then nothing is judged, numbered or restored (`call` refuses);
// - a notice waits for the first event that has a session (`notify`).
// `claude -p --resume` (2.1.356, live) asks for the context before all of it, with nothing bound
// either. So where an event Claude Code asks for again (REASKED) can't read the transcript, the
// begin with it stays due (`early`): the event is judged meanwhile, in the sidecar session begun
// without it, whose names that begin numbers above and counts as from before. Any other event has
// a session: what can't be read there taints.

// The sources of a session that goes on with a transcript.
const GOES_ON = new Set(['resume', 'clear', 'fork']);
// How many of a session's start hooks are running (no session bound while one is).
let unboundDepth = 0;
// What is still due from a session's start, where a session is bound: `{ scan, reask }`, a begin
// with the transcripts and asking Claude Code again for what it cached. Null when nothing is.
let unbegun = null;
// That begin while it runs.
let beginning = null;
// The events Claude Code asks for again when told to (`reask`), or by itself.
const REASKED = ['prompt.context', 'prompt.attachment', 'tool.describe'];
// Whether such an event is judged before that begin, and the requests that were and still run.
let early = false;
// Whether this copy has seen a bound session, or begun one with the transcript as far as it could be
// read: until then such an event looks for one first.
let everBound = false;
const earlyCalls = new Set();
// The placeholder names this copy's sidecars gave out: at a begin, names from before. Names only.
const given = new Set();
const MAX_GIVEN = 8192;
// Notices that came up where no session was bound, shown at the next event that has one.
const notices = [];

/** Whether a session is bound: its transcript and its subagents can be read. */
async function sessionBound($) {
  if ((await readRows($)) === null) return false;
  try {
    await $.agent.list();
    everBound = true;
    return true;
  } catch {
    return false;
  }
}

/** Whether the begin with the transcript is due and an event is judged before it all the same. */
const isEarly = () => early && unbegun?.scan === true;

/** Run `body` as part of a session's start hook: no session is bound. */
async function unboundly(body) {
  unboundDepth += 1;
  try {
    return await body();
  } finally {
    unboundDepth -= 1;
  }
}

/**
 * Where no session is bound: begin the sidecar session without the transcript, and leave what a
 * bound session must do (`unbegun`): a begin with the transcripts if the session goes on with one
 * (`scan`), and asking Claude Code again for what it cached (`reask`).
 */
async function beginAtStart($, scan, reask = false, starting = false) {
  await begin($, { starting, scan: false });
  unbegun =
    scan || reask || unbegun !== null
      ? { scan: scan || unbegun?.scan === true, reask: reask || unbegun?.reask === true }
      : null;
}

/** A begin failed: the sidecar is lost (started again once), unless the session is blocked. */
function lose() {
  retire(sidecar);
  sidecar = null;
  if (mode !== 'blocked') {
    mode = 'lost';
    reason = "quis's program for this session could not begin; it will be started again";
  }
}

/**
 * What a session's start left for a bound session, once: the begin with every transcript's names
 * (`begin`), before anything is numbered, and the re-ask. Then the notices that waited. In an event
 * that is asked again (`askedAgain`) with no session bound yet, it all stays due (`early`).
 */
async function settle($, askedAgain = false) {
  // Asked again after the look: another event may have begun the session meanwhile.
  const due = () =>
    mode === 'ready' && beginning === null && (unbegun?.scan === true || !everBound);
  if (askedAgain && due() && !(await sessionBound($)) && due()) {
    unbegun = { scan: true, reask: true };
    early = true;
    return;
  }
  if (mode === 'ready' && unbegun !== null) {
    early = false;
    beginning ??= (async () => {
      // What is still being judged without the transcript is numbered first.
      await Promise.allSettled([...earlyCalls]);
      const due = unbegun;
      if (due === null) return;
      try {
        // A notice from before the session was bound may have been dropped: said again if it holds.
        if (due.scan) taintShown = false;
        if (due.scan) await begin($);
        if (unbegun === due) unbegun = null;
        if (due.reask) reask($);
      } catch {
        lose();
      }
    })().finally(() => {
      beginning = null;
    });
    await beginning;
  }
  flush($);
}

/** Show `text` with `$.ui.status`; where no session is bound, at the next event that has one. */
function notify($, text) {
  if (unboundDepth > 0 || isEarly()) {
    if (!notices.includes(text)) notices.push(text);
    return;
  }
  // Said now: not again from the ones that wait.
  if (notices.includes(text)) notices.splice(notices.indexOf(text), 1);
  try {
    $.ui.status(text);
  } catch {
    // What it says holds whether or not the line shows.
  }
}

/** The notices that waited for a bound session. */
function flush($) {
  if (unboundDepth > 0 || isEarly() || notices.length === 0) return;
  for (const text of notices.splice(0)) notify($, text);
}

async function start($, atStart = false, source = undefined, askedAgain = false) {
  const restarting = mode === 'lost';
  if (restarting) {
    // One that ended by itself may be started again as often as it does that (an older quis's ended after
    // 8 idle hours). Whatever could not be judged meanwhile was not sent.
    if (!endedItself && restarts >= MAX_RESTARTS) {
      block(
        `quis's program for this session stopped and was already started again once, so prompts stay blocked rather than go out unchecked. Restart Claude Code; /${SELFTEST} shows how it stands`,
      );
      notify(
        $,
        "quis: prompts are blocked, since quis's program for this session stopped; restart Claude Code",
      );
      return;
    }
    if (!endedItself) restarts += 1;
    endedItself = false;
  }
  // Only the session's start asks whether to stand aside, once: what it said is in $.state.
  let ask = false;
  if (!restarting) {
    let said;
    try {
      said = (await $.state.get(START)).value;
    } catch {
      said = { aside: null }; // Cannot be read: protect.
    }
    if (typeof said?.aside === 'string' && said.aside !== '') {
      mode = 'aside';
      asideReason = said.aside;
      return;
    }
    ask = said === undefined || said === null;
  }
  mode = 'starting';
  generation += 1;
  const mine = generation;
  const key = crypto.getRandomValues(new Uint8Array(32));
  let stream;
  let hello;
  try {
    stream = $.process.spawn({
      argv: [
        '/bin/sh',
        `${$.plugin.root}/hooks/quis-hook.sh`,
        '--sidecar',
        ...(ask ? ['--session-start'] : []),
      ],
      input: `${hex(key)}\n`,
    });
    let resolveHello;
    const seen = new Promise((resolve) => {
      resolveHello = resolve;
    });
    const timer = $.clock.after(HELLO_MS, () => resolveHello(null));
    follow(stream, mine, resolveHello);
    hello = await seen;
    timer.cancel();
  } catch {
    hello = null;
  }
  if (hello === null || hello.quis_sidecar !== 1) {
    retire({ stream, key });
    block("quis's program for this session did not start, so nothing can be checked");
    return;
  }
  if (hello.error !== undefined) key.fill(0);
  if (hello.error === 'missing') {
    block(
      `quis is not installed, and its plugin needs it to check prompts. ${hello.message ?? ''} Or ${TURN_OFF}`,
    );
    return;
  }
  if (hello.error !== undefined) {
    block(`quis's program for this session refused to start (${String(hello.error)})`);
    return;
  }
  if (hello.protocol !== PROTOCOL) {
    retire({ stream, key });
    block("quis and its plugin don't fit together; run quis update");
    return;
  }
  if (ask) {
    // quis decided for the session; keep it for every copy of this module (best effort: a
    // copy that finds nothing asks again).
    const aside = typeof hello.aside === 'string' && hello.aside !== '' ? hello.aside : null;
    try {
      await $.state.set(START, { aside });
    } catch {
      // This copy keeps its decision in memory.
    }
  }
  if (typeof hello.aside === 'string' && hello.aside !== '' && ask) {
    // It said why, once, through the plugin's SessionStart hook; it has exited.
    retire({ stream, key });
    mode = 'aside';
    asideReason = hello.aside;
    return;
  }
  if (hello.routed === true) {
    // The proxy judges every byte on the wire; the mod would only judge twice.
    retire({ stream, key });
    mode = 'routed';
    return;
  }
  if (!(hello.numbering >= NUMBERING)) {
    // An older quis: its numbering lacks part of this contract (answers' `issued` and
    // `categories`, begin's exact `names` and `taint`), so a restart could reissue a name the
    // model holds. Never served.
    retire({ stream, key });
    const found = await locate($);
    const version = typeof hello.version === 'string' ? ` ${hello.version.slice(0, 32)}` : '';
    block(
      `the quis${version} found${found ? ` at ${found}` : ''} is older than its plugin (it numbers placeholders another way, so one that the model has could come to mean something else): update quis (or put the new one first on PATH), then restart Claude Code; this session stays blocked until then (/quis:status shows which quis is found)`,
    );
    return;
  }
  if (Array.isArray(hello.categories)) for (const c of hello.categories) learn(c);
  sidecar = {
    socket: hello.socket,
    pubkey: hello.pubkey,
    maxSegment:
      Number.isInteger(hello.max_segment_bytes) && hello.max_segment_bytes > 0
        ? hello.max_segment_bytes
        : 1024 * 1024,
    hybrid: hello.hybrid === true,
    key,
    stream,
    generation: mine,
    next: 1,
    outstanding: new Set(),
  };
  // An event that is asked again, with no session bound yet: as at a session's start.
  early = !atStart && askedAgain && !(await sessionBound($));
  try {
    // Before anything is judged in it: no hook runs on an un-begun session. Where no session is
    // bound (a session's start), without the transcript: a startup has none, and any other
    // source begins again with it where a session is bound. Every begin but the session's first
    // (a restart, a fresh copy of this module) asks Claude Code again for what it cached.
    unbegun = null;
    if (early) await beginAtStart($, true, true, true);
    else if (atStart) await beginAtStart($, source !== 'startup', !ask, true);
    else await begin($, { starting: true });
  } catch {
    lose();
    return;
  }
  mode = 'ready';
  try {
    // Whether it answers the hook's questions about a call, or is an older quis's. First, so that no hook finds the one
    // without the other.
    await $.env.set('QUIS_MOD_ANSWERS', hello.put_in === true ? '1' : '');
    await $.env.set('QUIS_MOD_SOCKET', hello.socket);
    await $.env.set('QUIS_MOD_PUBKEY', String(hello.pubkey ?? ''));
  } catch {
    // The hooks then judge as well: twice, never not at all.
  }
  if (!ask && !atStart && !early) reask($);
}

/**
 * On every begin but the session's first, whatever the marks: ask Claude Code
 * to ask again what it cached from an earlier sidecar's answers (an MCP
 * description, context), so the new sidecar's text replaces the old. The
 * names in those texts are reserved meanwhile: the mod kept them (`passed`).
 */
function reask($) {
  for (const event of REASKED) {
    try {
      $.ui.invalidate(event);
    } catch {
      // Not offered: the kept names keep those texts' literals reserved anyway.
    }
  }
}

/** Where the launcher finds quis (`quis-hook.sh --locate`), for a message; best effort. */
async function locate($) {
  try {
    const stream = $.process.spawn({
      argv: ['/bin/sh', `${$.plugin.root}/hooks/quis-hook.sh`, '--locate'],
      input: '',
    });
    let out = '';
    const read = (async () => {
      for await (const chunk of stream) if (chunk.stream === 'stdout') out += chunk.text;
    })();
    await deadline($, read, 1000);
    const path = out.split('\n')[0].trim();
    return /^\/[^\0]{0,512}$/.test(path) ? path : '';
  } catch {
    return '';
  }
}

/** Keep reading the sidecar's output: the stream is its life. */
function follow(stream, mine, resolveHello) {
  void (async () => {
    let buffer = '';
    let done = false;
    let how;
    try {
      const chunks = stream[Symbol.asyncIterator]();
      for (;;) {
        const next = await chunks.next();
        if (next.done) {
          // How it ended: `{code, signal}`.
          how = next.value;
          break;
        }
        const chunk = next.value;
        if (done || chunk.stream !== 'stdout') continue;
        buffer += chunk.text;
        const end = buffer.indexOf('\n');
        if (end >= 0) {
          done = true;
          resolveHello(parseLine(buffer.slice(0, end)));
          buffer = '';
        } else if (buffer.length > 65536) {
          done = true;
          resolveHello(null);
        }
      }
    } catch {
      // It could not start, or it was stopped.
    }
    resolveHello(null);
    // A request that found it gone may have said so already.
    if (mine === generation && (mode === 'ready' || mode === 'lost')) {
      endedItself = how?.code === 0 && !stopped.has(stream);
      if (mode === 'ready') lost();
    }
  })();
}

/** Stop a sidecar and zero its key (the hex text handed to the spawn is a string, which cannot be). */
function retire(current) {
  stop(current?.stream);
  current?.key?.fill(0);
}

function stop(stream) {
  if (stream) stopped.add(stream);
  try {
    void stream?.return?.();
  } catch {
    // Already gone.
  }
}

/** The sidecar stopped: the next event starts it again, once. */
function lost() {
  retire(sidecar);
  mode = 'lost';
  reason = "quis's program for this session stopped";
  sidecar = null;
}

function tampered($) {
  retire(sidecar);
  sidecar = null;
  block(
    `something interfered between the plugin and quis (an answer was not quis's own), so nothing more is sent. Restart Claude Code; /${SELFTEST} shows how it stands`,
  );
  // The block holds whether or not the line shows.
  notify(
    $,
    'quis: prompts are blocked, since something interfered between the plugin and quis; restart Claude Code',
  );
  return new Error('tampered');
}

// Claude Code's `$.session.messages()` shows at most the newest 4,096 rows of a conversation.
const WINDOW = 4096;
// What the live sidecar session last read of each conversation ('' the main one, else the
// subagent's id): the identity of every row of the window read (its id where it carries one, else
// none), never its content or a digest of it. `begin` sets them; a compaction drops the main one.
const cursors = new Map();
// The tool calls whose own row was not in the transcript when their result was judged (Claude Code
// may record it after the hook): id to `{ agent, floor }`, the conversation ('' the main one) and
// the marks before that result was numbered. Content-free.
const awaited = new Map();
// More than this many calls awaited at once: the transcript is behind, tainted.
const MAX_AWAITED = 64;
// The names the catch-up sent to the live session (names only; reset by `begin`), so the rows it
// reads again (the last two, which may still grow) send nothing twice.
const sentNames = new Set();
// Whether this copy tainted the live session already (a skipped or unreadable transcript).
let liveTainted = false;
// Whether the user was told that tool values are off (once, until a session begins untainted).
let taintShown = false;

// Why a session is tainted for literals, as the notice says it (short, content-free).
const TAINT_NAMES = 'placeholder-like text';
const TAINT_LONG = 'long transcript';
const TAINT_UNREADABLE = 'transcript unreadable';
const TAINT_AGENTS = 'subagents unreadable';
const TAINT_BEHIND = 'transcript behind';
const TAINT_NEWER = 'name newer than the reply';

/** The same as the sidecar counts it (`taint_why`; `quis activity`). */
const taintWhy = (why) =>
  why === TAINT_LONG
    ? 'long_conversation'
    : why === TAINT_NAMES || why === TAINT_NEWER
      ? 'placeholder_words'
      : 'unreadable_conversation';

/**
 * Tell the user, once, that no placeholder value goes into tool calls for this session, and why:
 * otherwise a tool that gets `SECRET_1` looks broken.
 */
function showTaint($, why) {
  liveTainted = true;
  // Once tainted, no call's row is waited for: nothing more can collide in a tool call.
  awaited.clear();
  if (taintShown) return;
  taintShown = true;
  // The taint holds whether or not the line shows.
  notify($, `quis: real values stay out of tool calls from here on (${why})`);
}

// The kinds of refused calls the user was told of (once each, until a session begins).
const refusalsShown = new Set();

/** Tell the user, once a session for each kind, that a call was refused (quis's words: no value). */
function showRefusal($, { kind, notice }) {
  if (refusalsShown.has(kind)) return;
  refusalsShown.add(kind);
  notify($, String(notice));
}

/** An answer that says the live session is tainted for literals (the sidecar's own cap). */
function noteTaint($, answer) {
  if (answer?.literals_tainted === true) showTaint($, TAINT_NAMES);
}

/**
 * Send `names` (placeholder-shaped words) to the sidecar's `reserve`: in the range, at most
 * MAX_RESERVED + 1 (the lowest; past them the session is tainted), never any text. `taint`: rows
 * may have gone unread, so the session is tainted for literals whatever the names.
 */
async function reserveNames(
  $,
  names,
  { respawn = true, ms = PROMPT_MS, taint = false, why = TAINT_NAMES } = {},
) {
  const list = [];
  for (const word of names) {
    const cut = word.lastIndexOf('_');
    if (word.length - cut - 1 > 9 || encoder.encode(word.slice(0, cut)).length > 256) continue;
    list.push([word.slice(0, cut), Number(word.slice(cut + 1))]);
  }
  if (list.length === 0 && !taint) return;
  list.sort(([a, m], [b, n]) => (a < b ? -1 : a > b ? 1 : m - n));
  const over = list.length > MAX_RESERVED + 1;
  const answer = await call(
    $,
    'reserve',
    {
      names: list.slice(0, MAX_RESERVED + 1).map(([category, n]) => `${category}_${n}`),
      ...(over || taint ? { taint: true, taint_why: taintWhy(taint ? why : TAINT_NAMES) } : {}),
    },
    ms,
    { respawn },
  );
  if (taint) showTaint($, why);
  else if (over) showTaint($, TAINT_NAMES);
  noteTaint($, answer);
}

/** Taint the live session for literals, once: rows the model reads may have gone unread here. */
async function taintLive($, why) {
  if (liveTainted) return;
  await reserveNames($, new Set(), { taint: true, why });
}

/**
 * A row's own id where it carries one, else null. Never the row itself: a cursor never keeps a
 * row's text, Claude Code's hooks worker has no weak references, and its rows reach the worker as
 * copies anyway.
 */
function rowKey(row) {
  if (row !== null && typeof row === 'object') {
    for (const field of ['uuid', 'id'])
      if (typeof row[field] === 'string' && row[field] !== '') return `${field}:${row[field]}`;
    if (typeof row.message?.id === 'string' && row.message.id !== '')
      return `message:${row.message.id}`;
  }
  return null;
}

/**
 * The identities of `rows`, as a cursor keeps them: a row's id, or for a row without one its
 * place after the nearest earlier row with an id (`after:<id>:<k>`), or from the start
 * (`start:<k>`). Content-free. A rewrite before an id still breaks the alignment.
 */
function identities(rows) {
  let anchor = null;
  let k = 0;
  return rows.map((row) => {
    const key = rowKey(row);
    if (key !== null) {
      anchor = key;
      k = 0;
      return key;
    }
    k += 1;
    return anchor === null ? `start:${k}` : `after:${anchor}:${k}`;
  });
}

/** `NAME_N` as `[NAME, N]`. */
function nameParts(word) {
  const cut = word.lastIndexOf('_');
  return [word.slice(0, cut), Number(word.slice(cut + 1))];
}

// Tool calls whose row was missing when their result was judged, those whose row came later, and
// those still missing at the next prompt (counts only; `/quis-selftest` shows them).
const rowCounts = { awaited: 0, late: 0, overdue: 0 };

/** Wait for the row of tool call `id` (conversation `agentId`), which wasn't in the transcript. */
async function awaitRow($, id, agentId) {
  rowCounts.awaited += 1;
  if (awaited.size >= MAX_AWAITED) {
    rowCounts.overdue += 1;
    await taintLive($, TAINT_BEHIND);
    return;
  }
  awaited.set(id, {
    agent: typeof agentId === 'string' && agentId !== '' ? agentId : '',
    floor: { ...highest },
  });
}

/**
 * The awaited calls whose row `rows` (conversation `id`, read from `from`; -1 whole) now holds.
 * Whether one of them holds a name this session issued after that call's floor, which the catch-up
 * had not sent: the model wrote it before its result was numbered, so the two may be one name.
 */
function arrived(rows, id, from) {
  let collides = false;
  for (const [call, wait] of awaited) {
    if (wait.agent !== id) continue;
    // The first row holding the id is the call's own: its result's row (which holds the id too,
    // and the names the result issued) comes after it.
    let at = -1;
    for (let i = 0; i < rows.length; i += 1)
      if (holds([rows[i]], call)) {
        at = i;
        break;
      }
    if (at < 0) continue;
    awaited.delete(call);
    rowCounts.late += 1;
    const late = new Set();
    namesIn(rows.slice(Math.max(0, from), at + 1), late);
    for (const name of late) {
      if (sentNames.has(name)) continue;
      const [category, n] = nameParts(name);
      if (n > (wait.floor[category] ?? 0) && n <= (highest[category] ?? 0)) collides = true;
    }
  }
  return collides;
}

/**
 * Whether a tool call's arguments (their names, `names`) name a name issued since the earliest
 * awaited call's floor (of its category): the model may have written it as a literal in a row not
 * read yet.
 */
function issuedSinceAwaited(names) {
  for (const name of names) {
    const [category, n] = nameParts(name);
    if (n > (highest[category] ?? 0)) continue;
    for (const wait of awaited.values()) if (n > (wait.floor[category] ?? 0)) return true;
  }
  return false;
}

// The marks when each conversation ('' the main one, else the subagent's id) last sent a request
// to the model (`turn.step`): that request carries no name issued after it, and a tool call is the
// reply to its conversation's latest request. Counts only; the least recently asked subagent is
// dropped past MAX_REQUESTERS (the main conversation never is).
const requests = new Map();
const MAX_REQUESTERS = 256;
// The names tool results issued (the placeholders a judged result holds and its input didn't):
// the only names a sibling block's call can collide with while its reply streams. Names only, in
// memory; past MAX_RESULT_NAMES the set is cleared and every name counts (`resultNamesCut`).
const resultNames = new Set();
const MAX_RESULT_NAMES = 8192;
let resultNamesCut = false;
// Requests seen (main, subagents) and tool calls whose conversation had sent none in this copy
// (`/quis-selftest` shows them): content-free.
const requestCounts = { main: 0, agents: 0, unseen: 0 };
// Whether a prompt went on with no request event since, and whether a main tool call came then:
// this Claude Code doesn't deliver `turn.step`, and the late-sibling check stands aside until one
// comes (content-free flags).
let promptUnasked = false;
let requestsMissing = false;
// The tool results being judged now (from the request to the sidecar until their names are
// known): a tool call waits for them before its late-sibling check, since the sidecar may have
// issued a name the mod doesn't know of yet.
const judgingResults = new Set();

/**
 * Judge a tool result (`ask` sends the request), tracked in `judgingResults` from the moment the
 * request goes until the names it issued are known (`issuedByResult`, from the sidecar's answer,
 * before its marks are kept). Resolves with the marked answer.
 */
function judgingResult($, input, output, ask) {
  const judged = (async () => {
    const answer = await ask();
    if (answer?.changed === true) issuedByResult(input, output(answer));
    return answer;
  })();
  judgingResults.add(judged);
  const done = () => judgingResults.delete(judged);
  judged.then(done, done);
  return judged.then((answer) => marked($, answer));
}

/** A request of conversation `agentId` is about to go to the model: the marks now. */
function requested(agentId) {
  const id = typeof agentId === 'string' && agentId !== '' ? agentId : '';
  promptUnasked = false;
  requestsMissing = false;
  if (id === '') requestCounts.main += 1;
  else requestCounts.agents += 1;
  requests.delete(id);
  requests.set(id, { ...highest });
  if (requests.size > MAX_REQUESTERS)
    for (const key of requests.keys())
      if (key !== '') {
        requests.delete(key);
        break;
      }
}

/** The names a tool result's judging put in (in `output`, not in `input`): kept, names only. */
function issuedByResult(input, output) {
  const before = new Set();
  namesIn(input, before);
  const after = new Set();
  namesIn(output, after);
  for (const name of after) {
    if (before.has(name) || resultNames.has(name)) continue;
    if (resultNames.size >= MAX_RESULT_NAMES) {
      resultNames.clear();
      resultNamesCut = true;
    }
    resultNames.add(name);
  }
}

/**
 * Whether a tool call of `conversation` ('' the main one, else a subagent's id) names (`names`) a
 * name a tool result issued after that conversation's latest request to the model: then the model
 * wrote it before it could have read it, in a tool use of the reply added after a sibling's call
 * was judged. With no request seen
 * in this copy (a reload mid-reply), every name a result issued in this copy counts.
 */
function newerThanRequest(names, conversation) {
  if (names.size === 0) return false;
  const floor = requests.get(conversation);
  for (const name of names) {
    if (!resultNamesCut && !resultNames.has(name)) continue;
    const [category, n] = nameParts(name);
    if (n > (floor?.[category] ?? 0) && n <= (highest[category] ?? 0)) return true;
  }
  return false;
}

// The marks when each assistant message (`message.id`) was first read, where rows carry one (Claude
// Code 2.1.325's carry none): a reply's later block may come after an earlier block's tool call was
// judged. Message ids and counts only; the oldest dropped past MAX_MESSAGES.
const messageMarks = new Map();
const MAX_MESSAGES = 1024;

/**
 * Whether a row of `read` (rows read now) of a message read before holds a name the session
 * issued since that message was first read, which the catch-up hadn't sent: the model wrote it
 * before, so the two may be one name (a late sibling block). Notes the messages read first now.
 */
function siblings(read) {
  let collides = false;
  for (const row of read) {
    const message = row?.message?.id;
    if (typeof message !== 'string' || message === '') continue;
    const marks = messageMarks.get(message);
    if (marks === undefined) {
      messageMarks.set(message, { ...highest });
      if (messageMarks.size > MAX_MESSAGES) messageMarks.delete(messageMarks.keys().next().value);
      continue;
    }
    const names = new Set();
    namesIn(row, names);
    for (const name of names) {
      if (sentNames.has(name)) continue;
      const [category, n] = nameParts(name);
      if (n > (marks[category] ?? 0) && n <= (highest[category] ?? 0)) collides = true;
    }
  }
  return collides;
}

/** The last turn's tool calls whose row never came: the transcript is behind, tainted. */
async function overdue($) {
  if (awaited.size === 0) return;
  rowCounts.overdue += awaited.size;
  awaited.clear();
  await taintLive($, TAINT_BEHIND);
}

/**
 * Where reading `rows` should start, given the identities read last time (`kept`): just before the
 * last row read with an id (that row and the one before it again, since a streamed row grows in
 * place), so every row after it is read again, when every row up to it is the tail of what was
 * read (rows only appended, or slid out of the window); else -1, read all (a rewrite: a
 * compaction, or that row gone). A row without an id after it is placed by counting, and a row
 * recorded late may be inserted among those: the whole run is read again.
 */
function resumeAt(rows, kept) {
  if (kept === undefined || kept.length === 0) return -1;
  const last = kept[kept.length - 1];
  // A place counted from the start, with no id before it, can't tell rows appended from rows
  // slid out or rewritten: read all.
  if (last.startsWith('start:')) return -1;
  // The last row read with an id (`after:<id>:<k>` is k rows after it), and where it was.
  let anchor = last;
  let was = kept.length - 1;
  if (last.startsWith('after:')) {
    const cut = last.lastIndexOf(':');
    anchor = last.slice('after:'.length, cut);
    was -= Number(last.slice(cut + 1));
  }
  const ids = identities(rows);
  const at = ids.lastIndexOf(anchor);
  if (at < 0 || at > was) return -1;
  for (let k = 0; k <= at; k += 1) if (kept[was - at + k] !== ids[k]) return -1;
  return Math.max(0, at - 1);
}

/** The rows of conversation `agentId` (undefined: the main one), or null when they cannot be read. */
async function readRows($, agentId) {
  try {
    const rows = await $.session.messages(agentId === undefined ? undefined : { agentId });
    return Array.isArray(rows) ? rows : null;
  } catch {
    return null;
  }
}

/**
 * Reserve the names of the rows of a conversation the live session has not read yet (`resumeAt`).
 * When it has to read all of a full window, rows may have slid out unread: the session is tainted
 * too. A transcript that cannot be read taints. Resolves with the rows read (null when none).
 */
async function catchUp($, agentId) {
  const rows = await readRows($, agentId);
  if (rows === null) {
    await taintLive($, TAINT_UNREADABLE);
    return null;
  }
  const id = agentId ?? '';
  const kept = cursors.get(id);
  const from = resumeAt(rows, kept);
  // Read whole at a full window, rows may have slid out unread: where this copy reads the
  // conversation for the first time, or where the rows it stopped at (with an id) are gone. With no
  // id before the last row read, every read of it is whole, so a row is lost only if more than
  // WINDOW rows came between two reads of this copy, and every hook event reads: no taint.
  const whole = kept !== undefined && kept.length > 0 && kept[kept.length - 1].startsWith('start:');
  const skipped = from < 0 && rows.length >= WINDOW && !whole;
  const names = new Set();
  const read = from < 0 ? rows : rows.slice(from);
  namesIn(read, names);
  const fresh = new Set([...names].filter((name) => !sentNames.has(name)));
  const late = !liveTainted && awaited.size > 0 && arrived(rows, id, from);
  const collides = siblings(read) || late;
  if (fresh.size > 0 || (skipped && !liveTainted))
    await reserveNames($, fresh, { taint: skipped, why: TAINT_LONG });
  if (sentNames.size + fresh.size > 2 * (MAX_RESERVED + 1)) sentNames.clear();
  for (const name of fresh) sentNames.add(name);
  cursors.set(id, identities(rows));
  if (collides) await taintLive($, TAINT_BEHIND);
  return rows;
}

/**
 * Catch up the main conversation and every subagent's (and `agentId`'s, listed or not), before
 * anything is numbered: a name one conversation wrote may be issued in another's result. A list of
 * subagents that cannot be read taints. Resolves with `agentId`'s rows (the main ones without it),
 * null when unread.
 */
async function catchUpAll($, agentId) {
  const main = await catchUp($);
  const ids = new Set();
  let listed = true;
  try {
    for (const agent of (await $.agent.list()) ?? [])
      if (typeof agent?.id === 'string' && agent.id !== '') ids.add(agent.id);
  } catch {
    listed = false;
    await taintLive($, TAINT_AGENTS);
  }
  const own = typeof agentId === 'string' && agentId !== '' ? agentId : undefined;
  if (own !== undefined) ids.add(own);
  // A subagent whose call's row is awaited is read even once it is no longer listed.
  for (const wait of awaited.values()) if (wait.agent !== '') ids.add(wait.agent);
  let mine = main;
  for (const id of ids) {
    const rows = await catchUp($, id);
    if (id === own) mine = rows;
  }
  // A finished subagent's cursor is dropped (it would hold up to a window of identities).
  if (listed)
    for (const id of [...cursors.keys()]) if (id !== '' && !ids.has(id)) cursors.delete(id);
  return mine;
}

// The catch-up each conversation key ('' the main one, else a subagent's id) is running, and the one
// queued after it: an event that comes while a catch-up runs (it may have read before the event
// came) waits for the next one, which every event meanwhile shares. So a burst of events (Claude
// Code's 590 tool descriptions, its attachments) reads the transcripts at most twice.
const flights = new Map();

/** `catchUpAll`, shared by concurrent events: one that starts after this event came. */
function caughtUp($, agentId) {
  // No transcript to read yet: the begin that is due reads all of it.
  if (isEarly()) return Promise.resolve(null);
  const key = typeof agentId === 'string' ? agentId : '';
  let flight = flights.get(key);
  if (flight === undefined) flights.set(key, (flight = { running: null, queued: null }));
  if (flight.running === null) {
    const running = catchUpAll($, agentId);
    flight.running = running;
    const done = () => {
      if (flight.running === running) flight.running = null;
    };
    running.then(done, done);
    return running;
  }
  flight.queued ??= flight.running
    .catch(() => {})
    .then(() => {
      flight.queued = null;
      return caughtUp($, agentId);
    });
  return flight.queued;
}

// Tool descriptions waiting to go to the sidecar together: the open burst, how many of its
// requests are in flight, and those waiting for a turn. One request carries at most DESCRIBE_ITEMS
// descriptions and DESCRIBE_BYTES of them (a hosted gate's own batch); at most DESCRIBE_FLIGHTS
// are in flight, so each one's deadline is its own work, never a queue's.
const DESCRIBE_ITEMS = 64;
const DESCRIBE_BYTES = 1024 * 1024;
const DESCRIBE_FLIGHTS = 2;
// How long the first description of a burst waits for the rest (Claude Code sends them at once).
const DESCRIBE_WINDOW_MS = 5;
let burst = null;
let describing = 0;
const describeTurns = [];
// Whether the sidecar takes `judge_tool_descriptions` (an older quis answers unknown_op).
let describeBatches = true;
// Descriptions are numbered as they come (`seq`); the last catch-up a burst made, and how many
// had come when it began: a batch all of whose descriptions came before that reuses it.
let described = 0;
let burstCatchUp = null;

/**
 * Judge one tool description with the rest of its burst: the first of a burst leads it (waits a
 * moment for the others, catches up once, sends them together). Resolves with the description to
 * pass on; rejects when it could not be judged (the event then fails closed).
 */
function describeInBurst($, tool, text) {
  // Sized as it is sent: JSON (a control character is 6 bytes there), in UTF-8.
  const bytes = encoder.encode(JSON.stringify({ tool, text })).length;
  return new Promise((resolve, reject) => {
    described += 1;
    const item = { tool, text, resolve, reject, seq: described };
    if (
      burst !== null &&
      burst.items.length < DESCRIBE_ITEMS &&
      burst.bytes + bytes <= DESCRIBE_BYTES
    ) {
      burst.items.push(item);
      burst.bytes += bytes;
      return;
    }
    const mine = { items: [item], bytes };
    burst = mine;
    // Led from this event's own hook, so every call is made where its session is bound.
    void lead($, mine);
  });
}

/** Send a burst of descriptions: one catch-up, one request (or one each, from an older quis). */
async function lead($, mine) {
  await new Promise((resolve) => $.clock.after(DESCRIBE_WINDOW_MS, resolve));
  if (burst === mine) burst = null;
  const { items } = mine;
  // A reply never drawn may precede these, in any conversation: every one's names first. The
  // batches of one burst share one catch-up: one begun after the last of them came.
  try {
    const last = items.at(-1).seq;
    if (burstCatchUp === null || burstCatchUp.from < last) {
      const mine = { from: described, done: caughtUp($) };
      burstCatchUp = mine;
      mine.done.catch(() => {
        if (burstCatchUp === mine) burstCatchUp = null;
      });
    }
    await burstCatchUp.done;
  } catch (error) {
    for (const item of items) item.reject(error);
    return;
  }
  await turn();
  try {
    if (describeBatches) {
      try {
        await judgeDescriptions($, items, 0);
        return;
      } catch (error) {
        if (error?.kind !== 'unknown_op') throw error;
        describeBatches = false;
      }
    }
    // An older quis: one at a time (each request's deadline its own).
    for (const item of items) {
      try {
        const answer = await call(
          $,
          'judge_tool_description',
          { tool: item.tool, text: item.text },
          PROMPT_MS,
        );
        remember([item.text, answer?.text]);
        item.resolve((await marked($, answer)).text);
      } catch (error) {
        item.reject(error);
      }
    }
  } catch (error) {
    for (const item of items) item.reject(error);
  } finally {
    release();
  }
}

// How many times a refused batch is halved: 64 descriptions down to one.
const DESCRIBE_SPLITS = 6;

/**
 * One `judge_tool_descriptions` request for `items`. Refused for its size or as a bad request
 * (something one description can cause), it is split in halves and each tried again, at most
 * DESCRIBE_SPLITS times, so only the culprit fails closed. Anything else (a deadline, a lost
 * sidecar, an older quis's unknown_op) fails the whole request: it rejects.
 */
async function judgeDescriptions($, items, depth) {
  let answer;
  try {
    const texts = items.map((i) => i.text);
    answer = await call(
      $,
      'judge_tool_descriptions',
      { items: items.map(({ tool, text }) => ({ tool, text })) },
      judgeMs(texts),
    );
  } catch (error) {
    if (!(error instanceof TooLarge || error?.kind === 'bad_request')) throw error;
    if (items.length === 1 || depth >= DESCRIBE_SPLITS) {
      for (const item of items) item.reject(error);
      return;
    }
    const half = Math.ceil(items.length / 2);
    await judgeDescriptions($, items.slice(0, half), depth + 1);
    await judgeDescriptions($, items.slice(half), depth + 1);
    return;
  }
  if (!Array.isArray(answer?.texts) || answer.texts.length !== items.length)
    throw new EventFailure('quis answered another number of descriptions');
  // Descriptions are no message any transcript scan sees: their names are kept.
  remember([...items.map((i) => i.text), ...answer.texts]);
  await marked($, answer);
  items.forEach((item, i) => item.resolve(answer.texts[i]));
}

/** Wait for one of the DESCRIBE_FLIGHTS turns at the sidecar. */
function turn() {
  if (describing < DESCRIBE_FLIGHTS) {
    describing += 1;
    return Promise.resolve();
  }
  return new Promise((resolve) => describeTurns.push(resolve));
}

function release() {
  const next = describeTurns.shift();
  if (next !== undefined) next();
  else describing -= 1;
}

/** Whether a row of `rows` (newest first) holds the string `id` anywhere. */
function holds(rows, id) {
  const has = (value) => {
    if (value === id) return true;
    if (Array.isArray(value)) return value.some(has);
    if (value !== null && typeof value === 'object') return Object.values(value).some(has);
    return false;
  };
  for (let i = rows.length - 1; i >= 0; i -= 1) if (has(rows[i])) return true;
  return false;
}

/**
 * A fresh session in the sidecar, above every name the model may hold: the
 * marks (the names a sidecar issued, this copy's and those Claude Code holds)
 * as floors, and every name the transcripts show as exact names, never a
 * floor (a literal costs one number). Resolves with that reserve.
 */
async function begin($, { starting = false, scan: scanning = true } = {}) {
  await recall($);
  const reserve = { ...highest };
  // The names the mod passed on outside the transcript (kept, and waiting in memory in a category
  // not learnt yet: sent to the sidecar only, never to $.state), then the transcripts'.
  const seen = new Set();
  for (const [category, set] of passed) for (const n of set) seen.add(`${category}_${n}`);
  for (const [category, set] of pending) for (const n of set) seen.add(`${category}_${n}`);
  // The transcripts' own, which an earlier sidecar may have issued (`earlier`).
  const shown = new Set();
  const scan = (value) => namesIn(value, shown);
  // Where each conversation ends now, and whether some of it could not be read (unreadable, or a
  // full window that may hide older rows): then the new session is tainted for literals.
  const ends = new Map();
  let unread = false;
  let why = TAINT_NAMES;
  const unreadable = (reason = TAINT_UNREADABLE) => {
    unread = true;
    why = reason;
  };
  const full = () => {
    if (!unread) why = TAINT_LONG;
    unread = true;
  };
  // Where no session is bound (a session's start) no transcript is read: a startup has none,
  // and a session that goes on with one begins again where a session is bound (`settle`).
  if (scanning) {
    const main = await readRows($);
    if (main === null) unreadable();
    else {
      scan(main);
      if (main.length >= WINDOW) full();
      ends.set('', identities(main));
    }
    try {
      scan(await $.session.messages({ as: 'api' }));
    } catch {
      // No API form to read.
    }
    let agents = [];
    try {
      agents = (await $.agent.list()) ?? [];
    } catch {
      unreadable(TAINT_AGENTS); // The subagents cannot be listed: their names cannot be reserved.
    }
    // Read or not: this begin runs only where a session is bound, or in an event that isn't asked for
    // again. A transcript that can never be read taints; it doesn't start the session over each turn.
    everBound = true;
    for (const agent of agents) {
      if (typeof agent?.id !== 'string' || agent.id === '') continue;
      const rows = await readRows($, agent.id);
      if (rows === null) unreadable();
      else {
        scan(rows);
        if (rows.length >= WINDOW) full();
        ends.set(agent.id, identities(rows));
      }
    }
  }
  // The names this copy's earlier sidecars gave out may stand in texts no transcript shows (context).
  for (const word of given) shown.add(word);
  const taint = overflowed || truncated.size > 0 || unread;
  if (overflowed || truncated.size > 0) why = TAINT_NAMES;
  let session;
  try {
    session = await $.session.id();
  } catch {
    session = undefined;
  }
  for (const word of shown) seen.add(word);
  const sent = exactNames(seen, reserve);
  // In categories quis issues (any other name is a text's own), whatever the marks: the new sidecar
  // has no value for them, so a call that would write one is refused.
  const earlier = exactNames(
    [...shown].filter((word) => emittable.has(nameParts(word)[0])),
    {},
  );
  const answer = await call(
    $,
    'begin',
    {
      reserve,
      names: sent,
      ...(earlier.length > 0 ? { earlier } : {}),
      // Some of those names could not be read: any it has no value for may be one.
      ...(unread || earlier.length > MAX_RESERVED ? { unread: true } : {}),
      // While a category with cut waiting names is unlearnt, its cut names cannot be sent: taint
      // (a learnt filler category may have shrunk the names below the sidecar's own cap).
      ...(taint ? { taint: true, taint_why: taintWhy(why) } : {}),
      ...(typeof session === 'string' && session !== '' ? { session } : {}),
    },
    PROMPT_MS,
    {
      respawn: false,
      starting,
    },
  );
  // The rows begun with are reserved; the catch-up reads only what comes after, and sends none of
  // the names begun with again.
  cursors.clear();
  for (const [id, key] of ends) cursors.set(id, key);
  sentNames.clear();
  for (const name of sent) sentNames.add(name);
  liveTainted = false;
  refusalsShown.clear();
  // A session begun tainted says so (once); one begun clean may say so again when it is.
  if (taint) showTaint($, why);
  else taintShown = false;
  noteTaint($, answer);
  // A term synced since the hello adds its category.
  if (Array.isArray(answer?.categories)) for (const c of answer.categories) learn(c);
  // A promoted name is kept in $.state at once (a failed write is retried, and fails, at the next).
  keep($).catch(() => {});
  return reserve;
}

/**
 * The names `begin` sends: in the range, above the marks, at most one more than
 * the sidecar's reserved set holds, lowest (category, number) first. The
 * sidecar records the same ones it would of them all, and taints past the set.
 */
function exactNames(seen, reserve) {
  const names = [];
  for (const word of seen) {
    const cut = word.lastIndexOf('_');
    const digits = word.slice(cut + 1);
    if (digits.length > 9) continue; // past the range: no name can reach it
    const category = word.slice(0, cut);
    const n = Number(digits);
    if (n <= (reserve[category] ?? 0) || category.length > 256) continue;
    names.push([category, n]);
  }
  names.sort(([a, m], [b, n]) => (a < b ? -1 : a > b ? 1 : m - n));
  return names.slice(0, MAX_RESERVED + 1).map(([category, n]) => `${category}_${n}`);
}

// The calls that may go to a sidecar whose live session has not begun yet.
const BEFORE_BEGIN = new Set(['begin', 'end', 'ping', 'selftest']);

/** Resolve with `promise`, or reject as late after `ms`. */
function deadline($, promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = $.clock.after(ms, () => reject(new Late('no answer in time')));
    promise.then(
      (value) => {
        timer.cancel();
        resolve(value);
      },
      (error) => {
        timer.cancel();
        reject(error);
      },
    );
  });
}

/** Whether the sidecar still answers at all (a slow judgment is not death). */
async function alive($, current) {
  try {
    await call($, 'ping', {}, PING_MS, { respawn: false, probe: true });
    return sidecar === current;
  } catch {
    return false;
  }
}

/**
 * One sealed request to the sidecar; its answer. Fails the calling event
 * closed (it throws) on any problem; only a dead sidecar is started again,
 * and only a policy refusal or a forged answer blocks the session.
 */
function call($, op, fields, deadlineMs, options = {}) {
  const answer = request($, op, fields, deadlineMs, options);
  if (isEarly() && !BEFORE_BEGIN.has(op)) {
    earlyCalls.add(answer);
    const done = () => earlyCalls.delete(answer);
    answer.then(done, done);
  }
  return answer;
}

async function request(
  $,
  op,
  fields,
  deadlineMs,
  { respawn = true, starting = false, probe = false } = {},
) {
  // The begin with the transcript is running: what comes now is judged after it.
  if (!early && beginning !== null && !BEFORE_BEGIN.has(op)) await beginning;
  const current = sidecar;
  const usable = mode === 'ready' || (starting && mode === 'starting');
  if (current === null || !usable) throw new Error(NOT_RUNNING);
  // Nothing is judged, numbered or restored before the live session begins (`settle`).
  if (unbegun?.scan === true && !early && !BEFORE_BEGIN.has(op))
    throw new EventFailure("quis's program for this session has not begun");
  const n = current.next;
  current.next += 1;
  const plain = encoder.encode(
    JSON.stringify({ v: PROTOCOL, id: n, op, deadline_ms: deadlineMs, ...fields }),
  );
  // The envelope: base64 of the box (the text and a 16-byte tag), and a little framing.
  if (Math.ceil((plain.length + 16) / 3) * 4 + 64 > BODY_MAX)
    throw new TooLarge('too large to check');
  const sealed = chacha20poly1305(current.key, nonce(1, n), requestAd()).encrypt(plain);
  const body = JSON.stringify({ v: PROTOCOL, n, c: toBase64(sealed) });
  current.outstanding.add(n);
  let response;
  try {
    response = await deadline(
      $,
      $.http.fetch('http://quis-sidecar/v1', {
        method: 'POST',
        socketPath: current.socket,
        headers: { 'content-type': 'application/json' },
        body,
      }),
      deadlineMs + GRACE_MS,
    );
  } catch (error) {
    current.outstanding.delete(n);
    const message = String(error?.message ?? error);
    if (/\$\.http\.fetch: refused: |socketPath .* refused: /.test(message)) {
      // Policy: Claude Code will not let this plugin reach its sidecar.
      retire(current);
      sidecar = null;
      block(
        `Claude Code did not let the plugin reach quis on this computer (${message.slice(message.lastIndexOf('refused:') + 9)})`,
      );
      throw error;
    }
    if (/ refused: /.test(message)) throw new TooLarge('too large to check');
    if (probe) throw error;
    if (error instanceof Late || / aborted: /.test(message)) {
      // Slow, or gone? Ask once, briefly; restart only a sidecar that is gone.
      if (
        sidecar === current &&
        !(await alive($, current)) &&
        sidecar === current &&
        mode === 'ready'
      )
        lost();
      throw new Late('no answer in time');
    }
    if (sidecar === current && mode === 'ready') lost();
    if (!respawn) throw error;
    await ensure($);
    if (mode !== 'ready') throw error;
    return call($, op, fields, deadlineMs, { respawn: false });
  }
  if (sidecar !== current) throw new Error("quis's program for this session was replaced");
  let answer;
  try {
    if (response.status !== 200) throw new Error('refused');
    const envelope = JSON.parse(response.text);
    const rn = envelope?.n;
    if (
      envelope?.v !== PROTOCOL ||
      !Number.isSafeInteger(rn) ||
      rn < 1 ||
      typeof envelope.c !== 'string'
    )
      throw new Error('envelope');
    if (!current.outstanding.has(n)) throw new Error('replayed');
    // It opens only as the answer to request n (the associated data names n), and each
    // request is sent once, so no earlier answer can stand in for this one.
    const opened = chacha20poly1305(current.key, nonce(2, rn), responseAd(n)).decrypt(
      fromBase64(envelope.c),
    );
    answer = JSON.parse(decoder.decode(opened));
    if (answer?.id !== n) throw new Error('another answer');
  } catch {
    current.outstanding.delete(n);
    throw tampered($);
  }
  current.outstanding.delete(n);
  if (answer.ok !== true) {
    if (answer.error?.kind === 'version') {
      retire(current);
      sidecar = null;
      block("quis and its plugin don't fit together; run quis update");
    }
    const refused = new EventFailure(`quis refused ${op} (${String(answer.error?.kind)})`);
    refused.kind = answer.error?.kind;
    throw refused;
  }
  noteGiven(fields, answer);
  return answer;
}

/** Note the names a judging answer's texts hold and the request's don't: the sidecar gave them out. */
function noteGiven(fields, answer) {
  const texts = answer.text ?? answer.texts ?? answer.result;
  // A restore's answer (`restore_display`, `restore_tool_args`) holds fewer names, never more.
  if (texts === undefined) return;
  const after = new Set();
  namesIn(texts, after);
  if (after.size === 0) return;
  const before = new Set();
  namesIn(fields, before);
  for (const name of after) if (!before.has(name) && given.size < MAX_GIVEN) given.add(name);
}

/** A tool call while nothing can judge it: ask, or refuse (egress_guard). */
async function unchecked($, e, next) {
  const why = `quis cannot check this tool call: ${reason || NOT_RUNNING}.`;
  if (String(options.egress_guard ?? 'ask').toLowerCase() === 'deny') {
    return { deny: `${why} It was not run.` };
  }
  let answer = 'Refuse';
  try {
    answer = await $.ui.ask(
      `${why} Its placeholders are not restored and its result would reach the model unchecked.`,
      ['Run it unchecked', 'Refuse'],
    );
  } catch {
    // Nobody to ask (claude -p), or the question was dismissed.
  }
  if (answer !== 'Run it unchecked') return { deny: `${why} The user did not allow it unchecked.` };
  return next(e);
}

// What `rowShape` names: a field name of at most 32 identifier characters (anything else is
// counted, never shown), at most SHAPE_FIELDS of them a level, and the content block types
// Anthropic's API defines (any other is `other`).
const SHAPE_FIELD = /^[A-Za-z_$][A-Za-z0-9_$]{0,31}$/;
const SHAPE_FIELDS = 24;
const BLOCK_TYPES = new Set([
  'text',
  'tool_use',
  'tool_result',
  'thinking',
  'redacted_thinking',
  'image',
  'document',
  'server_tool_use',
  'web_search_tool_result',
]);

/**
 * What the rows of a transcript carry, without a word of their content: the union of their field
 * names and the kinds of their values (`role:string`), the same for their `message`, the content
 * blocks by type, and how many rows hold more than one tool use (a reply's blocks in one row). So
 * a live check can see whether rows carry an id, and whether a reply's blocks share a row.
 */
function rowShape(rows) {
  const kindOf = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
  const level = () => ({ fields: new Map(), other: 0 });
  const top = level();
  const message = level();
  const blocks = new Map();
  let several = 0;
  let odd = 0;
  const note = (into, value) => {
    for (const [key, v] of Object.entries(value)) {
      let kinds = into.fields.get(key);
      if (kinds === undefined) {
        if (!SHAPE_FIELD.test(key) || into.fields.size >= SHAPE_FIELDS) {
          into.other += 1;
          continue;
        }
        into.fields.set(key, (kinds = new Set()));
      }
      kinds.add(kindOf(v));
    }
  };
  for (const row of rows) {
    if (kindOf(row) !== 'object') {
      odd += 1;
      continue;
    }
    note(top, row);
    if (kindOf(row.message) === 'object') note(message, row.message);
    let uses = 0;
    for (const content of [row.content, row.message?.content]) {
      if (!Array.isArray(content)) continue;
      for (const block of content) {
        const type =
          typeof block?.type === 'string' && BLOCK_TYPES.has(block.type) ? block.type : 'other';
        blocks.set(type, (blocks.get(type) ?? 0) + 1);
        if (type === 'tool_use') uses += 1;
      }
    }
    if (Array.isArray(row.toolUses)) uses = Math.max(uses, row.toolUses.length);
    if (uses > 1) several += 1;
  }
  const show = ({ fields, other }) => {
    const parts = [...fields]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([key, kinds]) => `${key}:${[...kinds].sort().join('|')}`);
    if (other > 0) parts.push(`${other} other`);
    return `{${parts.join(', ')}}`;
  };
  const types = [...blocks]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([type, n]) => `${type}:${n}`)
    .join(', ');
  return (
    `transcript shape: row ${show(top)}; message ${show(message)}; blocks {${types}}; ` +
    `${several} ${several === 1 ? 'row' : 'rows'} with more than one tool use` +
    (odd > 0 ? `, ${odd} not an object` : '')
  );
}

async function selftest($) {
  const lines = ['quis in this session: it'];
  if (mode === 'off')
    return `${lines[0]} is off (the plugin's option mod), and this session is NOT protected by it.`;
  if (mode === 'routed') {
    return `${lines[0]} checks all of it: Claude Code is sent through quis's proxy here.`;
  }
  if (mode === 'aside') {
    return `${lines[0]} is off (${asideReason}): quis said so when the session started, and nothing is checked.`;
  }
  if (mode !== 'ready') return `${lines[0]} blocks every prompt: ${reason || NOT_RUNNING}.`;
  const test = await call($, 'selftest', {}, PROMPT_MS);
  const status = await call($, 'status', {}, PROMPT_MS);
  lines.push(
    `quis's program: running (protocol ${PROTOCOL}); configuration ${status.config_valid ? 'valid' : 'INVALID: every prompt is blocked'}`,
  );
  lines.push(
    `test: a made-up key ${test.obfuscated ? 'became a placeholder' : 'was NOT replaced'} and ${test.restored ? 'was restored' : 'was NOT restored'} (apart from this session)`,
  );
  lines.push(
    `this session: ${status.summary}${status.tainted ? ' (real values stay out of tool calls)' : ''}`,
  );
  // Counts only: how the catch-up can follow this transcript (rows with an id are read once).
  const rows = await readRows($);
  lines.push(
    rows === null
      ? 'transcript: unreadable'
      : `transcript: ${rows.length} rows readable, ${rows.filter((row) => rowKey(row) !== null).length} with an id`,
  );
  // Field names and kinds only, never a value: what a row carries, for the live check.
  if (rows !== null) lines.push(rowShape(rows));
  // Whether Claude Code records a tool call's row before its hook: 0 awaited says it does.
  lines.push(
    `tool-call rows: ${rowCounts.awaited} awaited, ${rowCounts.late} arrived late, ${rowCounts.overdue} overdue`,
  );
  // Whether Claude Code's requests to the model (turn.step) reach the mod, the main conversation's
  // and the subagents', and whether every tool call's conversation had sent one.
  lines.push(
    requestsMissing
      ? 'model requests: none delivered after a prompt (late sibling blocks unchecked)'
      : `model requests: ${requestCounts.main} main, ${requestCounts.agents} subagent; ${requestCounts.unseen} tool ${requestCounts.unseen === 1 ? 'call' : 'calls'} with no request seen`,
  );
  lines.push(
    'It checks what you type and what Claude Code reads and runs, not every part of a request. Images and other attachments are not checked. You read the real values in the terminal only.',
  );
  return lines.join('\n');
}
