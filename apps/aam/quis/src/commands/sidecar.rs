//! `quis sidecar`: the engine process of the Claude Code mod in the quis plugin
//! (docs/aam-plugin.md §8.1). A mod runs JavaScript inside Claude Code with no
//! WebAssembly, so it hands every text it judges to this process, which holds
//! one AAM session — maps, judgment cache, taint — in its memory and nowhere
//! else (§6); a session `begin` names also has its judgment memory
//! (`crate::memory`: keyed fingerprints, never text or a map), so a sidecar
//! restarted for a resumed session judges only what's new.
//!
//! The protocol is versioned JSON, one request and one response per message.
//! Every request carries `v` (the protocol, [`PROTOCOL`]), an `id` echoed in
//! its response, an `op` and a `deadline_ms`; a response that would come after
//! the deadline is an error instead, never a late answer. Two transports carry
//! it:
//!
//! - `quis sidecar`: JSON lines on stdin and stdout. It ends at stdin's end.
//! - `quis sidecar --listen`: what the mod uses. Claude Code's
//!   `$.process.spawn` writes its `input` once and closes stdin, so the mod
//!   passes a 32-byte key it generated that way; the sidecar listens on a Unix
//!   socket in a new private directory (0700, the socket 0600, peers of
//!   another user refused) and serves `POST /v1` (HTTP/1.1), every request
//!   and response sealed under that key with ChaCha20-Poly1305
//!   ([`crate::sealed`]). A process that takes the socket's place sees only
//!   ciphertext and cannot answer; a request that does not authenticate, or
//!   comes again, gets one fixed refusal. The key is never in an argument,
//!   the environment, a file or a log. `POST /alive` is for the plugin's
//!   hooks: the sidecar signs the hook's nonce and the Claude Code session it
//!   was begun for with an Ed25519 key made at start, whose public half the
//!   hello carries, so a hook stands down only for the mod of its own session.
//!   The process ends when its parent changes (Claude Code is gone), its
//!   stdout closes, on `end` with `exit`, or on SIGTERM, SIGINT or SIGHUP;
//!   never for being idle. The directory goes with it. Core dumps are
//!   off; on Linux it is not dumpable, and a macOS release build denies
//!   debugger attachment.
//!
//! Both start with one hello line on stdout: the protocol, the transport, the
//! socket and the public key, whether the session is routed through a live
//! quis proxy (then the mod stands down, as the proxy covers every byte), the
//! largest segment it judges, and the configuration's problems, by field.
//!
//! The ops: `judge_user` (typed text: obfuscated, censored or rejected),
//! `judge_document` (reminders, context), `judge_tool_description` (per
//! `judge_tools`), `restore_tool_args` (the restore policy of §4.5: what this
//! session emitted, taint, `restore.tool_calls`, `restore.categories`, and
//! only into tools that act on the machine), `obfuscate_tool_result`,
//! `restore_display`, `status`, `ping` (answers at once, whatever is
//! judging), `selftest` (a fake key judged and restored in a throwaway
//! session), `begin` (a fresh session for a Claude Code session id that
//! numbers above the placeholders the model may already hold) and `end`
//! (drops the map). A judging op may carry `model`, the model the Claude Code
//! session calls, which hybrid mode sends to the hosted gate as `target_model`
//! (`anthropic/<model>`; nothing when it does not read as a model id).
//! A response carries the text its op asks for and nothing else: the map
//! never crosses the transport, and no response but a restore carries an
//! original. Log lines carry op names, counts and timings only.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aam_core::asking::put::{restorable, Carried, Found, Put, Restorable, Running};
use aam_core::engine::Action;
use aam_core::hosted::CENSOR_MARKER;
use aam_core::pipeline::{rejection_text, JudgeTools, RequestCtx, RequestMode, Standalone, ToolCallRestore, CONFIG_INVALID_SIGNAL, WITHHELD};
use aam_core::session::{Numbering, Numbers, MAX_RESERVED};
use aam_core::{map_json_strings, placeholder_parts, Dict, Emitted, Outcome, Pipeline, Role};
use aam_activity::format as counted;
use aam_activity::Note;
use serde_json::{json, Map, Value};

use crate::activity;
use crate::config::Overrides;
use crate::routing;
use crate::safe_writes::{self, KeptBack, Stands};
use crate::team::says::invalid_text;
use crate::tool_results::{is_base64_data, read_mcp, read_values, Reader};

/// The protocol version. A request with another `v` is refused, so a mod and
/// a quis that do not match fail closed.
pub const PROTOCOL: u64 = crate::sealed::ENVELOPE;

/// The longest deadline a request may ask for.
const MAX_DEADLINE_MS: u64 = 600_000;

/// The largest request: a line on stdin, a body on the socket.
const MAX_REQUEST: usize = 16 * 1024 * 1024;

/// The largest request head on the socket.
const MAX_HEAD: usize = 16 * 1024;

/// The numbering contract the hello names ([`Core::hello`]): 2 since answers
/// carry `issued` and `begin` takes `names`; 3 since `begin` takes `taint`
/// and every judging answer carries `categories`; 4 since `reserve` takes the
/// names of a text the sidecar never sees. A mod refuses an older one.
const NUMBERING: u64 = 4;

/// The highest number `begin` reserves per category: the top of a session's
/// range (`MAX_PLACEHOLDER_NUMBER`, nine digits, as the mod's marks read).
const MAX_RESERVE: u64 = aam_core::session::MAX_PLACEHOLDER_NUMBER as u64;


/// How often the socket transport writes a heartbeat line to stdout.
const HEARTBEAT: Duration = Duration::from_secs(30);

/// The fake key `selftest` judges: shaped like an API key, marked as a fake.
const SELFTEST_KEY: &str = "sk-test-CANARY-quisselftest0a1b2c3d4e5f6a7b8c9d";

/// The longest Claude Code session id `begin` accepts.
const MAX_SESSION_ID: usize = 128;

/// The most tool descriptions one `judge_tool_descriptions` request takes (the mod sends 64).
const MAX_DESCRIPTIONS: usize = 1024;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Serve the Claude Code mod: read a key (64 hex characters, one line)
    /// from stdin, listen on a Unix socket in a new private directory for
    /// requests sealed under it, and print where in a hello line on stdout.
    /// Without it, requests are JSON lines on stdin.
    #[arg(long)]
    pub listen: bool,
    /// Once ended an idle --listen. It stays as long as its Claude Code does now: it holds what the
    /// session's placeholders stand for, and a session left open overnight goes on in the morning. Still
    /// taken from an older launcher, and without effect.
    #[arg(long, hide = true, value_parser = super::proxy::parse_duration, value_name = "DURATION")]
    pub idle_ttl: Option<Duration>,
    /// How often --listen checks that its parent is still there.
    #[arg(long, hide = true, default_value_t = 1000, value_name = "MS")]
    pub parent_poll_ms: u64,
}

/// The session the sidecar holds, and what it emitted into the conversation.
struct Live {
    pipeline: Arc<Pipeline>,
    /// Placeholders this session put into text the mod passed on (§4.5): the
    /// conversation is the mod's record, as for the browser extension.
    emitted: Emitted,
    /// Issued names that a file of the user's holds as its own text too (seen in what a tool that
    /// reads files brought back): a call may write them. At most [`MAX_RESERVED`].
    own: std::collections::BTreeSet<String>,
    /// The names (each to itself) a resumed or restarted session's transcript holds from before
    /// (`begin`'s `earlier`): this process has no value for them.
    earlier: Dict,
    /// Some of those names could not be read (`begin`'s `unread`): any name in a category quis issues
    /// that this process has no value for may be one.
    unread: bool,
    /// Where quis wrote `[REDACTED]` in what the model read, as keyed hashes.
    marks: safe_writes::Marks,
    /// The same for its placeholders, beside the files' own words of the same name.
    names: safe_writes::Marks,
}

impl Live {
    fn new(pipeline: Pipeline) -> Live {
        Live { pipeline: Arc::new(pipeline), emitted: Emitted::new(), own: Default::default(), earlier: Dict::default(), unread: false, marks: Default::default(), names: Default::default() }
    }

    /// The placeholders of `texts` this session keeps out of tool calls (`text` minus `tools` of its
    /// restore), and why each is.
    fn kept_back(&self, restore: &aam_core::providers::Restore, texts: &[&str]) -> BTreeMap<String, KeptBack> {
        let mut kept = BTreeMap::new();
        if restore.tools.len() == restore.text.len() {
            return kept;
        }
        let config = &self.pipeline.config().restore;
        for name in texts.iter().flat_map(|t| restore.text.find_matches(t)) {
            if kept.contains_key(name) || restore.tools.get(name).is_some() {
                continue;
            }
            let why = if self.pipeline.literals_tainted() {
                KeptBack::Literals
            } else if restore.text.categories(name).any(|c| {
                aam_core::members::member_mode(c, config.tool_calls, &config.categories) == ToolCallRestore::ProseOnly
            }) {
                KeptBack::Settings
            } else {
                KeptBack::Taint
            };
            kept.insert(name.to_string(), why);
        }
        kept
    }

    /// Note the marks and the placeholders of what the model reads (`texts`, each as given and as sent
    /// on). `tool`: what gave them, if a tool did.
    fn note_places<'t>(&mut self, tool: Option<&str>, texts: impl IntoIterator<Item = (&'t str, &'t str)>) {
        let dict = self.pipeline.restore_dict(&self.emitted);
        for (given, sent) in texts {
            self.marks.note(given, sent, || dict.scan_replace(sent));
            self.names.note_names(given, sent, &dict, tool.is_some_and(shows_files));
        }
    }

    /// Note the issued names `result` holds as text, where `tool` shows what files hold. Not another
    /// tool's: a subagent's report and an MCP server's answer repeat placeholders the model wrote.
    fn note_own(&mut self, tool: &str, result: &Value) {
        if (self.emitted.is_empty() && self.earlier.is_empty() && !self.unread) || !shows_files(tool) {
            return;
        }
        let mut words = std::collections::HashSet::new();
        for text in safe_writes::strings(result) {
            aam_core::scan::placeholder_words(text, &mut words);
        }
        for word in words {
            if self.own.len() < MAX_RESERVED && (self.unread || self.emitted.contains(&word) || self.earlier.get(&word).is_some()) {
                self.own.insert(word);
            }
        }
    }
}

/// Whether `tool`'s results show what files hold.
fn shows_files(tool: &str) -> bool {
    matches!(tool, "Read" | "Grep") || safe_writes::is_shell(tool)
}

/// Everything the transports share.
struct Core {
    /// The template sessions are made from; `None` when the config is invalid.
    base: Option<Arc<Pipeline>>,
    problems: Vec<String>,
    routing: Result<(), routing::NotRouted>,
    live: Mutex<Option<Live>>,
    /// The Claude Code session the live session was begun for (not secret).
    session: Mutex<Option<String>>,
    /// The categories the named term sets add to the engine's (a circuit may
    /// emit them): names only.
    term_set_categories: std::collections::BTreeSet<String>,
    /// Hybrid mode: when the live session's hosted calls must end, moved to
    /// each request's deadline (less [`hosted_reserve`]) once it holds the
    /// session, so retries never outlast a request.
    calls: quis_cli::hosted::CallDeadline,
    overrides: Overrides,
}

/// This process's one conversation at a time, as [`activity`] tells them apart.
const CONVERSATION: u64 = 0;

/// Count what the sidecar did.
fn count(notes: impl IntoIterator<Item = Note>) {
    activity::note(CONVERSATION, counted::Tool::ClaudeCode, notes);
}

/// A live session's sink ([`activity::sink`]).
fn counting() -> Option<aam_core::tally::TallySink> {
    activity::sink(counted::Tool::ClaudeCode, CONVERSATION)
}

/// Why the mod had the session tainted (`taint_why`), as it is counted.
fn held_why(request: &Value) -> counted::HeldBack {
    let named = request.get("taint_why").and_then(Value::as_str).and_then(counted::HeldBack::parse);
    let unread = request.get("unread").and_then(Value::as_bool) == Some(true);
    named.unwrap_or(if unread { counted::HeldBack::UnreadableConversation } else { counted::HeldBack::PlaceholderWords })
}

std::thread_local! {
    /// When the request this thread is answering must have its hosted calls
    /// done by ([`Core::handle`]).
    static HOSTED_BY: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// The part of a request's deadline kept to answer in after its hosted
/// calls: a tenth of it, at most 250 ms.
fn hosted_reserve(deadline: Duration) -> Duration {
    (deadline / 10).min(Duration::from_millis(250))
}

/// A request that cannot be answered: an error kind and a message with no value in it.
struct Refusal(&'static str, String);

fn refuse(kind: &'static str, message: impl Into<String>) -> Refusal {
    Refusal(kind, message.into())
}

impl Core {
    fn new(overrides: &Overrides) -> Result<Core, i32> {
        let calls = quis_cli::hosted::CallDeadline::default();
        let overrides = &Overrides { remote_deadline: Some(calls.clone()), team: crate::team::Use::Waits, ..overrides.clone() };
        let mut term_set_categories = std::collections::BTreeSet::new();
        let (base, problems) = match super::load(overrides)? {
            Ok((config, engine)) => {
                term_set_categories =
                    config.term_sets.values().flatten().map(|t| gate_core::placeholder_category(&t.category)).collect();
                let pipeline = Pipeline::new(engine, config.pipeline_config());
                super::keep_synced(pipeline.engine());
                crate::team::follow::keep(pipeline.engine(), overrides);
                (Some(Arc::new(pipeline)), Vec::new())
            }
            Err(problems) => (None, problems),
        };
        let routing = routing::check_env();
        let live = base.as_ref().map(|b| Live::new(b.new_session()));
        Ok(Core {
            base,
            problems,
            routing,
            live: Mutex::new(live),
            session: Mutex::new(None),
            term_set_categories,
            calls,
            overrides: overrides.clone(),
        })
    }

    fn hello(&self, socket: Option<(&Path, &str)>) -> Value {
        let max_segment_bytes = self
            .base
            .as_ref()
            .map_or(aam_core::pipeline::DEFAULT_MAX_SEGMENT_BYTES, |b| b.config().max_segment_bytes);
        let mut hello = json!({
            "quis_sidecar": 1,
            "protocol": PROTOCOL,
            "version": env!("CARGO_PKG_VERSION"),
            "transport": if socket.is_some() { "socket" } else { "stdio" },
            "routed": self.routing.is_ok(),
            "max_segment_bytes": max_segment_bytes,
            // The numbering contract: the judging answers carry `issued`, and `begin`
            // takes exact `names`. A mod that keeps its marks from `issued` refuses a sidecar
            // without it (an older quis would neither report them nor reserve the names).
            "numbering": NUMBERING,
            // The placeholder categories the engine can emit: the mod keeps the names it passed
            // on in these only (a name in any other category can never be issued), content-free.
            "categories": self.categories(),
            // Hybrid mode: judging uploads to the hosted gate, so the mod gives large payloads longer.
            "hybrid": self.base.as_ref().is_some_and(|b| b.engine().is_hybrid()),
            "core_dumps": core_dumps(),
            "config": if self.base.is_some() {
                json!({"valid": true})
            } else {
                json!({"valid": false, "problems": self.problems})
            },
        });
        if let Some((path, pubkey)) = socket {
            hello["socket"] = json!(path.to_string_lossy());
            hello["pubkey"] = json!(pubkey);
            // It answers `/put-in` and `/carried`: the mod tells the hooks, so that nobody in its place can claim to be older.
            hello["put_in"] = json!(true);
        }
        if let Err(why) = self.routing {
            hello["routing"] = json!(why.describe());
        }
        hello
    }

    /// Answer one request (its raw JSON). Returns the response and whether
    /// the process should exit once it is written.
    fn handle(&self, raw: &[u8]) -> (Value, bool) {
        let started = Instant::now();
        let (request, mended) = match crate::json_text::read(raw).map(|read| (read.value, read.mended)) {
            Some((v @ Value::Object(_), mended)) => (v, mended),
            _ => return (error(Value::Null, "bad_request", "the request is not a JSON object"), false),
        };
        let id = match request.get("id") {
            Some(id @ (Value::Number(_) | Value::String(_))) => id.clone(),
            _ => Value::Null,
        };
        if request.get("v").and_then(Value::as_u64) != Some(PROTOCOL) {
            let mut e = error(id, "version", format!("this quis and the quis plugin don't fit together (protocol {PROTOCOL}): run quis update"));
            e["protocol"] = json!(PROTOCOL);
            return (e, false);
        }
        let op = request.get("op").and_then(Value::as_str).unwrap_or("");
        let deadline = match request.get("deadline_ms").and_then(Value::as_u64) {
            Some(ms) if (1..=MAX_DEADLINE_MS).contains(&ms) => Duration::from_millis(ms),
            _ => return (error(id, "bad_request", format!("deadline_ms must be 1 to {MAX_DEADLINE_MS}")), false),
        };
        let exit = op == "end" && request.get("exit").and_then(Value::as_bool) == Some(true);
        let hosted_by = started + deadline - hosted_reserve(deadline);
        HOSTED_BY.with(|by| by.set(Some(hosted_by)));
        let mut answer = self.dispatch(op, &request);
        if let (true, Ok(fields)) = (mended, &mut answer) {
            // The text judged isn't quite the mod's own, so the mod gets it even where judging changed nothing.
            if fields.get("changed") == Some(&json!(false)) {
                let key = if request.get("is_error") == Some(&json!(true)) { "text" } else { "result" };
                fields["changed"] = json!(true);
                fields[key] = request[key].clone();
            }
        }
        HOSTED_BY.with(|by| by.set(None));
        // The background re-sync shares the client: past this request, its own timeout bounds it again.
        self.calls.clear(hosted_by);
        let elapsed = started.elapsed();
        tracing::debug!(op, micros = elapsed.as_micros() as u64, ok = answer.is_ok(), "sidecar request");
        // A late answer is dropped, but what judging did stands: its names are
        // emitted and numbered (never issued again) and its taint holds. The
        // model never saw them, so that only ever errs on the safe side.
        if elapsed > deadline {
            // The mod drops a prompt it has no answer for.
            if op == "judge_user" && !matches!(&answer, Ok(a) if a["verdict"] == "reject") {
                count([Note::Blocked(counted::Blocked::NotJudged)]);
            }
            tracing::warn!(op, millis = elapsed.as_millis() as u64, "sidecar request missed its deadline");
            return (error(id, "deadline", "the request took longer than its deadline_ms"), exit);
        }
        match answer {
            Ok(fields) => {
                let mut response = json!({"v": PROTOCOL, "id": id, "ok": true});
                if let (Value::Object(r), Value::Object(f)) = (&mut response, fields) {
                    r.extend(f);
                }
                (response, exit)
            }
            Err(Refusal(kind, message)) => (error(id, kind, message), false),
        }
    }

    fn dispatch(&self, op: &str, request: &Value) -> Result<Value, Refusal> {
        let _documents = activity::documents_are(match op {
            "obfuscate_tool_result" => counted::Place::ToolResult,
            _ => counted::Place::Context,
        });
        match op {
            "status" => Ok(self.status()),
            "ping" => Ok(json!({})),
            "begin" => self
                .begin(request)
                .map(|a| self.with_taint(a)),
            "end" => {
                self.end();
                Ok(json!({}))
            }
            "judge_user" => self.with_issued(self.judge_user(text_field(request, "text")?, target_model(request))),
            "judge_document" if request.get("prompt") == Some(&json!(true)) => {
                self.with_issued(self.judge_programs_prompt(request.get("texts"), target_model(request)))
            }
            "judge_document" => self.with_issued(self.judge_document(request.get("texts"), target_model(request))),
            "judge_tool_description" => self.with_issued(self.judge_tool_description(
                text_field(request, "tool")?,
                text_field(request, "text")?,
                target_model(request),
            )),
            "judge_tool_descriptions" => {
                self.with_issued(self.judge_tool_descriptions(request.get("items"), target_model(request)))
            }
            "restore_tool_args" => match request.get("args") {
                Some(Value::Object(args)) => {
                    // An older mod names no call: then the hook's question for it is one about a call nobody knows.
                    let id = request.get("tool_use_id").and_then(Value::as_str).unwrap_or_default();
                    Ok(self.restore_tool_args(text_field(request, "tool")?, id, args.clone()))
                }
                _ => Err(refuse("bad_request", "args must be an object")),
            },
            "obfuscate_tool_result" => {
                self.with_issued(self.obfuscate_tool_result(text_field(request, "tool")?, request, target_model(request)))
            }
            // The call ran: if the person was asked about it, they said yes.
            "ran" => {
                if let Some(live) = self.live().as_ref() {
                    live.pipeline.put_in().ran(text_field(request, "tool_use_id")?, &live.pipeline.answers());
                }
                Ok(json!({}))
            }
            "restore_display" => Ok(self.restore_display(text_field(request, "text")?)),
            "reserve" => self.reserve(request.get("names"), request.get("taint"), held_why(request)).map(|a| self.with_taint(a)),
            "selftest" => Ok(self.selftest()),
            _ => Err(refuse("unknown_op", "unknown op")),
        }
    }

    /// The placeholder categories the engine can emit, the named sets' included
    /// (names only; none without a valid config).
    fn categories(&self) -> Vec<String> {
        let Some(base) = &self.base else { return Vec::new() };
        let mut all = base.engine().placeholder_categories();
        all.extend(self.term_set_categories.iter().cloned());
        all.into_iter().collect()
    }

    /// The names of `texts` quis could have issued: in a category it issues, in its range.
    fn issuable(&self, texts: &[&str]) -> Vec<String> {
        let mut words = std::collections::HashSet::new();
        for text in texts {
            aam_core::scan::placeholder_words(text, &mut words);
        }
        let categories = self.categories();
        words.retain(|word| {
            placeholder_parts(word).is_some_and(|(category, _)| categories.iter().any(|c| c == category))
                && word.rsplit('_').next().is_some_and(|n| n.len() <= aam_core::session::MAX_PLACEHOLDER_DIGITS)
        });
        words.into_iter().collect()
    }

    /// A judging answer with what the session has issued (`issued`: the
    /// highest number per category; counts only, never a literal's), which
    /// the mod keeps as its marks: a restarted sidecar begins above them.
    fn with_issued(&self, answer: Result<Value, Refusal>) -> Result<Value, Refusal> {
        let mut answer = answer?;
        let issued = match self.live().as_ref() {
            Some(l) => json!(l.pipeline.numbering().lock().unwrap_or_else(|e| e.into_inner()).counters()),
            None => json!({}),
        };
        if let Value::Object(fields) = &mut answer {
            fields.insert("issued".into(), issued);
            // As of now: a term synced since the hello or the last begin adds its category.
            fields.insert("categories".into(), json!(self.categories()));
        }
        Ok(self.with_taint(answer))
    }

    /// `literals_tainted: true` in an answer while the live session is tainted for literals (no
    /// placeholder value goes into a tool call), so the mod can say so; absent otherwise.
    fn with_taint(&self, mut answer: Value) -> Value {
        let tainted = self.live().as_ref().is_some_and(|l| l.pipeline.literals_tainted());
        if tainted {
            count([Note::HeldBack(counted::HeldBack::PlaceholderWords)]);
        }
        if let (true, Value::Object(fields)) = (tainted, &mut answer) {
            fields.insert("literals_tainted".into(), json!(true));
        }
        answer
    }

    /// The live session, held: from here its hosted calls end by this
    /// thread's request's deadline.
    fn live(&self) -> std::sync::MutexGuard<'_, Option<Live>> {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(by) = HOSTED_BY.with(std::cell::Cell::get) {
            self.calls.set(by);
        }
        live
    }

    /// Why nothing can be judged here now, if nothing can: the configuration, or the team's guardrails.
    fn problems(&self) -> Option<Vec<String>> {
        if self.base.is_none() { Some(self.problems.clone()) } else { crate::team::refusing().map(|why| vec![why.into()]) }
    }

    /// Which tool descriptions are judged, as it is in force now: every one, so that each is withheld, while nothing can be.
    fn judge_tools(&self) -> JudgeTools {
        self.base.as_ref().filter(|_| self.problems().is_none()).map_or(JudgeTools::All, |b| b.judge_tools())
    }

    fn status(&self) -> Value {
        let live = self.live();
        let (summary, tainted, emitted) = match live.as_ref() {
            // Core's summary speaks of the proxy; here the sidecar holds the originals.
            Some(l) => (
                l.pipeline.stats().summary().replace("(a shell can still reach the proxy)", "(that does not stop an agent with a shell)"),
                l.pipeline.tainted() || l.pipeline.literals_tainted(),
                l.emitted.len(),
            ),
            None => (invalid_text(&self.problems), false, 0),
        };
        let summary = crate::team::refusing().map_or(summary, str::to_string);
        json!({
            "routed": self.routing.is_ok(),
            "tainted": tainted,
            "emitted": emitted,
            "config_valid": self.base.is_some(),
            "summary": summary,
        })
    }

    /// A fresh session numbering above `reserve` (`{CATEGORY: n}`: the marks,
    /// the highest name an earlier sidecar issued per category) and past the
    /// exact `names` a resumed transcript shows (reserved as any text's are:
    /// past 4,096 the session is tainted, never a floor), so a name there
    /// never restores to a different original (§4.5).
    ///
    /// `earlier`: the names among those the transcript shows that an earlier sidecar may have issued
    /// (in a category quis issues): a call that would write one is refused, since its value is gone.
    /// `unread`: some of the transcript could not be read, so any name in such a category may be one.
    fn begin(&self, request: &Value) -> Result<Value, Refusal> {
        let (reserve, taint, session) = (request.get("reserve"), request.get("taint"), request.get("session"));
        // The mod's names overflowed its bound once: the names it could not keep may collide, so the
        // new session is tainted for literals (no tool-call values), whatever the counts.
        let taint = match taint {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(refuse("bad_request", "taint must be a boolean")),
        };
        let unread = match request.get("unread") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(refuse("bad_request", "unread must be a boolean")),
        };
        let session = match session {
            None | Some(Value::Null) => None,
            Some(Value::String(id))
                if !id.is_empty() && id.len() <= MAX_SESSION_ID && id.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                Some(id.clone())
            }
            Some(_) => {
                return Err(refuse("bad_request", format!("session is 1 to {MAX_SESSION_ID} visible ASCII characters")))
            }
        };
        let mut counters = HashMap::new();
        match reserve {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                for (category, n) in map {
                    let valid_category = placeholder_parts(&format!("{category}_1")).is_some_and(|(c, _)| c == category);
                    let n = n.as_u64().filter(|n| *n <= MAX_RESERVE);
                    match (valid_category, n) {
                        (true, Some(n)) => {
                            counters.insert(category.clone(), n as u32);
                        }
                        _ => {
                            return Err(refuse(
                                "bad_request",
                                format!("reserve maps categories ([A-Z][A-Z0-9_]*) to whole numbers up to {MAX_RESERVE}"),
                            ))
                        }
                    }
                }
            }
            Some(_) => return Err(refuse("bad_request", "reserve must be an object")),
        }
        let names = placeholder_names(request, "names")?;
        let earlier = placeholder_names(request, "earlier")?;
        // From here this process judges a session: what it does is counted.
        activity::start(&self.overrides, counted::Tool::ClaudeCode, aam_activity::Lasting::Process);
        count([Note::NewConversation]);
        if self.base.is_none() {
            count(activity::failing(aam_core::pipeline::CONFIG_INVALID_SIGNAL));
        } else if taint {
            count([Note::HeldBack(held_why(request))]);
        }
        if let Some(base) = &self.base {
            let mut numbers = Numbers::begun(counters);
            numbers.reserve_words(names.iter().copied());
            if taint {
                numbers.taint_literals();
            }
            let numbering: Numbering = Arc::new(Mutex::new(numbers));
            // The Claude Code session's judgment memory: a sidecar restarted for a resumed
            // session judges only what's new.
            let memory = session
                .as_deref()
                .and_then(|id| crate::memory::open(true).and_then(|m| m.conversation(crate::memory::CLAUDE_CODE, id)));
            let mut live = Live::new(base.new_session_sharing(numbering).with_memory(memory).with_tally(counting()));
            live.earlier = Dict::new(earlier.iter().map(|name| (*name, *name)));
            live.unread = unread;
            *self.live() = Some(live);
        }
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = session;
        let reserved = reserve.and_then(|r| r.as_object()).map_or(0, |m| m.len());
        tracing::debug!(reserved, names = names.len(), "sidecar session begun");
        // As of now: a term synced since the hello adds its category.
        Ok(json!({ "categories": self.categories() }))
    }

    /// Drop the session's map: a fresh one takes its place.
    fn end(&self) {
        if let Some(base) = &self.base {
            *self.live() = Some(Live::new(base.new_session().with_tally(counting())));
            count([Note::NewConversation]);
        }
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = None;
        tracing::debug!("sidecar session ended");
    }

    fn judge_user(&self, text: &str, target_model: Option<String>) -> Result<Value, Refusal> {
        let mut live = self.live();
        let problems = self.problems();
        let Some(live) = live.as_mut().filter(|_| problems.is_none()) else {
            count(crate::team::refusing().and_then(|_| activity::failing(CONFIG_INVALID_SIGNAL)).into_iter().chain([Note::Blocked(counted::Blocked::NotJudged)]));
            return Ok(json!({
                "verdict": "reject",
                "signals": [CONFIG_INVALID_SIGNAL],
                "message": invalid_text(&problems.unwrap_or_default()),
            }));
        };
        let given = text;
        Ok(match live.pipeline.judge_text_at(text, Role::User, target_model, super::CLAUDE_ENDPOINT) {
            Standalone::Rejected { signals } => json!({
                "verdict": "reject",
                "message": rejection_text(&signals),
                "signals": signals,
            }),
            Standalone::Passed { text, action, reverse } => {
                live.emitted.extend(reverse.keys().map(String::from));
                live.note_places(None, [(given, text.as_str())]);
                json!({"verdict": "pass", "text": text, "action": action_name(action)})
            }
        })
    }

    fn judge_document(&self, texts: Option<&Value>, target_model: Option<String>) -> Result<Value, Refusal> {
        let texts: Vec<String> = match texts {
            Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
                items.iter().filter_map(Value::as_str).map(String::from).collect()
            }
            _ => return Err(refuse("bad_request", "texts must be an array of strings")),
        };
        Ok(json!({ "texts": self.documents(&texts, target_model) }))
    }

    /// [`Self::judge_document`] of a program's own prompt (`claude -p`): the mod sends none that is withheld whole, or that is
    /// nothing but what was cut (`register.js`, `prompt.submit`), so those count as not sent.
    fn judge_programs_prompt(&self, texts: Option<&Value>, target_model: Option<String>) -> Result<Value, Refusal> {
        let answer = self.judge_document(texts, target_model)?;
        let changed = |i: usize| answer["texts"][i].as_str().filter(|out| Some(*out) != texts.and_then(|t| t[i].as_str()));
        if let Some(out) = changed(0) {
            if out == WITHHELD {
                count([Note::Blocked(counted::Blocked::NotJudged)]);
            } else if !out.replace(CENSOR_MARKER, "").contains(char::is_alphanumeric) {
                count([Note::Blocked(counted::Blocked::Attack)]);
            }
        }
        Ok(answer)
    }

    /// Judge texts as documents (§5: censored, obfuscated, never rejected; an
    /// injection taints the session) in one request, so session numbering
    /// follows their order.
    fn documents(&self, texts: &[String], target_model: Option<String>) -> Vec<String> {
        self.judged_as(Role::Document, texts, target_model)
    }

    /// [`Self::documents`] for texts judged as `role`: [`Role::Page`] for a fetched page's.
    fn judged_as(&self, role: Role, texts: &[String], target_model: Option<String>) -> Vec<String> {
        let mut live = self.live();
        let Some(live) = live.as_mut().filter(|_| self.problems().is_none()) else {
            return texts.iter().map(|t| withheld(t)).collect();
        };
        let mut out = Vec::new();
        let mut ctx = live.pipeline.request(RequestMode::Normal);
        ctx.set_target_endpoint(super::CLAUDE_ENDPOINT);
        ctx.set_target_model(target_model);
        while ctx.next_pass() {
            out = texts.iter().map(|t| if role == Role::Page { ctx.page(t) } else { ctx.document(t) }).collect();
        }
        if let Outcome::Forward { reverse } = ctx.finish() {
            live.emitted.extend(reverse.keys().map(String::from));
        }
        live.note_places(None, texts.iter().map(String::as_str).zip(out.iter().map(String::as_str)));
        out
    }

    /// An MCP tool's description is a document that can taint (`judge_tools:
    /// mcp`, the default); a built-in's is the vendor's and goes as it is.
    fn judge_tool_description(&self, tool: &str, text: &str, target_model: Option<String>) -> Result<Value, Refusal> {
        let judge_tools = self.judge_tools();
        let judged = match judge_tools {
            JudgeTools::All => true,
            JudgeTools::Mcp => tool.starts_with("mcp__"),
            JudgeTools::None => false,
        };
        if !judged {
            // The model reads it all the same: its literals are reserved, as the proxy's pre-scan
            // reserves forward-only text, so a later secret never takes one's name.
            if let Some(l) = self.live().as_ref() {
                l.pipeline.reserve_text(text);
            }
            return Ok(json!({ "text": text }));
        }
        let mut out = self.documents(&[text.to_string()], target_model);
        Ok(json!({ "text": out.pop().unwrap_or_default() }))
    }

    /// A burst of tool descriptions (Claude Code describes every tool at once, hundreds a turn), each
    /// as [`Self::judge_tool_description`] would: the ones not judged reserved first, then the judged
    /// ones as the documents of one request, in order, so a hosted gate sees them in its own batches
    /// rather than one call each, one after another. Answers `texts`, in the items' order.
    fn judge_tool_descriptions(&self, items: Option<&Value>, target_model: Option<String>) -> Result<Value, Refusal> {
        let bad = || refuse("bad_request", format!("items must be an array of at most {MAX_DESCRIPTIONS} {{tool, text}} strings"));
        let items: Vec<(&str, &str)> = match items {
            Some(Value::Array(items)) if items.len() <= MAX_DESCRIPTIONS => items
                .iter()
                .map(|item| match (item.get("tool").and_then(Value::as_str), item.get("text").and_then(Value::as_str)) {
                    (Some(tool), Some(text)) => Ok((tool, text)),
                    _ => Err(bad()),
                })
                .collect::<Result<_, _>>()?,
            _ => return Err(bad()),
        };
        let judge_tools = self.judge_tools();
        let judged = |tool: &str| match judge_tools {
            JudgeTools::All => true,
            JudgeTools::Mcp => tool.starts_with("mcp__"),
            JudgeTools::None => false,
        };
        // Passed on as they are, but the model reads them: their literals are reserved first.
        if let Some(l) = self.live().as_ref() {
            for (_, text) in items.iter().filter(|(tool, _)| !judged(tool)) {
                l.pipeline.reserve_text(text);
            }
        }
        let texts: Vec<String> = items.iter().filter(|(tool, _)| judged(tool)).map(|(_, text)| text.to_string()).collect();
        let mut out = self.documents(&texts, target_model).into_iter();
        let texts: Vec<String> = items
            .iter()
            .map(|(tool, text)| if judged(tool) { out.next().unwrap_or_default() } else { text.to_string() })
            .collect();
        Ok(json!({ "texts": texts }))
    }

    /// Restore placeholders inside a tool call's arguments — every string and
    /// object key (§4.5, JSON mode) — by the restore policy: only names this
    /// session emitted; not a category set to `prose_only`; no `SECRET` once
    /// the session is tainted. Only into tools that act on the machine; the
    /// arguments of tools that reach a model or the screen keep their
    /// placeholders ([`restorable`]).
    ///
    /// A call that would write a placeholder this session keeps back or no longer has the value of, or a
    /// mark quis made, into a file or a command (`crate::safe_writes`) is answered with `refused {kind, message, notice}`: the mod doesn't run it.
    ///
    /// One exception to taint: a secret goes back into the file that holds it already, which adds nothing
    /// to it, so that a tainted session can still edit that file. This process looks (a plain file, at
    /// most 8 MiB, its path in full and spelled plainly), and says no more than the answer shows.
    fn restore_tool_args(&self, tool: &str, id: &str, args: Map<String, Value>) -> Value {
        // Only a call with something kept back needs the file, which is read without the session held.
        let answer = self.restored_args(tool, id, &args, None);
        match answer {
            Ok(answer) => answer,
            Err(path) => {
                let file = safe_writes::read_target(&path).unwrap_or_default();
                self.restored_args(tool, id, &args, Some(&file)).unwrap_or_else(|_| json!({"args": args, "restored": 0}))
            }
        }
    }

    /// [`Self::restore_tool_args`]'s answer; `Err` with the path of the file the call writes when what
    /// that file holds (`file`, empty when it can't be read) decides it and isn't given.
    fn restored_args(&self, tool: &str, id: &str, args: &Map<String, Value>, file: Option<&str>) -> Result<Value, String> {
        let mut args = args.clone();
        let live = self.live();
        let Some(live) = live.as_ref() else {
            return Ok(json!({"args": args, "restored": 0}));
        };
        // The model wrote these arguments, and it reads them again: their literals are reserved,
        // so a later secret never takes one's name (each hook is a request of its own).
        live.pipeline.reserve_value(&Value::Object(args.clone()));
        let fields: Option<&[&str]> = match restorable(tool) {
            Restorable::All => None,
            Restorable::Fields(fields) => Some(fields),
            Restorable::Nothing => {
                live.pipeline.put_in().note(Running { id, tool, args: &Value::Null, looks: None }, [], &Dict::default(), &live.pipeline.answers());
                return Ok(json!({"args": args, "restored": 0}));
            }
        };
        let restore = live.pipeline.reply_restore(live.pipeline.restore_dict(&live.emitted));
        live.pipeline.put_in().know(restore.text.clone());
        let texts = safe_writes::written_texts(tool, &args);
        let marked = texts.iter().any(|t| live.marks.holds_ours(t, safe_writes::writes_whole(tool)));
        let mut kept = live.kept_back(&restore, &texts);
        // Those from before this process began: it has no value for them.
        let mut earlier: BTreeSet<String> =
            texts.iter().flat_map(|t| live.earlier.find_matches(t)).map(String::from).collect();
        if live.unread {
            earlier.extend(self.issuable(&texts));
        }
        earlier.retain(|name| restore.text.get(name).is_none() && !live.own.contains(name));
        let whole = safe_writes::writes_whole(tool);
        let path = safe_writes::target_field(tool).and_then(|f| args.get(f)).and_then(Value::as_str).map(str::to_string);
        // The issued names in what is written (the path is no text of a file's).
        let is_path = |text: &str| path.as_deref() == Some(text);
        let issued: BTreeSet<&str> =
            texts.iter().filter(|t| !is_path(t)).flat_map(|t| restore.text.find_matches(t)).collect();
        // The placeholders whose value goes back into this one call: what it writes holds it already.
        let mut held = Dict::default();
        let mut file_words = std::collections::HashSet::new();
        let mut file_holds: BTreeSet<String> = BTreeSet::new();
        let asks_file = !kept.is_empty() || !earlier.is_empty() || issued.iter().any(|name| live.own.contains(*name));
        if let Some(path) = path.as_deref().filter(|_| asks_file) {
            let in_path = restore.text.find_matches(path);
            // As the tool gets it.
            let path = &restore.tools.scan_replace(path);
            let Some(file) = file else { return Err(path.clone()) };
            aam_core::scan::placeholder_words(file, &mut file_words);
            // Only for the names it decides about; a path that could mean another file to Claude Code
            // gets no value put back.
            if safe_writes::names_one_file(path) {
                let asked = issued.iter().filter(|n| kept.contains_key(**n) || live.own.contains(**n) || file_words.contains(**n));
                file_holds = safe_writes::held_by(file, asked.map(|name| name.to_string()), &restore.text);
            }
            held = restore.text.filtered(|name| {
                kept.get(name) == Some(&KeptBack::Taint) && !in_path.contains(&name) && file_holds.contains(name)
            });
            kept.retain(|name, _| held.get(name).is_none());
            // One the file has as its own text: this call writes nothing of quis's there.
            earlier.retain(|name| !file_words.contains(name));
        }
        // The names that are a text's own word too: at each place, the words beside it say which is
        // meant, else the file the call writes, if it holds only one of the two.
        let twofold: std::collections::HashSet<&str> =
            issued.iter().copied().filter(|name| live.own.contains(*name) || file_words.contains(*name)).collect();
        let places = |text: &str| -> Vec<(usize, String, Stands)> {
            if twofold.is_empty() || is_path(text) {
                return Vec::new();
            }
            let places = live.names.stands(text, &twofold, whole).into_iter();
            places
                .map(|(at, name, stands)| {
                    let stands = match (stands, file_words.contains(name), file_holds.contains(name)) {
                        (Stands::Unclear, true, false) => Stands::Own,
                        (Stands::Unclear, false, true) => Stands::Value,
                        (stands, ..) => stands,
                    };
                    (at, name.to_string(), stands)
                })
                .collect()
        };
        let mut unclear = BTreeSet::new();
        let mut meant = BTreeSet::new();
        for (_, name, stands) in texts.iter().flat_map(|text| places(text)) {
            match stands {
                Stands::Own => {}
                Stands::Value => {
                    meant.insert(name);
                }
                // Kept back or not: a wrong guess writes a value where the word stood, or the word where
                // the value did.
                Stands::Unclear => {
                    unclear.insert(name);
                }
            }
        }
        kept.retain(|name, _| !twofold.contains(name.as_str()) || meant.contains(name));
        // The one with a way out first.
        let refused = if !earlier.is_empty() {
            Some((RefusalKind::Earlier, safe_writes::earlier_refusal(tool, &earlier), safe_writes::earlier_notice(&earlier)))
        } else if !kept.is_empty() {
            Some((RefusalKind::Placeholder, safe_writes::placeholder_refusal(tool, &kept), safe_writes::placeholder_notice(&kept)))
        } else if !unclear.is_empty() {
            Some((RefusalKind::Unclear, safe_writes::unclear_refusal(tool, &unclear), safe_writes::unclear_notice(&unclear)))
        } else if marked {
            Some((RefusalKind::Mark, safe_writes::mark_refusal(tool), safe_writes::mark_notice()))
        } else {
            None
        };
        // A call that isn't run gets no more than it always did.
        let dict = if refused.is_none() && !held.is_empty() {
            tracing::debug!(tool = tool_label(tool), held = held.len(), "secrets go back into the file that holds them");
            Arc::new(restore.text.filtered(|name| restore.tools.get(name).is_some() || held.get(name).is_some()))
        } else {
            restore.tools
        };
        let mut restored = 0usize;
        let mut put: BTreeSet<String> = BTreeSet::new();
        let mut apply = |value: &mut Value| {
            map_json_strings(value, &mut |s| {
                // Around each word that isn't told to stand for a value: a whole word, so no
                // placeholder reaches across its edges.
                let mut out = String::with_capacity(s.len());
                let mut from = 0;
                let words = places(s).into_iter().filter(|(.., stands)| *stands != Stands::Value);
                for (at, word) in words.map(|(at, name, _)| (at, name)).chain([(s.len(), String::new())]) {
                    let piece = &s[from..at];
                    let names = dict.find_matches(piece);
                    restored += names.len();
                    put.extend(names.into_iter().map(String::from));
                    out.push_str(&dict.scan_replace(piece));
                    out.push_str(&word);
                    from = at + word.len();
                }
                out
            })
        };
        match fields {
            None => {
                let mut whole = Value::Object(std::mem::take(&mut args));
                apply(&mut whole);
                if let Value::Object(map) = whole {
                    args = map;
                }
            }
            Some(fields) => {
                for field in fields {
                    if let Some(value @ Value::String(_)) = args.get_mut(*field) {
                        apply(value);
                    }
                }
            }
        }
        tracing::debug!(tool = tool_label(tool), restored, "tool arguments restored");
        // Restored all the same: a mod older than `refused` runs the call as it always did.
        let whole = Value::Object(args);
        let looks = |text: &str| self.secrets_in(live, text);
        let running = Running { id, tool, args: &whole, looks: super::hook::is_guarded(tool).then_some(&looks) };
        let asks = live.pipeline.put_in().note(running, put, &dict, &live.pipeline.answers());
        let mut answer = json!({"args": whole, "restored": restored});
        if asks {
            // The hook will ask about it: the mod says when it ran (`ran`).
            answer["asks"] = json!(true);
        }
        if let Some((kind, message, notice)) = refused {
            tracing::debug!(tool = tool_label(tool), kind = kind.name(), "a call that would write quis's own text refused");
            count([Note::Stopped { call: call_kind(tool), why: kind.counted() }]);
            answer["refused"] = json!({"kind": kind.name(), "message": message, "notice": notice});
        }
        Ok(answer)
    }

    /// What looks like a password or key in `text`, as the hook sees it: judged by the engine alone, and nothing of it noted,
    /// counted or given a name. None where the hook will say that it couldn't check it.
    fn secrets_in(&self, live: &Live, text: &str) -> Vec<String> {
        if text.len() > live.pipeline.config().max_segment_bytes {
            return Vec::new();
        }
        let engine = live.pipeline.engine();
        let judged = engine.judge_with_for(&engine.policies(), text, Role::Document, "", super::CLAUDE_ENDPOINT);
        let is_secret = |name: &str| aam_core::placeholder_parts(name).is_some_and(|(category, _)| aam_core::pipeline::TAINT_CATEGORIES.contains(&category));
        judged.map(|j| j.map.into_iter().filter(|(name, _)| is_secret(name)).map(|(_, value)| value).collect()).unwrap_or_default()
    }

    /// Judge a tool's result as documents (§5): every text string of it —
    /// never binary data — censored and obfuscated, known originals
    /// forward-mapped, an injection tainting the session. An error result is
    /// judged as the text the model reads.
    fn obfuscate_tool_result(&self, tool: &str, request: &Value, target_model: Option<String>) -> Result<Value, Refusal> {
        let role = super::hook::result_role(tool);
        if request.get("is_error").and_then(Value::as_bool) == Some(true) {
            let text = text_field(request, "text")?;
            let mut out = self.judged_as(role, &[text.to_string()], target_model);
            let judged = out.pop().unwrap_or_default();
            return Ok(if judged == text {
                json!({"changed": false})
            } else {
                json!({"changed": true, "text": judged})
            });
        }
        let Some(original) = request.get("result") else {
            return Err(refuse("bad_request", "result is missing"));
        };
        let mut result = original.clone();
        {
            let mut live = self.live();
            match live.as_mut().filter(|_| self.problems().is_none()) {
                None => read_result(tool, &mut result, &mut Withheld),
                Some(live) => {
                    // What is left unjudged as binary data (a picture's base64, a Read
                    // of an image, a Bash image's stdout) may still reach the model as text: every
                    // string's literals are reserved, the judged ones' again (a no-op).
                    live.pipeline.reserve_value(original);
                    live.note_own(tool, original);
                    let max_segment_bytes = live.pipeline.config().max_segment_bytes;
                    let mut ctx = live.pipeline.request(RequestMode::Normal);
                    ctx.set_target_endpoint(super::CLAUDE_ENDPOINT);
                    ctx.set_target_model(target_model);
                    let mut marked: Vec<(String, String)> = Vec::new();
                    while ctx.next_pass() {
                        result = original.clone();
                        marked.clear();
                        read_result(tool, &mut result, &mut Judged { ctx: &mut ctx, role, max_segment_bytes, marked: &mut marked });
                    }
                    if let Outcome::Forward { reverse } = ctx.finish() {
                        live.emitted.extend(reverse.keys().map(String::from));
                    }
                    live.note_places(Some(tool), marked.iter().map(|(given, sent)| (given.as_str(), sent.as_str())));
                }
            }
        }
        Ok(if &result == original {
            json!({"changed": false})
        } else {
            json!({"changed": true, "result": result})
        })
    }

    /// Judge a fixed fake key in a throwaway session (the live one keeps its
    /// numbering) and restore it: whether the engine and the restore work.
    /// Counts only, never the key.
    fn selftest(&self) -> Value {
        let Some(base) = self.base.as_ref().filter(|_| self.problems().is_none()) else {
            return json!({"obfuscated": false, "restored": false});
        };
        let throwaway = base.new_session();
        let (obfuscated, restored) = match throwaway.judge_text(&format!("the key is {SELFTEST_KEY}"), Role::User) {
            Standalone::Passed { text, reverse, .. } => {
                let obfuscated = !text.contains(SELFTEST_KEY) && !reverse.is_empty();
                (obfuscated, obfuscated && reverse.scan_replace(&text).contains(SELFTEST_KEY))
            }
            Standalone::Rejected { .. } => (false, false),
        };
        json!({"obfuscated": obfuscated, "restored": restored})
    }

    /// Reserve the placeholder-shaped `names` of a text the model reads but the
    /// sidecar never sees (the model's reply where nothing restores it, or one
    /// never drawn): names only, never text, at most [`MAX_RESERVED`] + 1, as
    /// `begin` takes them. `taint`: the mod had more than it could send, so the
    /// session is tainted for literals. Nothing is restored or answered.
    fn reserve(&self, names: Option<&Value>, taint: Option<&Value>, why: counted::HeldBack) -> Result<Value, Refusal> {
        let taint = match taint {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(refuse("bad_request", "taint must be a boolean")),
        };
        let names: Vec<&str> = match names {
            Some(Value::Array(items)) if items.len() <= MAX_RESERVED + 1 => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item.as_str() {
                        Some(name) if is_placeholder_name(name) => out.push(name),
                        _ => return Err(refuse("bad_request", "names must be placeholders ([A-Z][A-Z0-9_]*_N)")),
                    }
                }
                out
            }
            _ => {
                return Err(refuse(
                    "bad_request",
                    format!("names must be an array of at most {} placeholders", MAX_RESERVED + 1),
                ))
            }
        };
        if let Some(l) = self.live().as_ref() {
            let numbering = l.pipeline.numbering();
            let mut numbers = numbering.lock().unwrap_or_else(|e| e.into_inner());
            numbers.reserve_words(names.iter().copied());
            if taint {
                numbers.taint_literals();
                count([Note::HeldBack(why)]);
            }
        }
        Ok(json!({}))
    }

    /// Restore for the screen: every placeholder this session emitted, in
    /// prose (taint and `prose_only` govern tool calls, not prose).
    fn restore_display(&self, text: &str) -> Value {
        let live = self.live();
        // The model wrote this text, and it reads it again: its literals are reserved.
        if let Some(l) = live.as_ref() {
            l.pipeline.reserve_text(text);
        }
        let restored = match live.as_ref() {
            Some(l) if !l.emitted.is_empty() => l.pipeline.restore_dict(&l.emitted).scan_replace(text),
            _ => text.to_string(),
        };
        json!({ "text": restored })
    }
}

/// The placeholder names in `begin`'s `field`, an array of them; none without it.
fn placeholder_names<'r>(request: &'r Value, field: &str) -> Result<Vec<&'r str>, Refusal> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().filter(|name| is_placeholder_name(name)))
            .collect::<Option<_>>()
            .ok_or_else(|| refuse("bad_request", format!("{field} must be placeholders ([A-Z][A-Z0-9_]*_N)"))),
        Some(_) => Err(refuse("bad_request", format!("{field} must be an array of placeholders"))),
    }
}

/// Placeholder-shaped (`^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`), at any number of digits.
fn is_placeholder_name(name: &str) -> bool {
    let Some((category, digits)) = name.rsplit_once('_') else { return false };
    let mut c = category.bytes();
    c.next().is_some_and(|b| b.is_ascii_uppercase())
        && c.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && digits.bytes().next().is_some_and(|b| (b'1'..=b'9').contains(&b))
        && digits.bytes().all(|b| b.is_ascii_digit())
}

/// What a refused call would have done.
pub(super) fn call_kind(tool: &str) -> counted::Call {
    if safe_writes::target_field(tool).is_some() {
        counted::Call::File
    } else if safe_writes::is_shell(tool) {
        counted::Call::Command
    } else {
        counted::Call::Other
    }
}

/// Why a call is refused. The mod shows each kind once a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusalKind {
    /// A name from before this session, whose value is gone.
    Earlier,
    /// A name this session issued and keeps back.
    Placeholder,
    /// A name that may be quis's or the text's own word.
    Unclear,
    /// A mark quis made.
    Mark,
}

impl RefusalKind {
    /// As the answer names it (`refused.kind`).
    fn name(self) -> &'static str {
        match self {
            RefusalKind::Earlier => "earlier",
            RefusalKind::Placeholder => "placeholder",
            RefusalKind::Unclear => "unclear",
            RefusalKind::Mark => "mark",
        }
    }

    /// As it is counted: every kind has its own reason.
    fn counted(self) -> counted::Stopped {
        match self {
            RefusalKind::Earlier => counted::Stopped::EarlierSession,
            RefusalKind::Placeholder => counted::Stopped::KeptBack,
            RefusalKind::Unclear => counted::Stopped::OwnWord,
            RefusalKind::Mark => counted::Stopped::Mark,
        }
    }
}

fn error(id: Value, kind: &str, message: impl Into<String>) -> Value {
    json!({"v": PROTOCOL, "id": id, "ok": false, "error": {"kind": kind, "message": message.into()}})
}

/// A judging request's `model` as `target_model` for the hosted gate (hybrid
/// mode): a Claude model unless it names its vendor; none when absent or not
/// a model id.
fn target_model(request: &Value) -> Option<String> {
    request.get("model").and_then(Value::as_str).and_then(|m| aam_core::hosted::target_model("anthropic", m))
}

fn text_field<'a>(request: &'a Value, key: &str) -> Result<&'a str, Refusal> {
    request
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Refusal("bad_request", format!("{key} must be a string")))
}

fn withheld(text: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        WITHHELD.to_string()
    }
}

fn action_name(action: Option<Action>) -> &'static str {
    match action {
        Some(Action::Reject) => "reject",
        Some(Action::Censor) => "censor",
        Some(Action::Redact) => "redact",
        Some(Action::Obfuscate) => "obfuscate",
        Some(Action::Allow) | None => "allow",
    }
}

/// A tool name for a log line: built-ins by name, MCP tools as `mcp`.
fn tool_label(tool: &str) -> &str {
    if tool.starts_with("mcp__") || tool.len() > 32 || !tool.bytes().all(|b| b.is_ascii_alphanumeric()) {
        "mcp-or-other"
    } else {
        tool
    }
}

/// Every text of a tool's result the model may read ([`crate::tool_results`]), never binary data (§5); and the names of an
/// MCP result's fields. Another tool's names are its own, and Claude Code refuses it with others.
fn read_result(tool: &str, value: &mut Value, reader: &mut dyn Reader) {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    if tool == "Read" && matches!(kind, "image" | "pdf") {
        return;
    }
    let is_image = tool == "Bash" && value.get("isImage").and_then(Value::as_bool) == Some(true);
    match value {
        _ if tool.starts_with("mcp__") => read_mcp(value, reader),
        Value::Object(map) if is_image => {
            for (key, v) in map.iter_mut() {
                if key != "stdout" || !v.as_str().is_some_and(is_base64_data) {
                    read_values(v, reader);
                }
            }
        }
        _ => read_values(value, reader),
    }
}

/// Judges a result's texts in a request of the session. `marked`: each text and what was sent for it, where that may hold a
/// mark or a placeholder.
struct Judged<'a, 'p> {
    ctx: &'a mut RequestCtx<'p>,
    role: Role,
    max_segment_bytes: usize,
    marked: &'a mut Vec<(String, String)>,
}

impl Judged<'_, '_> {
    fn judge(&mut self, text: &str) -> String {
        if self.role == Role::Page { self.ctx.page(text) } else { self.ctx.document(text) }
    }
}

impl Reader for Judged<'_, '_> {
    fn text(&mut self, text: &str) -> Option<String> {
        if text.len() > self.max_segment_bytes && is_base64_data(text) {
            return None;
        }
        let sent = self.judge(text);
        if sent.contains(CENSOR_MARKER) || sent.contains('_') {
            self.marked.push((text.to_string(), sent.clone()));
        }
        (sent != text).then_some(sent)
    }

    fn passes(&mut self, names: &str) -> bool {
        self.judge(names) == names
    }
}

/// Withholds every text: there is no session to judge it in.
struct Withheld;

impl Reader for Withheld {
    fn text(&mut self, text: &str) -> Option<String> {
        Some(withheld(text))
    }

    fn passes(&mut self, _names: &str) -> bool {
        false
    }
}

/// What `POST /alive` signs: the hook's nonce and the session begun.
fn alive_message(nonce: &str, session: &str) -> String {
    format!("quis-sidecar/{PROTOCOL} alive\n{nonce}\n{session}")
}

/// Whether `path` is a live `quis sidecar --listen` socket of this user that
/// judges Claude Code session `session`: the socket and its directory are the
/// user's own and closed to others, and its answer to a fresh nonce is signed
/// with the key `pubkey_hex` names (the hello's, which the mod hands its
/// session's hooks as `QUIS_MOD_PUBKEY`). The plugin's hooks use it to leave a
/// session the mod judges to the mod; a nested session that inherited the
/// variables, a stopped sidecar or a process in the socket's place gets no
/// stand-down.
pub fn judges_session(path: &str, pubkey_hex: &str, session: &str) -> bool {
    let mut nonce = [0u8; 32];
    if session.is_empty() || ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).is_err() {
        return false;
    }
    let nonce = crate::sealed::hex(&nonce);
    let answer = ask(path, pubkey_hex, "/alive", &json!({ "nonce": nonce }), |answer| {
        (answer["session"].as_str() == Some(session)).then(|| alive_message(&nonce, session))
    });
    answer.is_ok()
}

/// How many secrets this session's sidecar put into the call `id`, as it signs it ([`crate::put_in`]).
pub fn put_into(path: &str, pubkey_hex: &str, nonce: &str, session: &str, id: &str) -> Result<Put, NoAnswer> {
    let question = json!({"nonce": nonce, "session": session, "id": id});
    let answer = ask(path, pubkey_hex, "/put-in", &question, |answer| {
        (answer["session"].as_str() == Some(session)).then(|| crate::put_in::sidecar_message(nonce, session, id, answer["put"].as_str().unwrap_or_default()))
    })?;
    answer["put"].as_str().and_then(|put| put.parse().ok()).ok_or(NoAnswer::None)
}

/// What this session's sidecar says of what the hook found that the call `id` takes with it, as it signs it.
pub fn carried(path: &str, pubkey_hex: &str, nonce: &str, session: &str, id: &str, found: &Found) -> Result<Carried, NoAnswer> {
    let question = json!({"nonce": nonce, "session": session, "id": id, "found": found});
    let answer = ask(path, pubkey_hex, "/carried", &question, |answer| {
        let said = answer["carried"].as_str().unwrap_or_default();
        (answer["session"].as_str() == Some(session)).then(|| crate::put_in::sidecar_carried(nonce, session, id, found, said))
    })?;
    answer["carried"].as_str().and_then(|said| serde_json::from_str(said).ok()).ok_or(NoAnswer::None)
}

/// Why a question got no answer that counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAnswer {
    /// It doesn't know the question (404, 405), as one from before this quis.
    Unknown,
    None,
}

/// Ask the sidecar at `path`: its answer, if the socket and its directory are this user's own and closed to others, and it
/// is signed as `signed` says it must be, with the key `pubkey_hex` names.
fn ask(path: &str, pubkey_hex: &str, what: &str, question: &Value, signed: impl FnOnce(&Value) -> Option<String>) -> Result<Value, NoAnswer> {
    let raw = exchange(path, pubkey_hex, what, question).ok_or(NoAnswer::None)?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or(NoAnswer::None)?;
    if head.starts_with("HTTP/1.1 404 ") || head.starts_with("HTTP/1.1 405 ") {
        return Err(NoAnswer::Unknown);
    }
    let answer: Value = serde_json::from_str(body).ok().filter(|_| head.starts_with("HTTP/1.1 200 ")).ok_or(NoAnswer::None)?;
    verified(&answer, pubkey_hex, signed).ok_or(NoAnswer::None).map(|()| answer)
}

fn verified(answer: &Value, pubkey_hex: &str, signed: impl FnOnce(&Value) -> Option<String>) -> Option<()> {
    let pubkey = crate::sealed::unhex::<32>(pubkey_hex)?;
    let sig = answer["sig"].as_str().and_then(crate::sealed::unhex::<64>)?;
    let message = signed(answer)?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pubkey).verify(message.as_bytes(), &sig).ok()
}

/// What the sidecar at `path` says to a question, if the socket and its directory are this user's own and closed to others.
fn exchange(path: &str, pubkey_hex: &str, what: &str, question: &Value) -> Option<String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let path = Path::new(path);
    crate::sealed::unhex::<32>(pubkey_hex).filter(|_| path.is_absolute())?;
    let uid = unsafe { libc::geteuid() };
    let private = |m: &std::fs::Metadata| m.uid() == uid && m.mode() & 0o077 == 0;
    let (socket, dir) = (std::fs::symlink_metadata(path).ok()?, std::fs::symlink_metadata(path.parent()?).ok()?);
    if !socket.file_type().is_socket() || !dir.is_dir() || !private(&socket) || !private(&dir) {
        return None;
    }
    let mut stream = UnixStream::connect(path).ok()?;
    let timeout = Some(Duration::from_millis(1000));
    stream.set_read_timeout(timeout).and_then(|()| stream.set_write_timeout(timeout)).ok()?;
    let body = question.to_string();
    let request = format!(
        "POST {what} HTTP/1.1\r\nhost: quis-sidecar\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut raw = Vec::new();
    stream.take(4096).read_to_end(&mut raw).ok()?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

/// Turn core dumps off; on Linux make the process not dumpable (its memory
/// closed to the same user's other processes); in a macOS release build, deny
/// debugger attachment. The map lives only in this process's memory.
fn harden() {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    unsafe {
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}

/// Whether this process may still write a core dump.
fn core_dumps() -> bool {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let failed = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } != 0;
    failed || limit.rlim_cur != 0
}

pub fn exec(args: Args, overrides: &Overrides) -> i32 {
    harden();
    if args.listen {
        listen(args, overrides)
    } else {
        stdio(overrides)
    }
}

fn print_line(value: &Value) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value}")?;
    out.flush()
}

/// JSON lines on stdin and stdout, until stdin ends.
fn stdio(overrides: &Overrides) -> i32 {
    let code = serve_stdio(overrides);
    activity::end();
    code
}

fn serve_stdio(overrides: &Overrides) -> i32 {
    let core = match Core::new(overrides) {
        Ok(core) => core,
        Err(code) => return code,
    };
    if print_line(&core.hello(None)).is_err() {
        return super::EXIT_OUTPUT;
    }
    activity::tidy(overrides);
    let mut input = BufReader::new(std::io::stdin().lock());
    let mut line = Vec::new();
    loop {
        line.clear();
        match input.by_ref().take(MAX_REQUEST as u64 + 1).read_until(b'\n', &mut line) {
            Ok(0) => return super::EXIT_ALLOW,
            Ok(_) => {}
            Err(e) => {
                eprintln!("quis sidecar: cannot read stdin: {}", e.kind());
                return super::EXIT_INTERNAL;
            }
        }
        let (response, exit) = if line.len() > MAX_REQUEST {
            // Skip the rest of the line, then refuse it.
            let mut rest = Vec::new();
            let _ = input.read_until(b'\n', &mut rest);
            (error(Value::Null, "too_large", format!("a request is at most {MAX_REQUEST} bytes")), false)
        } else if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        } else {
            core.handle(&line)
        };
        if print_line(&response).is_err() {
            return super::EXIT_OUTPUT;
        }
        if exit {
            return super::EXIT_ALLOW;
        }
    }
}

/// The socket's directory, removed at exit.
static SOCKET_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Remove the socket and its directory, then exit.
fn shutdown(code: i32) -> ! {
    activity::end();
    if let Some(dir) = SOCKET_DIR.get() {
        let _ = std::fs::remove_file(dir.join("s"));
        let _ = std::fs::remove_dir(dir);
    }
    std::process::exit(code)
}

/// The key from stdin: one line of 64 hex characters (32 bytes). The buffer
/// it was read into is wiped, and never grows (so never leaves a copy behind).
fn read_key() -> Option<[u8; crate::sealed::KEY_LEN]> {
    const MAX: u64 = 4096;
    let mut raw = Vec::with_capacity(MAX as usize);
    let read = std::io::stdin().lock().take(MAX).read_to_end(&mut raw);
    let key = crate::sealed::key_from_line(&mut raw);
    read.ok().and(key)
}

/// A new private directory for the socket: under TMPDIR when the socket path
/// fits a Unix socket address, else under /tmp.
fn socket_dir() -> std::io::Result<PathBuf> {
    let name = format!("quis-sidecar-{}", &crate::server::new_token()?[..16]);
    let mut parent = std::env::temp_dir();
    // sun_path holds 104 bytes on macOS (108 on Linux), with the NUL.
    if parent.join(&name).join("s").as_os_str().len() >= 100 {
        parent = PathBuf::from("/tmp");
    }
    let dir = parent.join(name);
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    // A umask cannot loosen it, but make sure.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn listen(args: Args, overrides: &Overrides) -> i32 {
    let refuse_start = |error: &str, message: &str, code: i32| {
        let _ = print_line(&json!({"quis_sidecar": 1, "protocol": PROTOCOL, "error": error, "message": message}));
        code
    };
    let Some(mut key) = read_key() else {
        return refuse_start(
            "key",
            "quis sidecar --listen reads a key of 64 hex characters (32 bytes) from stdin",
            super::EXIT_USAGE,
        );
    };
    // The session's start, where the plugin stands aside (crate::stand_aside): say so, and go.
    if let Some(hello) = crate::stand_aside::sidecar_start(overrides, PROTOCOL) {
        crate::sealed::wipe(&mut key);
        // Before it says so: the mod kills it as soon as it has.
        activity::tidy(overrides);
        return if print_line(&hello).is_ok() { super::EXIT_ALLOW } else { super::EXIT_OUTPUT };
    }
    // Claude Code, which started it: when it is gone, so is the sidecar.
    let parent = unsafe { libc::getppid() };
    let rng = ring::rand::SystemRandom::new();
    let signer = match ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .ok()
        .and_then(|pkcs8| ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).ok())
    {
        Some(pair) => Arc::new(pair),
        None => return refuse_start("key", "cannot make the signing key", super::EXIT_INTERNAL),
    };
    let pubkey = crate::sealed::hex(ring::signature::KeyPair::public_key(signer.as_ref()).as_ref());
    // Signals go to one thread, which cleans up; block them everywhere else.
    let signals = block_signals();
    let core = match Core::new(overrides) {
        Ok(core) => Arc::new(core),
        Err(code) => return refuse_start("config", "quis could not load its configuration", code),
    };
    let dir = match socket_dir() {
        Ok(dir) => dir,
        Err(e) => return refuse_start("socket", &format!("cannot create the socket directory ({})", e.kind()), super::EXIT_INTERNAL),
    };
    let _ = SOCKET_DIR.set(dir.clone());
    let socket = dir.join("s");
    let listener = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            let _ = std::fs::remove_dir(&dir);
            return refuse_start("socket", &format!("cannot listen on the socket ({})", e.kind()), super::EXIT_INTERNAL);
        }
    };
    if std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).is_err() {
        let _ = refuse_start("socket", "cannot make the socket private", super::EXIT_INTERNAL);
        shutdown(super::EXIT_INTERNAL);
    }
    if print_line(&core.hello(Some((&socket, &pubkey)))).is_err() {
        shutdown(super::EXIT_OUTPUT);
    }
    activity::tidy(overrides);
    tracing::debug!("sidecar listening");

    if let Some(set) = signals {
        std::thread::spawn(move || wait_for_signal(set));
    }
    {
        let poll = Duration::from_millis(args.parent_poll_ms.max(10));
        std::thread::spawn(move || watch(parent, poll));
    }
    let uid = unsafe { libc::geteuid() };
    let channel = Arc::new(crate::sealed::Channel::new(key));
    // The channel holds its own copy, wiped when it is dropped.
    crate::sealed::wipe(&mut key);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if peer_uid(&stream) != Some(uid) {
            tracing::warn!("a peer of another user was refused");
            continue;
        }
        let core = core.clone();
        let channel = channel.clone();
        let signer = signer.clone();
        std::thread::spawn(move || serve(stream, &core, &channel, &signer));
    }
    shutdown(super::EXIT_INTERNAL)
}

/// Exit when the parent changes (Claude Code is gone; also when it was gone
/// before this started), or when stdout closes; never for having nothing to do.
fn watch(parent: libc::pid_t, poll: Duration) {
    let mut last_beat = Instant::now();
    loop {
        let now = unsafe { libc::getppid() };
        if now != parent || now == 1 {
            tracing::debug!("sidecar parent gone; exiting");
            shutdown(super::EXIT_ALLOW);
        }
        std::thread::sleep(poll);
        if unsafe { libc::getppid() } != parent {
            tracing::debug!("sidecar parent gone; exiting");
            shutdown(super::EXIT_ALLOW);
        }
        if last_beat.elapsed() >= HEARTBEAT {
            last_beat = Instant::now();
            if print_line(&json!({"alive": true})).is_err() {
                tracing::debug!("sidecar stdout closed; exiting");
                shutdown(super::EXIT_ALLOW);
            }
        }
    }
}

/// Block SIGTERM, SIGINT and SIGHUP in this thread (and the threads it
/// starts), returning the set for [`wait_for_signal`].
fn block_signals() -> Option<libc::sigset_t> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, signal);
        }
        (libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) == 0).then_some(set)
    }
}

fn wait_for_signal(set: libc::sigset_t) {
    let mut signal: libc::c_int = 0;
    unsafe { libc::sigwait(&set, &mut signal) };
    tracing::debug!(signal, "sidecar signalled; exiting");
    shutdown(super::EXIT_ALLOW);
}

/// The peer's user id.
fn peer_uid(stream: &UnixStream) -> Option<libc::uid_t> {
    let fd = stream.as_raw_fd();
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        (unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0).then_some(uid)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ok = unsafe {
            libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
        } == 0;
        ok.then_some(cred.uid)
    }
}

/// The answer to a request that does not open — another key, tampered with,
/// replayed or not sealed at all: the same bytes whatever was asked, so it
/// never says whether a placeholder exists.
const UNAUTHORIZED: &str = r#"{"v":2,"ok":false,"error":{"kind":"unauthorized","message":"this socket answers only the quis mod that started it"}}"#;

/// Open a sealed request envelope (`{"v":2,"n":…,"c":…}`), answer it, and seal
/// the answer; `None` when it does not open.
fn sealed_exchange(core: &Core, channel: &crate::sealed::Channel, body: &[u8]) -> Option<(String, bool)> {
    let envelope: Value = serde_json::from_slice(body).ok()?;
    if envelope.get("v").and_then(Value::as_u64) != Some(crate::sealed::ENVELOPE) {
        return None;
    }
    let n = envelope.get("n").and_then(Value::as_u64)?;
    let sealed = crate::sealed::base64_decode(envelope.get("c").and_then(Value::as_str)?)?;
    let plain = match channel.open_request(n, &sealed) {
        Ok(plain) => plain,
        Err(why) => {
            tracing::warn!(?why, "a sealed request did not open");
            return None;
        }
    };
    let (response, exit) = core.handle(&plain);
    let (rn, sealed) = channel.seal_response(n, response.to_string().as_bytes());
    let answer = json!({"v": crate::sealed::ENVELOPE, "n": rn, "c": crate::sealed::base64_encode(&sealed)});
    Some((answer.to_string(), exit))
}

/// `POST /alive`: the session begun, signed together with the hook's nonce
/// (32 bytes, hex). Says nothing a same-user process could not see in `ps`.
fn alive_answer(core: &Core, signer: &ring::signature::Ed25519KeyPair, body: &[u8]) -> Option<String> {
    let request: Value = serde_json::from_slice(body).ok()?;
    let nonce = request.get("nonce").and_then(Value::as_str)?;
    crate::sealed::unhex::<32>(nonce)?;
    let session = core.session.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Some(match session {
        None => json!({"quis_sidecar": 1, "session": null}).to_string(),
        Some(session) => {
            let sig = signer.sign(alive_message(nonce, &session).as_bytes());
            json!({"quis_sidecar": 1, "session": session, "sig": crate::sealed::hex(sig.as_ref())}).to_string()
        }
    })
}

/// `POST /put-in`: how many secrets went into a call of the session begun, signed with the nonce, the session and the
/// call's id ([`crate::put_in`]). A count, never a name or a value.
fn put_in_answer(core: &Core, signer: &ring::signature::Ed25519KeyPair, body: &[u8]) -> Option<String> {
    let (nonce, session, id) = crate::put_in::read_question(body)?;
    if core.session.lock().unwrap_or_else(|e| e.into_inner()).as_deref() != Some(&session) {
        return Some(json!({"quis_sidecar": 1, "session": null}).to_string());
    }
    let live = core.live.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|l| l.pipeline.clone());
    let put = live.map_or(Put::Secrets { n: 0, allowed: false, hidden: false }, |p| p.put_into(&id)).to_string();
    let sig = signer.sign(crate::put_in::sidecar_message(&nonce, &session, &id, &put).as_bytes());
    Some(json!({"quis_sidecar": 1, "session": session, "put": put, "sig": crate::sealed::hex(sig.as_ref())}).to_string())
}

/// `POST /carried`: whether a yes holds for what the hook found that a call takes with it, and how many of this session's
/// secrets stand in the scripts it runs, signed with the question ([`crate::put_in`]). Counts, never a name or a value.
fn carried_answer(core: &Core, signer: &ring::signature::Ed25519KeyPair, body: &[u8]) -> Option<String> {
    let (nonce, session, id) = crate::put_in::read_question(body)?;
    let found = crate::put_in::read_found(body)?;
    if core.session.lock().unwrap_or_else(|e| e.into_inner()).as_deref() != Some(&session) {
        return Some(json!({"quis_sidecar": 1, "session": null}).to_string());
    }
    let live = core.live.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|l| l.pipeline.clone());
    let said = json!(live.and_then(|p| p.put_in().carried(&id, &found, &p.answers())).unwrap_or_default()).to_string();
    let sig = signer.sign(crate::put_in::sidecar_carried(&nonce, &session, &id, &found, &said).as_bytes());
    Some(json!({"quis_sidecar": 1, "session": session, "carried": said, "sig": crate::sealed::hex(sig.as_ref())}).to_string())
}

/// One connection: HTTP/1.1 requests, kept alive until either side closes.
fn serve(stream: UnixStream, core: &Core, channel: &crate::sealed::Channel, signer: &ring::signature::Ed25519KeyPair) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let Ok(writer) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);
    let mut writer = writer;
    loop {
        let head = match read_head(&mut reader) {
            Some(head) => head,
            None => return,
        };
        let Some((method, path, headers)) = parse_head(&head) else {
            respond(&mut writer, 400, r#"{"error":"bad request"}"#, true);
            return;
        };
        if headers.contains_key("transfer-encoding") {
            respond(&mut writer, 411, r#"{"error":"content-length required"}"#, true);
            return;
        }
        let length = match headers.get("content-length").map(|v| v.parse::<usize>()) {
            None => 0,
            Some(Ok(n)) if n <= MAX_REQUEST => n,
            Some(_) => {
                respond(&mut writer, 413, r#"{"error":"request too large"}"#, true);
                return;
            }
        };
        let mut body = vec![0u8; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let close = headers.get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let (status, answer, exit) = match (method.as_str(), path.as_str()) {
            ("POST", "/alive") => match alive_answer(core, signer, &body) {
                Some(answer) => (200, answer, false),
                None => (400, r#"{"error":"nonce is 32 bytes of hex"}"#.to_string(), false),
            },
            ("POST", "/put-in") => match put_in_answer(core, signer, &body) {
                Some(answer) => (200, answer, false),
                None => (400, r#"{"error":"no such question"}"#.to_string(), false),
            },
            ("POST", "/carried") => match carried_answer(core, signer, &body) {
                Some(answer) => (200, answer, false),
                None => (400, r#"{"error":"no such question"}"#.to_string(), false),
            },
            ("POST", "/v1") => match sealed_exchange(core, channel, &body) {
                Some((answer, exit)) => (200, answer, exit),
                None => (401, UNAUTHORIZED.to_string(), false),
            },
            (_, "/v1" | "/alive" | "/put-in" | "/carried") => (405, r#"{"error":"POST only"}"#.to_string(), false),
            _ => (404, r#"{"error":"not found"}"#.to_string(), false),
        };
        respond(&mut writer, status, &answer, close || exit);
        if exit {
            shutdown(super::EXIT_ALLOW);
        }
        if close {
            return;
        }
    }
}

/// The request head up to the blank line, or `None` at the connection's end.
fn read_head(reader: &mut BufReader<UnixStream>) -> Option<String> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = reader.by_ref().take(MAX_HEAD as u64).read_until(b'\n', &mut line).ok()?;
        if n == 0 {
            return None;
        }
        if line == b"\r\n" || line == b"\n" {
            if head.is_empty() {
                continue; // stray blank lines between requests
            }
            break;
        }
        head.extend_from_slice(&line);
        if head.len() > MAX_HEAD {
            return None;
        }
    }
    String::from_utf8(head).ok()
}

/// Method, path and lowercased headers.
fn parse_head(head: &str) -> Option<(String, String, HashMap<String, String>)> {
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let path = first.next()?.to_string();
    if !first.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let mut headers = HashMap::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    Some((method, path, headers))
}

fn respond(writer: &mut UnixStream, status: u16, body: &str, close: bool) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let connection = if close { "close" } else { "keep-alive" };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: {connection}\r\n\r\n{body}",
        body.len()
    );
    let _ = writer.write_all(response.as_bytes());
    let _ = writer.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sidecar_judges_for_the_claude_surface_as_its_endpoint() {
        // The sidecar's requests go to the Claude surface, whatever model they name.
        let base = Arc::new(Pipeline::new(super::super::endpoint_probe_engine("anthropic"), aam_core::PipelineConfig::default()));
        let core = Core {
            live: Mutex::new(Some(Live::new(base.new_session()))),
            base: Some(base),
            problems: Vec::new(),
            routing: Ok(()),
            session: Mutex::new(None),
            term_set_categories: Default::default(),
            calls: quis_cli::hosted::CallDeadline::default(),
            overrides: Overrides::default(),
        };
        let Ok(r) = core.judge_user("about Project Bluebird", target_model(&json!({"model": "local/x"}))) else { panic!("judged") };
        assert_eq!(r["text"], "about Project CODENAME_1");
        // A term the session hasn't seen yet, so only the circuit can replace it.
        assert_eq!(core.documents(&["notes on Kestrel".to_string()], None), ["notes on CODENAME_2"]);
    }

    #[test]
    fn restorable_tools() {
        assert!(matches!(restorable("Bash"), Restorable::All));
        assert!(matches!(restorable("mcp__x__y"), Restorable::All));
        assert!(matches!(restorable("WebFetch"), Restorable::Fields(&["url"])));
        assert!(matches!(restorable("Monitor"), Restorable::Fields(&["command"])));
        for tool in ["Agent", "Task", "WebSearch", "SendMessage", "TodoWrite", "Unknown"] {
            assert!(matches!(restorable(tool), Restorable::Nothing), "{tool}");
        }
    }

    #[test]
    fn parse_head_reads_method_path_and_headers() {
        let (m, p, h) = parse_head("POST /v1 HTTP/1.1\r\nHost: x\r\nX-Quis-Sidecar-Token: abc\r\n").unwrap();
        assert_eq!((m.as_str(), p.as_str()), ("POST", "/v1"));
        assert_eq!(h["x-quis-sidecar-token"], "abc");
        assert!(parse_head("garbage").is_none());
    }
}
