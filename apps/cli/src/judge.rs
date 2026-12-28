//! `quis judge` — one prompt, many prompts on stdin (NDJSON in → one verdict
//! per line out), or one document over SSE (`--stream`).
//!
//! Output is part of the verdict: a verdict nobody received is not an allow.
//! Every write is checked, and a closed or unwritable stdout (EPIPE) ends the run
//! at once with [`exit::OUTPUT`] and nothing further printed — whatever was judged
//! before it.

use std::cell::Cell;
use std::io::{self, BufRead, Write};

use crate::api::{Action, Client, Request, StreamEvent, Verdict};
use crate::emit::MapSink;
use crate::exit::{self, CliError};
use crate::render::{self, Style};

/// The embedded engine, as a function. [`crate::local::judge`] is the real one;
/// hosts and tests may stand in another.
pub type LocalJudge<'a> = dyn Fn(&Request) -> Result<Verdict, CliError> + 'a;

/// Where verdicts come from.
pub enum Engine<'a> {
    Remote(Client),
    Local(&'a LocalJudge<'a>),
}

thread_local! {
    static ENGINE_PANICKED: Cell<bool> = const { Cell::new(false) };
}

/// Held while the embedded engine runs, so that a panic can be told apart from a
/// bug elsewhere in the CLI (exit 15 versus 17).
struct EngineGuard;

impl Drop for EngineGuard {
    fn drop(&mut self) {
        // Runs during unwinding too: this is how a panic inside the engine is seen.
        if std::thread::panicking() {
            ENGINE_PANICKED.with(|p| p.set(true));
        }
    }
}

/// Whether the last panic on this thread came from inside the embedded engine.
/// Reading it clears it.
pub fn take_engine_panic() -> bool {
    ENGINE_PANICKED.with(|p| p.replace(false))
}

impl Engine<'_> {
    fn judge(&self, req: &Request) -> Result<Verdict, CliError> {
        match self {
            Engine::Remote(client) => client.process(req),
            Engine::Local(judge) => {
                let _guard = EngineGuard;
                judge(req)
            }
        }
    }
}

pub struct Options {
    pub json: bool,
    pub style: Style,
    /// Defaults for items that do not carry their own.
    pub policy_id: Option<String>,
    pub target_model: Option<String>,
    /// `--emit-map`: the only place an obfuscation map is ever delivered.
    pub map_sink: Option<MapSink>,
}

/// The exit code for a finished run: any error beats any verdict, and verdicts
/// combine by the severity ordering (Reject > Redact ≥ Obfuscate > Censor > Allow).
#[derive(Default)]
struct Outcome {
    worst: Option<Action>,
    error: Option<u8>,
}

impl Outcome {
    fn verdict(&mut self, action: Action) {
        self.worst = Some(match self.worst {
            Some(w) => exit::more_severe(w, action),
            None => action,
        });
    }

    fn fail(&mut self, e: &CliError) {
        self.error = Some(self.error.map_or(e.code(), |c| c.max(e.code())));
    }

    fn code(&self) -> u8 {
        self.error
            .unwrap_or_else(|| self.worst.map_or(exit::ALLOW, exit::for_action))
    }
}

/// A run's end: the outcome, or the closed output that cut it short. A closed
/// output is silent — the reader is gone.
fn finish(run: Result<Outcome, CliError>) -> u8 {
    match run {
        Ok(outcome) => outcome.code(),
        Err(e) => e.code(),
    }
}

/// Write to `out`. A failure — a closed pipe (`| head -1`), a full disk — is
/// [`CliError::OutputClosed`]: the run stops, and exits nonzero.
fn emit(out: &mut dyn Write, text: &str) -> Result<(), CliError> {
    out.write_all(text.as_bytes())
        .and_then(|_| out.flush())
        .map_err(|_| CliError::OutputClosed("standard output was closed".into()))
}

fn error_json(e: &CliError) -> String {
    serde_json::json!({ "error": { "kind": e.kind(), "code": e.code(), "message": e.message() } })
        .to_string()
}

/// Report an item's error: a JSON object on stdout under `--json`, else a line on
/// stderr. Only stdout can close the run; stderr is best effort.
fn report_error(
    opts: &Options,
    e: &CliError,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    if e.is_silent() {
        return Ok(());
    }
    if opts.json {
        emit(out, &format!("{}\n", error_json(e)))
    } else {
        let _ = emit(
            err,
            &format!("{}\n", render::error_line(opts.style, e.message())),
        );
        Ok(())
    }
}

/// Deliver one verdict: its map first, if `--emit-map` asked (a verdict whose
/// placeholders arrive without their map would be unrestorable), then the verdict
/// itself — in `--json` never carrying the map.
fn print_verdict(opts: &Options, v: &Verdict, out: &mut dyn Write) -> Result<(), CliError> {
    deliver_map(opts, v)?;
    if opts.json {
        let line = serde_json::to_string(&v.without_map())
            .map_err(|_| CliError::Internal("the result couldn't be written as JSON".into()))?;
        emit(out, &format!("{line}\n"))
    } else {
        emit(out, &render::verdict_frame(opts.style, v))
    }
}

fn deliver_map(opts: &Options, v: &Verdict) -> Result<(), CliError> {
    match &opts.map_sink {
        Some(sink) => sink.write(v.obfuscation_map.as_ref()),
        None => Ok(()),
    }
}

/// One input line from `quis judge -`: a JSON object with `prompt` (and
/// optional `policy_id`, `target_model`), a JSON string, or — anything else — the
/// raw line as the prompt. Blank lines are skipped.
pub fn parse_line(line: &str, defaults: &Options) -> Option<Request> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut req = Request {
        prompt: line.to_string(),
        policy_id: defaults.policy_id.clone(),
        target_model: defaults.target_model.clone(),
    };
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::String(s)) => req.prompt = s,
        Ok(serde_json::Value::Object(obj)) if obj.get("prompt").is_some_and(|p| p.is_string()) => {
            req.prompt = obj["prompt"].as_str().unwrap_or_default().to_string();
            if let Some(p) = obj.get("policy_id").and_then(|v| v.as_str()) {
                req.policy_id = Some(p.to_string());
            }
            if let Some(m) = obj.get("target_model").and_then(|v| v.as_str()) {
                req.target_model = Some(m.to_string());
            }
        }
        _ => {}
    }
    Some(req)
}

/// Judge one prompt.
pub fn run_one(
    engine: &Engine,
    prompt: String,
    opts: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    finish(one(engine, prompt, opts, out, err))
}

fn one(
    engine: &Engine,
    prompt: String,
    opts: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Outcome, CliError> {
    let req = Request {
        prompt,
        policy_id: opts.policy_id.clone(),
        target_model: opts.target_model.clone(),
    };
    let mut outcome = Outcome::default();
    match engine.judge(&req) {
        Ok(v) => {
            outcome.verdict(v.action);
            print_verdict(opts, &v, out)?;
        }
        Err(e) => {
            outcome.fail(&e);
            report_error(opts, &e, out, err)?;
        }
    }
    Ok(outcome)
}

/// Judge every line of `input`, printing one verdict per line as it is ready.
/// Empty input judged nothing, and nothing judged is not an allow: exit 11.
pub fn run_lines(
    engine: &Engine,
    input: &mut dyn BufRead,
    opts: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    finish(lines(engine, input, opts, out, err))
}

fn lines(
    engine: &Engine,
    input: &mut dyn BufRead,
    opts: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Outcome, CliError> {
    let mut outcome = Outcome::default();
    let mut judged = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                let e = CliError::Usage(format!(
                    "can't read standard input: {}",
                    if e.kind() == io::ErrorKind::InvalidData {
                        "not valid UTF-8"
                    } else {
                        "read error"
                    }
                ));
                outcome.fail(&e);
                report_error(opts, &e, out, err)?;
                return Ok(outcome);
            }
        }
        let Some(req) = parse_line(line.trim_end_matches(['\n', '\r']), opts) else {
            continue;
        };
        judged += 1;
        match engine.judge(&req) {
            Ok(v) => {
                outcome.verdict(v.action);
                print_verdict(opts, &v, out)?;
            }
            Err(e) => {
                outcome.fail(&e);
                report_error(opts, &e, out, err)?;
                if e.is_fatal_for_batch() {
                    break;
                }
            }
        }
    }
    if judged == 0 {
        let e = CliError::Usage("no input: nothing was checked".into());
        outcome.fail(&e);
        report_error(opts, &e, out, err)?;
    }
    Ok(outcome)
}

fn event_json(name: &str, data: &impl serde::Serialize) -> String {
    serde_json::json!({ "event": name, "data": data }).to_string()
}

/// `--stream`: send one document over SSE, printing signals as they arrive and
/// the verdict at the end. With `--json`, every event is one line:
/// `{"event":"signal"|"verdict"|"error"|"done","data":…}`.
///
/// If the output closes before the verdict has been delivered, the run stops at
/// once with [`exit::OUTPUT`]; after it, a closed output costs nothing more.
pub fn run_stream(
    client: &Client,
    prompt: String,
    opts: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    finish(stream(client, prompt, opts, out, err))
}

fn stream(
    client: &Client,
    prompt: String,
    opts: &Options,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Outcome, CliError> {
    let req = Request {
        prompt,
        policy_id: opts.policy_id.clone(),
        target_model: opts.target_model.clone(),
    };
    let mut outcome = Outcome::default();
    let mut item_error: Option<CliError> = None;
    let mut delivered = false;
    let result = client.stream(&req, &mut |event| match &event {
        StreamEvent::Signal(s) => {
            if opts.json {
                emit(out, &format!("{}\n", event_json("signal", s)))
            } else {
                emit(
                    out,
                    &format!("{}\n", render::signal_stream_line(opts.style, s)),
                )
            }
        }
        // One verdict per stream: once it has been delivered, a
        // second is not shown and cannot change the exit code.
        StreamEvent::Verdict(_) if delivered => Ok(()),
        StreamEvent::Verdict(v) => {
            deliver_map(opts, v)?;
            if opts.json {
                emit(
                    out,
                    &format!("{}\n", event_json("verdict", &v.without_map())),
                )?;
            } else {
                emit(out, "\n")?;
                emit(out, &render::verdict_frame(opts.style, v))?;
            }
            outcome.verdict(v.action);
            delivered = true;
            Ok(())
        }
        StreamEvent::Error(message) => {
            item_error = Some(CliError::Server(format!(
                "the hosted service reported an error: {message}"
            )));
            if opts.json {
                emit(
                    out,
                    &format!(
                        "{}\n",
                        event_json("error", &serde_json::json!({ "message": message }))
                    ),
                )?;
            }
            Ok(())
        }
        StreamEvent::Done => {
            if opts.json {
                emit(
                    out,
                    &format!("{}\n", event_json("done", &serde_json::json!({}))),
                )
            } else {
                Ok(())
            }
        }
    });
    if let Some(e) = item_error {
        outcome.fail(&e);
        if !opts.json {
            let _ = emit(
                err,
                &format!("{}\n", render::error_line(opts.style, e.message())),
            );
        }
    }
    match result {
        Ok(()) => {}
        // The verdict reached the reader; only the trailing `done` was lost.
        Err(e) if e.is_silent() && delivered => {}
        Err(e) if e.is_silent() => return Err(e),
        Err(e) => {
            outcome.fail(&e);
            report_error(opts, &e, out, err)?;
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Options {
        Options {
            json: true,
            style: Style::PLAIN,
            policy_id: Some("p".into()),
            target_model: None,
            map_sink: None,
        }
    }

    #[test]
    fn lines_may_be_objects_strings_or_raw_text() {
        let d = defaults();
        let r = parse_line(
            "{\"prompt\":\"a\",\"policy_id\":\"q\",\"target_model\":\"m\"}",
            &d,
        )
        .unwrap();
        assert_eq!(
            (
                r.prompt.as_str(),
                r.policy_id.as_deref(),
                r.target_model.as_deref()
            ),
            ("a", Some("q"), Some("m"))
        );
        assert_eq!(
            parse_line("\"quoted \\\"x\\\"\"", &d).unwrap().prompt,
            "quoted \"x\""
        );
        let raw = parse_line("plain text {not json", &d).unwrap();
        assert_eq!(raw.prompt, "plain text {not json");
        assert_eq!(raw.policy_id.as_deref(), Some("p"));
        // An object without a string `prompt` is just text to judge.
        assert_eq!(parse_line("{\"foo\":1}", &d).unwrap().prompt, "{\"foo\":1}");
        assert!(parse_line("   ", &d).is_none());
    }

    #[test]
    fn outcome_combines_by_severity_and_errors_win() {
        let mut o = Outcome::default();
        assert_eq!(o.code(), 0);
        o.verdict(Action::Obfuscate);
        o.verdict(Action::Censor);
        assert_eq!(o.code(), 3);
        o.verdict(Action::Reject);
        assert_eq!(o.code(), 1);
        o.fail(&CliError::Network("x".into()));
        assert_eq!(o.code(), 12);
    }

    /// A writer that accepts `budget` bytes, then fails like a closed pipe.
    struct ClosesAfter {
        budget: usize,
        taken: Vec<u8>,
    }

    impl Write for ClosesAfter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.taken.len() + buf.len() > self.budget {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.taken.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn allow() -> Verdict {
        crate::api::parse_verdict(
            r#"{"action":"allow","risk_score":0.0,"signals":[],"output_prompt":"x","policy_id":"default","policy_version":"1"}"#,
        )
        .unwrap()
    }

    #[test]
    fn a_closed_output_ends_a_stdin_run_with_the_output_code_and_judges_no_more() {
        let calls = Cell::new(0);
        let judge = |_: &Request| {
            calls.set(calls.get() + 1);
            Ok(allow())
        };
        let engine = Engine::Local(&judge);
        let mut out = ClosesAfter {
            budget: 200,
            taken: Vec::new(),
        };
        let mut err = Vec::new();
        let mut input = io::Cursor::new("a\nb\nc\nd\ne\nf\n".as_bytes().to_vec());
        let code = run_lines(&engine, &mut input, &defaults(), &mut out, &mut err);
        assert_eq!(code, exit::OUTPUT);
        assert!(calls.get() < 6, "stopped early: {} judged", calls.get());
        assert!(err.is_empty(), "nothing further is printed");
    }

    #[test]
    fn a_closed_output_is_not_an_allow_for_one_prompt_either() {
        let judge = |_: &Request| Ok(allow());
        let engine = Engine::Local(&judge);
        let mut out = ClosesAfter {
            budget: 0,
            taken: Vec::new(),
        };
        let mut err = Vec::new();
        let code = run_one(&engine, "a".into(), &defaults(), &mut out, &mut err);
        assert_eq!(code, exit::OUTPUT);
        assert!(err.is_empty());
    }

    #[test]
    fn empty_stdin_judged_nothing_and_is_a_usage_error() {
        let judge = |_: &Request| Ok(allow());
        let engine = Engine::Local(&judge);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut opts = defaults();
        opts.json = false;
        for text in ["", "\n  \n\r\n"] {
            let mut input = io::Cursor::new(text.as_bytes().to_vec());
            let code = run_lines(&engine, &mut input, &opts, &mut out, &mut err);
            assert_eq!(code, exit::USAGE, "{text:?}");
        }
        assert!(String::from_utf8_lossy(&err).contains("no input"));
        assert!(out.is_empty());
    }
}
