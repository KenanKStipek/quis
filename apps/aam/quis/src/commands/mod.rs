//! Subcommands and what they share: pipeline construction, exit codes, child
//! processes with signal forwarding, stream restore.

pub mod activity;
pub mod circuit;
pub mod explain;
pub mod folder;
pub mod client;
pub mod gateway;
pub mod guided;
pub mod hook;
pub mod licenses;
pub mod memory;
mod own_settings;
pub mod pipe;
pub mod proxy;
pub mod run;
pub mod setup;
pub mod sidecar;
pub mod team;

use std::process::ExitStatus;
use std::sync::Arc;

use aam_core::{Engine, Pipeline, PipelineConfig};

use crate::config::{Config, Overrides};

// Exit codes — one table for the whole binary, `quis_cli::exit`'s:
// 0 allow, 1 reject, 2 censored/redacted, 3 obfuscated; errors are > 10.
// `run` and `pipe` exit with the child's own code once it has started.
pub const EXIT_ALLOW: i32 = quis_cli::exit::ALLOW as i32;
pub const EXIT_REJECT: i32 = quis_cli::exit::REJECT as i32;
/// Usage errors and unreadable input.
pub const EXIT_USAGE: i32 = quis_cli::exit::USAGE as i32;
/// An invalid or unsupported configuration: a usage error.
pub const EXIT_CONFIG: i32 = EXIT_USAGE;
/// The local engine failed; the text was rejected (fail closed).
pub const EXIT_ENGINE: i32 = quis_cli::exit::ENGINE as i32;
/// The output was closed before everything was written.
pub const EXIT_OUTPUT: i32 = quis_cli::exit::OUTPUT as i32;
/// Quis itself failed: a socket, the runtime, signal handlers, a child it
/// could not wait for.
pub const EXIT_INTERNAL: i32 = quis_cli::exit::INTERNAL as i32;
pub const EXIT_CANNOT_EXECUTE: i32 = 126;
pub const EXIT_NOT_FOUND: i32 = 127;

pub fn exit(code: i32) -> std::process::ExitCode {
    std::process::ExitCode::from(code.clamp(0, 255) as u8)
}

/// The outcome of loading the configuration and building the pipeline.
pub enum Setup {
    Ready(Arc<Pipeline>),
    /// The configuration is invalid (aam-plugin §6): judge nothing, block
    /// everything — never fall back to defaults, which would silently drop the
    /// user's custom terms. Each problem names a field, never a value.
    InvalidConfig(Vec<String>),
}

/// Load config and build the session pipeline. `Err` is an exit code for a
/// condition that is not an invalid config (remote mode).
pub fn setup(overrides: &Overrides, tweak: impl FnOnce(&mut PipelineConfig)) -> Result<Setup, i32> {
    let (config, engine) = match load(overrides)? {
        Ok(loaded) => loaded,
        Err(problems) => return Ok(Setup::InvalidConfig(problems)),
    };
    warn_unobfuscated_terms(&config, &config.user_policy);
    // Named term sets apply only where a circuit names them: said at start, counts only.
    if let Some(notice) = config.named_sets_notice() {
        eprintln!("quis: note: {notice}");
    }
    let mut pipeline_config = config.pipeline_config();
    tweak(&mut pipeline_config);
    tracing::debug!(
        user_policy = %config.user_policy,
        document_policy = %config.document_policy,
        custom_terms = config.custom_terms.len(),
        names = config.names,
        config_file = config.source.is_some(),
        hybrid = engine.is_hybrid(),
        "pipeline ready"
    );
    let pipeline = Arc::new(Pipeline::new(engine, pipeline_config));
    keep_synced(pipeline.engine());
    crate::team::follow::keep(pipeline.engine(), overrides);
    Ok(Setup::Ready(pipeline))
}

/// The syncer [`load`] made for this process's configuration (hybrid mode
/// with `remote.sync`): one configuration per process.
static SYNCER: std::sync::OnceLock<Arc<crate::hybrid::Syncer>> = std::sync::OnceLock::new();

/// Keep the account's custom terms synced for the life of a long-running
/// command (`run`, `proxy`, `sidecar`, `gateway`); nothing without hybrid
/// mode and `remote.sync`.
pub fn keep_synced(engine: Arc<Engine>) {
    if let Some(syncer) = SYNCER.get() {
        syncer.clone().keep_synced(engine);
    }
}

/// Load the configuration and build the engine it names — what every judging
/// command does first. With `remote.url` set the engine judges in hybrid mode
/// (aam-plugin §1): the hosted client is built and the account's terms synced
/// once (`crate::hybrid`). `Ok(Err(problems))`: the configuration is invalid
/// (a hybrid configuration without a key, or one whose sync needs the user,
/// included), or this computer's copy of its team's guardrails doesn't hold
/// ([`crate::team`]). `Err` is an exit code for a condition that is not an invalid
/// config.
pub fn load(overrides: &Overrides) -> Result<Result<(Config, Engine), Vec<String>>, i32> {
    let (config, engine) = match load_local(overrides)? {
        Ok(loaded) => loaded,
        Err(problems) => return Ok(Err(problems)),
    };
    let env = |name: &str| std::env::var(name).ok();
    match crate::hybrid::attach(&config, engine, &env, overrides) {
        Ok((engine, syncer)) => {
            if let Some(syncer) = syncer {
                let _ = SYNCER.set(syncer);
            }
            Ok(Ok((config, engine)))
        }
        Err(problems) => Ok(Err(problems)),
    }
}

/// [`load`] without hybrid mode: the local engine only, offline. A local
/// `quis judge` judges this way even when `remote.url` is set (`--remote`
/// judges on the hosted gate).
pub fn load_local(overrides: &Overrides) -> Result<Result<(Config, Engine), Vec<String>>, i32> {
    let mut config = match Config::load(overrides) {
        Ok(c) => c,
        Err(e) => return Ok(Err(e.0)),
    };
    crate::memory::note(&config);
    crate::activity::note_config(&config);
    let engine = match config.engine() {
        Ok(e) => e,
        Err(e) => return Ok(Err(vec![e.message().to_string()])),
    };
    // The team's guardrails, in the engine and in what is set up from here on.
    if let Err(why) = crate::team::follow::begin(&mut config, &engine, overrides.team) {
        return Ok(Err(vec![why]));
    }
    Ok(Ok((config, engine)))
}

/// Warn, by count only, when `policy` (a built-in id) leaves some of the
/// configured custom terms in place: each term is judged alone and still
/// present afterwards. The shield probes `policies.user`; a local `judge` the
/// policy it judges with.
pub fn warn_unobfuscated_terms(config: &Config, policy: &str) {
    if config.custom_terms.is_empty() {
        return;
    }
    let mut engine_config = config.engine_config();
    engine_config.user_policy = policy.to_string();
    let Ok(engine) = Engine::new(&engine_config) else {
        return; // not a built-in policy: the caller reports that
    };
    let left = engine.undetected_custom_terms();
    if left > 0 {
        // Count only: the terms themselves are never echoed. Policy ids are built-in names.
        eprintln!(
            "quis: warning: {left} of {} custom terms are not masked under policy {policy}; \
             they are sent as they are",
            config.custom_terms.len()
        );
    }
}

/// Report an invalid configuration on stderr: how many problems, each naming
/// a field or location, never a value.
pub fn report_invalid_config(problems: &[String], consequence: &str) {
    if crate::team::says::is_refusal(problems) {
        return eprintln!("quis: {}", problems[0]);
    }
    eprintln!(
        "quis: the configuration is invalid ({} {}); {consequence}:",
        problems.len(),
        if problems.len() == 1 { "problem" } else { "problems" }
    );
    for p in problems {
        eprintln!("  - {p}");
    }
}

/// [`setup`] for one-shot commands (`run`, `pipe`, `judge`): an invalid
/// config refuses to start (exit 11) — nothing is judged or sent.
pub fn build_pipeline(
    overrides: &Overrides,
    tweak: impl FnOnce(&mut PipelineConfig),
) -> Result<Arc<Pipeline>, i32> {
    match setup(overrides, tweak)? {
        Setup::Ready(p) => Ok(p),
        Setup::InvalidConfig(problems) => {
            report_invalid_config(&problems, "refusing to start, nothing was checked or sent");
            Err(EXIT_CONFIG)
        }
    }
}

/// The exit code for a rejected standalone text: the engine-error code when
/// the engine failed (fail closed), a client error code when the hosted gate
/// failed (hybrid mode), else the reject code.
pub fn rejected_exit_code(signals: &[String]) -> i32 {
    use aam_core::hosted::HostedError as H;
    let hosted = signals.iter().find_map(|s| H::ALL.into_iter().find(|e| e.signal() == s.as_str()));
    if signals.iter().any(|s| s == aam_core::pipeline::ENGINE_ERROR_SIGNAL) {
        EXIT_ENGINE
    } else if let Some(e) = hosted {
        // Hybrid mode: the hosted gate failed — the error classes of `quis judge --remote`.
        i32::from(match e {
            H::Timeout | H::Unreachable | H::SyncUnavailable | H::Blocked => quis_cli::exit::NETWORK,
            H::Unauthorized | H::SyncForbidden => quis_cli::exit::AUTH,
            H::TooLarge | H::Refused => quis_cli::exit::USAGE,
            H::Paused | H::NoPlan | H::RateLimited | H::Unavailable | H::Invalid => quis_cli::exit::SERVER,
        })
    } else {
        EXIT_REJECT
    }
}

/// Run `work` on the blocking pool: judging never runs on an async worker, and
/// a panic that escapes it is a failed join (`None`), which callers treat as
/// an engine failure, never as a pass.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(work).await.ok()
}

/// [`Pipeline::judge_text`] from async code (`quis pipe`), on the blocking pool.
pub async fn judge_blocking(pipeline: Arc<Pipeline>, text: String, role: aam_core::Role) -> Option<aam_core::pipeline::Standalone> {
    judge_blocking_for(pipeline, text, role, None, String::new()).await
}

/// [`judge_blocking`] for a call to `target_model` at `target_endpoint` (as
/// [`Pipeline::judge_text_at`]).
pub async fn judge_blocking_for(
    pipeline: Arc<Pipeline>,
    text: String,
    role: aam_core::Role,
    target_model: Option<String>,
    target_endpoint: String,
) -> Option<aam_core::pipeline::Standalone> {
    blocking(move || pipeline.judge_text_at(&text, role, target_model, &target_endpoint)).await
}

/// Where a Claude surface's requests go (the hook's, the sidecar's), as a circuit's
/// `target_endpoint`: Anthropic's API, as far as quis can tell. Never `local`, so text there is
/// treated as leaving the owner's control.
pub const CLAUDE_ENDPOINT: &str = "anthropic";

/// One line of shadow-mode counts (`circuit.mode: shadow`): segments compared
/// and differences by kind and step. Counts and names only, never text.
pub fn shadow_summary(report: &aam_core::circuit::ShadowReport) -> Option<String> {
    if report.compared == 0 {
        return None;
    }
    let total: u64 = report.differences.values().sum();
    let mut line = format!("circuit shadow: {} segments compared, ", report.compared);
    if total == 0 {
        line.push_str("no differences");
    } else {
        let each: Vec<String> = report.differences.iter().map(|((kind, step), n)| format!("{kind} at {step} {n}")).collect();
        line.push_str(&format!("{total} differences: {}", each.join(", ")));
    }
    Some(line)
}

/// Print the shadow-mode line, if this process judged in shadow mode.
pub fn report_shadow(prefix: &str) {
    if let Some(line) = shadow_summary(&crate::config::shadow_counts().report()) {
        eprintln!("{prefix}: {line}");
    }
}

/// Shell convention: the child's code, or 128 + the signal that killed it.
pub fn exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1)
}

pub fn spawn_error(program: &str, e: &std::io::Error) -> i32 {
    if e.kind() == std::io::ErrorKind::NotFound {
        eprintln!("quis: {program}: command not found");
        EXIT_NOT_FOUND
    } else {
        eprintln!("quis: cannot run {program}: {}", e.kind());
        EXIT_CANNOT_EXECUTE
    }
}

/// Signals quis forwards to its child. Install them **before** spawning the
/// child: a signal that arrives in between would otherwise take its default
/// action, killing quis and orphaning the child.
pub struct ForwardedSignals {
    term: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
    usr1: tokio::signal::unix::Signal,
    usr2: tokio::signal::unix::Signal,
}

impl ForwardedSignals {
    pub fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(ForwardedSignals {
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
            int: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
            usr1: signal(SignalKind::user_defined1())?,
            usr2: signal(SignalKind::user_defined2())?,
        })
    }

    /// Wait for the child, forwarding SIGTERM, SIGHUP, SIGUSR1 and SIGUSR2 to
    /// it. SIGINT and SIGQUIT are forwarded only when quis is not the
    /// terminal's foreground process group: when it is, the terminal already
    /// sent them to the whole group, child included, and forwarding would
    /// deliver them twice (Claude Code exits on a double ^C).
    pub async fn wait(&mut self, child: &mut tokio::process::Child) -> std::io::Result<ExitStatus> {
        let pid = child.id().map(|p| p as libc::pid_t);
        let forward = |sig: libc::c_int| {
            if let Some(pid) = pid {
                // SAFETY: kill(2) with a pid we spawned and a valid signal number.
                unsafe { libc::kill(pid, sig) };
            }
        };
        loop {
            tokio::select! {
                status = child.wait() => return status,
                _ = self.term.recv() => forward(libc::SIGTERM),
                _ = self.hup.recv() => forward(libc::SIGHUP),
                _ = self.usr1.recv() => forward(libc::SIGUSR1),
                _ = self.usr2.recv() => forward(libc::SIGUSR2),
                _ = self.int.recv() => if !in_terminal_foreground() { forward(libc::SIGINT) },
                _ = self.quit.recv() => if !in_terminal_foreground() { forward(libc::SIGQUIT) },
            }
        }
    }
}

/// Whether quis's process group is the foreground group of its controlling
/// terminal (`tcgetpgrp(/dev/tty) == getpgrp()`). No controlling terminal:
/// false. Checked when the signal arrives — job control can move quis.
pub fn in_terminal_foreground() -> bool {
    // SAFETY: open/tcgetpgrp/close on a descriptor we own; getpgrp has no
    // preconditions.
    unsafe {
        let fd = libc::open(c"/dev/tty".as_ptr(), libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let foreground = libc::tcgetpgrp(fd);
        libc::close(fd);
        foreground >= 0 && foreground == libc::getpgrp()
    }
}

/// Feed `reader` through a stream restorer into `writer`, chunk by chunk,
/// holding back incomplete UTF-8 sequences between reads.
pub async fn restore_copy<R, W>(mut reader: R, mut writer: W, dict: Arc<aam_core::Dict>) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut restorer = aam_core::StreamRestorer::new(dict);
    let mut buf = vec![0u8; 16 * 1024];
    let mut carry: Vec<u8> = Vec::new();
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        carry.extend_from_slice(&buf[..n]);
        let valid = match std::str::from_utf8(&carry) {
            Ok(_) => carry.len(),
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            // Invalid UTF-8 (not text): pass the bytes through unrestored.
            Err(_) => {
                let pending = restorer.finish();
                writer.write_all(pending.as_bytes()).await?;
                writer.write_all(&carry).await?;
                carry.clear();
                writer.flush().await?;
                continue;
            }
        };
        let text = std::str::from_utf8(&carry[..valid]).expect("validated");
        let out = restorer.push(text);
        carry.drain(..valid);
        writer.write_all(out.as_bytes()).await?;
        writer.flush().await?;
    }
    let mut tail = restorer.finish();
    if !carry.is_empty() {
        tail.push_str(&String::from_utf8_lossy(&carry));
    }
    writer.write_all(tail.as_bytes()).await?;
    writer.flush().await
}

/// An engine whose circuit obfuscates the set `outside` (`Bluebird`) only where the request goes to
/// `endpoint`: what tells a test which `target_endpoint` a command judged for. Built directly,
/// without a configuration.
#[cfg(test)]
pub(crate) fn endpoint_probe_engine(endpoint: &str) -> Engine {
    use aam_core::circuit::{Circuit, CircuitStage, StepData};
    let steps = format!(
        "  - type: if\n    name: probe\n    if:\n      mode: cel\n      strict: true\n      expr: 'state.input.target_endpoint == \"{endpoint}\"'\n    then:\n      - type: tool\n        name: codenames\n        provider: am_terms\n        params:\n          judgment: {{from: prime.prepare.value.judgment}}\n          set: outside\n"
    );
    let circuit = aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{steps}  - type: tool\n    name: decide\n"));
    let mut data = StepData::default();
    let terms = ["Bluebird", "Kestrel"].map(|v| aam_core::engine::CustomTerm { value: v.into(), category: "CODENAME".into() });
    data.add_set("outside", Arc::new(gate_core::compile_terms(&terms))).unwrap();
    let stage = CircuitStage::new(Arc::new(Circuit::compile(&circuit).unwrap()), Arc::new(aam_core::engine::GateCore)).with_data(Arc::new(data));
    Engine::with_stages(&aam_core::EngineConfig::default(), Box::new(stage)).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_errors_exit_with_the_engine_code() {
        assert_eq!(rejected_exit_code(&["engine.error".to_string()]), EXIT_ENGINE);
        assert_eq!(rejected_exit_code(&["pattern.role_swap".to_string()]), EXIT_REJECT);
        // Hybrid mode: a hosted failure is the client's error class, as for `quis judge --remote`.
        let code = |s: &str| rejected_exit_code(&[s.to_string()]);
        assert_eq!(code("hosted.timeout"), 12);
        assert_eq!(code("hosted.unreachable"), 12);
        assert_eq!(code("hosted.sync_unavailable"), 12);
        assert_eq!(code("hosted.unauthorized"), 13);
        assert_eq!(code("hosted.sync_forbidden"), 13);
        assert_eq!(code("hosted.paused"), 14);
        assert_eq!(code("hosted.no_plan"), 14);
        assert_eq!(code("hosted.blocked"), 12);
        assert_eq!(code("hosted.unavailable"), 14);
        assert_eq!(code("hosted.invalid"), 14);
        assert_eq!(code("hosted.too_large"), 11);
        assert_eq!(code("hosted.refused"), 11);
    }

    use std::sync::Mutex;

    use aam_core::circuit::{Circuit, CircuitStage};
    use aam_core::engine::{EngineError, GateCore, Judgment, Policy, Stage};
    use aam_core::pipeline::Standalone;
    use aam_core::{EngineConfig, Role};

    /// Judges like the embedded engine, noting the thread it ran on; panics on "boom".
    struct Noting(Arc<Mutex<Vec<std::thread::ThreadId>>>);

    impl Stage for Noting {
        fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
            self.0.lock().unwrap().push(std::thread::current().id());
            if text.contains("boom") {
                panic!("a step panicked");
            }
            GateCore.judge(text, role, policy)
        }
    }

    fn circuit_pipeline(threads: &Arc<Mutex<Vec<std::thread::ThreadId>>>) -> Arc<Pipeline> {
        let stage = CircuitStage::new(Circuit::builtin(), Arc::new(Noting(threads.clone())));
        let engine = Engine::with_stages(&EngineConfig::default(), Box::new(stage)).unwrap();
        Arc::new(Pipeline::new(engine, PipelineConfig::default()))
    }

    /// Circuit runs called from async code go through the blocking pool: never on
    /// the async worker, and a panic in a step fails closed there.
    #[tokio::test(flavor = "current_thread")]
    async fn judging_from_async_code_runs_on_the_blocking_pool_and_fails_closed_on_a_panic() {
        let threads = Arc::new(Mutex::new(Vec::new()));
        let pipeline = circuit_pipeline(&threads);
        let worker = std::thread::current().id();
        match judge_blocking(pipeline.clone(), "mail jane@example.com".into(), Role::User).await {
            Some(Standalone::Passed { text, .. }) => assert_eq!(text, "mail EMAIL_1"),
            _ => panic!("expected a pass"),
        }
        let ran_on = threads.lock().unwrap().clone();
        assert!(!ran_on.is_empty() && ran_on.iter().all(|t| *t != worker), "judged on the async worker");
        // A step's panic is caught: the text is rejected with engine.error, nothing passes.
        match judge_blocking(pipeline.clone(), "boom".into(), Role::User).await {
            Some(Standalone::Rejected { signals }) => assert_eq!(signals, ["engine.error"]),
            _ => panic!("a panicking step must fail closed"),
        }
        // A panic that escapes the engine is a failed join, not a crashed runtime: no text.
        assert!(blocking(|| -> Standalone { panic!("escaped") }).await.is_none());
        // And the pipeline judges afterwards.
        assert!(matches!(judge_blocking(pipeline, "hello".into(), Role::User).await, Some(Standalone::Passed { .. })));
    }

    /// No async runtime runs inside a circuit run, so even a call made on an async worker, by
    /// mistake, judges instead of panicking ("Cannot start a runtime from within a runtime").
    #[tokio::test(flavor = "current_thread")]
    async fn a_circuit_run_on_an_async_worker_still_judges() {
        let threads = Arc::new(Mutex::new(Vec::new()));
        let pipeline = circuit_pipeline(&threads);
        assert!(matches!(pipeline.judge_text("hello", Role::User), Standalone::Passed { .. }));
    }

    #[test]
    fn the_shadow_summary_holds_counts_kinds_and_steps_only() {
        let mut report = aam_core::circuit::ShadowReport::default();
        assert_eq!(shadow_summary(&report), None);
        report.compared = 12;
        assert_eq!(shadow_summary(&report).as_deref(), Some("circuit shadow: 12 segments compared, no differences"));
        report.differences.insert(("action".into(), "judge".into()), 2);
        report.differences.insert(("error.cancelled".into(), "-".into()), 1);
        assert_eq!(
            shadow_summary(&report).as_deref(),
            Some("circuit shadow: 12 segments compared, 3 differences: action at judge 2, error.cancelled at - 1")
        );
    }
}
