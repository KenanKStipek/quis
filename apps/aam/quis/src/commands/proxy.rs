//! `quis proxy --port <n>`: a long-lived loopback proxy, one session per
//! Claude Code session.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::run::upstreams_from_env;
use aam_core::StoreLimits;

use crate::config::Overrides;
use crate::server::{new_token, serve, valid_token, ProxyState};

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Loopback port to listen on (0 picks a free one).
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    /// Forget a session (maps, judgments) after this much idle time,
    /// e.g. 900, 15m, 2h.
    #[arg(long, value_parser = parse_duration, value_name = "DURATION", default_value = "8h")]
    pub session_ttl: Duration,
    /// The most one session holds, e.g. 64MiB: maps, judgment cache (half of
    /// it) and remembered tool-call arguments. Past it, the session's least
    /// recently used judgments go, then it is reset (taint and placeholder
    /// numbering kept).
    #[arg(long, value_parser = parse_size, value_name = "SIZE", default_value = "64MiB")]
    pub session_memory: usize,
    /// Every session together, e.g. 1GiB: over it, the least recently used
    /// judgments of idle sessions go first, then the least recently used
    /// sessions.
    #[arg(long, value_parser = parse_size, value_name = "SIZE", default_value = "1GiB")]
    pub memory: usize,
    /// Sessions kept at once (one per Claude Code session); the least
    /// recently used goes first.
    #[arg(long, value_name = "N", default_value_t = 64, value_parser = clap::value_parser!(u32).range(1..))]
    pub max_sessions: u32,
    /// Read the session token from this file (mode 600, yours): it stays out
    /// of arguments, service definitions and logs, and the base URLs printed
    /// show `<token>` instead. `quis setup claude-code` writes one.
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<PathBuf>,
    /// Codex's ChatGPT apps are off (`[features] apps = false`, which `quis setup codex --no-apps`
    /// writes): its tool search and deferred-tools note then come from local MCP servers, so they
    /// no longer hold back restores into code-mode exec. A codex_apps mention in a request still
    /// does, and calls to apps are never restored.
    #[arg(long)]
    pub codex_apps_off: bool,
    /// With --codex-apps-off: Codex's config.toml (`quis setup codex --no-apps` passes it). Apps
    /// then stay known off only while it sets `[features] apps = false` and no profile turns them
    /// on; it is re-read when it changes, at most once a second. Missing, unreadable or unparsable
    /// means apps are not known off.
    #[arg(long, value_name = "PATH", requires = "codex_apps_off")]
    pub codex_config: Option<PathBuf>,
}

impl Args {
    /// What the proxy knows about Codex's ChatGPT apps.
    pub fn codex_apps(&self) -> crate::server::CodexApps {
        use crate::server::CodexApps;
        match (&self.codex_config, self.codex_apps_off) {
            (_, false) => CodexApps::Unknown,
            (None, true) => CodexApps::Off,
            (Some(path), true) => CodexApps::OffWhileConfigSays(Arc::new(crate::codex_config::AppsWatch::new(path.clone()))),
        }
    }
}

impl Args {
    pub fn limits(&self) -> StoreLimits {
        StoreLimits {
            idle_ttl: self.session_ttl,
            session_bytes: self.session_memory,
            // Every quis session has the one key-holder, so `--memory` is its
            // budget as well as the total.
            holder_bytes: self.memory,
            total_bytes: self.memory,
            max_sessions_per_holder: self.max_sessions as usize,
            ..StoreLimits::default()
        }
    }
}

/// `1048576`, `512KiB`, `16MiB`, `1GiB` (also `KB`/`MB`/`GB`, read as binary).
pub fn parse_size(s: &str) -> Result<usize, String> {
    let (digits, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: usize = digits.parse().map_err(|_| format!("invalid size {s:?}"))?;
    let scale: usize = match unit {
        "" | "B" => 1,
        "KiB" | "KB" | "K" => 1 << 10,
        "MiB" | "MB" | "M" => 1 << 20,
        "GiB" | "GB" | "G" => 1 << 30,
        _ => return Err(format!("invalid size {s:?} (use KiB, MiB or GiB)")),
    };
    n.checked_mul(scale)
        .filter(|&b| b > 0)
        .ok_or_else(|| format!("invalid size {s:?}"))
}

pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let (digits, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = digits.parse().map_err(|_| format!("invalid duration {s:?}"))?;
    let secs = match unit {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        _ => return Err(format!("invalid duration {s:?} (use s, m or h)")),
    };
    Ok(Duration::from_secs(secs))
}

/// The session token: `QUIS_PROXY_TOKEN` when set (so a daemon can keep its
/// base URLs across restarts), else a fresh random one.
fn token_from_env() -> Result<String, i32> {
    match std::env::var("QUIS_PROXY_TOKEN").ok().filter(|t| !t.is_empty()) {
        Some(t) if valid_token(&t) => Ok(t),
        Some(_) => {
            eprintln!("quis: QUIS_PROXY_TOKEN must be at least 32 characters of A-Z, a-z, 0-9, - or _");
            Err(super::EXIT_CONFIG)
        }
        None => new_token().map_err(|e| {
            eprintln!("quis: cannot generate a session token: {}", e.kind());
            super::EXIT_INTERNAL
        }),
    }
}

/// The session token from `path`: a regular file, not a symlink, owned by
/// this user and readable by no one else, holding one valid token. Problems
/// name the file's state, never its content.
pub fn token_from_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // Open first, then check what was opened (no check-then-use race): never
    // through a symlink, and without waiting on a FIFO.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => "the token file is a symlink; point --token-file at the file itself".to_string(),
            _ => format!("cannot read the token file: {}", e.kind()),
        })?;
    let meta = file.metadata().map_err(|e| format!("cannot read the token file: {}", e.kind()))?;
    if !meta.is_file() {
        return Err("the token file is not a regular file".into());
    }
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err("the token file belongs to another user".into());
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "the token file is readable by others (mode {:o}); run: chmod 600 on it",
            meta.mode() & 0o777
        ));
    }
    let mut content = String::new();
    file.read_to_string(&mut content).map_err(|e| format!("cannot read the token file: {}", e.kind()))?;
    let token = content.trim();
    if !valid_token(token) {
        return Err("the token file must hold one token of at least 32 characters of A-Z, a-z, 0-9, - or _".into());
    }
    Ok(token.to_string())
}

pub async fn exec(args: Args, overrides: &Overrides) -> i32 {
    let limits = args.limits();
    let file_token = match &args.token_file {
        None => None,
        Some(_) if std::env::var("QUIS_PROXY_TOKEN").is_ok_and(|t| !t.is_empty()) => {
            eprintln!("quis: give the token either in --token-file or in QUIS_PROXY_TOKEN, not both");
            return super::EXIT_CONFIG;
        }
        Some(path) => match token_from_file(path) {
            Ok(t) => Some(t),
            Err(problem) => {
                eprintln!("quis: {problem}");
                return super::EXIT_CONFIG;
            }
        },
    };
    crate::server::started_with(super::guided::decides::quis(overrides.config_path.as_deref()));
    let overrides = &Overrides { team: crate::team::Use::Serves, ..overrides.clone() };
    // An invalid config does not stop the daemon: tools already pointed at it
    // get a `config.invalid` reply on every request instead of a connection
    // error (aam-plugin §6). Nothing is judged and nothing is sent.
    let setup = match super::setup(overrides, |_| {}) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", args.port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("quis: cannot listen on 127.0.0.1:{}: {}", args.port, e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            eprintln!("quis: {}", e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    let elide = file_token.is_some();
    let token = match file_token.map(Ok).unwrap_or_else(token_from_env) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let upstreams = upstreams_from_env();
    // A label the configuration can't place on a route is a configuration problem too.
    let setup = match setup {
        super::Setup::Ready(pipeline) => match crate::server::route_labels(&pipeline.config().upstream_labels, &upstreams) {
            Ok(labels) => Ok((pipeline, labels)),
            Err(problem) => Err(vec![problem]),
        },
        super::Setup::InvalidConfig(problems) => Err(problems),
    };
    let codex_apps = args.codex_apps();
    // A session here lasts as long as the proxy keeps it.
    let ttl = i64::try_from(args.session_ttl.as_secs()).unwrap_or(i64::MAX);
    crate::activity::tidy(overrides);
    crate::activity::start(overrides, aam_activity::format::Tool::Codex, aam_activity::Lasting::Used(ttl));
    let state = match setup {
        Ok((pipeline, labels)) => {
            // Judgment memory: on unless the configuration turns it off.
            let store = ProxyState::store_with_memory(&pipeline, limits, crate::memory::open(true));
            ProxyState::new(store, upstreams, port, token).map(|s| s.with_labels(labels).with_codex_apps(codex_apps.clone()).with_egress(pipeline.config().egress))
        }
        Err(problems) => {
            super::report_invalid_config(&problems, "every request is blocked with config.invalid until it is fixed");
            ProxyState::blocked(upstreams, port, token, problems)
        }
    };
    let state = match state {
        Ok(s) => Arc::new(s),
        Err(_) => {
            eprintln!("quis: cannot initialise the HTTP client");
            return super::EXIT_INTERNAL;
        }
    };
    let (mut anthropic, mut openai) = state.child_base_urls();
    if elide {
        // A daemon's output usually goes to a log: the token stays in its file.
        anthropic = anthropic.replace(&state.base_url(), &format!("http://127.0.0.1:{port}/<token>"));
        openai = openai.replace(&state.base_url(), &format!("http://127.0.0.1:{port}/<token>"));
    }
    eprintln!("quis: proxy listening on 127.0.0.1:{port}; only clients with the session token in their base URL are served");
    match &codex_apps {
        crate::server::CodexApps::Unknown => {}
        crate::server::CodexApps::Off => eprintln!(
            "quis: Codex's ChatGPT apps known off (--codex-apps-off): local MCP deferral doesn't hold back code-mode exec; \
             a codex_apps mention in a request still does"
        ),
        crate::server::CodexApps::OffWhileConfigSays(watch) if watch.known_off() => eprintln!(
            "quis: Codex's ChatGPT apps known off (--codex-apps-off) while Codex's config sets apps = false and no profile \
             turns them on (re-read when it changes): local MCP deferral doesn't hold back code-mode exec; a codex_apps \
             mention in a request still does"
        ),
        crate::server::CodexApps::OffWhileConfigSays(_) => eprintln!(
            "quis: --codex-apps-off, but Codex's config doesn't set apps = false (or a profile turns them on, or it can't be \
             read): apps are not known off until it does"
        ),
    }
    eprintln!("  export ANTHROPIC_BASE_URL={anthropic}");
    eprintln!("  export OPENAI_BASE_URL={openai}");
    if elide {
        eprintln!("  (<token> is the content of the token file; these URLs carry it: never pass them as arguments)");
    } else {
        eprintln!("  (these URLs carry the session token: never pass them as arguments; keep any log of this output private, mode 600)");
    }
    let shutdown = async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    };
    let sessions = state.sessions.clone();
    let result = serve(listener, state, shutdown).await;
    crate::activity::end();
    eprintln!("quis: {}", sessions.summary());
    super::report_shadow("quis");
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("quis: proxy stopped: {}", e.kind());
            super::EXIT_INTERNAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert!(parse_duration("2d").is_err());
        assert!(parse_duration("m").is_err());
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("16MiB").unwrap(), 16 << 20);
        assert_eq!(parse_size("1GiB").unwrap(), 1 << 30);
        assert_eq!(parse_size("512KB").unwrap(), 512 << 10);
        for bad in ["", "0", "MiB", "1TiB", "-1", "1.5GiB"] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_defaults_are_the_owners() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let cli = <Cli as clap::Parser>::parse_from(["quis"]);
        let limits = cli.args.limits();
        assert_eq!(limits.idle_ttl, Duration::from_secs(8 * 3600));
        assert_eq!(limits.session_bytes, 64 << 20);
        assert_eq!(limits.total_bytes, 1 << 30);
        assert_eq!(limits.max_sessions_per_holder, 64);
    }

    #[test]
    fn memory_bounds_the_one_holder_too() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let limits = <Cli as clap::Parser>::parse_from(["quis", "--memory", "2GiB"])
            .args
            .limits();
        assert_eq!(limits.total_bytes, 2 << 30);
        assert_eq!(limits.holder_bytes, 2 << 30, "every quis session has the one holder");
    }
}
