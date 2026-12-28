//! Logging to stderr, filtered by `QUIS_LOG` (or `RUST_LOG`), default `warn`.
//!
//! Quis's own log lines carry counts, signal names, placeholder categories,
//! policy ids and latency — never values (docs/aam-plugin.md §6). Third-party
//! HTTP and TLS crates are capped at `info` whatever the filter says, so a
//! `trace` filter cannot make them dump frames, headers or bodies. electricity
//! (the circuit stage's VM) is dropped entirely, whatever the filter says: its
//! error text can quote values of a run's state.

use tracing_subscriber::filter::{filter_fn, Directive, EnvFilter};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

const CAPPED: &[&str] = &[
    "hyper", "hyper_util", "h2", "reqwest", "rustls", "tokio_rustls", "axum", "tower", "tower_http", "want", "mio",
];

/// Targets never logged: electricity's crates (`electricity_cel`,
/// `electricity_vm::…`). A prefix, so a filter naming one of them more
/// precisely cannot turn it back on.
const DROPPED: &str = "electricity";

/// `default` (`warn`, or `info` for the gateway) when neither variable is set.
pub fn init(default: &str) {
    let spec = std::env::var("QUIS_LOG")
        .or_else(|_| std::env::var("RUST_LOG"))
        .unwrap_or_else(|_| default.into());
    init_with(&spec, std::io::stderr);
}

/// [`init`] with the filter `spec` and the `writer`: the production setup
/// (tests pass their own writer).
pub fn init_with<W>(spec: &str, writer: W)
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let mut filter = EnvFilter::builder()
        .with_default_directive(tracing::Level::WARN.into())
        .parse_lossy(spec);
    for target in CAPPED {
        if let Ok(d) = format!("{target}=info").parse::<Directive>() {
            filter = filter.add_directive(d);
        }
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(false)
        .with_target(true)
        .finish()
        .with(filter_fn(|meta| !meta.target().starts_with(DROPPED)))
        .try_init();
}
