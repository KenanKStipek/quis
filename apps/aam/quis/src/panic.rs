//! The panic hook (docs/aam-plugin.md §6, "Panics print no message").
//!
//! Rust's default hook prints the panic payload, and string-slicing panics
//! quote up to ~256 bytes of the text being sliced — prompt text, originals.
//! This hook prints a fixed message and at most the code location; never the
//! payload, never a backtrace.
//!
//! One chain for the whole binary: this hook first, then `quis-cli`'s quiet
//! hook on top. While a client command (`login`, `judge`, `restore`) runs
//! inside `quis_cli::app::guarded` on the current thread, a panic prints
//! nothing and the command reports its own fixed line (exit 15 or 17);
//! everywhere else — the proxy's workers, `run`, `pipe` — the quiet hook hands
//! the panic to this one.

use std::io::Write;
use std::sync::Once;

/// Replace the default panic hook with the chain above. Idempotent: installed
/// once per process.
pub fn install_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let at = info
                .location()
                .map(|l| format!(" at {}:{}", l.file(), l.line()))
                .unwrap_or_default();
            let _ = writeln!(
                std::io::stderr(),
                "quis: internal error (panic{at}); the message is not shown because it may quote prompt text"
            );
        }));
    });
    quis_cli::app::install_quiet_hook();
}
