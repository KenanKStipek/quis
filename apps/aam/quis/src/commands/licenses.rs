//! `quis licenses`: the notices of what quis embeds. gate-core's personal-name
//! lexicon (src/names, data/names) is compiled into the binary, and its
//! attributions (apps/gate/NOTICE) must travel with every distribution, so the
//! binary carries the notice itself and prints it on request. So do the
//! third-party notices of every crate linked into this platform's binary, the
//! Rust standard library and (on Linux, a static musl build) musl libc:
//! apps/aam/notices/, generated from Cargo.lock and the crates' own licence
//! files by packaging/notices/notices.py, which CI checks are current.

use crate::cli::GlobalArgs;

/// apps/gate/NOTICE, byte for byte.
pub const NOTICE: &str = include_str!("../../../../gate/NOTICE");
/// The third-party notices of the release builds for this platform, byte for byte:
/// macOS (aarch64, x86_64) or Linux (musl, aarch64, x86_64; a glibc build links
/// the same crates).
#[cfg(target_os = "macos")]
pub const THIRD_PARTY_NOTICES: &str = include_str!("../../../notices/quis-apple-darwin.txt");
#[cfg(not(target_os = "macos"))]
pub const THIRD_PARTY_NOTICES: &str = include_str!("../../../notices/quis-linux-musl.txt");

/// Print the notice; exit 0. Any global option is a usage error: none applies.
pub fn exec(global: &GlobalArgs) -> i32 {
    if global.color.is_some()
        || global.config.is_some()
        || global.fail_mode.is_some()
        || global.judge_system
        || global.judge_tools.is_some()
        || global.max_segment_bytes.is_some()
        || global.names
    {
        eprintln!("quis: licenses takes no options");
        return super::EXIT_USAGE;
    }
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let written = out
        .write_all(NOTICE.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.write_all(THIRD_PARTY_NOTICES.as_bytes()))
        .and_then(|()| out.flush());
    match written {
        Ok(()) => super::EXIT_ALLOW,
        Err(_) => super::EXIT_OUTPUT,
    }
}
