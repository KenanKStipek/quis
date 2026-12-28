//! Exit codes: `0` allow, `1` reject, `2` censored/redacted,
//! `3` obfuscated, `>10` errors — so `quis judge` composes into shell
//! pipelines and CI gates.

use std::fmt;

use crate::api::Action;

pub const ALLOW: u8 = 0;
pub const REJECT: u8 = 1;
pub const CENSORED_OR_REDACTED: u8 = 2;
pub const OBFUSCATED: u8 = 3;
pub const USAGE: u8 = 11;
pub const NETWORK: u8 = 12;
pub const AUTH: u8 = 13;
pub const SERVER: u8 = 14;
pub const ENGINE: u8 = 15;
/// The output was closed (EPIPE) or could not be written before the run
/// finished: a verdict nobody received is not an allow.
pub const OUTPUT: u8 = 16;
/// An unexpected failure inside the CLI itself (a panic outside the engine).
pub const INTERNAL: u8 = 17;

/// The exit code a verdict maps to.
pub fn for_action(action: Action) -> u8 {
    match action {
        Action::Allow => ALLOW,
        Action::Reject => REJECT,
        Action::Censor | Action::Redact => CENSORED_OR_REDACTED,
        Action::Obfuscate => OBFUSCATED,
    }
}

/// The severity ordering — Reject > Redact ≥ Obfuscate > Censor > Allow — used to
/// pick the exit code when several prompts are judged in one run.
fn severity(action: Action) -> u8 {
    match action {
        Action::Allow => 1,
        Action::Censor => 2,
        Action::Obfuscate | Action::Redact => 3,
        Action::Reject => 4,
    }
}

/// The more severe of two actions; ties resolve to `Redact` (as in gate-core).
pub fn more_severe(a: Action, b: Action) -> Action {
    use std::cmp::Ordering::*;
    match severity(a).cmp(&severity(b)) {
        Greater => a,
        Less => b,
        Equal if a == Action::Redact || b == Action::Redact => Action::Redact,
        Equal => a,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// Bad flags, bad input, or a request the server refused as invalid.
    Usage(String),
    /// The gate could not be reached, or the connection broke.
    Network(String),
    /// The gate refused the API key (or none was supplied).
    Auth(String),
    /// The gate answered with a server error or an unreadable response.
    Server(String),
    /// The judging engine failed or panicked.
    Engine(String),
    /// Stdout (or the `--emit-map` target) was closed or unwritable. Nothing
    /// further is printed: the reader is gone.
    OutputClosed(String),
    /// A bug: a panic outside the engine.
    Internal(String),
}

impl CliError {
    pub fn code(&self) -> u8 {
        match self {
            CliError::Usage(_) => USAGE,
            CliError::Network(_) => NETWORK,
            CliError::Auth(_) => AUTH,
            CliError::Server(_) => SERVER,
            CliError::Engine(_) => ENGINE,
            CliError::OutputClosed(_) => OUTPUT,
            CliError::Internal(_) => INTERNAL,
        }
    }

    /// Whether the message may be shown. A closed output gets no further text.
    pub fn is_silent(&self) -> bool {
        matches!(self, CliError::OutputClosed(_))
    }

    pub fn kind(&self) -> &'static str {
        match self {
            CliError::Usage(_) => "usage",
            CliError::Network(_) => "network",
            CliError::Auth(_) => "auth",
            CliError::Server(_) => "server",
            CliError::Engine(_) => "engine",
            CliError::OutputClosed(_) => "output",
            CliError::Internal(_) => "internal",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            CliError::Usage(m)
            | CliError::Network(m)
            | CliError::Auth(m)
            | CliError::Server(m)
            | CliError::Engine(m)
            | CliError::OutputClosed(m)
            | CliError::Internal(m) => m,
        }
    }

    /// Errors that make every further item pointless (the gate is down, or the
    /// key is refused): a stdin run stops instead of failing line after line.
    pub fn is_fatal_for_batch(&self) -> bool {
        matches!(
            self,
            CliError::Network(_)
                | CliError::Auth(_)
                | CliError::Engine(_)
                | CliError::OutputClosed(_)
                | CliError::Internal(_)
        )
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for CliError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_map_to_documented_codes() {
        assert_eq!(for_action(Action::Allow), 0);
        assert_eq!(for_action(Action::Reject), 1);
        assert_eq!(for_action(Action::Censor), 2);
        assert_eq!(for_action(Action::Redact), 2);
        assert_eq!(for_action(Action::Obfuscate), 3);
    }

    #[test]
    fn severity_follows_spec_ordering() {
        assert_eq!(more_severe(Action::Allow, Action::Censor), Action::Censor);
        assert_eq!(
            more_severe(Action::Censor, Action::Obfuscate),
            Action::Obfuscate
        );
        assert_eq!(
            more_severe(Action::Obfuscate, Action::Redact),
            Action::Redact
        );
        assert_eq!(more_severe(Action::Redact, Action::Reject), Action::Reject);
    }
}
