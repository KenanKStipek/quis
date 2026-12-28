//! aam-core — the Rust core of AAM, the Archangel Michael plugin
//! (docs/aam-plugin.md). Session placeholders, the scan, the stream restorer,
//! the role pipeline and the provider payload walkers. Pure and synchronous:
//! no I/O, no HTTP — the `quis` binary owns transport.

#[cfg(test)]
mod build_id;
pub mod members;

/// aam-core's build id (`src/build_id.rs`): a digest of the client code that decides an outcome,
/// beside `gate_core::BUILD_ID` in judgment memory's local vector.
pub const BUILD_ID: &str = env!("AAM_CORE_BUILD_ID");
pub mod scan;
pub mod session;
pub mod stream;

pub use scan::{is_word, placeholder_parts, Dict};
pub use session::{map_json_strings, restore_json, Emitted, Session, SessionError};
pub use stream::StreamRestorer;

pub mod asking;
#[cfg(feature = "circuit")]
pub mod circuit;
pub mod engine;
pub mod hosted;
pub mod memory;
pub mod pages;
pub mod pipeline;
pub mod providers;
pub mod sessions;
pub mod sse;
pub mod tally;
pub mod team;

/// What a shell command does with what stands in it (`gate_core::look`).
pub use gate_core::{carries, holds_secrets, secret_names, Carries, Lasting, Look};
pub use engine::{Engine, EngineConfig, Role};
pub use pipeline::{Outcome, Pipeline, PipelineConfig, Stats};
pub use providers::{Endpoint, StreamRewriter};
pub use sessions::{SessionKey, SessionStore, StoreLimits};
pub use team::{in_force, InForce, Own, PiiKind, TeamRules};
