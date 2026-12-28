//! The client commands of `quis`, as a library: `login`,
//! `judge` (local engine, hosted gate, NDJSON, SSE stream) and `restore`, plus
//! the Burnished renderer and the exit-code table.
//!
//! The `quis` binary (`apps/aam/quis`) mounts [`cli::Command`] in its clap tree
//! and calls [`app::run_command_with`], with local judging configured from its
//! config file ([`local::LocalSettings`]). [`app::run_cli`] runs the commands on
//! their own (tests, other hosts).

pub mod api;
pub mod app;
pub mod cli;
pub mod config;
pub mod emit;
pub mod exit;
pub mod fd;
pub mod hosted;
pub mod judge;
pub mod local;
pub mod login;
pub mod render;
pub mod restore;
pub mod sse;
pub mod wire;
