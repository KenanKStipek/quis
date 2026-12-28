//! `quis` — Quis ut Deus, the open-source Archangel Michael binary: the AAM
//! loopback proxy for coding agents plus `pipe`, `judge` and `restore`
//! (docs/aam-plugin.md §8.1). <https://archangelmichael.app>

pub mod activity;
pub mod cli;
pub mod codex_config;
pub mod commands;
pub mod config;
pub mod exclude_list;
pub mod gateway;
pub mod hybrid;
pub mod json_text;
pub mod permits;
pub mod put_in;
pub mod logging;
pub mod memory;
pub mod panic;
pub mod routing;
pub mod safe_writes;
pub mod sealed;
pub mod server;
pub mod stand_aside;
pub mod taken;
pub mod team;
pub(crate) mod tool_results;

/// The processor time of what a test runs (gate-core's test helper).
#[cfg(test)]
#[path = "../../../gate/gate-core/tests/support/cost.rs"]
mod cost;
