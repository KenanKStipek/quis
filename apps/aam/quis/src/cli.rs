//! The clap tree. One module per shield subcommand under `commands/`; the
//! client commands (`login`, `judge`, `restore`) are `quis-cli`'s
//! [`quis_cli::cli::Command`], mounted as they are.

use std::path::PathBuf;

use clap::{ArgAction, CommandFactory, Parser, Subcommand};
use quis_cli::render::ColorChoice;

use crate::commands;
use crate::config::{parse_fail_mode, Overrides};

const EXAMPLES: &str = "\
Examples:
  quis setup                                  protect the tools on this computer
  quis run -- claude                          protect one session of Claude Code
  quis pipe -- ollama run qwen3               check what goes into a command, and put the real values back";

const PASS_THROUGH: &str = "\
run and pipe end with the command's own exit code once it has started. The codes above are quis's own
(1: pipe blocked the text).";

const LONG_ABOUT: &str = "\
AI guardrails for your own computer. quis stands between your AI tools and their models: API keys, passwords and \
personal data are replaced by placeholders before a text leaves this computer, and put back in the answer. Known \
attack phrases in what your tools read are taken out. It works offline.

Start with: quis setup. Docs: https://archangelmichael.app/docs/";

#[derive(Debug, Parser)]
#[command(
    name = "quis",
    version,
    about = "AI guardrails for your own computer. Start with: quis setup",
    long_about = LONG_ABOUT,
    after_help = format!(
        "{EXAMPLES}\n{}\n\n{}\n{PASS_THROUGH}\n\n\
         Settings: ~/.config/quis/config.yaml, or the file that QUIS_CONFIG names. An option given here comes \
         before a QUIS_ variable, and that before the file.",
        quis_cli::cli::EXAMPLES,
        quis_cli::cli::EXIT_CODES,
    )
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, clap::Args)]
pub struct GlobalArgs {
    /// Color in what login, judge and restore print: auto (the default) only in a terminal, and never
    /// where NO_COLOR is set
    #[arg(long, value_enum, global = true, value_name = "WHEN")]
    pub color: Option<ColorChoice>,
    /// The settings file (default ~/.config/quis/config.yaml)
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// When the hosted service doesn't answer, or a check takes too long: closed sends nothing (the
    /// default), open goes by the check on this computer, or sends what you typed unchecked if that takes
    /// too long. One that quis itself fails on is never sent
    #[arg(long, global = true, value_name = "closed|open")]
    pub fail_mode: Option<String>,
    /// Check system prompts too. Off by default: they are instructions, so they often look like attacks
    #[arg(long, global = true, action = ArgAction::SetTrue)]
    pub judge_system: bool,
    /// Whose tool descriptions are checked: mcp, those of MCP servers (the default), all, or none
    #[arg(long, global = true, value_name = "mcp|all|none")]
    pub judge_tools: Option<String>,
    /// Mask people's names too (PERSON_1). Experimental, off by default: it misses some, and about one in
    /// ten of the words it masks isn't a name
    #[arg(long, global = true, action = ArgAction::SetTrue)]
    pub names: bool,
    /// The longest text that is checked, in bytes (default 1 MiB). A longer one isn't sent, whatever
    /// --fail-mode says
    #[arg(long, global = true, value_name = "BYTES", value_parser = clap::value_parser!(u64).range(1..))]
    pub max_segment_bytes: Option<u64>,
}

impl GlobalArgs {
    pub fn overrides(&self) -> Result<Overrides, crate::config::ConfigError> {
        Ok(Overrides {
            config_path: self.config.clone(),
            fail_mode: self.fail_mode.as_deref().map(parse_fail_mode).transpose()?,
            judge_system: self.judge_system.then_some(true),
            judge_tools: self.judge_tools.as_deref().map(crate::config::parse_judge_tools).transpose()?,
            policy_user: None,
            policy_document: None,
            names: self.names.then_some(true),
            max_segment_bytes: self.max_segment_bytes.map(|b| usize::try_from(b).unwrap_or(usize::MAX)),
            remote_deadline: None,
            remote_proxy: None,
            remote_ca_bundle: None,
            remote_max_streams: None,
            short_lived: false,
            without_circuit: false,
            team: crate::team::Use::AtStart,
        })
    }
}

/// `(command, the options of [`GlobalArgs`] that it takes)`; `[]` for a command that isn't named here.
const TAKES: &[(&str, &[&str])] = &[
    ("run", CHECKS),
    ("pipe", CHECKS),
    ("proxy", CHECKS),
    ("gateway", CHECKS),
    ("hook", CHECKS),
    ("sidecar", CHECKS),
    ("activity", &["config"]),
    ("folder", &["config"]),
    ("memory", &["config"]),
    ("team", &["config"]),
    ("circuit", &["config"]),
    ("judge", &["color", "config", "names", "max_segment_bytes"]),
    ("restore", &["color"]),
    ("login", &["color"]),
];
const CHECKS: &[&str] = &["config", "fail_mode", "judge_system", "judge_tools", "names", "max_segment_bytes"];
const GLOBAL: [&str; 7] = ["color", "config", "fail_mode", "judge_system", "judge_tools", "names", "max_segment_bytes"];

/// The command line, for its help: each command's names only the options that it takes. The others are still known, so that they
/// are refused by their name.
pub fn for_help() -> clap::Command {
    let all = Cli::command();
    // One that a command has itself takes the place of the one that holds everywhere, below that command too.
    let hidden: Vec<clap::Arg> = GLOBAL.iter().filter_map(|o| all.get_arguments().find(|a| a.get_id() == o)).map(|a| a.clone().hide(true)).collect();
    let names: Vec<String> = all.get_subcommands().map(|c| c.get_name().to_string()).collect();
    names.iter().fold(all, |all, name| {
        let takes = TAKES.iter().find(|(n, _)| n == name).map_or(&[][..], |(_, takes)| takes);
        all.mut_subcommand(name, |c| c.args(hidden.iter().filter(|a| !takes.contains(&a.get_id().as_str()))))
    })
}

/// In the order in which a person meets them (`display_order`): what everybody needs, then checking by hand (the client's own
/// among them, `quis_cli::cli::Command`), then a team and an organisation. A command's second paragraph is for its own help.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Protect the tools on this computer: shows what it would change, and waits for your yes
    ///
    /// Then it tests each one with a made-up key. The commands below set up one tool by itself, with options of their own.
    #[command(display_order = 1)]
    Setup(commands::setup::Args),
    /// What is protected, as a test showed it
    #[command(display_order = 2)]
    Status(commands::guided::StatusArgs),
    /// What quis did, in counts, never your text
    ///
    /// Of today, or of the last days (--days 7). The counts stay on this computer, for 30 days.
    #[command(display_order = 3)]
    Activity(commands::activity::Args),
    /// Turn quis off for Claude Code in a folder, and on again
    ///
    /// It changes that one list in the settings, and nothing else in them.
    #[command(display_order = 4)]
    Folder(commands::folder::Args),
    /// Bring in a newer quis with all its pieces
    ///
    /// It changes them together, tests each tool, and goes back if one is worse off. It never looks for a newer quis by
    /// itself: without options it says how to get the newest.
    #[command(display_order = 5)]
    Update(commands::guided::UpdateArgs),
    /// Take quis out again; every file it changed is as it was
    #[command(display_order = 6)]
    Uninstall(commands::guided::UninstallArgs),
    /// Protect one session of Claude Code: quis run -- claude
    ///
    /// Everything that Claude Code sends to its model goes through quis for as long as it runs. Codex and pi don't take their
    /// address from here: for them, use quis setup.
    #[command(display_order = 12)]
    Run(commands::run::Args),
    /// Check what goes into a command, and put the real values back in what it prints
    #[command(display_order = 13)]
    Pipe(commands::pipe::Args),
    /// Your team's guardrails on this computer: see them, join, leave
    ///
    /// A team can only make quis stricter here.
    #[command(display_order = 15)]
    Team(commands::team::Args),
    /// Protect Claude Desktop and Cowork for an organisation, from a server of its own
    #[command(display_order = 16)]
    Gateway(commands::gateway::Args),
    /// Run quis's proxy by itself. quis setup starts one where a tool needs it
    #[command(display_order = 18)]
    Proxy(commands::proxy::Args),
    /// What quis remembers of what it checked, so that it needn't check it twice: never your text
    ///
    /// It keeps fingerprints, on this computer only, until they haven't been used for 30 days.
    #[command(display_order = 19)]
    Memory(commands::memory::Args),
    /// The notices of everything that quis is made of
    #[command(display_order = 20)]
    Licenses,
    /// The Claude Code plugin's hook handler: reads the hook's JSON on stdin, prints its decision
    #[command(hide = true)]
    Hook(commands::hook::Args),
    /// The Claude Code mod's engine: one session in memory, answering a JSON protocol
    #[command(hide = true)]
    Sidecar(commands::sidecar::Args),
    /// Check a cleaning circuit for `circuit.path`: `quis circuit check <file>` (`--experiment`: a
    /// dry run of one quis won't start with)
    #[command(hide = true)]
    Circuit(commands::circuit::Args),
    /// login, judge, restore
    #[command(flatten)]
    Client(quis_cli::cli::Command),
}
