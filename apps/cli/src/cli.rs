//! Command-line surface. Only commands whose APIs exist are listed — `batch`,
//! `watch`, `policy` and `keys` land with their APIs.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::render::ColorChoice;

/// The results and the errors by their exit codes, for `--help` (also the host binary's). A result
/// has the name that a person reads, and the API's in brackets.
pub const EXIT_CODES: &str = "\
Results of judge, by exit code (the API's name in brackets):
   0  passed (allow): sent as it is
   1  blocked (reject): nothing is sent
   2  removed (censor, redact): an attack phrase was cut out
   3  masked (obfuscate): a private value was replaced by a placeholder
Errors: treat each as blocked.
  11  the command isn't used as it should be, or the settings have a mistake
  12  the hosted service can't be reached
  13  the hosted service refused the API key, or there is none
  14  the hosted service failed, or its answer can't be read
  15  quis failed on the text
  16  the output was closed before everything was written
  17  quis itself failed

judge - with no input checked nothing: 11. With several texts the code is the strictest result, and an
error comes before any result.";

/// Examples of the commands in this crate, one per line, for `--help` (also
/// the host binary's, under its own heading).
pub const EXAMPLES: &str =
    "  quis judge \"Summarize this report\"          check one text, as something you typed
  quis judge --policy aam.document \"…\"        check it as something that your tools read
  cat prompts.txt | quis judge - --json       check many, one result a line
  quis judge --emit-map map.json \"…\"          also write down which placeholder stands for what
  quis restore --map map.json reply.txt       put the real values back, then delete map.json
  quis judge --emit-map 3 \"…\" 3>&1 >/dev/null | quis restore --map-fd 3 reply.txt 3<&0
                                              the same, with nothing written to the disk
  quis login && quis judge --remote \"…\"       check with the hosted service";

#[derive(Debug, Parser)]
#[command(
    name = "quis",
    bin_name = "quis",
    version,
    about = "Checks a text before it reaches a model",
    after_help = format!("Examples:\n{EXAMPLES}\n\nDocs: https://archangelmichael.app/docs/\n\n{EXIT_CODES}")
)]
pub struct Cli {
    /// Color: auto (the default) only in a terminal, and never where NO_COLOR is set
    #[arg(
        long,
        value_enum,
        global = true,
        default_value = "auto",
        value_name = "WHEN"
    )]
    pub color: ColorChoice,

    #[command(subcommand)]
    pub command: Command,
}

/// Their places in the host binary's list (`display_order`): its own commands stand between them.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign in to the hosted service, with an API key from the console
    ///
    /// The key is typed unseen, or read from standard input, and kept in a file that only you can read.
    #[command(display_order = 17)]
    Login(LoginArgs),
    /// Check one text and say what quis would do with it
    #[command(display_order = 11)]
    Judge(JudgeArgs),
    /// Put the real values back into a text, with the file that judge wrote
    #[command(display_order = 14)]
    Restore(RestoreArgs),
}

#[derive(Debug, clap::Args)]
pub struct LoginArgs {
    /// The address of the hosted service that the key is for
    #[arg(long, value_name = "URL")]
    pub api_url: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct JudgeArgs {
    /// The text to check, or - to read texts from standard input, one a line (as it is, as a JSON
    /// string, or as an object with "prompt"). Put -- before a text that begins with a dash
    #[arg(value_name = "PROMPT", required_unless_present = "stream")]
    pub prompt: Option<String>,

    /// Check on this computer, without network or account. This is the default
    #[arg(long, conflicts_with = "remote")]
    pub local: bool,

    /// Check with the hosted service instead (after quis login, or with QUIS_API_KEY)
    #[arg(long, conflicts_with = "local")]
    pub remote: bool,

    /// The rules to check by: aam.user, for what you type (used when none is named, unless your
    /// settings name another); aam.document, for what your tools read; default, which masks
    /// nothing but still blocks attacks [env: QUIS_POLICY]
    #[arg(long, value_name = "ID")]
    pub policy: Option<String>,

    /// The model the text is meant for, for rules that hold for one model only (needs --remote)
    #[arg(long, value_name = "MODEL")]
    pub target_model: Option<String>,

    /// Print one JSON object a line, for programs. The real values are never in it: see --emit-map
    #[arg(long)]
    pub json: bool,

    /// Also write down which placeholder stands for what, one JSON object a line: into a file that
    /// only you can read, or to a file descriptor (3 or more), which leaves nothing on the disk. It
    /// holds the real values: delete the file when you are done. A link, and a file that others can
    /// read, are refused
    #[arg(long, value_name = "FD|PATH")]
    pub emit_map: Option<String>,

    /// Send a file, or - for standard input, to the hosted service and print what it finds as it
    /// finds it (means --remote)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["prompt", "local"])]
    pub stream: Option<PathBuf>,

    /// The address of the hosted service [env: QUIS_API_URL] (needs --remote)
    #[arg(long, value_name = "URL")]
    pub api_url: Option<String>,
}

#[derive(Debug, clap::Args)]
pub struct RestoreArgs {
    /// The file that judge --emit-map wrote, for one text. It holds the real values: delete it when
    /// you are done
    #[arg(
        long,
        value_name = "FILE",
        required_unless_present = "map_fd",
        conflicts_with = "map_fd"
    )]
    pub map: Option<PathBuf>,

    /// Read that from a file descriptor instead, so that it is never on the disk
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(i32).range(3..))]
    pub map_fd: Option<i32>,

    /// The text to put them back into; standard input when left out
    #[arg(value_name = "FILE")]
    pub input: Option<PathBuf>,
}
