//! `quis pipe -- <cmd…>`: stdin is judged and fed to the command; the
//! command's stdout is restored. For `llm`, `ollama run`, `claude -p`, …

use std::process::Stdio;

use aam_core::pipeline::{rejection_text, Standalone};
use aam_core::Role;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::Overrides;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// The model that the command asks, for rules that hold for one model only: vendor/model (for claude
    /// its name is enough, and it is read from claude's own --model)
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Where the command sends the text, by a name that a circuit of your own knows, such as local (a-z,
    /// 0-9, dot, dash and underscore, at most 32). claude always sends to anthropic
    #[arg(long, value_name = "LABEL")]
    pub endpoint: Option<String>,
    /// The command that gets the text; put -- before it
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true, value_name = "CMD")]
    pub command: Vec<String>,
}

pub async fn exec(args: Args, overrides: &Overrides) -> i32 {
    // A short-lived command: the first sync reads the terms only.
    let overrides = &Overrides { short_lived: true, ..overrides.clone() };
    crate::team::sync::mend(overrides);
    let pipeline = match super::build_pipeline(overrides, |_| {}) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let target_model = target_model(args.model.as_deref(), &args.command);
    let target_endpoint = match target_endpoint(args.endpoint.as_deref(), &args.command) {
        Ok(e) => e,
        Err(why) => {
            eprintln!("quis: {why}");
            return super::EXIT_USAGE;
        }
    };
    let mut input = String::new();
    if let Err(e) = tokio::io::stdin().read_to_string(&mut input).await {
        eprintln!("quis: cannot read stdin as text: {}", e.kind());
        return super::EXIT_USAGE;
    }
    // On the blocking pool, like every judgment made from async code.
    let (text, dict) = match super::judge_blocking_for(pipeline.clone(), input, Role::User, target_model, target_endpoint).await {
        None => {
            eprintln!("{}", rejection_text(&[aam_core::pipeline::ENGINE_ERROR_SIGNAL.to_string()]));
            return super::EXIT_ENGINE;
        }
        Some(Standalone::Rejected { signals }) => {
            eprintln!("{}", rejection_text(&signals));
            eprintln!("quis: {}", pipeline.stats().summary());
            super::report_shadow("quis");
            return super::rejected_exit_code(&signals);
        }
        Some(Standalone::Passed { text, reverse, .. }) => (text, reverse),
    };

    let mut signals = match super::ForwardedSignals::install() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("quis: cannot install signal handlers: {}", e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    let program = &args.command[0];
    let mut child = match tokio::process::Command::new(program)
        .args(&args.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return super::spawn_error(program, &e),
    };
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let feed = tokio::spawn(async move {
        // A command that exits without reading all of stdin is not an error.
        let _ = stdin.write_all(text.as_bytes()).await;
        let _ = stdin.shutdown().await;
    });
    let copy = tokio::spawn(super::restore_copy(stdout, tokio::io::stdout(), dict));
    let status = signals.wait(&mut child).await;
    let _ = feed.await;
    let copied = copy.await;
    eprintln!("quis: {}", pipeline.stats().summary());
    super::report_shadow("quis");
    if let Ok(Err(e)) = copied {
        eprintln!("quis: writing output: {}", e.kind());
        return super::EXIT_OUTPUT;
    }
    match status {
        Ok(s) => super::exit_code(s),
        Err(e) => {
            eprintln!("quis: waiting for {program}: {}", e.kind());
            super::EXIT_INTERNAL
        }
    }
}

/// Whether the wrapped command is `claude` (by its file name).
fn wraps_claude(command: &[String]) -> bool {
    // Any case: macOS's file systems ignore it, so `Claude` runs the same binary.
    command.first().and_then(|c| std::path::Path::new(c).file_name()).and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("claude"))
}

/// `target_model`: `--model`, else the wrapped `claude`'s own `--model`. A provider comes from a
/// `vendor/` prefix or from wrapping `claude`, never from a bare model's name (`gpt-5` for `llm`
/// is unknown, `""`).
fn target_model(model: Option<&str>, command: &[String]) -> Option<String> {
    let provider = if wraps_claude(command) { "anthropic" } else { "" };
    if let Some(model) = model {
        return aam_core::hosted::target_model(provider, model);
    }
    if !wraps_claude(command) {
        return None;
    }
    let mut args = command[1..].iter();
    while let Some(arg) = args.next() {
        if arg == "--model" {
            return aam_core::hosted::target_model("anthropic", args.next()?);
        }
        if let Some(model) = arg.strip_prefix("--model=") {
            return aam_core::hosted::target_model("anthropic", model);
        }
    }
    None
}

/// `target_endpoint`: `anthropic` for a wrapped `claude`, which sends its text there whatever
/// a label says (`--endpoint` may only repeat it); else `--endpoint`, else unknown (`""`). A label
/// the input can't hold is a usage error, never dropped silently.
fn target_endpoint(endpoint: Option<&str>, command: &[String]) -> Result<String, String> {
    match endpoint {
        Some(label) if wraps_claude(command) && label != super::CLAUDE_ENDPOINT => Err(format!(
            "--endpoint can't change where a wrapped claude sends text (it is {}); leave --endpoint out",
            super::CLAUDE_ENDPOINT
        )),
        Some(label) if aam_core::circuit::model::endpoint_label_ok(label) => Ok(label.to_string()),
        Some(_) => Err("--endpoint must be a label of [a-z0-9._-], at most 32 bytes (e.g. local)".into()),
        None if wraps_claude(command) => Ok(super::CLAUDE_ENDPOINT.to_string()),
        None => Ok(String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_is_never_guessed_from_a_bare_model() {
        let cmd = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // A bare model for a command that isn't claude: no provider, so no model.
        assert_eq!(target_model(Some("gpt-5"), &cmd(&["llm"])), None);
        assert_eq!(target_model(Some("claude-opus-5-5"), &cmd(&["llm"])), None);
        // Wrapping claude names the provider.
        assert_eq!(target_model(Some("claude-opus-5-5"), &cmd(&["claude", "-p"])).as_deref(), Some("anthropic/claude-opus-5-5"));
        // The endpoint: --endpoint, else claude's own, else unknown.
        assert_eq!(target_endpoint(Some("local"), &cmd(&["ollama", "run", "llama3"])).as_deref(), Ok("local"));
        assert_eq!(target_endpoint(None, &cmd(&["claude", "-p"])).as_deref(), Ok("anthropic"));
        assert_eq!(target_endpoint(None, &cmd(&["llm", "-m", "gpt-5"])).as_deref(), Ok(""));
        assert!(target_endpoint(Some("Local Model"), &cmd(&["llm"])).is_err());
        // A wrapped claude sends its text to Anthropic: --endpoint can't say otherwise.
        let refused = target_endpoint(Some("local"), &cmd(&["claude", "-p"])).unwrap_err();
        assert!(refused.contains("--endpoint can't change where a wrapped claude sends text (it is anthropic)"), "{refused}");
        assert!(target_endpoint(Some("openai"), &cmd(&["/usr/local/bin/claude"])).is_err());
        assert_eq!(target_endpoint(Some("anthropic"), &cmd(&["claude", "-p"])).as_deref(), Ok("anthropic"));
        // The same binary by another case of its name (macOS's file systems ignore case).
        for spelling in ["/Applications/Tools/Claude", "CLAUDE", "./cLaUdE"] {
            assert_eq!(target_endpoint(None, &cmd(&[spelling, "-p"])).as_deref(), Ok("anthropic"), "{spelling}");
            assert!(target_endpoint(Some("local"), &cmd(&[spelling])).is_err(), "{spelling}");
        }
        assert_eq!(target_endpoint(None, &cmd(&["claude-dev", "-p"])).as_deref(), Ok(""));
    }

    #[test]
    fn the_model_comes_from_the_flag_or_from_claude() {
        let cmd = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(target_model(Some("claude-opus-5-5"), &cmd(&["claude"])).as_deref(), Some("anthropic/claude-opus-5-5"));
        assert_eq!(target_model(Some("openai/gpt-5.2"), &cmd(&["llm"])).as_deref(), Some("openai/gpt-5.2"));
        assert_eq!(target_model(None, &cmd(&["claude", "-p", "--model", "Opus"])).as_deref(), Some("anthropic/opus"));
        assert_eq!(target_model(None, &cmd(&["/usr/bin/claude", "--model=claude-sonnet-5-5"])).as_deref(), Some("anthropic/claude-sonnet-5-5"));
        assert_eq!(target_model(None, &cmd(&["llm", "--model", "gpt-5"])), None);
        assert_eq!(target_model(None, &cmd(&["claude", "-p"])), None);
        assert_eq!(target_model(Some("bad model"), &cmd(&["claude", "--model", "opus"])), None);
    }
}
