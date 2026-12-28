//! `quis run -- <cmd…>`: a loopback proxy for the lifetime of one command.

use std::sync::Arc;

use crate::config::Overrides;
use crate::server::{new_token, serve, ProxyState, Upstreams, DEFAULT_ANTHROPIC, DEFAULT_OPENAI};

#[derive(Debug, clap::Args)]
pub struct Args {
    /// The command to run: claude. Put -- before it
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true, value_name = "CMD")]
    pub command: Vec<String>,
}

/// The tool that `command` starts, by its file name: what a program that only starts another one is told to start counts
/// instead of that program. `npx @openai/codex` is Codex. A script that starts one, or a link of another name, is known by its own.
fn tool(command: &[String]) -> &str {
    let mut words = command.iter().map(String::as_str).peekable();
    loop {
        let Some(program) = words.next() else { return command.first().map_or("", String::as_str) };
        let name = program.rsplit('/').next().unwrap_or(program);
        // The options of each that take a word of their own.
        let takes: &[&str] = match name {
            "env" => &["-u", "--unset", "-C", "--chdir"],
            "nice" => &["-n", "--adjustment"],
            "caffeinate" => &["-t", "-w"],
            "nohup" | "time" => &[],
            "npx" | "bunx" | "pnpx" => {
                while words.next_if(|w| w.starts_with('-')).is_some() {}
                let package = words.next().unwrap_or(name);
                let package = package.rfind('@').filter(|at| *at > 0).map_or(package, |at| &package[..at]);
                let known = ["claude", "codex", "pi"].into_iter().find(|tool| super::guided::packages(tool).contains(&package));
                return known.unwrap_or(package);
            }
            _ => return name,
        };
        while let Some(option) = words.next_if(|w| w.starts_with('-') || name == "env" && w.contains('=')) {
            if takes.contains(&option) {
                words.next();
            }
        }
    }
}

/// Upstreams from the environment the child would otherwise have used.
pub fn upstreams_from_env() -> Upstreams {
    let get = |k: &str, default: &str| {
        std::env::var(k)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_string())
    };
    Upstreams {
        anthropic: get("ANTHROPIC_BASE_URL", DEFAULT_ANTHROPIC),
        openai: get("OPENAI_BASE_URL", DEFAULT_OPENAI),
    }
}

/// `NO_PROXY` with loopback added, so the child never sends its traffic for
/// the proxy through an HTTP proxy of its own.
pub fn no_proxy_with_loopback() -> String {
    merge_no_proxy(std::env::var("NO_PROXY").ok().as_deref(), std::env::var("no_proxy").ok().as_deref())
}

/// Both spellings merged (tools read one or the other), duplicates dropped,
/// loopback added.
pub fn merge_no_proxy(upper: Option<&str>, lower: Option<&str>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for host in [upper, lower]
        .into_iter()
        .flatten()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .chain(["127.0.0.1", "localhost"])
    {
        if !host.is_empty() && !parts.contains(&host) {
            parts.push(host);
        }
    }
    parts.join(",")
}

pub async fn exec(args: Args, overrides: &Overrides) -> i32 {
    match tool(&args.command) {
        // macOS's file systems ignore case.
        name if name.eq_ignore_ascii_case("claude") => {}
        name if ["codex", "pi"].iter().any(|t| name.eq_ignore_ascii_case(t)) => {
            // It would run past quis, with every key as it was typed.
            eprintln!("quis run can't protect {name}: it would go straight to its model. Use: quis setup");
            return super::EXIT_USAGE;
        }
        name => eprintln!("quis run protects Claude Code. Whether {name} takes its address from quis isn't known: quis activity shows whether anything was checked."),
    }
    let overrides = &Overrides { team: crate::team::Use::Follows, ..overrides.clone() };
    crate::team::sync::mend(overrides);
    let built = super::build_pipeline(overrides, |_| {});
    // What is over goes at every start, also one that a broken config ends here.
    crate::activity::tidy(overrides);
    let pipeline = match built {
        Ok(p) => p,
        Err(code) => return code,
    };
    // The hosted gate's key stays with quis: the wrapped tool (and an agent
    // with a shell in it) never gets the variable remote.api_key_env names.
    let key_env = crate::config::Config::load(overrides).map_or_else(|_| "QUIS_API_KEY".to_string(), |c| c.remote_api_key_env);
    let upstreams = upstreams_from_env();
    let labels = match crate::server::route_labels(&pipeline.config().upstream_labels, &upstreams) {
        Ok(labels) => labels,
        Err(problem) => {
            super::report_invalid_config(&[problem], "nothing was run");
            return super::EXIT_CONFIG;
        }
    };
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("quis: cannot listen on 127.0.0.1: {}", e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            eprintln!("quis: {}", e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    let token = match new_token() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("quis: cannot generate a session token: {}", e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    // The child's session, from its first request on.
    crate::activity::start(overrides, aam_activity::format::Tool::ClaudeCodeProxy, aam_activity::Lasting::Used(i64::MAX));
    // One session per Claude Code session the child starts.
    let sessions = ProxyState::store_with_memory(&pipeline, aam_core::StoreLimits::default(), crate::memory::open(true));
    let state = match ProxyState::new(sessions.clone(), upstreams, port, token) {
        Ok(s) => Arc::new(s.with_labels(labels).with_egress(pipeline.config().egress)),
        Err(_) => {
            eprintln!("quis: cannot initialise the HTTP client");
            return super::EXIT_INTERNAL;
        }
    };
    // The child's base URLs carry the session token, in its environment only
    // (never argv, §6). Its subprocesses inherit it and share the shield.
    let (anthropic, openai) = state.child_base_urls();
    let base = state.base_url();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, state, async {
        let _ = stopped.await;
    }));

    let no_proxy = no_proxy_with_loopback();
    let mut signals = match super::ForwardedSignals::install() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("quis: cannot install signal handlers: {}", e.kind());
            return super::EXIT_INTERNAL;
        }
    };
    let program = &args.command[0];
    let mut command = tokio::process::Command::new(program);
    command
        .args(&args.command[1..])
        .env("ANTHROPIC_BASE_URL", &anthropic)
        .env("OPENAI_BASE_URL", &openai)
        .env("QUIS_PROXY_URL", &base)
        .env("NO_PROXY", &no_proxy)
        .env("no_proxy", &no_proxy)
        .env_remove(&key_env);
    tracing::info!(port, "proxy listening; starting child");
    let code = match command.spawn() {
        Ok(mut child) => match signals.wait(&mut child).await {
            Ok(status) => super::exit_code(status),
            Err(e) => {
                eprintln!("quis: waiting for {program}: {}", e.kind());
                super::EXIT_INTERNAL
            }
        },
        Err(e) => super::spawn_error(program, &e),
    };
    tracing::debug!(code, "child exited");
    let _ = stop.send(());
    // In-flight streams belong to a child that has exited; don't wait long.
    let stopped = tokio::time::timeout(std::time::Duration::from_secs(2), server).await;
    tracing::debug!(clean = stopped.is_ok(), "proxy stopped");
    crate::activity::end();
    eprintln!("quis: {}", sessions.summary());
    super::report_shadow("quis");
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tool_that_a_command_starts() {
        for (command, name) in [
            ("claude --resume", "claude"),
            ("/x/bin/codex", "codex"),
            ("env -i -u X A=b /x/pi -p", "pi"),
            ("env", "env"),
            ("nice -n 5 caffeinate -i -t 9 nohup codex", "codex"),
            ("npx --yes @openai/codex", "codex"),
            ("bunx @openai/codex@0.148.0 exec", "codex"),
            ("npx some-tool@1", "some-tool"),
            ("ollama run codex", "ollama"),
            ("sh -c codex", "sh"),
        ] {
            let words: Vec<String> = command.split(' ').map(str::to_string).collect();
            assert_eq!(tool(&words), name, "{command}");
        }
    }

    #[test]
    fn no_proxy_spellings_are_merged() {
        assert_eq!(merge_no_proxy(None, None), "127.0.0.1,localhost");
        assert_eq!(
            merge_no_proxy(Some("corp.example, .internal"), Some(".internal,lab.example")),
            "corp.example,.internal,lab.example,127.0.0.1,localhost"
        );
        assert_eq!(merge_no_proxy(Some("localhost"), None), "localhost,127.0.0.1");
    }
}
