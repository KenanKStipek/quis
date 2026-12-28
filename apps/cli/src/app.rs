//! The CLI as a library: parse, dispatch and run `login`, `judge` and `restore`.
//!
//! The binary is a thin wrapper over [`run_cli`]. A host binary that embeds these
//! commands (the open-source `quis` binary) can mount [`cli::Command`] in its own
//! clap tree and call [`run_command`] with the parsed value.

use std::cell::Cell;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Once, OnceLock};

use clap::error::ErrorKind;
use clap::Parser;

use crate::api::Client;
use crate::cli::{Cli, Command, JudgeArgs, RestoreArgs};
use crate::config::{self, Flags};
use crate::emit::MapSink;
use crate::exit::{self, CliError};
use crate::judge::{self, Engine, LocalJudge, Options};
use crate::local;
use crate::login;
use crate::render::{self, ColorChoice, Style};
use crate::restore::{self, MapSource, StreamError};

/// The process environment, as the commands read it.
pub fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Print one line on stderr. Unlike `eprintln!` it cannot panic when stderr is
/// closed.
pub fn warn(message: &str) {
    let _ = writeln!(io::stderr(), "{message}");
}

/// Parse `args` (including the program name), run the command and return the
/// process exit code. clap exits 2 on usage errors, which would read as
/// "censored" — usage errors are mapped to [`exit::USAGE`] here instead.
///
/// A panic anywhere in the run is caught: the message is fixed — never the
/// panic's payload, which could hold prompt text — and the exit code is
/// [`exit::ENGINE`] for the embedded engine, [`exit::INTERNAL`] otherwise.
/// Nothing that panicked is ever an allow.
pub fn run_cli<I, T>(args: I) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_cli_with(args, &local::judge)
}

/// [`run_cli`] with the embedded engine swapped for `local_engine`: the seam
/// that lets a test (or a host) force the engine to fail or panic.
pub fn run_cli_with<I, T>(args: I, local_engine: &LocalJudge<'_>) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let color = Cell::new(ColorChoice::Auto);
    let result = guarded(|| {
        let cli = match Cli::try_parse_from(args) {
            Ok(cli) => cli,
            Err(e) => {
                let code = match e.kind() {
                    ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => exit::ALLOW,
                    _ => exit::USAGE,
                };
                let _ = e.print();
                return Ok(code);
            }
        };
        color.set(cli.color);
        run_command_with(cli.command, cli.color, &process_env, local_engine)
    });
    match result {
        Ok(code) => code,
        Err(e) => report_error(&e, color.get()),
    }
}

/// Print an error that [`run_command`] returned (it has printed nothing yet)
/// on stderr and return its exit code.
pub fn report_error(e: &CliError, color: ColorChoice) -> u8 {
    let style = Style::detect(color, io::stderr().is_terminal(), &process_env);
    warn(&render::error_line(style, e.message()));
    e.code()
}

type PanicHook = Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send + 'static>;

/// The hook that was installed before ours; panics outside [`guarded`] go to it.
static PREVIOUS_HOOK: OnceLock<PanicHook> = OnceLock::new();

thread_local! {
    /// How many [`guarded`] calls are running on this thread.
    static GUARD_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// Install, once per process, a panic hook that is silent while the current
/// thread is inside [`guarded`] and otherwise delegates to the hook that was
/// there before. The default hook prints the panic's payload, and the payload can
/// be anything — a slice of the prompt among it; [`guarded`] reports a fixed
/// message instead. Installing once and never restoring leaves nothing to race
/// when calls overlap, and covers every entry point (`run_cli`, `run_command`, a
/// direct `guarded`). A host binary with its own panic hook installs that first
/// and then calls this, so the order of the chain does not depend on which
/// command runs first.
pub fn install_quiet_hook() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        let _ = PREVIOUS_HOOK.set(previous);
        std::panic::set_hook(Box::new(|info| {
            if GUARD_DEPTH.with(Cell::get) > 0 {
                return;
            }
            if let Some(previous) = PREVIOUS_HOOK.get() {
                previous(info);
            }
        }));
    });
}

/// Counts a [`guarded`] call on this thread; decrements on every exit.
struct DepthGuard;

impl DepthGuard {
    fn enter() -> Self {
        GUARD_DEPTH.with(|d| d.set(d.get() + 1));
        DepthGuard
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        GUARD_DEPTH.with(|d| d.set(d.get() - 1));
    }
}

/// Run `f`, turning a panic into an error with a fixed message: an engine panic
/// is [`CliError::Engine`] (exit 15), any other [`CliError::Internal`] (exit 17).
/// The panic's payload is never printed: the first call installs a process-wide
/// hook that stays silent on this thread while `f` runs (a panic on another
/// thread, or outside any `guarded`, still reaches the previous hook).
pub fn guarded<T>(f: impl FnOnce() -> Result<T, CliError>) -> Result<T, CliError> {
    install_quiet_hook();
    let _depth = DepthGuard::enter();
    judge::take_engine_panic();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(_) if judge::take_engine_panic() => Err(CliError::Engine(
            "it failed on this text, and stopped".into(),
        )),
        Err(_) => Err(CliError::Internal(
            "an error in the program stopped it".into(),
        )),
    }
}

/// Run one parsed command. `env` supplies `QUIS_*`, `XDG_CONFIG_HOME`, `HOME`,
/// `NO_COLOR` and friends, so a host can run commands against a sandboxed
/// environment.
///
/// The error contract: `Ok(code)` means the command ran to its end and has
/// already said everything it had to say — on a judge run `code` is the verdict
/// (0–3) or a reported failure above 10 (network, auth, server, output closed…).
/// `Err(e)` means it failed before it could report — a bad flag, no credentials,
/// an unreadable file, a caught panic — and nothing was printed: the caller
/// prints `e` and exits with `e.code()`. Either way the exit code is `code` or
/// `e.code()`, and a code above 10 is never an allow.
pub fn run_command(
    command: Command,
    color: ColorChoice,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<u8, CliError> {
    run_command_with(command, color, env, &local::judge)
}

/// [`run_command`] with the embedded engine swapped (see [`run_cli_with`]). A
/// panic is caught and returned as `Err`, its payload never printed (see
/// [`guarded`]).
pub fn run_command_with(
    command: Command,
    color: ColorChoice,
    env: &dyn Fn(&str) -> Option<String>,
    local_engine: &LocalJudge<'_>,
) -> Result<u8, CliError> {
    guarded(|| match command {
        Command::Login(args) => {
            let path = login::run(env, args.api_url.as_deref())?;
            warn(&format!(
                "Signed in. The key is in {}, which only you can read.",
                path.display()
            ));
            Ok(exit::ALLOW)
        }
        Command::Judge(args) => run_judge(color, args, env, local_engine),
        Command::Restore(args) => run_restore(args),
    })
}

fn run_judge(
    color: ColorChoice,
    args: JudgeArgs,
    env: &dyn Fn(&str) -> Option<String>,
    local_engine: &LocalJudge<'_>,
) -> Result<u8, CliError> {
    let style = Style::detect(color, io::stdout().is_terminal(), env);
    // Nothing leaves the machine unless the caller asked for the hosted gate.
    let remote = args.remote || args.stream.is_some();
    if !remote {
        let hosted_only = [
            ("--target-model", args.target_model.is_some()),
            ("--api-url", args.api_url.is_some()),
        ];
        if let Some((flag, _)) = hosted_only.iter().find(|(_, given)| *given) {
            return Err(CliError::Usage(format!(
                "{flag} is for the hosted service: add --remote"
            )));
        }
    }
    let flags = Flags {
        api_url: args.api_url.clone(),
        policy: args.policy.clone(),
    };
    let (engine, policy_id) = if remote {
        let resolved = config::load(&flags, env)?;
        if let Some(home) = &resolved.key_withheld_for {
            return Err(CliError::Usage(format!(
                "the stored API key belongs to {home}, not {}; it is not sent anywhere else. \
                 Set QUIS_API_KEY to use a key with this URL, or run quis login --api-url {}",
                resolved.api_url, resolved.api_url
            )));
        }
        let key = resolved.api_key.clone().ok_or_else(|| {
            CliError::Auth(
                "the hosted service needs an API key: run quis login, or set QUIS_API_KEY".into(),
            )
        })?;
        if let Some(w) = config::plain_http_warning(&resolved.api_url) {
            warn(&w);
        }
        let client = Client::new(&resolved.api_url, Some(key))?;
        (Engine::Remote(client), resolved.policy)
    } else {
        // Local judging needs no account and no credentials file.
        (
            Engine::Local(local_engine),
            config::resolve_policy(&flags, env),
        )
    };
    let map_sink = args
        .emit_map
        .as_deref()
        .map(|target| MapSink::open(target, &mut |w| warn(w)))
        .transpose()?;
    let opts = Options {
        json: args.json,
        style,
        policy_id,
        target_model: args.target_model.clone(),
        map_sink,
    };
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();

    if let Some(path) = &args.stream {
        let Engine::Remote(client) = &engine else {
            unreachable!("--stream implies the remote engine");
        };
        let prompt = read_document(path)?;
        return Ok(judge::run_stream(client, prompt, &opts, &mut out, &mut err));
    }
    match args.prompt.as_deref() {
        Some("-") => {
            let stdin = io::stdin();
            Ok(judge::run_lines(
                &engine,
                &mut stdin.lock(),
                &opts,
                &mut out,
                &mut err,
            ))
        }
        Some(prompt) => Ok(judge::run_one(
            &engine,
            prompt.to_string(),
            &opts,
            &mut out,
            &mut err,
        )),
        None => Err(CliError::Usage(
            "give a text, - for standard input, or --stream <file>".into(),
        )),
    }
}

fn run_restore(args: RestoreArgs) -> Result<u8, CliError> {
    let source = match (&args.map, args.map_fd) {
        (Some(path), _) => MapSource::Path(path),
        (None, Some(fd)) => MapSource::Fd(fd),
        (None, None) => return Err(CliError::Usage("give --map <file> or --map-fd <n>".into())),
    };
    let map = restore::load_map(source, &mut |w| warn(w))?;
    let path = args.input.as_deref().unwrap_or(Path::new("-"));
    let stdin = io::stdin();
    let mut input: Box<dyn Read> = if path.as_os_str() == "-" {
        Box::new(stdin.lock())
    } else {
        Box::new(std::fs::File::open(path).map_err(|e| read_error(path, e.kind()))?)
    };
    let mut out = io::stdout().lock();
    match restore::restore_stream(&mut input, &mut out, &map) {
        Ok(()) => Ok(exit::ALLOW),
        Err(StreamError::Read(kind)) => Err(read_error(path, kind)),
        // Restored text nobody received is lost: a closed pipe is a failure,
        // and a silent one — the reader is gone.
        Err(StreamError::Write) => Ok(exit::OUTPUT),
    }
}

fn read_error(path: &Path, kind: io::ErrorKind) -> CliError {
    CliError::Usage(format!(
        "cannot read {}: {}",
        path.display(),
        match kind {
            io::ErrorKind::InvalidData => "not valid UTF-8".to_string(),
            k => k.to_string(),
        }
    ))
}

/// Read a whole text file, or stdin for `-`.
fn read_document(path: &Path) -> Result<String, CliError> {
    let mut text = String::new();
    let result = if path.as_os_str() == "-" {
        io::stdin().read_to_string(&mut text)
    } else {
        std::fs::File::open(path).and_then(|mut f| f.read_to_string(&mut text))
    };
    result.map_err(|e| read_error(path, e.kind()))?;
    Ok(text)
}
