use clap::error::ErrorKind;
use clap::Parser;
use quis::cli::{Cli, Command};
use quis::commands;

fn main() -> std::process::ExitCode {
    quis::panic::install_hook();
    let cli = Cli::try_parse();
    // A gateway is a server: its per-request lines (counts and hashes only) are on by default.
    let gateway = matches!(&cli, Ok(c) if matches!(c.command, Command::Gateway(_)));
    quis::logging::init(if gateway { "info" } else { "warn" });
    let cli = match cli {
        Ok(cli) => cli,
        // clap exits 2 on a usage error, which would read as "censored".
        Err(e) => {
            // Asked again for a help that names only what the command takes: that costs nothing where none is wanted.
            let e = match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => quis::cli::for_help().try_get_matches_from(std::env::args_os()).err().unwrap_or(e),
                _ => e,
            };
            let _ = e.print();
            return commands::exit(match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => commands::EXIT_ALLOW,
                _ => commands::EXIT_USAGE,
            });
        }
    };
    // The client commands are synchronous and run without the async runtime.
    if let Command::Client(command) = cli.command {
        return commands::exit(commands::client::exec(command, &cli.global));
    }
    if let Command::Licenses = cli.command {
        return commands::exit(commands::licenses::exec(&cli.global));
    }
    // A circuit check judges in memory, on this thread: no async runtime.
    if let Command::Circuit(args) = cli.command {
        return commands::exit(commands::circuit::exec(args, &cli.global));
    }
    // Setup, and what belongs to it, judge nothing: no shield or config flag applies to them.
    let of_setup = match &cli.command {
        Command::Setup(_) => Some("setup"),
        Command::Status(_) => Some("status"),
        Command::Update(_) => Some("update"),
        Command::Uninstall(_) => Some("uninstall"),
        _ => None,
    };
    if let Some(name) = of_setup {
        let g = &cli.global;
        let given = [
            ("--color", g.color.is_some()),
            ("--config", g.config.is_some()),
            ("--fail-mode", g.fail_mode.is_some()),
            ("--judge-system", g.judge_system),
            ("--judge-tools", g.judge_tools.is_some()),
            ("--names", g.names),
            ("--max-segment-bytes", g.max_segment_bytes.is_some()),
        ];
        if let Some((flag, _)) = given.iter().find(|(_, set)| *set) {
            let usage = quis_cli::exit::CliError::Usage(format!("{flag} is not for {name}"));
            return commands::exit(quis_cli::app::report_error(&usage, quis_cli::render::ColorChoice::Auto).into());
        }
        return commands::exit(match cli.command {
            Command::Setup(args) => commands::setup::exec(args),
            Command::Status(args) => commands::guided::status(args),
            Command::Update(args) => commands::guided::update(args),
            Command::Uninstall(args) => commands::guided::uninstall(args),
            _ => unreachable!("named above"),
        });
    }
    // run, proxy, pipe and hook print no verdict frames: refuse --color rather than ignore it.
    if cli.global.color.is_some() {
        let usage = quis_cli::exit::CliError::Usage("--color is for login, judge and restore".into());
        return commands::exit(quis_cli::app::report_error(&usage, quis_cli::render::ColorChoice::Auto).into());
    }
    let overrides = match cli.global.overrides() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("quis: {e}");
            return commands::exit(commands::EXIT_CONFIG);
        }
    };
    // Judgment memory's status and clear: files only, no async runtime.
    if let Command::Memory(args) = cli.command {
        return commands::exit(commands::memory::exec(args, &overrides));
    }
    // The counts and the list of folders: files only, no async runtime.
    if let Command::Activity(args) = cli.command {
        return commands::exit(commands::activity::exec(args, &overrides));
    }
    if let Command::Folder(args) = cli.command {
        return commands::exit(commands::folder::exec(args, &overrides));
    }
    if let Command::Team(args) = cli.command {
        return commands::exit(commands::team::exec(args, &overrides));
    }
    // A hook is synchronous and short-lived: no async runtime.
    if let Command::Hook(args) = cli.command {
        return commands::exit(commands::hook::exec(args, &overrides));
    }
    // The sidecar serves on threads of its own: no async runtime.
    if let Command::Sidecar(args) = cli.command {
        return commands::exit(commands::sidecar::exec(args, &overrides));
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("quis: cannot start the async runtime: {}", e.kind());
            return commands::exit(commands::EXIT_INTERNAL);
        }
    };
    let code = runtime.block_on(async {
        match cli.command {
            Command::Run(args) => commands::run::exec(args, &overrides).await,
            Command::Proxy(args) => commands::proxy::exec(args, &overrides).await,
            Command::Pipe(args) => commands::pipe::exec(args, &overrides).await,
            Command::Gateway(args) => commands::gateway::exec(args, &overrides).await,
            Command::Client(_)
            | Command::Licenses
            | Command::Circuit(_)
            | Command::Hook(_)
            | Command::Sidecar(_)
            | Command::Memory(_)
            | Command::Activity(_)
            | Command::Folder(_)
            | Command::Team(_)
            | Command::Setup(_)
            | Command::Status(_)
            | Command::Update(_)
            | Command::Uninstall(_) => unreachable!("handled above"),
        }
    });
    commands::exit(code)
}
