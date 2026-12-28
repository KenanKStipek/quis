//! The library surface a host binary (the single `quis` binary) mounts.

use clap::Parser;
use quis_cli::app::{run_cli, run_command};
use quis_cli::cli::Cli;
use quis_cli::render::ColorChoice;

#[test]
fn run_cli_maps_usage_errors_to_11_and_help_to_0() {
    assert_eq!(run_cli(["quis", "--bogus"]), 11);
    assert_eq!(run_cli(["quis", "judge"]), 11);
    assert_eq!(run_cli(["quis", "--help"]), 0);
    assert_eq!(run_cli(["quis", "--version"]), 0);
}

#[test]
fn a_host_can_mount_the_command_enum_and_run_it_against_its_own_env() {
    let cli = Cli::try_parse_from(["quis", "judge", "hello", "--json"]).unwrap();
    // A sandboxed environment: nothing from the real process leaks in.
    let env = |_: &str| None;
    let code = run_command(cli.command, ColorChoice::Never, &env).unwrap();
    assert_eq!(code, 0);

    let cli = Cli::try_parse_from(["quis", "judge", "--remote", "hello"]).unwrap();
    let err = run_command(cli.command, ColorChoice::Never, &|_: &str| None).unwrap_err();
    assert_eq!(
        err.code(),
        11,
        "no HOME or XDG_CONFIG_HOME to find credentials in"
    );
}

#[test]
fn help_speaks_as_quis_and_lists_only_shipped_commands() {
    use clap::CommandFactory;
    let mut cmd = Cli::command();
    assert_eq!(cmd.get_name(), "quis");
    let help = cmd.render_long_help().to_string();
    assert!(help.contains("quis judge \"Summarize this report\""));
    assert!(help.contains("https://archangelmichael.app"));
    assert!(help.contains("Results of judge, by exit code"));
    assert!(
        !help.replace("archangelmichael.app", "").contains("michael"),
        "{help}"
    );
    for out_of_scope in ["batch", "watch", "policy ", "keys"] {
        assert!(
            !cmd.get_subcommands()
                .any(|c| c.get_name() == out_of_scope.trim()),
            "{out_of_scope}"
        );
    }
}
