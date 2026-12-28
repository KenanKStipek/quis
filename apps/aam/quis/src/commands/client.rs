//! `login`, `judge` and `restore`: `quis-cli`'s commands, mounted as they
//! are. A local `judge` runs under the shield's configuration
//! (docs/aam-plugin.md §7, §8.1): an invalid config refuses to start (exit 11),
//! and the engine judges with `policies.user` (unless `--policy` or
//! `QUIS_POLICY` names another), the `custom_terms`, `names` and
//! `max_segment_bytes`.
//! Remote judging keeps the hosted gate's own default policy.

use quis_cli::app::{guarded, process_env, report_error, run_command_with};
use quis_cli::cli::{Command, JudgeArgs};
use quis_cli::config::{resolve_policy, Flags};
use quis_cli::exit::CliError;
use quis_cli::local::{self, LocalSettings};
use quis_cli::render::ColorChoice;

use crate::cli::GlobalArgs;

/// Loads the configuration a local `judge` runs under; `Err` is an exit code
/// after the problem was reported.
pub type SettingsLoader<'a> = dyn Fn(&GlobalArgs) -> Result<LocalSettings, i32> + 'a;

/// Run one client command; returns the exit code.
pub fn exec(command: Command, global: &GlobalArgs) -> i32 {
    let policy = match &command {
        Command::Judge(args) => args.policy.clone(),
        _ => None,
    };
    exec_with(command, global, &|g| local_settings(g, policy.as_deref()))
}

/// [`exec`] with the settings loader swapped (tests force it to panic). The
/// loader runs inside `guarded` too: a panic while loading the config or
/// probing custom terms is exit 17 with a fixed message, like any other.
pub fn exec_with(command: Command, global: &GlobalArgs, load_settings: &SettingsLoader<'_>) -> i32 {
    let color = global.color.unwrap_or(ColorChoice::Auto);
    if let Some(problem) = misplaced_flag(&command, global) {
        return report_error(&CliError::Usage(problem), color).into();
    }
    let result = guarded(|| match &command {
        Command::Judge(args) if judges_locally(args) => {
            let settings = match load_settings(global) {
                Ok(s) => s,
                // Reported already; nothing was judged.
                Err(code) => return Ok(u8::try_from(code).unwrap_or(quis_cli::exit::INTERNAL)),
            };
            run_command_with(command, color, &process_env, &|req| local::judge_with(req, &settings))
        }
        _ => run_command_with(command, color, &process_env, &local::judge),
    });
    match result {
        Ok(code) => code.into(),
        Err(e) => report_error(&e, color).into(),
    }
}

/// Whether `judge` runs on this machine (the default) rather than on the
/// hosted gate (`--remote`, or `--stream`, which implies it).
fn judges_locally(args: &JudgeArgs) -> bool {
    !args.remote && args.stream.is_none()
}

/// A shield flag given to a client command it does not apply to: refused, not
/// silently ignored.
fn misplaced_flag(command: &Command, global: &GlobalArgs) -> Option<String> {
    let shield_only = [
        ("--fail-mode", global.fail_mode.is_some()),
        ("--judge-system", global.judge_system),
        ("--judge-tools", global.judge_tools.is_some()),
    ];
    if let Some((flag, _)) = shield_only.iter().find(|(_, given)| *given) {
        return Some(format!("{flag} is for run, pipe and proxy"));
    }
    let local_judge = matches!(command, Command::Judge(args) if judges_locally(args));
    let config_flags = [
        ("--config", global.config.is_some()),
        ("--max-segment-bytes", global.max_segment_bytes.is_some()),
        ("--names", global.names),
    ];
    match config_flags.iter().find(|(_, given)| *given) {
        Some((flag, _)) if !local_judge => {
            Some(format!("{flag} is for run, pipe, proxy, and judge without --remote"))
        }
        _ => None,
    }
}

/// The configuration a local `judge` runs under. `Err` is the exit code after
/// the problem has been reported. Custom terms the judge's policy (`--policy`,
/// `QUIS_POLICY`, else `policies.user`) leaves in place are warned about by
/// count; a line's own `policy_id` is not probed.
fn local_settings(global: &GlobalArgs, policy_flag: Option<&str>) -> Result<LocalSettings, i32> {
    let overrides = global.overrides().map_err(|e| {
        eprintln!("quis: {e}");
        super::EXIT_CONFIG
    })?;
    let (config, engine) = match super::load_local(&overrides)? {
        Ok(loaded) => loaded,
        Err(problems) => {
            super::report_invalid_config(&problems, "refusing to start, nothing was checked");
            return Err(super::EXIT_CONFIG);
        }
    };
    let flags = Flags {
        api_url: None,
        policy: policy_flag.map(str::to_string),
    };
    let policy = resolve_policy(&flags, &process_env).unwrap_or_else(|| config.user_policy.clone());
    super::warn_unobfuscated_terms(&config, &policy);
    Ok(LocalSettings {
        default_policy: config.user_policy,
        custom_terms: config.custom_terms,
        max_segment_bytes: Some(config.max_segment_bytes),
        names: config.names,
        // What a person tries is what holds: also the kinds they turned off in their team.
        signals_off: engine.policies().user.signals_off.names().to_vec(),
    })
}
