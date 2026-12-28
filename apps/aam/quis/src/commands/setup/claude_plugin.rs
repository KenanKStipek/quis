//! `quis setup claude-code-plugin` (`docs/aam-plugin.md` §8.1): install the quis plugin for Claude
//! Code — its hooks and its mod — at user scope, through Claude Code's own `claude plugin` CLI, so
//! that every Claude Code that reads the user's settings loads it: the terminal's, the desktop
//! app's Code tab (which runs a Claude Code of its own and cannot be routed through a proxy) and
//! Claude Code that programs start through the Agent SDK. This is not `quis setup claude-code`,
//! which routes the CLI through a `quis proxy` service; the two can be combined (the hooks and the
//! mod stand down in a session the proxy covers).
//!
//! 1. The plugin this quis was built with (its files are compiled in, so the two always match) is
//!    written to a one-plugin marketplace, `archangel-michael`, in `~/.local/share/quis/
//!    claude-code-plugin` (`$XDG_DATA_HOME`). Its version is the plugin's own with the digest of
//!    those files (`0.3.0-local.<12 hex>`): Claude Code updates an installed plugin only when the
//!    version changes, so a rebuilt quis with changed plugin files is picked up on the next run.
//! 2. `claude plugin marketplace add <folder> --scope user` (or `marketplace update`, when it is
//!    there already), then `claude plugin install quis@archangel-michael --scope user` (or
//!    `update`, or `enable`).
//! 3. `claude plugin list --json` must show it installed at user scope, enabled, at that version.
//!
//! It refuses, changing nothing, when Claude Code already has another `archangel-michael`
//! marketplace or another `quis` plugin (two would judge every prompt twice). Nothing changes
//! without consent: in a terminal it asks; otherwise it prints the plan and stops unless `--yes`.
//! `--undo` uninstalls the plugin and removes the marketplace and its folder, and deletes the
//! integration's remembered fingerprints ([`forget_fingerprints`]); `--status`
//! reports without changing anything. It never edits Claude Code's files itself.

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::super::guided;
use super::ask;
use crate::stand_aside;

pub const MARKETPLACE: &str = "archangel-michael";
pub const PLUGIN_ID: &str = "quis@archangel-michael";
/// The first Claude Code that runs mods; an older one runs the plugin's hooks only.
const MODS_SINCE: (u64, u64, u64) = (2, 1, 287);
/// How long one `claude plugin …` may take.
const CLAUDE_TIMEOUT: Duration = Duration::from_secs(120);
const SETUP: &str = "quis setup claude-code-plugin";

macro_rules! plugin_files {
    ($(($path:literal, $exec:literal)),* $(,)?) => {
        &[$(($path, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../integrations/claude-code/", $path)) as &[u8], $exec)),*]
    };
}

/// The plugin's files, as this quis was built with them: (path in the plugin, bytes, executable).
/// The tests check that this is every file of the plugin but its tests.
pub static FILES: &[(&str, &[u8], bool)] = plugin_files![
    (".claude-plugin/marketplace.json", false),
    (".claude-plugin/plugin.json", false),
    ("CHANGELOG.md", false),
    ("README.md", false),
    ("THIRD_PARTY_NOTICES.md", false),
    ("commands/setup.md", false),
    ("commands/status.md", false),
    ("hooks/hooks.json", false),
    ("hooks/quis-hook.sh", true),
    ("hooks/quis-install.sh", true),
    ("hooks/register.js", false),
    ("hooks/vendor/noble-ciphers/LICENSE", false),
    ("hooks/vendor/noble-ciphers/README.md", false),
    ("hooks/vendor/noble-ciphers/_arx.js", false),
    ("hooks/vendor/noble-ciphers/_poly1305.js", false),
    ("hooks/vendor/noble-ciphers/chacha.js", false),
    ("hooks/vendor/noble-ciphers/utils.js", false),
    ("quis-release.json", false),
    ("skills/quis/SKILL.md", false),
    ("types/quis.d.ts", false),
];

#[derive(Debug, clap::Args)]
pub struct PluginArgs {
    /// Agree to the whole plan without being asked.
    #[arg(long)]
    pub yes: bool,
    /// Print the plan and change nothing (with --undo: say what undo would do).
    #[arg(long)]
    pub dry_run: bool,
    /// Uninstall the plugin and remove its marketplace and folder.
    #[arg(long, conflicts_with_all = ["yes", "status"])]
    pub undo: bool,
    /// Report the install, its version, where the plugin stands aside and which Claude Code loads
    /// it; change nothing.
    #[arg(long, conflicts_with_all = ["yes", "dry_run"])]
    pub status: bool,
    /// The Claude Code whose `claude plugin` commands are run (default: `claude` on your PATH).
    #[arg(long, value_name = "PATH")]
    pub claude: Option<PathBuf>,
}

/// The plugin's version in its manifest.
pub fn plugin_version() -> String {
    let manifest = FILES.iter().find(|(p, _, _)| *p == ".claude-plugin/plugin.json").expect("the manifest");
    serde_json::from_slice::<Value>(manifest.1)
        .ok()
        .and_then(|m| m["version"].as_str().map(str::to_string))
        .unwrap_or_else(|| "0.0.0".into())
}

/// The first 12 hex digits of a SHA-256 over every file (path, size, bytes, mode).
pub fn digest() -> String {
    let mut h = Sha256::new();
    for (path, bytes, exec) in FILES {
        h.update(path.as_bytes());
        h.update([0, u8::from(*exec)]);
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    }
    crate::sealed::hex(&h.finalize())[..12].to_string()
}

/// The version the marketplace offers: the plugin's, with the digest of its files.
pub fn local_version() -> String {
    format!("{}-local.{}", plugin_version(), digest())
}

/// Where the marketplace lives: `$XDG_DATA_HOME/quis/claude-code-plugin`, else
/// `~/.local/share/quis/claude-code-plugin`.
fn marketplace_dir(home: &Path) -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .filter(|x| !x.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"))
        .join("quis/claude-code-plugin")
}

/// `manifest` with `version` set (the marketplace's plugin entries too).
fn with_version(manifest: &[u8], version: &str) -> Result<Vec<u8>, String> {
    let mut v: Value = serde_json::from_slice(manifest).map_err(|_| "a plugin manifest is not JSON".to_string())?;
    if let Some(plugins) = v.get_mut("plugins").and_then(Value::as_array_mut) {
        for p in plugins {
            p["version"] = Value::from(version);
        }
    } else {
        v["version"] = Value::from(version);
    }
    let mut out = serde_json::to_vec_pretty(&v).map_err(|_| "a plugin manifest cannot be written".to_string())?;
    out.push(b'\n');
    Ok(out)
}

/// Claude Code's user settings folder: `$CLAUDE_CONFIG_DIR`, else `~/.claude`.
fn claude_config_dir(home: &Path) -> PathBuf {
    std::env::var_os("CLAUDE_CONFIG_DIR").filter(|c| !c.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".claude"))
}

/// Where setup keeps the user's Claude Code settings as they were before it ran (mode 600), so `--undo`
/// can put them back byte for byte: `$XDG_CONFIG_HOME/quis` or `~/.config/quis`.
fn settings_backup_path(home: &Path) -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|x| !x.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"))
        .join("quis/claude-code-plugin-settings.json")
}

/// The settings file as it was before setup: kept once, by the first setup that changes anything.
fn keep_settings(home: &Path, config: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let backup = settings_backup_path(home);
    if backup.symlink_metadata().is_ok() {
        return Ok(());
    }
    let settings = config.join("settings.json");
    let (existed, text, mode) = match std::fs::symlink_metadata(&settings) {
        Ok(m) if m.file_type().is_file() => {
            let text = std::fs::read_to_string(&settings)
                .map_err(|e| format!("cannot read {} ({})", settings.display(), e.kind()))?;
            (true, text, m.permissions().mode() & 0o7777)
        }
        Ok(_) => return Ok(()), // a link (a dotfiles manager's): undo leaves it alone
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, String::new(), 0),
        Err(e) => return Err(format!("cannot read {} ({})", settings.display(), e.kind())),
    };
    let record = serde_json::json!({"config_dir": config.to_string_lossy(), "existed": existed, "mode": mode, "text": text});
    let folder = backup.parent().expect("a folder");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(folder).map_err(|e| format!("cannot keep the settings ({})", e.kind()))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&backup)
        .map_err(|e| format!("cannot keep the settings ({})", e.kind()))?;
    std::io::Write::write_all(&mut f, record.to_string().as_bytes()).map_err(|e| format!("cannot keep the settings ({})", e.kind()))?;
    let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

/// The keys Claude Code leaves behind, emptied, once the plugin and its marketplace are gone.
const LEFTOVER_KEYS: &[&str] = &["extraKnownMarketplaces", "enabledPlugins", "pluginConfigs"];

/// Put the settings back as they were before setup when nothing but the plugin's own keys changed:
/// what to say about it.
fn restore_settings(home: &Path, config: &Path, dry_run: bool) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let backup_path = settings_backup_path(home);
    let record: Value = serde_json::from_slice(&std::fs::read(&backup_path).ok()?).ok()?;
    let settings = config.join("settings.json");
    if record["config_dir"].as_str() != Some(&*config.to_string_lossy()) {
        return Some(format!("left {} alone: setup kept the settings of another Claude Code folder", settings.display()));
    }
    let existed = record["existed"] == true;
    let before: Value = if existed { serde_json::from_str(record["text"].as_str()?).ok()? } else { json_object() };
    let now = match std::fs::symlink_metadata(&settings) {
        Ok(m) if m.file_type().is_file() => serde_json::from_slice::<Value>(&std::fs::read(&settings).ok()?).ok()?,
        Ok(_) => return Some(format!("left {} alone: it is a link", settings.display())),
        Err(_) => json_object(),
    };
    let mut pruned = now.clone();
    if let Some(map) = pruned.as_object_mut() {
        for key in LEFTOVER_KEYS {
            if map.get(*key).is_some_and(|v| v.as_object().is_some_and(|o| o.is_empty())) && before.get(*key).is_none() {
                map.remove(*key);
            }
        }
    }
    if pruned != before {
        let _ = (!dry_run).then(|| std::fs::remove_file(&backup_path));
        return Some(format!("left {} as it is: it changed since setup", settings.display()));
    }
    if !dry_run {
        let put = if existed {
            let tmp = settings.with_extension("json.quis-restore");
            std::fs::write(&tmp, record["text"].as_str().unwrap_or_default())
                .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(record["mode"].as_u64().unwrap_or(0o600) as u32)))
                .and_then(|()| std::fs::rename(&tmp, &settings))
        } else {
            std::fs::remove_file(&settings).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
        };
        if let Err(e) = put {
            return Some(format!("could not put {} back ({})", settings.display(), e.kind()));
        }
        let _ = std::fs::remove_file(&backup_path);
    }
    Some(if existed {
        format!("put {} back byte for byte", settings.display())
    } else {
        format!("removed {}, which setup's install created", settings.display())
    })
}

fn json_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// The plugin's `mod` option in Claude Code's settings (`pluginConfigs`), if set.
fn mod_option(config: &Path) -> Option<String> {
    let v: Value = serde_json::from_slice(&std::fs::read(config.join("settings.json")).ok()?).ok()?;
    v["pluginConfigs"][PLUGIN_ID]["options"]["mod"].as_str().map(str::to_string)
}

/// Write the marketplace into `dir`: a fresh folder beside it, then swapped in.
fn write_marketplace(dir: &Path, version: &str) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let fail = |what: &str, e: std::io::Error| format!("cannot write the plugin's folder ({what}: {})", e.kind());
    let parent = dir.parent().ok_or("the plugin's folder has no parent")?;
    std::fs::create_dir_all(parent).map_err(|e| fail("its parent", e))?;
    let fresh = parent.join(format!(".claude-code-plugin.new-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&fresh);
    for (path, bytes, exec) in FILES {
        let to = fresh.join(path);
        let folder = to.parent().expect("a file in a folder");
        std::fs::DirBuilder::new().recursive(true).mode(0o755).create(folder).map_err(|e| fail("a folder", e))?;
        let bytes = if path.starts_with(".claude-plugin/") { with_version(bytes, version)? } else { bytes.to_vec() };
        std::fs::write(&to, bytes).map_err(|e| fail(path, e))?;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(if *exec { 0o755 } else { 0o644 }))
            .map_err(|e| fail(path, e))?;
    }
    let old = parent.join(format!(".claude-code-plugin.old-{}", std::process::id()));
    if dir.symlink_metadata().is_ok() {
        if !is_ours(dir) {
            let _ = std::fs::remove_dir_all(&fresh);
            return Err(format!("{} exists and is not this setup's plugin folder; move it away", dir.display()));
        }
        std::fs::rename(dir, &old).map_err(|e| fail("the old folder", e))?;
    }
    std::fs::rename(&fresh, dir).map_err(|e| fail("the new folder", e))?;
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

/// A folder this setup wrote: a real folder holding the marketplace manifest named for it.
fn is_ours(dir: &Path) -> bool {
    dir.symlink_metadata().is_ok_and(|m| m.is_dir())
        && std::fs::read(dir.join(".claude-plugin/marketplace.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|m| m["name"] == MARKETPLACE)
}

/// A Claude Code CLI to run `claude plugin …` with.
struct Claude {
    bin: PathBuf,
    /// The settings folder it works on, where it isn't the one this process's environment names:
    /// `Some(None)` for `~/.claude`.
    login: Option<Option<PathBuf>>,
}

/// Take the plugin and its marketplace out of one login, through that Claude Code's own CLI, and leave
/// everything else alone (`quis uninstall`, and a setup that is put back). `login`: its
/// `CLAUDE_CONFIG_DIR`, or `None` for `~/.claude`.
pub(crate) fn take_out(bin: &Path, login: Option<&Path>) -> Result<(), String> {
    let claude = Claude { bin: bin.to_path_buf(), login: Some(login.map(Path::to_path_buf)) };
    let dir = marketplace_dir(&home()?);
    let found = inspect(&claude, &dir)?;
    if !found.ours {
        return Ok(());
    }
    if found.plugin.is_some() {
        claude.act(&["plugin", "uninstall", PLUGIN_ID, "--scope", "user", "--json"])?;
    }
    claude.act(&["plugin", "marketplace", "remove", MARKETPLACE, "--scope", "user", "--json"]).map(drop)
}

impl Claude {
    /// `--claude`, else `claude` on PATH.
    fn find(flag: Option<&Path>) -> Option<Claude> {
        if let Some(p) = flag {
            return Some(Claude { bin: p.to_path_buf(), login: None });
        }
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|d| d.join("claude"))
            .find(|c| {
                use std::os::unix::fs::PermissionsExt;
                c.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
            .map(|bin| Claude { bin, login: None })
    }

    /// Run it with `args`, bounded: (succeeded, stdout, stderr).
    fn run(&self, args: &[&str]) -> Result<(bool, String, String), String> {
        let mut command = Command::new(&self.bin);
        match &self.login {
            Some(Some(dir)) => drop(command.env("CLAUDE_CONFIG_DIR", dir)),
            Some(None) => drop(command.env_remove("CLAUDE_CONFIG_DIR")),
            None => {}
        }
        let mut child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot run {} ({})", self.bin.display(), e.kind()))?;
        let mut out = child.stdout.take().expect("piped");
        let mut err = child.stderr.take().expect("piped");
        let reader = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = out.read_to_string(&mut s);
            s
        });
        let err_reader = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            s
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < CLAUDE_TIMEOUT => std::thread::sleep(Duration::from_millis(50)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("claude {} did not finish within {} s", args.join(" "), CLAUDE_TIMEOUT.as_secs()));
                }
            }
        };
        Ok((status.success(), reader.join().unwrap_or_default(), err_reader.join().unwrap_or_default()))
    }

    /// A command whose `--json` answer is its last line: Ok when it says `"outcome": "ok"`.
    fn act(&self, args: &[&str]) -> Result<Value, String> {
        let (ok, stdout, stderr) = self.run(args)?;
        let answer = stdout
            .lines()
            .rev()
            .find(|l| l.trim_start().starts_with('{'))
            .and_then(|l| serde_json::from_str::<Value>(l).ok())
            .unwrap_or(Value::Null);
        if ok && answer["outcome"] == "ok" {
            return Ok(answer);
        }
        let said = answer["message"].as_str().map(str::to_string).unwrap_or_else(|| first_line(&stderr));
        Err(format!("claude {} failed: {said}", args.join(" ")))
    }

    /// A `list --json` answer: the whole of stdout.
    fn list(&self, args: &[&str]) -> Result<Vec<Value>, String> {
        let (ok, stdout, stderr) = self.run(args)?;
        match serde_json::from_str::<Value>(stdout.trim()) {
            Ok(Value::Array(items)) if ok => Ok(items),
            _ => Err(format!("claude {} did not answer a list ({})", args.join(" "), first_line(&stderr))),
        }
    }

    fn version(&self) -> Option<String> {
        let (ok, stdout, _) = self.run(&["--version"]).ok()?;
        let v = stdout.split_whitespace().next()?.to_string();
        (ok && parse_version(&v).is_some()).then_some(v)
    }
}

fn first_line(s: &str) -> String {
    s.lines().find(|l| !l.trim().is_empty()).unwrap_or("no message").chars().take(300).collect()
}

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut parts = v.split('.').map(|p| p.parse::<u64>().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// What Claude Code has now.
struct Found {
    /// Our marketplace is there (named and placed as setup makes it).
    ours: bool,
    /// Another marketplace of our name: its source.
    other_marketplace: Option<String>,
    /// Our plugin, at user scope: (version, enabled).
    plugin: Option<(String, bool)>,
    /// Other `quis` plugins, by id and scope.
    other_plugins: Vec<String>,
}

fn same_dir(a: &str, b: &Path) -> bool {
    let a = Path::new(a);
    a == b || std::fs::canonicalize(a).ok().zip(std::fs::canonicalize(b).ok()).is_some_and(|(x, y)| x == y)
}

fn inspect(claude: &Claude, dir: &Path) -> Result<Found, String> {
    let markets = claude.list(&["plugin", "marketplace", "list", "--json"])?;
    let mut found = Found { ours: false, other_marketplace: None, plugin: None, other_plugins: Vec::new() };
    for m in &markets {
        if m["name"] != MARKETPLACE {
            continue;
        }
        let path = m["path"].as_str().or(m["installLocation"].as_str());
        if m["source"] == "directory" && path.is_some_and(|p| same_dir(p, dir)) {
            found.ours = true;
        } else {
            let source = m["source"].as_str().unwrap_or("?");
            found.other_marketplace = Some(match m["repo"].as_str().or(m["url"].as_str()).or(path) {
                Some(where_) => format!("{source} {where_}"),
                None => source.to_string(),
            });
        }
    }
    for p in claude.list(&["plugin", "list", "--json"])? {
        let id = p["id"].as_str().unwrap_or_default();
        let scope = p["scope"].as_str().unwrap_or("?");
        if id == PLUGIN_ID && scope == "user" {
            found.plugin = Some((p["version"].as_str().unwrap_or("?").to_string(), p["enabled"] == true));
        } else if id.split('@').next() == Some("quis") {
            found.other_plugins.push(format!("{id} ({scope} scope)"));
        }
    }
    Ok(found)
}

fn home() -> Result<PathBuf, String> {
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from).ok_or_else(|| "HOME is not set".into())
}

fn show(home: &Path, path: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

fn refuse(why: &str) -> i32 {
    eprintln!("{SETUP}: refusing: {why}");
    eprintln!("Nothing was changed.");
    super::super::EXIT_CONFIG
}

pub fn exec(args: PluginArgs) -> i32 {
    if let Err(code) = super::agreed(SETUP, !args.dry_run && !args.status, args.yes, args.undo) {
        return code;
    }
    let home = match home() {
        Ok(h) => h,
        Err(why) => return refuse(&why),
    };
    let dir = marketplace_dir(&home);
    let claude = Claude::find(args.claude.as_deref());
    if args.status {
        return status(claude.as_ref(), &home, &dir);
    }
    let Some(claude) = claude else {
        return refuse("Claude Code's `claude` is not on your PATH; pass --claude PATH");
    };
    if args.undo {
        return undo(&claude, &home, &dir, args.dry_run);
    }
    apply(&claude, &home, &dir, &args)
}

fn apply(claude: &Claude, home: &Path, dir: &Path, args: &PluginArgs) -> i32 {
    let found = match inspect(claude, dir) {
        Ok(f) => f,
        Err(why) => return refuse(&why),
    };
    if let Some(other) = &found.other_marketplace {
        return refuse(&format!(
            "Claude Code already has a marketplace named {MARKETPLACE} ({other}). Keep using it, or remove it first: \
             claude plugin marketplace remove {MARKETPLACE}"
        ));
    }
    if !found.other_plugins.is_empty() {
        return refuse(&format!(
            "another quis plugin is installed: {}. Two would check every prompt twice; uninstall it first",
            found.other_plugins.join(", ")
        ));
    }
    let version = local_version();
    let shown = show(home, dir);
    let mut steps = vec![format!(
        "Write the quis plugin {} that this quis carries (version {version}) to {shown}, a one-plugin marketplace named \
         {MARKETPLACE}.",
        plugin_version()
    )];
    steps.push(if found.ours {
        format!("Refresh that marketplace: claude plugin marketplace update {MARKETPLACE}")
    } else {
        format!("Add it to Claude Code at user scope: claude plugin marketplace add {shown} --scope user")
    });
    steps.push(match &found.plugin {
        None => format!("Install the plugin at user scope: claude plugin install {PLUGIN_ID} --scope user"),
        Some((v, _)) if *v != version => format!("Update the plugin from {v}: claude plugin update {PLUGIN_ID} --scope user"),
        Some((_, false)) => format!("Enable the plugin: claude plugin enable {PLUGIN_ID} --scope user"),
        Some(_) => "The plugin is installed, enabled and current: nothing to change there.".into(),
    });
    println!("{SETUP} will:");
    for (i, s) in steps.iter().enumerate() {
        println!("  {}. {s}", i + 1);
    }
    println!(
        "Every Claude Code that reads your user settings then loads it: the terminal's claude, the desktop app's Code tab \
         (its own Claude Code) and Claude Code that programs start through the Agent SDK. It is off inside pi with \
         quis's extension, in the folders where you turned quis off (claude_code.exclude_dirs) and in sessions started \
         while quis is paused. Restart Claude Code, and start new Code tab sessions, afterwards."
    );
    println!("Undo with: {SETUP} --undo");
    if args.dry_run {
        println!("(dry run: nothing was changed)");
        return super::super::EXIT_ALLOW;
    }
    if !args.yes {
        if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
            println!("Nothing was changed. Run it in a terminal to be asked, or with --yes.");
            return super::super::EXIT_ALLOW;
        }
        if !ask("Go ahead?") {
            println!("Nothing was changed.");
            return super::super::EXIT_ALLOW;
        }
    }
    let done = (|| -> Result<(), String> {
        keep_settings(home, &claude_config_dir(home))?;
        write_marketplace(dir, &version)?;
        println!("  wrote {shown} (version {version})");
        let dir_arg = dir.to_string_lossy();
        if found.ours {
            claude.act(&["plugin", "marketplace", "update", MARKETPLACE, "--json"])?;
            println!("  refreshed the marketplace {MARKETPLACE}");
        } else {
            claude.act(&["plugin", "marketplace", "add", &dir_arg, "--scope", "user", "--json"])?;
            println!("  added the marketplace {MARKETPLACE} at user scope");
        }
        match &found.plugin {
            None => {
                claude.act(&["plugin", "install", PLUGIN_ID, "--scope", "user", "--json"])?;
                println!("  installed {PLUGIN_ID} at user scope");
            }
            Some((v, _)) if *v != version => {
                claude.act(&["plugin", "update", PLUGIN_ID, "--scope", "user", "--json"])?;
                println!("  updated {PLUGIN_ID} from {v}");
            }
            _ => {}
        }
        let now = inspect(claude, dir)?;
        match now.plugin {
            Some((v, false)) if v == version => {
                claude.act(&["plugin", "enable", PLUGIN_ID, "--scope", "user", "--json"])?;
                println!("  enabled {PLUGIN_ID}");
            }
            Some((v, true)) if v == version => {}
            Some((v, _)) => return Err(format!("Claude Code lists {PLUGIN_ID} at {v}, not {version}")),
            None => return Err(format!("Claude Code does not list {PLUGIN_ID} at user scope")),
        }
        match inspect(claude, dir)?.plugin {
            Some((v, true)) if v == version => Ok(()),
            _ => Err(format!("Claude Code does not list {PLUGIN_ID} as enabled at {version}")),
        }
    })();
    match done {
        Ok(()) => {
            println!("Done: {PLUGIN_ID} {version} is installed at user scope and enabled. Restart Claude Code.");
            super::super::EXIT_ALLOW
        }
        Err(why) => {
            eprintln!("{SETUP}: {why}");
            eprintln!("See what is set up with: {SETUP} --status");
            super::super::EXIT_CONFIG
        }
    }
}

/// Delete the fingerprints judgment memory keeps for this integration (decided 2026-11-16): the plugin's hook and sidecar keep theirs as `claude-code`, as `quis setup
/// claude-code` does, so its `--undo` deletes the same; never another integration's, nor the key.
/// Says what it did (or, in a dry run, would do); `false` when something is left.
fn forget_fingerprints(dry_run: bool) -> bool {
    crate::memory::forget_integration(&crate::config::Overrides::default(), crate::memory::CLAUDE_CODE, dry_run, true).ok
}

/// The logins, `except` left out, whose Claude Code loads the plugin from `dir`: `~/.claude` and the folders
/// beside it.
pub(crate) fn used_by(home: &Path, dir: &Path, except: &Path) -> Vec<PathBuf> {
    let uses = |login: &Path| {
        let known = std::fs::read(login.join("plugins/known_marketplaces.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        known.is_some_and(|k| k[MARKETPLACE]["source"]["path"].as_str().is_some_and(|p| same_dir(p, dir)))
    };
    let beside = std::fs::read_dir(home).into_iter().flatten().flatten().filter(|e| e.file_name().to_str().is_some_and(|n| n == ".claude" || n.starts_with(".claude-")));
    let mut all: Vec<PathBuf> = beside.map(|e| e.path()).filter(|l| !same_dir(&l.to_string_lossy(), except) && uses(l)).collect();
    all.sort();
    all
}

fn undo(claude: &Claude, home: &Path, dir: &Path, dry_run: bool) -> i32 {
    let found = match inspect(claude, dir) {
        Ok(f) => f,
        Err(why) => return refuse(&why),
    };
    let shown = show(home, dir);
    let mut said = Vec::new();
    let result = (|| -> Result<(), String> {
        match (&found.plugin, found.ours) {
            (Some(_), true) => {
                if !dry_run {
                    claude.act(&["plugin", "uninstall", PLUGIN_ID, "--scope", "user", "--json"])?;
                }
                said.push(format!("uninstalled {PLUGIN_ID} (user scope)"));
            }
            (Some(_), false) => said.push(format!(
                "left {PLUGIN_ID} installed: it comes from another marketplace named {MARKETPLACE}, not this setup's"
            )),
            (None, _) => said.push(format!("{PLUGIN_ID} was not installed at user scope")),
        }
        if found.ours {
            if !dry_run {
                claude.act(&["plugin", "marketplace", "remove", MARKETPLACE, "--scope", "user", "--json"])?;
            }
            said.push(format!("removed the marketplace {MARKETPLACE}"));
        }
        // Every login's Claude Code loads the plugin from this one folder: it goes with the last of them.
        let others = used_by(home, dir, &claude_config_dir(home));
        if is_ours(dir) && !others.is_empty() {
            let logins: Vec<String> = others.iter().map(|o| show(home, o)).collect();
            said.push(format!("left {shown}: Claude Code in {} uses it too", logins.join(", ")));
        } else if is_ours(dir) {
            let data = dir.parent().unwrap_or(dir);
            let gone = dry_run || guided::remove_plugin_folder(data)?;
            // Its parent, when setup's folder was all it held.
            let _ = (!dry_run).then(|| std::fs::remove_dir(data));
            said.push(if gone { format!("deleted {shown}") } else { format!("deleted quis's files; {shown} holds something that isn't quis's, so it stays") });
        }
        let config = claude_config_dir(home);
        if found.ours {
            // The copy Claude Code keeps of an installed plugin outlives its uninstall.
            let cache = config.join("plugins/cache").join(MARKETPLACE);
            if cache.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                let gone = dry_run || guided::remove_plugin_copies(&config)?;
                let but = if gone { "" } else { ", but for what isn't quis's there" };
                said.push(format!("deleted Claude Code's copy of the plugin, {}{but}", show(home, &cache)));
            }
        }
        if let Some(what) = restore_settings(home, &config, dry_run) {
            said.push(what);
        }
        Ok(())
    })();
    let head = if dry_run { format!("{SETUP} --undo would have:") } else { format!("{SETUP} --undo:") };
    println!("{head}");
    for s in &said {
        println!("  {s}");
    }
    // The integration's judgment memory goes with it (fingerprints only), whatever else was left.
    println!(
        "  What quis remembers for Claude Code is shared with quis setup claude-code, so it {} too; running sessions keep \
         what they have until they restart, and the only cost is that texts are checked again.",
        if dry_run { "would go" } else { "goes" }
    );
    let forgot = forget_fingerprints(dry_run);
    match result {
        Ok(()) if !forgot => super::super::EXIT_INTERNAL,
        Ok(()) => {
            if !dry_run {
                println!("Restart Claude Code: a running session keeps the plugin until then.");
            }
            super::super::EXIT_ALLOW
        }
        Err(why) => {
            eprintln!("{SETUP} --undo: {why}");
            super::super::EXIT_CONFIG
        }
    }
}

/// The desktop app's Claude Code versions (macOS: what it keeps under its support folder), by
/// folder name; never run.
fn desktop_versions(home: &Path) -> Vec<String> {
    let dir = home.join("Library/Application Support/Claude/claude-code");
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| parse_version(n).is_some()).collect())
        .unwrap_or_default();
    v.sort_by_key(|n| parse_version(n));
    v
}

const HOOKS_ONLY_MOD_OFF: &str = "a prompt with a secret is blocked, not masked (the plugin's option mod is off)";

fn runs(version: &str) -> &'static str {
    match parse_version(version) {
        Some(v) if v >= MODS_SINCE => "the whole plugin",
        Some(_) => "a prompt with a secret is blocked, not masked (that needs Claude Code 2.1.287 or later)",
        None => "the whole plugin from Claude Code 2.1.287 on",
    }
}

fn status(claude: Option<&Claude>, home: &Path, dir: &Path) -> i32 {
    let version = local_version();
    println!("{SETUP}: status");
    println!("  quis {} carries the quis plugin {} (version {version})", env!("CARGO_PKG_VERSION"), plugin_version());
    let shown = show(home, dir);
    let config = claude_config_dir(home);
    println!(
        "  Claude Code's settings: {} ({}). A Claude Code run with another CLAUDE_CONFIG_DIR does not load this install: run setup again with that CLAUDE_CONFIG_DIR",
        show(home, &config),
        if std::env::var_os("CLAUDE_CONFIG_DIR").is_some_and(|c| !c.is_empty()) { "CLAUDE_CONFIG_DIR" } else { "CLAUDE_CONFIG_DIR unset" }
    );
    let mod_off = mod_option(&config).is_some_and(|m| m.eq_ignore_ascii_case("off"));
    if mod_off {
        println!("  the plugin's option mod is off: a prompt with a secret is blocked, not masked");
    }
    match claude {
        None => println!("  claude: not found on PATH (pass --claude PATH)"),
        Some(c) => match inspect(c, dir) {
            Err(why) => println!("  claude: {why}"),
            Ok(found) => {
                match (&found.other_marketplace, found.ours) {
                    (_, true) => println!("  marketplace: {MARKETPLACE}, {shown} (this setup's)"),
                    (Some(other), false) => println!("  marketplace: {MARKETPLACE} is another one ({other})"),
                    (None, false) => println!("  marketplace: not added (run: {SETUP})"),
                }
                match &found.plugin {
                    Some((v, enabled)) => println!(
                        "  plugin: {PLUGIN_ID} {v}, user scope, {}{}",
                        if *enabled { "enabled" } else { "DISABLED" },
                        if *v == version { "" } else { "; not the one this quis carries (run setup again)" }
                    ),
                    None => println!("  plugin: not installed at user scope (run: {SETUP})"),
                }
                for other in &found.other_plugins {
                    println!("  another quis plugin: {other}");
                }
            }
        },
    }
    println!("  where it is off (decided when each session starts; any error in that check protects):");
    println!(
        "    inside pi with quis's extension: when {}={}:<pid> names the process that started this Claude Code, for a call \
         that the extension checked, and the entrypoint is the Agent SDK's (sdk-ts, sdk-py)",
        stand_aside::MARKER_VAR,
        stand_aside::MARKER_AAM_PI
    );
    match crate::config::Config::load(&crate::config::Overrides::default()) {
        Ok(c) if c.claude_code_exclude_dirs.is_empty() => println!("    excluded folders: none (claude_code.exclude_dirs)"),
        Ok(c) => {
            println!("    excluded folders (claude_code.exclude_dirs), and everything inside them:");
            for d in &c.claude_code_exclude_dirs {
                println!("      {}", d.display());
            }
        }
        Err(e) => println!("    excluded folders: the quis configuration is invalid ({}), so every session is protected", e.0.join("; ")),
    }
    match stand_aside::paused(&stand_aside::pause_marker(home)) {
        Ok(true) => println!("    paused: yes (~/.config/quis/paused): it is off in new sessions; running ones stay protected"),
        Ok(false) => println!("    paused: no"),
        Err(why) => println!("    paused: {why}, so new sessions are protected"),
    }
    println!("  loaded by every Claude Code that reads your user settings:");
    match claude {
        Some(c) => match c.version() {
            Some(v) => println!("    the terminal's claude {v} ({}): {}", c.bin.display(), if mod_off { HOOKS_ONLY_MOD_OFF } else { runs(&v) }),
            None => println!("    the terminal's claude ({}): its version is unknown", c.bin.display()),
        },
        None => println!("    the terminal's claude: not found on PATH"),
    }
    if cfg!(target_os = "macos") {
        match desktop_versions(home).last() {
            Some(v) => println!(
                "    the desktop app's Code tab, Claude Code {v} (its own copy): {}",
                if mod_off { HOOKS_ONLY_MOD_OFF } else { runs(v) }
            ),
            None => println!("    the desktop app's Code tab: no Claude Code of its own found"),
        }
    }
    println!("    Claude Code that programs start through the Agent SDK (pi's Claude connection among them)");
    super::super::EXIT_ALLOW
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every file of the plugin but its tests is compiled in, so the installed plugin is whole.
    #[test]
    fn every_plugin_file_is_carried() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../integrations/claude-code");
        let mut on_disk = Vec::new();
        fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                // Its tests stay out; Claude Code writes tsconfig.json and .claude-plugin/types into a plugin
                // folder it loads in place (git-ignored here).
                let skipped = ["test-node", "tests", "test-install", "test-claude", "node_modules", "tsconfig.json", ".claude-plugin/types"];
                if skipped.contains(&rel.as_str()) || rel.ends_with(".DS_Store") || rel.contains("__pycache__") {
                    continue;
                }
                if p.is_dir() {
                    walk(root, &p, out);
                } else {
                    out.push(rel);
                }
            }
        }
        walk(&root, &root, &mut on_disk);
        on_disk.sort();
        let mut carried: Vec<String> = FILES.iter().map(|(p, _, _)| p.to_string()).collect();
        carried.sort();
        assert_eq!(carried, on_disk);
        for (path, _, exec) in FILES {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.join(path)).unwrap().permissions().mode();
            assert_eq!(*exec, mode & 0o100 != 0, "{path}");
        }
    }

    #[test]
    fn the_local_version_carries_the_digest() {
        let v = local_version();
        assert!(v.starts_with(&format!("{}-local.", plugin_version())), "{v}");
        assert_eq!(v.len(), plugin_version().len() + "-local.".len() + 12);
        let m = with_version(br#"{"name":"archangel-michael","plugins":[{"name":"quis","version":"0.3.0"}]}"#, "9").unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&m).unwrap()["plugins"][0]["version"], "9");
        let m = with_version(br#"{"name":"quis","version":"0.3.0"}"#, "9").unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&m).unwrap()["version"], "9");
    }

    #[test]
    fn versions_and_what_runs() {
        assert_eq!(parse_version("2.1.325"), Some((2, 1, 325)));
        assert_eq!(parse_version("2.1"), None);
        assert_eq!(parse_version("2.1.3.4"), None);
        assert_eq!(runs("2.1.287"), "the whole plugin");
        assert!(runs("2.1.12").starts_with("a prompt with a secret is blocked, not masked"));
    }
}
