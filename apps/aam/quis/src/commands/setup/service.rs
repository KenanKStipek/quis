//! The user service that keeps `quis proxy` running: a launchd agent on macOS,
//! a systemd user unit on Linux. Rendered as text here; loaded and unloaded
//! through the user's own `launchctl` / `systemctl`, never as root.
//!
//! The token never appears in the service: the proxy reads it from its file
//! (`--token-file`). The only environment the service sets is the daemon's
//! upstream (`ANTHROPIC_BASE_URL`, when the user had a gateway) and the CA
//! bundles a TLS-inspecting network needs.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const LABEL: &str = "app.archangelmichael.quis-proxy";
pub const UNIT_NAME: &str = "quis-proxy.service";

/// Which client's proxy a service is: each setup target has its own service, port, token file
/// and log, so undoing one leaves the other running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    /// The launchd label.
    pub label: &'static str,
    /// The systemd unit's file name.
    pub unit: &'static str,
    /// The log's file name, in `~/Library/Logs/quis/` (launchd).
    pub log: &'static str,
    /// The client it routes, as the files name it.
    pub client: &'static str,
    /// The command that writes and removes it.
    pub setup: &'static str,
}

/// `quis setup claude-code`'s service.
pub const CLAUDE_CODE: Unit = Unit {
    label: LABEL,
    unit: UNIT_NAME,
    log: "proxy.log",
    client: "Claude Code",
    setup: "quis setup claude-code",
};

/// `quis setup codex`'s service.
pub const CODEX: Unit = Unit {
    label: "app.archangelmichael.quis-proxy-codex",
    unit: "quis-proxy-codex.service",
    log: "proxy-codex.log",
    client: "Codex",
    setup: "quis setup codex",
};

/// The daemon keeps one session per Claude Code session and forgets one (maps,
/// judgments, taint) after this much idle time. It is also
/// `quis proxy`'s own default, written out so the service says what it runs;
/// the proxy re-judges the whole history on every request, so a reset costs
/// no correctness.
pub const SESSION_TTL: &str = "8h";

/// How long a service that was told to stop may take to end. An older quis waits for its answers as long as they
/// run, until launchd ends it by force. When that is the system decides; 20 s was long the usual.
const ENDS_WITHIN: Duration = Duration::from_secs(25);

/// How long one `launchctl` / `systemctl` call may take.
const MANAGER_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Launchd,
    Systemd,
}

impl Kind {
    pub fn native() -> Self {
        if cfg!(target_os = "macos") {
            Kind::Launchd
        } else {
            Kind::Systemd
        }
    }

    /// The name of the program that manages services there.
    fn manager(self) -> &'static str {
        match self {
            Kind::Launchd => "launchctl",
            Kind::Systemd => "systemctl",
        }
    }

    /// Where the service file goes.
    pub fn path(self, home: &Path, xdg_config: Option<&Path>) -> PathBuf {
        self.path_for(&CLAUDE_CODE, home, xdg_config)
    }

    /// Where `unit`'s service file goes.
    pub fn path_for(self, unit: &Unit, home: &Path, xdg_config: Option<&Path>) -> PathBuf {
        match self {
            Kind::Launchd => home.join("Library/LaunchAgents").join(format!("{}.plist", unit.label)),
            Kind::Systemd => xdg_config
                .map(Path::to_path_buf)
                .unwrap_or_else(|| home.join(".config"))
                .join("systemd/user")
                .join(unit.unit),
        }
    }

    /// Where the proxy's log goes (launchd only: systemd keeps it in the journal).
    pub fn log_path(self, home: &Path) -> Option<PathBuf> {
        self.log_path_for(&CLAUDE_CODE, home)
    }

    /// Where `unit`'s proxy log goes.
    pub fn log_path_for(self, unit: &Unit, home: &Path) -> Option<PathBuf> {
        match self {
            Kind::Launchd => Some(home.join("Library/Logs/quis").join(unit.log)),
            Kind::Systemd => None,
        }
    }
}

/// What the service runs.
pub struct Spec {
    /// Whose service it is.
    pub unit: &'static Unit,
    pub quis: PathBuf,
    pub port: u16,
    pub token_file: PathBuf,
    pub log: Option<PathBuf>,
    /// Environment for the daemon: its upstream, CA bundles and network proxy
    /// (whose URL may carry the proxy's own credentials, as in Claude Code's
    /// settings; the file is mode 600).
    pub env: Vec<(String, String)>,
    /// More `quis proxy` arguments (`--codex-apps-off`).
    pub extra: Vec<String>,
}

impl Spec {
    fn args(&self) -> Vec<String> {
        vec![
            self.quis.display().to_string(),
            "proxy".into(),
            "--port".into(),
            self.port.to_string(),
            "--token-file".into(),
            self.token_file.display().to_string(),
            "--session-ttl".into(),
            SESSION_TTL.into(),
        ]
        .into_iter()
        .chain(self.extra.iter().cloned())
        .collect()
    }
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn render(kind: Kind, spec: &Spec) -> String {
    match kind {
        Kind::Launchd => render_plist(spec),
        Kind::Systemd => render_unit(spec),
    }
}

fn render_plist(spec: &Spec) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <!-- quis: its proxy for ",
    );
    let u = spec.unit;
    out.push_str(&format!(
        "{}, written by `{}`.\n     Remove it by running {} with its undo option. https://archangelmichael.app -->\n\
         <plist version=\"1.0\">\n<dict>\n",
        u.client, u.setup, u.setup
    ));
    out.push_str(&format!("  <key>Label</key>\n  <string>{}</string>\n", u.label));
    out.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for arg in spec.args() {
        out.push_str(&format!("    <string>{}</string>\n", xml(&arg)));
    }
    out.push_str("  </array>\n");
    if !spec.env.is_empty() {
        out.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
        for (k, v) in &spec.env {
            out.push_str(&format!("    <key>{}</key>\n    <string>{}</string>\n", xml(k), xml(v)));
        }
        out.push_str("  </dict>\n");
    }
    out.push_str("  <key>RunAtLoad</key>\n  <true/>\n  <key>KeepAlive</key>\n  <true/>\n");
    out.push_str("  <key>ProcessType</key>\n  <string>Background</string>\n");
    out.push_str("  <key>Umask</key>\n  <integer>63</integer>\n");
    if let Some(log) = &spec.log {
        let log = xml(&log.display().to_string());
        out.push_str(&format!("  <key>StandardOutPath</key>\n  <string>{log}</string>\n"));
        out.push_str(&format!("  <key>StandardErrorPath</key>\n  <string>{log}</string>\n"));
    }
    out.push_str("</dict>\n</plist>\n");
    out
}

/// One systemd word: quoted, with `\`, `"`, `%` and `$` escaped.
fn systemd_word(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('$', "$$");
    format!("\"{escaped}\"")
}

/// One word of a command line: as it is, or quoted where that is needed.
fn systemd_arg(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "/-_.:+".contains(c)) {
        s.to_string()
    } else {
        systemd_word(s)
    }
}

fn render_unit(spec: &Spec) -> String {
    let exec: Vec<String> = spec
        .args()
        .iter()
        .map(|a| systemd_arg(a))
        .collect();
    let u = spec.unit;
    let mut out = format!(
        "# quis: its proxy for {client}, written by `{setup}`.\n\
         # Remove it with `{setup} --undo`. https://archangelmichael.app\n\
         [Unit]\n\
         Description=quis, for {client} (Archangel Michael)\n\
         Documentation=https://archangelmichael.app\n\n\
         [Service]\n",
        client = u.client,
        setup = u.setup
    );
    out.push_str(&format!("ExecStart={}\n", exec.join(" ")));
    for (k, v) in &spec.env {
        out.push_str(&format!("Environment={}\n", systemd_word(&format!("{k}={v}"))));
    }
    out.push_str("Restart=on-failure\nRestartSec=2\nUMask=0077\n\n[Install]\nWantedBy=default.target\n");
    out
}

/// The value an existing service file sets for `var`: `None` when there is
/// no readable service file, `Some(None)` when it sets nothing for `var`.
pub fn recorded_env(kind: Kind, path: &Path, var: &str) -> Option<Option<String>> {
    let body = std::fs::read_to_string(path).ok()?;
    Some(match kind {
        Kind::Launchd => {
            let key = format!("<key>{}</key>", xml(var));
            body.find(&key).and_then(|at| {
                let rest = &body[at + key.len()..];
                let start = rest.find("<string>")? + "<string>".len();
                let end = rest.find("</string>")?;
                (start <= end).then(|| unxml(&rest[start..end]))
            })
        }
        Kind::Systemd => {
            let prefix = format!("Environment=\"{var}=");
            body.lines()
                .find(|l| l.starts_with(&prefix) && l.ends_with('"'))
                .map(|l| unsystemd(&l[prefix.len()..l.len() - 1]))
        }
    })
}

/// Have an existing service file start `quis`, if it starts another program, and nothing else changed.
pub fn set_program(kind: Kind, path: &Path, quis: &Path) -> Result<(), String> {
    let body = std::fs::read_to_string(path).map_err(|e| format!("cannot read {} ({})", path.display(), e.kind()))?;
    let strange = || format!("{} is not a service file quis wrote", path.display());
    let quis = quis.display().to_string();
    // Where the program's name stands, and how it is written there.
    let (from, to, name) = match kind {
        Kind::Launchd => {
            let array = body.find("<key>ProgramArguments</key>").ok_or_else(strange)?;
            let from = array + body[array..].find("<string>").ok_or_else(strange)? + "<string>".len();
            (from, from + body[from..].find("</string>").ok_or_else(strange)?, xml(&quis))
        }
        Kind::Systemd => {
            let from = body.find("\nExecStart=").ok_or_else(strange)? + "\nExecStart=".len();
            let end = body[from..].find(" proxy --port ").ok_or_else(strange)?;
            (from, from + end, systemd_arg(&quis))
        }
    };
    if body[from..to] == name {
        return Ok(());
    }
    super::settings::write_atomic(path, format!("{}{name}{}", &body[..from], &body[to..]).as_bytes(), 0o600)
}

fn unxml(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&gt;", ">").replace("&lt;", "<").replace("&amp;", "&")
}

/// Undo [`systemd_word`]'s escapes (inside the quotes).
fn unsystemd(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some(&n)) | ('%', Some(&n @ '%')) | ('$', Some(&n @ '$')) => {
                out.push(n);
                chars.next();
            }
            _ => out.push(c),
        }
    }
    out
}

/// The service manager's program. In a test build it is the stand-in in the folder that
/// `QUIS_TEST_SERVICE_MANAGERS` names, and never a real one: quis's service has the same name in every home folder,
/// so a test that reached the real manager would take the person's own out (2026-12-23).
#[cfg(debug_assertions)]
fn program(kind: Kind) -> Result<PathBuf, String> {
    let dir = std::env::var_os("QUIS_TEST_SERVICE_MANAGERS").map(PathBuf::from).filter(|d| d.is_absolute());
    let stand_in = dir.map(|d| d.join(kind.manager())).filter(|p| p.is_file());
    let real = |p: &Path| p.canonicalize().is_ok_and(|p| REAL.iter().any(|dir| p.starts_with(dir)));
    stand_in.filter(|p| !real(p)).ok_or_else(|| format!("a test build of quis asks no real service manager: name a stand-in for {} in QUIS_TEST_SERVICE_MANAGERS", kind.manager()))
}

/// Where a system keeps its own.
#[cfg(debug_assertions)]
const REAL: [&str; 5] = ["/bin", "/sbin", "/usr", "/run", "/nix"];

#[cfg(not(debug_assertions))]
fn program(kind: Kind) -> Result<PathBuf, String> {
    let own = the_systems_own(kind).iter().map(PathBuf::from).find(|p| p.is_file());
    own.ok_or_else(|| format!("there is no {} on this computer", kind.manager()))
}

/// Where the system keeps it. Never by a PATH: a person's shell may find another program of that name first.
#[cfg(any(test, not(debug_assertions)))]
fn the_systems_own(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Launchd => &["/bin/launchctl"],
        Kind::Systemd => &["/usr/bin/systemctl", "/bin/systemctl", "/run/current-system/sw/bin/systemctl"],
    }
}

/// How a command of the service manager ended.
struct Answer {
    status: std::process::ExitStatus,
    out: String,
    err: String,
}

/// Run a service-manager command with a timeout. `Err` names the command: it couldn't be run, or didn't end.
fn ask(kind: Kind, args: &[&str]) -> Result<Answer, String> {
    use std::io::Read;
    let name = kind.manager();
    let mut child =
        Command::new(program(kind)?).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("cannot run {name}: {}", e.kind()))?;
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = pipe.map(|p| p.take(1 << 20).read_to_end(&mut text));
            String::from_utf8_lossy(&text).into_owned()
        })
    };
    let out = read(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let err = read(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Answer { status, out: out.join().unwrap_or_default(), err: err.join().unwrap_or_default() }),
            Ok(None) if started.elapsed() > MANAGER_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("`{name} {}` did not finish in {} s", args.join(" "), MANAGER_TIMEOUT.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("`{name} {}`: {}", args.join(" "), e.kind())),
        }
    }
}

/// The same where it has to succeed; `Err` names the command and its first line of errors, which holds nothing
/// secret.
fn manager(kind: Kind, args: &[&str]) -> Result<(), String> {
    let answer = ask(kind, args)?;
    if answer.status.success() {
        return Ok(());
    }
    let first = answer.err.lines().next().unwrap_or("").trim();
    Err(format!("`{} {}` failed ({}){}", kind.manager(), args.join(" "), answer.status, if first.is_empty() { String::new() } else { format!(": {first}") }))
}

fn gui_domain() -> String {
    // SAFETY: getuid has no preconditions.
    format!("gui/{}", unsafe { libc::getuid() })
}

/// Load (or reload) the service.
pub fn load(kind: Kind, path: &Path) -> Result<(), String> {
    load_unit(&CLAUDE_CODE, kind, path)
}

/// Whose the job of this name is that the service manager has now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whose {
    /// There is none.
    Nobodys,
    /// It was loaded from this home's own file. `running`: as far as the manager says.
    Ours { running: bool },
    /// It came from another file, or from none that is told: in words.
    Others(String),
}

/// Whether both name one file, links resolved. Of one that is gone, its folder tells.
fn same_file(a: &Path, b: &Path) -> bool {
    let real = |p: &Path| p.canonicalize().ok().or_else(|| Some(p.parent()?.canonicalize().ok()?.join(p.file_name()?)));
    a == b || real(a).is_some_and(|a| Some(a) == real(b))
}

/// Ask whose `unit`'s job is, where this home's is loaded from `file`. The name is the same in every home folder,
/// and one user has one service manager: the job may be another home's.
pub fn whose(unit: &Unit, kind: Kind, file: &Path) -> Result<Whose, String> {
    let (path, running) = match kind {
        Kind::Launchd => {
            let job = format!("{}/{}", gui_domain(), unit.label);
            let answer = ask(kind, &["print", &job])?;
            if !answer.status.success() {
                let none = answer.status.code() == Some(113) || answer.err.contains("Could not find service");
                return if none { Ok(Whose::Nobodys) } else { Err(format!("`launchctl print {job}` failed ({})", answer.status)) };
            }
            (answer.out.lines().find_map(|l| l.trim().strip_prefix("path = ")).map(str::to_string), true)
        }
        Kind::Systemd => {
            let answer = ask(kind, &["--user", "show", "--property=FragmentPath", "--property=ActiveState", unit.unit])?;
            let said = |key: &str| answer.out.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
            if !answer.status.success() {
                return Err(format!("`systemctl --user show {}` failed ({})", unit.unit, answer.status));
            }
            let Some(path) = said("FragmentPath") else { return Ok(Whose::Nobodys) };
            (Some(path), said("ActiveState").as_deref() == Some("active"))
        }
    };
    Ok(match path {
        Some(p) if same_file(Path::new(&p), file) => Whose::Ours { running },
        Some(p) => Whose::Others(format!("it was started from {p}")),
        None => Whose::Others("it doesn't say from which file".into()),
    })
}

/// Why quis leaves a job alone that isn't this home's.
fn not_ours(unit: &Unit, kind: Kind, what: &str) -> String {
    let name = if kind == Kind::Launchd { unit.label } else { unit.unit };
    format!("the service {name} that is loaded belongs to another home folder ({what}), so quis leaves it alone")
}

/// Whether `unit`'s service may be loaded from `file`: `Err` where another home's is there.
pub fn may_load(unit: &Unit, kind: Kind, file: &Path) -> Result<(), String> {
    match whose(unit, kind, file)? {
        Whose::Others(what) => Err(not_ours(unit, kind, &what)),
        _ => Ok(()),
    }
}

/// Take `unit`'s job, which is this home's, out of launchd, and wait until it is gone: `bootout` answers while the
/// program still ends, and no other of that name starts before that.
fn bootout(unit: &Unit, path: &Path) -> Result<(), String> {
    let job = format!("{}/{}", gui_domain(), unit.label);
    let said = manager(Kind::Launchd, &["bootout", &job]);
    let told = Instant::now();
    while matches!(whose(unit, Kind::Launchd, path)?, Whose::Ours { .. }) {
        if told.elapsed() > ENDS_WITHIN {
            let why = said.err().map(|why| format!(": {why}")).unwrap_or_default();
            return Err(format!("the service {} was told to stop and still hasn't ended after {} seconds{why}", unit.label, ENDS_WITHIN.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Load (or reload) `unit`'s service. One of another home is never stopped or replaced.
pub fn load_unit(unit: &Unit, kind: Kind, path: &Path) -> Result<(), String> {
    if kind == Kind::Systemd {
        may_load(unit, kind, path)?;
        manager(kind, &["--user", "daemon-reload"])?;
    }
    match whose(unit, kind, path)? {
        Whose::Others(what) => return Err(not_ours(unit, kind, &what)),
        // An earlier version of it: replacing it is the point.
        Whose::Ours { .. } if kind == Kind::Launchd => bootout(unit, path)?,
        _ => {}
    }
    match kind {
        Kind::Launchd => manager(kind, &["bootstrap", &gui_domain(), &path.display().to_string()]),
        Kind::Systemd => {
            manager(kind, &["--user", "enable", unit.unit])?;
            manager(kind, &["--user", "restart", unit.unit])
        }
    }
}

/// Stop and unregister the service that was loaded from `path` (which the caller removes).
pub fn unload(kind: Kind, path: &Path) -> Result<(), String> {
    unload_unit(&CLAUDE_CODE, kind, path)
}

/// Stop and unregister `unit`'s service, where it is this home's. `Err`: it is another's and was left alone, or it
/// couldn't be stopped.
pub fn unload_unit(unit: &Unit, kind: Kind, path: &Path) -> Result<(), String> {
    match whose(unit, kind, path)? {
        Whose::Nobodys => Ok(()),
        Whose::Others(what) => Err(not_ours(unit, kind, &what)),
        Whose::Ours { .. } => match kind {
            Kind::Launchd => bootout(unit, path),
            Kind::Systemd => manager(kind, &["--user", "disable", "--now", unit.unit]),
        },
    }
}

/// After the unit file is gone, systemd forgets it.
pub fn forget(kind: Kind) {
    if kind == Kind::Systemd {
        let _ = manager(kind, &["--user", "daemon-reload"]);
    }
}

/// Whether the service manager has the service that `path` describes loaded (read-only query).
pub fn loaded(kind: Kind, path: &Path) -> bool {
    loaded_unit(&CLAUDE_CODE, kind, path)
}

/// Whether `unit`'s service of this home runs: another home's of that name doesn't count.
pub fn loaded_unit(unit: &Unit, kind: Kind, path: &Path) -> bool {
    matches!(whose(unit, kind, path), Ok(Whose::Ours { running: true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// By its own path: a PATH, the person's shell's too, may find another program of that name.
    #[test]
    fn the_service_manager_is_the_systems_own() {
        for kind in [Kind::Launchd, Kind::Systemd] {
            for path in the_systems_own(kind) {
                assert!(Path::new(path).is_absolute() && path.ends_with(kind.manager()), "{path}");
            }
        }
        assert!(!cfg!(target_os = "macos") || the_systems_own(Kind::Launchd).iter().any(|p| Path::new(p).is_file()));
    }

    fn spec() -> Spec {
        Spec {
            unit: &CLAUDE_CODE,
            quis: PathBuf::from("/opt/home brew/bin/quis"),
            port: 8800,
            token_file: PathBuf::from("/srv/u/.config/quis/proxy-token"),
            log: Some(PathBuf::from("/srv/u/Library/Logs/quis/proxy.log")),
            env: vec![("ANTHROPIC_BASE_URL".into(), "https://gw.example.com/a?x=1&y=%2F$HOME".into())],
            extra: Vec::new(),
        }
    }

    #[test]
    fn plist_escapes_xml() {
        let p = render(Kind::Launchd, &spec());
        assert!(p.contains("<string>/opt/home brew/bin/quis</string>"), "{p}");
        assert!(p.contains("<string>https://gw.example.com/a?x=1&amp;y=%2F$HOME</string>"), "{p}");
        assert!(p.contains("<key>Umask</key>\n  <integer>63</integer>"), "0o077: {p}");
    }

    #[test]
    fn recorded_env_reads_back_what_was_rendered() {
        let dir = tempfile::tempdir().unwrap();
        for kind in [Kind::Launchd, Kind::Systemd] {
            let path = dir.path().join("svc");
            std::fs::write(&path, render(kind, &spec())).unwrap();
            assert_eq!(
                recorded_env(kind, &path, "ANTHROPIC_BASE_URL"),
                Some(Some("https://gw.example.com/a?x=1&y=%2F$HOME".into())),
                "{kind:?}"
            );
            assert_eq!(recorded_env(kind, &path, "SSL_CERT_FILE"), Some(None));
        }
        assert_eq!(recorded_env(Kind::Launchd, &dir.path().join("none"), "X"), None);
    }

    #[test]
    fn a_service_can_be_given_another_program_and_nothing_else_changes() {
        let dir = tempfile::tempdir().unwrap();
        for kind in [Kind::Launchd, Kind::Systemd] {
            let path = dir.path().join("svc");
            for quis in ["/home/jane doe/.local/bin/quis", "/usr/bin/quis", "/a&b/<quis>"] {
                std::fs::write(&path, render(kind, &spec())).unwrap();
                set_program(kind, &path, Path::new(quis)).unwrap();
                let mut other = spec();
                other.quis = quis.into();
                assert_eq!(std::fs::read_to_string(&path).unwrap(), render(kind, &other));
                set_program(kind, &path, &spec().quis).unwrap();
                assert_eq!(std::fs::read_to_string(&path).unwrap(), render(kind, &spec()));
            }
            std::fs::write(&path, "somebody else's").unwrap();
            assert!(set_program(kind, &path, Path::new("/x")).is_err());
        }
    }

    /// The service's arguments are ones `quis proxy` accepts, and its idle TTL
    /// is the daemon's own default (8 h, `StoreLimits::default()`).
    #[test]
    fn the_service_arguments_agree_with_quis_proxy() {
        use clap::Parser;
        let args = spec().args();
        let cli = crate::cli::Cli::try_parse_from(&args).expect("quis proxy accepts the service's arguments");
        let crate::cli::Command::Proxy(proxy) = cli.command else { panic!("not quis proxy: {args:?}") };
        assert_eq!(proxy.token_file.as_deref(), Some(Path::new("/srv/u/.config/quis/proxy-token")));
        let default = aam_core::StoreLimits::default().idle_ttl;
        assert_eq!(proxy.session_ttl, default, "--session-ttl {SESSION_TTL} is the daemon's default");
        assert!(!proxy.codex_apps_off);
        // `quis setup codex --no-apps` adds the flag that tells the proxy apps are off.
        let mut codex = spec();
        codex.unit = &CODEX;
        codex.extra = vec!["--codex-apps-off".into(), "--codex-config".into(), "/srv/u/.codex/config.toml".into()];
        let cli = crate::cli::Cli::try_parse_from(codex.args()).expect("quis proxy accepts --codex-apps-off and --codex-config");
        let crate::cli::Command::Proxy(with) = cli.command else { panic!("not quis proxy") };
        assert!(with.codex_apps_off);
        assert_eq!(with.codex_config.as_deref(), Some(Path::new("/srv/u/.codex/config.toml")));
        let bare = crate::cli::Cli::try_parse_from(["quis", "proxy"]).unwrap();
        let crate::cli::Command::Proxy(bare) = bare.command else { unreachable!() };
        assert_eq!(bare.session_ttl, default);
    }

    #[test]
    fn unit_quotes_and_escapes() {
        let u = render(Kind::Systemd, &spec());
        assert!(u.contains("ExecStart=\"/opt/home brew/bin/quis\" proxy --port 8800 --token-file /srv/u/.config/quis/proxy-token --session-ttl 8h\n"), "{u}");
        assert!(u.contains("Environment=\"ANTHROPIC_BASE_URL=https://gw.example.com/a?x=1&y=%%2F$$HOME\"\n"), "{u}");
        assert!(u.contains("UMask=0077"));
    }
}
