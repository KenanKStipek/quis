//! What differs by system: where tools and apps live, how a service is told to start again, what a shell
//! reads at its start, which processes run. macOS and Linux; another system fills in the same functions.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::super::setup::service;
use super::run;

pub use service::Kind;

/// The root of the paths below that belong to the system. Only a test's build can be pointed elsewhere.
fn root() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os("QUIS_TEST_ROOT").filter(|r| !r.is_empty()) {
        return PathBuf::from(root);
    }
    PathBuf::from("/")
}

pub fn policy_root() -> PathBuf {
    root()
}

/// The person's shell, as the system knows it.
pub fn login_shell() -> Option<String> {
    // SAFETY: getpwuid returns null or a pointer to a record that stays until the next call, on this one
    // thread; its text is copied at once.
    let shell = unsafe {
        let entry = libc::getpwuid(libc::getuid());
        (!entry.is_null() && !(*entry).pw_shell.is_null()).then(|| std::ffi::CStr::from_ptr((*entry).pw_shell).to_string_lossy().into_owned())
    };
    shell.filter(|s| s.starts_with('/'))
}

/// Folders where programs are put, for a quis that wasn't started from a terminal and so doesn't know the
/// person's PATH. The person's own come first.
pub fn program_dirs(home: &Path) -> Vec<PathBuf> {
    const OWN: [&str; 10] = [
        ".local/bin", "bin", ".npm-global/bin", ".bun/bin", ".volta/bin", ".cargo/bin", ".asdf/shims", ".local/share/mise/shims", ".local/share/fnm/aliases/default/bin",
        ".nodenv/shims",
    ];
    let mut dirs: Vec<PathBuf> = OWN.map(|d| home.join(d)).into();
    // nvm keeps a folder per version of Node: the newest first.
    let mut node: Vec<_> = entries(&home.join(".nvm/versions/node")).into_iter().filter_map(|d| Some((super::look::Version::parse(d.file_name()?.to_str()?.trim_start_matches('v'))?, d))).collect();
    node.sort();
    dirs.extend(node.into_iter().rev().map(|(_, d)| d.join("bin")));
    dirs.extend(["opt/homebrew/bin", "home/linuxbrew/.linuxbrew/bin", "usr/local/bin", "usr/bin", "snap/bin"].map(|d| root().join(d)));
    dirs
}

/// Where an installed quis stays put: the pieces may point at it. Anywhere else (an app's folder, a disk
/// image, a download) setup copies it to the first of these.
pub fn lasting_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [".local/bin", ".cargo/bin"].map(|d| home.join(d)).into();
    dirs.extend(["opt/homebrew/bin", "home/linuxbrew/.linuxbrew/bin", "usr/local/bin", "usr/bin"].map(|d| root().join(d)));
    dirs
}

/// Where quis's plugin for Claude Code looks for quis after the PATH, in its order.
pub fn plugin_dirs(home: &Path) -> [PathBuf; 4] {
    [root().join("opt/homebrew/bin"), root().join("usr/local/bin"), home.join(".local/bin"), home.join(".cargo/bin")]
}

/// A port of this computer that nobody listens on, from `first` on.
pub fn free_port(first: u16) -> Option<u16> {
    (first..first.saturating_add(100)).find(|p| std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok())
}

fn applications(home: &Path) -> [PathBuf; 2] {
    [root().join("Applications"), home.join("Applications")]
}

/// The Codex inside OpenAI's desktop app.
pub fn codex_in_app(home: &Path) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let apps = applications(home);
    let places = apps.iter().flat_map(|a| ["ChatGPT.app", "Codex.app"].map(|app| a.join(app).join("Contents/Resources/codex")));
    places.into_iter().find(|p| p.is_file())
}

/// The Claude Code the Claude desktop app keeps for its Code tab: the newest one, and its version.
pub fn claude_in_app(home: &Path) -> Option<(PathBuf, String)> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let dir = home.join("Library/Application Support/Claude/claude-code");
    let mut versions: Vec<(super::look::Version, PathBuf)> = entries(&dir).into_iter().filter_map(|p| Some((super::look::Version::parse(p.file_name()?.to_str()?)?, p))).collect();
    versions.sort();
    let program = "claude.app/Contents/MacOS/claude";
    versions.into_iter().rev().find_map(|(v, dir)| {
        let below = entries(&dir).into_iter().map(|d| d.join(program));
        std::iter::once(dir.join(program)).chain(below).find(|p| p.is_file()).map(|p| (p, v.to_string()))
    })
}

/// Whether there is an app of quis's that setup can put in place on this system. (On Linux a package brings
/// it.)
pub fn has_app() -> bool {
    cfg!(target_os = "macos")
}

/// quis's own desktop app: where it is, and its version.
pub fn quis_app(home: &Path) -> Option<(PathBuf, Option<String>)> {
    if cfg!(target_os = "macos") {
        let app = applications(home).into_iter().map(|a| a.join("Quis.app")).find(|p| p.is_dir())?;
        let plist = std::fs::read_to_string(app.join("Contents/Info.plist")).unwrap_or_default();
        let version = plist.split_once("<key>CFBundleShortVersionString</key>").and_then(|(_, rest)| {
            let (_, rest) = rest.split_once("<string>")?;
            rest.split_once("</string>").map(|(v, _)| v.trim().to_string())
        });
        return Some((app, version.filter(|v| v.len() < 40 && !v.contains('<'))));
    }
    let places = [home.join(".local/bin/quis-desktop"), root().join("usr/bin/quis-desktop"), root().join("usr/local/bin/quis-desktop")];
    places.into_iter().find(|p| p.is_file()).map(|p| (p, None))
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

/// The files a person's shell reads when it starts, for `shell` (its path), in the order it reads them. `zdot`: where
/// zsh's are, when that isn't the home folder.
pub fn shell_files(home: &Path, shell: &str, zdot: Option<&Path>) -> Vec<PathBuf> {
    let name = shell.rsplit('/').next().unwrap_or_default();
    let zdot = zdot.unwrap_or(home);
    match name {
        "zsh" => [".zshenv", ".zprofile", ".zshrc", ".zlogin"].map(|f| zdot.join(f)).into(),
        "fish" => {
            let fish = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(".config")).join("fish");
            let mut files = vec![fish.join("config.fish")];
            files.extend(["functions", "conf.d"].iter().flat_map(|d| entries(&fish.join(d))));
            files
        }
        _ => [".bash_profile", ".bash_login", ".profile", ".bashrc"].map(|f| home.join(f)).into(),
    }
}

/// The one of them that a login shell reads and that sets PATH, for a line of setup's own.
pub fn path_file(home: &Path, shell: &str, files: Vec<PathBuf>) -> Option<PathBuf> {
    match shell.rsplit('/').next().unwrap_or_default() {
        "zsh" => files.into_iter().nth(1),
        "bash" | "sh" => Some(files.iter().take(3).find(|f| f.symlink_metadata().is_ok()).cloned().unwrap_or_else(|| home.join(".profile"))),
        // fish keeps a line of its own per file, and other shells are nobody's guess.
        _ => None,
    }
}

/// Start a service again, on the program its file names.
pub fn restart(unit: &service::Unit, file: &Path) -> Result<(), String> {
    service::load_unit(unit, Kind::native(), file)
}

/// The service files of quis's own proxies.
pub fn service_file(unit: &service::Unit, home: &Path) -> PathBuf {
    let xdg = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()).map(PathBuf::from);
    Kind::native().path_for(unit, home, xdg.as_deref())
}

/// A running program: its process id, how many seconds it has run, and its command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub seconds: u64,
    pub command: String,
}

/// The ids of all processes. (`ps` is a program to start, for each run of another.)
pub fn process_ids() -> Vec<libc::pid_t> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: without a buffer it only counts; then it writes at most as many bytes as the buffer has.
        let mut all = vec![0 as libc::pid_t; unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) }.max(0) as usize + 64];
        let n = unsafe { libc::proc_listallpids(all.as_mut_ptr().cast(), std::mem::size_of_val(all.as_slice()) as libc::c_int) };
        all.truncate(n.max(0) as usize);
        all.retain(|p| *p > 0);
        all
    }
    #[cfg(not(target_os = "macos"))]
    entries(Path::new("/proc")).iter().filter_map(|p| p.file_name()?.to_str()?.parse().ok()).collect()
}

/// This user's running programs.
pub fn processes() -> Vec<Process> {
    let mut ps = Command::new("ps");
    // SAFETY: getuid has no preconditions.
    ps.args(["-ww", "-U", &unsafe { libc::getuid() }.to_string(), "-o", "pid=,etime=,command="]).env("LC_ALL", "C");
    let listed = run::run(ps, Duration::from_secs(10)).map(|r| r.out).unwrap_or_default();
    listed.lines().filter_map(process).collect()
}

/// The shell that started this quis, where a person types into it: no script's. Its path, or its name.
pub fn started_by_a_shell() -> Option<String> {
    // SAFETY: getppid has no preconditions.
    let parent = unsafe { libc::getppid() } as u32;
    // This one alone: of a long list the end may be cut off, and that is where a terminal's shells are.
    let mut ps = Command::new("ps");
    ps.args(["-ww", "-o", "command=", "-p", &parent.to_string()]).env("LC_ALL", "C");
    let command = run::run(ps, Duration::from_secs(10)).ok()?.out;
    let mut words = command.split_whitespace();
    let program = words.next()?;
    // A login shell's name begins with a dash. Options it may have, but for a command to run.
    words.all(|w| w.starts_with('-') && (w.starts_with("--") || !w.contains('c'))).then(|| program.trim_start_matches('-').to_string())
}

fn process(line: &str) -> Option<Process> {
    let mut words = line.trim_start().splitn(2, char::is_whitespace);
    let pid = words.next()?.parse().ok()?;
    let mut words = words.next()?.trim_start().splitn(2, char::is_whitespace);
    let seconds = elapsed(words.next()?)?;
    Some(Process { pid, seconds, command: words.next()?.trim_start().to_string() })
}

/// `[[dd-]hh:]mm:ss`, as `ps` prints how long a program has run.
fn elapsed(s: &str) -> Option<u64> {
    let (days, rest) = match s.split_once('-') {
        Some((d, rest)) => (d.parse::<u64>().ok()?, rest),
        None => (0, s),
    };
    let parts = rest.split(':').map(|p| p.parse::<u64>().ok()).collect::<Option<Vec<_>>>()?;
    (2..=3).contains(&parts.len()).then(|| days * 86_400 + parts.iter().fold(0, |t, p| t * 60 + p))
}

/// A moment as a person reads it here, `23 Dec 14:02`.
pub fn moment(at: u64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let t = at as libc::time_t;
    // SAFETY: localtime_r writes only the tm it is given, which is valid when it returns non-null.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return "unknown".into();
        }
        tm
    };
    let month = MONTHS.get(tm.tm_mon as usize).copied().unwrap_or("?");
    format!("{} {month} {:02}:{:02}", tm.tm_mday, tm.tm_hour, tm.tm_min)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_ps() {
        assert_eq!(elapsed("00:07"), Some(7));
        assert_eq!(elapsed("01:02:03"), Some(3723));
        assert_eq!(elapsed("2-01:00:00"), Some(176_400));
        assert_eq!(elapsed("7"), None);
        let p = process("  421   03:20 /srv/jane doe/.local/bin/quis sidecar --listen").unwrap();
        assert_eq!(p, Process { pid: 421, seconds: 200, command: "/srv/jane doe/.local/bin/quis sidecar --listen".into() });
        assert_eq!(process("  PID ELAPSED COMMAND"), None);
        assert!(processes().iter().any(|p| p.pid == std::process::id()), "this test runs");
    }

    #[test]
    fn the_file_for_a_path_line() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path();
        let path_file = |home: &Path, shell: &str| path_file(home, shell, shell_files(home, shell, None));
        assert_eq!(path_file(home, "/bin/zsh"), Some(home.join(".zprofile")));
        assert_eq!(shell_files(home, "zsh", Some(Path::new("/z")))[2], Path::new("/z/.zshrc"));
        assert_eq!(path_file(home, "/bin/bash"), Some(home.join(".profile")));
        std::fs::write(home.join(".bash_profile"), "").unwrap();
        assert_eq!(path_file(home, "/bin/bash"), Some(home.join(".bash_profile")));
        assert_eq!(path_file(home, "/usr/local/bin/fish"), None);
    }
}
