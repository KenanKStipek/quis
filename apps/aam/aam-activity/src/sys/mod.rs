//! Everything that differs by system: where the folder is, how a file is written there with the right
//! rights ([`Files`]), whether a process still runs and when it began, and the local day. A system
//! without an answer says so (`None`), and then nothing is recorded.

#[cfg(unix)]
mod files;
#[cfg(not(unix))]
#[path = "no_files.rs"]
mod files;

use std::path::PathBuf;

pub use files::Files;

use crate::format::START_TOLERANCE;

/// The variable that moves the folder (tests always set it).
pub const DIR_ENV: &str = "QUIS_ACTIVITY_DIR";
/// The variable that turns recording off.
pub const SWITCH_ENV: &str = "QUIS_ACTIVITY";

type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Whether [`SWITCH_ENV`] turns recording off: set to anything but `1`, `true`, `on` or `yes`.
pub fn switched_off(env: Env) -> bool {
    env(SWITCH_ENV).is_some_and(|v| {
        let v = v.trim();
        !v.is_empty() && !["1", "true", "on", "yes"].iter().any(|on| v.eq_ignore_ascii_case(on))
    })
}

/// The folder: [`DIR_ENV`] when it is an absolute path, else this system's ([`default_dir`]). A set
/// variable that is no absolute path gives none, never another place.
pub fn dir(env: Env) -> Option<PathBuf> {
    match env(DIR_ENV).filter(|d| !d.is_empty()) {
        Some(d) => Some(PathBuf::from(d)).filter(|d| d.is_absolute()),
        None => default_dir(env),
    }
}

/// This system's folder, under the home `env` names; `None` without one.
pub fn default_dir(env: Env) -> Option<PathBuf> {
    let absolute = |name: &str| env(name).map(PathBuf::from).filter(|d| d.is_absolute());
    if cfg!(target_os = "macos") {
        Some(absolute("HOME")?.join("Library/Application Support/app.archangelmichael/activity"))
    } else if cfg!(windows) {
        Some(absolute("LOCALAPPDATA")?.join("app.archangelmichael").join("activity"))
    } else {
        let state = absolute("XDG_STATE_HOME").or_else(|| Some(absolute("HOME")?.join(".local/state")))?;
        Some(state.join("quis/activity"))
    }
}

/// Whether a folder or file is this user's own and closed to everyone else, as the recorder makes them.
#[cfg(unix)]
pub fn is_private(meta: &std::fs::Metadata) -> bool {
    files::private(meta)
}

/// Not known on this system yet.
#[cfg(not(unix))]
pub fn is_private(_meta: &std::fs::Metadata) -> bool {
    true
}

/// What tells a file from another that took its place.
#[cfg(unix)]
pub fn file_id(meta: &std::fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(meta)
}

/// Not known on this system yet.
#[cfg(not(unix))]
pub fn file_id(_meta: &std::fs::Metadata) -> u64 {
    0
}

/// Whether the process `pid` that began at `start` still runs (not another that took its pid since).
pub fn runs(pid: u32, start: i64) -> bool {
    started(pid).is_some_and(|s| (s - start).abs() <= START_TOLERANCE)
}

/// This process: its id and start.
pub fn this_process() -> Option<(u32, i64)> {
    let pid = std::process::id();
    Some((pid, started(pid)?))
}

/// When a running process of this user began, in seconds since 1970; `None` when there is none.
#[cfg(target_os = "macos")]
pub fn started(pid: u32) -> Option<i64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let pid = libc::c_int::try_from(pid).ok()?;
    // SAFETY: the buffer is a zeroed proc_bsdinfo of `size` bytes, which the call fills.
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    (n == size).then_some(info.pbi_start_tvsec as i64)
}

/// When a running process began, in seconds since 1970; `None` when there is none.
#[cfg(target_os = "linux")]
pub fn started(pid: u32) -> Option<i64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command, in parentheses, may hold spaces and parentheses itself.
    let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    // A zombie has ended.
    if fields.first() == Some(&"Z") {
        return None;
    }
    let ticks: i64 = fields.get(19)?.parse().ok()?;
    let boot: i64 = std::fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as i64;
    (hz > 0).then(|| boot + ticks / hz)
}

/// Not known on this system yet: nothing is recorded, and no process is taken for a running one.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn started(_pid: u32) -> Option<i64> {
    None
}

#[cfg(unix)]
fn local(at: i64) -> Option<libc::tm> {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = at as libc::time_t;
    // SAFETY: both pointers are to values that outlive the call.
    (!unsafe { libc::localtime_r(&t, &mut tm) }.is_null()).then_some(tm)
}

/// The day at `at` where this machine is, `YYYY-MM-DD`.
#[cfg(unix)]
pub fn local_day(at: i64) -> String {
    local(at).map_or_else(|| crate::time::day(at), |tm| format!("{:04}-{:02}-{:02}", i64::from(tm.tm_year) + 1900, tm.tm_mon + 1, tm.tm_mday))
}

/// The day at `at`, in UTC: this system's own time zone isn't read yet.
#[cfg(not(unix))]
pub fn local_day(at: i64) -> String {
    crate::time::day(at)
}

/// The time at `at` where this machine is, `YYYY-MM-DD HH:MM`.
#[cfg(unix)]
pub fn local_time(at: i64) -> String {
    local(at).map_or_else(|| crate::time::text(at), |tm| format!("{} {:02}:{:02}", local_day(at), tm.tm_hour, tm.tm_min))
}

/// The time at `at`, in UTC.
#[cfg(not(unix))]
pub fn local_time(at: i64) -> String {
    crate::time::text(at)
}

/// The first second of the local day that is `days_ago` days before the one `now` is in.
pub fn local_day_start(now: i64, days_ago: u32) -> i64 {
    // The day's name `days_ago` nights back: from the middle of today, since a day may have 23 or 25 hours.
    let start_of = |at: i64| {
        let day = local_day(at);
        // The day began at most 25 hours before `at`; the first second that still has its name.
        let (mut before, mut within) = (at - 26 * 3600, at);
        while within - before > 1 {
            let middle = before + (within - before) / 2;
            if local_day(middle) == day {
                within = middle;
            } else {
                before = middle;
            }
        }
        within
    };
    (0..days_ago).fold(start_of(now), |start, _| start_of(start - 1))
}
