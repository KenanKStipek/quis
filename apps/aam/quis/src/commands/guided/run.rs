//! Running another program: with a limit, away from the terminal, and with everything it started stopped
//! at the end.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::system;

/// The most kept of what a program prints.
const KEEP: usize = 256 * 1024;
/// How long to wait for the rest of its output once it has ended: something it started may hold it open.
const DRAIN: Duration = Duration::from_millis(500);

/// A person pressed Ctrl-C, or the system asked quis to stop: the step under way is put back.
static STOP: AtomicBool = AtomicBool::new(false);

/// While something is put back, a stop is heard and waits: half of that would be worse than all of it.
static PUTTING_BACK: AtomicUsize = AtomicUsize::new(0);

/// Whether to stop at the next step.
pub fn stopped() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Do `what` to its end, whoever asks to stop meanwhile. [`stopped`] still says it afterwards.
pub fn to_its_end<T>(what: impl FnOnce() -> T) -> T {
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            PUTTING_BACK.fetch_sub(1, Ordering::SeqCst);
        }
    }
    PUTTING_BACK.fetch_add(1, Ordering::SeqCst);
    let _done = Done;
    what()
}

/// Whether what runs now is to be cut short.
pub fn cut_short() -> bool {
    stopped() && PUTTING_BACK.load(Ordering::SeqCst) == 0
}

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// From here on a stop is noticed between steps, so that no step is left half done.
pub fn stop_between_steps() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(signal, on_stop as *const () as libc::sighandler_t) };
    }
}

/// What a program did.
#[derive(Debug, Clone, Default)]
pub struct Ran {
    /// Its exit code; `None` when a signal ended it, or its time was up.
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
    pub too_long: bool,
}

impl Ran {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }

    /// Its last line that says something, for a person: stderr first.
    pub fn said(&self) -> String {
        let line = |s: &str| s.lines().rev().map(str::trim).find(|l| !l.is_empty()).map(|l| l.chars().take(300).collect::<String>());
        if self.too_long {
            return "it took too long".into();
        }
        line(&self.err).or_else(|| line(&self.out)).unwrap_or_else(|| "it said nothing".into())
    }
}

/// The PATH of what is run, where this process's own isn't the person's.
static PATH: std::sync::OnceLock<std::ffi::OsString> = std::sync::OnceLock::new();

pub fn with_path(path: std::ffi::OsString) {
    let _ = PATH.set(path);
}

/// Run `command` for at most `limit`, in a session of its own: it has no terminal to ask on, and whatever
/// it started ends with it. `Err`: it could not be started.
pub fn run(mut command: Command, limit: Duration) -> Result<Ran, std::io::Error> {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(path) = PATH.get().filter(|_| !command.get_envs().any(|(k, v)| k == "PATH" && v.is_some())) {
        command.env("PATH", path);
    }
    // SAFETY: setsid is async-signal-safe and has no preconditions in a new child.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let group = child.id() as libc::pid_t;
    let out = collect(child.stdout.take());
    let err = collect(child.stderr.take());
    let started = Instant::now();
    let mut ran = Ran::default();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                ran.code = status.code();
                break;
            }
            Ok(None) if started.elapsed() < limit && !cut_short() => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                ran.too_long = !cut_short();
                break;
            }
        }
    }
    let ended = Instant::now();
    while !(out.done() && err.done()) && ran.code.is_some() && ended.elapsed() < DRAIN {
        std::thread::sleep(Duration::from_millis(10));
    }
    // SAFETY: kill with the group of the child this function made. Its id can't be reused while the
    // group has a member, and with none left there is nobody to signal.
    unsafe { libc::kill(-group, libc::SIGKILL) };
    end_session(group);
    let _ = child.wait();
    ran.out = out.take();
    ran.err = err.take();
    Ok(ran)
}

/// End what is left in `session`, which a run made for itself: a shell with jobs gives each a group of its own. What
/// made a session of its own (an agent for keys, say) is meant to stay, and does.
fn end_session(session: libc::pid_t) {
    // One that is ending may have started another.
    for _ in 0..5 {
        // SAFETY: getsid only asks, of any process id.
        let left: Vec<libc::pid_t> = system::process_ids().into_iter().filter(|p| unsafe { libc::getsid(*p) } == session).collect();
        if left.is_empty() {
            return;
        }
        for p in left {
            // SAFETY: it is in the session of the child that `run` started.
            unsafe { libc::kill(p, libc::SIGKILL) };
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// What a pipe has given so far.
struct Collected {
    text: Arc<Mutex<Vec<u8>>>,
    done: Arc<AtomicBool>,
}

impl Collected {
    fn done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    fn take(&self) -> String {
        String::from_utf8_lossy(&self.text.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
    }
}

fn collect(pipe: Option<impl Read + Send + 'static>) -> Collected {
    let collected = Collected { text: Arc::default(), done: Arc::new(AtomicBool::new(pipe.is_none())) };
    if let Some(mut pipe) = pipe {
        let (text, done) = (collected.text.clone(), collected.done.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n @ 1..) = pipe.read(&mut buf) {
                let mut text = text.lock().unwrap_or_else(|e| e.into_inner());
                let room = KEEP.saturating_sub(text.len()).min(n);
                text.extend_from_slice(&buf[..room]);
            }
            done.store(true, Ordering::SeqCst);
        });
    }
    collected
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]);
        c
    }

    #[test]
    fn what_a_program_prints_and_how_it_ends() {
        let r = run(sh("echo out; echo first >&2; echo last >&2; exit 3"), Duration::from_secs(10)).unwrap();
        assert_eq!((r.code, r.out.as_str(), r.said().as_str(), r.ok()), (Some(3), "out\n", "last", false));
        assert!(run(Command::new("/nonexistent/program"), Duration::from_secs(1)).is_err());
        assert!(run(sh("test ! -t 0 && ! (: < /dev/tty) 2>/dev/null"), Duration::from_secs(10)).unwrap().ok(), "no terminal to ask on");
    }

    #[test]
    fn what_takes_too_long_or_stays_behind_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let pid = dir.path().join("pid");
        let alive = |pid: &std::path::Path| {
            let pid: libc::pid_t = std::fs::read_to_string(pid).unwrap().trim().parse().unwrap();
            // SAFETY: signal 0 only asks whether the process exists.
            (0..1000).all(|_| {
                std::thread::sleep(Duration::from_millis(10));
                unsafe { libc::kill(pid, 0) == 0 }
            })
        };
        let started = Instant::now();
        let r = run(sh(&format!("sleep 60 & echo $! > '{}'; wait", pid.display())), Duration::from_millis(400)).unwrap();
        assert!(r.too_long && r.code.is_none() && r.said() == "it took too long");
        assert!(!alive(&pid), "what it started ends with it");
        // It ends at once, and leaves something that holds its output open.
        let r = run(sh(&format!("sleep 60 & echo $! > '{}'; echo done", pid.display())), Duration::from_secs(100)).unwrap();
        assert_eq!((r.code, r.out.as_str()), (Some(0), "done\n"));
        assert!(!alive(&pid));
        assert!(started.elapsed() < Duration::from_secs(50), "it waited for what sleeps a minute");
    }

    #[test]
    fn a_flood_is_read_to_its_end_and_only_its_start_kept() {
        let r = run(sh("dd if=/dev/zero bs=1024 count=2048 2>/dev/null; echo end >&2"), Duration::from_secs(30)).unwrap();
        assert!(r.ok() && r.out.len() == KEEP && r.said() == "end");
    }
}
