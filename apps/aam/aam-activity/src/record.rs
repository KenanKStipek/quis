//! The recorder. A caller notes what happened, which costs it a short lock and no more: a thread of
//! the recorder's own does everything that touches the disk, so a slow, full or missing disk is never
//! felt by a judgment. Every failure is silent, and what can't be written is dropped.

use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::book::{Book, Lasting, Note};
use crate::format::{stem, Tool};
use crate::sys::{self, Files};
use crate::time;

/// The live file is replaced at most this often.
const LIVE_EVERY: Duration = Duration::from_secs(1);
/// One that can't be replaced is tried again after a second, then after twice as long each time, up to
/// this.
const LIVE_RETRY: Duration = Duration::from_secs(60);
/// The disk is touched at most this often, so a burst of events is one piece of work.
const REST: Duration = Duration::from_millis(100);
/// The longest the thread sleeps, to notice midnight on a machine that slept.
const LONGEST: Duration = Duration::from_secs(3600);

struct State {
    book: Book,
    /// Something was noted since the thread last looked.
    news: bool,
    ending: bool,
    ended: bool,
}

struct Shared {
    state: Mutex<State>,
    /// Wakes the thread.
    wake: Condvar,
    /// Wakes who waits for the end.
    done: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Seconds since 1970: the system's clock ([`time::now`]), or a test's.
type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// One process's recorder. Dropping it ends it, as [`Recorder::end`] does.
pub struct Recorder {
    shared: Arc<Shared>,
    clock: Clock,
}

/// How long the end of a process waits for the last lines.
pub const END_WITHIN: Duration = Duration::from_millis(200);

impl Recorder {
    /// Start recording this process in `dir`; `None` when this system can't say when it began, or a
    /// thread can't be had.
    pub fn start(dir: &Path, tool: Tool, lasting: Lasting) -> Option<Recorder> {
        Recorder::start_by(dir, tool, lasting, Arc::new(time::now))
    }

    fn start_by(dir: &Path, tool: Tool, lasting: Lasting, clock: Clock) -> Option<Recorder> {
        let (pid, start) = sys::this_process()?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State { book: Book::new(tool, pid, start, clock(), lasting), news: true, ending: false, ended: false }),
            wake: Condvar::new(),
            done: Condvar::new(),
        });
        let (files, theirs, stem, their_clock) = (Files::new(dir), shared.clone(), stem(pid, start), clock.clone());
        std::thread::Builder::new()
            .name("quis-activity".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                // Whatever happens in here, nobody waits for it.
                let run = std::panic::AssertUnwindSafe(|| run(&theirs, &files, &stem, &their_clock));
                let _ = std::panic::catch_unwind(run);
                theirs.lock().ended = true;
                theirs.done.notify_all();
            })
            .ok()?;
        Some(Recorder { shared, clock })
    }

    /// Note `notes`, which happened now in `conversation` of `tool`. Never waits for the disk.
    pub fn note(&self, conversation: u64, tool: Tool, notes: impl IntoIterator<Item = Note>) {
        let at = (self.clock)();
        let mut state = self.shared.lock();
        if state.ended {
            return;
        }
        for note in notes {
            state.book.note(at, conversation, tool, note);
        }
        let asleep = !std::mem::replace(&mut state.news, true);
        drop(state);
        if asleep {
            self.shared.wake.notify_one();
        }
    }

    /// The process ends: the last lines are written and the live file goes, within `within` or not at
    /// all. Notes after it are dropped.
    pub fn end(&self, within: Duration) {
        let mut state = self.shared.lock();
        state.ending = true;
        self.shared.wake.notify_one();
        let _ = self.shared.done.wait_timeout_while(state, within, |s| !s.ended);
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.end(END_WITHIN);
    }
}

/// The thread: write what is there, then sleep until there is news, a minute is over, the live file
/// may be replaced again, or a day begins.
fn run(shared: &Shared, files: &Files, stem: &str, clock: &Clock) {
    let mut today = time::day(clock());
    files.sweep(clock());
    let mut shown: Option<String> = None;
    let mut shown_at: Option<Instant> = None;
    let mut every = LIVE_EVERY;
    loop {
        let now = clock();
        let (lines, live, ending) = {
            let mut state = shared.lock();
            state.news = false;
            let ending = state.ending;
            if ending {
                state.book.end(now);
            } else {
                state.book.tick(now);
            }
            (state.book.take_lines(), state.book.live(), ending)
        };
        if !lines.is_empty() {
            let _ = files.append(stem, &lines);
        }
        let day = time::day(now);
        if day != today {
            files.sweep(now);
            today = day;
        }
        let since = shown_at.map(|t| t.elapsed());
        let may_show = ending || since.is_none_or(|s| s >= every);
        if live != shown && may_show {
            let written = live.as_ref().is_some_and(|content| files.show(stem, content).is_some());
            if !written {
                // No file says less than one that is out of date.
                files.hide(stem);
            }
            every = if written || live.is_none() { LIVE_EVERY } else { (every * 2).min(LIVE_RETRY) };
            shown = live.clone().filter(|_| written);
            shown_at = Some(Instant::now());
        }
        if ending {
            return;
        }
        let state = shared.lock();
        let (state, _) = shared.wake.wait_timeout_while(state, REST, |s| !s.ending).unwrap_or_else(|e| e.into_inner());
        let left = |of: i64| Duration::from_secs((of - now.rem_euclid(of)) as u64);
        let mut sleep = LONGEST.min(left(time::DAY));
        if state.book.is_adding() {
            sleep = sleep.min(left(60));
        }
        if live != shown {
            sleep = sleep.min(every.saturating_sub(shown_at.map_or(Duration::ZERO, |t| t.elapsed())));
        }
        if shown.is_some() && state.book.may_lapse() {
            sleep = sleep.min(Duration::from_secs(300));
        }
        drop(shared.wake.wait_timeout_while(state, sleep, |s| !s.news && !s.ending));
    }
}

/// Write `notes` for a process that ends at once (a shell hook), as lines of the process `of` that it
/// works for. On the caller's own time: see [`within`].
pub fn once(dir: &Path, of: (u32, i64), tool: Tool, notes: impl IntoIterator<Item = Note>) {
    let now = time::now();
    let mut book = Book::new(tool, of.0, of.1, now, Lasting::Process);
    notes.into_iter().for_each(|note| book.note(now, 0, tool, note));
    book.end(now);
    let lines = book.take_lines();
    if !lines.is_empty() {
        let _ = Files::new(dir).append(&stem(of.0, of.1), &lines);
    }
}

/// Do `work`, which touches the disk, and wait for it no longer than `budget`: it goes on alone.
pub fn within(budget: Duration, work: impl FnOnce() + Send + 'static) {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new().spawn(move || {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        let _ = tx.send(());
    });
    if worker.is_ok() {
        let _ = rx.recv_timeout(budget);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::format::Blocked;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn folder(dir: PathBuf) -> PathBuf {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(60), "waited for {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A process that runs on for days deletes what is over at midnight, with no other quis starting.
    #[test]
    fn a_day_goes_at_midnight_in_a_process_that_runs_on() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = folder(tmp.path().join("activity"));
        folder(dir.join("days"));
        let (old, kept) = (folder(dir.join("days/2026-11-24")), folder(dir.join("days/2026-11-25")));
        let now = Arc::new(AtomicI64::new(time::parse("2026-12-23T23:59:50Z").unwrap()));
        let clock = now.clone();
        let r = Recorder::start_by(&dir, Tool::Codex, Lasting::Process, Arc::new(move || clock.load(Ordering::SeqCst))).unwrap();
        let day = |name: &str| dir.join("days").join(name).exists();
        r.note(1, Tool::Codex, [Note::Blocked(Blocked::Attack)]);
        until("the first line", || day("2026-12-23"));
        assert!(old.exists() && kept.exists(), "29 days old, and 28");
        now.fetch_add(20, Ordering::SeqCst);
        r.note(1, Tool::Codex, [Note::Blocked(Blocked::Attack)]);
        until("midnight's deletion", || !old.exists());
        assert!(kept.exists() && day("2026-12-24"));
    }
}
