//! What the code under test costs, whatever else the computer does.
//!
//! A test that says "slow" must mean our code. On a busy computer a thread waits for its turn, and a clock on the wall
//! counts the waiting: a second of work took ten, and tests failed that had nothing wrong with them. A thread's own
//! processor time counts only the work. It still varies about three times between a computer's fast and its slow cores, so:
//!
//! - where the fault is work that grows faster than the text, compare two sizes ([`growth`]): both sides vary alike;
//! - where one size must do, [`within`] a budget at least five times what a quiet computer needs. It stops the test at
//!   the budget, so the fault costs no more than that, and a thread that waits for ever ends it too.
//!
//! Every Rust test here that measures its own work uses this file (`#[path = "…/gate-core/tests/support/cost.rs"] mod
//! cost;`), those of other crates too. What only another process or a timer can show is no matter of this file: count
//! what happened there, and let a clock stop only what hangs.
#![allow(dead_code)]

use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant};

/// The processor time this thread has used.
pub fn cpu() -> Duration {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `clock_gettime` fills the struct it is given; every thread has this clock.
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) }, 0);
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// The processor time `work` takes on this thread.
pub fn of<T>(work: impl FnOnce() -> T) -> Duration {
    let started = cpu();
    std::hint::black_box(work());
    cpu() - started
}

/// How many times the processor time of `small` `large` takes, each the best of its rounds. Both run once unmeasured
/// first (what is built on first use). They take turns, so that a slow core falls on both, for three rounds at least and
/// nine at most: it stops as soon as the answer is under `limit`, or far over it (after one round where that took a second
/// and more: no chance then, and more rounds would take minutes).
pub fn growth(limit: f64, mut small: impl FnMut(), mut large: impl FnMut()) -> f64 {
    small();
    let (mut least, mut most) = (Duration::MAX, Duration::MAX);
    let mut times = f64::MAX;
    for round in 1..=9 {
        least = least.min(of(&mut small));
        most = most.min(of(&mut large));
        times = most.as_secs_f64() / least.as_secs_f64().max(1e-6);
        let far = times > 2.0 * limit;
        if (round >= 3 && (far || times < limit)) || (far && most > Duration::from_secs(1)) {
            break;
        }
    }
    eprintln!("{least:.1?}, then {most:.1?}: {times:.1} times");
    times
}

/// What `work` gives, or a panic once it has used `budget` of processor time on its own thread. A thread that uses none
/// (it waits for something that never comes) is given up after twenty times that, five minutes at least.
pub fn within<T: Send + 'static>(what: &str, budget: Duration, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, answer) = channel();
    let worker = std::thread::spawn(move || {
        let _ = done.send((work(), cpu()));
    });
    let patience = Instant::now() + (budget * 20).max(Duration::from_secs(300));
    loop {
        match answer.recv_timeout(Duration::from_millis(20)) {
            Ok((answer, took)) => {
                assert!(took <= budget, "{what}: {took:.1?} of processor time, over its budget of {budget:?}");
                return answer;
            }
            Err(RecvTimeoutError::Disconnected) => match worker.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => unreachable!("{what}: no answer"),
            },
            Err(RecvTimeoutError::Timeout) => {
                let used = used_by(&worker).unwrap_or_default();
                assert!(used <= budget, "{what}: not done after {used:.1?} of processor time, over its budget of {budget:?}");
                assert!(Instant::now() < patience, "{what}: it hangs, after {used:.1?} of processor time");
            }
        }
    }
}

/// The processor time another thread has used so far; `None` once it has ended.
#[cfg(target_vendor = "apple")]
fn used_by<T>(thread: &std::thread::JoinHandle<T>) -> Option<Duration> {
    use std::os::unix::thread::JoinHandleExt;
    // SAFETY: the thread isn't joined, so its handle is valid; `thread_info` fills at most `count` integers of a struct
    // that holds that many, and refuses the port of a thread that has ended.
    unsafe {
        let mut info: libc::thread_basic_info = std::mem::zeroed();
        let mut count = libc::THREAD_BASIC_INFO_COUNT;
        let port = libc::pthread_mach_thread_np(thread.as_pthread_t() as libc::pthread_t);
        let got = libc::thread_info(port, libc::THREAD_BASIC_INFO as libc::thread_flavor_t, (&raw mut info).cast(), &mut count);
        let time = |t: libc::time_value_t| Duration::new(t.seconds as u64, t.microseconds as u32 * 1000);
        (got == libc::KERN_SUCCESS).then(|| time(info.user_time) + time(info.system_time))
    }
}

/// The processor time another thread has used so far; `None` once it has ended.
#[cfg(not(target_vendor = "apple"))]
fn used_by<T>(thread: &std::thread::JoinHandle<T>) -> Option<Duration> {
    use std::os::unix::thread::JoinHandleExt;
    let (mut clock, mut time) = (0, libc::timespec { tv_sec: 0, tv_nsec: 0 });
    // SAFETY: the thread isn't joined, so its handle is valid; both calls fill what they are given.
    let got = unsafe {
        libc::pthread_getcpuclockid(thread.as_pthread_t() as libc::pthread_t, &mut clock) == 0 && libc::clock_gettime(clock, &mut time) == 0
    };
    got.then(|| Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}
