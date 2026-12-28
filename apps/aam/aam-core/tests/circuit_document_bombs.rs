//! What a circuit document can make the loader build before any check of ours sees it
//! (docs/aam-plugin.md §7): nothing past its own text. electricity-yaml copies an anchored value
//! into every place an alias names it and charges each copy one node, whatever its length, so
//! within the 64 KiB cap a long scalar aliased 10⁵ times is gigabytes. A cleaning circuit has no
//! anchors, aliases, tags or merge keys, and the pre-load check refuses them from the YAML event
//! stream, before anything is built.
//!
//! Every document here is refused under two watchdogs: one on time (the refusal must come within
//! its budget, never wait for slow code), and one on memory, which aborts the whole test process
//! as soon as its resident size grows past [`MEMORY_ABORT`], so a red run costs at most that.
//! This binary holds only these tests, one at a time, so the process's memory is theirs.

#![cfg(feature = "circuit")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::Duration;

use aam_core::circuit::{Circuit, CircuitError, MAX_DOCUMENT_BYTES};

/// How long a refusal may take (CPU time) in an optimised build, at most 64 KiB of text.
const PER_LOAD: Duration = Duration::from_millis(50);
/// The watchdog's wall-clock budget for one refusal: against hanging only, however busy the machine.
const WALL: Duration = Duration::from_secs(120);
/// The most a refusal may grow the process's peak resident size.
const PEAK_GROWTH: u64 = 64 << 20;
/// Past this growth of the process's resident size, the memory watchdog aborts the process.
const MEMORY_ABORT: u64 = 256 << 20;

/// One test at a time: each measures the whole process's memory.
fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A minimal circuit: one judge step.
const CIRCUIT: &str = "version: \"t/1\"\ninterface:\n  inputs:\n    segment: {type: string, required: true}\n  outputs:\n    verdict: {path: prime.judge.value.verdict, type: string}\neffects:\n  - type: tool\n    name: judge\n    provider: am_judge\n    params:\n      segment: {from: input.segment}\n";

/// The process's resident size now, in bytes.
fn resident() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
        // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
        let n = unsafe { libc::proc_pidinfo(std::process::id() as libc::c_int, libc::PROC_PIDTASKINFO, 0, (&mut info as *mut libc::proc_taskinfo).cast(), size) };
        (n == size).then_some(info.pti_resident_size)
    }
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        // SAFETY: sysconf reads a constant.
        Some(pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    None
}

/// The process's peak resident size so far, in bytes (`getrusage`).
fn peak() -> u64 {
    // SAFETY: getrusage writes one rusage through a valid pointer.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let max = usage.ru_maxrss as u64;
    // Bytes on macOS, KiB on Linux.
    if cfg!(target_os = "macos") {
        max
    } else {
        max * 1024
    }
}

/// This thread's CPU time.
fn cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Watch the process's resident size from a thread of its own while `work` runs: abort the
/// process once it grows past [`MEMORY_ABORT`]. Returns what `work` returned and the most the
/// resident size grew (sampled every millisecond) and the peak grew (`getrusage`, which a test
/// before this one may already have raised: a lower bound).
fn memory_watched<T>(what: &str, work: impl FnOnce() -> T) -> (T, u64) {
    let before = (resident().unwrap_or(0), peak());
    let done = Arc::new(AtomicBool::new(false));
    let memory = {
        let (done, what) = (done.clone(), what.to_string());
        std::thread::spawn(move || {
            let mut most = 0;
            while !done.load(Ordering::Relaxed) {
                if let Some(now) = resident() {
                    let grew = now.saturating_sub(before.0);
                    most = most.max(grew);
                    if grew > MEMORY_ABORT {
                        eprintln!("{what}: the process grew {} MB while loading; aborting", grew >> 20);
                        std::process::abort();
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            most
        })
    };
    let answer = work();
    done.store(true, Ordering::Relaxed);
    let sampled = memory.join().unwrap();
    (answer, sampled.max(peak().saturating_sub(before.1)))
}

/// Compile `text` on a thread of its own, under both watchdogs: the error and the CPU time it
/// took, and how much it grew the process's resident size.
fn compile_watched(what: &str, text: String) -> (Result<(), CircuitError>, Duration, u64) {
    assert!(text.len() <= MAX_DOCUMENT_BYTES, "{what}: {} bytes", text.len());
    let ((result, took), grew) = memory_watched(what, || {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let start = cpu();
            let result = Circuit::compile(&text).map(drop);
            drop(tx.send((result, cpu() - start)));
        });
        match rx.recv_timeout(WALL) {
            Ok(answer) => answer,
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("{what}: still loading at the watchdog's {WALL:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: failed (its own panic is above)"),
        }
    });
    (result, took, grew)
}

/// Refused before loading: within the memory and time bounds, and a lint problem naming a place.
/// Every reason it isn't, or its problems.
fn refusal(what: &str, text: String, kind: &str) -> Result<Vec<String>, String> {
    let (result, took, grew) = compile_watched(what, text);
    println!("{what}: {:?} in {took:?} cpu, resident +{} KB", result.as_ref().err().map(CircuitError::kind), grew >> 10);
    let mut why = Vec::new();
    if grew >= PEAK_GROWTH {
        why.push(format!("the resident size grew {} MB", grew >> 20));
    }
    if cfg!(not(debug_assertions)) && took >= PER_LOAD {
        why.push(format!("took {took:?}"));
    }
    let problems = match result {
        Err(CircuitError::Lint(problems)) => problems,
        Err(other) => {
            why.push(format!("refused, but by {} rather than the pre-load check", other.kind()));
            Vec::new()
        }
        Ok(()) => {
            why.push("compiled".into());
            Vec::new()
        }
    };
    if !problems.iter().any(|p| p.starts_with("line ") && p.contains(kind)) {
        why.push(format!("no pre-load problem: {problems:?}"));
    }
    if why.is_empty() {
        Ok(problems)
    } else {
        Err(format!("{what}: {}", why.join("; ")))
    }
}

#[track_caller]
fn refused_before_loading(what: &str, text: String, kind: &str) -> Vec<String> {
    refusal(what, text, kind).unwrap_or_else(|why| panic!("{why}"))
}

/// The shape: `s0: &s0 <a scalar of `bytes`>`, then `sN: &sN [*s(N-1), …]` with `fanout`
/// aliases each, `levels` deep (fanout^levels copies of the scalar once built).
fn aliased_scalar(bytes: usize, fanout: usize, levels: usize) -> String {
    let mut text = format!("{CIRCUIT}s0: &s0 {}\n", "x".repeat(bytes));
    for n in 1..=levels {
        text += &format!("s{n}: &s{n} [{}]\n", vec![format!("*s{}", n - 1); fanout].join(", "));
    }
    text
}

#[test]
fn a_long_scalar_aliased_ten_thousand_to_a_million_times_is_refused_before_it_is_built() {
    let _serial = serial();
    let anchors = "an anchor or an alias";
    let mut failed = Vec::new();
    for (what, text) in [
        ("a 50 KB scalar, 10 × 3 (10³ copies)", aliased_scalar(50_000, 10, 3)),
        ("a 50 KB scalar, 10 × 4 (10⁴ copies)", aliased_scalar(50_000, 10, 4)),
        ("a 60 KB scalar, 10 × 5 (10⁵ copies)", aliased_scalar(60_000, 10, 5)),
        ("a 60 KB scalar, 10 × 6 (10⁶ copies)", aliased_scalar(60_000, 10, 6)),
    ] {
        // Each one, so a red run reaches the larger ones (the memory watchdog stops it there).
        if let Err(why) = refusal(what, text, anchors) {
            failed.push(why);
        }
    }
    // The same through `<<` merge keys: each mapping merges the one before, ten times over.
    let mut merges = format!("{CIRCUIT}m0: &m0 {{k: {}}}\n", "x".repeat(50_000));
    for n in 1..=4 {
        let keys: Vec<String> = (0..10).map(|i| format!("a{i}: {{<<: *m{}}}", n - 1)).collect();
        merges += &format!("m{n}: &m{n} {{{}}}\n", keys.join(", "));
    }
    if let Err(why) = refusal("a 50 KB scalar, merged 10 × 4", merges, anchors) {
        failed.push(why);
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn a_document_that_alias_expands_to_a_million_nodes_is_refused_before_it_is_built() {
    let _serial = serial();
    // At most 64 KiB: an anchor of 1,000 items aliased just under electricity-yaml's
    // 1,000,000-node limit, and a merge key per mapping, each merging the same anchored mapping of
    // 1,000 pairs, past it.
    let items = vec!["x"; 1_000].join(", ");
    let aliases = vec!["*a"; 998].join(", ");
    refused_before_loading("aliases", format!("{CIRCUIT}bomb: &a [{items}]\nboom: [{aliases}]\n"), "an anchor or an alias");
    let pairs: String = (0..1_000).map(|i| format!("k{i}: v, ")).collect();
    let merges: String = (0..999).map(|i| format!("  m{i}: {{<<: *b}}\n")).collect();
    refused_before_loading("merge keys", format!("{CIRCUIT}bomb: &b {{{pairs}}}\nboom:\n{merges}"), "an anchor or an alias");
}

#[test]
fn a_document_of_more_nodes_than_the_cap_is_refused_before_it_is_built() {
    let _serial = serial();
    // No aliases at all: 64 KiB of one-character items, counted on the event stream.
    let items = vec!["x"; 20_000].join(",");
    refused_before_loading("20,000 items", format!("{CIRCUIT}many: [{items}]\n"), "more than 2048 nodes");
    // Nesting as deep as 64 KiB allows.
    let depth = (MAX_DOCUMENT_BYTES - CIRCUIT.len() - 16) / 2;
    let deep = format!("{CIRCUIT}deep: {}{}\n", "[".repeat(depth), "]".repeat(depth));
    let (result, took, grew) = compile_watched("nesting", deep);
    println!("nesting {depth} deep: {:?} in {took:?} cpu, peak +{} KB", result.as_ref().err().map(CircuitError::kind), grew >> 10);
    assert!(result.is_err(), "nesting {depth} deep compiled");
    assert!(grew < PEAK_GROWTH, "nesting: the peak resident size grew {} MB", grew >> 20);
    #[cfg(not(debug_assertions))]
    assert!(took < PER_LOAD, "nesting: {took:?}");
}

#[test]
fn the_memory_watchdog_sees_an_allocation() {
    let _serial = serial();
    assert!(resident().is_some_and(|r| r > 0) || cfg!(not(any(target_os = "macos", target_os = "linux"))));
    // 96 MB the optimiser can't drop, written so it is resident.
    let ((), grew) = memory_watched("an allocation", || {
        let block = std::hint::black_box(vec![1u8; 96 << 20]);
        std::thread::sleep(Duration::from_millis(20));
        drop(block);
    });
    assert!(grew >= 64 << 20, "the watchdog saw {} KB", grew >> 10);
}
