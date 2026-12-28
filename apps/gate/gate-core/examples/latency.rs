//! Percentile latency harness for the gate-core pipeline.
//!
//! Runs N iterations per corpus case, reports p50/p90/p99 of wall-clock time
//! and of the measuring thread's CPU time, and exits non-zero if a *gating*
//! case misses the latency budget (p50 < 5ms, p99 < 25ms). The budget is
//! judged on wall time; CPU time is reported alongside because on a loaded
//! machine wall-time tails are dominated by scheduler preemption, not by the
//! engine. The pathological case is reported but never gates.
//!
//! Run with:
//!   cargo run --release --manifest-path apps/gate/Cargo.toml -p gate-core --example latency
//!
//! The cases run the built-in policies as they are: personal names off (an opt-in).
//! `LATENCY_NAMES_AB=1` adds the personal-name overhead: each case
//! whose policy reads sensitive data, judged with `signals.names` on and off in alternating
//! iterations, the CPU p50 of each (the measuring thread's CPU time per call), in 5 runs; the
//! delta is the median of the 5 runs' differences (target ≤ +0.15 ms on the 10 KB cases),
//! and the load average is printed at the start and the end.
//!
//! `LATENCY_ONLY=<substring>` runs only the cases whose name contains it.

use std::hint::black_box;
use std::time::Instant;

use gate_core::{bench_pack, builtin_policy, process_with_rule_pack, RulePack};

#[path = "../benches/corpus.rs"]
mod corpus;

const ITERATIONS: usize = 10_000;
const WARMUP_ITERATIONS: usize = 100;
const P50_BUDGET_MS: f64 = 5.0;
const P99_BUDGET_MS: f64 = 25.0;
/// Personal names: interleaved names on/off runs, iterations per run and policy, and
/// the target for the median delta on the 10 KB cases.
///
/// `names_long@aam.user` is reported, not gated: names on also obfuscates its ~300 names there (as
/// measured in phase 1), so its delta is the cost of obfuscating them, not the detector's.
const AB_RUNS: usize = 5;
const AB_ITERATIONS: usize = 2_000;
const NAMES_DELTA_MS: f64 = 0.15;
const TEN_KB: usize = 10_000;
const REPORTED_ONLY: &str = "names_long@aam.user";

/// Linear-interpolated percentile over an already-sorted sample set.
fn percentile(sorted: &[f64], pct: f64) -> f64 {
    let rank = (pct / 100.0) * (sorted.len() - 1) as f64;
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;
    if lower == upper {
        sorted[lower]
    } else {
        let frac = rank - lower as f64;
        sorted[lower] + (sorted[upper] - sorted[lower]) * frac
    }
}

/// The 1-minute load average.
fn load_average() -> f64 {
    let mut load = [0f64; 3];
    // SAFETY: `load` is a valid, writable array of three doubles for the duration of the call.
    unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    load[0]
}

/// CPU time consumed by the calling thread, in milliseconds.
fn thread_cpu_ms() -> f64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    ts.tv_sec as f64 * 1000.0 + ts.tv_nsec as f64 / 1_000_000.0
}

fn main() {
    let mut cases = corpus::corpus();
    if let Ok(only) = std::env::var("LATENCY_ONLY") {
        cases.retain(|case| case.name.contains(only.as_str()));
    }
    let mut gate_failed = false;

    println!(
        "{:<26} {:>7} {:>9} {:>9} {:>9}   {:>9} {:>9} {:>9}  gating",
        "case", "bytes", "p50 ms", "p90 ms", "p99 ms", "cpu p50", "cpu p90", "cpu p99"
    );

    for case in &cases {
        let policy = builtin_policy(case.policy).expect("built-in policy");
        let pack = (case.pack_rules > 0).then(|| RulePack::compile(&bench_pack(case.pack_rules)).expect("bench pack compiles"));
        for _ in 0..WARMUP_ITERATIONS {
            black_box(process_with_rule_pack(black_box(&case.prompt), &policy, pack.as_ref()));
        }

        let mut wall = Vec::with_capacity(ITERATIONS);
        let mut cpu = Vec::with_capacity(ITERATIONS);
        for _ in 0..ITERATIONS {
            let cpu_start = thread_cpu_ms();
            let start = Instant::now();
            black_box(process_with_rule_pack(black_box(&case.prompt), &policy, pack.as_ref()));
            wall.push(start.elapsed().as_secs_f64() * 1000.0);
            cpu.push(thread_cpu_ms() - cpu_start);
        }
        wall.sort_by(|a, b| a.partial_cmp(b).unwrap());
        cpu.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let p50 = percentile(&wall, 50.0);
        let p99 = percentile(&wall, 99.0);
        println!(
            "{:<26} {:>7} {:>9.3} {:>9.3} {:>9.3}   {:>9.3} {:>9.3} {:>9.3}  {}",
            case.name,
            case.prompt.len(),
            p50,
            percentile(&wall, 90.0),
            p99,
            percentile(&cpu, 50.0),
            percentile(&cpu, 90.0),
            percentile(&cpu, 99.0),
            case.gating
        );

        if case.gating {
            if p50 >= P50_BUDGET_MS {
                eprintln!("FAIL: {} p50 {:.3}ms >= {:.1}ms budget", case.name, p50, P50_BUDGET_MS);
                gate_failed = true;
            }
            if p99 >= P99_BUDGET_MS {
                eprintln!("FAIL: {} p99 {:.3}ms >= {:.1}ms budget", case.name, p99, P99_BUDGET_MS);
                gate_failed = true;
            }
        }
    }

    if std::env::var("LATENCY_NAMES_AB").is_ok_and(|v| v == "1") {
        names_ab(&cases);
    }

    if gate_failed {
        std::process::exit(1);
    }
}

/// Names on vs off: per case, `AB_RUNS` runs; in each run the two
/// policies alternate per iteration, so load drifts hit both, and each call is timed in the
/// thread's CPU time. The runs go round all cases in turn. The delta is the median over the runs of
/// (p50 on − p50 off).
fn names_ab(cases: &[corpus::Case]) {
    let load_start = load_average();
    let ab: Vec<(&corpus::Case, gate_core::Policy, gate_core::Policy, Option<RulePack>)> = cases
        .iter()
        .filter_map(|case| {
            // The built-in policies run no name detection (an opt-in): `on` turns it on.
            let mut on = builtin_policy(case.policy).expect("built-in policy");
            if !on.signal_toggles.sensitive {
                return None;
            }
            on.signal_toggles.names = true;
            let mut off = on.clone();
            off.signal_toggles.names = false;
            let pack = (case.pack_rules > 0).then(|| RulePack::compile(&bench_pack(case.pack_rules)).expect("bench pack compiles"));
            Some((case, on, off, pack))
        })
        .collect();
    let mut deltas: Vec<Vec<(f64, f64)>> = vec![Vec::new(); ab.len()];
    for _ in 0..AB_RUNS {
        for (k, (case, on, off, pack)) in ab.iter().enumerate() {
            let (mut on_cpu, mut off_cpu) = (Vec::with_capacity(AB_ITERATIONS), Vec::with_capacity(AB_ITERATIONS));
            for i in 0..AB_ITERATIONS + WARMUP_ITERATIONS {
                for (policy, samples) in [(on, &mut on_cpu), (off, &mut off_cpu)] {
                    let start = thread_cpu_ms();
                    black_box(process_with_rule_pack(black_box(&case.prompt), policy, pack.as_ref()));
                    if i >= WARMUP_ITERATIONS {
                        samples.push(thread_cpu_ms() - start);
                    }
                }
            }
            on_cpu.sort_by(|a, b| a.partial_cmp(b).unwrap());
            off_cpu.sort_by(|a, b| a.partial_cmp(b).unwrap());
            deltas[k].push((percentile(&on_cpu, 50.0), percentile(&off_cpu, 50.0)));
        }
    }
    let load_end = load_average();
    println!(
        "\n{:<26} {:>7} {:>9} {:>9}  {:<44} {:>9}",
        "names on/off (cpu p50)", "bytes", "on ms", "off ms", "delta ms per run", "median"
    );
    let mut worst: Option<(f64, &str)> = None;
    for ((case, ..), runs) in ab.iter().zip(&deltas) {
        let mut d: Vec<f64> = runs.iter().map(|(a, b)| a - b).collect();
        let per_run = d.iter().map(|x| format!("{x:+.3}")).collect::<Vec<_>>().join(" ");
        d.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median = d[d.len() / 2];
        let mid = |i: usize| {
            let mut v: Vec<f64> = runs.iter().map(|r| if i == 0 { r.0 } else { r.1 }).collect();
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        };
        println!("{:<26} {:>7} {:>9.3} {:>9.3}  {:<44} {:>+9.3}", case.name, case.prompt.len(), mid(0), mid(1), per_run, median);
        // The 10 KB cases: the gating ones of 10 KB (the pathological 50 KB case never gates), but
        // the names case, whose delta includes obfuscating its names (reported).
        let gated = case.gating && case.name != REPORTED_ONLY && (TEN_KB..2 * TEN_KB).contains(&case.prompt.len());
        if gated && worst.is_none_or(|(w, _)| median > w) {
            worst = Some((median, case.name));
        }
    }
    if let Some((median, name)) = worst {
        println!(
            "\nnames-v1 S/L (A4): largest median delta on the 10 KB cases {median:+.3} ms ({name}; {}, <= +{NAMES_DELTA_MS} ms CPU p50; \
             median of {AB_RUNS} interleaved runs of {AB_ITERATIONS} iterations; {REPORTED_ONLY} reported, not gated); \
             load average {load_start:.2} at the start, {load_end:.2} at the end",
            if median <= NAMES_DELTA_MS { "met" } else { "MISSED" }
        );
    }
}
