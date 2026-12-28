//! The latency job (Circuitry phase 1): what the circuit stage adds to judging, per segment and
//! per request, against the latency budget (p50 < 5 ms, p99 < 25 ms; docs/aam-plugin.md §7).
//!
//! `cargo run --release -p aam-core --features circuit --example circuit_latency [-- --check]`
//!
//! Each sample is a pair, the fixed pipeline's judgment and the circuit's of the same prompt, in
//! alternating order (fixed first, then the circuit first, from one pair to the next and for each
//! prompt from one pass over its class to the next), so neither gains from caches the other has
//! just warmed. CPU time (this thread's) is the engine's cost;
//! wall time is printed beside it, and on a busy machine its p99 is preemption. The runner's load
//! average is printed with the figures.
//!
//! `--check` exits with 1 when the circuit adds more than the limit to a segment at p50 in CPU
//! time (the median of the paired differences), for any gating size or per segment of the
//! 21-segment request; when it adds more than a loose wall-time tripwire (the larger of 4× the
//! wall limit and 2% of the class's fixed wall p50: a sleep or a blocking call, never preemption);
//! or when the circuit takes a prompt up to 10 KB over the budget that the fixed pipeline keeps.
//! The limit is 50 µs scaled by the machine ([`aam_core::circuit::added_p50_limit`]: the fixed
//! pipeline's short-prompt p50 against the reference machine's 155 µs, never below 1), the same
//! for every size, so a cost that grows with the segment shows; CPU time against the CPU scale,
//! wall time against the wall scale. A run that fails is run twice more, and the check gates on
//! the median of the three. Bounded: a fixed number of iterations, a few seconds per run in a
//! release build.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aam_core::circuit::{added_p50_limit, Circuit, CircuitStage};
use aam_core::engine::{GateCore, Stage};
use aam_core::providers::transform_request;
use aam_core::{Endpoint, Engine, EngineConfig, Pipeline, PipelineConfig, Role};
use serde_json::json;

#[path = "../../../gate/gate-core/benches/corpus.rs"]
#[allow(dead_code)]
mod corpus;

const WARMUP: usize = 20;
const ITERATIONS: usize = 200;
const REQUEST_ITERATIONS: usize = 200;
/// The segments the request below judges.
const REQUEST_SEGMENTS: f64 = 21.0;
const BUDGET_P50: Duration = Duration::from_millis(5);
const BUDGET_P99: Duration = Duration::from_millis(25);

/// This thread's CPU time.
fn cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// (cpu, wall) of one call.
fn time(f: impl FnOnce()) -> (Duration, Duration) {
    let (c, w) = (cpu(), Instant::now());
    f();
    (cpu() - c, w.elapsed())
}

fn pct(sorted: &[Duration], q: f64) -> Duration {
    sorted[((sorted.len() - 1) as f64 * q).round() as usize]
}

#[derive(Default)]
struct Samples {
    fixed_cpu: Vec<Duration>,
    circuit_cpu: Vec<Duration>,
    fixed_wall: Vec<Duration>,
    circuit_wall: Vec<Duration>,
    /// circuit - fixed, per pair, in µs: CPU, and wall (a wait costs no CPU).
    added: Vec<f64>,
    added_wall: Vec<f64>,
}

/// One size's figures: the added p50s (CPU, wall; µs), the (cpu p50, cpu p99) of the fixed
/// pipeline and of the circuit, and the fixed pipeline's wall p50.
struct Report {
    added: f64,
    added_wall: f64,
    fixed: (Duration, Duration),
    circuit: (Duration, Duration),
    fixed_wall: Duration,
}

impl Samples {
    fn push(&mut self, fixed: (Duration, Duration), circuit: (Duration, Duration)) {
        self.fixed_cpu.push(fixed.0);
        self.fixed_wall.push(fixed.1);
        self.circuit_cpu.push(circuit.0);
        self.circuit_wall.push(circuit.1);
        self.added.push(circuit.0.as_secs_f64() * 1e6 - fixed.0.as_secs_f64() * 1e6);
        self.added_wall.push(circuit.1.as_secs_f64() * 1e6 - fixed.1.as_secs_f64() * 1e6);
    }

    /// One line, and its figures.
    fn report(&mut self, what: &str) -> Report {
        for v in [&mut self.fixed_cpu, &mut self.circuit_cpu, &mut self.fixed_wall, &mut self.circuit_wall] {
            v.sort();
        }
        self.added.sort_by(f64::total_cmp);
        self.added_wall.sort_by(f64::total_cmp);
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        let added_p50 = self.added[(self.added.len() - 1) / 2];
        let added_wall_p50 = self.added_wall[(self.added_wall.len() - 1) / 2];
        println!(
            "{what:<34} cpu p50 {:>7.3} -> {:>7.3} ms, p99 {:>7.3} -> {:>7.3} ms | wall p50 {:>7.3} -> {:>7.3} ms, p99 {:>7.3} -> {:>7.3} ms | added p50 {:>+7.1} µs cpu, {:>+7.1} µs wall",
            ms(pct(&self.fixed_cpu, 0.5)),
            ms(pct(&self.circuit_cpu, 0.5)),
            ms(pct(&self.fixed_cpu, 0.99)),
            ms(pct(&self.circuit_cpu, 0.99)),
            ms(pct(&self.fixed_wall, 0.5)),
            ms(pct(&self.circuit_wall, 0.5)),
            ms(pct(&self.fixed_wall, 0.99)),
            ms(pct(&self.circuit_wall, 0.99)),
            added_p50,
            added_wall_p50,
        );
        Report {
            added: added_p50,
            added_wall: added_wall_p50,
            fixed: (pct(&self.fixed_cpu, 0.5), pct(&self.fixed_cpu, 0.99)),
            circuit: (pct(&self.circuit_cpu, 0.5), pct(&self.circuit_cpu, 0.99)),
            fixed_wall: pct(&self.fixed_wall, 0.5),
        }
    }
}

/// The limits (µs at p50): CPU time's, scaled by the fixed pipeline's CPU p50, and wall time's,
/// scaled by its wall p50.
#[derive(Clone, Copy)]
struct Limit {
    cpu: f64,
    wall: f64,
}

/// The wall-time tripwire for a class whose fixed wall p50 is `fixed_wall` (µs): the larger of 4×
/// the wall limit and 2% of the class's own time. Loose: it catches a sleep or a blocking call,
/// never preemption.
fn tripwire(limit: Limit, fixed_wall: f64) -> f64 {
    (4.0 * limit.wall).max(0.02 * fixed_wall)
}

/// One gated figure of one run: what the circuit adds at p50 (µs), CPU and wall, the wall
/// tripwire's scale (the fixed wall p50, µs), and whether the budget held.
#[derive(Clone)]
struct Gated {
    what: String,
    added: f64,
    added_wall: f64,
    fixed_wall: f64,
    /// `Some(why)` when the circuit takes the class over the budget the fixed pipeline keeps.
    over_budget: Option<String>,
}

/// One run of the job: its gated figures and its limit.
struct Figures {
    gated: Vec<Gated>,
    limit: Limit,
}

/// The 1-, 5- and 15-minute load averages, where the platform has them.
fn load_average() -> String {
    let mut load = [0f64; 3];
    // SAFETY: getloadavg writes at most 3 doubles through a valid pointer.
    let n = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    match n {
        3 => format!("{:.2} {:.2} {:.2}", load[0], load[1], load[2]),
        _ => "unknown".into(),
    }
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[(v.len() - 1) / 2]
}

/// The failures of `runs` (one, or three after a failure), each figure gated on its median over
/// the runs: CPU time strictly against the limit, wall time against the tripwire.
fn failures(runs: &[Figures]) -> Vec<String> {
    let mut out = Vec::new();
    let limit = Limit { cpu: median(runs.iter().map(|r| r.limit.cpu).collect()), wall: median(runs.iter().map(|r| r.limit.wall).collect()) };
    for (i, first) in runs[0].gated.iter().enumerate() {
        let of = |f: fn(&Gated) -> f64| median(runs.iter().map(|r| f(&r.gated[i])).collect());
        let (added, added_wall, fixed_wall) = (of(|g| g.added), of(|g| g.added_wall), of(|g| g.fixed_wall));
        let what = &first.what;
        if added > limit.cpu {
            out.push(format!("{what}: the circuit adds {added:.1} µs cpu at p50 (limit {:.1} µs)", limit.cpu));
        }
        let trip = tripwire(limit, fixed_wall);
        if added_wall > trip {
            out.push(format!("{what}: the circuit adds {added_wall:.1} µs wall at p50 (tripwire {trip:.1} µs)"));
        }
        // Over the budget in most runs.
        let over: Vec<&String> = runs.iter().filter_map(|r| r.gated[i].over_budget.as_ref()).collect();
        if over.len() * 2 > runs.len() {
            out.push(over[0].clone());
        }
    }
    out
}

/// One run: every class, then the request; printed as it goes.
fn measure(policy: &aam_core::engine::Policy, stage: &CircuitStage, classes: &BTreeMap<&str, Vec<String>>) -> Figures {
    println!("load average: {}", load_average());
    let mut reports = Vec::new();
    for (class, prompts) in classes {
        let mut s = Samples::default();
        for i in 0..WARMUP + ITERATIONS {
            let (k, pass) = (i % prompts.len(), i / prompts.len());
            let prompt = &prompts[k];
            let fixed = || time(|| drop(GateCore.judge(prompt, Role::User, policy)));
            let circuit = || time(|| drop(stage.judge(prompt, Role::User, policy)));
            // Alternate the order, so neither side gains from caches the other has just warmed:
            // from one pair to the next, and for each prompt from one pass to the next.
            let (f, c) = if (k + pass) % 2 == 0 {
                let f = fixed();
                (f, circuit())
            } else {
                let c = circuit();
                (fixed(), c)
            };
            if i >= WARMUP {
                s.push(f, c);
            }
        }
        reports.push((*class, s.report(&format!("segment, {class}"))));
    }
    // The machine's scale: its fixed short-prompt p50 against the reference machine's, in CPU
    // time for the CPU gate and in wall time for the wall tripwire.
    let short = reports.iter().find(|(c, _)| c.starts_with("short")).map(|(_, r)| (r.fixed.0, r.fixed_wall)).unwrap_or_default();
    let us = |d: Duration| d.as_secs_f64() * 1e6;
    let limit = Limit { cpu: us(added_p50_limit(short.0)), wall: us(added_p50_limit(short.1)) };
    println!(
        "limit: +{:.1} µs cpu per segment at p50 (50 µs scaled by the fixed short-prompt cpu p50, {:.1} µs); wall tripwire: the larger of 4 × {:.1} µs and 2% of the class's fixed wall p50",
        limit.cpu,
        us(short.0),
        limit.wall,
    );
    let mut gated = Vec::new();
    for (class, r) in &reports {
        let Report { fixed: (f50, f99), circuit: (c50, c99), .. } = *r;
        if class.starts_with("long") {
            continue;
        }
        let within = |p50: Duration, p99: Duration| p50 <= BUDGET_P50 && p99 <= BUDGET_P99;
        let over_budget = match (within(f50, f99), within(c50, c99)) {
            (true, false) => Some(format!(
                "{class}: the circuit takes cpu p50 {c50:?}, p99 {c99:?} over the budget ({BUDGET_P50:?} / {BUDGET_P99:?})"
            )),
            (false, _) => {
                println!("  note: the fixed pipeline itself is over the budget for {class} on this machine");
                None
            }
            (true, true) => None,
        };
        gated.push(Gated { what: class.to_string(), added: r.added, added_wall: r.added_wall, fixed_wall: us(r.fixed_wall), over_budget });
    }

    // What the safe design copies per run (an earlier prototype's arena borrowed both): the segment into an
    // `Arc<str>` and the policy into an `Arc<Policy>`.
    for (label, text) in [("short", "Summarize the attached notes for the team."), ("10 KB", &*"x".repeat(10_240))] {
        let n = 2_000;
        let (c, _) = time(|| {
            for _ in 0..n {
                let owned: (Arc<str>, Arc<aam_core::engine::Policy>) = (Arc::from(text), Arc::new(policy.clone()));
                std::hint::black_box(owned);
            }
        });
        println!("safe-design copies, {label:<6} segment + policy: {:.2} µs per run", c.as_secs_f64() * 1e6 / f64::from(n));
    }

    // A whole request, of a usual shape: 10 rounds of a user turn (~1.5 KB),
    // an assistant reply and a tool result (~2 KB, with an email and a fake key), then a last
    // turn: 21 judged segments, ~38 KB. A fresh session per iteration (no judgment cache).
    let prompt_of = |bytes: usize| {
        let unit = "Please summarize the quarterly report and highlight any changes in customer churn compared to last quarter. \
                    Contact jane@example.com about the numbers; the staging key is sk-test-CANARY-0123456789abcdef0123456789abcdef. ";
        unit.repeat(bytes / unit.len() + 1)[..bytes].to_string()
    };
    let mut messages = Vec::new();
    for i in 0..10 {
        messages.push(json!({"role": "user", "content": format!("Turn {i}: {}", prompt_of(1_500))}));
        messages.push(json!({"role": "assistant", "content": [{"type": "text", "text": "Reading the file."},
            {"type": "tool_use", "id": format!("toolu_{i}"), "name": "Read", "input": {"path": format!("src/file_{i}.rs")}}]}));
        messages.push(json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": format!("toolu_{i}"), "content": prompt_of(2_000)}]}));
    }
    messages.push(json!({"role": "user", "content": "Now write the summary."}));
    let body = json!({"model": "claude-opus-5-5", "max_tokens": 1024, "system": "You are a careful assistant.", "messages": messages});
    let bytes = serde_json::to_string(&body).unwrap().len();
    let config = Arc::new(PipelineConfig::default());
    let fixed_engine = Arc::new(Engine::new(&EngineConfig::default()).unwrap());
    let circuit_engine = Arc::new(
        Engine::with_stages(&EngineConfig::default(), Box::new(CircuitStage::new(Circuit::builtin(), Arc::new(GateCore)))).unwrap(),
    );
    let run = |engine: &Arc<Engine>| {
        let p = Pipeline::shared(engine.clone(), config.clone());
        let mut b = body.clone();
        drop(transform_request(Endpoint::AnthropicMessages, &mut b, &p));
        b
    };
    assert_eq!(run(&fixed_engine), run(&circuit_engine), "the circuit sends what the fixed pipeline sends");
    let mut s = Samples::default();
    for i in 0..WARMUP + REQUEST_ITERATIONS {
        let (f, c) = if i % 2 == 0 {
            let f = time(|| drop(run(&fixed_engine)));
            (f, time(|| drop(run(&circuit_engine))))
        } else {
            let c = time(|| drop(run(&circuit_engine)));
            (time(|| drop(run(&fixed_engine))), c)
        };
        if i >= WARMUP {
            s.push(f, c);
        }
    }
    let r = s.report(&format!("request, 21 segments, {} KB", bytes / 1024));
    let (per, per_wall) = (r.added / REQUEST_SEGMENTS, r.added_wall / REQUEST_SEGMENTS);
    println!("added per segment in the request: {per:.1} µs cpu, {per_wall:.1} µs wall");
    gated.push(Gated {
        what: "request, per segment".into(),
        added: per,
        added_wall: per_wall,
        fixed_wall: us(r.fixed_wall) / REQUEST_SEGMENTS,
        over_budget: None,
    });
    println!("load average: {}", load_average());
    Figures { gated, limit }
}

fn main() {
    let check = std::env::args().any(|a| a == "--check");
    let engine = Engine::new(&EngineConfig::default()).unwrap();
    let policies = engine.policies();
    let policy = policies.policy(Role::User);
    let stage = CircuitStage::new(Circuit::builtin(), Arc::new(GateCore));

    let cases = corpus::corpus();
    let mut classes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for case in &cases {
        let class = match case.prompt.len() {
            0..=1_000 => "short (<= 1 KB)",
            1_001..=12_000 => "10 KB",
            _ => "long (> 12 KB, not gating)",
        };
        classes.entry(class).or_default().push(case.prompt.clone());
    }
    println!("circuit {}  ({ITERATIONS} iterations per class, {WARMUP} warm-ups)", Circuit::builtin().identity());
    let mut runs = vec![measure(policy, &stage, &classes)];
    if !check {
        return;
    }
    let mut failed = failures(&runs);
    if !failed.is_empty() {
        for f in &failed {
            println!("run 1 failed: {f}; running twice more, to gate on the median of three");
        }
        for n in 2..=3 {
            println!("--- run {n}");
            runs.push(measure(policy, &stage, &classes));
        }
        failed = failures(&runs);
    }
    if failed.is_empty() {
        println!("check: ok{}", if runs.len() > 1 { " (the median of three runs)" } else { "" });
    } else {
        for f in &failed {
            eprintln!("check failed: {f}");
        }
        std::process::exit(1);
    }
}
