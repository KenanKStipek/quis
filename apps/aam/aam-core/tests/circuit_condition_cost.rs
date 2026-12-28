//! What a lint-clean circuit can cost (docs/aam-plugin.md §7).
//!
//! - **Refused**, in any build: every probe that cost seconds to hours (regex calls, bodies that
//!   scan the state, Mustache templates in `params`, whole-state reads), and every row of the
//!   costliest shapes once it goes over the circuit's budget. What a document makes the loader
//!   build (aliases, merge keys) is `circuit_document_bombs.rs`'s, under a memory watchdog.
//! - **Bounded**, measured in an optimised build only (`circuit-checks.sh cost`): the costliest
//!   circuits the lint accepts, judged on a synthetic worst-case state (every judgment
//!   [`MAX_SHADOW_SIGNALS`] distinct names of 64 bytes), cost at most [`PER_SEGMENT_STEPS`] times
//!   what the built-in circuit's one step costs on the same state, each run timed between two of
//!   those (CPU time). The ratio holds under load, where a thread's CPU time grows 3× as it moves
//!   to the efficiency cores of a busy Mac; the absolute figures are printed beside it (about
//!   4 ms for the costliest, 70 µs for the built-in circuit, on an M2 Max). Each row runs on a
//!   thread of its own under a watchdog that fails it at its budget instead of waiting for it.

#![cfg(feature = "circuit")]

use std::collections::BTreeMap;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use aam_core::circuit::{
    Circuit, CircuitError, CircuitStage, MAX_COMPREHENSIONS, MAX_CONDITION_BYTES, MAX_DOCUMENT_BYTES, MAX_EFFECTS,
    MAX_LOOP_NODES, MAX_SHADOW_SIGNALS,
};
use aam_core::engine::{Action, EngineError, GateCore, Judgment, Policy, Stage};
use aam_core::Role;

/// The most a lint-clean circuit may cost to judge one segment on the synthetic worst-case state,
/// in an optimised build: its own work and its engine's judgments (each a clone of 256 names), in
/// units of the built-in circuit's one step on the same state (about 70 µs on an M2 Max).
const PER_SEGMENT_STEPS: f64 = 70.0;
/// The watchdog's unit: the most one step of the built-in circuit may take on a machine and load
/// the test still means something on.
const STEP_BUDGET: Duration = Duration::from_millis(1);
/// The most a circuit may take to load and compile, or a document to be refused.
const PER_LOAD: Duration = Duration::from_millis(250);
/// Judgments per row: the median is the figure.
const RUNS: usize = 21;
/// The watchdog's wall-clock budget for a row, against its CPU budget: preemption on a busy
/// machine, never a slow circuit.
const WALL_SLACK: u32 = 20;

/// The judge step at `name`.
fn judge(name: &str, indent: &str) -> String {
    format!("{indent}- type: tool\n{indent}  name: {name}\n{indent}  provider: am_judge\n{indent}  params:\n{indent}    segment: {{from: input.segment}}\n")
}

/// `judges` judge steps (`j0`, `j1`, …), then one `if` per condition (each with no branch, so
/// every condition runs); the output is `j0`'s judgment.
fn circuit(judges: usize, conditions: &[String]) -> String {
    let mut effects: String = (0..judges).map(|i| judge(&format!("j{i}"), "  ")).collect();
    for (i, expr) in conditions.iter().enumerate() {
        assert!(!expr.contains('\''), "an expr goes in a single-quoted YAML scalar");
        effects += &format!("  - type: if\n    name: c{i}\n    if: {{mode: cel, strict: true, expr: '{expr}'}}\n    then: []\n");
    }
    format!(
        "version: \"t/1\"\ninterface:\n  inputs:\n    segment: {{type: string, required: true}}\n  outputs:\n    verdict: {{path: prime.j0.value.verdict, type: string}}\neffects:\n{effects}"
    )
}

/// `j<i>`'s signals.
fn signals(i: usize) -> String {
    format!("state.prime.j{i}.value.signals")
}

/// `clause(i)` for i = 0, 1, … joined by `op`, as many as fit in one condition.
fn fill(op: &str, clause: impl Fn(usize) -> String) -> String {
    let mut expr = clause(0);
    for i in 1.. {
        let next = format!("{expr} {op} {}", clause(i));
        if next.len() > MAX_CONDITION_BYTES {
            break;
        }
        expr = next;
    }
    expr
}

fn policy() -> Policy {
    gate_core::builtin_policy("aam.user").unwrap()
}

/// Judges every text as allowed with the most signals the shadow state holds: distinct names of
/// the longest allowed length (64 bytes), the same for every step (so equal lists compare to the
/// end).
struct ManySignals(Vec<String>);

impl ManySignals {
    fn new() -> ManySignals {
        ManySignals((0..MAX_SHADOW_SIGNALS).map(|i| format!("pattern.p{i:03}{}", "x".repeat(52))).collect())
    }
}

impl Stage for ManySignals {
    fn judge(&self, text: &str, _: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        Ok(Judgment {
            action: Action::Allow,
            signals: self.0.clone(),
            output: text.into(),
            map: BTreeMap::new(),
            policy_id: policy.id.clone(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: policy.version.clone(),
        })
    }
}

/// This thread's CPU time.
fn cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Run `work` on a thread of its own and wait at most `budget` (wall clock) for its answer: past
/// it, fail at once, never wait for slow code to finish (the thread is left to the process's end).
fn watchdog<T: Send + 'static>(what: &str, budget: Duration, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(move || drop(tx.send(work())))
        .unwrap();
    match rx.recv_timeout(budget) {
        Ok(answer) => answer,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{what}: still running at the watchdog's {budget:?}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: failed (its own panic is above)"),
    }
}

/// One row's figures: the median CPU time of one judgment by `text`'s circuit over [`RUNS`], the
/// built-in circuit's (one step), and the median of their ratios, each run timed between two of
/// the built-in circuit's.
fn per_segment(text: &str) -> (Duration, Duration, f64) {
    let circuit = Arc::new(Circuit::compile(text).unwrap_or_else(|e| panic!("{:?}", e.problems())));
    let stage = CircuitStage::new(circuit, Arc::new(ManySignals::new()));
    let builtin = CircuitStage::new(Circuit::builtin(), Arc::new(ManySignals::new()));
    let p = policy();
    let time = |stage: &CircuitStage| {
        let start = cpu();
        stage.judge("hello", Role::User, &p).unwrap();
        cpu() - start
    };
    let (mut times, mut steps, mut ratios) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..RUNS {
        let before = time(&builtin);
        let t = time(&stage);
        let after = time(&builtin);
        times.push(t);
        steps.push((before + after) / 2);
        ratios.push(t.as_secs_f64() * 2.0 / (before + after).as_secs_f64());
    }
    times.sort_unstable();
    steps.sort_unstable();
    ratios.sort_by(f64::total_cmp);
    (times[RUNS / 2], steps[RUNS / 2], ratios[RUNS / 2])
}

fn refused_by_the_lint(what: &str, text: &str) {
    match Circuit::compile(text) {
        Err(CircuitError::Lint(problems)) => println!("refused: {what} ({} problems)", problems.len()),
        Err(other) => panic!("{what}: refused, but not by the lint ({})", other.kind()),
        Ok(_) => panic!("{what}: compiled"),
    }
}

#[test]
fn the_probes_that_cost_seconds_to_hours_are_refused() {
    let s = signals(0);
    let regex = r#""a".matches("\\w{200}")"#;
    let group = format!("{}true{}", "(".repeat(53), ")".repeat(53));
    for (what, conditions) in [
        ("31 conditions of four groups of parentheses 53 deep", vec![vec![group; 4].join(" && "); MAX_EFFECTS - 1]),
        ("one matches() of \\w{200}", vec![regex.to_string()]),
        ("15 conditions of 19 such calls", vec![fill("||", |_| regex.to_string()); 15]),
        ("a matches() per signal", vec![format!(r#"{s}.exists(s, s.matches("\\w{{50}}") && false)"#)]),
        ("an over-size regex per signal", vec![format!(r#"{s}.exists(s, s.matches("(\\w{{50}}){{10}}") && false)"#)]),
        ("a body that scans the signals", vec![format!(r#"{s}.exists(s, (s + "x") in {s})"#)]),
        ("a body that concatenates them", vec![format!("{s}.exists(s, size({s} + {s}) < 0)")]),
    ] {
        refused_by_the_lint(what, &circuit(1, &conditions));
    }
    // A tool's params, rendered before the step starts: Mustache sections over the state nest
    // k^depth deep (8 deep over 8 signals took 4.4 s); a flat template, or a `from:` with
    // `as: json`, copies the state.
    let sections = |depth: usize| {
        let open: String = (0..depth).map(|_| "{{#prime.j0.value.signals}}").collect();
        let close: String = (0..depth).map(|_| "{{/prime.j0.value.signals}}").collect();
        format!("'{open}x{close}'")
    };
    for (what, param) in [
        ("a template of 8 nested sections", sections(8)),
        ("a template of 13 nested sections", sections(13)),
        ("a flat template, 400 times the state", format!("'{}'", "{{prime}}".repeat(400))),
        ("the state as JSON", "{from: prime, as: json}".to_string()),
        ("the segment as a template", "'{{input.segment}}'".to_string()),
    ] {
        let text = circuit(16, &[]).replace("      segment: {from: input.segment}\n", &format!("      segment: {{from: input.segment}}\n      x: {param}\n"));
        let text = if what == "the segment as a template" {
            circuit(1, &[]).replace("{from: input.segment}", &param)
        } else {
            text
        };
        assert!(text.len() < MAX_DOCUMENT_BYTES, "{what}: {}", text.len());
        refused_by_the_lint(what, &text);
    }
    // Non-ASCII text in a string or a comment: electricity's lexer caches its DFA for ASCII only,
    // so each such character costs several µs on each of a condition's two parses per evaluation.
    // Lint-clean before the lint refused it: 99.9 and 123.3 steps of the built-in circuit
    // (release), over the bound of 70.
    let accented = format!(r#""{}" == """#, "é".repeat(252));
    for (what, text) in [
        ("1 judge step, 4 conditions of a string of 252 é", circuit(1, &vec![accented.clone(); 4])),
        ("26 judge steps, 4 conditions of a string of 252 é", circuit(26, &vec![accented.clone(); 4])),
        ("1 judge step, a comment of 40 é", circuit(1, &[format!("true //{}", "é".repeat(40))])),
        ("1 judge step, a string of 126 emoji", circuit(1, &[format!(r#""{}" == """#, "😀".repeat(126))])),
    ] {
        match Circuit::compile(&text) {
            Err(CircuitError::Lint(p)) => assert!(p.iter().any(|p| p.contains("a condition is ASCII only")), "{what}: {p:?}"),
            Err(other) => panic!("{what}: refused, but not by the lint ({})", other.kind()),
            Ok(_) => panic!("{what}: compiled"),
        }
    }
}

/// `prefix`, then `item` joined by `sep` as many times as fit in one condition, then `suffix`.
fn joined(prefix: &str, sep: &str, item: &str, suffix: &str) -> String {
    let mut items = item.to_string();
    while prefix.len() + items.len() + sep.len() + item.len() + suffix.len() <= MAX_CONDITION_BYTES {
        items = format!("{items}{sep}{item}");
    }
    format!("{prefix}{items}{suffix}")
}

/// The costliest lint-clean conditions of an earlier version of the lint (whole-state reads, list
/// literals and long bodies in comprehensions, lists compared whole), each filled to 512 bytes.
fn review_rows() -> Vec<(&'static str, String)> {
    let s = signals(0);
    vec![
        ("state in [state, state, …]", joined("state in [", ", ", "state", "]")),
        ("signals.map(s, [s, s, …]) == []", joined(&format!("{s}.map(s, ["), ", ", "s", "]) == []")),
        ("size(signals.map(s, [s, s, …])) < 0", joined(&format!("size({s}.map(s, ["), ", ", "s", "])) < 0")),
        ("signals.exists(s, s == s && …)", joined(&format!("{s}.exists(s, "), " && ", "s == s", ")")),
        ("[signals, …] == [signals, …]", {
            let side = joined("[", ", ", &s, "]");
            let half: Vec<&str> = side.trim_matches(['[', ']']).split(", ").collect();
            let half = half[..half.len() / 2].join(", ");
            format!("[{half}] == [{half}]")
        }),
    ]
}

#[test]
fn the_reviews_costliest_rows_are_refused_or_within_the_budget() {
    for (what, expr) in review_rows() {
        assert!(expr.len() <= MAX_CONDITION_BYTES, "{what}: {}", expr.len());
        // Repeated 31 times (the most conditions a circuit has room for), every row is over the
        // budget or refused outright.
        refused_by_the_lint(&format!("31 × {what}"), &circuit(1, &vec![expr.clone(); MAX_EFFECTS - 1]));
        match Circuit::compile(&circuit(1, std::slice::from_ref(&expr))) {
            Ok(_) => println!("accepted once: {what}"),
            Err(CircuitError::Lint(p)) => println!("refused once: {what} ({} problems)", p.len()),
            Err(other) => panic!("{what}: {}", other.kind()),
        }
    }
}

/// `[1, 1, …] == [1, 1, …]` with `items` on each side: the costliest node electricity evaluates
/// (it parses a condition again on every evaluation, and a list item costs the most).
fn literal(items: usize) -> String {
    let side = format!("[{}]", vec!["1"; items].join(", "));
    format!("{side} == {side}")
}

/// `base`, then more conditions up to `room`, spreading the rest of the node budget over them as
/// list literals (the largest even spread the lint accepts; `true`, one node, when even an empty
/// list doesn't fit, as many as fit).
fn spread(judges: usize, room: usize, base: Vec<String>) -> Vec<String> {
    assert!(base.len() <= room, "{judges}: {} conditions", base.len());
    let with = |extra: &str| [base.clone(), vec![extra.to_string(); room - base.len()]].concat();
    let accepted = |conditions: &[String]| Circuit::compile(&circuit(judges, conditions)).is_ok();
    for items in (0..=82).rev() {
        let conditions = with(&literal(items));
        if accepted(&conditions) {
            return conditions;
        }
    }
    // Fewer conditions of one node each, down to the base alone.
    let mut conditions = with("true");
    while !accepted(&conditions) && conditions.len() > base.len() {
        conditions.pop();
    }
    assert!(accepted(&conditions), "{judges}: the base alone is over the budget");
    conditions
}

/// `groups` groups of parentheses `depth` deep around `true`, joined by `&&`.
fn parens(depth: usize, groups: usize) -> String {
    vec![format!("{}true{}", "(".repeat(depth), ")".repeat(depth)); groups].join(" && ")
}

/// As many copies of `expr` after `judges` judge steps as the lint accepts (one at least).
fn most(judges: usize, expr: &str) -> Vec<String> {
    let mut conditions = vec![expr.to_string()];
    while conditions.len() < MAX_EFFECTS - judges {
        conditions.push(expr.to_string());
        if Circuit::compile(&circuit(judges, &conditions)).is_err() {
            conditions.pop();
            break;
        }
    }
    assert!(Circuit::compile(&circuit(judges, &conditions)).is_ok(), "one condition of this shape is refused: {}", &expr[..expr.len().min(40)]);
    conditions
}

/// `items` added to `conditions` one by one, each joined with `&&` to the last condition while
/// it fits in one, while the lint accepts the circuit: as many as the budget holds.
fn pack(judges: usize, conditions: &mut Vec<String>, items: impl Iterator<Item = String>, fresh: bool) {
    let accepted = |conditions: &[String]| Circuit::compile(&circuit(judges, conditions)).is_ok();
    let mut first = fresh;
    for item in items {
        let mut next = conditions.clone();
        match next.last_mut() {
            Some(last) if !first && last.len() + item.len() + 4 <= MAX_CONDITION_BYTES => *last = format!("{last} && {item}"),
            _ => next.push(item),
        }
        if next.len() > MAX_EFFECTS - judges || !accepted(&next) {
            break;
        }
        *conditions = next;
        first = false;
    }
}

/// The costliest circuits the lint accepts, each at the whole budget. Every judgment holds the
/// same 256 distinct 64-byte names, so equal lists compare to their last element.
fn worst_circuits() -> Vec<(String, String)> {
    // The comprehensions: list literals in their bodies (an allocation per item per element), the
    // per-element budget split evenly. `map(s, [s, …])` evaluates a loop condition of one node and
    // a step of 4 + its items per element. Each one's range is one of the reads.
    let loops = |judges: usize| {
        let items = (MAX_LOOP_NODES / MAX_COMPREHENSIONS).saturating_sub(5).max(1);
        (0..).map(move |k| format!("size({}.map(s, [{}])) > 0", signals(k % judges), vec!["s"; items].join(", ")))
    };
    // The other reads: one judgment's signals compared whole with the next one's.
    let compares = |judges: usize| (0..).map(move |k| format!("{} == {}", signals((2 * k) % judges), signals((2 * k + 1) % judges)));
    let mut rows = Vec::new();
    for judges in [1, 2, 4, 8, 16, 26, 29] {
        let mut base = Vec::new();
        pack(judges, &mut base, loops(judges), true);
        pack(judges, &mut base, compares(judges), true);
        let conditions = spread(judges, MAX_EFFECTS - judges, base);
        rows.push((format!("{judges} judge steps, {} conditions at the whole budget", conditions.len()), circuit(judges, &conditions)));
    }
    let mut reads = Vec::new();
    pack(MAX_EFFECTS - 1, &mut reads, compares(MAX_EFFECTS - 1), true);
    rows.push((format!("{} judge steps, one condition of distinct reads", MAX_EFFECTS - 1), circuit(MAX_EFFECTS - 1, &reads)));
    rows.push((format!("1 judge step, {} conditions of one node", MAX_EFFECTS - 1), circuit(1, &vec!["true".to_string(); MAX_EFFECTS - 1])));
    let long = format!(r#""{}" == "{}""#, "a".repeat(250), "a".repeat(250));
    let longs = most(1, &long);
    rows.push((format!("1 judge step, {} conditions comparing 250-byte strings", longs.len()), circuit(1, &longs)));
    let map = |items: usize| {
        let side = format!("{{{}}}", (0..items).map(|i| format!("{i}: 1")).collect::<Vec<_>>().join(", "));
        format!("{side} == {side}")
    };
    rows.push(("1 judge step, a map literal, then list literals".into(), circuit(1, &spread(1, MAX_EFFECTS - 1, vec![map(35)]))));
    // Containers: `dynamic` steps (each an effect, with its own meta and scope), and judge steps
    // nested in them as deep as a circuit may go.
    let dynamics: String = (0..(MAX_EFFECTS - 1) / 2)
        .map(|i| format!("  - type: dynamic\n    name: d{i}\n    effects:\n      - type: if\n        name: g{i}\n        if: {{mode: cel, strict: true, expr: \"true\"}}\n        then: []\n"))
        .collect();
    rows.push((
        format!("1 judge step, {} dynamics of one condition", (MAX_EFFECTS - 1) / 2),
        circuit(1, &[]).replace("effects:\n", &format!("effects:\n{dynamics}")),
    ));
    let inner: String = (1..MAX_EFFECTS - 3).map(|i| judge(&format!("j{i}"), "              ")).collect();
    let deep = format!(
        "  - type: dynamic\n    name: a\n    effects:\n      - type: dynamic\n        name: b\n        effects:\n          - type: dynamic\n            name: c\n            effects:\n{inner}"
    );
    rows.push((format!("{} judge steps, {} of them 4 levels deep", MAX_EFFECTS - 3, MAX_EFFECTS - 4), circuit(1, &[]).replace("effects:\n", &format!("effects:\n{deep}"))));
    rows.push(("1 judge step, every node a list item".into(), circuit(1, &spread(1, 2, Vec::new()))));
    rows.push((
        "one comprehension, every per-element node a list item".into(),
        circuit(1, &[format!("size({}.map(s, [{}])) > 0", signals(0), ["s"; MAX_LOOP_NODES - 5].join(", "))]),
    ));
    // What costs parse time without a node of the tree (electricity parses each condition twice on
    // every evaluation): parentheses, each a descent of the whole grammar; unary chains, which
    // the parser folds; string escapes, whitespace and comments, which only the lexer sees. Each
    // shape as many times as the lint accepts it.
    for depth in [1, 8, 16, 32, 53] {
        let conditions = most(1, &parens(depth, 1));
        rows.push((format!("1 judge step, {} conditions of parentheses {depth} deep", conditions.len()), circuit(1, &conditions)));
    }
    let groups = most(1, &fill("&&", |_| parens(53, 1)));
    rows.push((format!("1 judge step, {} conditions of groups of parentheses 53 deep", groups.len()), circuit(1, &groups)));
    for (what, expr) in [
        // electricity runs chains of at most 241 (`MAX_CHAIN_NESTING_DEPTH`).
        ("a chain of !", format!("{}true", "!".repeat(240))),
        ("a chain of -", format!("{}1 == 1", "-".repeat(240))),
        ("a string of escapes", format!(r#""{}" == """#, r"\u00e9".repeat((MAX_CONDITION_BYTES - 6) / 6))),
        ("whitespace", format!("true{}&& true", " ".repeat(MAX_CONDITION_BYTES - 12))),
        ("a comment", format!("true //{}", "x".repeat(MAX_CONDITION_BYTES - 7))),
    ] {
        assert!(expr.len() <= MAX_CONDITION_BYTES, "{what}: {}", expr.len());
        let conditions = most(1, &expr);
        rows.push((format!("1 judge step, {} conditions of {what}", conditions.len()), circuit(1, &conditions)));
    }
    rows.push((
        format!("{MAX_COMPREHENSIONS} comprehensions testing a 400-byte string"),
        circuit(1, &vec![format!(r#"{}.exists(s, "{}".contains(s))"#, signals(0), "p".repeat(400)); MAX_COMPREHENSIONS]),
    ));
    rows
}

#[test]
#[cfg_attr(debug_assertions, ignore = "a cost test: optimised builds only (circuit-checks.sh cost)")]
fn the_costliest_lint_clean_circuits_cost_under_the_bound_per_segment() {
    let fixed = {
        let p = policy();
        let engine = ManySignals::new();
        let start = cpu();
        for _ in 0..RUNS {
            drop(engine.judge("hello", Role::User, &p));
        }
        (cpu() - start) / RUNS as u32
    };
    println!("one judgment by the engine alone (256 names cloned): {fixed:?}");
    let mut worst = (0.0, String::new(), Duration::ZERO);
    let mut over = Vec::new();
    for (what, text) in worst_circuits() {
        assert!(text.len() <= MAX_DOCUMENT_BYTES, "{what}: {}", text.len());
        let load = {
            let text = text.clone();
            watchdog(&what, PER_LOAD * WALL_SLACK, move || {
                let start = cpu();
                Circuit::compile(&text).unwrap_or_else(|e| panic!("{:?}", e.problems()));
                cpu() - start
            })
        };
        // The watchdog: every run of the row and its two built-in runs at the bound, with a step
        // at its budget, and preemption on top.
        let budget = STEP_BUDGET.mul_f64((PER_SEGMENT_STEPS + 2.0) * RUNS as f64) * WALL_SLACK;
        let (cost, step, ratio) = watchdog(&what, budget, move || per_segment(&text));
        println!("{what}: {ratio:.1} steps of the built-in circuit ({cost:?} cpu per segment, a step {step:?}; medians of {RUNS}); compiled in {load:?}");
        if ratio >= PER_SEGMENT_STEPS {
            over.push(format!("{what}: {ratio:.1} steps of the built-in circuit per segment, over {PER_SEGMENT_STEPS}"));
        }
        if load >= PER_LOAD {
            over.push(format!("{what}: compiled in {load:?}, over {PER_LOAD:?}"));
        }
        if ratio > worst.0 {
            worst = (ratio, what, cost);
        }
    }
    println!("the worst: {} at {:.1} steps of the built-in circuit, {:?} per segment (bound {PER_SEGMENT_STEPS})", worst.1, worst.0, worst.2);
    assert!(over.is_empty(), "{over:#?}");
}

#[test]
fn the_shadow_state_bounds_a_long_documents_signals() {
    // A 1 MB document of e-mail addresses: 80,001 signals in the judgment, each name once in the
    // state, so a condition over them loops at most 256 times.
    let p = gate_core::builtin_policy("aam.document").unwrap();
    let document: String = (0..80_000).map(|i| format!("{i:05}@ex.com ")).collect();
    let judged = GateCore.judge(&document, Role::Document, &p).unwrap();
    assert!(judged.signals.len() > 80_000, "{}", judged.signals.len());
    let text = circuit(1, &[format!(r#"{}.exists(s, s == "x")"#, signals(0))]);
    let stage = CircuitStage::new(Arc::new(Circuit::compile(&text).unwrap()), Arc::new(GateCore));
    let circuit = stage.judge(&document, Role::Document, &p).unwrap();
    assert_eq!(circuit.signals, judged.signals, "the judgment keeps them all");
}
