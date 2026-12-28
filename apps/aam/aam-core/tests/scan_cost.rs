//! What the scan costs with a long periodic key: a session original such as a 20 KB email whose
//! local part is `abab…`, forward-mapped over 40 KB of `abab…` (an attacker's document needs only
//! to repeat the original's prefix). Comparing the key at every position where it could start is
//! quadratic; the scan must stay linear in the text.
//!
//! Each case runs on a thread of its own, watched by `recv_timeout`: a slow case fails at its
//! budget, never waited for (the thread ends with this test binary, which holds only these tests).
//! - **Scaling** (always on, any build): each case at N and 4N, by the thread's CPU clock, the best
//!   of a few rounds in turns; the ratio must stay under 8 (linear about 4, quadratic about 16).
//! - **Absolute budget** (`cost_*`, ignored: an optimised build, by
//!   `apps/aam/scripts/hosted-cost.sh`): 250 ms at 40 KB, a case passing when one of three
//!   attempts ends within it; also with 5,000 keys sharing a 60-letter prefix over 40 KB of it.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use aam_core::{Emitted, Session};

#[path = "../../../gate/gate-core/tests/support/cost.rs"]
mod cost;

/// A session that knows one original, `key`, and the text to forward-map with it.
struct Case {
    session: Session,
    text: String,
}

/// `email:<n>`: a `"ab"` × n/2 email over `"ab"` × n (the key fails only at its `@`).
/// `run:<n>`: a `"ab"` × n/2 key over `"ab"` × n (it occurs at every other position, but always
/// inside a longer word, so it is never replaced).
/// `prefix:<n>`: 5,000 keys of 64 scalar values sharing a 60-letter prefix (`a` × 60, then four
/// letters from `b` to `z`) over `a` × n: comparing every key that starts with `a` at every position
/// costs seconds; none of them occurs.
fn build(spec: &str) -> Case {
    let (kind, n) = spec.split_once(':').unwrap();
    let n: usize = n.parse().unwrap();
    let (keys, text) = match kind {
        "email" => (vec![format!("{}@example.com", "ab".repeat(n / 2))], "ab".repeat(n)),
        "run" => (vec!["ab".repeat(n / 2)], "ab".repeat(n)),
        "prefix" => (prefix_keys(), "a".repeat(n)),
        other => panic!("no scan cost case {other}"),
    };
    let mut session = Session::new();
    let map: BTreeMap<String, String> = keys.into_iter().enumerate().map(|(i, k)| (format!("EMAIL_{}", i + 1), k)).collect();
    let output: Vec<&str> = map.keys().map(String::as_str).collect();
    session.absorb(&output.join(" "), &map, &mut Emitted::new()).unwrap();
    Case { session, text }
}

/// 5,000 keys of `a` × 60 and four letters from `b` to `z`.
fn prefix_keys() -> Vec<String> {
    (0..5_000u32)
        .map(|i| {
            let tail: String = (0..4).map(|d| char::from(b'b' + (i / 25u32.pow(d) % 25) as u8)).collect();
            format!("{}{tail}", "a".repeat(60))
        })
        .collect()
}

fn forward(case: &mut Case) -> String {
    case.session.forward(&case.text, &mut Emitted::new())
}

/// Runs `work` on a thread of its own: its result, or a panic once `budget` has passed.
fn watched<T: Send + 'static>(what: &str, budget: Duration, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    rx.recv_timeout(budget).unwrap_or_else(|_| panic!("{what}: over its budget of {budget:?}"))
}

fn scaling(kind: &str, small: usize) {
    let (small, large) = (format!("{kind}:{small}"), format!("{kind}:{}", 4 * small));
    let (s, l) = (small.clone(), large.clone());
    let ratio = cost::within(&format!("{small} against {large}"), Duration::from_secs(60), move || {
        let (mut small, mut large) = (build(&s), build(&l));
        cost::growth(8.0, || drop(forward(&mut small)), || drop(forward(&mut large)))
    });
    assert!(ratio < 8.0, "{large} took {ratio:.1} times as long as {small} (linear is about 4)");
}

#[test]
fn scaling_forward_with_a_long_periodic_email_is_linear_in_the_text() {
    scaling("email", 10_000);
}

#[test]
fn scaling_forward_with_a_long_periodic_word_is_linear_in_the_text() {
    scaling("run", 10_000);
}

/// The case's forwarded text, from the first of three attempts to end within 250 ms.
fn within_budget(spec: &'static str) -> String {
    let budget = Duration::from_millis(250);
    let mut why = Vec::new();
    for _ in 0..3 {
        let mut case = build(spec);
        let started = Instant::now();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| watched(spec, budget, move || forward(&mut case))));
        match result {
            Ok(out) => {
                println!("{spec}: {:?}", started.elapsed());
                return out;
            }
            Err(e) => why.push(e.downcast_ref::<String>().cloned().unwrap_or_default()),
        }
    }
    panic!("three attempts failed: {why:?}")
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_forward_with_a_long_periodic_email_over_40_kb() {
    assert_eq!(within_budget("email:20000"), "ab".repeat(20_000));
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_forward_with_a_long_periodic_word_over_40_kb() {
    assert_eq!(within_budget("run:20000"), "ab".repeat(20_000));
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_forward_with_five_thousand_keys_sharing_a_prefix_over_40_kb() {
    assert_eq!(within_budget("prefix:40000"), "a".repeat(40_000));
}
