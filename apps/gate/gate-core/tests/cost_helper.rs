//! What the tests measure their own work with (`support/cost.rs`), measured.

use std::time::{Duration, Instant};

#[path = "support/cost.rs"]
mod cost;

/// Work for as long as a thread's own clock says, and five seconds at most.
fn work(cpu: Duration) {
    let (used, started) = (cost::cpu(), Instant::now());
    while cost::cpu() - used < cpu && started.elapsed() < Duration::from_secs(5) {
        std::hint::black_box((0..1000u32).sum::<u32>());
    }
}

#[test]
#[should_panic(expected = "a loop: not done after")]
fn work_past_its_budget_is_stopped_there() {
    cost::within("a loop", Duration::from_millis(50), || work(Duration::from_secs(60)));
}

/// Waiting costs nothing, however long: that is what a busy computer does to a thread.
#[test]
fn time_spent_waiting_is_not_counted() {
    let answer = cost::within("a sleep", Duration::from_millis(50), || {
        std::thread::sleep(Duration::from_millis(400));
        7
    });
    assert_eq!(answer, 7);
    assert!(cost::of(|| std::thread::sleep(Duration::from_millis(100))) < Duration::from_millis(50));
}

#[test]
#[should_panic(expected = "its own words")]
fn a_panic_of_the_work_is_the_tests() {
    cost::within("a panic", Duration::from_secs(10), || panic!("its own words"));
}

#[test]
fn growth_tells_work_that_grows_as_the_text_from_work_that_grows_as_its_square() {
    let ms = |n: u64| move || work(Duration::from_millis(n));
    assert!(cost::growth(12.0, ms(5), ms(25)) < 12.0);
    assert!(cost::growth(12.0, ms(5), ms(125)) > 12.0);
}
