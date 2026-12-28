//! What a parsed request body costs per value, under quis's own build of `serde_json`: the
//! gateway's parse budget charges [`quis::server::PARSED_VALUE_BYTES`] for each value before a
//! body is parsed, so it must be at least what one takes. quis's dependency graph turns on
//! `serde_json`'s `arbitrary_precision` (the circuit's VM, electricity, does), under which a
//! number keeps its digits as a string: more than without it. Its own test binary: the counting
//! allocator must see this test's allocations only.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

/// The system allocator, counting the bytes currently allocated.
struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);

// SAFETY: every call is passed to the system allocator unchanged; only a counter is kept beside.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_add(new_size as isize - layout.size() as isize, Ordering::Relaxed);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const VALUES: usize = 1_000_000;

/// The bytes one value of `item` takes, parsed in an array of a million (the array's own room
/// included, as a body's top-level list holds it).
fn per_value(item: &str) -> f64 {
    let mut body = String::with_capacity(VALUES * (item.len() + 1) + 2);
    body.push('[');
    for i in 0..VALUES {
        if i > 0 {
            body.push(',');
        }
        body.push_str(item);
    }
    body.push(']');
    let before = LIVE.load(Ordering::Relaxed);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    let after = LIVE.load(Ordering::Relaxed);
    assert_eq!(parsed.as_array().map(Vec::len), Some(VALUES));
    drop(parsed);
    (after - before) as f64 / VALUES as f64
}

#[test]
fn the_parse_budget_charges_at_least_what_a_value_takes_in_this_build() {
    // This build reads numbers with arbitrary precision: a number past f64's range parses.
    assert!(serde_json::from_str::<serde_json::Value>("1e400").is_ok(), "this build has arbitrary_precision");
    let charge = quis::server::PARSED_VALUE_BYTES as f64;
    // Short scalars: a longer number's or string's own bytes are charged as the body's
    // (`INFLIGHT_FACTOR`), past the first eight a buffer holds.
    for item in ["1", "12345678", "-0.5e-12", "\"a\"", "\"abcdefgh\"", "true", "null"] {
        let bytes = per_value(item);
        eprintln!("{item}: {bytes:.1} bytes a value (charged {charge})");
        assert!(bytes <= charge, "{item}: {bytes:.1} bytes a value, over the {charge} charged");
    }
}
