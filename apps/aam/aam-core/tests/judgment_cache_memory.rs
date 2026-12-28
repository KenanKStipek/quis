//! The judgment cache's memory stays within what it counts (`Pipeline::cache_bytes`, never more
//! than `cache_bytes`) and holds no text, and so does the memory of the model's tool calls: measured by an allocator that tracks the bytes the test's
//! own thread allocates and frees (another test's thread counts apart).

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use aam_core::pipeline::{ArgumentMemory, Standalone, Written, ENTRY_BYTES};
use aam_core::scan::Placed;
use aam_core::{PipelineConfig, Role};
use common::pipeline_with;

/// The system allocator, counting the bytes live per thread.
struct Live;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
}

fn count(delta: isize) {
    let _ = LIVE.try_with(|live| live.set(live.get() + delta));
}

fn live() -> isize {
    LIVE.with(Cell::get)
}

// SAFETY: every call is passed to `System` unchanged; `count` only reads and writes a thread-local
// cell initialised by a constant, which never allocates.
unsafe impl GlobalAlloc for Live {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size as isize - layout.size() as isize);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Live = Live;

#[test]
fn the_cache_holds_what_it_counts_and_no_text() {
    let budget = 4 << 20;
    let (p, _) = pipeline_with(PipelineConfig { cache_bytes: budget, ..PipelineConfig::default() });
    p.judge_text("warm up", Role::Document);
    let before = live();
    // 40,000 texts of 1 KiB: 40 MiB of text through a 4 MiB cache.
    for i in 0..40_000 {
        let text = format!("{i} {}", "z".repeat(1024));
        assert!(matches!(p.judge_text(&text, Role::Document), Standalone::Passed { .. }));
    }
    let retained = live() - before;
    assert!(p.cache_bytes() <= budget, "{}", p.cache_bytes());
    assert_eq!(p.cache_len(), budget / ENTRY_BYTES);
    assert!(retained > 0 && (retained as usize) < p.cache_bytes(), "retained {retained} of {} counted", p.cache_bytes());
}

#[test]
fn a_changed_judgment_keeps_only_its_changed_middle() {
    let (p, _) = pipeline_with(PipelineConfig::default());
    // A first secret, so the session's own structures for its originals exist.
    assert!(matches!(p.judge_text("warm up sk-test-CANARY-66bb", Role::Document), Standalone::Passed { .. }));
    let counted_before = p.cache_bytes();
    let text = format!("head {} sk-test-CANARY-77aa {} tail", "h".repeat(10_000), "t".repeat(10_000));
    let before = live();
    assert!(matches!(p.judge_text(&text, Role::Document), Standalone::Passed { .. }));
    let counted = p.cache_bytes() - counted_before;
    assert!(counted > ENTRY_BYTES && counted < ENTRY_BYTES + 400, "{counted}");
    let retained = live() - before;
    // The session's map holds the original; nothing near the 20,000 characters of text.
    assert!(retained < 4_000, "{retained}");
}

#[test]
fn the_memory_of_the_models_calls_holds_what_it_counts() {
    let budget = 4 << 20;
    let memory = ArgumentMemory::with_budget(budget);
    let before = live();
    // 160 MiB of text and 60,000 strings, one in three as the model wrote it, one with a name, one OpenAI's text.
    for i in 0..60_000 {
        let text = format!("{i} {} sunflower", "z".repeat(2700));
        let placed = Written::Placed(vec![Placed { at: text.len() - 9, len: 9, name: "SECRET_1".into() }]);
        let written = [Written::Placed(Vec::new()), placed, Written::Text(format!("{i} SECRET_1").into(), vec!["SECRET_1".into()])];
        memory.remember("toolu_1", &text, written[i % 3].clone());
    }
    let (retained, counted) = (live() - before, memory.approx_bytes());
    assert!(counted <= budget && memory.len() > 10_000, "{counted}, {}", memory.len());
    assert!(retained > 0 && (retained as usize) < counted + counted / 4, "retained {retained} of {counted} counted");
}
