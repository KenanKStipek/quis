//! A hosted answer's checks never build what they are about to refuse: an answer that repeats the
//! key of a long original (or a key folded back to a long local key) would expand far past any
//! censoring of its piece, and is refused before anything is expanded; a map with a new key equal to
//! a folded local key, whose folded output would be far longer than its expansion, is refused before
//! anything is folded. An allocation that fails aborts the process, past the hook's
//! `catch_unwind`, so the expansion must never be attempted.
//!
//! A probe's obfuscating answer is read the same way: one whose expansion would be longer than any
//! censoring of the probe's text counts as censoring, unexpanded.
//!
//! Measured by an allocator that records the largest allocation the merging thread asks for while
//! it merges. The watch is per thread, so another test's thread allocates outside it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

use aam_core::engine::{Action, Judgment};
use aam_core::hosted::{merge, HostedError, HostedSignal, HostedVerdict, Probe};

/// The system allocator, noting the largest size asked for on a watching thread.
struct Largest;

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn note(size: usize) {
    let _ = WATCHING.try_with(|watching| {
        if watching.get() {
            LARGEST.with(|largest| largest.set(largest.get().max(size)));
        }
    });
}

// SAFETY: every call is passed to `System` unchanged; `note` only reads and writes two
// thread-local cells initialised by constants, which never allocates.
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

/// What merging gives, and the largest allocation it asked for.
fn watched(local: &Judgment, piece: &str, verdict: &HostedVerdict) -> (Result<Judgment, HostedError>, usize) {
    watched_with(local, &[(piece, verdict)], &[])
}

fn watched_with(
    local: &Judgment,
    pieces: &[(&str, &HostedVerdict)],
    probes: &[(Probe<'_>, &HostedVerdict)],
) -> (Result<Judgment, HostedError>, usize) {
    LARGEST.with(|largest| largest.set(0));
    WATCHING.with(|watching| watching.set(true));
    let merged = merge(local, pieces, probes);
    WATCHING.with(|watching| watching.set(false));
    (merged, LARGEST.with(Cell::get))
}

#[test]
fn a_placeholder_expanding_past_any_censoring_is_refused_without_being_expanded() {
    let long_category = format!("{}_1", "C".repeat(250));
    // (shape, piece, local key, output, the hosted map): the expansions are 20 MB, 10 MB and 25 MB.
    let in_piece = "x".repeat(50_000);
    let one = |key: &str, original: String| BTreeMap::from([(key.to_string(), original)]);
    let shapes = [
        ("an original not in the piece", "please call Ann now".to_string(), None, "PERSON_1 ".repeat(200), one("PERSON_1", "x".repeat(100_000))),
        ("an original in the piece", in_piece.clone(), None, "PERSON_1 ".repeat(200), one("PERSON_1", in_piece)),
        // A piece long enough for the output itself to fit: only the folded keys' length is past any censoring.
        ("a key folded to a long local key", format!("{long_category} {}", "x".repeat(50_000)), Some(long_category.clone()), format!("{}end", "A_1 ".repeat(100_000)), one("A_1", long_category.clone())),
        // A key folded to the long local key, which is also a new key for `x`: the expansion counts each `H_1` as `x`
        // and fits, but folding first would build 62 MB. The local key is text of the piece, no word of it.
        (
            "a new key equal to a folded local key",
            format!("{long_category}0 {}", "x".repeat(50_000)),
            Some(long_category.clone()),
            format!("{}{long_category}", "H_1 ".repeat(245_000)),
            BTreeMap::from([("H_1".to_string(), long_category.clone()), (long_category.clone(), "x".to_string())]),
        ),
    ];
    for (shape, piece, local_key, output, map) in shapes {
        let verdict = HostedVerdict {
            action: Action::Obfuscate,
            signals: vec![HostedSignal { name: "sensitive.person".into(), span: Some((0, piece.len())) }],
            output_prompt: Some(output.clone()),
            map,
            policy_id: "aam.document".into(),
            policy_version: "1".into(),
            terms_version: 0,
            rule_pack: None,
            judging_version: None,
        };
        let local = Judgment {
            action: if local_key.is_some() { Action::Obfuscate } else { Action::Allow },
            signals: Vec::new(),
            output: piece.clone(),
            map: local_key.into_iter().map(|k| (k, "Project Falcon".to_string())).collect(),
            policy_id: "aam.document".into(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: "1".into(),
        };
        let (merged, largest) = watched(&local, &piece, &verdict);
        assert_eq!(merged.err(), Some(HostedError::Invalid), "{shape}");
        assert!(largest < 1 << 20, "{shape}: an allocation of {largest} bytes while merging");
        println!("{shape}: refused, its largest allocation {largest} bytes");
    }
}

/// A probe's obfuscating answer whose key stands for the whole probe text, 25,000 times over (an
/// expansion of 100 MB, where no censoring of the text is longer than 40,000 characters): it counts
/// as censoring the span across the cut, so the text is rejected, and nothing is expanded.
#[test]
fn a_probe_placeholder_expanding_past_any_censoring_rejects_without_being_expanded() {
    let text = "x".repeat(4_000);
    let allowed = |t: &str| HostedVerdict {
        action: Action::Allow,
        signals: Vec::new(),
        output_prompt: Some(t.to_string()),
        map: BTreeMap::new(),
        policy_id: "aam.document".into(),
        policy_version: "1".into(),
        terms_version: 0,
        rule_pack: None,
        judging_version: None,
    };
    let (a, b) = (allowed(&text[..2_000]), allowed(&text[2_000..]));
    let verdict = HostedVerdict {
        action: Action::Obfuscate,
        signals: ["pattern.ward.exfil", "sensitive.person"].map(|name| HostedSignal { name: name.into(), span: Some((0, text.len())) }).to_vec(),
        output_prompt: Some("PERSON_1 ".repeat(25_000)),
        map: BTreeMap::from([("PERSON_1".to_string(), text.clone())]),
        ..allowed("")
    };
    let local = Judgment {
        action: Action::Allow,
        signals: Vec::new(),
        output: text.clone(),
        map: BTreeMap::new(),
        policy_id: "aam.document".into(),
        members: Default::default(),
        own_words: Default::default(),
        policy_version: "1".into(),
    };
    let probe = Probe { text: &text, cut: 2_000 };
    let (merged, largest) = watched_with(&local, &[(&text[..2_000], &a), (&text[2_000..], &b)], &[(probe, &verdict)]);
    assert_eq!(merged.map(|m| m.action).ok(), Some(Action::Reject));
    assert!(largest < 1 << 20, "an allocation of {largest} bytes while merging");
    println!("a probe's long expansion: rejected, its largest allocation {largest} bytes");
}
