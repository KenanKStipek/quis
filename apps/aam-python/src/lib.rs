//! `archangel_aam._engine` — gate-core embedded in Python.
//!
//! One function, `judge`, returns plain Python data; `engine.py` turns it into
//! the typed `Verdict`. The obfuscation map and each placeholder's member
//! categories cross this boundary exactly once, in the return value, and are
//! never logged or stored here (docs/aam-plugin.md §6).

use std::panic::{self, AssertUnwindSafe};

use gate_core::{builtin_policy, process_with_policy, Action, CustomTerm, SignalCategory};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Reject => "reject",
        Action::Censor => "censor",
        Action::Redact => "redact",
        Action::Obfuscate => "obfuscate",
    }
}

fn category_name(category: SignalCategory) -> &'static str {
    match category {
        SignalCategory::Pattern => "pattern",
        SignalCategory::Structural => "structural",
        SignalCategory::Statistical => "statistical",
        SignalCategory::Classifier => "classifier",
        SignalCategory::Sensitive => "sensitive",
    }
}

/// Run engine work with the GIL released, turning a panic into a plain `RuntimeError`. Without this a
/// panic surfaces as PyO3's `PanicException`, a `BaseException` that sails past every `except Exception`
/// fail-mode handler (docs/aam-plugin.md §5). The panic payload is dropped: a panic message can quote
/// the prompt (str slicing panics print the string), so it must never reach an exception or a log.
fn guarded<T: Send>(py: Python<'_>, work: impl FnOnce() -> T + Send) -> PyResult<T> {
    py.detach(|| panic::catch_unwind(AssertUnwindSafe(work)))
        .map_err(|_| PyRuntimeError::new_err("engine panicked"))
}

/// Judge `text` with the built-in policy `policy_id`. `custom_terms` is the
/// user's dictionary as `(value, category)` pairs. `names` turns on personal
/// names (`signals.names: on`), the experimental opt-in, off by default. `page`:
/// what a tool brought back from the web, in which every HTML comment is
/// censored too (aam-core's `Policies::page`): nobody reading a page sees one.
#[pyfunction]
#[pyo3(signature = (text, policy_id, custom_terms=None, names=false, page=false))]
fn judge<'py>(
    py: Python<'py>,
    text: &str,
    policy_id: &str,
    custom_terms: Option<Vec<(String, String)>>,
    names: bool,
    page: bool,
) -> PyResult<Bound<'py, PyDict>> {
    let mut policy = builtin_policy(policy_id)
        .ok_or_else(|| PyValueError::new_err(format!("unknown policy id: {policy_id:?}")))?;
    if let Some(terms) = custom_terms {
        policy.custom_terms = terms
            .into_iter()
            .map(|(value, category)| CustomTerm { value, category })
            .collect();
    }
    policy.signal_toggles.names = names;
    if page {
        policy = policy.for_page();
    }

    // The engine is pure CPU work on owned data: let other Python threads run.
    let verdict = guarded(py, || process_with_policy(text, &policy))?;

    let out = PyDict::new(py);
    out.set_item("action", action_name(verdict.action))?;
    out.set_item("risk_score", verdict.risk_score)?;
    let signals = PyList::empty(py);
    for s in &verdict.signals {
        let d = PyDict::new(py);
        d.set_item("category", category_name(s.category))?;
        d.set_item("name", &s.name)?;
        d.set_item("span", s.span)?;
        d.set_item("score", s.score)?;
        signals.append(d)?;
    }
    out.set_item("signals", signals)?;
    out.set_item("output_prompt", verdict.output_prompt)?;
    out.set_item("obfuscation_map", verdict.obfuscation_map)?;
    out.set_item("policy_id", verdict.policy_id)?;
    out.set_item("policy_version", verdict.policy_version)?;
    // Each placeholder's member categories (names only, kept like the map), sorted.
    out.set_item("members", verdict.members)?;
    Ok(out)
}

/// The version of the built-in policy `policy_id`, or None if there is no such policy. Part of the
/// judgment cache key (docs/aam-plugin.md §5).
#[pyfunction]
fn policy_version(policy_id: &str) -> Option<String> {
    builtin_policy(policy_id).map(|p| p.version)
}

/// The boundary rule's word characters (docs/aam-plugin.md §4.2): gate-core's
/// committed table, as inclusive ranges of scalar values. `scan.py` reads them
/// once, so every Python version judges word boundaries exactly as the engine.
#[pyfunction]
fn word_char_ranges() -> Vec<(u32, u32)> {
    gate_core::word_char_ranges()
}

/// Test-only: panic inside the engine boundary with `payload` as the panic message (tests pass a canary to
/// prove it surfaces nowhere). `caught = true` goes through `guarded` like `judge`; `caught = false` panics
/// bare, which PyO3 raises as `PanicException`.
#[pyfunction]
#[pyo3(signature = (caught, payload="forced panic (test hook)"))]
fn _panic_for_tests(py: Python<'_>, caught: bool, payload: &str) -> PyResult<()> {
    let payload = payload.to_owned();
    if caught {
        guarded(py, move || panic!("{payload}"))
    } else {
        panic!("{payload}")
    }
}

#[pymodule]
fn _engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // Each cdylib carries its own copy of std, so this hook covers panics in this module only. The
    // default hook writes the panic message — which can quote the prompt — to stderr (§6: no values in
    // crash output); a fixed, value-free line is enough to see that something went wrong.
    panic::set_hook(Box::new(|_| {
        eprintln!("archangel_aam: engine panicked (message suppressed)")
    }));
    // `judge`'s arguments and the verdict dict's shape: 4 from `members` on, 5 from `page` on.
    // engine.py refuses any other (a stale build).
    m.add("ABI_VERSION", 5u32)?;
    m.add_function(wrap_pyfunction!(judge, m)?)?;
    m.add_function(wrap_pyfunction!(policy_version, m)?)?;
    m.add_function(wrap_pyfunction!(word_char_ranges, m)?)?;
    m.add_function(wrap_pyfunction!(_panic_for_tests, m)?)?;
    Ok(())
}
