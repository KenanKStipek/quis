//! The shared AAM conformance vectors (`conformance/aam/`). The JSON is loaded
//! from the repository at test time — never copied — so a change to the vectors
//! is picked up here automatically.

use std::collections::BTreeMap;
use std::path::PathBuf;

use quis_cli::restore::restore_text;

fn vectors(name: &str) -> serde_json::Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/aam")
        .join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("conformance vectors missing at {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn map_of(value: &serde_json::Value) -> BTreeMap<String, String> {
    value
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect()
}

#[test]
fn restore_text_vectors() {
    let file = vectors("restore_text.json");
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = restore_text(case["input"].as_str().unwrap(), &map_of(&case["map"]));
        assert_eq!(got, case["expected"].as_str().unwrap(), "case {name}");
    }
}

/// hybrid.json's `judging_version_cases`: the judging version a result carries, as the result
/// parser reads it (the contract's form, else none; never an invalid result). As TypeScript's and
/// Python's.
#[test]
fn judging_version_vectors() {
    let file = vectors("hybrid.json");
    let cases = file["judging_version_cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let verdict = quis_cli::hosted::parse_result(&case["result"].to_string()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(verdict.judging_version.as_deref(), case["expected"].as_str(), "case {name}");
        assert_eq!(verdict.action, aam_core::engine::Action::Allow, "case {name}");
    }
}
