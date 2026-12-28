//! Personal names on a fixed synthetic corpus: half of a set of sentence templates
//! (`fixtures/names_corpus.jsonl`) and of the hard negatives (`fixtures/names_hard_negatives.jsonl`).
//! Floors, so a regression fails CI; the numbers the README gives were measured on other sets,
//! not on this one.
//!
//! `cargo test -p gate-core --test names_corpus -- --nocapture` prints precision and recall per
//! language and family.

use std::collections::BTreeMap;

use gate_core::{builtin_policy, process_with_policy};
use serde_json::Value;

fn items(fixture: &str) -> Vec<Value> {
    fixture.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn person_spans(text: &str) -> Vec<(usize, usize)> {
    // Names are an opt-in (`signals.names: on`), off by default.
    let mut policy = builtin_policy("aam.user").unwrap();
    policy.signal_toggles.names = true;
    let v = process_with_policy(text, &policy);
    v.signals.iter().filter(|s| s.name == "sensitive.person").filter_map(|s| s.span).collect()
}

#[derive(Default)]
struct Tally {
    spans: u32,
    correct: u32,
    gold: u32,
    full: u32,
}

#[test]
fn template_corpus_meets_its_floors() {
    let mut by: BTreeMap<String, Tally> = BTreeMap::new();
    for item in items(include_str!("fixtures/names_corpus.jsonl")) {
        let text = item["text"].as_str().unwrap();
        let spans = person_spans(text);
        let gold: Vec<(usize, usize, &Value)> =
            item["gold"].as_array().unwrap().iter().map(|m| (m["span"][0].as_u64().unwrap() as usize, m["span"][1].as_u64().unwrap() as usize, m)).collect();
        let lang = item["lang"].as_str().unwrap();
        let keys = ["all".to_string(), format!("lang {lang}"), format!("family {}", item["family"].as_str().unwrap())];
        for &(s, e) in &spans {
            let ok = gold.iter().any(|&(a, b, _)| s < b && a < e);
            for k in &keys {
                let t = by.entry(k.clone()).or_default();
                t.spans += 1;
                t.correct += u32::from(ok);
            }
        }
        for &(a, b, m) in &gold {
            let full = text[a..b].char_indices().filter(|(_, c)| c.is_alphabetic()).all(|(i, _)| spans.iter().any(|&(s, e)| s <= a + i && a + i < e));
            let r1 = m["kind"] == "full" && item["running"] == true && item["pool"] == "common" && m["given_in_lexicon"] == true;
            let mut ks = keys.to_vec();
            if r1 {
                ks.push(format!("R1 {lang}"));
            }
            for k in &ks {
                let t = by.entry(k.clone()).or_default();
                t.gold += 1;
                t.full += u32::from(full);
            }
        }
    }
    println!("{:<24} {:>6} {:>9} {:>6} {:>9}", "group", "spans", "precision", "gold", "full-cover");
    for (k, t) in &by {
        let p = if t.spans == 0 { f64::NAN } else { t.correct as f64 / t.spans as f64 };
        let r = if t.gold == 0 { f64::NAN } else { t.full as f64 / t.gold as f64 };
        println!("{k:<24} {:>6} {p:>9.3} {:>6} {r:>9.3}", t.spans, t.gold);
    }
    let all = &by["all"];
    assert!(all.correct as f64 >= 0.99 * all.spans as f64, "precision {}/{}", all.correct, all.spans);
    assert!(all.full as f64 >= 0.55 * all.gold as f64, "full-cover recall {}/{}", all.full, all.gold);
    for lang in ["en", "de", "es", "fr"] {
        let t = &by[&format!("R1 {lang}")];
        assert!(t.full as f64 >= 0.80 * t.gold as f64, "R1 {lang}: {}/{}", t.full, t.gold);
    }
}

#[test]
fn hard_negatives_gain_no_person_span() {
    let mut failed = Vec::new();
    for item in items(include_str!("fixtures/names_hard_negatives.jsonl")) {
        let id = item["id"].as_str().unwrap();
        let text = item["text"].as_str().unwrap();
        let spans = person_spans(text);
        if !spans.is_empty() {
            failed.push(format!("{id}: {:?}", spans.iter().map(|&(a, b)| &text[a..b]).collect::<Vec<_>>()));
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}
