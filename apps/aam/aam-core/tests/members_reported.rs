//! A local judgment's member categories are the ones gate-core reports for each placeholder
//! (docs/aam-plugin.md §4.5). Against the text derivation the clients used before (the verdict's
//! sensitive signals whose span text holds the original or lies in it, and the terms whose value
//! occurs in it, `?term` for a term signal no value explains as typed), over the gate's corpora,
//! the bench corpus, the conformance texts and overlap-dense prompts, under both built-in AAM
//! policies with and without terms and names: every difference is listed by kind, and the report
//! never loses a member the derivation found by position. A member the derivation found only by
//! substring (a span or term elsewhere whose text happens to hold the original or lie in it) may
//! go; `?term` becomes the term's own category.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use aam_core::members::{beyond_own, members, Members, UNKNOWN_TERM};
use gate_core::{builtin_policy, process_with_policy, CustomTerm, Verdict};

#[allow(dead_code)]
#[path = "../../../gate/gate-core/benches/corpus.rs"]
mod corpus;

fn repo(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..").join(rel)
}

/// Every `text` of a JSON Lines fixture; nothing if the fixture is not in this tree (the sensitive-data
/// and developer-artefact corpora stay private: the public export leaves them out).
fn jsonl_texts(rel: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(repo(rel)) else {
        eprintln!("{rel}: not in this tree, skipped");
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["text"].as_str().unwrap().to_string())
        .collect()
}

fn vector_raws(rel: &str) -> Vec<String> {
    fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(o) => {
                for (k, v) in o {
                    match v {
                        serde_json::Value::String(s) if k == "raw" || k == "text" => out.push(s.clone()),
                        _ => walk(v, out),
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(&serde_json::from_str(&std::fs::read_to_string(repo(rel)).unwrap()).unwrap(), &mut out);
    out
}

fn prompts() -> Vec<String> {
    let mut out: Vec<String> =
        std::fs::read_to_string(repo("apps/gate/gate-core/tests/fixtures/benign_prompts.txt")).unwrap().lines().map(str::to_string).collect();
    for rel in [
        "apps/gate/gate-core/tests/fixtures/names_corpus.jsonl",
        "apps/gate/gate-core/tests/fixtures/names_hard_negatives.jsonl",
        "apps/gate/gate-core/tests/fixtures/names_code.jsonl",
        "apps/gate/gate-core/tests/fixtures/developer_artifacts.jsonl",
        "apps/gate/gate-core/tests/fixtures/sensitive_corpus.jsonl",
    ] {
        out.extend(jsonl_texts(rel));
    }
    out.extend(corpus::corpus().into_iter().map(|c| c.prompt));
    for rel in ["conformance/aam/overlaps.json", "conformance/aam/names.json", "conformance/aam/requests.json"] {
        out.extend(vector_raws(rel));
    }
    let key = "sk-test-CANARY-0123456789abcdef0123456789abcdef";
    out.extend([
        format!("my key {key} here, contact ana@kestrel.io today, ship Acme Corp Labs, see project acme \u{ff43}\u{ff4f}\u{ff52}\u{ff50}"),
        format!("ping a@b.{key} now and Acme Corp Labs again; Acme Corp Labs, contact ana@kestrel.io"),
        "Jennifer Lopez wrote to jennifer.lopez@example.com about Acme Corp and Corp Labs".to_string(),
        "call +1 415 555 0100 or ana@kestrel.io staging notes; key sk is not a key".to_string(),
        // Over-association by substring: a union's span text holds another entry's original, and a term's
        // value lies inside an original it never matched (no word boundary).
        "contact ana@kestrel.io today, and later ana@kestrel.io alone".to_string(),
        "mail maia@kestrel.io about the ai roadmap".to_string(),
    ]);
    let mut seen = BTreeSet::new();
    out.retain(|p| seen.insert(p.clone()));
    out
}

fn terms() -> Vec<CustomTerm> {
    [("key sk", "PHRASE"), ("contact ana", "PHRASE"), ("Acme Corp", "ORG"), ("Corp Labs", "LAB"), ("project acme", "PROJECT"), ("acme corp", "CODENAME"), ("kestrel.io staging", "HOST"), ("Jennifer", "VIP"), ("ai", "TOPIC")]
        .into_iter()
        .map(|(value, category)| CustomTerm { value: value.into(), category: category.into() })
        .collect()
}

/// The derivation the clients used for a local verdict before gate-core reported members.
fn derived(text: &str, verdict: &Verdict, terms: &[CustomTerm]) -> Members {
    let map = verdict.obfuscation_map.clone().unwrap_or_default();
    let terms: Vec<(&str, &str)> = terms.iter().map(|t| (t.value.as_str(), t.category.as_str())).collect();
    members(text, verdict.signals.iter().map(|s| (s.name.as_str(), s.span)), &map, &terms, false)
}

/// The members of `placeholder` the derivation found by position: the categories of the verdict's
/// sensitive signals whose span is one where the placeholder stands in the output (gate-core gives
/// every member of a union the union's span), and of the terms that match inside such a span.
fn by_position(text: &str, verdict: &Verdict, placeholder: &str, terms: &[CustomTerm]) -> BTreeSet<String> {
    let original = &verdict.obfuscation_map.as_ref().unwrap()[placeholder];
    let mut out = BTreeSet::new();
    for s in &verdict.signals {
        let Some((a, b)) = s.span else { continue };
        if text.get(a..b) != Some(original.as_str()) {
            continue;
        }
        if let Some(c) = aam_core::members::signal_category(&s.name) {
            out.insert(c.to_string());
        }
        if s.name == "sensitive.custom_term" {
            // The terms gate-core finds in the span by themselves.
            for t in terms {
                let mut only = builtin_policy("aam.user").unwrap();
                only.custom_terms = vec![t.clone()];
                if process_with_policy(original, &only).signals.iter().any(|s| s.name == "sensitive.custom_term") {
                    out.insert(gate_core::placeholder_category(&t.category));
                }
            }
        }
    }
    out
}

#[test]
fn reported_members_against_the_text_derivation() {
    let prompts = prompts();
    let mut judged = 0usize;
    let mut entries = 0usize;
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    let mut shrinks: Vec<String> = Vec::new();
    for policy_id in ["aam.user", "aam.document"] {
        for (with_terms, names) in [(false, false), (true, true)] {
            let mut policy = builtin_policy(policy_id).unwrap();
            policy.signal_toggles.names = names;
            if with_terms {
                policy.custom_terms = terms();
            }
            for (i, text) in prompts.iter().enumerate() {
                let verdict = process_with_policy(text, &policy);
                judged += 1;
                let Some(map) = verdict.obfuscation_map.as_ref() else { continue };
                let old = derived(text, &verdict, &policy.custom_terms);
                let new = beyond_own(verdict.members.clone());
                for placeholder in map.keys() {
                    entries += 1;
                    let before = old.get(placeholder).cloned().unwrap_or_default();
                    let after = new.get(placeholder).cloned().unwrap_or_default();
                    if before == after {
                        continue;
                    }
                    let gained: BTreeSet<&String> = after.difference(&before).collect();
                    let lost: BTreeSet<&String> = before.difference(&after).collect();
                    let positional = by_position(text, &verdict, placeholder, &policy.custom_terms);
                    let where_ = format!("prompt {i} ({policy_id}, terms {with_terms}): {placeholder} {before:?} -> {after:?}");
                    if before.contains(UNKNOWN_TERM) && !after.contains(UNKNOWN_TERM) {
                        if gained.is_empty() {
                            // A term signal elsewhere whose span text holds this original: no term is a member here.
                            *kinds.entry("?term dropped (a term signal elsewhere, by substring)").or_default() += 1;
                            let term_on_it = verdict.signals.iter().any(|s| {
                                s.name == "sensitive.custom_term" && s.span.and_then(|(a, b)| text.get(a..b)) == Some(map[placeholder].as_str())
                            });
                            assert!(!term_on_it, "{where_}: a term signal stands on it");
                            shrinks.push(where_.clone());
                        } else {
                            *kinds.entry("?term became the term's own category").or_default() += 1;
                        }
                    }
                    let lost_real: Vec<&String> = lost.iter().copied().filter(|c| c.as_str() != UNKNOWN_TERM).collect();
                    if !lost_real.is_empty() {
                        *kinds.entry("a category lost (by substring)").or_default() += 1;
                        for c in &lost_real {
                            assert!(!positional.contains(*c), "{where_}: lost {c}, a member by position");
                        }
                        shrinks.push(where_.clone());
                    }
                    if gained.iter().any(|c| !positional.contains(*c)) {
                        *kinds.entry("gained beyond the members by position").or_default() += 1;
                        println!("gained: {where_}");
                    }
                }
            }
        }
    }
    println!("{judged} judgments, {entries} map entries; differences by kind: {kinds:?}");
    for s in &shrinks {
        println!("shrink: {s}");
    }
    // The over-associating prompts above do shrink, and the other-spelling ones become exact.
    assert!(kinds.get("a category lost (by substring)").is_some_and(|&n| n > 0), "{kinds:?}");
    assert!(kinds.get("?term dropped (a term signal elsewhere, by substring)").is_some_and(|&n| n > 0), "{kinds:?}");
    assert!(kinds.get("?term became the term's own category").is_some_and(|&n| n > 0), "{kinds:?}");
    assert!(!kinds.contains_key("gained beyond the members by position"), "{kinds:?}");
}
