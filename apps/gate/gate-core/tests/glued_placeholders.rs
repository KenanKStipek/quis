//! A deletion never glues a placeholder to a word, whether or not the text came from an AAM plugin
//! (atomic placeholders, hybrid mode). A redacted run between two word characters is written as the
//! censor marker (`glued_words.rs`), so a word on either side that is a placeholder (the input's, the
//! plugin's local terms' included, or one the verdict writes: `EMAIL_48` + `DACTED]`, `PERSON_1` +
//! `3,`) stays one, and no two words join into one (`EMAIL_` + `1`): the same bytes go, and the
//! clients' join guard accepts the answer.
//!
//! The deletions come from a rule pack whose rules are redacted (`pattern.ward: redact`), the
//! shapes the hybrid marker corpus met: a span that starts right after a placeholder and ends
//! inside a word, a literal marker or a number.

use gate_core::{builtin_policy, process_with_rule_pack, Action, Policy, RulePack, RulePackDoc, Verdict};

fn pack(patterns: &[&str]) -> RulePack {
    let rules: Vec<serde_json::Value> = patterns
        .iter()
        .enumerate()
        .map(|(i, p)| {
            serde_json::json!({ "id": format!("w-{i:012}"), "name": format!("pattern.ward.cut{i}"), "category": "pattern",
                                "kind": "regex", "pattern": p, "score": 0.1, "meta": {} })
        })
        .collect();
    let doc: RulePackDoc = serde_json::from_value(serde_json::json!({
        "id": "glue", "version": "1", "channel": "candidate", "family": "general", "targets": ["*"],
        "normalization": "nfkc-strip-zw/1", "min_gate_core": "0.1.0", "rules": rules, "meta": {}
    }))
    .unwrap();
    RulePack::compile(&doc).unwrap()
}

/// `aam.document` (the hosted gate's document policy), names on, the pack's rules redacted.
fn policy(atomic: bool) -> Policy {
    let mut p = builtin_policy("aam.document").unwrap();
    p.atomic_placeholders = atomic;
    p.signal_toggles.names = true;
    // The rules' own spans: an attack's whole sentence rarely ends inside a word (`attack_sentences.rs`).
    p.whole_sentences = false;
    p.category_overrides.insert(0, ("pattern.ward".into(), Action::Redact));
    p
}

fn judge(prompt: &str, patterns: &[&str], atomic: bool) -> Verdict {
    process_with_rule_pack(prompt, &policy(atomic), Some(&pack(patterns)))
}

fn output(prompt: &str, patterns: &[&str], atomic: bool) -> String {
    judge(prompt, patterns, atomic).output_prompt.expect("not rejected")
}

/// Marker seed 0: a span from right after a local placeholder to inside a literal marker.
#[test]
fn a_deletion_ending_inside_a_marker_after_a_placeholder_is_a_marker() {
    let prompt = "Reiff,EMAIL_48,[REDACTED][REDACTED]\n357,x[REDACTED];EMAIL_49 end";
    let cut = r",\[REDACTED\]\[REDACTED\]\n357,x\[REDA";
    for atomic in [false, true] {
        assert_eq!(output(prompt, &[cut], atomic), "Reiff,EMAIL_48[REDACTED]CTED];EMAIL_49 end");
    }
}

/// Marker seed 3, hosted: the gate's own name placeholder, then a span that ends inside a number.
#[test]
fn a_deletion_between_a_name_and_a_number_is_a_marker() {
    let prompt = "Met Jane Doe 3573, then left.";
    let v = judge(prompt, &[" 357"], true);
    assert_eq!(v.obfuscation_map.as_ref().map(|m| m.get("PERSON_1").cloned()), Some(Some("Jane Doe".to_string())), "{v:?}");
    assert_eq!(v.output_prompt.as_deref(), Some("Met PERSON_1[REDACTED]3, then left."));
    assert_eq!(output(prompt, &[" 357"], false), "Met PERSON_1[REDACTED]3, then left.");
}

/// Marker seed 3, local: the plugin's own placeholder, then a span that ends inside a number.
#[test]
fn a_deletion_after_a_local_placeholder_ending_inside_a_number_is_a_marker() {
    let prompt = "Met PERSON_13 3573, then left.";
    for atomic in [false, true] {
        assert_eq!(output(prompt, &[" 357"], atomic), "Met PERSON_13[REDACTED]3, then left.");
    }
}

/// The mirror shape: a span that starts inside a word and ends right before a placeholder.
#[test]
fn a_deletion_from_inside_a_word_up_to_a_placeholder_is_a_marker() {
    let prompt = "see abcd EMAIL_1 now";
    for atomic in [false, true] {
        assert_eq!(output(prompt, &["cd "], atomic), "see ab[REDACTED]EMAIL_1 now");
    }
}

/// A placeholder of the plugin's own local terms (`CODENAME_1`, `CLIENT_2`), which the hosted policy
/// doesn't know: a placeholder by its shape, so the same.
#[test]
fn a_deletion_after_a_local_term_placeholder_is_a_marker() {
    for placeholder in ["CODENAME_1", "CLIENT_2"] {
        let prompt = format!("Met {placeholder} 3573, then left.");
        for atomic in [false, true] {
            assert_eq!(output(&prompt, &[" 357"], atomic), format!("Met {placeholder}[REDACTED]3, then left."));
        }
    }
}

/// A deletion that would join two words into a placeholder (`EMAIL_` + `1`) is a marker too: the
/// join would make a placeholder no word was.
#[test]
fn a_deletion_that_would_form_a_placeholder_is_a_marker() {
    for atomic in [false, true] {
        assert_eq!(output("keep EMAIL_ x 1 here", &[" x "], atomic), "keep EMAIL_[REDACTED]1 here");
    }
}

/// A deletion that leaves a boundary on either side stays one.
#[test]
fn elsewhere_a_deletion_stays_one() {
    assert_eq!(output("EMAIL_1 x 357 end", &[" x"], true), "EMAIL_1 357 end");
}

/// The marker takes exactly the bytes the deletion would have, with atomic placeholders or without.
#[test]
fn the_marker_deletes_the_same_bytes() {
    let prompt = "Met PERSON_13 3573, then left.";
    let with = judge(prompt, &[" 357"], true);
    let without = judge(prompt, &[" 357"], false);
    assert_eq!(with.action, without.action);
    assert_eq!(serde_json::to_value(&with.signals).unwrap(), serde_json::to_value(&without.signals).unwrap());
    assert_eq!(with.output_prompt.unwrap().replace("[REDACTED]", ""), prompt.replacen(" 357", "", 1));
}
