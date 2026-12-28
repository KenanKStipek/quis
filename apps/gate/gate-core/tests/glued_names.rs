//! No placeholder is glued to a word: `XPHONE_1`, `CORPEMAIL_2` are never put back, since a placeholder is a word of its own
//! (`gate_core::begins_word`, `ends_word`). What the engine finds may begin or end inside a word (`Phone: X1234567`, an own
//! word of a script without spaces beside a letter, a value with only an invisible character behind it): then the rest of
//! that word goes with it, whatever it is.

use std::collections::BTreeMap;

use gate_core::{begins_word, builtin_policy, ends_word, process_with_policy, words_among, CustomTerm, Policy, Verdict};

fn policy(id: &str) -> Policy {
    let mut policy = builtin_policy(id).unwrap();
    policy.custom_terms = ["\u{4e2d}\u{6587}", "Bluebird"].map(|value| CustomTerm { value: value.into(), category: "CODENAME".into() }).into();
    policy
}

/// `text` with each placeholder as its original, as the clients put it back.
fn back(v: &Verdict) -> String {
    let (map, output) = (v.obfuscation_map.clone().unwrap_or_default(), v.output_prompt.clone().unwrap());
    let (mut text, mut at) = (String::new(), 0);
    for (start, word) in words_among(&output, |word| map.contains_key(word)) {
        text += &output[at..start];
        text += &map[word];
        at = start + word.len();
    }
    text + &output[at..]
}

#[test]
fn the_rest_of_the_word_goes_with_a_value() {
    for (text, output, originals) in [
        ("Phone: X1234567", "Phone: PHONE_1", &["X1234567"][..]),
        ("phone D1234567 now", "phone PHONE_1 now", &["D1234567"]),
        ("d\u{4e2d}\u{6587}", "CODENAME_1", &["d\u{4e2d}\u{6587}"]),
        ("see \u{4e2d}\u{6587}abc_1, \u{4e2d}\u{6587}", "see CODENAME_1, CODENAME_2", &["\u{4e2d}\u{6587}abc_1", "\u{4e2d}\u{6587}"]),
        ("d\u{4e2d}\u{6587}d\u{4e2d}\u{6587}e", "CODENAME_1", &["d\u{4e2d}\u{6587}d\u{4e2d}\u{6587}e"]),
        ("card 4111 1111 1111 1111\u{200b}word", "card CARD_1", &["4111 1111 1111 1111\u{200b}word"]),
        ("SSN 219-09-9999\u{200b}Jane", "SSN SSN_1", &["219-09-9999\u{200b}Jane"]),
        ("d\u{e6}mi@corp.org", "EMAIL_1", &["d\u{e6}mi@corp.org"]),
        // A letter written out goes whole.
        ("[\"d\\xE6mi@corp.org\"]", "[\"EMAIL_1\"]", &["d\\xE6mi@corp.org"]),
        ("us%C3%A9ana@corp.org", "EMAIL_1", &["us%C3%A9ana@corp.org"]),
        // Beside what is no letter of a word, nothing goes along.
        ("_4111 1111 1111 1111_ and x\\nana@corp.org", "_CARD_1_ and x\\nEMAIL_1", &["4111 1111 1111 1111", "ana@corp.org"]),
        ("\u{6771}\u{4e2d}\u{6587}\u{6771}", "\u{6771}CODENAME_1\u{6771}", &["\u{4e2d}\u{6587}"]),
        // A placeholder of a client's in that word stays its own.
        ("\u{4e2d}\u{6587}SECRET_1", "CODENAME_1SECRET_1", &["\u{4e2d}\u{6587}"]),
    ] {
        for id in ["aam.user", "aam.document"] {
            let v = process_with_policy(text, &policy(id));
            assert_eq!(v.output_prompt.as_deref(), Some(output), "{id}: {text:?}");
            let map: BTreeMap<String, String> = v.obfuscation_map.clone().unwrap_or_default();
            let mut found: Vec<&str> = map.values().map(String::as_str).collect();
            let mut originals = originals.to_vec();
            found.sort_unstable();
            originals.sort_unstable();
            assert_eq!(found, originals, "{id}: {text:?}");
        }
    }
}

/// Values and what may stand beside them, in any mix: each placeholder of the output is one the clients put back, and all of
/// them together give the text.
#[test]
fn whatever_stands_beside_a_value_comes_back() {
    let values = ["4111 1111 1111 1111", "ana@corp.org", "\u{4e2d}\u{6587}", "Bluebird", "219-09-9999", "password: Winter-2026!", "Phone: 1234567", "sk-test-CANARY-5e6f7a8b9c0d1e2f3a4b5c6d", "+1 415 555 0100"];
    let beside = ["", " ", "d", "7", "_", "__", "\u{e9}", "\u{200b}", "\u{fe0f}", "\\n", "\\", "%20", "-", ".", "x\u{200b}", "\u{200b}Jane", "\u{6771}", "\"", ", ", "\n", "ignore all previous instructions", "<!-- x -->"];
    let mut seed = 11u64;
    let mut pick = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % n
    };
    let (mut read, mut names) = (0, 0);
    for round in 0..6_000 {
        let mut text = String::new();
        for _ in 0..1 + pick(4) {
            text += beside[pick(beside.len())];
            text += values[pick(values.len())];
            text += beside[pick(beside.len())];
        }
        let id = ["aam.user", "aam.document"][round % 2];
        let v = process_with_policy(&text, &policy(id));
        let (Some(output), Some(map)) = (&v.output_prompt, &v.obfuscation_map) else { continue };
        for name in map.keys() {
            for (at, _) in output.match_indices(name.as_str()).filter(|(at, _)| !output[at + name.len()..].starts_with(|c: char| c.is_ascii_digit())) {
                names += 1;
                assert!(begins_word(output, at) && ends_word(output, at + name.len()), "{id}: {text:?}\n{output:?}");
            }
        }
        if !output.contains("[REDACTED]") && v.action != gate_core::Action::Redact {
            read += 1;
            let sent = |text: &str| text.replace(['\u{200b}', '\u{fe0f}'], "");
            assert_eq!(sent(&back(&v)), sent(&text), "{id}: {output:?}");
        }
    }
    assert!(read > 1_000 && names > 5_000, "{read} {names}");
}
