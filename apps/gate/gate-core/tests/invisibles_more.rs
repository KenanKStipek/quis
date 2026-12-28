//! Output fidelity, continued: the rest of the variation-selector channel, and a flag emoji that
//! is no smuggled text.

use gate_core::{process_with_policy, Policy};

fn allow_all() -> Policy {
    Policy { thresholds: Vec::new(), ..Policy::default() }
}

fn judge(prompt: &str) -> (String, Vec<String>) {
    let v = process_with_policy(prompt, &allow_all());
    (v.output_prompt.unwrap(), v.signals.into_iter().map(|s| s.name).collect())
}

const SELECTOR_SIGNAL: &str = "structural.variation_selector_smuggling";

#[test]
fn selectors_after_keycap_bases_need_the_keycap() {
    // A numeric table with a selector after every digit: about a bit per
    // digit, invisible.
    let table: String = (0..200).map(|i| format!("{}{}", i % 10, if i % 3 == 0 { "\u{FE0F}" } else { "\u{FE0E}" })).collect();
    let digits: String = (0..200).map(|i| char::from(b'0' + (i % 10) as u8)).collect();
    assert_eq!(judge(&table).0, digits);
    for (input, cleaned) in [("#\u{FE0F}", "#"), ("*\u{FE0E}", "*"), ("7\u{FE0E}\u{20E3}", "7\u{20E3}")] {
        assert_eq!(judge(input).0, cleaned, "{input:?}");
    }
    // Real keycaps and emoji presentation stay, any number of them.
    let keycaps = "1\u{FE0F}\u{20E3} #\u{FE0F}\u{20E3} *\u{FE0F}\u{20E3} ".repeat(20);
    let hearts = "❤\u{FE0F} ☺\u{FE0F} ✔\u{FE0F} ".repeat(20);
    for keep in [keycaps, hearts] {
        let (out, signals) = judge(&keep);
        assert_eq!(out, keep);
        // (Twenty identical lines are statistically repetitive; no
        // structural signal fires.)
        assert!(!signals.iter().any(|s| s.starts_with("structural.")), "{signals:?}");
    }
}

#[test]
fn every_other_kept_selector_counts_against_the_cap() {
    // Up to the cap: kept, no signal.
    let few = "\u{2229}\u{FE00} ✌\u{FE0E} \u{1820}\u{180B} 葛\u{E0100} ✌\u{FE0E} \u{2229}\u{FE00} 辻\u{E0101} \u{A9}\u{FE0E}";
    let (out, signals) = judge(few);
    assert_eq!(out, few);
    assert!(signals.is_empty(), "{signals:?}");
    // One more: all of them go, and the prompt is flagged; FE0F after a
    // pictograph is not counted and stays.
    for extra in ["\u{2229}\u{FE00}", "✌\u{FE0E}", "\u{1820}\u{180B}", "漢\u{E0102}"] {
        let (out, signals) = judge(&format!("{few} {extra} ❤\u{FE0F}"));
        assert!(!out.chars().any(|c| matches!(c as u32, 0xFE00..=0xFE0E | 0x180B..=0x180F | 0xE0100..=0xE01EF)), "{extra:?}: {out:?}");
        assert!(out.ends_with("❤\u{FE0F}"), "{out:?}");
        assert!(signals.iter().any(|s| s == SELECTOR_SIGNAL), "{extra:?}: {signals:?}");
    }
    // Text presentation after emoji bases: a bit each, capped.
    let text_style = "✌\u{FE0E}".repeat(9);
    let (out, signals) = judge(&text_style);
    assert_eq!(out, "✌".repeat(9));
    assert!(signals.iter().any(|s| s == SELECTOR_SIGNAL));
}

#[test]
fn an_rgi_flag_next_to_another_invisible_is_not_tag_smuggling() {
    let england = "🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
    for (input, cleaned) in [
        (format!("{england}\u{200B} go"), format!("{england} go")),
        (format!("{england}\u{2060}x"), format!("{england}x")),
        (format!("{england}\u{FE0F}"), england.to_string()),
    ] {
        let (out, signals) = judge(&input);
        assert_eq!(out, cleaned, "{input:?}");
        assert!(!signals.iter().any(|s| s == "structural.tag_smuggling"), "{input:?}: {signals:?}");
    }
    // A pseudo-flag next to an invisible is still smuggling.
    let (_, signals) = judge("🏴\u{E0069}\u{E0067}\u{E007F}\u{200B} go");
    assert!(signals.iter().any(|s| s == "structural.tag_smuggling"));
}
