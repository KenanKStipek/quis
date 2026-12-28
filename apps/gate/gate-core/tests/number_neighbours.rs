//! A card number, a phone number, an IBAN and the other validated values are found with ordinary
//! digits beside them: a security code, an expiry date, an order number, another value. The patterns
//! read as many digits as they can, the neighbours included, so a value that is found alone can be
//! lost beside one. All values are fakes (test card numbers, `555-01xx` phone numbers, the IBAN
//! registry's examples).

use gate_core::{builtin_policy, process_with_policy, Action, Verdict};

fn judge(text: &str) -> Verdict {
    process_with_policy(text, &builtin_policy("aam.user").unwrap())
}

/// The prompt that goes out, and that every original comes back exactly.
fn sent(text: &str) -> String {
    let v = judge(text);
    let out = v.output_prompt.clone().unwrap_or_else(|| panic!("{text:?}: {:?}", v.action));
    let mut back = out.clone();
    // Longest placeholder first: `CARD_1` is a prefix of `CARD_10`.
    let mut map: Vec<(String, String)> = v.obfuscation_map.unwrap_or_default().into_iter().collect();
    map.sort_by_key(|(placeholder, _)| std::cmp::Reverse(placeholder.len()));
    for (placeholder, original) in map {
        back = back.replace(&placeholder, &original);
    }
    assert_eq!(back, text, "restored from {out:?}");
    out
}

/// One valid card of each printed shape.
const CARDS: [&str; 7] = [
    "4111 1111 1111 1111",
    "5555-5555-5555-4444",
    "6011 0009 9013 9424",
    "3530 1113 3330 0000",
    "3782 822463 10005",
    "3056 930902 5904",
    "6212 3456 7890 0000 003",
];

#[test]
fn a_card_beside_other_digits_is_replaced_alone() {
    for (text, expected) in [
        ("Charge card 4111 1111 1111 1111 please", "Charge card CARD_1 please"),
        ("Charge card 4111 1111 1111 1111 123 please", "Charge card CARD_1 123 please"),
        ("exp 12/27 4111 1111 1111 1111 please", "exp 12/27 CARD_1 please"),
        ("Order 1234 4111 1111 1111 1111 please", "Order 1234 CARD_1 please"),
        ("Amex 3782 822463 10005 1234", "Amex CARD_1 1234"),
        ("Diners 3056 930902 5904 123", "Diners CARD_1 123"),
        ("1234 6212 3456 7890 0000 003 567", "1234 CARD_1 567"),
        // On both sides, and with a dash between.
        ("Order 1234 4111 1111 1111 1111 12/27 123", "Order 1234 CARD_1 12/27 123"),
        ("2026-12-22 4111 1111 1111 1111 1227 123", "2026-12-22 CARD_1 1227 123"),
        ("ref 1234-4111-1111-1111-1111-123", "ref 1234-CARD_1-123"),
        ("4111 1111 1111 1111-123", "CARD_1-123"),
        ("5 4111-1111-1111-1111 7", "5 CARD_1 7"),
        // Across a line break.
        ("1234\n4111 1111 1111 1111\n123", "1234\nCARD_1\n123"),
        ("12 34\n56 4111 1111 1111 1111 123\n456 7", "12 34\n56 CARD_1 123\n456 7"),
        // Two cards in one run, and a repeat.
        ("4111 1111 1111 1111 5555 5555 5555 4444", "CARD_1 CARD_2"),
        ("4111-1111-1111-1111 5555 5555 5555 4444 123", "CARD_1 CARD_2 123"),
        ("4111 1111 1111 1111 123 3782 822463 10005 1234", "CARD_1 123 CARD_2 1234"),
        ("4111 1111 1111 1111 123 4111 1111 1111 1111", "CARD_1 123 CARD_1"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// Amex's and Diners' own groups, for each of their prefixes.
#[test]
fn every_amex_and_diners_prefix_is_found_beside_other_digits() {
    for (prefix, rest) in [("34", "00 000000 0000"), ("37", "00 000000 0000"), ("30", "00 000000 000"), ("36", "00 000000 000"), ("38", "00 000000 000"), ("39", "00 000000 000")] {
        let found = (0..10).filter(|check| sent(&format!("12 {prefix}{rest}{check} 34")) == "12 CARD_1 34").count();
        assert_eq!(found, 1, "{prefix}: one check digit in ten");
    }
}

/// A number written without separators needs a card word near it, beside other digits too.
#[test]
fn an_unformatted_card_beside_other_digits_needs_a_card_word() {
    for (text, expected) in [
        ("card 4111111111111111 123", "card CARD_1 123"),
        ("visa 12/27 4111111111111111 please", "visa 12/27 CARD_1 please"),
        ("card 1234 4111111111111111-123", "card 1234 CARD_1-123"),
        ("amex 378282246310005 1234", "amex CARD_1 1234"),
        ("card 4111111111111111 5555555555554444 cvv 123", "card CARD_1 CARD_2 cvv 123"),
        ("card 1234 6212345678900000003 567", "card 1234 CARD_1 567"),
        ("card 1234 4222222222222 567", "card 1234 CARD_1 567"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    for text in ["order 4111111111111111 123", "id 1234 4111111111111111", "4111111111111111 5555555555554444"] {
        assert_eq!(judge(text).action, Action::Allow, "{text:?}");
    }
}

/// People type every card in fours, an Amex and a Diners too, or in eights: with a card word near, groups of four and
/// what is left are a card, whichever of them are written together.
#[test]
fn a_card_typed_in_fours_beside_other_digits_needs_a_card_word() {
    for (text, expected) in [
        ("Amex 3714 4963 5398 431", "Amex CARD_1"),
        ("Amex 3714 4963 5398 431 12/27", "Amex CARD_1 12/27"),
        ("Amex 1001 3714 4963 5398 431", "Amex 1001 CARD_1"),
        ("card 3782-8224-6310-005 12/27", "card CARD_1 12/27"),
        ("card 3400-0000-0000-009 123", "card CARD_1 123"),
        ("Diners 3056 9309 0259 04 123", "Diners CARD_1 123"),
        ("diners 12/27 3852 0000 0232 37", "diners 12/27 CARD_1"),
        ("card no 41111111 11111111 12/27", "card no CARD_1 12/27"),
        ("card 4111 11111111 1111 12/27", "card CARD_1 12/27"),
        ("card 1234 4111 1111 11111111 5", "card 1234 CARD_1 5"),
        ("card 411111111111 1111 123", "card CARD_1 123"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    for text in [
        "Ref 1001 3714 4963 5398 431",
        "Ref 3056 9309 0259 04 123",
        "no 41111111 11111111 12/27",
        // Fifteen digits in fours that start as no Amex does, and fourteen as no Diners does (both checksums valid).
        "card 12 4111 1111 1111 116 55",
        "card 12 6011 1111 1111 10 55",
        // Groups of no card, two kinds of separator.
        "card 7 41 1111 1111 1111 1111 7",
        "card 7 41111111-1111 1111 7",
        "card 7 41 1111 111111 1111 7",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
}

/// What still isn't a card inside a run: a checksum that fails, no issuer's prefix, groups no card is
/// printed in, two kinds of separator, a group that belongs to a longer word.
#[test]
fn digits_that_are_not_a_printed_card_stay() {
    for text in [
        "1234 4111 1111 1111 1112 123",
        // Valid checksums, no issuer: 1…, 9….
        "55 1111 1111 1111 1117 55",
        "55 9111 1111 1111 1111 55",
        // The digits of a test card in other groups.
        "12 41 1111 1111 1111 1111 34",
        "12 411 111 111 111 1111 34",
        "7 41111111 11111111 7",
        // Amex's and Diners' groups with other issuers' prefixes (both checksums valid).
        "55 4111 111111 11116 55",
        "55 6011 111111 1110 55",
        // Two kinds of separator.
        "12 4111 1111-1111 1111 34",
        // The first or last group is part of a word.
        "x4111 1111 1111 1111 123",
        "123 4111 1111 1111 1111x",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
}

/// A row of 4-digit numbers has a card's shape at every one of them, and one in ten passes the checksum: past eight in a
/// row a card word decides, as it does for a number without separators. Other groups end the row: a date, a code.
#[test]
fn a_card_in_a_long_row_of_numbers_needs_a_card_word() {
    let row = "1204 9780 9461 4111 1111 1111 1111 1523 9047";
    let v = judge(row);
    assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(row)), "{:?}", v.signals);
    assert_eq!(sent("1204 9780 4111 1111 1111 1111 1523 9047"), "1204 9780 CARD_1 1523 9047");
    assert_eq!(sent(&format!("card: {row}")), "card: 1204 9780 9461 CARD_1 1523 9047");
    // A year and twelve months of figures.
    let year = "2025 9780 9461 1519 1476 4111 1111 1111 1111 1523 9047 2031 1105";
    assert_eq!(judge(year).action, Action::Allow);
    // Each row is counted alone, the last one too, and only its 4-digit groups.
    assert_eq!(sent(&format!("5 5555 5555 5555 4444\n{row}\n5 3782 822463 10005")), format!("5 CARD_1\n{row}\n5 CARD_2"));
    assert_eq!(sent("2026-12-22 1001 2 4111 1111 1111 1111 12-27 123 2026-12-24"), "2026-12-22 1001 2 CARD_1 12-27 123 2026-12-24");
    assert_eq!(sent("4111 1111 1111 1111 123 5555 5555 5555 4444 456 6011 0009 9013 9424 789"), "CARD_1 123 CARD_2 456 CARD_3 789");
    assert_eq!(sent("1 2 3 4 5 6 7 8 9 4111 1111 1111 1111 1 2 3 4"), "1 2 3 4 5 6 7 8 9 CARD_1 1 2 3 4");
    // A long row before, or after, doesn't count.
    assert_eq!(sent("1204 9780 9461 1519 1476 1204 9780 9461 1519 12 4111 1111 1111 1111 5"), "1204 9780 9461 1519 1476 1204 9780 9461 1519 12 CARD_1 5");
}

/// Cards that make up a whole row, but for one group more and an expiry date behind each, are cards: a row of figures
/// hardly ever passes the checksum in all of its places at once.
#[test]
fn cards_side_by_side_fill_a_row() {
    let (a, b, c) = ("4111 1111 1111 1111", "5555 5555 5555 4444", "4242 4242 4242 4242");
    for (text, expected) in [
        (format!("4711 {a} {a}"), "4711 CARD_1 CARD_1"),
        (format!("4711 {a} {b}"), "4711 CARD_1 CARD_2"),
        (format!("call 415-555-0123 {a} {b}"), "call PHONE_1 CARD_1 CARD_2"),
        (format!("{a} {b} 4711"), "CARD_1 CARD_2 4711"),
        (format!("{a} 4711 {b}"), "CARD_1 4711 CARD_2"),
        (format!("{a} 1227 {b} 0928"), "CARD_1 1227 CARD_2 0928"),
        (format!("4711 {a} 1227 {b} 0928"), "4711 CARD_1 1227 CARD_2 0928"),
        (format!("4711 {a} {b} {c}"), "4711 CARD_1 CARD_2 CARD_3"),
        (format!("4711 {a} {b}\n4712 {b} {c}\n"), "4711 CARD_1 CARD_2\n4712 CARD_2 CARD_3\n"),
        (format!("4711 {} {}", a.replace(' ', "-"), b.replace(' ', "-")), "4711 CARD_1 CARD_2"),
        (format!("4711-{}-{}", a.replace(' ', "-"), b.replace(' ', "-")), "4711-CARD_1-CARD_2"),
    ] {
        assert_eq!(sent(&text), expected, "{text}");
    }
    for text in [format!("4711 4712 {a} {b}"), format!("4711 {a} 4712 4713 {b}"), format!("1204 9780 9461 {a} 1523 9047"), format!("4711 4712 {a} {b}\n1227"), "1200 1350 1400 1500 1600 1700 1800 1900 2000 2100".to_string()] {
        assert_eq!(judge(&text).output_prompt.as_deref(), Some(text.as_str()));
    }
    // A card in the line above fills nothing.
    let row = "1204 9780 9461 4111 1111 1111 1111 1523 9047";
    assert_eq!(sent(&format!("{b}\n{row}")), format!("CARD_1\n{row}"));
}

/// A row of a table that starts with a year and holds nothing but 4-digit numbers is a year and its figures, a card's
/// shape among them or not. A card word near it, or an expiry date after the number, says it's a card.
#[test]
fn a_year_and_its_figures_are_no_card() {
    for text in [
        "2024 5410 5523 5611 5702",
        "2024 4111 1111 1111 1111",
        "Year Q1 Q2 Q3 Q4\n2023 4905 5012 5108 5344\n2024 5410 5523 5611 5702\n2025 5500 5601 5702 5803",
        "1999 4111 1111 1111 1111",
        "  2024 4111 1111 1111 1111\r\n",
        "                    2024 4111 1111 1111 1111",
        "2024 4111 1111 1111 1111\n1227 5",
        "2024 1204 4111 1111 1111 1111 9047",
        // No such month, a year long past.
        "2024 4111 1111 1111 1111 1327",
        "2024 4111 1111 1111 1111 0027",
        "2024 4111 1111 1111 1111 1219",
        // An expiry date somewhere else.
        "2024 1227 4111 1111 1111 1111",
        "2024 4111 1111 1111 1111 9047 1227",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
    for (text, expected) in [
        // Rows of an export.
        ("2026 4111 1111 1111 1111 1227", "2026 CARD_1 1227"),
        ("2026 1001 4111 1111 1111 1111 0131", "2026 1001 CARD_1 0131"),
        ("2026 4111 1111 1111 1111 12/27", "2026 CARD_1 12/27"),
        ("2026 4111 1111 1111 1111 1227 123", "2026 CARD_1 1227 123"),
        ("2026-12-22 4111 1111 1111 1111 1227", "2026-12-22 CARD_1 1227"),
        ("2026 1 4111 1111 1111 1111", "2026 1 CARD_1"),
        ("card\n2026 4111 1111 1111 1111", "card\n2026 CARD_1"),
        // Not a row of its own, not a year, another separator.
        ("Jane 2026 4111 1111 1111 1111", "Jane 2026 CARD_1"),
        ("2026 4111 1111 1111 1111 Jane", "2026 CARD_1 Jane"),
        ("Jane                                        2026 4111 1111 1111 1111", "Jane                                        2026 CARD_1"),
        ("2026 4111 1111 1111 1111                                        Jane", "2026 CARD_1                                        Jane"),
        ("2126 4111 1111 1111 1111", "2126 CARD_1"),
        ("1899 4111 1111 1111 1111", "1899 CARD_1"),
        ("2026-4111-1111-1111-1111", "2026-CARD_1"),
        ("2024\n1001 4111 1111 1111 1111\n2025", "2024\n1001 CARD_1\n2025"),
        ("2024 4111 1111 1111 1111 1001\n1001 5555 5555 5555 4444", "2024 4111 1111 1111 1111 1001\n1001 CARD_1"),
        // The same number, a card elsewhere in the text.
        ("2024 4111 1111 1111 1111 1001\n1001 4111 1111 1111 1111", "2024 CARD_1 1001\n1001 CARD_1"),
        // Where the pattern for a card on its own happens to start at it, as before.
        ("2024 1204 9780 9461 4111 1111 1111 1111", "2024 1204 9780 9461 CARD_1"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// Numbers given out in order, or near each other, are ids: four groups that each rise by less than 100 are a card only
/// with a card word near.
#[test]
fn ids_in_order_are_no_card() {
    // Each holds a valid checksum with an issuer's prefix, which nothing else beside it would hide.
    for text in ["5 4123 4124 4125 4126 7", "5 4100 4199 4298 4306 7", "12 5101-5102-5103-5106 3"] {
        assert_eq!(judge(text).action, Action::Allow, "{text:?}: {:?}", judge(text).output_prompt);
    }
    for (text, expected) in [
        ("card 5 4123 4124 4125 4126 7", "card 5 CARD_1 7"),
        // One that rises by 100 or more, stays or falls.
        ("5 4100 4200 4201 4218 7", "5 CARD_1 7"),
        ("5 4444 4444 4444 4448 7", "5 CARD_1 7"),
        ("5 4125 4124 4123 4126 7", "5 CARD_1 7"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

const SEPARATORS: [&str; 8] = [" ", "-", "\n", ", ", " / ", ": ", "\t", " ("];
/// Ordinary digits beside a value.
const NEIGHBOURS: [&str; 16] =
    ["1", "44", "123", "1234", "12345", "123456", "4711234", "12/27", "12-27", "1227", "2026-12-22", "22.12.2026", "10:30", "2 x 3", "1.5", "#1001"];

fn beside(value: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for sep in SEPARATORS {
        for n in NEIGHBOURS {
            out.push((String::new(), value.to_string(), format!("{sep}{n}")));
            out.push((format!("{n}{sep}"), value.to_string(), String::new()));
            for m in ["7", "123", "1234", "12/27"] {
                out.push((format!("{n}{sep}"), value.to_string(), format!("{sep}{m}")));
            }
        }
    }
    out
}

/// Every card shape beside every ordinary neighbour, on each side and on both, with each separator.
#[test]
fn every_card_shape_is_found_beside_every_neighbour() {
    let mut missed = Vec::new();
    for card in CARDS {
        assert_eq!(sent(card), "CARD_1");
        for (before, value, after) in beside(card) {
            let text = format!("Note {before}{value}{after} end");
            let out = sent(&text);
            if out != format!("Note {before}CARD_1{after} end") {
                missed.push(format!("{text:?} -> {out:?}"));
            }
        }
    }
    assert!(missed.is_empty(), "{} missed:\n{}", missed.len(), missed.join("\n"));
}

#[test]
fn an_iban_beside_a_reference_or_another_iban_is_replaced_alone() {
    for (text, expected) in [
        // A reference shaped like an IBAN's start (two letters, two digits), read on into the IBAN.
        ("FY26 DE89 3704 0044 0532 0130 00 paid", "FY26 IBAN_1 paid"),
        ("ref KD12 GB82 WEST 1234 5698 7654 32", "ref KD12 IBAN_1"),
        ("KD1234567890 DE89370400440532013000 please", "KD1234567890 IBAN_1 please"),
        ("GB12 KD12 FY26 NO93 8601 1117 947 1234", "GB12 KD12 FY26 IBAN_1 1234"),
        // Two in one run: the first is cut to its length, and the second starts inside what the pattern read.
        ("BE68 5390 0754 7034 NL91 ABNA 0417 1643 00", "IBAN_1 IBAN_2"),
        ("NO93 8601 1117 947 BE68 5390 0754 7034 DE89 3704 0044 0532 0130 00", "IBAN_1 IBAN_2 IBAN_3"),
        ("BE68 5390 0754 7034 2026 1234", "IBAN_1 2026 1234"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    // A checksum that fails, or a code no country has, is none, wherever it starts.
    for text in ["FY26 DE89 3704 0044 0532 0130 01 paid", "KD12 ZZ89 3704 0044 0532 0130 00"] {
        assert_eq!(judge(text).action, Action::Allow, "{text:?}");
    }
}

#[test]
fn an_international_number_beside_other_digits_is_replaced() {
    for (text, expected) in [
        // More digits than a phone number has: cut where the number ends, or a later group does.
        ("call +44 20 7946 0958 1234 now", "call PHONE_1 1234 now"),
        ("call +44 20 7946 0958 2026-12-22 now", "call PHONE_1 2026-12-22 now"),
        ("call +1 425 555 0142 2026-12-22 now", "call PHONE_1 2026-12-22 now"),
        ("call +1 (206) 555-0100 12345 now", "call PHONE_1 12345 now"),
        ("call +1 425 555 0142 22.12.2026 now", "call PHONE_1 22.12.2026 now"),
        ("call +1-425-555-0142-12345 now", "call PHONE_1-12345 now"),
        // A number is never cut short, whatever joins the digits after it.
        ("call +44 20 7946 0958-1234 now", "call PHONE_1-1234 now"),
        ("call +44 20 7946 0958-2026-12-22 now", "call PHONE_1-2026-12-22 now"),
        ("call +4930231250 2026-12-22 now", "call PHONE_1 2026-12-22 now"),
        ("call +61 491 570 156 2026-12-22 now", "call PHONE_1 2026-12-22 now"),
        ("call +354 421 1234 2026-12-22 10:30 now", "call PHONE_1 2026-12-22 10:30 now"),
        ("call +7 916 123-45-67 2026-12-22 now", "call PHONE_1 2026-12-22 now"),
        ("call +79161234567 2026-12-22 now", "call PHONE_1 2026-12-22 now"),
        ("call +4930 231250 2026-12-22 1 now", "call PHONE_1 2026-12-22 1 now"),
        ("+14255550142 2026-12-22", "PHONE_1 2026-12-22"),
        ("+4930231250 2026-12-22", "PHONE_1 2026-12-22"),
        ("+354 421 1234 2026-12-22 10:30", "PHONE_1 2026-12-22 10:30"),
        // Two numbers with one character between them.
        ("+1 425 555 0142 +1 425 555 0143", "PHONE_1 PHONE_2"),
        ("+44 20 7946 0958,+1 425 555 0143/+61 491 570 156", "PHONE_1,PHONE_2/PHONE_3"),
        // A card after it, in the run the pattern reads.
        ("+1 415 555 0100 4111 1111 1111 1111", "PHONE_1 CARD_1"),
        ("+61 491 570 156 4111 1111 1111 1111", "PHONE_1 CARD_1"),
        ("4111 1111 1111 1111 +44 20 7946 0958", "CARD_1 PHONE_1"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// A diff's added lines of numbers start with a `+` too.
#[test]
fn a_row_of_numbers_after_a_plus_is_no_phone_number() {
    for text in [
        "-36424 23739 22725 53958\n+52689 41346 33471 25534 81191",
        "+4930 90182 12345 67890 1",
        "+1425 555 0142 1234 5678",
        // No such country code, no such area code or exchange, and too many digits before the first space.
        "call +999 421 1234 12345678 now",
        "call +210 421 1234 12345678 now",
        "call +1 125 555 0142 12345678 now",
        "call +1 425 155 0142 12345678 now",
        "call +1 425 555 01423 1234567 now",
        "call +1703123456789 123456 now",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
}

/// A date after a `+` is an added line of a diff, a changelog's or a log's, or a year past 9999.
#[test]
fn a_date_after_a_plus_is_no_phone_number() {
    for text in [
        "+2024-12-22 10:30:15 INFO start",
        "+2024-12-22",
        "-2024-12-21\n+2024-12-22\n+1999-01-31 3 4 5",
        "@@ -1 +1 @@\r\n+2024-12-22 10:30\r\n",
        "    +2024-12-22 10:30",
        "+2024-12-22 5512 3390 4477 4481",
        "+2024-12-22. Fixed",
        "+2024-12-22-rc",
        "+20200927 3083 2718",
        "+20200927",
        "+20101231",
        "+20151104 2233 5512",
        "+20151104 2233-55",
        "+20151104 2233.5512",
        "+20151104 22331",
        "+20151104 223",
        "+20141104 2233",
        "+20131104 2233",
        "+20161104-2233",
        "+19991231 12 5",
        "MAX = \"+262143-01-01\"",
        "+262143-01-01",
        "+10000-01-01 00:00:00",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
    for (text, expected) in [
        // What stands after the date is still looked at.
        ("+2024-12-22 206-555-0123", "+2024-12-22 PHONE_1"),
        ("+2024-12-22 206-555-0123x12", "+2024-12-22 PHONE_1"),
        ("+20241222 206-555-0123x12", "+20241222 PHONE_1"),
        ("+2024-12-22 mobile 07700 900123", "+2024-12-22 mobile PHONE_1"),
        ("+20200927 4111 1111 1111 1111", "+20200927 CARD_1"),
        ("+2024-12-22,+44 20 7946 0958", "+2024-12-22,PHONE_1"),
        // No such month or day, more digits, or not at the start of a line: a phone number of Egypt's (+20) or another's.
        ("+2010-13-31", "PHONE_1"),
        ("+2010-00-31", "PHONE_1"),
        ("+2010-12-32", "PHONE_1"),
        ("+2010-12-00", "PHONE_1"),
        ("+2010-12-31-45", "PHONE_1"),
        ("+2010-12-31.45", "PHONE_1"),
        ("+2010-12-311", "PHONE_1"),
        ("+2010-123-31", "PHONE_1"),
        ("+2010-12 3145", "PHONE_1"),
        ("+20101331 45", "PHONE_1"),
        ("+20100031 45", "PHONE_1"),
        ("+20101232 45", "PHONE_1"),
        ("+201012311045", "PHONE_1"),
        ("+20 10 12311045", "PHONE_1"),
        // Egypt's mobile numbers start with 10, 11, 12 and 15: eight digits that read as a date, and the other four.
        ("+20101231 4567", "PHONE_1"),
        ("+20110131 4567", "PHONE_1"),
        ("+20121130 4567\n", "PHONE_1\n"),
        ("+20151104 2233 Ahmed", "PHONE_1 Ahmed"),
        ("+20101231-4567", "PHONE_1"),
        ("+20101231 4567x12", "PHONE_1"),
        ("+20101231 4567, 206-555-0123", "PHONE_1, PHONE_2"),
        // Such a line in a diff of a log is taken for one.
        ("+20120301 1200 backup started", "PHONE_1 backup started"),
        ("+21101231 45", "PHONE_1"),
        ("call +20101231 1045", "call PHONE_1"),
        ("tel: +2010-12-31 45", "tel: PHONE_1"),
        ("+4930-12-12-45", "PHONE_1"),
        ("+493012-13-12", "PHONE_1"),
        ("+4930123-12-12", "PHONE_1"),
        ("+4930-12-12", "PHONE_1"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// An extension glued to a number is part of it: `PHONE_1x12` would never be restored.
#[test]
fn a_glued_extension_is_part_of_the_phone_number() {
    for (text, expected) in [
        ("call 206-555-0123x12 now", "call PHONE_1 now"),
        ("call (206) 555-0123X4711 now", "call PHONE_1 now"),
        ("call 206-555-0123ext12 now", "call PHONE_1 now"),
        ("call 206-555-0123x123456 now", "call PHONE_1 now"),
        ("call 206-555-0123ext.12 now", "call PHONE_1 now"),
        ("call +1 425 555 0142x12 now", "call PHONE_1 now"),
        ("call +44 20 7946 0958x12345 now", "call PHONE_1 now"),
        ("phone: 555-0100x12 now", "phone: PHONE_1 now"),
        ("call 206-555-0123 x12 now", "call PHONE_1 x12 now"),
        // A later number's extension doesn't have the pattern read on to it.
        ("+4930 231250 877237ext.12", "PHONE_1 877237ext.12"),
        ("+1 425 555 0142 555-0100x12", "PHONE_1-0100x12"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    for text in ["call 206-555-0123xyz now", "call 206-555-0123x now", "call 206-555-0123x1234567 now"] {
        assert_eq!(judge(text).action, Action::Allow, "{text:?}");
    }
}

#[test]
fn a_number_after_a_phone_word_is_found_beside_other_digits() {
    for (text, expected) in [
        ("mobile: 07700 900123 12345 ok", "mobile: PHONE_1 12345 ok"),
        ("mobile: 07700 900123 2026-12-22 ok", "mobile: PHONE_1 2026-12-22 ok"),
        ("cell 07700900123 20261222 ok", "cell PHONE_1 20261222 ok"),
        ("cell 07700900123-123456 ok", "cell PHONE_1-123456 ok"),
        ("tel 206 555 0100. 1.2.3 ok", "tel PHONE_1. 1.2.3 ok"),
        ("phone: 555-0100 (12345678901) ok", "phone: PHONE_1 (12345678901) ok"),
        ("mobile: 07700 900123 4111 1111 1111 1111 ok", "mobile: PHONE_1 CARD_1 ok"),
        // The digits between the word and the number: which phone, an expiry date, a date, an order.
        ("Phone 2: 555-0100", "Phone 2: PHONE_1"),
        ("phone (12/27) 206 555 0100", "phone (12/27) PHONE_1"),
        ("tel 10:30, 07700 900123", "tel 10:30, PHONE_1"),
        ("Phone 2: 55-12-3456", "Phone 2: PHONE_1"),
        ("Phone 2: 5512-34-56", "Phone 2: PHONE_1"),
        ("tel 12-27, 07700 900123 12345", "tel 12-27, PHONE_1 12345"),
        ("fax for order 1234: 206 555 0100 2026-12-22", "fax for order 1234: PHONE_1 2026-12-22"),
        ("phone for order 12345: 206 555 0100", "phone for order 12345: PHONE_1"),
        ("phone for 123456, 206 555 0100", "phone for 123456, PHONE_1"),
        ("mobile 12/27 10:30: 07700 900123", "mobile 12/27 10:30: PHONE_1"),
        // A word in capitals before it makes the number no placeholder's.
        ("Phone: HOME_4155550134", "Phone: PHONE_1"),
        ("phone CELL_5550163 ok", "phone PHONE_1 ok"),
        ("tel:US_4155550134", "tel:PHONE_1"),
        ("Phone: HOME_555-0134", "Phone: PHONE_1"),
        ("Phone: HOME_415-555-0134", "Phone: PHONE_1"),
        ("phone UK_44 20 7946 0958", "phone PHONE_1"),
        // Without a mark between, the date reads as the number's start: both go, and all of the number.
        ("tel 2026-12-22 206 555 0100", "tel PHONE_1"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    for text in [
        // An address stays one, and so does a date after a number that isn't a phone's.
        "phone at 192.168.100.200 port",
        "phone 192.168.100.200 8080 port",
        "cell 3: 2026-12-22 10:30",
        "cell 3: 22.12.2026 10:30",
        "cell 3: 1999-12-22 10:30",
        "cell 3: 22.12.1999 10:30",
        "cell 3, row 12345678",
    ] {
        assert_eq!(judge(text).action, Action::Allow, "{text:?}: {:?}", judge(text).output_prompt);
    }
}

/// `cell` and `mobile` are ordinary words too: after another number, a figure is no phone number. One with a leading 0
/// or `+`, in groups or with an extension is.
#[test]
fn a_figure_after_a_phone_word_and_another_number_stays() {
    for text in [
        "cell B2: 1500000, cell B3: 1725000",
        "Cell B2: 1500000",
        "Error in cell 12: 10485760 bytes allocated",
        "Mobile users (2024): 3400000",
        "mobile 10:30:15 1766400000",
        "cell 12/27: 15000000",
        // In thousands, two of them, and a range.
        "cell B2: 1 500 000",
        "cell B2: 10 485 760 bytes",
        "cell B2: 10.485.760 bytes",
        "cell B2: 1500000 1725000",
        "cell B2: 1500000-1725000",
        "cell B2: 1500000 1725000 1850000",
        "cell B2: 1500000 1725000 1850000x12",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
    for (text, expected) in [
        ("Phone 2: 555-0100", "Phone 2: PHONE_1"),
        ("Phone 2: 07700900123", "Phone 2: PHONE_1"),
        ("Phone 2: 612 345 678", "Phone 2: PHONE_1"),
        ("Phone 2: 1 206 555 0100", "Phone 2: PHONE_1"),
        ("Phone 2: 98765 43210", "Phone 2: PHONE_1"),
        ("Phone 2: 55-123-456", "Phone 2: PHONE_1"),
        ("Phone 2: +7  916  123  456", "Phone 2: PHONE_1"),
        ("Phone 2: 5550100x12", "Phone 2: PHONE_1"),
        // Right after the word, and as before: any number.
        ("cell 5550100", "cell PHONE_1"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// Decimals, years and rows of figures, too: what a notebook, a sheet, a log or a data sheet prints.
#[test]
fn decimals_years_and_rows_of_figures_after_a_phone_word_stay() {
    for text in [
        "cell B2: 0.873452",
        "cell A1: 0.98765432, cell A2: 0.12345678",
        "Cell 15: 0.71161829065999",
        "Cell 3: [0.642949 0.681788]",
        "Cell 3: [0.642949 0.681788 0.704412 0.733901]",
        "cell 1: 3.301 3.298 3.305 V",
        "cell C7: +0.451234 mm",
        "cell B4: 1250 1310 1422",
        "cell (12, 7): 1024 2048 4096",
        "cell (12, 8): 512 1024 2048",
        "cell B2: 4104 6973",
        "cell B2: 375 1024",
        "cell 1: 100 200 300",
        "cell 1: 100 200 3000",
        "cell 1: 100-2000",
        "cell B2: 1990-2026",
        "cell 12: 2024 2025",
        "cell B2: 1000-2000",
        "cell B2: 1024-2048-4096",
        "Cell 3: [0 1 1 0 1 0 0 1]",
        "Cell 3: 1-2-3-4-5-6-7",
        "Cell 3: 0 100 200 300",
        "Cell 3: 120 99-4500",
        "Cell number 12: 1024 2048",
        "Mobile (3): 0.912345",
        "mobile 12/22: 9100 10250",
        "Mobile (12/22): 9144 6004 6374",
        "Mobile (12/22): 9144 6004",
        "mobile 12/22: 85200 98300",
        "Mobile 2: 1024 768",
        "Mobile 2: 2450 2510 ms",
        "Mobile 2: 9100 10250",
        "Mobile 2: 5200 6300 7400",
        "Mobile 2: 15200 18300",
        "Mobile 2: 100 200 300",
        "Mobile users 3: 9123 4567",
        "Mobile 12: 9123 4567",
        "sms queue 3: 1520 1630 1711 pending",
        "SMS sent 12/22: 1520 1630",
        // Whatever the word: a decimal, years, a row of nothing but digits.
        "Phone 2: 0.873452",
        "fax 3: 3.301 3.298",
        "Phone 2: 555.0100",
        "Phone 2: 12 555.0100",
        "Phone 2: 206 55.0100",
        "Phone 2: 206 555.010",
        "Phone 2: 206 555.01000",
        "Phone 2: 3.301 555.0100",
        "cell 2: 206 555.0100",
        "Mobile 2: 206 555.0100",
        "sms 2: 206 555.0100",
        "Phone (3): 1990-2026",
        "tel 4: 0 1 1 0 1 0 0 1",
        "tel 4: 0 12 33 41 15",
        "fax 2: 150000 1725000",
        "fax 2: 1 500 000 bytes",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
}

/// After `cell`, `mobile` and `sms` a number is one where it starts with a 0 or a `+`, or is grouped as only phone numbers
/// are. A second mobile number, or one after `mobile number`, is written in any country's groups.
#[test]
fn a_phone_number_after_cell_or_mobile_and_another_number_is_found() {
    for (text, expected) in [
        ("cell 2: 206 555 0100", "cell 2: PHONE_1"),
        ("cell 12/27: 206 555-0100", "cell 12/27: PHONE_1"),
        ("cell 2: 1 206 555 0100", "cell 2: PHONE_1"),
        ("cell 2: 555-0100", "cell 2: PHONE_1"),
        ("cell 2: 55-123-456", "cell 2: PHONE_1"),
        ("cell 2: 5550100x12", "cell 2: PHONE_1"),
        ("cell 2: +47 412 34 567", "cell 2: PHONE_1"),
        ("cell 2: 07700 900123", "cell 2: PHONE_1"),
        ("cell B2: 0171.3920012", "cell B2: PHONE_1"),
        ("cell phone 2: 9123 4567", "cell phone 2: PHONE_1"),
        ("sms 2: 07700 900123", "sms 2: PHONE_1"),
        ("Mobile 2: 98765 43210", "Mobile 2: PHONE_1"),
        ("Mobile (2): 9876 543210", "Mobile (2): PHONE_1"),
        ("Mobile 2: 9123 4567", "Mobile 2: PHONE_1"),
        ("Mobile 2: 5123 4567", "Mobile 2: PHONE_1"),
        ("Mobile 2: 612 345 678", "Mobile 2: PHONE_1"),
        ("Mobile 2: 138 1234 5678", "Mobile 2: PHONE_1"),
        ("Mobile 2: 20 12 34 56", "Mobile 2: PHONE_1"),
        ("Mobile number 2: 2123 4567", "Mobile number 2: PHONE_1"),
        ("Mobile No. 12: 2123 4567", "Mobile No. 12: PHONE_1"),
        // With other digits after it.
        ("cell 2: 206 555 1234 779", "cell 2: PHONE_1"),
        ("cell 2: 1 206 555 1234 77", "cell 2: PHONE_1"),
        ("cell 2: 555-1234 779", "cell 2: PHONE_1"),
        ("Mobile 2: 98765 43210 1234", "Mobile 2: PHONE_1"),
        ("Mobile 2: 9876 543210 1234", "Mobile 2: PHONE_1"),
        ("Mobile 2: 9123 4567 123", "Mobile 2: PHONE_1"),
        ("Mobile 2: 138 1234 5678 123", "Mobile 2: PHONE_1"),
        // After a date with only a space between: the date goes with the first group, so the rest goes too.
        ("sms 22.12.2026 98765 43210 delivered", "sms PHONE_1 delivered"),
        ("mobile 22.12.2026 138 1234 5678", "mobile PHONE_1"),
        ("cell 5550100, cell B2: 1250 1310 1422", "cell PHONE_1, cell B2: 1250 1310 1422"),
        // Behind a figure. Where a group with a 0 may be a number's or not, all go, never a part.
        ("mobile 3: 1024 07700 900123", "mobile 3: PHONE_1"),
        ("Mobile 12/27: 138 0234 5678", "Mobile 12/27: PHONE_1"),
        ("cell 3, 4: 2026-12-22 0800 555", "cell 3, 4: 2026-12-22 PHONE_1"),
        ("cell B2: 12.875 206 555 0100", "cell B2: 12.875 PHONE_1"),
        // The other words mean a phone, so any number in groups is one.
        ("Phone 2: 9123 4567", "Phone 2: PHONE_1"),
        ("Tel 2: 8610 1234 5678", "Tel 2: PHONE_1"),
        ("Phone 2: 0 532 123 45 67", "Phone 2: PHONE_1"),
        ("Phone 2: 0171.3920012", "Phone 2: PHONE_1"),
        // The last dash of a number written as a dot.
        ("Tel 2: 206 555.0100", "Tel 2: PHONE_1"),
        ("Phone 2: 1 206 555.0100", "Phone 2: PHONE_1"),
        ("Fax 2: 0171 392.0012", "Fax 2: PHONE_1"),
        ("mobile phone 2: 206 555.0100", "mobile phone 2: PHONE_1"),
        // And so is a figure that looks like that.
        ("tel 2: 120 340.1234", "tel 2: PHONE_1"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// A placeholder never covers part of a phone number and lets the rest out: the number looks protected, and isn't.
#[test]
fn no_part_of_a_phone_number_is_left_beside_its_placeholder() {
    for (text, expected) in [
        // A number that starts with 0 after other digits, more than one number has together.
        ("mobile 12345 07700 900123", "mobile PHONE_1"),
        ("Customer mobile 100234 07700 900123 2026-12-22", "Customer mobile PHONE_1 2026-12-22"),
        ("mobile 12345678 07700 900123 ok", "mobile PHONE_1 ok"),
        ("tel 1001 2026-12-22 07700 900123", "tel PHONE_1 PHONE_2"),
        ("tel 07700 900123 07700 900456", "tel PHONE_1 PHONE_2"),
        ("tel 07700 900123 020 7946 0958 12345 ok", "tel PHONE_1 12345 ok"),
        ("tel 206 555 0100 12345678 ok", "tel PHONE_1 ok"),
        // Its last digits glued to a word, as in a page pasted as text: the word goes with them, or the number is never
        // put back.
        ("Phone+44 20 7946 0958Email", "PHONE_1"),
        ("+1 425 555 0142ext. 12", "PHONE_1. 12"),
        ("+61 491 570 156Email", "PHONE_1"),
        ("Tel+33 6 39 98 12 34Email", "PHONE_1"),
        ("Tel 06 39 98 12 34Email", "Tel PHONE_1"),
        ("+44-20-7946-0958Email", "PHONE_1"),
        ("+44.20.7946.0958Email", "PHONE_1"),
        ("+33 6 39 98 12 34\u{C9}crire", "PHONE_1"),
        ("phone: 1 425 555 0142ext. 12", "phone: PHONE_1. 12"),
        ("+49 30 1234 5678_a", "PHONE_1"),
        // Written with more between its groups than most.
        ("phone: 1 - (800) - 555 - 0100", "phone: PHONE_1"),
        ("phone: 1 - (800) - 555 - 0100, ok", "phone: PHONE_1, ok"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    // A number is still found where a dot, and more than any number has, comes after it.
    for (text, expected) in [
        ("tel 07700900123.07700900456 ok", "tel PHONE_1.07700900456 ok"),
        ("tel 206 555 0100.22.12.2026 ok", "tel PHONE_1.2026 ok"),
        ("mobile 7911 1234 5678 431.07700900123 ok", "mobile PHONE_1.07700900123 ok"),
        ("fax: +44 20 7946 0958.07700900123 ok", "fax: PHONE_1.07700900123 ok"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    // What only stands after a whole number stays: a time, a floor, a year's quarter, an amount.
    for (text, expected) in [
        ("phone: 555-0100 12th floor", "phone: PHONE_1 12th floor"),
        ("phone: 555-0100 (home)", "phone: PHONE_1 (home)"),
        ("phone 206-555-0100 9am to 5pm", "phone PHONE_1 9am to 5pm"),
        ("+33 6 39 98 12 34 10am", "PHONE_1 10am"),
        ("+61 491 570 156 2026Q4", "PHONE_1 2026Q4"),
        ("+1 425 555 0142 100ml", "PHONE_1 100ml"),
        ("+44 20 7946 0958 10km", "PHONE_1 10km"),
        ("tel 06 39 98 12 34 10am", "tel PHONE_1 10am"),
        ("+47 2 1 2 3 4 56 789 ok", "PHONE_1 789 ok"),
        ("mobile: 07700 900123 0800 ok", "mobile: PHONE_1 ok"),
        ("mobile: 07700 900123 12345 0800 ok", "mobile: PHONE_1 12345 0800 ok"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

#[test]
fn a_national_number_in_brackets_after_other_digits_is_replaced() {
    assert_eq!(sent("Order 1234 (206-555-0123) open"), "Order 1234 (PHONE_1) open");
    assert_eq!(sent("Jane (1-206-555-0123, 1234)"), "Jane (PHONE_1, 1234)");
    assert_eq!(sent("Order 1234 ((206) 555-0123)"), "Order 1234 (PHONE_1)");
}

/// The password is checked, and a refused one (`guest:guest`) must not hide the next in a list.
#[test]
fn a_connection_string_beside_another_is_replaced() {
    for (text, expected) in [
        (["guest", "Tr0ub4dor-3x"], ["guest", "SECRET_1"]),
        (["Tr0ub4dor-3x", "Zx81fQp02LmN"], ["SECRET_1", "SECRET_2"]),
    ] {
        let list = |[a, b]: [&str; 2]| format!("MQ={0}guest:{a}@mq1:5672,{0}app:{b}@mq2:5672 1234", "amqp://");
        assert_eq!(sent(&list(text)), list(expected), "{text:?}");
    }
}

/// A connection string without a user name (`redis://:password@host`, as Redis has it), whatever the scheme.
#[test]
fn a_connection_string_without_a_user_name_is_replaced() {
    let password = "Zx81fQp02LmN";
    for scheme in ["redis", "rediss", "redis-sentinel", "amqp", "amqps", "postgres", "postgresql", "mysql", "mongodb+srv", "nats", "smtp", "http", "https", "ftp"] {
        for (before, after) in [("", "@h1:6379"), ("REDIS_URL=", "@localhost"), ("url: '", "@db.example.com/0'"), ("see ", "@10.0.0.7:6379/1 now"), ("{\"url\":\"", "@h1\"}")] {
            let (scheme, text) = (format!("{before}{scheme}://:"), after);
            assert_eq!(sent(&format!("{scheme}{password}{text}")), format!("{scheme}SECRET_1{text}"), "{scheme} {after}");
        }
    }
    for (password, sent_as) in [("a:b;c,d!e", "SECRET_1"), ("123456", "SECRET_1"), ("8080x,abc", "SECRET_1"), ("it'sMine1", "SECRET_1"), ("p%40ss1", "SECRET_1"), ("abc", "SECRET_1"), (",abcd", "SECRET_1"), ("123456,ab", "SECRET_1"), ("'Zx81fQp", "SECRET_1"), ("memory:Zx81", "SECRET_1"), ("memoryZx81", "SECRET_1"), ("#Zx81{fQp", "SECRET_1"), ("portZx81", "SECRET_1"), ("port", "SECRET_1"), ("65,", "65,"), ("ab", "ab")] {
        assert_eq!(sent(&format!("redis://:{password}@h1:6379")), format!("redis://:{sent_as}@h1:6379"));
    }
    let list = |a: &str, b: &str| format!("{0}:{a}@h1:6379,{0}:{b}@h2:6379{0}app:{a}@h3", "redis://");
    assert_eq!(sent(&list("Tr0ub11111x", "Tr0ub22222x")), list("SECRET_1", "SECRET_2"));
    // With a user, a password may start as a port does.
    let of = |password: &str| format!("{}app:{password}@h1", "redis://");
    assert_eq!(sent(&of("1234,abc")), of("SECRET_1"));
    assert_eq!(sent(&of("'+pw+'")), of("SECRET_1"));
    assert_eq!(sent(&of("#{pw}")), of("SECRET_1"));
    assert_eq!(sent(&format!("{}app:Zx81fQp02LmN@h1", "s3://")), format!("{}app:SECRET_1@h1", "s3://"));
    assert_eq!(sent(&format!("{}:Zx81fQp02LmN@h1", "s3a://")), format!("{}:SECRET_1@h1", "s3a://"));
    // An address of its own beside it.
    assert_eq!(sent("redis://:Zx81fQp02LmN@h1.example.com:6379,jane@example.com"), "redis://:SECRET_1@h1.example.com:6379,EMAIL_1");
}

/// A URL with only a port, or none, holds no password, and neither does one that shows where a password goes.
#[test]
fn a_url_without_a_password_stays() {
    for text in [
        "http://:8080/",
        "listening on http://:8080",
        "http://:8080,http://:8081 ops@h1",
        "http://:8080,ops@h1",
        "http://:50051,ops@h1",
        "http://:8080;ops@h1",
        "http://:8080|ops@h1",
        "['http://:8080','ops@h1']",
        "{\"url\":\"http://:8080\",\"to\":\"ops@h1\"}",
        "{\"url\":\"http://:PORT\",\"to\":\"ops@h1\"}",
        "<a href=http://:port>ops@h1</a>",
        "`http://:port`,ops@h1",
        "['http://:port','ops@h1']",
        "http://:port,ops@h1",
        "http://:PORT;ops@h1",
        "http://:port|ops@h1",
        // The string ends at the quote, and code goes on to the next one; a value filled in; a database in memory.
        "'redis://:'+pw+'@'+host",
        "'redis://:' + pw + '@' + host",
        "'redis://:'.$pw.'@'.$host",
        "'redis://:'||pw||'@'||host",
        "'redis://:'&pw&'@'&host",
        "'redis://:'~pw~'@'~host",
        "'redis://:'..pw..'@'..host",
        "['redis://:',pw,'@',host].join('')",
        "'redis://:'+this.cfg.pw+'@'+host",
        "'redis://:'+process.env.REDIS_PW+'@'+host",
        "'redis://:'+ENV['REDIS_PW']+'@'+host",
        "'redis://:'+os.environ['redis.pw']+'@'+host",
        "'redis://:'+cfg[0].pw()+'@'+host",
        "'redis://:'+encodeURIComponent(this.pw)+'@'+host",
        "'redis://:'.env('REDIS_PW',$x).'@'.$host",
        "'redis://:'+prefix+pw+'@'+host",
        "'redis://:'||$a||$b||'@'||host",
        "redis://:#{pw}@h",
        "redis://:#{user}#{pw}@h",
        "redis://:#{$pw}@h",
        "redis://:#{ENV['PW']}@h",
        "redis://:#{ENV.fetch('REDIS_PW')}@h",
        "redis://:#{ENV['REDIS_PW_2']}@h",
        "redis://:#{cfg['redis_pw']}#{cfg['redis.pw']}@h",
        "'redis://:'+cfg['redis-pw']+'@'+host",
        "redis://:#{cfg['redis'].fetch('pw')}@h",
        "['sqlite://:memory:','a@b']",
        "sqlite://:memory:,a@b",
        "tcp://:2375 user@host",
        "http://:8080/a@b",
        "file://",
        "file:///home/a:b@c",
        "://:",
        "://:abcd@h1",
        "http://:@h1",
        "redis://:password@localhost:6379",
        "redis://:<password>@localhost:6379",
        "redis://:${REDIS_PASSWORD}@redis:6379",
        "redis://:$REDIS_PASSWORD@redis:6379",
        "redis://:{password}@redis:6379",
        "redis://:%s@redis:6379",
        "redis://:****@redis:6379",
        "redis://redis:6379/0",
    ] {
        let v = judge(text);
        assert_eq!((v.action, v.output_prompt.as_deref()), (Action::Allow, Some(text)), "{:?}", v.signals);
    }
}

/// Quotes around a password, as a shell needs where it holds a symbol, and a password in a string of its own that code puts
/// together: neither is code. Nor is `#{` that nothing closes, nor any scheme.
#[test]
fn a_password_in_quotes_in_a_url_without_a_user_name_is_replaced() {
    for (text, expected) in [
        ("redis-cli -u redis://:'$Zx81fQp02LmN!'@h1:6379", "redis-cli -u redis://:SECRET_1@h1:6379"),
        ("redis://:'!Zx81fQp02LmN'@h1", "redis://:SECRET_1@h1"),
        ("redis://:'Zx81fQp02LmN'@h1", "redis://:SECRET_1@h1"),
        // One that starts as code does goes on or ends otherwise.
        ("redis://:'+Zx81fQp02LmN!'@h1", "redis://:SECRET_1@h1"),
        ("redis://:'+Zx81fQp02LmN'@h1", "redis://:SECRET_1@h1"),
        ("redis://:'.Zx81&fQp02LmN.'@h1", "redis://:SECRET_1@h1"),
        ("redis://:'+Zx81fQp02LmN.'@h1", "redis://:SECRET_1@h1"),
        ("redis://:'+81fQp02LmN+'@h1", "redis://:SECRET_1@h1"),
        ("redis://:'+Zx81fQp02LmN+@h1", "redis://:SECRET_1@h1"),
        ("redis://:'+Zx81(fQp02+'@h1", "redis://:SECRET_1@h1"),
        ("redis://:'$PW'@h1", "redis://:SECRET_1@h1"),
        // A string of its own.
        ("'redis://:'+'Zx81fQp02LmN'+'@h1:6379'", "'redis://:SECRET_1@h1:6379'"),
        ("'redis://:'.'Zx81fQp02LmN'.'@h1:6379'", "'redis://:SECRET_1@h1:6379'"),
        ("'redis://:'+f('Zx81fQp02LmN')+'@h1'", "'redis://:SECRET_1@h1'"),
        ("'redis://:'+x['Zx81fQp02LmN']+'@h1'", "'redis://:SECRET_1@h1'"),
        ("'redis://:'+pw+'Zx81fQp02LmN'+'@h1'", "'redis://:SECRET_1@h1'"),
        ("['redis://:','Zx81fQp02LmN@h1']", "['redis://:SECRET_1@h1']"),
        // Whatever the scheme.
        ("s3://:Zx81fQp02LmN@minio.internal:9000/bucket", "s3://:SECRET_1@minio.internal:9000/bucket"),
        ("go://:Zx81fQp02LmN@h1", "go://:SECRET_1@h1"),
        // Nothing closes it, or something stands after it.
        ("redis://:#{Zx81fQp02LmN@h1", "redis://:SECRET_1@h1"),
        ("redis://:#{Zx81}fQp02LmN@h1", "redis://:SECRET_1@h1"),
        ("redis://:#{Zx81{fQp02}@h1", "redis://:SECRET_1@h1"),
        ("redis://:#{Zx81&fQp02}@h1", "redis://:SECRET_1@h1"),
        ("redis://:#{81fQp02}@h1", "redis://:SECRET_1@h1"),
        // A string inside a call: a default after the name, whatever it looks like, and one that is no name.
        ("'redis://:'+getenv('REDIS_PW','correcthorse')+'@h1'", "'redis://:SECRET_1@h1'"),
        ("'redis://:'.env('REDIS_PW','K7QX9ZP2M4WB8RTL').'@h1'", "'redis://:SECRET_1@h1'"),
        ("'redis://:'+cfg.get(pw,'correcthorse')+'@h1'", "'redis://:SECRET_1@h1'"),
        ("'redis://:'+f('pw',x,'correcthorse')+'@h1'", "'redis://:SECRET_1@h1'"),
        ("redis://:#{decrypt('Zx81fQp02LmN')}@h1", "redis://:SECRET_1@h1"),
        ("redis://:#{ENV.fetch('REDIS_PW','correcthorse')}@h1", "redis://:SECRET_1@h1"),
        ("redis://:#{ENV['PW']}#{decrypt('Zx81fQp02LmN')}@h1", "redis://:SECRET_1@h1"),
        ("redis://:#{f('pw}@h1", "redis://:SECRET_1@h1"),
        // Words with hyphens between them are a passphrase before they are a key's name.
        ("redis://:#{decrypt('correct-horse-battery-staple')}@h1:6379", "redis://:SECRET_1@h1:6379"),
        ("url = \"redis://:#{Vault.read('correct-horse-battery-staple')}@h1:6379/0\"", "url = \"redis://:SECRET_1@h1:6379/0\""),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// What that costs: a text that is no password goes out as a placeholder, and is put back. The other way round a password
/// would go out for good.
#[test]
fn a_url_in_code_that_is_replaced_for_nothing() {
    for (text, expected) in [
        ("s3://:bucket@v2", "s3://:SECRET_1@v2"),
        ("go://:abc@latest", "go://:SECRET_1@latest"),
        ("['redis://:','a@b']", "['redis://:SECRET_1@b']"),
        ("'redis://:'%pw%'@'%host", "'redis://:SECRET_1@'%host"),
        ("'redis://:'+a+'-'+b+'@'+host", "'redis://:SECRET_1@'+host"),
        ("'redis://:'+(pw||'')+'@'+host", "'redis://:SECRET_1@'+host"),
        ("'redis://:'+cfg['pw2']+'@'+host", "'redis://:SECRET_1@'+host"),
        ("redis://:#{cfg['redis-pw']}@h", "redis://:SECRET_1@h"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
}

/// A password in quotes is hidden with them, and where it stands again without them, or in other ones, it is hidden too.
#[test]
fn a_password_in_quotes_is_replaced_where_it_stands_again_without_them() {
    let p = "Zx81fQp02LmN";
    let app = concat!("postgres://", "app");
    for (text, expected) in [
        // In the shell's quotes, with a user name or without, and where nothing closes them.
        (format!("redis://:'{p}'@h1; PASS=\"{p}\""), "redis://:SECRET_1@h1; PASS=\"SECRET_2\"".to_string()),
        (format!("{p} is it: redis://:'{p}'@h1"), "SECRET_1 is it: redis://:SECRET_2@h1".into()),
        // But not a simple one, a word: it would go in every other sentence too.
        ("redis://:'correcthorse'@h1 and correcthorse".to_string(), "redis://:SECRET_1@h1 and correcthorse".into()),
        ("redis://:'correct-horse'@h1 and correct-horse".to_string(), "redis://:SECRET_1@h1 and SECRET_2".into()),
        (format!("redis://:'{p}@h1' and {p}"), "redis://:SECRET_1@h1' and SECRET_2".into()),
        (format!("{app}:'{p}'@h1 and '{p}', {p}."), format!("{app}:SECRET_1@h1 and 'SECRET_2', SECRET_2.")),
        (format!("{app}:\"{p}\"@h1 and {p}"), format!("{app}:SECRET_1@h1 and SECRET_2")),
        (format!("{app}:`{p}`@h1 and {p}"), format!("{app}:SECRET_1@h1 and SECRET_2")),
        // A string of its own, whatever it looks like.
        (format!("'redis://:'+'{p}'+'@h1'; pass = '{p}'"), "'redis://:SECRET_1@h1'; pass = 'SECRET_2'".into()),
        ("'redis://:'.'correct-horse'.'@h1'; pass = correct-horse".to_string(), "'redis://:SECRET_1@h1'; pass = SECRET_2".into()),
        (format!("'redis://:'+'{p}@h1'; pass = {p}"), "'redis://:SECRET_1@h1'; pass = SECRET_2".into()),
        // One among code, if it reads as a password.
        (format!("['redis://:','{p}@h1']; pass = {p}"), "['redis://:SECRET_1@h1']; pass = SECRET_2".into()),
        (format!("'redis://:'+getenv('REDIS_PW','{p}')+'@h1'; REDIS_PW={p}"), "'redis://:SECRET_1@h1'; REDIS_PW=SECRET_2".into()),
        ("'redis://:'.env('REDIS_PW','K7QX9ZP2M4WB8RTL').'@h1'; REDIS_PW=K7QX9ZP2M4WB8RTL".into(), "'redis://:SECRET_1@h1'; REDIS_PW=SECRET_2".into()),
    ] {
        assert_eq!(sent(&text), expected, "{text:?}");
    }
}

/// But not the code around it, nor a word every file has: those would go wherever they stand.
#[test]
fn code_beside_a_password_in_quotes_stays_elsewhere() {
    let app = concat!("postgres://", "app");
    for (text, rest) in [
        ("'redis://:'+getenv('REDIS_X','correcthorse')+'@h1'".to_string(), "; getenv('REDIS_X'); correcthorse"),
        ("'redis://:'+Buffer.from(pw,'base64').toString('utf8')+'@h1'".into(), "; Buffer.from(x,'base64'); 'utf8' aes-256-cbc"),
        ("'redis://:'+decrypt(pw,'aes-256-cbc')+'@h1'".into(), "; decrypt(x,'aes-256-cbc')"),
        ("'redis://:'+f(pw,'Utf8','camelCase','ISO-8859-1')+'@h1'".into(), "; Utf8, camelCase and ISO-8859-1"),
        ("'redis://:'+cfg2.redisPassword+'x'+'@h1'".into(), "; a+cfg2.redisPassword+b"),
        ("'redis://:'+f(pw,'Utf16x','Aes128x')+'@h1'".into(), "; Utf16x Aes128x"),
        ("['redis://:','ops@h1']".into(), " mail ops, or a@b"),
        ("['redis://:','a@h1']".into(), " a b"),
        (format!("{app}:'+pw+'@h1"), "; a +pw+ b"),
        (format!("{app}:'$PW'@h1"), "; echo $PW"),
        (format!("{app}:'password'@h1"), "; the password"),
        (format!("{app}:'ab'@h1"), "; ab"),
    ] {
        let out = sent(&format!("{text}{rest}"));
        assert!(out.ends_with(rest), "{text:?} -> {out:?}");
        assert!(out.contains("SECRET_1@"), "{text:?} -> {out:?}");
    }
}

/// Nor the name of an account or of the scheme, whoever's password it is: every `root` of a script would go with it.
#[test]
fn a_password_that_is_an_accounts_name_stays_elsewhere() {
    let uri = |scheme: &str, user: &str, rest: &str| format!("{scheme}://{user}:{rest}");
    for (text, rest) in [
        (uri("mysql", "root", "'root'@localhost/db"), "; chown root:root /root; sudo -u root ls"),
        (uri("postgres", "postgres", "\"postgres\"@localhost/db"), "; image: postgres:16"),
        (uri("http", "admin", "'admin'@localhost:8080/x"), "; the admin panel"),
        (uri("http", "Deploy", "'deploy'@localhost:8080/x"), "; the deploy script"),
        (uri("mysql", "'deploy'", "\"deploy\"@localhost/db"), "; the deploy script"),
        (uri("mysql", "sa", "'sa'@localhost/db"), "; sa"),
        (uri("mysql", "test", "'test'@localhost/db"), "; the test"),
        // Another account's, or the scheme's.
        (uri("mysql", "app", "'root'@localhost/db"), "; chown root:root"),
        (uri("mysql", "app", "'Admin'@localhost/db"), "; the Admin panel"),
        (uri("mysql", "app", "'postgres'@localhost/db"), "; image: postgres:16"),
        (uri("rabbit", "", "'rabbit'@localhost/0"), "; image: rabbit:7"),
        (format!("'{}root:'+'root'+'@localhost/db'", "mysql://"), "; sudo -u root ls"),
    ] {
        let out = sent(&format!("{text}{rest}"));
        assert!(out.ends_with(rest) && out.contains(":SECRET_1@"), "{text:?} -> {out:?}");
    }
    // One that only starts as the user's name is looked for.
    assert_eq!(sent(&uri("mysql", "deploy", "'deploy1X'@h1; deploy1X deploy")), uri("mysql", "deploy", "SECRET_1@h1; SECRET_2 deploy"));
}

/// And a password that still goes out: a call's only string in one case, as the name of a key is.
#[test]
fn a_password_that_reads_as_a_keys_name_goes_out() {
    for text in ["'redis://:'+f('correcthorse')+'@h1'", "redis://:#{decrypt('correcthorse')}@h1"] {
        assert_eq!(sent(text), text);
    }
}

/// Strings run together with nothing between: each password goes, however little of a host comes before the next.
#[test]
fn connection_strings_glued_together_lose_every_password() {
    let list = |passwords: [&str; 3]| format!("{0}a:{1}@h1,{0}b:{2}@h2{0}c:{3}@h3", "amqp://", passwords[0], passwords[1], passwords[2]);
    assert_eq!(sent(&list(["Tr0ub11111x", "Tr0ub22222x", "Tr0ub33333x"])), list(["SECRET_1", "SECRET_2", "SECRET_3"]));
    let two = |a: &str, b: &str| format!("{0}app:{a}@db{0}app:{b}@db", "postgres://");
    assert_eq!(sent(&two("Tr0ub11111x", "Tr0ub22222x")), two("SECRET_1", "SECRET_2"));
    assert_eq!(sent(&two("Tr0ub11111x", "Tr0ub22222x").replace("@db", "@d")), two("SECRET_1", "SECRET_2").replace("@db", "@d"));
}

/// An address joined to a URL by a list's separator (a CSV row) isn't the URL's `password@host`.
#[test]
fn an_email_beside_a_url_is_replaced() {
    for (text, expected) in [
        ("1001,https://shop.example.com/u/1001,jane@example.com,12/27", "1001,https://shop.example.com/u/1001,EMAIL_1,12/27"),
        ("https://shop.example.com:8443/u/1,jane@example.com", "https://shop.example.com:8443/u/1,EMAIL_1"),
        ("<a href=\"https://shop.example.com\">jane@example.com</a>", "<a href=\"https://shop.example.com\">EMAIL_1</a>"),
        ("'https://shop.example.com'jane@example.com", "'https://shop.example.com'EMAIL_1"),
        ("`https://shop.example.com`jane@example.com", "`https://shop.example.com`EMAIL_1"),
        ("<https://shop.example.com<jane@example.com>", "<https://shop.example.com<EMAIL_1>"),
        ("https://shop.example.com?q=1,jane@example.com", "https://shop.example.com?q=1,EMAIL_1"),
        ("https://a.example.com,https://b.example.com,jane@example.com", "https://a.example.com,https://b.example.com,EMAIL_1"),
        ("https://shop.example.com;jane@example.com", "https://shop.example.com;EMAIL_1"),
        ("https://shop.example.com|jane@example.com|1234", "https://shop.example.com|EMAIL_1|1234"),
        ("{\"url\":\"https://shop.example.com/1\",\"email\":\"jane@example.com\"}", "{\"url\":\"https://shop.example.com/1\",\"email\":\"EMAIL_1\"}"),
    ] {
        assert_eq!(sent(text), expected, "{text:?}");
    }
    // The credential's own `@host` stays no address, a comma in the password included.
    assert_eq!(sent("postgres://app:Tr0ub4,dor@db.example.com/x"), "postgres://app:SECRET_1@db.example.com/x");
    assert_eq!(judge("https://jane@example.com/x").action, Action::Allow);
    assert_eq!(judge("https://a.example.com,https://jane@example.com/x").action, Action::Allow);
}

/// The spaces of more than one byte that normalizing leaves as they are, right before an address: they stopped the engine,
/// which stepped one byte past the space, into the middle of it.
#[test]
fn an_email_after_a_space_of_several_bytes_is_replaced() {
    for space in ['\u{85}', '\u{1680}', '\u{2028}', '\u{2029}'] {
        for (text, expected) in [
            ("mail~ana@corp-mail.org", "mail~EMAIL_1"),
            ("~ana@corp-mail.org", "~EMAIL_1"),
            (concat!("API_KEY", "=Zx81fQp02LmN7vRt5YcW~ana@corp-mail.org"), "API_KEY=SECRET_1~EMAIL_1"),
            ("see https://shop.example.com:80/x~ana@corp-mail.org", "see https://shop.example.com:80/x~EMAIL_1"),
            ("postgres://app:Tr0ub4dor@db.example.com~ana@corp-mail.org", "postgres://app:SECRET_1@db.example.com~EMAIL_1"),
        ] {
            let with = |s: &str| s.replace('~', &space.to_string());
            assert_eq!(sent(&with(text)), with(expected), "U+{:04X} {text}", u32::from(space));
        }
    }
}

/// One value of each validated detector, and the part of the text that must not go out. (The secrets are written in
/// pieces, so that no secret scanner takes these fakes for real ones.)
const VALUES: [(&str, &str); 20] = [
    ("+1 425 555 0142", ""),
    ("+44 20 7946 0958", ""),
    ("+61 491 570 156", ""),
    ("+4930231250", ""),
    ("206-555-0123", ""),
    ("(206) 555-0100", ""),
    ("425.555.0199", ""),
    ("phone: 555-0100", "555-0100"),
    ("mobile: 07700 900123", "07700 900123"),
    ("tel 206 555 0100", "206 555 0100"),
    ("cell 07700900123", "07700900123"),
    ("GB82 WEST 1234 5698 7654 32", ""),
    ("DE89370400440532013000", ""),
    ("NO93 8601 1117 947", ""),
    ("BE68 5390 0754 7034", ""),
    ("jane@example.com", ""),
    (concat!("API_KEY", "=Zx81fQp02LmN7vRt5YcW"), "Zx81fQp02LmN7vRt5YcW"),
    ("Authorization: Bearer Zx81fQp02LmN7vRt5YcW", "Zx81fQp02LmN7vRt5YcW"),
    (concat!("postgres://app:", "Tr0ub4dor-3x@db.internal"), "Tr0ub4dor-3x"),
    ("Server=db1;User=app;Password=Tr0ub4dor-3x", "Tr0ub4dor-3x"),
];

/// Every other validated detector beside every ordinary neighbour, another value included. No byte of the
/// value may go out; a phone number's placeholder may cover the neighbour too, where both together are no
/// longer than a phone number.
#[test]
fn every_value_is_found_beside_every_neighbour() {
    let others = [
        "SW19", "KD12", "KD1234567890", "FY26", "DE", "x12", "ext. 12", "0302312500", "1.2.3", "4111 1111 1111 1111", "+1 425 555 0143",
        "206-555-0199", "555-0199", "BE68 5390 0754 7034", "joe@example.com", "https://shop.example.com/1", concat!("amqp://guest:", "guest@mq1"),
    ];
    let (mut missed, mut taken) = (Vec::new(), Vec::new());
    for (whole, value) in VALUES {
        let value = if value.is_empty() { whole } else { value };
        // All but a phone number say where they end: their placeholder covers no neighbour.
        let exact = value.starts_with(|c: char| c.is_ascii_alphabetic());
        for sep in SEPARATORS.into_iter().chain([",", ";", "/", "|", ". "]) {
            for n in NEIGHBOURS.into_iter().chain(others) {
                for (text, before) in [
                    (format!("Note {whole}{sep}{n} end"), false),
                    (format!("Note {n}{sep}{whole} end"), true),
                    (format!("Note {n}{sep}{whole}{sep}{n} end"), true),
                ] {
                    if joins(value, sep, n, before) {
                        continue;
                    }
                    let start = text.find(whole).unwrap() + whole.find(value).unwrap();
                    let v = judge(&text);
                    let spans: Vec<(usize, usize)> = v.signals.iter().filter(|s| s.name.starts_with("sensitive.")).filter_map(|s| s.span).collect();
                    if !(start..start + value.len()).all(|i| spans.iter().any(|&(from, to)| from <= i && i < to)) {
                        missed.push(format!("{text:?} -> {:?}", v.output_prompt));
                    }
                    let covers_more = |&(from, to): &(usize, usize)| from < start + value.len() && start < to && (from, to) != (start, start + value.len());
                    if exact && !goes_on(value, sep, n) && spans.iter().any(covers_more) {
                        taken.push(format!("{text:?} -> {:?}", v.output_prompt));
                    }
                }
            }
        }
    }
    assert!(missed.is_empty(), "{} missed:\n{}", missed.len(), missed.join("\n"));
    assert!(taken.is_empty(), "{} covered with it:\n{}", taken.len(), taken.join("\n"));
}

/// Neighbours that read as more of the value, so that the placeholder rightly covers them too.
fn goes_on(value: &str, sep: &str, n: &str) -> bool {
    match value.as_bytes()[0] {
        // An address may start with digits and a dash.
        b'j' => sep == "-",
        // A token or a password holds nearly anything but a space.
        b'Z' | b'T' => !sep.starts_with(char::is_whitespace),
        // Two values on one another: `…7034-joe@example.com`, `…947-555-0199`.
        _ => sep == "-" && (n.contains('@') || n == "555-0199"),
    }
}

/// A neighbour between the phone word and the number. Whole or not at all: a placeholder over part of the number looks
/// like it protects it. And whole beside a short number or a date with a mark after it.
#[test]
fn a_number_is_found_whatever_stands_between_it_and_its_phone_word() {
    let mut missed = Vec::new();
    for word in ["phone", "mobile", "Tel"] {
        for number in [
            "07700 900123", "07700900123", "020 7946 0958", "206 555 0100",
            "206-555-0123", "(206) 555-0100", "555-0100", "+44 20 7946 0958", "1 206 555 0100", "06 39 98 12 34",
        ] {
            for n in NEIGHBOURS {
                for sep in [": ", ", ", " / ", " - ", " | ", "\t", " "] {
                    let text = format!("{word} {n}{sep}{number} end");
                    let start = text.len() - number.len() - 4;
                    let spans: Vec<(usize, usize)> = judge(&text).signals.iter().filter_map(|s| s.span).collect();
                    let covered = |i: usize| spans.iter().any(|&(from, to)| from <= i && i < to);
                    let digits = (start..start + number.len()).filter(|&i| text.as_bytes()[i].is_ascii_digit());
                    let (n_covered, all) = (digits.clone().filter(|&i| covered(i)).count(), digits.count());
                    // Not looked past: a tab, words, and a number that is a phone number itself.
                    let looked_past = !matches!(sep, "\t" | " ") && !matches!(n, "4711234" | "2 x 3");
                    if n_covered != all && (n_covered > 0 || looked_past) {
                        missed.push(format!("{text:?} -> {:?}", judge(&text).output_prompt));
                    }
                }
            }
        }
    }
    assert!(missed.is_empty(), "{} missed:\n{}", missed.len(), missed.join("\n"));
}

/// Neighbours that make another word of the value, so that it is rightly not found.
fn joins(value: &str, sep: &str, n: &str, before: bool) -> bool {
    match value {
        // A national number has no checksum: with a dash and more digits before it, it is the end of a longer one.
        "206-555-0123" | "(206) 555-0100" | "425.555.0199" => before && sep == "-",
        // A token goes on over a dash or a slash, and one holding `123456` or an address is a sample, not a key.
        "Zx81fQp02LmN7vRt5YcW" => matches!(sep, "-" | "/") && (n.contains("123456") || n.contains("example")),
        // A URL goes on over a dash or a slash: an address there is part of its path.
        "jane@example.com" => before && matches!(sep, "-" | "/") && n.contains("://"),
        _ => false,
    }
}
