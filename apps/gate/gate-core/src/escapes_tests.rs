use super::*;
use crate::scan::Scanner;
use crate::stages_tests::cost;

fn read_all(text: &str) -> Option<(usize, char)> {
    read(text.as_bytes(), 0)
}

#[test]
fn an_escape_is_the_character_it_stands_for() {
    for (text, len, c) in [
        (r"\nx", 2, '\n'),
        (r"\\\nx", 4, '\n'),
        (r"\rx", 2, '\r'),
        (r"\tx", 2, '\t'),
        (r"\fx", 2, '\u{C}'),
        (r#"\\""#, 3, '"'),
        (r"\'", 2, '\''),
        (r"\/x", 2, '/'),
        (r"\u000ax", 6, '\n'),
        (r"\u000A0", 6, '\n'),
        (r"\u{a}1", 5, '\n'),
        (r"\u{10FFFF}", 10, '\u{10FFFF}'),
        (r"\u4e2d1", 6, '中'),
        (r"\u00e9", 6, 'é'),
        (r"\ud83d\ude00x", 12, '\u{1F600}'),
        (r"\\ud83d\\ude00x", 14, '\u{1F600}'),
        (r"\ud83dx", 6, '\u{FFFD}'),
        (r"\ud83d\u0041", 6, '\u{FFFD}'),
        (r"\ude00x", 6, '\u{FFFD}'),
        (r"\x0a1", 4, '\n'),
        (r"\xa0x", 4, '\u{A0}'),
        (r"\xe4\xb8\xad1", 12, '中'),
        (r"\xe4\xb8", 4, 'ä'),
        (r"\0121", 4, '\n'),
        (r"\303\2511", 8, 'é'),
        ("%0A1", 3, '\n'),
        ("%0a", 3, '\n'),
        ("%E4%B8%AD1", 9, '中'),
        ("%F0%9F%98%80", 12, '\u{1F600}'),
        ("%40", 3, '@'),
        ("\u{1B}[32mx", 5, ' '),
        ("\u{1B}[m", 3, ' '),
        ("\u{1B}[1;31;4Kx", 9, ' '),
        ("\u{1B}[?25lx", 6, ' '),
        (r"\x1b[32mx", 8, ' '),
        (r"\x1B[mx", 6, ' '),
        (r"\u001b[1mx", 9, ' '),
        (r"\u{1b}[1mx", 9, ' '),
        (r"\033[0mx", 7, ' '),
        (r"\e[0mx", 5, ' '),
        (r"\E[0mx", 5, ' '),
        ("%1B[0mx", 6, ' '),
        // ESC alone, written out.
        (r"\x1b]0;", 4, '\u{1B}'),
        (r"\u001b[;", 6, '\u{1B}'),
    ] {
        assert_eq!(read_all(text), Some((len, c)), "{text:?}");
    }
    for text in [
        "", "n", r"\", r"\\", r"\ n", r"\b1", r"\d", r"\N", r"\v", r"\0", r"\01", r"\018", r"\4121", r"\777", r"\u", r"\u00", r"\u00g0", r"\u{}", r"\u{1234567}", r"\u{110000}", r"\u{41",
        r"\x", r"\x0", r"\xg0", r"\e", r"\e0m", r"\e[", "%", "%0", "%g0", "%80", "%C3", "%C3x", "%C3%", "%C0%80", "%ED%A0%80", "%F5%80%80%80", r"\200", r"\303", "\u{1B}", "\u{1B}[", "\u{1B}[1;", "\u{1B}[1;-m",
        "\u{1B}x[1m",
        // Letters and digits written as escapes are a text in disguise.
        r"\u0069", r"\x41", r"\060", "%5F", "%69", r"\u{61}",
    ] {
        assert_eq!(read_all(text), None, "{text:?}");
    }
    let color = |numbers: usize| format!("\u{1B}[{}m", "1".repeat(numbers));
    assert_eq!(read_all(&color(COLOR)), Some((COLOR + 3, ' ')));
    assert_eq!(read_all(&color(COLOR + 1)), None);
    // Nothing that ends at a place starts further back than is looked: the longest one is a color, written out.
    assert!(r"\u{00001b}".len() + 1 + COLOR < REACH);
}

/// The vectors every port runs (`conformance/aam/escapes.json`), whose offsets are in characters.
#[test]
fn the_shared_vectors_hold() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/escapes.json");
    let vectors: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["escape_cases"].as_array().unwrap();
    assert!(cases.len() > 80);
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let expected = case["end"].as_u64().map(|end| (end as usize, case["character"].as_str().unwrap().chars().next().unwrap()));
        assert_eq!(read_all(text), expected, "{text:?}");
    }
}

struct Pick(u64);
impl Pick {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }
    /// Pieces of escapes, of emphasis and of words, put together at random.
    fn text(&mut self) -> String {
        const PIECES: &[&str] = &[
            "\\", "\\", "n", "\\n", "\\\\n", "r", "t", "u", "\\u", "000a", "\\u000a", "00", "e9", "\\u00e9", "\\u0041", "\\ud801", "\\udc00", "\\ud83d\\ude00", "x", "\\x0a", "\\xe9", "\\xc3\\xa9", "\\x", "0", "12", "\\012", "%", "%0A",
            "%C3%A9", "%AD", "%E4%B8%AD", "20", "\u{1B}", "\u{1B}[", "[", "31", ";", "m", "\\x1b[31m", "\\033[", "\\e[0m", "_", "_", "__", "SECRET_1", "SECRET_1", "SECRET_12", "ADSECRET_1", "EMAIL_2", "S", "1", "a", " ", "-", "é", "中",
            "\u{200B}", "\u{1D400}", "}", "{", "b", "\"",
        ];
        (0..1 + self.below(9)).map(|_| PIECES[self.below(PIECES.len())]).collect()
    }
}

/// The edge rule as it is told: an escape is any piece of the text that is one, wherever it starts.
fn begins_the_long_way(text: &str, at: usize) -> bool {
    let free = |at: usize| {
        let escape = (0..at).filter(|&from| text.is_char_boundary(from)).any(|from| read(text.as_bytes(), from).is_some_and(|(end, c)| end == at && !is_word_char(c)));
        escape || !text[..at].chars().next_back().is_some_and(is_word_char)
    };
    free(at) || (1..=3).any(|n| text[..at].ends_with(&"_".repeat(n)) && !text[..at - n].ends_with('_') && free(at - n))
}

fn ends_the_long_way(text: &str, at: usize) -> bool {
    let free = |at: usize| !text[at..].chars().next().is_some_and(is_word_char);
    free(at) || (1..=3).any(|n| text[at..].starts_with(&"_".repeat(n)) && free(at + n))
}

/// The edge rule, the words it leaves and the scan are one: a placeholder is found exactly where a word of the text is
/// one; and what reserves names sees every one of them, whatever an output drops of the text.
#[test]
fn every_word_the_scan_can_find_is_known_beforehand() {
    let keys = ["SECRET_1", "SECRET_12", "ADSECRET_1", "EMAIL_2", "S", "a", "S1", "SECRET_1_EMAIL_2"];
    let scanner = Scanner::new(keys);
    let placeholders: Vec<&str> = keys.into_iter().filter(|k| k.contains('_')).collect();
    let only_placeholders = Scanner::new(placeholders.iter().copied());
    let mut pick = Pick(0x9E37_79B9_7F4A_7C15);
    let mut found = 0;
    for _ in 0..200_000 {
        let text = pick.text();
        for at in (0..=text.len()).filter(|&at| text.is_char_boundary(at)) {
            assert_eq!(begins_word(&text, at), begins_the_long_way(&text, at), "{text:?} at {at}");
            assert_eq!(ends_word(&text, at), ends_the_long_way(&text, at), "{text:?} at {at}");
            for cut in (at..=text.len()).filter(|&cut| text.is_char_boundary(cut)) {
                // What is known before the rest of the text comes stays so.
                if let Some(ends) = ends_word_so_far(&text[..cut], at) {
                    assert_eq!(ends, ends_word(&text, at), "{text:?} at {at}");
                }
            }
        }
        let scanned: Vec<(usize, &str)> = only_placeholders.find_all(&text).into_iter().map(|(a, b, _)| (a, &text[a..b])).collect();
        assert_eq!(words_among(&text, |w| placeholders.contains(&w)), scanned, "{text:?}");
        found += scanned.len();
        let mut reserved = std::collections::HashSet::new();
        each_ascii_word(&text, |_, w| {
            reserved.insert(w.to_string());
        });
        for (a, b, _) in scanner.find_all(&text) {
            assert!(!text[a..b].contains('_') || reserved.contains(&text[a..b]), "{text:?}");
        }
    }
    assert!(found > 25_000, "{found}");
}

#[test]
fn a_path_is_told_by_a_name_that_starts_with_no_escape() {
    use InPath::{Maybe, No, Yes};
    for (text, name, expected) in [
        (r"C:\Users\nana", r"\nana", Yes),
        (r"see:C:\Users\nana", r"\nana", Yes),
        (r"C:\\Users\\nana", r"\\nana", Yes),
        (r"C:\bin\nana", r"\nana", Yes),
        (r#"{"a":"C:\\Users\\nana"}"#, r"\\nana", Yes),
        (r"\\server\nana", r"\nana", Yes),
        (r"\\\\server\\share\\nana", r"\\nana", Yes),
        (r"C:\temp\nana", r"\nana", Maybe),
        (r"C:\nana", r"\nana", Maybe),
        (r"C:\\temp\\nana", r"\\nana", Maybe),
        // Another number of backslashes, or JSON, where one stands before no name.
        (r"C:\\Users\nana", r"\nana", No),
        (r#""C:\nana""#, r"\nana", No),
        // A question and its answer, a word before a colon, a space.
        (r"Q:\nana", r"\nana", No),
        (r"Mail:\nana", r"\nana", No),
        (r"C: \nana", r"\nana", No),
        (r"C:\Users \nana", r"\nana", No),
        (r"Hi\nana", r"\nana", No),
        (r"\\d+\nana", r"\nana", No),
        (r"\\s\nana", r"\nana", No),
        (r"C:\Users%0Aana", "%0A", No),
        (r#"C:\Users\"ana"#, r#"\""#, No),
    ] {
        let start = text.rfind(name).unwrap();
        let escapes = Escapes::of(text);
        let escape = escapes.0.iter().find(|e| e.start == start).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(escape.in_path(text), expected, "{text}");
    }
}

#[test]
fn emphasis_holds_more_than_a_name() {
    for (text, spaced) in [
        ("_a b_", " a b "),
        ("__a1__ and ___a@b___.", "  a1   and    a@b   ."),
        ("(_a1_)", "( a1 )"),
        ("say _a1_, _b_2_", "say  a1 ,  b_2 "),
        ("_a1_b", "_a1_b"),
        ("a_b1_", "a_b1_"),
        ("_ a1_", "_ a1_"),
        ("_a1 _", "_a1 _"),
        ("__init__(self, _name_)", "__init__(self, _name_)"),
        ("_a1\n\nb_", "_a1\n\nb_"),
        ("____a1____", "____a1____"),
        ("中_a1_中", "中_a1_中"),
        ("_", "_"),
    ] {
        let mut read = text.to_string();
        for (a, b) in emphasis(text) {
            read.replace_range(a..b, &" ".repeat(b - a));
        }
        assert_eq!(read, spaced, "{text}");
    }
    let far = |n: usize| format!("_{} 1_", "a".repeat(n));
    assert_eq!((emphasis(&far(400)).len(), emphasis(&far(600)).len()), (2, 0));
}

/// Each character of the second reading is a piece of the text: that character, or an escape of it. And back.
#[test]
fn the_second_reading_leads_back_to_the_text() {
    let mut pick = Pick(0x2545_F491_4F6C_DD1D);
    let mut read = 0;
    for _ in 0..60_000 {
        let text = map_input(&pick.text()).text;
        let Some(reading) = Reading::of(&text) else {
            assert!(Escapes::of(&text).0.iter().all(|e| text[..e.end].ends_with('b')), "{text:?}");
            continue;
        };
        read += 1;
        let starts: Vec<usize> = reading.text.char_indices().map(|(at, _)| at).chain([reading.text.len()]).collect();
        let mut last = 0;
        for pair in starts.windows(2) {
            let (a, b) = reading.on_text(pair[0], pair[1]);
            assert!(text.is_char_boundary(a) && text.is_char_boundary(b) && a < b && last <= a.max(last), "{text:?}");
            // Whole escapes.
            let cut = |at: usize| reading.escapes.around(at).is_some_and(|e| !text[e.start..e.end].ends_with('b'));
            assert!(!cut(a) && !cut(b), "{text:?}");
            let (back, to) = reading.of_text(a, b);
            assert!(back <= pair[0] && pair[1] <= to, "{text:?} {:?}: {pair:?} {:?} {:?}", reading.text, (a, b), (back, to));
            last = a;
        }
        // The last character is never lost; the colors behind it draw nothing.
        let mut end = text.len();
        while let Some(e) = reading.escapes.ending(end).filter(|e| e.is_color(&text)) {
            end = e.start;
        }
        assert!(reading.text.is_empty() || reading.on_text(0, reading.text.len()).1 == end, "{text:?}");
    }
    assert!(read > 20_000, "{read}");
}

/// A color parts two words and draws nothing else: a line begins and ends where it does without one.
#[test]
fn a_color_is_a_space_between_two_words_only() {
    for (text, read) in [
        ("a\u{1B}[32mb", "a b"),
        ("a\u{1B}[0m\u{1B}[1;31m\u{1B}[Kb", "a b"),
        ("\u{1B}[32ma b\u{1B}[0m\n\u{1B}[32m  c\u{1B}[0m", "a b\n  c"),
        (r"\x1b[32ma\x1b[0m\n\x1b[32mb\x1b[0m\r\n", "a\nb\r\n"),
        ("a \u{1B}[1mb\u{1B}[0m c", "a b c"),
        ("\u{1B}[0m", ""),
    ] {
        let reading = Reading::of(text).unwrap();
        assert_eq!(reading.text, read, "{text:?}");
        // A word in it is found without the colors beside it.
        for (at, word) in read.match_indices(['a', 'b', 'c']) {
            let (start, end) = reading.on_text(at, at + 1);
            assert_eq!(&text[start..end], word, "{text:?}");
        }
    }
}

#[test]
fn no_escape_is_cut_in_two() {
    for (text, span, whole) in [
        (r"a\nana", (2, 6), (1, 6)),
        (r"a\nana", (0, 2), (0, 1)),
        (r"a\nana", (3, 6), (3, 6)),
        (r"a\bana", (2, 6), (1, 6)),
        (r"a\\nana", (3, 7), (1, 7)),
        (r"C:\Users\nana", (9, 13), (9, 13)),
        ("a%20b", (0, 2), (0, 1)),
        ("a%20b", (2, 3), (1, 4)),
        ("a%20b", (2, 2), (2, 2)),
        ("a b", (0, 2), (0, 2)),
        (r"a\\d", (2, 4), (1, 4)),
        (r"a\\d", (3, 4), (3, 4)),
        (r"a\\d", (0, 2), (0, 1)),
        (r"a\\\\d", (3, 6), (3, 6)),
        (r"\\", (0, 1), (0, 2)),
    ] {
        assert_eq!(Escapes::of(text).whole(text, span.0, span.1), whole, "{text} {span:?}");
    }
    assert!(runs_over("a\\nb", 2) && !runs_over("a\\nb", 1) && !runs_over("a\\nb", 3));
}

/// The end of what the cost is about: 1 MB of anything is read in linear time. In a build without optimisation it takes
/// long: run by `cargo test --release`.
#[test]
#[cfg_attr(debug_assertions, ignore)]
fn hostile_texts_are_linear() {
    for unit in ["\\n", "\\", "%", "%0A", "\\u000a", "\\u00", "\u{1B}[", "\u{1B}[1;", "\\x1b[1;", "_", "_a", "a_1 ", "\\ud83d", "%E4%B8", "C:\\n", "\\xE4", "\\\\\\\\\\\\\\\\n", "SECRET_1\\n"] {
        let read = |n: usize| {
            let text = unit.repeat(n / unit.len());
            move || {
                std::hint::black_box((Reading::of(&text).map(|r| r.text.len()), words_among(&text, |w| w == "SECRET_1").len()));
            }
        };
        let times = cost::growth(80.0, read(50_000), read(1_000_000));
        assert!(times < 80.0, "{unit:?}: 20 times the text, {times:.1} times the work");
    }
}
