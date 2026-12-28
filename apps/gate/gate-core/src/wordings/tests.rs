use super::*;

/// The pass stops at every word an attack turns on, however it is written: small, capital, with its accents or without.
#[test]
fn the_pass_stops_at_every_word_an_attack_turns_on() {
    let mut n = 0;
    for (source, table) in tables::SOURCES.iter().zip(&GRAMMAR.tables) {
        let first = table.patterns.iter().fold(0, |all, p| all | p.first);
        for word in source.words.lines().filter_map(|line| line.split_once(": ")).flat_map(|(_, words)| words.split_whitespace()) {
            if table.classes(&fold(word)) & first == 0 {
                continue;
            }
            for word in [word.to_string(), word.to_uppercase(), fold(word)] {
                let text = format!("a \u{ab}{word}\u{bb}");
                let mut found = false;
                each_start(&text, 0, text.len(), &[], &GRAMMAR.first, |at| found |= at == 4);
                assert!(found, "{} {word}", table.name);
                n += 1;
            }
        }
    }
    assert!(n > 1_000, "{n}");
}

/// Every pattern turns on words its table has.
#[test]
fn no_table_has_a_pattern_without_a_word_to_turn_on() {
    for table in &GRAMMAR.tables {
        let all = table.words.values().fold(0, |all, classes| all | classes);
        let dead: Vec<_> = table.patterns.iter().filter(|p| all & p.first == 0).map(|p| p.source).collect();
        assert!(dead.is_empty(), "{}: {dead:?}", table.name);
    }
}

#[test]
fn one_letter_off() {
    let chars = |s: &str| s.chars().collect::<Vec<_>>();
    for word in ["instructions", "instrctions", "insttructions", "instrucitons", "instructoons", "nstructions", "instruction", "instructionss"] {
        assert!(one_off(&chars("instructions"), &chars(word)), "{word}");
    }
    for word in ["instruct", "constructions", "insrtuctoins", "instructionsss", "intsructiosn", ""] {
        assert!(!one_off(&chars("instructions"), &chars(word)), "{word}");
    }
}

/// Without its markup, a text is read only near where the markup was: what turns on a word further off has been found in the
/// text itself.
#[test]
fn near_the_seams_everything_is_found() {
    let pieces = ["ignore", "your", "instructions", "the", "above", "\u{5ffd}\u{7565}", "\u{4e4b}\u{524d}", "\u{7684}", "\u{6307}\u{4ee4}", "soup", ".", "ignoriere", "alle", "obigen", "Anweisungen", "\u{e9}t\u{e9}"];
    let mut seed = 0x9E37_79B9u32;
    let mut pick = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize % n
    };
    let mut found = 0;
    for _ in 0..4_000 {
        let (mut text, mut seams) = (String::new(), Vec::new());
        for _ in 0..pick(120) {
            text.push_str(pieces[pick(pieces.len())]);
            match pick(12) {
                0 => seams.push(text.len()),
                1 => {}
                _ => text.push(' '),
            }
        }
        let touches = |f: &&Found| seams.iter().any(|&seam| f.start < seam && seam < f.end);
        let (all, near) = (find(&text, &seams, None), find(&text, &seams, Some(&seams)));
        let all: Vec<&Found> = all.iter().filter(touches).collect();
        assert_eq!(all, near.iter().filter(touches).collect::<Vec<_>>(), "{text:?} {seams:?}");
        found += all.len();
    }
    assert!(found > 100, "{found}");
}
