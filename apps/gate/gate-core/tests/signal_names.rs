//! `gate_core::SIGNALS` holds every signal that the engine can report. A stored set of guardrails with one kind turned off
//! keeps on what is on that list, so a signal that is missing there would go out unnoticed.

use std::collections::BTreeSet;

use gate_core::{PolicyDoc, PII_SIGNALS, SIGNALS};

const FAMILIES: [&str; 5] = ["pattern", "structural", "statistical", "sensitive", "classifier"];

/// The signals that a source spells out, and what looks like a part of one, to be put together with another (but a rule
/// pack's, which go by their family, and a bare `pattern.`, which code compares with: a verdict's debug assertion sees what is
/// made with that). All that
/// stands between two quotes and all that stands outside: a quote's own character (`'"'`) turns the two round.
fn names_in(source: &str) -> (Vec<&str>, Vec<&str>) {
    let code = source.split("#[cfg(test)]\nmod tests {").next().unwrap();
    let pieces = code.lines().filter(|line| !line.trim_start().starts_with("//")).flat_map(|line| line.split('"'));
    let (names, others): (Vec<&str>, Vec<&str>) = pieces.partition(|piece| is_a_name(piece));
    let is_a_part = |piece: &&str| FAMILIES.iter().any(|family| piece.strip_prefix(family).is_some_and(|rest| rest.starts_with('.') && rest.len() > 1)) && !piece.contains([' ', '(', ')', ';']) && !piece.contains(".ward.");
    (names, others.into_iter().filter(is_a_part).collect())
}

/// Every signal that the engine's own sources spell out, but the list's own.
fn named_in_sources() -> BTreeSet<String> {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut folders, mut found) = (vec![src], BTreeSet::new());
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() {
                folders.push(path);
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") && !["signals.rs", "reference.rs"].contains(&name) {
                let source = std::fs::read_to_string(&path).unwrap();
                let (names, parts) = names_in(&source);
                assert!(parts.is_empty(), "{name}: spell a signal's name out, or nobody sees that it isn't on `SIGNALS`: {parts:?}");
                found.extend(names.into_iter().map(str::to_string));
            }
        }
    }
    found
}

#[test]
fn a_name_is_seen_wherever_it_stands() {
    let names = |source| names_in(source).0;
    // Above the tests of a file that are in another, as in `keys.rs`.
    assert_eq!(names("mod table;\n#[cfg(test)]\nmod tests;\nconst A: &str = \"sensitive.secret.a\";"), ["sensitive.secret.a"]);
    // Behind a quote's own character.
    assert_eq!(names("if c == '\"' { found(\"sensitive.secret.b\") }"), ["sensitive.secret.b"]);
    assert_eq!(names("#[cfg(test)]\nmod tests {\n\"sensitive.secret.c\""), [""; 0]);
    // Put together from parts.
    for source in ["concat!(\"sensitive.secret.\", \"d\")", "format!(\"pattern.{kind}\")", "if c == '\"' { \"sensitive.secret.\".to_owned() + kind }"] {
        assert_eq!(names_in(source).1.len(), 1, "{source}");
    }
    assert!(names_in("x.sensitive.secret(\"a\")").1.is_empty());
}

fn is_a_name(text: &str) -> bool {
    let word = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() > 1 && FAMILIES.contains(&parts[0]) && parts.iter().all(|part| word(part))
}

#[test]
fn every_signal_the_engine_names_is_on_the_list() {
    let mut found = named_in_sources();
    found.extend(gate_core::key_kinds().map(|(signal, ..)| signal.to_string()));
    found.extend(PII_SIGNALS.map(str::to_string));
    // A rule pack's go by their family.
    let listed = |name: &str| SIGNALS.contains(&name) || SIGNALS.iter().any(|s| s.ends_with(".ward") && name.starts_with(&format!("{s}.")));
    let missing: Vec<&String> = found.iter().filter(|name| !listed(name)).collect();
    assert!(missing.is_empty(), "put them on `SIGNALS` (gate-core/src/signals.rs), or sets with a kind off let them through: {missing:?}");
    // And nothing on it that the engine doesn't name: a name that is gone stays valid in what is stored, but not here.
    let gone: Vec<&&str> = SIGNALS.iter().filter(|name| !name.ends_with(".ward") && !found.contains(**name)).collect();
    assert!(gone.is_empty(), "{gone:?}");
    assert!(found.len() > 120, "{}", found.len());
}

#[test]
fn the_list_is_sorted_and_no_name_covers_another() {
    assert!(SIGNALS.windows(2).all(|two| two[0] < two[1]));
    for name in SIGNALS {
        assert!(is_a_name(name), "{name}");
        assert!(!SIGNALS.iter().any(|other| other.starts_with(&format!("{name}."))), "{name}");
    }
    for category in ["pattern", "structural", "statistical"] {
        assert!(SIGNALS.contains(&format!("{category}.ward").as_str()), "{category}: a rule pack's");
    }
}

/// The names a document may turn off, as `PolicyDoc::check_signals_off` takes them.
#[test]
fn what_can_be_off_is_a_signal_by_its_exact_name() {
    let check = |name: &str| PolicyDoc::from_value(serde_json::json!({ "policy": "p", "signals_off": [name] })).unwrap().check_signals_off();
    for name in SIGNALS {
        let can = !name.ends_with(".ward") && !name.ends_with(".saturated");
        assert_eq!(check(name).is_ok(), can, "{name}");
    }
    for name in ["", "sensitive", "sensitive.secret", "sensitive.secret.", "sensitive.e", "sensitive.email ", "Sensitive.email", "sensitive.secret.new_provider", "pattern.ward.r1", "pattern.ward.saturated"] {
        assert!(check(name).is_err(), "{name:?}");
    }
}
