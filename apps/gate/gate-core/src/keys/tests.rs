//! Each row of the table against itself: keys made of all the characters that a row allows, as short and as long as it
//! allows, in the places where a sentence or an address puts one. The fixtures of `tests/keys.rs` hold what the providers
//! write.

use super::shape::{is, Class, Part, ALNUM, HEX};
use super::table::{Check, Key, Place, KEYS};

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }

    fn of(&mut self, class: Class) -> char {
        let all: Vec<u8> = (b'!'..=b'~').filter(|&b| b != b'%' && is(b, class)).collect();
        char::from(all[self.below(all.len())])
    }

    fn run(&mut self, class: Class, least: usize, most: usize) -> String {
        let n = if self.below(2) == 0 { least } else { most.min(least + 90) };
        (0..n).map(|_| self.of(class)).collect()
    }

    fn write(&mut self, parts: &[Part], key: &mut String) {
        for part in parts {
            match part {
                Part::Run(class, least, most) => *key += &self.run(*class, *least, *most),
                Part::Text(text) => *key += text,
                Part::Maybe(parts) | Part::Tail(parts) if self.below(2) == 0 => self.write(parts, key),
                Part::Maybe(_) | Part::Tail(_) => {}
                Part::All(parts) => self.write(parts, key),
            }
        }
    }

    /// One that `row` allows: what stands before it, and the key. Its first and its last character are its own for sure.
    fn key(&mut self, row: &Key, start: &str) -> (String, String) {
        loop {
            let (mut before, mut key) = (String::new(), String::new());
            match row.place {
                Place::Before => before = format!("?{start}"),
                Place::Within(class, least, most) => key = self.run(class, least, most) + start,
                Place::Start | Place::Address => key += start,
            }
            self.write(row.parts, &mut key);
            let edge = |c: Option<char>| c.is_some_and(|c| is(c as u8, ALNUM));
            if edge(key.chars().next()) && (edge(key.chars().last()) || key.ends_with('=')) {
                return (before, key);
            }
        }
    }
}

/// How many of `rounds` texts leave a part of their key.
fn missed(random: &mut Random, row: &Key, start: &str, (left, right): (&str, &str), rounds: usize) -> (usize, String) {
    let (mut wrong, mut text) = (0, String::new());
    for _ in 0..rounds {
        let (before, key) = random.key(row, start);
        let near = if let Check::Near(name) = row.check { name } else { "" };
        let whole = format!("{near} {left}{before}{key}{right}");
        let at = whole.len() - right.len() - key.len();
        let found = super::detect(&whole, &crate::passwords::texts(&whole, &crate::passwords::Written::default()), false);
        if !found.iter().any(|f| f.start <= at && at + key.len() <= f.end) {
            (wrong, text) = (wrong + 1, whole);
        }
    }
    (wrong, text)
}

#[test]
fn a_key_of_every_row_is_found_whole_in_every_place() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut wrong = Vec::new();
    for row in KEYS {
        // Its first letters are digits in base64.
        if matches!(row.check, Check::Discord) {
            continue;
        }
        for &start in row.starts {
            for place in [("Take ", " now"), ("Take ", "."), ("It was ", "... gone"), ("(", ")"), ("\"", "\","), ("~~", "~~ old"), ("+", "\n"), ("- ", ", ok"), ("https://a.example/x/", "?y=1"), ("<b>", "</b>")] {
                let (n, text) = missed(&mut random, row, start, place, 40);
                // A few random ones look like words, or hold a longer one of another row.
                if n > 2 {
                    wrong.push(format!("{} {start}: {n} of 40 {place:?}: {text}", row.signal));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn a_key_beside_its_providers_name_is_found_whole() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut wrong = Vec::new();
    for row in KEYS {
        for name in row.names {
            for place in [("key is ", ""), ("key is ", ". Thanks"), ("key: `", "`"), ("token: ", ", ok"), ("key (", ")")] {
                let (n, text) = missed(&mut random, row, "", (&format!("{name} API {}", place.0), place.1), 40);
                if n > 2 {
                    wrong.push(format!("{} {name}: {n} of 40 {place:?}: {text}", row.signal));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// The random characters are what the rows say.
#[test]
fn the_characters_are_of_their_kind() {
    let mut random = Random(7);
    assert!((0..200).all(|_| "0123456789abcdef".contains(random.of(HEX))));
}
