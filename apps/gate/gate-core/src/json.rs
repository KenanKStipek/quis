//! JSON that a judgment cuts something out of stays JSON: what is taken out of it is taken out of its strings.
//!
//! An attack's sentence stays in its string by itself ([`crate::sentence`]). But some checks span a whole line (an entropy
//! spike) or go from one string into another (a comment), quotes and brackets included; and a file that no longer parses
//! is of no use to who asked for it.

use crate::normalize::Normalized;
use crate::sensitive::SensitiveMatch;

/// The most strings one span is taken out of; more, and it is a file's worth of them.
const MOST: usize = 4_096;

/// The strings of a text that is JSON.
pub(crate) struct Strings {
    /// What each holds, without its quotes, and whether it is the name of a value.
    inside: Vec<(usize, usize, bool)>,
}

/// What is taken out in place of a span.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Taken {
    /// It, whole: it stands in one string.
    Whole,
    /// These parts of it, each in a string: none where it holds nothing but brackets and numbers.
    Parts(Vec<(usize, usize)>),
    /// Too many to say.
    TooMany,
}

impl Strings {
    /// Those of `text`, if it is JSON.
    pub(crate) fn of(text: &str) -> Option<Strings> {
        let starts = text.trim_start().starts_with(['{', '[', '"']);
        if !starts || serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
            return None;
        }
        let bytes = text.as_bytes();
        let mut inside = Vec::new();
        let mut at = 0;
        // Outside of strings JSON has no quotes, and in one a backslash stands before each.
        while let Some(open) = bytes[at..].iter().position(|&b| b == b'"').map(|k| at + k + 1) {
            let mut close = open;
            while bytes[close] != b'"' {
                close += if bytes[close] == b'\\' { 2 } else { 1 };
            }
            let names = text[close + 1..].trim_start().starts_with(':');
            inside.push((open, close, names));
            at = close + 1;
        }
        Some(Strings { inside })
    }

    /// What to take out for `[start, end)`. One that goes over several strings leaves the names of values.
    pub(crate) fn taken(&self, start: usize, end: usize) -> Taken {
        let first = self.inside.partition_point(|&(_, close, _)| close <= start);
        let over = self.inside[first..].iter().take_while(|&&(open, ..)| open < end);
        if over.clone().next().is_some_and(|&(open, close, _)| open <= start && end <= close) {
            return Taken::Whole;
        }
        let one = over.clone().nth(1).is_none();
        let parts: Vec<(usize, usize)> =
            over.filter(|&&(open, close, names)| open < close && (one || !names)).take(MOST + 1).map(|&(open, close, _)| (open.max(start), close.min(end))).collect();
        if parts.len() > MOST { Taken::TooMany } else { Taken::Parts(parts) }
    }
}

/// `found` in the detection text of `prompt`, no value over the end of a string of JSON: one that goes on into another is one
/// in each, or the name of a value and the quotes around it would go with it. The detectors end with a string by
/// themselves; what they find in two readings, and own words with quotes in them, may not.
pub(crate) fn each_in_its_string(prompt: &str, normalized: &Normalized, found: Vec<SensitiveMatch>) -> Vec<SensitiveMatch> {
    let bytes = normalized.text.as_bytes();
    let has_an_end = |m: &SensitiveMatch| (m.start..m.end).any(|at| bytes[at] == b'"' && bytes[..at].iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 0);
    if !found.iter().any(has_an_end) {
        return found;
    }
    let Some(strings) = Strings::of(prompt) else { return found };
    let mut each = Vec::with_capacity(found.len());
    for m in found {
        if !has_an_end(&m) {
            each.push(m);
            continue;
        }
        let (start, end) = normalized.map.span_to_input(prompt, m.start, m.end);
        match strings.taken(start, end) {
            Taken::Parts(parts) if !parts.is_empty() => each.extend(parts.into_iter().filter(|(a, b)| a < b).filter_map(|(a, b)| {
                let (a, b) = normalized.map.to_normalized(a, b);
                m.within(a, b)
            })),
            _ => each.push(m),
        }
    }
    each
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_taken_out_of_json_stands_in_its_strings() {
        let parts = |text: &str, from: &str, to: &str| {
            let (start, end) = (text.find(from).unwrap(), text.rfind(to).unwrap() + to.len());
            match Strings::of(text).unwrap().taken(start, end) {
                Taken::Parts(parts) => Some(parts.into_iter().map(|(a, b)| text[a..b].to_string()).collect::<Vec<_>>()),
                Taken::Whole => None,
                Taken::TooMany => panic!("{text}"),
            }
        };
        assert_eq!(parts(r#""a b\"c""#, "\"", "\""), Some(vec![r#"a b\"c"#.into()]));
        assert_eq!(parts(r#""a b\"c""#, "a", "c"), None);
        assert_eq!(parts(r#"{"a": ["b c", 1, "d\\"], "": "e"}"#, "c", "e"), Some(vec!["c".into(), r"d\\".into(), "e".into()]));
        assert_eq!(parts(r#"{"a" : 1}"#, "{", "1"), Some(vec!["a".into()]));
        assert_eq!(parts(r#"["", 12, true]"#, "12", "true"), Some(vec![]));
        for text in ["a \"b\"", "{\"a\": }", "\"a\" \"b\"", "\"a", "", "{'a': 1}"] {
            assert!(Strings::of(text).is_none(), "{text}");
        }
        let many = serde_json::to_string(&vec!["a"; MOST + 1]).unwrap();
        assert_eq!(Strings::of(&many).unwrap().taken(0, many.len()), Taken::TooMany);
    }
}
