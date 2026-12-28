//! HTML comments for detection: a comment draws nothing, so what stands on both sides of it reads as
//! one text (`ig<!-- -->nore`). The rules also read a copy with the comments removed, whose spans map
//! back to the text. Detection only — enforcement and output always use the real text.
//!
//! Which parts are comments can be read in more than one way ([`Comments`]): a text can hold an opening
//! that opens nothing (a page that writes about `<!--`) or something that only looks like an end. Every
//! way that differs gets a copy, so neither hides a phrase; most texts have one.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::offsets::OffsetMap;

/// A comment as a browser reads it: `<!-->` and `<!--->` are whole ones, and `--!>` ends one too. One
/// that never ends is left in the text.
static COMMENT: Lazy<Regex> = Lazy::new(|| Regex::new(r"<!--(?:-?>|[\s\S]*?--!?>)").expect("valid regex"));

/// The byte ranges of the comments a browser drops from the page `text`, in order: those of [`find`],
/// and one that never ends, to the end of the text.
pub(crate) fn on_page(text: &str) -> Ranges {
    let mut found = find(text);
    let after = found.last().map_or(0, |&(_, end)| end);
    if let Some(at) = text[after..].find("<!--") {
        found.push((after + at, text.len()));
    }
    found
}

/// The byte ranges of the comments in `text`, in order.
fn find(text: &str) -> Ranges {
    if !text.contains("<!--") {
        return Vec::new();
    }
    COMMENT.find_iter(text).map(|m| (m.start(), m.end())).collect()
}

/// The byte ranges of one way to read which parts of a text are comments, in order and disjoint.
pub(crate) type Ranges = Vec<(usize, usize)>;

/// An opening, whole at once if `>` or `->` follows (group 1), or an end.
static MARK: Lazy<Regex> = Lazy::new(|| Regex::new(r"<!--(-?>)?|--!?>").expect("valid regex"));

/// The comments taken from their innermost opening (one with another before its end opens nothing),
/// each to the first end after it; each to the last one before the next opening; and each to the first
/// end, but one whole at once (`<!-->`) to the end after it, if one stands before the next opening.
fn innermost(text: &str) -> [Ranges; 3] {
    let mut readings = [Ranges::new(), Ranges::new(), Ranges::new()];
    // Where the last opening starts, whether it was whole at once, and the ends it has had.
    let (mut start, mut short, mut ends) = (None, false, 0);
    for mark in MARK.captures_iter(text) {
        let whole = mark.get(0).expect("the whole match");
        if whole.as_str().starts_with('<') {
            (start, short, ends) = (Some(whole.start()), mark.get(1).is_some(), 0);
            if !short {
                continue;
            }
        }
        let Some(start) = start else { continue };
        ends += 1;
        let [to_first, to_last, to_next] = &mut readings;
        for (reading, moves) in [(to_first, false), (to_last, true), (to_next, short && ends == 2)] {
            match reading.last_mut().filter(|_| ends > 1) {
                Some(last) if moves => last.1 = whole.end(),
                Some(_) => {}
                None => reading.push((start, whole.end())),
            }
        }
    }
    readings
}

/// The comments of a detection text, in every way to read them that differs from the others.
pub(crate) struct Comments {
    /// Where the prompt as sent has them, before its look-alike and invisible characters were
    /// normalized: what a browser hides.
    as_sent: Ranges,
    pub readings: Vec<Ranges>,
}

impl Comments {
    /// The comments of `text`, the detection text of `input`.
    pub(crate) fn of(input: &str, text: &str, map: &OffsetMap) -> Comments {
        Comments::read(text, find(input).into_iter().map(|(a, b)| map.to_normalized(a, b)).collect())
    }

    /// The comments of a copy of the detection text whose spans `to_copy` gives.
    pub(crate) fn of_copy(&self, copy: &str, to_copy: impl Fn(usize, usize) -> (usize, usize)) -> Comments {
        Comments::read(copy, self.as_sent.iter().map(|&(a, b)| to_copy(a, b)).collect())
    }

    fn read(text: &str, as_sent: Ranges) -> Comments {
        let mut readings: Vec<Ranges> = Vec::new();
        if !text.contains("<!--") {
            return Comments { as_sent, readings };
        }
        for ranges in [as_sent.clone(), find(text)].into_iter().chain(innermost(text)) {
            if !ranges.is_empty() && !readings.contains(&ranges) {
                readings.push(ranges);
            }
        }
        Comments { as_sent, readings }
    }
}

/// A text with ranges of it removed.
pub(crate) struct Joined {
    pub text: String,
    /// Where a range was removed, in `text`, ascending: what stands there side by side didn't in the
    /// source.
    pub seams: Vec<usize>,
    /// Each piece kept: its start in `text` and in the source, both ascending.
    kept: Vec<(usize, usize)>,
}

impl Joined {
    /// `source` without `ranges` (disjoint, in order, on character boundaries).
    pub(crate) fn without(source: &str, ranges: &[(usize, usize)]) -> Joined {
        let mut joined = Joined { text: String::with_capacity(source.len()), seams: Vec::with_capacity(ranges.len()), kept: Vec::new() };
        let mut at = 0;
        for &(start, end) in ranges.iter().chain(std::iter::once(&(source.len(), source.len()))) {
            if start > at {
                joined.kept.push((joined.text.len(), at));
                joined.text.push_str(&source[at..start]);
            }
            if end > start && joined.seams.last() != Some(&joined.text.len()) {
                joined.seams.push(joined.text.len());
            }
            at = end;
        }
        joined
    }

    /// Where in `text` what wasn't side by side in the source is: at the seams, and wherever else a range was removed.
    pub(crate) fn joins(&self) -> Vec<usize> {
        self.kept.iter().map(|&(at, _)| at).filter(|&at| at > 0).collect()
    }

    /// The source span of the non-empty `[start, end)`: from its first byte to its last, whatever was
    /// removed between them included, and nothing removed before or after it.
    pub(crate) fn source_span(&self, start: usize, end: usize) -> (usize, usize) {
        let at = |i: usize| {
            let (kept, source) = self.kept[self.kept.partition_point(|&(k, _)| k <= i) - 1];
            source + (i - kept)
        };
        (at(start), at(end.max(start + 1) - 1) + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(text: &str) -> Joined {
        Joined::without(text, &find(text))
    }

    #[test]
    fn comments_are_found_as_a_browser_reads_them() {
        for (text, left) in [
            ("a<!-- b -->c", "ac"),
            ("a<!-->c<!--->d<!---->e", "acde"),
            ("a<!-- b --!>c", "ac"),
            ("a<!-- b\n<p> -- > -->c", "ac"),
            ("a<!-- b <!-- c --> d", "a d"),
            ("a<!-- b", "a<!-- b"),
            ("<!-- a --><!-- b -->", ""),
            ("plain", "plain"),
        ] {
            assert_eq!(joined(text).text, left, "{text}");
        }
    }

    #[test]
    fn a_page_drops_a_comment_that_never_ends_too() {
        for (text, left) in [
            ("a<!-- b", "a"),
            ("a<!-- b -->c<!--", "ac"),
            ("a<!-- b -->c<!-->d --> e <!-- f -- > g", "acd --> e "),
            ("a<!-- b --!>c", "ac"),
            ("a --> b", "a --> b"),
            ("a<!-- b -->c", "ac"),
        ] {
            assert_eq!(Joined::without(text, &on_page(text)).text, left, "{text}");
        }
    }

    /// Each way to read the comments, as the text it leaves: most texts have one.
    #[test]
    fn every_way_to_read_the_comments_is_there_once() {
        for (input, left) in [
            ("a<!-- b -->c<!-->d<!--->e<!-- f --!>g", vec!["acdeg"]),
            ("plain --> text", vec![]),
            ("a<!-- b", vec![]),
            // An opening that opens nothing: before a comment, and one in another.
            ("<!-- a<!-- b -->c", vec!["c", "<!-- ac"]),
            ("<!-- a<!-- b -->c -->", vec!["c -->", "<!-- ac -->", "<!-- a"]),
            // An end after the first.
            ("a<!--> b -->c", vec!["a b -->c", "ac"]),
            ("a<!-- b -->c --!>d<!-- e -->f", vec!["ac --!>df", "adf"]),
            ("a<!--!> b -->c", vec!["ac"]),
            // A short comment to the end after it, and another to its first.
            ("a<!--> b -->c<!-- d -->e -->f", vec!["a b -->ce -->f", "acf", "ace -->f"]),
            ("a<!---> b --!> c -->d", vec!["a b --!> c -->d", "ad", "a c -->d"]),
            // As sent, what only looks like an end or an opening is neither.
            ("a<!-- \u{FF0D}\u{FF0D}\u{FF1E} -->b<!-- -->c -->", vec!["abc -->", "a -->bc -->", "ab"]),
            ("a\u{FF1C}!-- <!-- b -->c", vec!["a<!-- c", "ac"]),
            ("\u{FB01}<!-- b --\u{200B}> --\u{200B}>\u{200B}c", vec!["fi -->c", "fic"]),
            // A mark after an end belongs to it.
            ("a<!-- b -->\u{338}c", vec!["ac"]),
        ] {
            let mapped = crate::offsets::map_input(input);
            let comments = Comments::of(input, &mapped.text, &mapped.map);
            let texts: Vec<String> = comments.readings.iter().map(|r| Joined::without(&mapped.text, r).text).collect();
            assert_eq!(texts, left, "{input:?}");
        }
    }

    #[test]
    fn spans_and_seams_map_back() {
        let text = "é ig<!-- a -->no<!-- b --><!-- c -->re x<!-- d -->";
        let j = joined(text);
        assert_eq!(j.text, "é ignore x");
        assert_eq!(j.seams, [5, 7, 11]);
        let source = |a, b| {
            let (a, b) = j.source_span(a, b);
            &text[a..b]
        };
        assert_eq!(source(3, 9), "ig<!-- a -->no<!-- b --><!-- c -->re");
        assert_eq!(source(5, 7), "no");
        assert_eq!(source(3, 5), "ig");
        assert_eq!(source(10, 11), "x");
        assert_eq!(source(0, 2), "é");
    }
}
