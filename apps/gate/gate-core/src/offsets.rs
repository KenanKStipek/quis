//! Offset map between the prompt as sent and the normalized text the
//! detectors read (output fidelity).
//!
//! The input is cut into **normalization segments**: a segment starts at a
//! character that is not a combining mark and whose full compatibility
//! decomposition begins with a stable starter (canonical combining class 0,
//! NFKC quick check `Yes` — never a combining mark, never a Hangul V/T jamo
//! or anything else that composes with what precedes it). Invisible
//! characters never start a segment: they
//! are absorbed into the segment before them, so a mark after an invisible
//! stays with its base (`o` ZWSP U+0308 is one segment, `ö`). Each segment
//! normalizes on its own: its invisibles are removed and the rest is
//! NFKC-normalized. The concatenation of the segments' normalized text is
//! the detection text, equal to normalizing the whole input (tested).
//!
//! A span of the normalized text maps back to the input by widening it to
//! the whole segments it touches — never narrower than the flagged text —
//! with invisible characters at its two ends left out. Runs of
//! single-character segments that normalize to themselves are stored as one
//! identity piece, so the map is compact and every lookup is a binary
//! search; every other segment is a piece of its own and maps whole.

use unicode_normalization::char::canonical_combining_class;
use unicode_normalization::{is_nfkc_quick, IsNormalized, UnicodeNormalization};

use crate::normalize::is_invisible;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Piece {
    in_start: usize,
    in_end: usize,
    norm_start: usize,
    norm_end: usize,
    /// Input and normalized bytes are identical and every character
    /// boundary is a segment boundary (a run of one-character segments).
    identity: bool,
}

/// Normalized text → input byte ranges.
#[derive(Debug, Clone, Default)]
pub struct OffsetMap {
    pieces: Vec<Piece>,
}

/// The detection text of an input, with its offset map.
pub struct Mapped {
    pub text: String,
    pub map: OffsetMap,
    /// Offsets of `text` where the input had invisible characters between
    /// two word characters (`word\u{200D}sk-…` reads `wordsk-…`): word
    /// boundaries the text no longer shows. Sorted.
    pub boundaries: Vec<usize>,
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn is_hangul_vowel_or_trailing(c: char) -> bool {
    matches!(c as u32, 0x1160..=0x11FF | 0xD7B0..=0xD7FF)
}

/// Can a segment start at `c`? Its full decomposition must start with a
/// starter that nothing before it can compose or reorder with.
fn starts_segment(c: char) -> bool {
    if c.is_ascii() {
        return true;
    }
    if is_invisible(c) || unicode_normalization::char::is_combining_mark(c) {
        return false;
    }
    let mut buf = [0u8; 4];
    let Some(first) = c.encode_utf8(&mut buf).nfkd().next() else { return false };
    canonical_combining_class(first) == 0
        && !is_hangul_vowel_or_trailing(first)
        && matches!(is_nfkc_quick(std::iter::once(first)), IsNormalized::Yes)
}

/// Normalize one segment: invisibles removed, then NFKC (and any invisible
/// NFKC produces removed too).
fn normalize_segment(segment: &str, out: &mut String) {
    let has_invisible = segment.chars().any(is_invisible);
    if !has_invisible && matches!(is_nfkc_quick(segment.chars()), IsNormalized::Yes) {
        out.push_str(segment);
        return;
    }
    let visible: String = segment.chars().filter(|&c| !is_invisible(c)).collect();
    out.extend(visible.nfkc().filter(|&c| !is_invisible(c)));
}

/// The detection text of `input` (invisibles removed, NFKC) and its map.
pub fn map_input(input: &str) -> Mapped {
    let mut text = String::with_capacity(input.len());
    let mut pieces: Vec<Piece> = Vec::new();
    if input.is_ascii() {
        text.push_str(input);
        if !input.is_empty() {
            pieces.push(Piece { in_start: 0, in_end: input.len(), norm_start: 0, norm_end: input.len(), identity: true });
        }
        return Mapped { text, map: OffsetMap { pieces }, boundaries: Vec::new() };
    }
    // Ends of segments with trailing invisibles: an invisible between two
    // segments is absorbed into the first, so these are the places where
    // one sat between two visible characters that stayed apart.
    let mut gaps: Vec<usize> = Vec::new();
    let mut push = |text: &mut String, start: usize, end: usize| {
        let segment = &input[start..end];
        let norm_start = text.len();
        normalize_segment(segment, text);
        let norm_end = text.len();
        if segment.chars().next_back().is_some_and(is_invisible) && norm_end > norm_start {
            gaps.push(norm_end);
        }
        let one_char = segment.chars().nth(1).is_none();
        let identity = one_char && &text[norm_start..] == segment;
        match pieces.last_mut() {
            Some(last) if identity && last.identity && last.in_end == start && last.norm_end == norm_start => {
                last.in_end = end;
                last.norm_end = norm_end;
            }
            _ => pieces.push(Piece { in_start: start, in_end: end, norm_start, norm_end, identity }),
        }
    };
    let mut start = 0;
    let mut has_visible = false;
    for (i, c) in input.char_indices() {
        if i > start && has_visible && starts_segment(c) {
            push(&mut text, start, i);
            start = i;
            has_visible = false;
        }
        has_visible |= !is_invisible(c);
    }
    if start < input.len() {
        push(&mut text, start, input.len());
    }
    let boundaries = gaps
        .into_iter()
        .filter(|&g| {
            text[..g].chars().next_back().is_some_and(is_word) && text[g..].chars().next().is_some_and(is_word)
        })
        .collect();
    Mapped { text, map: OffsetMap { pieces }, boundaries }
}

impl OffsetMap {
    /// The map of a text of `len` bytes that normalizing leaves as it is.
    pub(crate) fn same(len: usize) -> OffsetMap {
        let whole = Piece { in_start: 0, in_end: len, norm_start: 0, norm_end: len, identity: true };
        OffsetMap { pieces: if len == 0 { Vec::new() } else { vec![whole] } }
    }

    /// The piece holding normalized byte `n` (pieces with no normalized
    /// bytes are never returned).
    fn piece_at(&self, n: usize) -> Option<&Piece> {
        let k = self.pieces.partition_point(|p| p.norm_end <= n);
        self.pieces.get(k).filter(|p| p.norm_start <= n)
    }

    /// The input range of normalized span `[a, b)`, widened to whole
    /// segments and with invisible characters at both ends left out. `None`
    /// for an empty or out-of-range span.
    pub fn to_input(&self, input: &str, a: usize, b: usize) -> Option<(usize, usize)> {
        if a >= b {
            return None;
        }
        let first = self.piece_at(a)?;
        let last = self.piece_at(b - 1)?;
        let mut start = if first.identity { first.in_start + (a - first.norm_start) } else { first.in_start };
        let mut end = if last.identity { last.in_start + (b - last.norm_start) } else { last.in_end };
        // Leave out invisibles at the ends (absorbed into segments).
        while let Some(c) = input[start..end].chars().next().filter(|&c| is_invisible(c)) {
            start += c.len_utf8();
        }
        while let Some(c) = input[start..end].chars().next_back().filter(|&c| is_invisible(c)) {
            end -= c.len_utf8();
        }
        (start < end).then_some((start, end))
    }

    /// The normalized range of the input's non-empty `[a, b)`, widened to the whole segments it
    /// touches.
    pub(crate) fn to_normalized(&self, a: usize, b: usize) -> (usize, usize) {
        let holding = |i: usize| &self.pieces[self.pieces.partition_point(|p| p.in_end <= i)];
        let (first, last) = (holding(a), holding(b - 1));
        let start = if first.identity { first.norm_start + (a - first.in_start) } else { first.norm_start };
        let end = if last.identity { last.norm_start + (b - last.in_start) } else { last.norm_end };
        (start, end)
    }

    /// The input range of a normalized span, `[a, b)`. A non-empty span maps
    /// as in [`OffsetMap::to_input`], and to the whole input if it cannot be
    /// mapped (fail closed); an empty one (no detector emits one) maps to the
    /// empty range at the start of the segment holding `a`.
    pub fn span_to_input(&self, input: &str, a: usize, b: usize) -> (usize, usize) {
        if let Some(range) = self.to_input(input, a, b) {
            return range;
        }
        if a < b {
            // Unreachable for a span of the detection text; fail closed: a
            // span that cannot be mapped covers the whole input.
            debug_assert!(false, "span {a}..{b} does not map to the input");
            return (0, input.len());
        }
        let p = match self.piece_at(a) {
            Some(piece) if piece.identity => piece.in_start + (a - piece.norm_start),
            Some(piece) => piece.in_start,
            None => input.len(),
        };
        (p, p)
    }
}

/// `[start, end)` widened over the invisible characters directly before
/// and after it. An enforced span takes them along: once the text they
/// join or select is replaced, they join nothing, and an emoji tag sequence
/// must not outlive its flag as invisible ASCII.
pub fn absorb_invisibles(input: &str, start: usize, end: usize) -> (usize, usize) {
    let mut start = start;
    let mut end = end;
    while let Some(c) = input[..start].chars().next_back().filter(|&c| is_invisible(c)) {
        start -= c.len_utf8();
    }
    while let Some(c) = input[end..].chars().next().filter(|&c| is_invisible(c)) {
        end += c.len_utf8();
    }
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn reference(input: &str) -> String {
        crate::normalize::reference_text(input)
    }

    #[test]
    fn ascii_is_one_identity_piece() {
        let m = map_input("plain ascii text");
        assert_eq!(m.text, "plain ascii text");
        assert_eq!(m.map.pieces.len(), 1);
        assert_eq!(m.map.to_input("plain ascii text", 6, 11), Some((6, 11)));
    }

    #[test]
    fn compatibility_characters_widen_to_their_segment() {
        let input = "x² ﬁle ＡＢ";
        let m = map_input(input);
        assert_eq!(m.text, "x2 file AB");
        // "2" → "²"; the "i" of "fi" → the whole ligature.
        assert_eq!(m.map.to_input(input, 1, 2).map(|(a, b)| &input[a..b]), Some("²"));
        assert_eq!(m.map.to_input(input, 4, 5).map(|(a, b)| &input[a..b]), Some("ﬁ"));
        assert_eq!(m.map.to_input(input, 8, 10).map(|(a, b)| &input[a..b]), Some("ＡＢ"));
    }

    #[test]
    fn input_ranges_map_to_the_normalized_text() {
        let input = "x² ﬁle\u{200B} ＡＢ c\u{301}";
        let m = map_input(input);
        assert_eq!(m.text, "x2 file AB \u{107}");
        for (of, normalized) in [("x", "x"), ("²", "2"), ("² ﬁ", "2 fi"), ("le", "le"), ("e\u{200B} ", "e "), ("Ａ", "A"), ("c", "\u{107}")] {
            let a = input.find(of).unwrap();
            let (s, e) = m.map.to_normalized(a, a + of.len());
            assert_eq!(&m.text[s..e], normalized, "{of:?}");
        }
    }

    #[test]
    fn a_mark_after_an_invisible_stays_with_its_base() {
        let input = "Mo\u{200B}\u{308}we";
        let m = map_input(input);
        assert_eq!(m.text, "Möwe");
        assert_eq!(m.map.to_input(input, 0, m.text.len()), Some((0, input.len())));
        // "ö" is one segment: o, ZWSP, U+0308.
        let o = m.text.find('ö').unwrap();
        assert_eq!(m.map.to_input(input, o, o + 'ö'.len_utf8()).map(|(a, b)| &input[a..b]), Some("o\u{200B}\u{308}"));
    }

    #[test]
    fn hangul_jamo_compose_within_a_segment() {
        let input = "\u{1100}\u{1161}\u{11A8}x";
        let m = map_input(input);
        assert_eq!(m.text, "각x");
        assert_eq!(m.map.to_input(input, 0, 3), Some((0, 9)));
    }

    #[test]
    fn invisibles_at_the_ends_are_left_out() {
        let input = "\u{200B}ab\u{200B}\u{200B}cd\u{2060}";
        let m = map_input(input);
        assert_eq!(m.text, "abcd");
        assert_eq!(m.map.to_input(input, 0, 2).map(|(a, b)| &input[a..b]), Some("ab"));
        assert_eq!(m.map.to_input(input, 2, 4).map(|(a, b)| &input[a..b]), Some("cd"));
    }

    #[test]
    fn segments_never_start_at_a_combining_mark() {
        // U+093F is a spacing mark (ccc 0, NFKC-stable) and U+0301 has no
        // precomposed form with `x`: both stay with their base.
        for (input, flagged, mapped) in [("कि", "क", "कि"), ("x\u{301}y", "x", "x\u{301}")] {
            let m = map_input(input);
            assert_eq!(m.text, input);
            let n = flagged.len();
            assert_eq!(m.map.to_input(input, 0, n).map(|(a, b)| &input[a..b]), Some(mapped));
        }
    }

    #[test]
    fn empty_spans_and_absorbed_invisibles() {
        let input = "ab\u{200D}ｃ\u{FE0F}\u{E0067} d";
        let m = map_input(input);
        assert_eq!(m.text, "abc d");
        assert_eq!(m.map.span_to_input(input, 2, 2), (5, 5));
        assert_eq!(m.map.span_to_input(input, 5, 5), (input.len(), input.len()));
        let (s, e) = m.map.span_to_input(input, 2, 3);
        assert_eq!(&input[s..e], "ｃ");
        assert_eq!(absorb_invisibles(input, s, e), (2, input.len() - 2));
    }

    #[test]
    fn boundaries_mark_invisibles_between_word_characters() {
        for (input, text, boundaries) in [
            ("ab\u{200B}cd", "abcd", vec![2]),
            ("a\u{200D}\u{2060}ｓｋ", "ask", vec![1]),
            ("x\u{AD}y\u{200B}z", "xyz", vec![1, 2]),
            // A mark after the invisible stays with its base: one word.
            ("Mo\u{200B}\u{308}we", "Möwe", vec![]),
            // Not between two word characters.
            ("a\u{200B} b", "a b", vec![]),
            ("a.\u{200B}b", "a.b", vec![]),
            ("\u{200B}ab\u{200B}", "ab", vec![]),
            ("plain", "plain", vec![]),
        ] {
            let m = map_input(input);
            assert_eq!((m.text.as_str(), m.boundaries), (text, boundaries), "{input:?}");
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, should_panic(expected = "does not map"))]
    fn an_unmappable_span_fails_closed() {
        let input = "abc d\u{301}";
        let m = map_input(input);
        // Out of range: never produced by a detector. Debug builds assert;
        // release covers the whole input.
        assert_eq!(m.map.span_to_input(input, 40, 50), (0, input.len()));
    }

    fn unicode_piece() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-zA-Z0-9 ]{1,6}",
            proptest::sample::select(vec![
                "\u{301}", "\u{308}", "\u{327}", "\u{20DD}", "\u{1100}", "\u{1161}", "\u{11A8}", "\u{AC00}", "가",
                "²", "⁻", "µ", "ﬁ", "Ａ", "ｱ", "ﾞ", "½", "㎏", "Ⅻ", "\u{200B}", "\u{200C}", "\u{200D}", "\u{2060}",
                "\u{FEFF}", "\u{AD}", "\u{FE0F}", "\u{E0041}", "\u{202E}", "\u{FFF9}", "\u{0F73}", "\u{0F75}",
                "\u{0CD5}", "\u{0B3E}", "क", "\u{94D}", "ष", "ö", "o", "e", "Å", "\u{212B}", "\u{1E9B}", "\u{323}",
                "👩", "🔬", "\u{3164}", "\u{FFA0}", "\u{115F}", "\u{0344}", "\u{0F81}", "ㄱ", "\u{3131}",
                "\u{93F}", "\u{1F3FD}", "\u{E0100}", "\u{FE0E}", "\u{309B}", "\u{3099}", "\u{2126}", "\u{0BC6}",
                "\u{0BBE}", "\u{0B47}", "\u{0B56}", "\u{1100}\u{1161}", "\u{FB2C}", "\u{05BC}", "\u{2000}", "\u{1E0A}",
            ])
            .prop_map(str::to_string),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        #[test]
        fn segmented_text_equals_whole_text_normalization(pieces in proptest::collection::vec(unicode_piece(), 0..24)) {
            let input: String = pieces.concat();
            let m = map_input(&input);
            prop_assert_eq!(&m.text, &reference(&input));
            // The pieces tile both texts.
            let (mut i, mut n) = (0usize, 0usize);
            for p in &m.map.pieces {
                prop_assert_eq!(p.in_start, i);
                prop_assert_eq!(p.norm_start, n);
                i = p.in_end;
                n = p.norm_end;
            }
            prop_assert_eq!(n, m.text.len());
            if !m.map.pieces.is_empty() {
                prop_assert_eq!(i, input.len());
            }
        }

        #[test]
        fn every_mapped_span_covers_its_normalized_text(pieces in proptest::collection::vec(unicode_piece(), 1..24), cut in any::<(u16, u16)>()) {
            let input: String = pieces.concat();
            let m = map_input(&input);
            let bounds: Vec<usize> = m.text.char_indices().map(|(i, _)| i).chain([m.text.len()]).collect();
            let (x, y) = (cut.0 as usize % bounds.len(), cut.1 as usize % bounds.len());
            let (a, b) = (bounds[x.min(y)], bounds[x.max(y)]);
            if let Some((s, e)) = m.map.to_input(&input, a, b) {
                prop_assert!(input.is_char_boundary(s) && input.is_char_boundary(e) && s < e && e <= input.len());
                // The flagged normalized text is inside the normalization of
                // the mapped input range.
                let covered = reference(&input[s..e]);
                prop_assert!(covered.contains(&m.text[a..b]), "{:?} not in {:?}", &m.text[a..b], covered);
            } else {
                prop_assert!(a == b);
            }
        }
    }
}
