//! Invisible characters in the cleaned prompt (output fidelity).
//!
//! Detection removes every invisible character (`normalize`). The output
//! keeps the prompt as sent, so it removes only what can smuggle or split:
//! every default-ignorable or format (Cf) character the detectors strip,
//! except legitimate joiners —
//!
//! - ZWJ inside an emoji ZWJ sequence (pictograph, optional VS16, ZWJ,
//!   pictograph);
//! - ZWJ/ZWNJ between letters (or marks) of scripts that use them: Arabic
//!   and its relatives, the Indic scripts, Tibetan, Myanmar, Khmer,
//!   Mongolian … — never next to an ASCII or Latin letter, where it is a
//!   keyword splitter;
//! - a variation selector only in a sequence Unicode defines, right after
//!   its base: FE0F after an emoji variation base — after a keycap base
//!   (`0-9`, `#`, `*`) only inside a keycap (U+20E3 next; FE0E there is
//!   the default and dropped); FE0E after an emoji base, FE00–FE0D and the
//!   Mongolian free variation selectors per StandardizedVariants, and an
//!   ideographic variation selector (U+E0100–E01EF) after a Han character
//!   — these last while a prompt has at most [`CAPPED_SELECTORS_MAX`] of
//!   them. A selector can carry up to a byte per character; outside these
//!   sequences it carries nothing else;
//! - Unicode tag characters only as one of the three RGI subdivision flags
//!   (🏴 + `gbeng`/`gbsct`/`gbwls` + cancel tag): any other tag run encodes
//!   invisible ASCII.
//!
//! A run of two or more zero-width characters is removed whole. The visible
//! prepended concatenation marks are not invisible and are kept. Removed:
//! tags elsewhere, bidi embeddings/overrides/isolates and marks, interlinear
//! annotation marks, soft hyphens, CGJ, word joiners, Hangul fillers,
//! invisible operators and every other default-ignorable character.

use unicode_script::{Script, UnicodeScript};

use crate::normalize::{is_invisible, is_tag, is_zero_width_class};
use crate::variation_tables::{EMOJI_VARIATION_BASES, STANDARDIZED_VARIANTS};

/// Variation selectors other than emoji presentation a prompt may keep:
/// ideographic variants after Han, standardized variants, Mongolian free
/// variation selectors and text presentation (FE0E) after emoji bases.
/// Real use marks a variant glyph in a name or a symbol — a few per
/// document (葛 or 辻 with U+E0100, ✌ with FE0E) — while a selector after
/// every character is a channel of up to a byte each (256 ideographic
/// selectors); eight are too few for a hidden instruction. Above this,
/// every such selector is removed and the prompt is flagged
/// (`structural.variation_selector_smuggling`). Emoji presentation (FE0F
/// after a pictograph, or inside a keycap) is not counted: everyday emoji
/// use it, and it carries at most one bit per visible emoji.
pub(crate) const CAPPED_SELECTORS_MAX: usize = 8;

/// What a variation selector is in the output.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SelectorUse {
    /// Not in a defined sequence: removed.
    Drop,
    /// Emoji presentation: kept.
    Free,
    /// Kept while the prompt has at most [`CAPPED_SELECTORS_MAX`].
    Capped,
}

fn is_keycap_base(c: char) -> bool {
    matches!(c, '0'..='9' | '#' | '*')
}

/// The use of variation selector `selector` after `base` and before `next`
/// (see the module docs).
pub(crate) fn selector_use(selector: char, base: Option<char>, next: Option<char>) -> SelectorUse {
    let Some(base) = base.filter(|&b| !(is_invisible(b) || b.is_whitespace() || b.is_control())) else {
        return SelectorUse::Drop;
    };
    let defined = match selector as u32 {
        0xFE0E | 0xFE0F if is_keycap_base(base) => {
            return if selector == '\u{FE0F}' && next == Some('\u{20E3}') { SelectorUse::Free } else { SelectorUse::Drop };
        }
        0xFE0F if EMOJI_VARIATION_BASES.binary_search(&(base as u32)).is_ok() => return SelectorUse::Free,
        0xFE0E | 0xFE0F => EMOJI_VARIATION_BASES.binary_search(&(base as u32)).is_ok(),
        0xE0100..=0xE01EF => base.script() == Script::Han,
        _ => STANDARDIZED_VARIANTS.binary_search(&(base as u32, selector as u32)).is_ok(),
    };
    if defined {
        SelectorUse::Capped
    } else {
        SelectorUse::Drop
    }
}

/// The tag runs of the RGI subdivision flags after 🏴: England, Scotland,
/// Wales, each ending in the cancel tag.
const RGI_FLAG_TAGS: [&str; 3] = [
    "\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
];

pub(crate) const BLACK_FLAG: char = '\u{1F3F4}';

/// Is `tags` (a maximal run of tag characters after `before`) an RGI
/// subdivision flag?
pub(crate) fn is_rgi_flag(before: Option<char>, tags: &str) -> bool {
    before == Some(BLACK_FLAG) && RGI_FLAG_TAGS.contains(&tags)
}

fn is_variation_selector(c: char) -> bool {
    matches!(c as u32, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF | 0x180B..=0x180D | 0x180F)
}

/// Does the prompt carry more capped selectors than
/// [`CAPPED_SELECTORS_MAX`]?
pub(crate) fn dense_selectors(input: &str) -> bool {
    if input.is_ascii() {
        return false;
    }
    let mut count = 0;
    let mut prev = None;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if is_variation_selector(c) && selector_use(c, prev, chars.peek().copied()) == SelectorUse::Capped {
            count += 1;
            if count > CAPPED_SELECTORS_MAX {
                return true;
            }
        }
        prev = Some(c);
    }
    false
}

fn is_pictographic(c: char) -> bool {
    matches!(c as u32,
        0x00A9 | 0x00AE | 0x203C | 0x2049 | 0x2122 | 0x2139 | 0x2194..=0x21AA | 0x231A..=0x23FF | 0x24C2
        | 0x25AA..=0x27BF | 0x2934..=0x2935 | 0x2B05..=0x2B55 | 0x3030 | 0x303D | 0x3297 | 0x3299
        | 0x1F000..=0x1FAFF)
}

fn joiner_script(s: Script) -> bool {
    matches!(
        s,
        Script::Arabic
            | Script::Syriac
            | Script::Thaana
            | Script::Nko
            | Script::Mandaic
            | Script::Mongolian
            | Script::Devanagari
            | Script::Bengali
            | Script::Gurmukhi
            | Script::Gujarati
            | Script::Oriya
            | Script::Tamil
            | Script::Telugu
            | Script::Kannada
            | Script::Malayalam
            | Script::Sinhala
            | Script::Tibetan
            | Script::Myanmar
            | Script::Khmer
            | Script::Tai_Tham
            | Script::Balinese
            | Script::Javanese
            | Script::Kaithi
            | Script::Brahmi
            | Script::Sharada
            | Script::Tirhuta
            | Script::Grantha
            | Script::Newa
            | Script::Chakma
            | Script::Hanifi_Rohingya
    )
}

fn is_mark(c: char) -> bool {
    unicode_normalization::char::is_combining_mark(c)
}

/// Is the character before a joiner (walking back over inherited marks to
/// their base) a letter or mark of a script that uses ZWJ/ZWNJ? `before`
/// iterates backwards from the character right before the joiner.
fn joiner_letter_before(mut before: impl Iterator<Item = char>) -> bool {
    match before.next() {
        Some(c) if !is_invisible(c) => {
            let mut c = c;
            loop {
                let script = c.script();
                if matches!(script, Script::Inherited | Script::Common) && is_mark(c) {
                    match before.next() {
                        Some(p) => c = p,
                        None => return false,
                    }
                    continue;
                }
                return (c.is_alphabetic() || is_mark(c)) && joiner_script(script);
            }
        }
        _ => false,
    }
}

fn joiner_letter_after(c: char) -> bool {
    (c.is_alphabetic() || is_mark(c)) && joiner_script(c.script())
}

/// Byte ranges of `input` to remove from the cleaned prompt, sorted and
/// disjoint. One pass; neighbours are read in place.
pub fn removals(input: &str) -> Vec<(usize, usize)> {
    if input.is_ascii() || !input.chars().any(is_invisible) {
        return Vec::new();
    }
    let dense = dense_selectors(input);
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut remove = |a: usize, b: usize| match out.last_mut() {
        Some(last) if last.1 == a => last.1 = b,
        _ => out.push((a, b)),
    };
    // The end of the run of characters matching `class` that starts at `i`.
    let run_end = |i: usize, class: fn(char) -> bool| {
        input[i..].char_indices().find(|&(_, c)| !class(c)).map_or(input.len(), |(k, _)| i + k)
    };
    let mut i = 0;
    while let Some(c) = input[i..].chars().next() {
        let next_i = i + c.len_utf8();
        if !is_invisible(c) {
            i = next_i;
            continue;
        }
        // Runs of two or more zero-width characters go whole.
        if is_zero_width_class(c) {
            let end = run_end(i, is_zero_width_class);
            if input[next_i..end].chars().next().is_some() {
                remove(i, end);
                i = end;
                continue;
            }
        }
        // Tag characters: kept only as a whole RGI subdivision flag.
        if is_tag(c) {
            let end = run_end(i, is_tag);
            if !is_rgi_flag(input[..i].chars().next_back(), &input[i..end]) {
                remove(i, end);
            }
            i = end;
            continue;
        }
        let mut before = input[..i].chars().rev();
        let prev = before.clone().next();
        let next = input[next_i..].chars().next();
        let keep = if is_variation_selector(c) {
            match selector_use(c, prev, next) {
                SelectorUse::Free => true,
                SelectorUse::Capped => !dense,
                SelectorUse::Drop => false,
            }
        } else if c == '\u{200D}' || c == '\u{200C}' {
            let emoji = c == '\u{200D}' && {
                // Pictograph, optionally followed by one VS16, then ZWJ.
                let base = match prev {
                    Some('\u{FE0F}') => before.clone().nth(1),
                    other => other,
                };
                base.is_some_and(is_pictographic) && next.is_some_and(is_pictographic)
            };
            emoji || (joiner_letter_before(&mut before) && next.is_some_and(joiner_letter_after))
        } else {
            false
        };
        if !keep {
            remove(i, next_i);
        }
        i = next_i;
    }
    out
}

/// `input` without the removed characters (an allow, or text outside every
/// enforced span).
#[cfg(test)]
pub fn clean(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut at = 0;
    for (a, b) in removals(input) {
        out.push_str(&input[at..a]);
        at = b;
    }
    out.push_str(&input[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joiners_are_kept_where_they_join() {
        for keep in [
            "👩\u{200D}🔬",
            "❤\u{FE0F}\u{200D}🔥",
            "👍🏽",
            "می\u{200C}خواهم",
            "क्\u{200D}ष",
            "क्\u{200C}ष",
            "❤\u{FE0F}",
            "葛\u{E0100}",
            "1\u{FE0F}\u{20E3}",
            "\u{1820}\u{180B}",
            "\u{A9}\u{FE0E}",
            "🏴\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
            "\u{2229}\u{FE00}",
            "\u{349E}\u{FE00}",
            "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
            "رقم \u{600}١٢٣",
        ] {
            assert_eq!(clean(keep), keep);
        }
    }

    #[test]
    fn smuggling_invisibles_are_removed() {
        for (input, cleaned) in [
            ("ig\u{200D}nore", "ignore"),
            ("ig\u{200C}nore", "ignore"),
            ("a\u{200B}b", "ab"),
            ("क्\u{200D}\u{200D}ष", "क्ष"),
            ("👩\u{200B}\u{200D}🔬", "👩🔬"),
            ("x\u{FE0F}\u{FE0F}", "x"),
            ("✌\u{FE0E}\u{FE0F}", "✌\u{FE0E}"),
            ("ig\u{FE0F}nore", "ignore"),
            ("a\u{E0101}b", "ab"),
            ("\u{1F600}\u{E0101}", "\u{1F600}"),
            ("a\u{180B}", "a"),
            ("\u{FE0F}x", "x"),
            (" \u{FE0F}", " "),
            ("a\u{E0069}\u{E0067}b", "ab"),
            ("🏴\u{E0067}\u{E0062}", "🏴"),
            ("\u{202E}abc\u{202C}", "abc"),
            ("\u{2066}x\u{2069}", "x"),
            ("a\u{FFF9}b\u{FFFA}c\u{FFFB}", "abc"),
            ("so\u{AD}ft", "soft"),
            ("a\u{34F}b\u{2060}c\u{FEFF}d\u{3164}e", "abcde"),
            ("א\u{200F}ב", "אב"),
            ("i\u{200D}ب", "iب"),
            ("🏴\u{E0069}\u{E0067}\u{E006E}\u{E006F}\u{E0072}\u{E0065}\u{E007F}", "🏴"),
            ("🏴\u{E0075}\u{E0073}\u{E0063}\u{E0061}\u{E007F}", "🏴"),
            ("\u{2800}\u{FE00}\u{2800}\u{FE0F}", "\u{2800}\u{2800}"),
            ("é\u{FE0F}", "é"),
            ("\u{2229}\u{FE01}", "\u{2229}"),
            ("a\u{E01F0}b", "ab"),
        ] {
            assert_eq!(clean(input), cleaned, "{input:?}");
        }
    }
}
