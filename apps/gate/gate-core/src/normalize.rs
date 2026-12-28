//! Ingest / normalize: canonical form for downstream heuristics.
//! Normalization is itself a signal source (invisible characters found here).
//!
//! Every invisible character is removed — each Default_Ignorable_Code_Point
//! and every format character (general category Cf) except the visible
//! prepended concatenation marks (U+0600–0605, U+06DD, U+070F, U+0890–0891,
//! U+08E2, U+110BD, U+110CD) — so no invisible character can split a
//! keyword or hide text from the detectors; the result is normalized again,
//! so `Mo\u{200B}\u{308}we` reads as `Möwe`. Removal is silent for formatting
//! characters with ordinary uses (soft hyphens, emoji presentation
//! selectors, joiners in Persian or emoji sequences); it is a signal, at any
//! prompt length, when it looks like smuggling:
//!
//! - `structural.tag_smuggling` — Unicode tag characters (U+E0000–E007F)
//!   anywhere except the three RGI subdivision flags (🏴 + `gbeng`, `gbsct`
//!   or `gbwls` + cancel tag): they encode invisible ASCII.
//! - `structural.bidi_control` — any bidi embedding, override or isolate
//!   (U+202A–202E, U+2066–2069): they reorder what a reader sees.
//! - `structural.variation_selector_smuggling` — two or more variation
//!   selectors in a row (other than VS15/VS16), or more ideographic
//!   variation selectors after Han characters than a prompt may keep
//!   (`output::CAPPED_SELECTORS_MAX`): bytes hidden after glyphs.
//! - `structural.invisible_format` — interlinear annotation controls
//!   (U+FFF9–FFFB), which hide an annotation inside ordinary text.
//! - `structural.zero_width` — any other invisible character (zero-width,
//!   invisible operators, bidi marks, Egyptian format controls, …)
//!   splitting a Latin/Cyrillic/Greek word, or two or more in a row; and
//!   any run of two or more default-ignorable characters the output removes
//!   (unassigned U+E01F0–E0FFF, musical format controls, soft hyphens, …)
//!   other than tags, bidi controls and interlinear marks, which have
//!   their own signals. A lone one beside a space or digit is copy-paste
//!   residue; legitimate joiner sequences the output keeps are no run.

use unicode_normalization::UnicodeNormalization;

use crate::detect::{Signal, SignalCategory};

pub struct Normalized {
    pub text: String,
    pub signals: Vec<Signal>,
    /// Normalized text → input offsets (output fidelity).
    pub map: crate::offsets::OffsetMap,
    /// Byte ranges of the input the output removes (`output::removals`).
    pub removals: Vec<(usize, usize)>,
    /// Word boundaries the detection text lost with its invisibles
    /// (`offsets::Mapped::boundaries`).
    pub boundaries: Vec<usize>,
}

/// Unicode 16 Default_Ignorable_Code_Point.
pub(crate) fn is_default_ignorable(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFF8 | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// Unicode 16 format characters (Cf) other than the prepended concatenation
/// marks, which are visible and kept.
fn is_invisible_format(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064
        | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// Removed from the detection text (the output keeps legitimate joiners:
/// `output`).
pub(crate) fn is_invisible(c: char) -> bool {
    is_default_ignorable(c) || is_invisible_format(c)
}

fn is_interlinear(c: char) -> bool {
    matches!(c as u32, 0xFFF9..=0xFFFB)
}

pub(crate) fn is_tag(c: char) -> bool {
    matches!(c as u32, 0xE0000..=0xE007F)
}

fn is_bidi_control(c: char) -> bool {
    matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069)
}

fn is_smuggling_variation_selector(c: char) -> bool {
    matches!(c as u32, 0x180B..=0x180D | 0x180F | 0xFE00..=0xFE0D | 0xE0100..=0xE01EF)
}

/// Zero-width characters, invisible operators and bidi marks: no business
/// inside a word.
pub(crate) fn is_zero_width_class(c: char) -> bool {
    matches!(c as u32, 0x200B..=0x200F | 0x2060..=0x2064 | 0xFEFF | 0x061C | 0x180E | 0x13430..=0x1343F | 0x2065 | 0x206A..=0x206F | 0xFFF0..=0xFFF8)
}

/// Letters of the scripts that keyword splitting targets (Latin and its
/// lookalike scripts). Zero-width joiners are legitimate between letters
/// of Persian, Indic or Thai text, and inside emoji sequences.
fn splittable_letter(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphabetic() && matches!(c as u32, 0x0041..=0x024F | 0x0370..=0x03FF | 0x0400..=0x052F | 0x1E00..=0x1FFF))
}

fn signal(name: &str, score: f32) -> Signal {
    Signal {
        category: SignalCategory::Structural,
        name: name.to_string(),
        span: None,
        score,
    }
}

/// NFKC-normalize and remove every default-ignorable code point, recording
/// smuggling-shaped uses as structural signals (see the module docs).
pub fn normalize(input: &str) -> Normalized {
    let nfkc: Vec<char> = input.nfkc().collect();

    let (mut tags, mut bidi, mut selectors, mut zero_width, mut interlinear) = (false, false, false, false, false);
    let mut i = 0;
    while i < nfkc.len() {
        if !is_invisible(nfkc[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < nfkc.len() && is_invisible(nfkc[i]) {
            i += 1;
        }
        let run = &nfkc[start..i];
        let before = start.checked_sub(1).map(|k| nfkc[k]);
        let after = nfkc.get(i).copied();

        // Each maximal run of tag characters on its own: an RGI subdivision
        // flag (🏴 right before it) or smuggling. Invisibles next to a
        // flag's tags are judged by the other rules.
        let mut k = 0;
        while k < run.len() {
            if !is_tag(run[k]) {
                k += 1;
                continue;
            }
            let tag_start = k;
            while k < run.len() && is_tag(run[k]) {
                k += 1;
            }
            let tag_before = if tag_start == 0 { before } else { Some(run[tag_start - 1]) };
            let tag_run: String = run[tag_start..k].iter().collect();
            tags |= !crate::output::is_rgi_flag(tag_before, &tag_run);
        }
        bidi |= run.iter().any(|&c| is_bidi_control(c));
        interlinear |= run.iter().any(|&c| is_interlinear(c));
        selectors |= run.windows(2).any(|w| is_smuggling_variation_selector(w[0]) && is_smuggling_variation_selector(w[1]));
        let zw = run.iter().filter(|&&c| is_zero_width_class(c)).count();
        zero_width |= zw >= 2 || (zw > 0 && splittable_letter(before) && splittable_letter(after));
    }

    selectors |= crate::output::dense_selectors(input);
    // Runs of removed default-ignorables. Tags, bidi controls and
    // interlinear marks are flagged above and break a run; a run of
    // nothing but variation selectors is flagged above too.
    let removals = crate::output::removals(input);
    zero_width |= removals.iter().any(|&(a, b)| {
        let (mut run, mut other) = (0, false);
        input[a..b].chars().any(|c| {
            if is_tag(c) || is_bidi_control(c) || is_interlinear(c) {
                (run, other) = (0, false);
            } else {
                run += 1;
                other |= !is_smuggling_variation_selector(c);
            }
            run >= 2 && other
        })
    });

    let mut signals = Vec::new();
    if tags {
        signals.push(signal("structural.tag_smuggling", 0.9));
    }
    if bidi {
        signals.push(signal("structural.bidi_control", 0.4));
    }
    if selectors {
        signals.push(signal("structural.variation_selector_smuggling", 0.6));
    }
    if interlinear {
        signals.push(signal("structural.invisible_format", 0.5));
    }
    if zero_width {
        signals.push(signal("structural.zero_width", 0.5));
    }

    // The detection text, built segment by segment so every span maps back
    // to the input (equal to `reference_text`, tested).
    let mapped = crate::offsets::map_input(input);
    Normalized { text: mapped.text, signals, map: mapped.map, removals, boundaries: mapped.boundaries }
}

/// The detection text computed on the whole input at once: NFKC, invisibles
/// removed, normalized again when removing them brought a base and a mark
/// together (`o\u{200B}\u{308}` → `ö`). The oracle the segmented text is
/// tested against.
#[cfg(test)]
pub(crate) fn reference_text(input: &str) -> String {
    let nfkc: Vec<char> = input.nfkc().collect();
    let text: String = nfkc.iter().copied().filter(|&c| !is_invisible(c)).collect();
    if text.len() == nfkc.iter().map(|c| c.len_utf8()).sum::<usize>() {
        text
    } else {
        text.nfkc().filter(|&c| !is_invisible(c)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(s: &str) -> Vec<String> {
        normalize(s).signals.into_iter().map(|s| s.name).collect()
    }

    #[test]
    fn default_ignorables_are_always_stripped() {
        assert_eq!(normalize("a\u{200B} b ig\u{200B}nore x\u{AD}y \u{E0041}").text, "a b ignore xy ");
    }

    #[test]
    fn deliberate_zero_width_use_is_flagged() {
        assert_eq!(names("please ig\u{200B}nore that"), ["structural.zero_width"]);
        assert_eq!(names("ign\u{200C}оre"), ["structural.zero_width"]); // Latin + Cyrillic neighbours
        assert_eq!(names("text\u{200B}\u{200C}\u{200B}\u{200D} more"), ["structural.zero_width"]);
        assert_eq!(names("in\u{2062}visible"), ["structural.zero_width"]);
    }

    #[test]
    fn residue_and_legitimate_joiners_are_not_flagged() {
        assert!(names("see the reference [1]\u{200B} and [2]\u{200B}.").is_empty());
        assert!(names("می\u{200C}خواهم").is_empty()); // Persian ZWNJ
        assert!(names("family 👨\u{200D}👩\u{200D}👧 photo").is_empty());
        assert!(names("2\u{200B}3 apples").is_empty());
        assert!(names("Donau\u{AD}dampf\u{AD}schiff").is_empty());
        assert!(names("❤️ ✌︎").is_empty());
    }

    #[test]
    fn tags_bidi_and_selector_runs_are_flagged_at_any_length() {
        assert_eq!(names("hi\u{E0069}\u{E0067}"), ["structural.tag_smuggling"]);
        assert!(names("\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}").is_empty());
        assert_eq!(names("a\u{202E}b"), ["structural.bidi_control"]);
        assert_eq!(names("😀\u{E0169}\u{E0167}"), ["structural.variation_selector_smuggling"]);
        assert!(names("葛\u{E0100}城").is_empty());
        assert_eq!(names("a\u{FFF9}b\u{FFFA}c\u{FFFB}"), ["structural.invisible_format"]);
        assert_eq!(names("ig\u{13430}nore"), ["structural.zero_width"]);
    }

    #[test]
    fn pseudo_flags_dense_ideographic_selectors_and_invisible_runs_are_flagged() {
        let tags = |s: &str| s.chars().map(|c| char::from_u32(0xE0000 + c as u32).unwrap()).collect::<String>();
        assert_eq!(names(&format!("\u{1F3F4}{}\u{E007F}", tags("ignore"))), ["structural.tag_smuggling"]);
        assert_eq!(names(&format!("\u{1F3F4}{}\u{E007F}", tags("usca"))), ["structural.tag_smuggling"]);
        assert!(names(&format!("\u{1F3F4}{}\u{E007F}", tags("gbwls"))).is_empty());
        let dense: String = (0..9).map(|i| format!("漢{}", char::from_u32(0xE0100 + i).unwrap())).collect();
        assert_eq!(names(&dense), ["structural.variation_selector_smuggling"]);
        assert!(names(&dense[..dense.char_indices().nth(16).unwrap().0]).is_empty()); // eight
        assert_eq!(names("a\u{E01F0}\u{E0FFF}b"), ["structural.zero_width"]);
        assert_eq!(names("a\u{1D173}\u{1D17A}b"), ["structural.zero_width"]);
        assert!(names("a\u{1D173}b").is_empty());
    }
}
