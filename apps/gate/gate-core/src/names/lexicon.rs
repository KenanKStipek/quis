//! The personal-name lexicon: one `fst::Map` from folded key to value bits
//! ([`super::bits`]), compiled by `build.rs` from `data/names/*.tsv` and held as static bytes.
//! No start-up work beyond reading the FST header, and no heap.

use once_cell::sync::Lazy;
use unicode_normalization::UnicodeNormalization;

static FST_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/names.fst"));

/// sha256 of the compiled FST. A data or build change must change this line too, so it shows in
/// review, and the engine's source hash (the wasm stamp) moves with the data. The same value is
/// in `data/names/manifest.json` (`fst_sha256`); a test checks all three agree.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const FST_SHA256: &str = "81cdb7bcc27ab105de5d6031ccd241d3b3e1d111e70d359618c9e4d852113ea4";

static LEXICON: Lazy<fst::Map<&'static [u8]>> =
    Lazy::new(|| fst::Map::new(FST_BYTES).expect("build.rs writes a valid names FST"));

/// The value bits of a folded key, if it is a shipped name.
pub(crate) fn lookup(key: &str) -> Option<u64> {
    LEXICON.get(key)
}

static PHRASES_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/phrases.fst"));

/// sha256 of the compiled entity phrase set (second look; `data/names/phrases.tsv`), pinned like
/// [`FST_SHA256`] (`phrases_fst_sha256` in the manifest).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const PHRASES_FST_SHA256: &str = "5250209dacd66cca304919ee9afaa58394db07d4c7e58171a6b5e955b469e77d";

static PHRASES: Lazy<fst::Set<&'static [u8]>> =
    Lazy::new(|| fst::Set::new(PHRASES_BYTES).expect("build.rs writes a valid phrases FST"));

/// Is this folded, space-joined key a Wikidata entity phrase (second look)?
pub(crate) fn entity_phrase(key: &str) -> bool {
    PHRASES.contains(key)
}

/// The first word of every entity phrase, once each (the hand-list table marks them).
pub(crate) fn entity_phrase_starts() -> Vec<String> {
    use fst::Streamer;
    let mut out: Vec<String> = Vec::new();
    let mut stream = PHRASES.stream();
    while let Some(key) = stream.next() {
        let key = std::str::from_utf8(key).expect("UTF-8 keys");
        let first = key.split(' ').next().unwrap_or(key);
        if out.last().is_none_or(|w| w != first) {
            out.push(first.to_string());
        }
    }
    out
}

/// [`fold`] without an allocation when the token already is its own fold (lowercase ASCII,
/// most words).
pub(crate) fn fold_cow(token: &str) -> std::borrow::Cow<'_, str> {
    if token.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()) {
        std::borrow::Cow::Borrowed(token)
    } else {
        std::borrow::Cow::Owned(fold(token))
    }
}

/// Key folding, the same as `apps/gate/tools/names` (`fold.py`): NFD, combining
/// marks dropped, Unicode lowercase, `ß` → `ss`, `’` → `'`.
pub(crate) fn fold(token: &str) -> String {
    // Most words are ASCII: lowercase is the whole fold.
    if token.is_ascii() {
        return token.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(token.len());
    for c in token.nfd() {
        if unicode_normalization::char::is_combining_mark(c) {
            continue;
        }
        let c = if matches!(c, '’' | 'ʼ') { '\'' } else { c };
        for l in c.to_lowercase() {
            if l == 'ß' {
                out.push_str("ss");
            } else {
                out.push(l);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::bits::*;

    /// The build tool's cases (`apps/gate/tools/names/tests/test_fold.py`, FOLD_CASES).
    const FOLD_CASES: &[(&str, &str)] = &[
        ("José", "jose"),
        ("Jose", "jose"),
        ("Müller", "muller"),
        ("MÜLLER", "muller"),
        ("Strauß", "strauss"),
        ("O’Brien", "o'brien"),
        ("O'Brien", "o'brien"),
        ("Ñúñez", "nunez"),
        ("Zoë", "zoe"),
        ("Łukasz", "łukasz"),
        ("İlker", "ilker"),
    ];

    #[test]
    fn folding_matches_the_build_tool() {
        for (text, key) in FOLD_CASES {
            assert_eq!(fold(text), *key, "{text}");
        }
    }

    #[test]
    fn the_fst_is_the_pinned_one() {
        use sha2::Digest;
        let actual = format!("{:x}", sha2::Sha256::digest(FST_BYTES));
        assert_eq!(actual, FST_SHA256, "names FST changed: update FST_SHA256 and manifest.json (fst_sha256)");
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../../data/names/manifest.json")).expect("manifest.json");
        assert_eq!(manifest["fst_sha256"], FST_SHA256, "manifest.json fst_sha256");
        assert_eq!(manifest["fst_bytes"], FST_BYTES.len(), "manifest.json fst_bytes");
        let actual = format!("{:x}", sha2::Sha256::digest(PHRASES_BYTES));
        assert_eq!(actual, PHRASES_FST_SHA256, "phrases FST changed: update PHRASES_FST_SHA256 and manifest.json");
        assert_eq!(manifest["phrases_fst_sha256"], PHRASES_FST_SHA256, "manifest.json phrases_fst_sha256");
        assert_eq!(manifest["phrases_fst_bytes"], PHRASES_BYTES.len(), "manifest.json phrases_fst_bytes");
    }

    #[test]
    fn lookups_decode_lists_bands_and_flags() {
        let jennifer = lookup("jennifer").expect("jennifer");
        assert_ne!(jennifer & GIVEN, 0);
        assert_eq!((jennifer >> GIVEN_BAND_SHIFT) & 3, 1);
        let smith = lookup("smith").expect("smith");
        assert_ne!(smith & SURNAME, 0);
        assert_eq!((smith >> SURNAME_BAND_SHIFT) & 3, 1);
        // Folded keys only: accents and case never reach the FST.
        assert!(lookup("Jennifer").is_none());
        assert!(lookup("garcia").is_some() && lookup("garcía").is_none());
        // Not a name.
        assert!(lookup("refactor").is_none());
    }

    #[test]
    fn small_countries_first_level_divisions_are_no_places() {
        // Isle of Man parishes, Cabo Verde and Turkmenistan divisions (cue round).
        for key in ["michael", "patrick", "paul", "mary", "andreas"] {
            assert_eq!(lookup(key).expect(key) & PLACE, 0, "{key}");
        }
        // Regions of large countries, countries, big cities and reviewed places stay.
        for key in ["virginia", "brittany", "georgia", "paris", "geneva"] {
            assert_ne!(lookup(key).expect(key) & PLACE, 0, "{key}");
        }
    }

    #[test]
    fn sentence_start_flags_mark_everyday_words_that_w_leaves_out() {
        let frank = lookup("frank").expect("frank");
        assert_eq!(frank & (W_EN | S_EN), S_EN, "frank: S_en, not W_en");
        let marguerite = lookup("marguerite").expect("marguerite");
        assert_eq!(marguerite & (W_FR | S_FR | S_EN), S_FR, "marguerite: S_fr only");
        // W_l implies the sentence-start sense: no S_l on top.
        assert_eq!(lookup("mark").expect("mark") & S_EN, 0);
        // Reviewed: a rare word sense is cleared (ambiguity_overrides.tsv).
        assert_eq!(lookup("donna").expect("donna") & S_EN, 0);
        assert_eq!(lookup("jennifer").expect("jennifer") & (S_EN | S_DE | S_ES | S_FR), 0);
    }
}
