// The personal-name lexicon's value bits, shared by build.rs (which `include!`s
// this file) and the detector: one u64 per folded key in the `fst::Map`.

/// In the given-name list (given.tsv).
pub const GIVEN: u64 = 1 << 0;
/// In the surname list (surnames.tsv).
pub const SURNAME: u64 = 1 << 1;
/// Given-name frequency band (1 or 2; 0 = not a given name), two bits.
pub const GIVEN_BAND_SHIFT: u32 = 2;
/// Surname frequency band (1 or 2; 0 = not a surname), two bits.
pub const SURNAME_BAND_SHIFT: u32 = 4;
/// Also a common word in English, German, Spanish, French (Ngram lowercase share; German
/// nouns from Wikidata Lexemes).
pub const W_EN: u64 = 1 << 6;
pub const W_DE: u64 = 1 << 7;
pub const W_ES: u64 = 1 << 8;
pub const W_FR: u64 = 1 << 9;
/// Also a place (GeoNames), an organisation or brand, a tool or technology, or another
/// non-person sense (calendar words, demonyms, deities): ambiguous in every language.
pub const PLACE: u64 = 1 << 10;
pub const ORG: u64 = 1 << 11;
pub const TECH: u64 = 1 << 12;
pub const OTHER: u64 = 1 << 13;
/// A common English word (W_en and frequent): ambiguous in text of any language, which quotes
/// English freely ("Royal Air Force", "Wine").
pub const W_EN_COMMON: u64 = 1 << 14;
/// An everyday word of English, German, Spanish, French that W_l does not flag (Wikidata
/// Lexemes, Ngram lowercase share ≥ 1%): ambiguous only where its capital is positional, at a
/// sentence start ("Frank feedback…", "Marguerite est une fleur…").
pub const S_EN: u64 = 1 << 15;
pub const S_DE: u64 = 1 << 16;
pub const S_ES: u64 = 1 << 17;
pub const S_FR: u64 = 1 << 18;

/// Flag names as written in flags.tsv and ambiguity_overrides.tsv (read by build.rs).
#[allow(dead_code)]
pub const FLAG_NAMES: [(&str, u64); 13] = [
    ("W_en", W_EN),
    ("W_de", W_DE),
    ("W_es", W_ES),
    ("W_fr", W_FR),
    ("PLACE", PLACE),
    ("ORG", ORG),
    ("TECH", TECH),
    ("OTHER", OTHER),
    ("W_en_common", W_EN_COMMON),
    ("S_en", S_EN),
    ("S_de", S_DE),
    ("S_es", S_ES),
    ("S_fr", S_FR),
];
