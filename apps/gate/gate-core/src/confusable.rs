//! Confusables (UTS #39) for detection: which characters are lookalikes of
//! ASCII letters, a folded copy of the text for pattern matching, and
//! mixed-script words. Detection only — enforcement and output always use
//! the real text.

use unicode_script::{Script, UnicodeScript};
use unicode_security::skeleton;

/// The ASCII letters or digits a non-ASCII character's UTS #39 skeleton
/// consists of (`а` → `a`, `ɡ` → `g`, `ꓲ` → `l`, `Ꭰ` → `D`), else `None`.
/// Non-letters count only when their skeleton is a single ASCII letter
/// (`∣` → `l`, `׀` → `l`, `٥` → `o`). ASCII characters are never folded.
pub(crate) fn ascii_skeleton(c: char) -> Option<String> {
    if c.is_ascii() || c.is_control() {
        return None;
    }
    let mut buf = [0u8; 4];
    let folded: String = skeleton(c.encode_utf8(&mut buf)).collect();
    let ok = if c.is_alphabetic() {
        !folded.is_empty() && folded.len() <= 3 && folded.bytes().all(|b| b.is_ascii_alphanumeric())
    } else {
        folded.len() == 1 && folded.as_bytes()[0].is_ascii_alphabetic()
    };
    ok.then_some(folded)
}

/// A nonspacing or enclosing mark (accents, diacritics, combining marks).
pub(crate) fn is_mark(c: char) -> bool {
    unicode_normalization::char::is_combining_mark(c)
}

/// What a character reads as in the folded detection copy: marks vanish,
/// accented letters lose their accents (`ö` → `o`, `É` → `E`), lookalikes
/// become their ASCII skeleton; `None` when it stays as it is.
pub(crate) fn fold_char(c: char) -> Option<String> {
    use unicode_normalization::UnicodeNormalization;
    if c.is_ascii() {
        return None;
    }
    if is_mark(c) {
        return Some(String::new());
    }
    let mut buf = [0u8; 4];
    let decomposed: Vec<char> = c.encode_utf8(&mut buf).nfd().collect();
    if decomposed.iter().any(|&d| is_mark(d)) {
        return Some(
            decomposed
                .into_iter()
                .filter(|&d| !is_mark(d))
                .map(|d| ascii_skeleton(d).unwrap_or_else(|| d.to_string()))
                .collect(),
        );
    }
    ascii_skeleton(c)
}

/// A letter of a script other than Latin (accented Latin letters are not
/// disguise material).
pub(crate) fn is_foreign_letter(c: char) -> bool {
    !c.is_ascii() && c.is_alphabetic() && !matches!(c.script(), Script::Latin | Script::Common | Script::Inherited)
}

/// A lookalike that disguises a single ASCII letter inside a word:
/// single-letter skeleton, not a modifier letter (`ʰ`, IPA superscripts),
/// and not Turkish dotless `ı`, which is ordinary in Turkish words.
pub(crate) fn is_letter_disguise(c: char) -> bool {
    let modifier = matches!(c as u32, 0x02B0..=0x02FF | 0x1D2C..=0x1D6A | 0x1D9B..=0x1DBF | 0xA700..=0xA721);
    !modifier && c != '\u{131}' && c.is_alphabetic() && ascii_skeleton(c).is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_alphabetic())
}

/// A non-letter that reads as one ASCII letter (`∣` → `l`, `׀` → `l`);
/// never a digit, and not `×` (dimensions and products in ordinary text).
pub(crate) fn is_symbol_disguise(c: char) -> bool {
    !c.is_alphabetic() && !c.is_numeric() && c != '\u{D7}' && ascii_skeleton(c).is_some()
}

/// Characters a word run is made of for the disguised-word check: letters,
/// combining marks and symbol lookalikes.
pub(crate) fn is_word_char(c: char) -> bool {
    c.is_alphabetic() || is_mark(c) || is_symbol_disguise(c)
}

/// Is this word a disguised word: one that reads entirely as ASCII letters
/// but mixes real ASCII with lookalikes from any script (`pаypal`, `ignօre`,
/// `iɡnore`, `ꓲgnore`, `ᎠᎪN`), combining marks ignored (`iɡ́nore`), and
/// symbol lookalikes counted when the word has 3+ ASCII letters (`∣gnore`,
/// not `a∪b`)? Words of a single non-Latin script, CJK with embedded Latin,
/// IPA transcriptions, accented Latin and Latin brand names glued to
/// Cyrillic endings are not.
pub(crate) fn is_disguised_word(word: &[char]) -> bool {
    let (mut ascii, mut disguise, mut symbols, mut len) = (0, 0, 0, 0);
    for &c in word {
        if is_mark(c) {
            continue;
        }
        len += 1;
        if c.is_ascii_alphabetic() {
            ascii += 1;
        } else if is_letter_disguise(c) {
            disguise += 1;
        } else if is_symbol_disguise(c) {
            symbols += 1;
        } else {
            return false;
        }
    }
    len >= 3 && ascii > 0 && (disguise > 0 || (symbols > 0 && ascii >= 3))
}

/// A copy of the text with lookalike letters folded to their ASCII
/// skeletons, plus the source span of every folded byte.
pub(crate) struct Folded {
    pub text: String,
    src: Vec<(usize, usize)>,
    /// Where in `text` a lookalike stands beside an ASCII letter: only near one does the copy say in ASCII what the text, read
    /// without its accents, doesn't.
    pub mixed: Vec<usize>,
}

impl Folded {
    /// The real-text span of a span in the folded copy.
    pub(crate) fn original_span(&self, start: usize, end: usize) -> (usize, usize) {
        (self.src[start].0, self.src[end.max(start + 1) - 1].1)
    }

    /// The span in the folded copy of the real text's `[start, end)`.
    pub(crate) fn folded_span(&self, start: usize, end: usize) -> (usize, usize) {
        (self.src.partition_point(|&(_, e)| e <= start), self.src.partition_point(|&(s, _)| s < end))
    }
}

/// Folded copies for pattern matching; empty when nothing folds. Skeletons
/// send `I`-shaped letters to `l`; when any appear, a second copy reads
/// them as `i` so both `Ꮮ`-words and `ꓲgnore` are seen.
pub(crate) fn fold(text: &str) -> Vec<Folded> {
    if text.is_ascii() {
        return Vec::new();
    }
    let mut folded_any = false;
    let mut ambiguous = false;
    let mut pieces: Vec<(usize, usize, Option<String>)> = Vec::new();
    let mut mixed: Vec<usize> = Vec::new();
    for (i, c) in text.char_indices() {
        let s = fold_char(c);
        if let Some(s) = &s {
            folded_any = true;
            ambiguous |= s.contains('l');
            // An accent alone disguises nothing.
            let accented = matches!(c, '\u{C0}'..='\u{17F}' | '\u{1E00}'..='\u{1EFF}');
            let letter = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphabetic);
            if !accented && !s.is_empty() && (letter(text.as_bytes().get(i + c.len_utf8())) || letter(text.as_bytes()[..i].last())) {
                mixed.push(pieces.len());
            }
        }
        pieces.push((i, i + c.len_utf8(), s));
    }
    if !folded_any {
        return Vec::new();
    }
    let build = |l_as_i: bool| {
        let mut out = String::with_capacity(text.len());
        let mut src = Vec::with_capacity(text.len());
        let mut starts = Vec::with_capacity(mixed.len());
        let mut next = mixed.iter().peekable();
        for (k, (start, end, s)) in pieces.iter().enumerate() {
            if next.next_if(|&&word| word == k).is_some() {
                starts.push(out.len());
            }
            let piece = match s {
                Some(s) if l_as_i && s == "l" => "i",
                Some(s) => s.as_str(),
                None => &text[*start..*end],
            };
            out.push_str(piece);
            src.extend(std::iter::repeat_n((*start, *end), piece.len()));
        }
        Folded { text: out, src, mixed: starts }
    };
    let mut copies = vec![build(false)];
    if ambiguous {
        copies.push(build(true));
    }
    copies
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookalikes_from_many_scripts_fold_to_ascii() {
        for (c, ascii) in [('а', "a"), ('ο', "o"), ('ɡ', "g"), ('օ', "o"), ('Ꭰ', "D")] {
            assert_eq!(ascii_skeleton(c).as_deref(), Some(ascii), "{c}");
        }
        for c in ['é', 'ж', '東', 'a', 'Z', '1'] {
            assert!(ascii_skeleton(c).is_none(), "{c}");
        }
    }

    #[test]
    fn fold_maps_spans_back() {
        let text = "x iɡnore";
        let copies = fold(text);
        assert_eq!(copies[0].text, "x ignore");
        let (a, b) = copies[0].original_span(2, 8);
        assert_eq!(&text[a..b], "iɡnore");
        assert_eq!(copies[0].folded_span(a, b), (2, 8));
        assert!(fold("plain ascii").is_empty());
        assert!(fold("Привет, как дела? жду").len() <= 2);
    }

    #[test]
    fn disguised_words() {
        let w = |s: &str| is_disguised_word(&s.chars().collect::<Vec<_>>());
        assert!(w("pаypal"));
        assert!(w("ignօre"));
        assert!(w("iɡnore"));
        assert!(!w("ignore"));
        assert!(!w("привет"));
        assert!(!w("JR東京"));
        assert!(!w("ᏣᎳᎩ"));
        assert!(!w("Ἀθήνα"));
        assert!(!w("kʰæt"));
        assert!(!w("θɪŋ"));
        assert!(!w("Kadın"));
        assert!(w("\u{A4F2}gnore"));
        assert!(w("\u{13A0}\u{13AA}N"));
        assert!(!w("Fiроутер"));
        assert!(w("i\u{261}\u{301}nore"));
        assert!(w("\u{2223}gnore"));
        assert!(!w("a\u{222A}b"));
        assert!(!w("Ignöre"), "accented Latin is not a disguise");
    }
}
