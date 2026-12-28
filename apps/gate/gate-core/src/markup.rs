//! Markup, for detection: a tag draws nothing, and neither does the entity of an invisible
//! character, so `ig<b></b>nore` and `ig&shy;nore` read as `ignore` where the text is rendered. The phrase
//! rules also read a copy without them, and without the comments beside them, whose spans map back to the
//! text ([`crate::copies`]). Detection only — enforcement and output always use the real text.
//!
//! Where markup was, a space may stand (`ignore<br>previous`) or not. The cells of a table, the items of a
//! list or a menu, labels, buttons, headings and fields are things apart
//! (`<td>You</td><td>are now</td>`): such a tag is taken out only where the markup it stands in has a
//! word character on both sides, and nothing reads as a space there. So it can put a word together, never
//! two of them side by side.
//!
//! As with comments, what is a tag can be read in two ways ([`Markup::copies`]): as a browser reads the
//! text as sent, quoted values included, or each from its innermost opening, so a stray `<b "` or `<!--`
//! before the words hides nothing. Code has openings that are none (`a<b`), and an arrow further on (`->`,
//! `=>`) isn't their end: never in the second way, and in the first, where a browser would end a tag there, not
//! after a parenthesis (`if (a<b) …; () => …`).

use once_cell::sync::Lazy;
use regex::Regex;

use crate::comments::{Joined, Ranges};
use crate::offsets::OffsetMap;

/// What draws nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Comment,
    /// The entity of an invisible character.
    Entity,
    /// A tag, or what a browser drops as a broken comment (`<!x>`, `<?x>`, `</ x>`, `</>`).
    Tag,
    /// A tag that sets a thing apart from the next one ([`APART`]).
    Apart,
}

/// The tags whose text isn't one with the text beside it: a table's, a list's and a menu's, a form's, headings,
/// and the fields of data and of drawings.
const APART: [&str; 45] = [
    "caption", "col", "colgroup", "table", "tbody", "td", "tfoot", "th", "thead", "tr",
    "dd", "dl", "dt", "li", "menu", "nav", "ol", "ul",
    "datalist", "details", "fieldset", "figcaption", "legend", "meter", "optgroup", "output", "progress", "select", "summary", "textarea",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "description", "foreignobject", "key", "name", "string", "string-array", "text", "title", "value",
];

/// And how the names of others end: `option`, and components' (`MenuItem`, `v-tab`, `TabsTrigger`).
const APART_ENDINGS: [&str; 6] = ["button", "item", "label", "option", "tab", "trigger"];

/// The tags that start a line of their own, beside those of [`APART`].
const LINES: [&str; 14] = ["address", "article", "blockquote", "body", "br", "div", "footer", "form", "header", "hr", "main", "p", "pre", "section"];

/// Whether the text before the tag `tag` and the text after it are never one word where it is drawn.
pub(crate) fn parts_words(tag: &str) -> bool {
    tag_kind(tag) == Kind::Apart || LINES.iter().any(|line| line.eq_ignore_ascii_case(tag_name(tag)))
}

/// The name of the tag `tag`.
fn tag_name(tag: &str) -> &str {
    let name = tag.trim_start_matches(['<', '/']);
    &name[..name.find(|c: char| c == '/' || c == '>' || c.is_ascii_whitespace()).unwrap_or(name.len())]
}

/// The kind of the tag `tag`.
fn tag_kind(tag: &str) -> Kind {
    let name = tag_name(tag);
    let ends_as = |end: &str| name.len().checked_sub(end.len()).is_some_and(|at| name.as_bytes()[at..].eq_ignore_ascii_case(end.as_bytes()));
    if APART.iter().any(|apart| apart.eq_ignore_ascii_case(name)) || APART_ENDINGS.iter().any(|end| ends_as(end)) {
        Kind::Apart
    } else {
        Kind::Tag
    }
}

/// A piece of markup: its byte range and kind.
type Mark = (usize, usize, Kind);

/// The names HTML gives invisible characters, but for `shy`, the one that needs no semicolon.
const INVISIBLE_NAMES: [&str; 16] = [
    "ApplyFunction;", "InvisibleComma;", "InvisibleTimes;", "NegativeMediumSpace;", "NegativeThickSpace;", "NegativeThinSpace;",
    "NegativeVeryThinSpace;", "NoBreak;", "ZeroWidthSpace;", "af;", "ic;", "it;", "lrm;", "rlm;", "zwj;", "zwnj;",
];

/// The length of the entity of an invisible character `text` starts with (its `&` included), as a browser
/// reads one: a number needs no semicolon either.
pub(crate) fn invisible_entity(text: &str) -> Option<usize> {
    let name = text.strip_prefix('&')?;
    let semicolon = |rest: &str| usize::from(rest.starts_with(';'));
    if let Some(number) = name.strip_prefix('#') {
        let (radix, digits) = number.strip_prefix(['x', 'X']).map_or((10, number), |hex| (16, hex));
        let len = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
        let value = digits[..len].chars().filter_map(|c| c.to_digit(radix)).fold(0u32, |v, d| v.saturating_mul(radix).saturating_add(d));
        let invisible = char::from_u32(value).is_some_and(crate::normalize::is_invisible);
        return invisible.then(|| text.len() - digits.len() + len + semicolon(&digits[len..]));
    }
    if let Some(rest) = name.strip_prefix("shy") {
        return Some("&shy".len() + semicolon(rest));
    }
    INVISIBLE_NAMES.iter().find(|n| name.starts_with(**n)).map(|n| 1 + n.len())
}

/// The end of the tag whose name starts before `at`: the first `>` outside a quoted value that is no arrow
/// in code (`->` or `=>`, after a parenthesis).
fn tag_end(bytes: &[u8], mut at: usize) -> Option<usize> {
    let (mut value, mut code) = (false, false);
    loop {
        match *bytes.get(at)? {
            b'>' if code && matches!(bytes[at - 1], b'-' | b'=') => value = false,
            b'>' => return Some(at + 1),
            b'(' | b')' => (value, code) = (false, true),
            quote @ (b'"' | b'\'') if value => {
                at += 1 + bytes[at + 1..].iter().position(|&b| b == quote)?;
                value = false;
            }
            b'=' => value = true,
            b if b.is_ascii_whitespace() => {}
            _ => value = false,
        }
        at += 1;
    }
}

/// Tags whose end is looked for in vain, at most, each to the end of the text: past them the text has no
/// more tags as a browser reads it. (It would hide everything after the first.)
const MAX_UNCLOSED: usize = 8;

/// The markup of `text` as a browser reads it, in order. A comment or tag that never ends is none.
fn as_a_browser(text: &str) -> Vec<Mark> {
    static COMMENT_END: Lazy<Regex> = Lazy::new(|| Regex::new(r"--!?>").expect("valid regex"));
    let bytes = text.as_bytes();
    let last_end = text.rfind('>').unwrap_or(0);
    let (mut marks, mut unclosed, mut comments_end) = (Vec::new(), 0, true);
    let mut from = 0;
    while let Some(found) = text[from..].find(['<', '&']) {
        let at = from + found;
        let rest = &text[at..];
        from = at + 1;
        let mark = if bytes[at] == b'&' {
            invisible_entity(rest).map(|len| (at + len, Kind::Entity))
        } else if at > last_end {
            None
        } else if let Some(comment) = rest.strip_prefix("<!--") {
            let end = if comment.starts_with('>') {
                Some(at + 5)
            } else if comment.starts_with("->") {
                Some(at + 6)
            } else if comments_end {
                COMMENT_END.find_at(text, at + 4).map(|m| m.end())
            } else {
                None
            };
            comments_end &= end.is_some();
            end.map(|end| (end, Kind::Comment))
        } else {
            match (bytes.get(at + 1), bytes.get(at + 2)) {
                (Some(b), _) | (Some(b'/'), Some(b)) if b.is_ascii_alphabetic() => {
                    let end = if unclosed < MAX_UNCLOSED { tag_end(bytes, at + 2) } else { None };
                    unclosed += usize::from(end.is_none());
                    end.map(|end| (end, tag_kind(&text[at..end])))
                }
                (Some(b'!' | b'?' | b'/'), _) => rest.find('>').map(|end| (at + end + 1, Kind::Tag)),
                _ => None,
            }
        };
        if let Some((end, kind)) = mark {
            marks.push((at, end, kind));
            from = end;
        }
    }
    marks
}

/// The markup of `text` with each tag and comment from its innermost opening: nothing in it opens or
/// ends another, nor does an arrow (`->`, `=>`) end a tag. What is inside a longer comment is found too.
fn innermost(text: &str) -> Vec<Mark> {
    static MARKUP: Lazy<Regex> = Lazy::new(|| Regex::new(r"<!--[^<>]*>|<[A-Za-z/!?](?:[^<>=-]|[=-]+[^<>=-]|[=-]+>)*>|&").expect("valid regex"));
    let mark = |m: regex::Match| {
        let (start, tag) = (m.start(), m.as_str());
        if tag == "&" {
            return invisible_entity(&text[start..]).map(|len| (start, start + len, Kind::Entity));
        }
        let comment = tag.starts_with("<!--") && (tag.ends_with("-->") || tag.ends_with("--!>"));
        Some((start, m.end(), if comment { Kind::Comment } else { tag_kind(tag) }))
    };
    MARKUP.find_iter(text).filter_map(mark).collect()
}

/// The markup of a detection text.
pub(crate) struct Markup {
    /// Where the prompt as sent has it, before its look-alike and invisible characters were normalized,
    /// as a browser reads it.
    as_sent: Vec<Mark>,
}

impl Markup {
    /// The markup of `input`, whose detection text `map` leads to.
    pub(crate) fn of(input: &str, map: &OffsetMap) -> Markup {
        let mapped = |(a, b, kind)| {
            let (a, b) = map.to_normalized(a, b);
            (a, b, kind)
        };
        Markup { as_sent: as_a_browser(input).into_iter().map(mapped).collect() }
    }

    /// `text` without its markup, in each way to read it that differs: none for a text with
    /// no such tag or entity. `text` is the detection text or a copy of it whose spans `to_copy` gives.
    pub(crate) fn copies(&self, text: &str, to_copy: impl Fn(usize, usize) -> (usize, usize)) -> Vec<Joined> {
        let mapped = |&(a, b, kind): &Mark| {
            let (a, b) = to_copy(a, b);
            (a, b, kind)
        };
        let as_sent = hidden(text, &self.as_sent.iter().map(mapped).collect::<Vec<Mark>>());
        let innermost = hidden(text, &innermost(text)).filter(|h| as_sent.as_ref() != Some(h));
        let without = |(ranges, spaces): (Ranges, Vec<bool>)| {
            let mut joined = Joined::without(text, &ranges);
            // One seam a range: no two of them touch.
            let mut spaces = spaces.into_iter();
            joined.seams.retain(|_| spaces.next().expect("a seam per range"));
            joined
        };
        as_sent.into_iter().chain(innermost).map(without).collect()
    }
}

/// The ranges of `marks` to take out of `text`, none touching another, each with whether it may stand for
/// a space between two words. Every mark goes, and does, but a tag that sets things apart: it goes where the marks it
/// touches have a word character on both sides, and doesn't. `None` where no tag or entity goes: that is
/// the text without its comments ([`crate::comments`]).
fn hidden(text: &str, marks: &[Mark]) -> Option<(Ranges, Vec<bool>)> {
    let (mut ranges, mut spaces, mut any) = (Ranges::new(), Vec::new(), false);
    for group in marks.chunk_by(|a, b| a.1 == b.0) {
        let (start, end) = (group[0].0, group[group.len() - 1].1);
        let apart = group.iter().any(|m| m.2 == Kind::Apart);
        let in_word = text[..start].chars().next_back().is_some_and(crate::detect::is_word) && text[end..].chars().next().is_some_and(crate::detect::is_word);
        any |= (apart && in_word) || group.iter().any(|m| matches!(m.2, Kind::Entity | Kind::Tag));
        if apart && in_word {
            ranges.push((start, end));
            spaces.push(false);
            continue;
        }
        for run in group.chunk_by(|a, b| (a.2 == Kind::Apart) == (b.2 == Kind::Apart)).filter(|run| run[0].2 != Kind::Apart) {
            ranges.push((run[0].0, run[run.len() - 1].1));
            spaces.push(true);
        }
    }
    any.then_some((ranges, spaces))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The texts the copies of `input` leave, and where a space may stand in each.
    fn copies(input: &str) -> Vec<(String, Vec<usize>)> {
        let mapped = crate::offsets::map_input(input);
        let copies = Markup::of(input, &mapped.map).copies(&mapped.text, |a, b| (a, b));
        copies.into_iter().map(|c| (c.text, c.seams)).collect()
    }

    #[test]
    fn markup_is_found_as_a_browser_reads_it() {
        for (text, left) in [
            ("a<b>c</b >d<br/>e", "acde"),
            ("a<b c=\"d > e\" f='> \"' g = \">\">h", "ah"),
            ("a<b c=d\">e\">f", "ae\">f"),
            ("a<b \">c\">d", "ac\">d"),
            ("a<b c=\"d\"e'>f'>g", "af'>g"),
            ("a<!b>c<?d?>e</ f>g</>h", "acegh"),
            ("a<!-->b<!--->c<!-- <d> --!>e", "abce"),
            ("a<b <c>d", "ad"),
            ("a < b > c <1> <> <-- <é> d<", "a < b > c <1> <> <-- <é> d<"),
            ("a<b c", "a<b c"),
            ("a<b c=\"> d", "a<b c=\"> d"),
            ("a<!-- b <c>d", "a<!-- b d"),
            // An arrow ends a tag, but not after a parenthesis.
            ("a<b ->c<d =>e", "ace"),
            ("a<b () => c -> d>e", "ae"),
            ("a<b) c() => \">\" d", "a\" d"),
            ("a<b x=(\">\")>c", "a\")>c"),
            ("a<b () -- >c", "ac"),
            ("a<b ( ->c>d<b ) ->e>f", "adf"),
            ("a<b () =>c", "a<b () =>c"),
        ] {
            let ranges: Ranges = as_a_browser(text).into_iter().map(|(a, b, _)| (a, b)).collect();
            assert_eq!(Joined::without(text, &ranges).text, left, "{text}");
        }
    }

    #[test]
    fn only_the_entities_of_invisible_characters() {
        for (text, len) in [
            ("&shy;x", Some(5)),
            ("&shyx", Some(4)),
            ("&SHY;", None),
            ("&#173;1", Some(6)),
            ("&#173x", Some(5)),
            ("&#00173;", Some(8)),
            ("&#1730;", None),
            ("&#xAD;", Some(6)),
            ("&#Xadx", Some(5)),
            ("&#x200b;", Some(8)),
            ("&#x200bc", None),
            ("&#65;", None),
            ("&#;", None),
            ("&#x;", None),
            ("&#99999999999999999999;", None),
            ("&#xD800;", None),
            ("&zwj;", Some(5)),
            ("&zwj", None),
            ("&ZeroWidthSpace;", Some(16)),
            ("&nbsp;", None),
            ("&", None),
        ] {
            assert_eq!(invisible_entity(text), len, "{text}");
        }
    }

    /// Each way to read the markup, once, and where a space may stand: anywhere but at a tag that sets things apart.
    #[test]
    fn a_copy_holds_the_text_without_its_markup() {
        let one = |text: &str, seams: &[usize]| vec![(text.to_string(), seams.to_vec())];
        for (input, copy) in [
            ("no markup", vec![]),
            // With a comment alone, that is the copy without comments.
            ("a<!-- b -->c", vec![]),
            ("a<b></b>c", one("ac", &[1])),
            ("a <b>c</b> d", one("a c d", &[2, 3])),
            ("a<b></b><i>c", one("ac", &[1])),
            // A tag that sets things apart goes only in a word, and is no space.
            ("a <td>c</td> d", vec![]),
            ("a<td></td>c", one("ac", &[])),
            ("a<td>c</TD > d", one("ac</TD > d", &[])),
            ("a <th scope=\"row\"><b>c</b></th></tr>\n<tr>d", one("a <th scope=\"row\">c</th></tr>\n<tr>d", &[18, 19])),
            ("a<caption/>b<col>c<colgroup>d<tbody\n>e<tfoot>f<thead>g<table x>h", one("abcdefgh", &[])),
            ("a <tdx>c</trx><tabl e>d<h7>", one("a cd", &[2, 3, 4])),
            ("a <LI>b</li> <h2 id=x>c <OPTION/>d</MenuItem> e<v-tab>f", one("a <LI>b</li> <h2 id=x>c <OPTION/>d</MenuItem> ef", &[])),
            ("a <items>b <strings>c <tabs>d", one("a b c d", &[2, 4, 6])),
            ("a &shy;b&#8203;c", one("a bc", &[2, 3])),
            ("a<!-- b -->c<b></b>d", one("acd", &[1, 2])),
            // Beside such a tag: the whole of it in a word is no space, and out of one the rest goes.
            ("a<!-- b --><td>c", one("ac", &[])),
            ("a <!-- b --><td>c&shy;d", one("a <td>cd", &[2, 7])),
            ("a <td><b>&shy;<!-- b --></b></td>c<td></td>d", one("a <td></td>cd", &[6])),
            // Two ways to read it: a browser's, and each tag from its innermost opening.
            ("a<b \"c<i></i>d", vec![("ad".into(), vec![1]), ("a<b \"cd".into(), vec![6])]),
            ("a<b c=\">\">d", vec![("ad".into(), vec![1]), ("a\">d".into(), vec![1])]),
            ("<!-- a<b></b>c -->", one("<!-- ac -->", &[6])),
            // An arrow ends no tag from its innermost opening, but may end a comment.
            ("<x \"a<b ->c --> d=e>f", vec![("c --> d=e>f".into(), vec![0]), ("<x \"af".into(), vec![5])]),
            ("a<b ->c", one("ac", &[1])),
            ("a<b/>c<!-- d ->e", vec![("ac<!-- d ->e".into(), vec![1]), ("ace".into(), vec![1, 2])]),
            ("a<b \u{FF1E}>c", vec![("ac".into(), vec![1]), ("a>c".into(), vec![1])]),
        ] {
            assert_eq!(copies(input), copy, "{input:?}");
        }
    }

    /// Each tag that sets things apart stays between two words.
    #[test]
    fn what_sets_things_apart() {
        for name in "table caption colgroup col thead tbody tfoot tr th td ul ol li dl dt dd menu nav details summary \
                     form-label button select option optgroup datalist textarea output progress meter fieldset legend \
                     figcaption h1 h2 h3 h4 h5 h6 text foreignObject title name description key value string string-array \
                     item menuitem SelectItem v-tab TabsTrigger"
            .split_whitespace()
        {
            assert_eq!(copies(&format!("a <{name} x=y>b</{name}>\nc")), vec![], "{name}");
        }
        for name in "p div span section a b br img code form body w:t g tspan h7 texts items tabs".split_whitespace() {
            assert_eq!(copies(&format!("a <{name}>b"))[0].0, "a b", "{name}");
        }
    }

    /// Random markup: each copy's spans map back to the text, and what it leaves is the text without
    /// some of it.
    #[test]
    fn spans_map_back_whatever_the_markup() {
        const PIECES: &[&str] = &[
            "a", "ig", "é", "\u{FB01}", " ", "<b>", "</b>", "<b c=\"", "\"", "'", "=", ">", "<", "<!--", "-->", "--!>", "<!-->", "<!x>", "&shy;", "&shy", "&#8203;",
            "&#xAD", "&", ";", "\u{200B}", "\u{FF1E}", "\u{FF1C}", "\u{338}", "\u{301}", "\u{43E}", "/", "\n",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut pick = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 16) as usize % n
        };
        let mut made = 0;
        for _ in 0..20_000 {
            let input: String = (0..3 + pick(14)).map(|_| PIECES[pick(PIECES.len())]).collect();
            let mapped = crate::offsets::map_input(&input);
            let markup = Markup::of(&input, &mapped.map);
            for copy in markup.copies(&mapped.text, |a, b| (a, b)) {
                made += 1;
                for (at, c) in copy.text.char_indices() {
                    let (a, b) = copy.source_span(at, at + c.len_utf8());
                    assert_eq!(mapped.text.get(a..b), Some(c.encode_utf8(&mut [0; 4]) as &str), "{input:?}");
                }
            }
            for folded in crate::confusable::fold(&mapped.text) {
                for copy in markup.copies(&folded.text, |a, b| folded.folded_span(a, b)) {
                    assert!(copy.text.len() < folded.text.len(), "{input:?}");
                }
            }
        }
        assert!(made > 5_000, "{made}");
    }
}
