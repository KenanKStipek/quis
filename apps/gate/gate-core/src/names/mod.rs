//! Personal names (`sensitive.person`).
//!
//! A dictionary of given names and surnames with ambiguity flags ([`lexicon`]) feeds a small
//! decision table of context rules ([`lists`]). Rules-based and deterministic, precision
//! first: a single name that is also a common word, place, brand or tool is never reported on
//! its own, and names inside code, URLs, identifiers, place names and eponyms are excluded.
//!
//! The pipeline runs over the normalized detection text, after the other detectors, and is
//! linear in the text: one language pass, then one pass per line (tokens, line class,
//! candidate runs of 1–5 name-shaped tokens, rules N0–N6 with contexts C1–C7, span rules
//! S1–S6). Every look-back is bounded. Slicing happens only at char boundaries.

pub(crate) mod bits;
pub(crate) mod lexicon;
mod lists;
#[cfg(test)]
mod tests;

use bits::*;
use lists::*;

/// Find personal names in `text`. `barriers` are the spans the other detectors kept (sorted,
/// disjoint): a name never overlaps or touches one, except that an adjacent email address is
/// context (C5). Returns sorted, disjoint byte spans of `text`.
pub(crate) fn detect(text: &str, barriers: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let langs = languages(text);
    let mut out = Vec::new();
    let mut state = DocState::default();
    let mut line_start = 0;
    let mut lines: Vec<LineResult> = Vec::new();
    while line_start <= text.len() {
        let line_end = text[line_start..].find('\n').map_or(text.len(), |i| line_start + i);
        let line = &text[line_start..line_end];
        let result = process_line(text, line_start, line, barriers, langs, &mut state);
        lines.push(result);
        if line_end == text.len() {
            break;
        }
        line_start = line_end + 1;
    }
    propagate_bullet_lists(&mut lines, text, barriers, langs);
    for line in lines {
        out.extend(line.spans);
    }
    out.sort_unstable();
    out.dedup();
    // Disjoint (parts never overlap; a defensive merge keeps the contract).
    let mut kept: Vec<(usize, usize)> = Vec::with_capacity(out.len());
    for (s, e) in out {
        match kept.last_mut() {
            Some(last) if s < last.1 => last.1 = last.1.max(e),
            _ => kept.push((s, e)),
        }
    }
    kept
}

/// Each accepted span with the rule that accepted it, in text order (the evaluation harness:
/// `gate_core::explain_person_spans`). No barriers.
#[cfg(feature = "eval")]
pub(crate) fn explain(text: &str) -> Vec<(usize, usize, &'static str, &'static str)> {
    let langs = languages(text);
    let mut state = DocState::default();
    let mut out = Vec::new();
    let mut start = 0;
    for line in text.split('\n') {
        let r = process_line(text, start, line, &[], langs, &mut state);
        out.extend(r.explained.into_iter().map(|((s, e), rule)| (s, e, rule.name(), class_name(&text[s..e], langs))));
        start += line.len() + 1;
    }
    out
}

/// The lexicon class of a one-word span: given name only, surname only, both, unknown; "multi"
/// for longer spans (the evaluation harness).
#[cfg(feature = "eval")]
fn class_name(span: &str, langs: u8) -> &'static str {
    if span.split_whitespace().count() != 1 {
        return "multi";
    }
    // A possessive's suffix only: a name's own final "s" stays ("Linus").
    let word = ["'s", "’s"].iter().find_map(|p| span.strip_suffix(p)).unwrap_or(span).trim_end_matches(['\'', '’']);
    let pieces: Vec<String> = word.split('-').map(lexicon::fold).collect();
    match lookup_token(&lexicon::fold(word), &pieces, langs).0 {
        Some(v) if v & GIVEN != 0 => match ((v >> GIVEN_BAND_SHIFT) & 3, v & SURNAME != 0) {
            (1, true) => "GS1",
            (_, true) => "GS2",
            (1, false) => "G1",
            _ => "G2",
        },
        Some(_) => "S",
        None => "U",
    }
}

/// The rule behind each accepted name, in text order (tests).
#[cfg(test)]
fn rules(text: &str) -> Vec<Rule> {
    let langs = languages(text);
    let mut state = DocState::default();
    let mut out = Vec::new();
    let mut start = 0;
    for line in text.split('\n') {
        out.extend(process_line(text, start, line, &[], langs, &mut state).rules);
        start += line.len() + 1;
    }
    out
}

/// Is this original (the text of a name span) one word with an everyday-word sense at a sentence
/// start in some language (S_l: "Frank", "Jack")? Then it never keys the stray pass: "email Frank
/// about it" must not rename "Frank feedback".
pub(crate) fn everyday_word(original: &str) -> bool {
    !original.contains(char::is_whitespace)
        && lexicon::lookup(&lexicon::fold(original)).is_some_and(|v| v & (S_EN | S_DE | S_ES | S_FR) != 0)
}

// --- language guess (step 4) -------------------------------------------------------------

/// The text's languages: those with at least a quarter of the function-word hits; all four
/// when there are none. Words of one language decide when there are any ("el" is Spanish,
/// "de" and "la" are Spanish or French), shared words only otherwise.
fn languages(text: &str) -> u8 {
    let mut exclusive = [0usize; 4];
    let mut shared = [0usize; 4];
    let mut tally = |mask: u8| {
        let hits = if mask.count_ones() == 1 { &mut exclusive } else { &mut shared };
        for (i, h) in hits.iter_mut().enumerate() {
            if mask & (1 << i) != 0 {
                *h += 1;
            }
        }
    };
    // Function words have at most seven letters. ASCII text is read byte by byte (the same words
    // as the char loop below, which reads the rest).
    if text.is_ascii() {
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !bytes[i].is_ascii_alphabetic() {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i - start <= 7 {
                tally(function_mask(lists::entry_ascii_lower(&bytes[start..i])));
            }
        }
    } else {
        for word in text.split(|c: char| !c.is_alphabetic()) {
            if word.is_empty() || word.len() > 28 || word.chars().nth(7).is_some() {
                continue;
            }
            tally(function_mask(entry_folded(word)));
        }
    }
    for hits in [exclusive, shared] {
        let total: usize = hits.iter().sum();
        if total == 0 {
            continue;
        }
        let mut mask = 0;
        for (i, h) in hits.iter().enumerate() {
            if *h * 4 >= total {
                mask |= 1 << i;
            }
        }
        return mask;
    }
    ALL
}

/// [`entry`] of a word's fold, without an allocation for an ASCII word of at most 8 bytes (whose
/// fold is its lowercase).
fn entry_folded(word: &str) -> u64 {
    if word.len() <= 8 && word.is_ascii() {
        return lists::entry_ascii_lower(word.as_bytes());
    }
    entry(&lexicon::fold_cow(word))
}

/// German text: the language guess found German function words (all four languages, the guess
/// without any, is not German here).
fn german(langs: u8) -> bool {
    langs & DE != 0 && langs != ALL
}

/// The flags that make a dictionary name ambiguous in these languages. Common English words
/// count in every language: text in the others quotes English freely ("Royal Air Force",
/// "Wine").
fn ambiguity_mask(langs: u8) -> u64 {
    let mut m = PLACE | ORG | TECH | OTHER | W_EN_COMMON;
    for (lang, flag) in [(EN, W_EN), (DE, W_DE), (ES, W_ES), (FR, W_FR)] {
        if langs & lang != 0 {
            m |= flag;
        }
    }
    m
}

/// The flags that make a name ambiguous where its capital is positional (a sentence start): the
/// everyday words of these languages that W_l leaves out (S_l), on top of [`ambiguity_mask`].
fn start_ambiguity_mask(langs: u8) -> u64 {
    let mut m = ambiguity_mask(langs);
    for (lang, flag) in [(EN, S_EN), (DE, S_DE), (ES, S_ES), (FR, S_FR)] {
        if langs & lang != 0 {
            m |= flag;
        }
    }
    m
}

// --- tokens --------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A name-shaped word.
    Name,
    /// One uppercase letter, with its `.` if any.
    Initial,
    /// A lowercase particle (van, de, …).
    Particle,
    /// Jr., Sr., II, III, IV.
    Suffix,
    /// Any other word: lowercase words, function words, honorifics, context words.
    Word,
    /// A STOP word: ends a run, never a name.
    Stop,
    Punct(char),
    /// Code, URLs, paths, handles, identifiers, acronyms, markup, barriers (X1–X6).
    Excluded,
}

#[derive(Clone, Debug)]
struct Token<'a> {
    start: usize,
    /// For a name with a possessive `'s`, the end before it (S1).
    end: usize,
    kind: Kind,
    /// Whitespace between the previous token and this one.
    space_before: bool,
    /// Folded word (empty for punctuation and excluded tokens); borrowed from the text when the
    /// word is its own fold.
    folded: std::borrow::Cow<'a, str>,
    /// Hand-list memberships of `folded` (`lists::entry`).
    lists: u64,
    /// Lexicon value; `None` for an unknown (U) name.
    value: Option<u64>,
    /// Followed by a possessive `'s` / `’s` (not part of the span); ends a run.
    possessive: bool,
    capitalized: bool,
    letters: usize,
    honorific: bool,
    /// A German genitive of a dictionary name ("Heidis", S2): it ends a run, so the noun after it
    /// never joins the name (second look).
    genitive: bool,
    /// A German title or role ([`TITLES_DE`], [`TITLE_HEADS_DE`]): a title after Herr, Frau or
    /// Fräulein (second look).
    title: bool,
}

impl Token<'_> {
    fn punct(&self, chars: &str) -> bool {
        matches!(self.kind, Kind::Punct(c) if chars.contains(c))
    }
    /// In one of the hand lists (`lists::M_*`).
    fn has(&self, membership: u64) -> bool {
        self.lists & membership != 0
    }
}

/// How a name token reads in the text's languages.
#[derive(Clone, Copy)]
struct Class {
    given: bool,
    surname: bool,
    ambiguous: bool,
    known: bool,
}

impl Class {
    fn of(t: &Token, amb: u64) -> Class {
        match t.value {
            Some(v) => Class { given: v & GIVEN != 0, surname: v & SURNAME != 0, ambiguous: v & amb != 0, known: true },
            None => Class { given: false, surname: false, ambiguous: false, known: false },
        }
    }
    fn g_plus(self) -> bool {
        self.given && !self.ambiguous
    }
    fn s_plus(self) -> bool {
        self.surname && !self.ambiguous
    }
    fn unambiguous(self) -> bool {
        self.known && !self.ambiguous
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LineClass {
    Normal,
    Caps,
}

/// Per-document state carried from line to line.
#[derive(Default)]
struct DocState {
    in_fence: bool,
    /// The previous non-blank line was a sign-off ("Best,") (C3).
    after_sign_off: bool,
    /// An active CSV/TSV header: delimiter, person columns, weak columns, cell count.
    csv: Option<CsvHeader>,
    /// The indent of an open CI section key (`jobs:`, `steps:`, …), whose `name:` and
    /// `displayName:` values title jobs and steps.
    ci: Option<usize>,
}

#[derive(Clone)]
struct CsvHeader {
    delimiter: char,
    person: Vec<usize>,
    weak: Vec<usize>,
    cells: usize,
}

/// What a line produced, kept for the bullet-list pass (C7).
struct LineResult {
    spans: Vec<(usize, usize)>,
    /// The rule behind each decision, in order (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    rules: Vec<Rule>,
    /// Each span with its rule (the evaluation harness).
    #[cfg_attr(not(feature = "eval"), allow(dead_code))]
    explained: Vec<((usize, usize), Rule)>,
    /// A bullet line whose content is one candidate run: (run accepted?, line start).
    bullet_item: Option<(bool, usize)>,
}

fn is_bullet(c: char) -> bool {
    matches!(c, '-' | '*' | '•' | '–' | '—' | '>' | '#' | '~')
}

// --- one line ----------------------------------------------------------------------------

fn process_line(
    text: &str,
    offset: usize,
    line: &str,
    barriers: &[(usize, usize)],
    langs: u8,
    state: &mut DocState,
) -> LineResult {
    let mut result = LineResult { spans: Vec::new(), rules: Vec::new(), explained: Vec::new(), bullet_item: None };
    let trimmed = line.trim();
    let fence = trimmed.starts_with("```") || trimmed.starts_with("~~~");
    if fence {
        state.in_fence = !state.in_fence;
        return result;
    }
    let in_ci = ci_section(line, state);
    if trimmed.is_empty() {
        state.csv = None;
        return result;
    }
    let sign_off_line = is_sign_off_line(trimmed);
    let signed_off = std::mem::replace(&mut state.after_sign_off, sign_off_line);
    // A line without a capital letter holds no candidate (lowercase names are a known limit);
    // a CSV header ("first_name,last_name") still sets the context of the rows below.
    if !line.chars().any(char::is_uppercase) {
        csv_context(line, state);
        return result;
    }
    let mut labels = labels_of(line);
    if in_ci {
        // A job or step title, not a person.
        for l in labels.iter_mut().filter(|l| l.title) {
            l.kind = LabelKind::Other;
        }
    }
    // X1: inside a fenced block only person keys and git trailers are read.
    if state.in_fence && !labels.iter().any(|l| l.kind == LabelKind::Person) {
        return result;
    }
    let class = line_class(line);
    let mut toks = tokenize(offset, line, barriers, langs, class);
    let csv = csv_context(line, state);
    mark_quoted_titles(&mut toks);
    // A sign-off line ("Liebe Grüße") is not a greeting.
    let greeting = if sign_off_line { None } else { mark_greeting(&mut toks) };
    // A field key's words are not names ("Name:", "Contact person:"). Tokens are sorted, so each
    // key reads only its own (linear).
    for l in labels.iter().filter(|l| l.kind != LabelKind::Other) {
        let from = toks.partition_point(|t| t.start < offset + l.key);
        for t in toks[from..].iter_mut().take_while(|t| t.start < offset + l.colon) {
            if t.kind == Kind::Name {
                t.kind = Kind::Word;
            }
        }
    }
    // A person field's value is its name or list of names: it ends at the first
    // token no name or list of names holds (a lowercase or function word, a sentence end). A
    // place's value is free text ("12 rue Victor Hugo"): it ends at a sentence end. A weak
    // label's value is judged whole (C4).
    for l in labels.iter_mut().filter(|l| matches!(l.kind, LabelKind::Person | LabelKind::Location)) {
        let place = l.kind == LabelKind::Location;
        let from = toks.partition_point(|t| t.start <= offset + l.colon);
        let stop = (from..toks.len()).take_while(|&k| toks[k].start < offset + l.end).find(|&k| match toks[k].kind {
            _ if place && !matches!(toks[k].kind, Kind::Punct(_)) => false,
            Kind::Word => !toks[k].honorific && !matches!(toks[k].folded.as_ref(), "and" | "und" | "y" | "et" | "e"),
            Kind::Stop => true,
            // A sentence end; an abbreviation or initial keeps its dot ("Dr.", "J.", "Jr.").
            Kind::Punct('.') => !(k > from && (toks[k - 1].honorific || matches!(toks[k - 1].kind, Kind::Initial | Kind::Suffix))),
            Kind::Punct(c) => matches!(c, '!' | '?'),
            _ => false,
        });
        if let Some(k) = stop {
            l.end = l.end.min(toks[k].start - offset);
        }
    }
    // A generic `name:` holds a person only when its whole value is dictionary names, with
    // initials, particles, honorifics and punctuation (`- name: Build Hugo site` is
    // a CI step). Once per label.
    for l in labels.iter_mut().filter(|l| l.kind == LabelKind::Weak) {
        let from = toks.partition_point(|t| t.start <= offset + l.colon);
        let mut names = 0;
        let only = toks[from..].iter().take_while(|t| t.start < offset + l.end).all(|t| match t.kind {
            Kind::Name if t.value.is_some_and(|v| v & (GIVEN | SURNAME) != 0 && v & TECH == 0) => {
                names += 1;
                true
            }
            Kind::Initial | Kind::Particle | Kind::Suffix | Kind::Punct(_) => true,
            Kind::Word => t.honorific,
            _ => false,
        });
        l.names_only = only && names > 0;
    }
    let ctx = Ctx {
        text,
        line,
        title: std::cell::OnceCell::new(),
        csv_columns: csv.as_ref().map_or_else(Vec::new, |h| line.match_indices(h.delimiter).map(|(i, _)| offset + i).collect()),
        toks: &toks,
        langs,
        amb: ambiguity_mask(langs),
        start_amb: start_ambiguity_mask(langs),
        class,
        labels: labels.into_iter().map(|l| Label { key: offset + l.key, colon: offset + l.colon, end: offset + l.end, ..l }).collect(),
        greeting,
        signed_off,
        csv,
        barriers,
        line_start: offset,
        in_fence: state.in_fence,
    };
    let runs = runs(&toks, langs);
    let mut decisions: Vec<Vec<Decision>> = runs.iter().map(|&(a, b)| ctx.decide_run(a, b, false, true)).collect();
    // C7: items of an inline list of people (each list counted once: linear in its length).
    for group in list_items(&ctx, &runs) {
        // A list item counts as accepted when it would be without the cue rule: the list itself
        // is the context ("met with Jennifer, Thomas and Sophie").
        let accepted = group
            .iter()
            .filter(|&&k| !decisions[k].is_empty() || !ctx.decide_run(runs[k].0, runs[k].1, false, false).is_empty())
            .count();
        if accepted >= 2 {
            for k in group {
                if decisions[k].is_empty() {
                    let (a, b) = runs[k];
                    decisions[k] = ctx.decide_run(a, b, true, true);
                }
            }
        }
    }
    for d in decisions.iter().flatten() {
        let spans = ctx.spans(d);
        result.explained.extend(spans.iter().map(|&s| (s, d.rule)));
        result.spans.extend(spans);
        result.rules.push(d.rule);
    }
    // A bullet line holding one run (C7 across lines).
    let starts_with_bullet = line.trim_start().starts_with(is_bullet)
        || line.trim_start().split_once(". ").is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if starts_with_bullet && runs.len() == 1 {
        let (a, b) = runs[0];
        let only = toks.iter().enumerate().all(|(k, t)| (a..=b).contains(&k) || matches!(t.kind, Kind::Punct(_)));
        if only {
            result.bullet_item = Some((!decisions[0].is_empty(), offset));
        }
    }
    result
}

/// The bullet-list half of C7: consecutive bullet lines that each hold one run form a list;
/// a rejected item of a list of ≥ 3 with ≥ 2 accepted items is judged again under C7.
fn propagate_bullet_lists(lines: &mut [LineResult], text: &str, barriers: &[(usize, usize)], langs: u8) {
    let mut i = 0;
    while i < lines.len() {
        if lines[i].bullet_item.is_none() {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < lines.len() && lines[j].bullet_item.is_some() {
            j += 1;
        }
        let items: Vec<(bool, usize)> = lines[i..j].iter().filter_map(|l| l.bullet_item).collect();
        let accepted = items.iter().filter(|(ok, _)| *ok).count();
        if items.len() >= 3 && accepted >= 2 {
            for line in &mut lines[i..j] {
                let Some((false, start)) = line.bullet_item else { continue };
                let end = text[start..].find('\n').map_or(text.len(), |k| start + k);
                let class = line_class(&text[start..end]);
                let toks = tokenize(start, &text[start..end], barriers, langs, class);
                let ctx = Ctx {
                    text,
                    line: &text[start..end],
                    title: std::cell::OnceCell::new(),
                    csv_columns: Vec::new(),
                    toks: &toks,
                    langs,
                    amb: ambiguity_mask(langs),
                    start_amb: start_ambiguity_mask(langs),
                    class,
                    labels: Vec::new(),
                    greeting: None,
                    signed_off: false,
                    csv: None,
                    barriers,
                    line_start: start,
                    in_fence: false,
                };
                if let Some(&(a, b)) = runs(&toks, langs).first() {
                    for d in ctx.decide_run(a, b, true, true) {
                        let spans = ctx.spans(&d);
                        line.explained.extend(spans.iter().map(|&s| (s, Rule::C7)));
                        line.spans.extend(spans);
                    }
                }
            }
        }
        i = j;
    }
}

/// Line classes (step 3): all-caps (≥ 3 words, ≥ 60% of letters uppercase). Title case is
/// decided only where a rule asks for it ([`is_title_line`]).
fn line_class(line: &str) -> LineClass {
    let (mut words, mut upper, mut letters, mut in_word) = (0usize, 0usize, 0usize, false);
    for c in line.chars() {
        if c.is_alphabetic() {
            letters += 1;
            upper += usize::from(c.is_uppercase());
            words += usize::from(!in_word);
            in_word = true;
        } else {
            in_word = false;
        }
    }
    if words >= 3 && upper * 10 >= letters * 6 {
        LineClass::Caps
    } else {
        LineClass::Normal
    }
}

/// A title-case line: ≥ 3 words, ≥ 70% of the non-function words capitalised.
fn is_title_line(line: &str) -> bool {
    let mut content = 0usize;
    let mut capitalised = 0usize;
    for w in line.split(|c: char| !c.is_alphabetic()).filter(|w| !w.is_empty()) {
        if function_mask(entry_folded(w)) == 0 {
            content += 1;
            capitalised += usize::from(w.starts_with(char::is_uppercase));
        }
    }
    content >= 3 && capitalised * 10 >= content * 7
}

/// Byte ranges of `line` (relative) that no name may come from: inline code (X1) and markup
/// tags (X4, except `alt` and `title` attribute values).
fn excluded_ranges(line: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    // Inline code: backtick pairs.
    let mut open: Option<usize> = None;
    for (i, _) in line.match_indices('`') {
        match open {
            None => open = Some(i),
            Some(s) => {
                out.push((s, i + 1));
                open = None;
            }
        }
    }
    // Markup tags: `<` + letter, `/`, `!` or `?` … `>`.
    let mut i = 0;
    while let Some(k) = line[i..].find('<') {
        i += k;
        if bytes.get(i + 1).is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'/' | b'!' | b'?')) {
            // No `>` after this `<`: none after any later one either (linear).
            let Some(len) = line[i..].find('>') else { break };
            let end = i + len + 1;
            let tag = &line[i..end];
            if tag.contains('@') {
                // `<jane@example.com>`: an address, not a tag (the barrier covers it).
                i = end;
                continue;
            }
            let mut at = i;
            for attr in ["alt=\"", "title=\""] {
                if let Some(p) = tag.find(attr) {
                    let vs = i + p + attr.len();
                    if let Some(ve) = line[vs..end].find('"') {
                        out.push((at, vs));
                        at = vs + ve;
                    }
                }
            }
            out.push((at, end));
            i = end;
            continue;
        }
        i += 1;
    }
    out.sort_unstable();
    out
}

/// Tokens of one line (steps 1, 2, 5, 6): whitespace-delimited chunks, X2/X3 chunks and
/// words excluded, the rest split into words and punctuation, and every word classified.
fn tokenize<'a>(offset: usize, line: &'a str, barriers: &[(usize, usize)], langs: u8, class: LineClass) -> Vec<Token<'a>> {
    let excluded = excluded_ranges(line);
    let mut toks: Vec<Token> = Vec::with_capacity(line.len() / 4 + 4);
    let mut i = 0;
    let mut space = true;
    let mut ex = 0;
    while i < line.len() {
        // An excluded range is one token.
        while ex < excluded.len() && excluded[ex].1 <= i {
            ex += 1;
        }
        if let Some(&(s, e)) = excluded.get(ex).filter(|&&(s, _)| s <= i) {
            toks.push(excluded_token(offset + s, offset + e, space));
            space = false;
            i = e;
            continue;
        }
        let c = line[i..].chars().next().expect("in bounds");
        if c.is_whitespace() {
            space = true;
            i += c.len_utf8();
            continue;
        }
        // A chunk: up to whitespace or the next excluded range (ASCII whitespace by byte, the
        // rest from the first non-ASCII byte by char).
        let limit = excluded.get(ex).map_or(line.len(), |&(s, _)| s);
        let rest = &line.as_bytes()[i..limit];
        let end = match rest.iter().position(|&b| matches!(b, b'\t'..=b'\r' | b' ') || b >= 0x80) {
            Some(p) if rest[p] < 0x80 => i + p,
            Some(p) => line[i + p..limit].find(char::is_whitespace).map_or(limit, |k| i + p + k),
            None => limit,
        };
        let chunk = &line[i..end];
        if chunk_excluded(chunk) {
            toks.push(excluded_token(offset + i, offset + end, space));
        } else {
            split_chunk(offset + i, chunk, space, langs, class, &mut toks);
        }
        space = false;
        i = end;
    }
    // X5: barriers, and tokens glued to one.
    if !barriers.is_empty() {
        for t in toks.iter_mut() {
            let k = barriers.partition_point(|&(_, e)| e < t.start);
            let hit = barriers[k..]
                .iter()
                .take_while(|&&(s, _)| s <= t.end)
                .any(|&(s, e)| (s < t.end && t.start < e) || e == t.start || s == t.end);
            if hit && !matches!(t.kind, Kind::Punct(_)) {
                t.kind = Kind::Excluded;
            }
        }
    }
    mark_titles(&mut toks);
    if langs & DE != 0 {
        mark_adverbs(&mut toks);
    }
    mark_phrases(&mut toks);
    toks
}

/// A German sentence adverb, conjunction or interjection ([`ADVERBS_DE`]) that opens a sentence is
/// no name where the text may be German ("Da Reinhard nicht antwortete", "Nein, …": second look).
/// Mid-sentence a capitalised one is a name ("Daniel Weil", "Lena Schon"). A sentence
/// opens at the line start or after `.`, `!`, `?`, `:`, `;` or `…`, through quotes and brackets.
fn mark_adverbs(toks: &mut [Token<'_>]) {
    for k in 0..toks.len() {
        if !(toks[k].capitalized && toks[k].has(M_ADVERB_DE) && matches!(toks[k].kind, Kind::Name | Kind::Word)) {
            continue;
        }
        let mut p = k;
        while p > 0 && toks[p - 1].punct("\"'“”‘’„«»‹›([{*#>•-–—") {
            p -= 1;
        }
        if p == 0 || toks[p - 1].punct(".!?:;…") {
            toks[k].kind = if toks[k].has(M_PARTICLE) { Kind::Particle } else { Kind::Word };
        }
    }
}

/// A word a period may follow inside a phrase: an initial, a word of at most two letters, a
/// honorific or a suffix ("U.S.", "St.", "Dr.", "Jr.").
fn abbreviation(t: &Token<'_>) -> bool {
    matches!(t.kind, Kind::Initial | Kind::Suffix) || t.honorific || (!t.folded.is_empty() && t.folded.chars().count() <= 2)
}

/// The most words in a non-person phrase.
const PHRASE_WORDS: usize = 6;

/// Non-person phrases (N0): a curated one ([`NON_PERSON_PHRASES`]) or a Wikidata entity phrase
/// (second look, decided 2026-10-06: works, franchises, organisations, brands, methods, holidays,
/// events and places that hold a name: "Harry Potter", "Aston Martin", "Valentine's Day"). Its
/// words are no name tokens. Matched in one pass: from a capitalised word that starts a phrase,
/// over the next words (through `.`, `&` and apostrophes, possessives dropped, case folded), the
/// longest phrase wins; not right after a given name, where the phrase is part of a longer name.
/// A lookup happens only at such a word, at most [`PHRASE_WORDS`] per word.
fn mark_phrases(toks: &mut [Token<'_>]) {
    let mut i = 0;
    let mut key = String::new();
    while i < toks.len() {
        // A phrase right after a given name is part of a longer name ("Robert Calvin Klein").
        let in_name = i > 0
            && toks[i].space_before
            && toks[i - 1].kind == Kind::Name
            && !toks[i - 1].possessive
            && toks[i - 1].value.is_some_and(|v| v & GIVEN != 0);
        if !(toks[i].capitalized && toks[i].has(M_PHRASE_START)) || in_name {
            i += 1;
            continue;
        }
        key.clear();
        let (mut words, mut j, mut matched) = (0, i, None);
        while j < toks.len() && words < PHRASE_WORDS {
            let t = &toks[j];
            // A period inside a phrase follows an abbreviation ("St.", "Dr.", "Jr.", "U.S."); after
            // any other word it ends the sentence, and the phrase ("email Tom. Jerry").
            if j > i && t.punct(".") && !abbreviation(&toks[j - 1]) {
                break;
            }
            if j > i && t.punct(".&'’") {
                j += 1;
                continue;
            }
            if t.folded.is_empty() || (j > i && !t.space_before && !toks[j - 1].punct(".&'’")) {
                break;
            }
            if words > 0 {
                key.push(' ');
            }
            key.push_str(&t.folded);
            words += 1;
            if (words >= 2 || key.contains('-')) && (entry(&key) & M_PHRASE != 0 || lexicon::entity_phrase(&key)) {
                matched = Some(j);
            }
            j += 1;
        }
        match matched {
            Some(end) => {
                for t in &mut toks[i..=end] {
                    if t.kind == Kind::Name {
                        t.kind = Kind::Word;
                    }
                }
                i = end + 1;
            }
            None => i += 1,
        }
    }
}

/// A German title or role right after Herr, Frau or Fräulein (or after such a title, possibly
/// through an abbreviation's dot) is a title, not a name, and passes the honorific on: "Herr
/// Landrat" holds no name, "Frau Senatorin Möllendorpf" one (second look, decided 2026-10-06).
fn mark_titles(toks: &mut [Token<'_>]) {
    for k in 1..toks.len() {
        if !toks[k].title {
            continue;
        }
        let p = if toks[k - 1].punct(".") && k >= 2 { k - 2 } else { k - 1 };
        let prev = &toks[p];
        let address = prev.honorific && (prev.title || matches!(prev.folded.as_ref(), "herr" | "herrn" | "frau" | "fraulein" | "frl" | "hr"));
        if address {
            toks[k].kind = Kind::Word;
            toks[k].honorific = true;
        }
    }
}

fn excluded_token(start: usize, end: usize, space_before: bool) -> Token<'static> {
    Token {
        start,
        end,
        kind: Kind::Excluded,
        space_before,
        folded: std::borrow::Cow::Borrowed(""),
        lists: 0,
        value: None,
        possessive: false,
        capitalized: false,
        letters: 0,
        honorific: false,
        genitive: false,
        title: false,
    }
}

/// X2/X3 at chunk level: URLs, handles, paths, identifiers with `_`, `::` or `->`, and dotted
/// shapes (`jane.doe`, `example.com`, `foo.Bar`) other than initials (`J.R.R.`).
fn chunk_excluded(chunk: &str) -> bool {
    let bytes = chunk.as_bytes();
    let alnum = |i: usize| bytes.get(i).is_some_and(|b| b.is_ascii_alphanumeric() || *b >= 0x80);
    let mut dotted = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'@' | b'/' | b'\\' | b'_' => return true,
            b':' if bytes.get(i + 1) == Some(&b':') => return true,
            b'-' if bytes.get(i + 1) == Some(&b'>') => return true,
            b'.' if i > 0 && alnum(i - 1) && alnum(i + 1) => dotted = true,
            _ => {}
        }
    }
    if !dotted {
        return false;
    }
    // Initials: single uppercase letters each followed by a dot ("J.R.R.").
    let core = chunk.trim_end_matches([',', ';', ':', ')', '"', '\'']);
    let initials = core.split('.').filter(|p| !p.is_empty()).all(|p| {
        let mut cs = p.chars();
        matches!((cs.next(), cs.next()), (Some(c), None) if c.is_uppercase())
    });
    !(initials && core.ends_with('.'))
}

/// Words and punctuation of a chunk. A word is letters and digits with inner `'`, `’` or
/// `-` between letters.
fn split_chunk<'a>(base: usize, chunk: &'a str, space_before: bool, langs: u8, class: LineClass, toks: &mut Vec<Token<'a>>) {
    let mut space = space_before;
    let mut i = 0;
    while i < chunk.len() {
        let c = chunk[i..].chars().next().expect("in bounds");
        if !c.is_alphanumeric() {
            toks.push(Token { kind: Kind::Punct(c), ..excluded_token(base + i, base + i + c.len_utf8(), space) });
            space = false;
            i += c.len_utf8();
            continue;
        }
        let mut end = i;
        let mut prev_letter = false;
        let mut iter = chunk[i..].char_indices().peekable();
        while let Some((k, ch)) = iter.next() {
            if ch.is_alphanumeric() {
                end = i + k + ch.len_utf8();
                prev_letter = ch.is_alphabetic();
                continue;
            }
            // Combining marks (a decomposed letter that NFKC left alone) stay in the word.
            if unicode_normalization::char::is_combining_mark(ch) && end == i + k {
                end = i + k + ch.len_utf8();
                continue;
            }
            let joins = matches!(ch, '\'' | '’' | '-') && prev_letter && iter.peek().is_some_and(|(_, n)| n.is_alphabetic());
            if !joins {
                break;
            }
        }
        let word = &chunk[i..end];
        let next = chunk[end..].chars().next();
        toks.push(classify(base + i, word, next, space, langs, class));
        space = false;
        i = end;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Name,
    /// camelCase / PascalCase (X3).
    Camel,
    Other,
}

/// The shape of one hyphen piece: name-shaped is uppercase first, at least one
/// lowercase letter, inner capitals only after Mc, Mac, De, Di, La, Le, and `O'`/`D'`
/// prefixes.
fn piece_shape(piece: &str) -> Shape {
    let mut parts = piece.split(['\'', '’']);
    let first = parts.next().unwrap_or("");
    let main = match (parts.next(), parts.next()) {
        (None, _) => first,
        // O'Brien, D'Angelo: one capital letter, then a name-shaped part.
        (Some(tail), None) if first.chars().count() == 1 && first.starts_with(char::is_uppercase) => tail,
        _ => return Shape::Other,
    };
    let (mut letters, mut first_upper, mut has_lower, mut prev_lower, mut humps) = (0usize, false, false, false, 0);
    for (i, c) in main.char_indices() {
        if !c.is_alphabetic() {
            continue;
        }
        if letters == 0 {
            first_upper = c.is_uppercase();
        } else if first_upper && prev_lower && c.is_uppercase() {
            if !matches!(&main[..i], "Mc" | "Mac" | "De" | "Di" | "La" | "Le") || humps > 0 {
                return Shape::Camel;
            }
            humps += 1;
        }
        prev_lower = c.is_lowercase();
        has_lower |= prev_lower;
        letters += 1;
    }
    if letters < 2 || !first_upper || !has_lower {
        Shape::Other
    } else {
        Shape::Name
    }
}

fn classify(start: usize, word: &str, next: Option<char>, space_before: bool, langs: u8, class: LineClass) -> Token<'_> {
    let mut tok = Token { kind: Kind::Word, ..excluded_token(start, start + word.len(), space_before) };
    let first = word.chars().next().expect("non-empty word");
    // Lowercase words (most of any text) are context only: their fold and list memberships.
    if !first.is_uppercase() {
        if first.is_numeric() {
            tok.kind = Kind::Excluded;
            return tok;
        }
        tok.folded = lexicon::fold_cow(word);
        tok.lists = entry(&tok.folded);
        if tok.has(M_PARTICLE) && word.chars().nth(1).is_some() {
            tok.kind = Kind::Particle;
        }
        return tok;
    }
    tok.letters = word.chars().filter(|c| c.is_alphabetic()).count();
    // X3: digits, or a call (`foo(`).
    if word.chars().any(|c| c.is_numeric()) || next == Some('(') {
        tok.kind = Kind::Excluded;
        return tok;
    }
    // A German compound's elided first part ("Lenk- und Ruhezeiten") is a noun, not a name.
    if next == Some('-') {
        return tok;
    }
    // Possessive 's (S1): the span stops before it.
    let mut core = word;
    for suffix in ["'s", "’s"] {
        if let Some(stem) = word.strip_suffix(suffix) {
            if stem.chars().filter(|c| c.is_alphabetic()).count() >= 2 {
                core = stem;
                tok.possessive = true;
                tok.end = start + stem.len();
            }
        }
    }
    tok.folded = lexicon::fold_cow(core);
    tok.lists = entry(&tok.folded);
    tok.capitalized = true;
    let all_upper = core.chars().filter(|c| c.is_alphabetic()).all(char::is_uppercase);
    let honorific_mask = honorific_mask(tok.lists);
    // English honorifics always apply; the others in their languages.
    tok.honorific = tok.capitalized && honorific_mask & (langs | EN) != 0;
    if tok.letters == 1 {
        // "M." in French text is Monsieur, a honorific; a one-letter function word of the text
        // without a dot is that word ("Y Álvaro me contestó": second look); otherwise one capital
        // is an initial.
        let function = next != Some('.') && function_mask(tok.lists) & langs != 0;
        tok.kind = if tok.honorific || function { Kind::Word } else { Kind::Initial };
        return tok;
    }
    if all_upper {
        if tok.has(M_SUFFIX) && !matches!(tok.folded.as_ref(), "jr" | "sr") {
            tok.kind = Kind::Suffix;
            return tok;
        }
        if class != LineClass::Caps {
            // X6: an acronym.
            tok.kind = Kind::Excluded;
            return tok;
        }
    } else {
        let shapes: Vec<Shape> = core.split('-').map(piece_shape).collect();
        if shapes.contains(&Shape::Camel) {
            // X3: camelCase or PascalCase.
            tok.kind = Kind::Excluded;
            return tok;
        }
        if shapes.contains(&Shape::Other) {
            return tok;
        }
    }
    let pieces: Vec<String> = if core.contains('-') { core.split('-').map(lexicon::fold).collect() } else { Vec::new() };
    if tok.has(M_STOP) || (pieces.len() > 1 && entry(&pieces[0]) & M_PLACE_PREFIX != 0) {
        tok.kind = Kind::Stop;
        return tok;
    }
    if tok.has(M_SUFFIX) && matches!(tok.folded.as_ref(), "jr" | "sr") {
        tok.kind = Kind::Suffix;
        return tok;
    }
    if tok.honorific
        || tok.has(M_HEAD_NOUN | M_PLACE_PREFIX | M_DETERMINER | M_RELATIONAL)
        || function_mask(tok.lists) != 0
    {
        // Capitalised function and context words are not name tokens ("The", "Dear", "Herr").
        if tok.has(M_PARTICLE) {
            tok.kind = Kind::Particle;
        }
        return tok;
    }
    (tok.value, tok.genitive) = lookup_token(&tok.folded, &pieces, langs);
    // A German title or role (second look): one that is no dictionary name is a noun and never a
    // name token; one that is a name too ("Herzog") is a title after Herr or Frau (`mark_titles`).
    if langs & DE != 0 && (tok.has(M_TITLE_DE) || (tok.value.is_none() && compound_title(&tok.folded))) {
        tok.title = true;
        if tok.value.is_none() {
            return tok;
        }
    }
    // A capitalised imperative verb ("Build", "Notify") is no name token unless it is a name too
    // ("Ping"): a span never swallows a verb. Nor is a capitalised technical head
    // noun, so N0 reads it after the name ("Adam Optimizer": second look).
    if tok.value.is_none() && tok.has(M_VERB | M_CUE | M_TECH_HEAD) {
        return tok;
    }
    tok.kind = Kind::Name;
    tok
}

/// A compound German title: no dictionary name, ending in a title head with at least three
/// letters before it ("Polizeikommissarius", "Gerichtspräsident").
fn compound_title(folded: &str) -> bool {
    words_of(TITLE_HEADS_DE).any(|head| folded.len() >= head.len() + 3 && folded.ends_with(head))
}

/// The lexicon value of a name token: the key itself; a hyphenated compound whose pieces are
/// all given names (or all surnames) as one unambiguous name ("Pierre-Louis"); the German
/// genitive stem ("Jennifers", S2), with `true` for a genitive.
fn lookup_token(folded: &str, pieces: &[String], langs: u8) -> (Option<u64>, bool) {
    if pieces.len() > 1 {
        let values: Option<Vec<u64>> = pieces.iter().map(|p| lexicon::lookup(p)).collect();
        let Some(values) = values else { return (None, false) };
        let band = |v: u64, shift: u32| (v >> shift) & 3;
        let flags =
            values.iter().fold(0, |acc, v| acc | v) & (W_EN | W_DE | W_ES | W_FR | PLACE | ORG | TECH | OTHER | W_EN_COMMON);
        if values.iter().all(|v| v & GIVEN != 0) {
            // Given names joined are a name whatever their word senses ("Marie-Claire"); a
            // place, brand or tool sense still counts.
            let b = values.iter().map(|&v| band(v, GIVEN_BAND_SHIFT)).max().unwrap_or(2);
            return (Some(GIVEN | (b << GIVEN_BAND_SHIFT) | (flags & (PLACE | ORG | TECH | OTHER))), false);
        }
        // Anything else keeps every sense of its pieces ("Schwarz-Rot-Gold", "McLaren-Mercedes").
        let b = values.iter().map(|&v| band(v, SURNAME_BAND_SHIFT).max(band(v, GIVEN_BAND_SHIFT))).max().unwrap_or(2);
        return (Some(SURNAME | (b << SURNAME_BAND_SHIFT) | flags), false);
    }
    if let Some(v) = lexicon::lookup(folded) {
        return (Some(v), false);
    }
    if langs & DE != 0 && folded.len() > 3 {
        if let Some(stem) = folded.strip_suffix('s') {
            let v = lexicon::lookup(stem).filter(|v| v & (GIVEN | SURNAME) != 0);
            return (v, v.is_some());
        }
    }
    (None, false)
}

/// C2: a greeting at the start of the line ("Hi", "Good morning", "Sehr geehrte"). Its
/// tokens become plain words; returns the index after the greeting (and an optional comma).
fn mark_greeting(toks: &mut [Token<'_>]) -> Option<usize> {
    let first = toks.iter().position(|t| !t.punct("-*•>#\"'(") )?;
    for len in (1..=3).rev() {
        let Some(words) = toks.get(first..first + len) else { continue };
        if words.iter().any(|t| t.folded.is_empty()) {
            continue;
        }
        let phrase: Vec<&str> = words.iter().map(|t| t.folded.as_ref()).collect();
        if entry(&phrase.join(" ")) & M_GREETING != 0 {
            for t in &mut toks[first..first + len] {
                if t.kind == Kind::Name {
                    t.kind = Kind::Word;
                }
            }
            let mut after = first + len;
            if toks.get(after).is_some_and(|t| t.punct(",")) {
                after += 1;
            }
            return Some(after);
        }
    }
    None
}

/// Names inside a quoted title are not reported (dev tuning): a quoted phrase of three or more
/// words, title case, joined by a function word ("“Romeo and Juliet”", "\"Harry Potter and the
/// Philosopher's Stone\""). Its name tokens become plain words. A quoted name alone ("\"Jane
/// Doe\"") is no title.
fn mark_quoted_titles(toks: &mut [Token<'_>]) {
    let mut open: Option<(usize, char)> = None;
    let mut k = 0;
    while k < toks.len() {
        let Kind::Punct(c) = toks[k].kind else {
            k += 1;
            continue;
        };
        match (open, c) {
            (None, '"' | '“' | '„' | '«') => open = Some((k, c)),
            (Some((a, o)), '"' | '”' | '“' | '»') if matches!((o, c), ('"', '"') | ('“', '”') | ('„', '“') | ('«', '»')) => {
                let words: Vec<usize> = (a + 1..k).filter(|&i| !toks[i].folded.is_empty()).collect();
                let joined = words.iter().any(|&i| !toks[i].capitalized && function_mask(toks[i].lists) != 0);
                let title_case = words.iter().all(|&i| toks[i].capitalized || function_mask(toks[i].lists) != 0);
                if words.len() >= 3 && joined && title_case && toks[words[0]].capitalized {
                    for &i in &words {
                        if toks[i].kind == Kind::Name {
                            toks[i].kind = Kind::Word;
                        }
                    }
                }
                open = None;
            }
            _ => {}
        }
        k += 1;
    }
}

/// A sign-off line ("Best,", "Mit freundlichen Grüßen") (C3).
fn is_sign_off_line(line: &str) -> bool {
    if line.len() > 40 {
        return false;
    }
    let folded = lexicon::fold(line);
    let words: Vec<&str> = folded.split(|c: char| !c.is_alphabetic()).filter(|w| !w.is_empty()).collect();
    !words.is_empty() && entry(&words.join(" ")) & M_SIGN_OFF != 0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LabelKind {
    /// A person field (`Name:`, `"author":`, `Signed-off-by:`): its value is a strong context.
    Person,
    /// A generic `name:` / `nom:` / `nombre:`: a context only for a dictionary name (C4).
    Weak,
    /// A place field (`city:`, `"Ort":`): its value holds no name.
    Location,
    /// Any other key: no context; it ends the value before it.
    Other,
}

#[derive(Clone, Copy, Debug)]
struct Label {
    /// Where the key starts (line-relative from `labels_of`, absolute in `Ctx`).
    key: usize,
    /// The `:` or `=` after the key.
    colon: usize,
    /// Where the value ends (exclusive): the value is `colon + 1 .. end`.
    end: usize,
    kind: LabelKind,
    /// The key is `name` or `displayName`: in a CI section it titles a job or step.
    title: bool,
    /// A weak label's whole value is dictionary names (C4; set in `process_line`).
    names_only: bool,
}

/// The keys of the field labels before `:` or `=` on a line (C4), each with the extent of its
/// own value (a label covers its own value, never the rest of the line). A value is
/// a quoted string up to its closing quote, a bracketed array or object up to its closing
/// bracket, or else free text up to `;`, `|`, a closing bracket, the next key, or the line's end
/// (and up to `,` inside a JSON or inline object, where `,` separates members; elsewhere a
/// free-text value keeps its commas: "Attendees: Jane Doe, Will", "Name: Doe, Jane"). A key is
/// the quoted string or the words before the colon, back to `{`, `[`, `(`, `,`, `;`, `|` or the
/// line start, at most 64 bytes; a key that starts the line is read whole or by its last word
/// ("LABEL maintainer"), later keys whole. Times (`10:30`), URLs, `::` and comparison operators
/// are no keys, and nothing inside a quoted or bracketed value is a key.
fn labels_of(line: &str) -> Vec<Label> {
    let bytes = line.as_bytes();
    // Candidate keys: (key start, start of the key's last word or its opening quote, colon,
    // the key's text, whether it starts the line).
    let mut keys: Vec<(usize, usize, usize, &str, bool)> = Vec::new();
    let mut floor = 0;
    // Every `:` and `=`, found by two forward searches (memchr), not byte by byte.
    let (mut next_colon, mut next_eq) = (line.find(':'), line.find('='));
    loop {
        let c = match (next_colon, next_eq) {
            (Some(a), Some(e)) => a.min(e),
            (Some(a), None) => a,
            (None, Some(e)) => e,
            (None, None) => break,
        };
        let b = bytes[c];
        if b == b':' {
            next_colon = line[c + 1..].find(':').map(|k| c + 1 + k);
        } else {
            next_eq = line[c + 1..].find('=').map(|k| c + 1 + k);
        }
        let (prev, next) = (c.checked_sub(1).map(|i| bytes[i]), bytes.get(c + 1).copied());
        let skip = if b == b':' {
            line[c..].starts_with("://") || next == Some(b':') || prev == Some(b':')
        } else {
            matches!(next, Some(b'=' | b'>' | b'~'))
                || matches!(prev, Some(b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^'))
        };
        if skip || (prev.is_some_and(|p| p.is_ascii_digit()) && next.is_some_and(|n| n.is_ascii_digit())) {
            continue;
        }
        let lo = floor;
        floor = c + 1;
        let mut k = c;
        while k > lo && matches!(bytes[k - 1], b' ' | b'\t') {
            k -= 1;
        }
        let (start, word, text) = match bytes.get(k.wrapping_sub(1)).copied().filter(|_| k > lo) {
            Some(q @ (b'"' | b'\'')) => match line[lo..k - 1].rfind(q as char) {
                Some(open) => (lo + open, lo + open, &line[lo + open + 1..k - 1]),
                None => continue,
            },
            _ => {
                let mut w = k;
                while w > lo && (bytes[w - 1].is_ascii_alphanumeric() || matches!(bytes[w - 1], b'_' | b'-') || bytes[w - 1] >= 0x80) {
                    w -= 1;
                }
                if w == k {
                    continue;
                }
                let mut s = w;
                while s > lo && !matches!(bytes[s - 1], b'{' | b'[' | b'(' | b',' | b';' | b'|' | b'"' | b'\'') {
                    s -= 1;
                }
                (s, w, &line[s..k])
            }
        };
        let starts_line = line[..start].trim_matches(|c: char| c.is_whitespace() || "-*•>#{[,\"'`".contains(c)).is_empty();
        keys.push((start, word, c, text, starts_line));
    }
    let json = line.trim_start().starts_with(['{', '[']);
    let mut out: Vec<Label> = Vec::new();
    for (i, &(key, _, colon, text, starts_line)) in keys.iter().enumerate() {
        if out.last().is_some_and(|l| colon < l.end) {
            continue; // inside the previous value
        }
        let quoted = matches!(bytes.get(key), Some(b'"' | b'\''));
        let mut v = colon + 1;
        while v < bytes.len() && matches!(bytes[v], b' ' | b'\t') {
            v += 1;
        }
        let end = match bytes.get(v) {
            Some(&q @ (b'"' | b'\'')) => closing_quote(bytes, v, q),
            Some(b'[' | b'{') => closing_bracket(bytes, v),
            _ => {
                // Up to the next key at most, so each byte is searched once (linear).
                let next_key = keys[i + 1..].iter().find(|k| k.2 > v).map_or(bytes.len(), |k| k.1).max(v);
                bytes[v..next_key]
                    .iter()
                    .position(|&c| matches!(c, b';' | b'|' | b'}' | b']') || (c == b',' && (json || quoted)))
                    .map_or(next_key, |p| v + p)
            }
        };
        let text = text.trim_matches(|c: char| c.is_whitespace() || "-*•>#{[,\"'`".contains(c));
        let mut title = false;
        let kind = if text.is_empty() || text.len() > 64 {
            LabelKind::Other
        } else {
            let last = text.rsplit(char::is_whitespace).next().unwrap_or(text);
            let bits = label_bits(text) | if starts_line { label_bits(last) } else { 0 };
            title = bits & M_TITLE_KEY != 0;
            if bits & M_PERSON_LABEL != 0 {
                LabelKind::Person
            } else if bits & M_WEAK_LABEL != 0 {
                LabelKind::Weak
            } else if bits & M_LOCATION_LABEL != 0 {
                LabelKind::Location
            } else {
                LabelKind::Other
            }
        };
        out.push(Label { key, colon, end, kind, title, names_only: false });
    }
    out
}

/// The label-list memberships ([`PERSON_LABELS`], [`WEAK_LABELS`], [`LOCATION_LABELS`], the title
/// keys) of a key, normalised like the lists: folded, without spaces, `_`, `-` and quotes. A key
/// with anything else (digits, dots, brackets) is in none of them; an ASCII key is normalised
/// without an allocation.
fn label_bits(key: &str) -> u64 {
    label_bits_dropping(key, b"\"'")
}

/// [`label_bits`], dropping spaces, `_`, `-` and the bytes of `quotes`.
fn label_bits_dropping(key: &str, quotes: &[u8]) -> u64 {
    if key.is_ascii() {
        let mut buf = [0u8; 64];
        let mut n = 0;
        for b in key.bytes() {
            match b {
                b' ' | b'_' | b'-' => {}
                _ if quotes.contains(&b) => {}
                b'a'..=b'z' | b'A'..=b'Z' if n < buf.len() => {
                    buf[n] = b.to_ascii_lowercase();
                    n += 1;
                }
                _ => return 0,
            }
        }
        return entry(std::str::from_utf8(&buf[..n]).expect("ASCII"));
    }
    let k: String = lexicon::fold(key).chars().filter(|&c| !(matches!(c, ' ' | '_' | '-') || c.is_ascii() && quotes.contains(&(c as u8)))).collect();
    entry(&k)
}

/// The end (exclusive) of a quoted string opening at `open`: after its closing quote (a
/// backslash escapes), or the line's end.
fn closing_quote(bytes: &[u8], open: usize, quote: u8) -> usize {
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            c if c == quote => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

/// The end (exclusive) of an array or object opening at `open`: after its closing bracket
/// (strings skipped), or the line's end.
fn closing_bracket(bytes: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i = closing_quote(bytes, i, b'"');
                continue;
            }
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// CI configuration: inside a section opened by a key such as `jobs:` or `steps:`
/// (GitHub Actions, GitLab CI, Azure Pipelines, CircleCI, Drone, Bitbucket), the `name:` and
/// `displayName:` values title jobs, steps, services and environments, not people. A section
/// holds the lines indented deeper than its key, and `- ` items at its key's indent; blank and
/// comment lines keep it open. Returns whether `line` is inside one.
fn ci_section(line: &str, state: &mut DocState) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return state.ci.is_some();
    }
    let indent = line.len() - trimmed.len();
    if let Some(ci) = state.ci {
        if indent > ci || (indent == ci && trimmed.starts_with("- ")) {
            return true;
        }
        state.ci = None;
    }
    let mut key = trimmed;
    while let Some(rest) = key.strip_prefix("- ") {
        key = rest;
    }
    let key = key.trim_end();
    if key.strip_suffix(':').is_some_and(|k| contains(CI_SECTIONS, k)) {
        state.ci = Some(indent);
    }
    false
}

/// C4 for CSV/TSV: a header line with a person column switches the context on for the rows
/// below it (same delimiter, same number of cells), until a blank line. Returns the active
/// header for this line, if the line is a row.
fn csv_context(line: &str, state: &mut DocState) -> Option<CsvHeader> {
    if let Some(h) = &state.csv {
        if line.split(h.delimiter).count() == h.cells {
            return Some(h.clone());
        }
        state.csv = None;
    }
    // A header is a short line of short cells.
    if line.len() > 256 {
        return None;
    }
    for delimiter in [',', '\t', ';'] {
        if !line.contains(delimiter) {
            continue;
        }
        let cells: Vec<&str> = line.split(delimiter).collect();
        if cells.iter().all(|c| c.len() > 40) {
            continue;
        }
        let bits = |c: &str| label_bits_dropping(c.trim().trim_matches('"'), b"");
        let short = |k: &usize| cells[*k].len() <= 40;
        let person: Vec<usize> = (0..cells.len()).filter(short).filter(|&k| bits(cells[k]) & M_PERSON_LABEL != 0).collect();
        let weak: Vec<usize> = (0..cells.len()).filter(short).filter(|&k| bits(cells[k]) & M_WEAK_LABEL != 0).collect();
        if !person.is_empty() || !weak.is_empty() {
            state.csv = Some(CsvHeader { delimiter, person, weak, cells: cells.len() });
            return None;
        }
    }
    None
}

/// Candidate runs (step 5): maximal sequences of 1–5 name-shaped tokens separated by single
/// spaces, with initials, inner particles and trailing suffixes. As (first, last) indices.
fn runs(toks: &[Token<'_>], langs: u8) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if !matches!(toks[i].kind, Kind::Name | Kind::Initial) {
            i += 1;
            continue;
        }
        let start = i;
        let mut last_name: Option<usize> = None;
        let mut j = i;
        let mut count = 0;
        while j < toks.len() && count < 5 {
            let t = &toks[j];
            if j > start && !t.space_before && !(t.punct(".") && matches!(toks[j - 1].kind, Kind::Initial | Kind::Suffix)) {
                break;
            }
            let ok = match t.kind {
                Kind::Name => true,
                Kind::Initial => true,
                Kind::Punct('.') => toks[j - 1].kind == Kind::Initial || toks[j - 1].kind == Kind::Suffix,
                // A German article is a particle only after another ("von der Leyen"), never alone
                // ("dem Ulrich das Herz": second look).
                Kind::Particle => {
                    last_name.is_some()
                        && next_is_name(toks, j)
                        && !(german(langs)
                            && matches!(t.folded.as_ref(), "das" | "dem" | "den" | "der" | "des")
                            && toks[j - 1].kind != Kind::Particle)
                }
                Kind::Suffix => last_name.is_some(),
                _ => false,
            };
            if !ok {
                break;
            }
            if t.kind == Kind::Name {
                last_name = Some(j);
            }
            if !matches!(t.kind, Kind::Punct(_)) {
                count += 1;
            }
            j += 1;
            // A possessive or a German genitive ends the run ("Heidis Hand": second look), but for
            // a regnal number ("Ottos II."); so does a suffix's period ("Henri IV. Si": second look).
            if t.possessive
                || (t.genitive && !toks.get(j).is_some_and(|n| n.space_before && n.kind == Kind::Suffix))
                || (t.punct(".") && toks[j - 2].kind == Kind::Suffix)
            {
                break;
            }
        }
        match last_name {
            Some(ln) => {
                // Trailing suffixes stay; trailing initials and particles go. A suffix keeps its
                // period when it is an abbreviation's ("Jr.") or the sentence goes on ("Ludwig XIV.
                // war"), not when it ends the sentence ("Louis XI.": second look).
                let mut end = ln;
                let mut k = ln + 1;
                while k < j && matches!(toks[k].kind, Kind::Suffix | Kind::Punct('.')) {
                    let goes_on = || {
                        toks.get(k + 1).is_some_and(|n| n.space_before && (n.punct(",;") || !(n.capitalized || matches!(n.kind, Kind::Punct(_)))))
                    };
                    if toks[k].kind == Kind::Suffix
                        || (toks[k - 1].kind == Kind::Suffix && (matches!(toks[k - 1].folded.as_ref(), "jr" | "sr") || goes_on()))
                    {
                        end = k;
                    }
                    k += 1;
                }
                // A span is at most 80 bytes (S3).
                if toks[end].end - toks[start].start <= 80 {
                    out.push((start, end));
                } else {
                    out.extend((start..=end).filter(|&k| toks[k].kind == Kind::Name).map(|k| (k, k)));
                }
                i = j.max(start + 1);
            }
            None => i = j.max(start + 1),
        }
    }
    out
}

fn next_is_name(toks: &[Token<'_>], j: usize) -> bool {
    toks.get(j + 1).is_some_and(|n| n.space_before && matches!(n.kind, Kind::Name | Kind::Particle))
}

/// C7 inline lists: runs separated by `,`, `;`, `&` or and/und/y/et form a list. Returns the
/// lists of three items or more, as run indices.
fn list_items(ctx: &Ctx, runs: &[(usize, usize)]) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (k, &(a, _)) in runs.iter().enumerate() {
        let joined = k > 0 && {
            let between = &ctx.toks[runs[k - 1].1 + 1..a];
            match between {
                [t] => t.punct(",;&") || matches!(t.folded.as_ref(), "and" | "und" | "y" | "et" | "e"),
                [c, t] => c.punct(",") && matches!(t.folded.as_ref(), "and" | "und" | "y" | "et" | "e"),
                _ => false,
            }
        };
        if joined {
            groups.last_mut().expect("joined to a previous run").push(k);
        } else {
            groups.push(vec![k]);
        }
    }
    groups.retain(|g| g.len() >= 3);
    groups
}

// --- rules --------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    N1,
    N2,
    N3,
    N4,
    N5,
    N6,
    /// N6 for a lone given name mid-sentence, with its cue (amendment A2).
    N6c,
    /// N1 through a bullet list (C7 across lines).
    C7,
}

impl Rule {
    #[cfg(feature = "eval")]
    fn name(self) -> &'static str {
        match self {
            Rule::N1 => "N1",
            Rule::N2 => "N2",
            Rule::N3 => "N3",
            Rule::N4 => "N4",
            Rule::N5 => "N5",
            Rule::N6 => "N6",
            Rule::N6c => "N6c",
            Rule::C7 => "C7",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Decision {
    first: usize,
    last: usize,
    rule: Rule,
    /// S4: the honorific chain's first token, when it is part of the span.
    honorific: Option<usize>,
    /// The first token starts a sentence without a strong context: its capital is positional,
    /// so its everyday-word senses (S_l) count.
    positional: bool,
}

struct Ctx<'a> {
    text: &'a str,
    /// The line, for the title-case check, computed on first use.
    line: &'a str,
    title: std::cell::OnceCell<bool>,
    /// The offsets of the CSV delimiters on a CSV row (C4 columns), from one scan of the line.
    csv_columns: Vec<usize>,
    toks: &'a [Token<'a>],
    langs: u8,
    amb: u64,
    /// `amb` plus S_l, for a first token whose capital is positional.
    start_amb: u64,
    class: LineClass,
    /// The line's field keys with their values (C4), in line order, values disjoint.
    labels: Vec<Label>,
    greeting: Option<usize>,
    signed_off: bool,
    csv: Option<CsvHeader>,
    barriers: &'a [(usize, usize)],
    line_start: usize,
    in_fence: bool,
}

impl Ctx<'_> {
    fn class(&self, i: usize) -> Class {
        Class::of(&self.toks[i], self.amb)
    }

    fn names(&self, a: usize, b: usize) -> Vec<usize> {
        (a..=b).filter(|&k| self.toks[k].kind == Kind::Name).collect()
    }

    /// Judge a run, then its trimmed forms (step 7): without a trailing unknown token, without
    /// a leading one, then each name token alone. With `cue_rule`, a run of one given name
    /// mid-sentence needs a cue (N6); without it only to count the items of a list (C7). Outside
    /// German a trimmed form of one name token is a lone name too ("Maybe Jennifer is
    /// right" needs a cue); German text keeps the retries free of it (its "Trainer Felix").
    fn decide_run(&self, a: usize, b: usize, c7: bool, cue_rule: bool) -> Vec<Decision> {
        let names = self.names(a, b);
        // A run of one name token is a lone name (the cue rule, N6); a part of a longer run is
        // not, nor in German text a name whose run a genitive or an article cut short: it was
        // judged as a retry of the longer run before (second look).
        let cut = german(self.langs) && self.cut_after(b);
        if let Some(d) = self.decide(a, b, c7, cue_rule && names.len() == 1 && !cut) {
            return vec![d];
        }
        // Without a dictionary token only a strong context (N1) can accept any part, and a part
        // has the run's own context or a weaker one, except a field label or CSV column (C4),
        // which also holds for a shorter part of a run too long for N1: nothing left to try.
        if names.iter().all(|&k| self.toks[k].value.is_none()) && (names.len() <= 4 || !self.c4(a, b)) {
            return Vec::new();
        }
        // A run N0 rejects as a whole (a place, an institution, a curated phrase) is not
        // retried in pieces.
        if names.len() < 2 || self.n0(a, b, names.len()) {
            return Vec::new();
        }
        let unknown = |k: usize| self.toks[k].value.is_none();
        let (first, last) = (names[0], names[names.len() - 1]);
        let mut tries: Vec<(usize, usize)> = Vec::new();
        if unknown(last) {
            tries.push((a, names[names.len() - 2]));
        }
        if unknown(first) {
            tries.push((names[1], b));
        }
        if unknown(first) && unknown(last) && names.len() > 2 {
            tries.push((names[1], names[names.len() - 2]));
        }
        // The parts on either side of a lowercase particle: "Pull Request von Anna Lange" is
        // a phrase, then a name.
        for k in a..=b {
            if self.toks[k].kind == Kind::Particle && !self.toks[k].capitalized {
                if k < b {
                    tries.push((k + 1, b));
                }
                if k > a {
                    tries.push((a, k - 1));
                }
            }
        }
        let strict = cue_rule && (self.langs & DE == 0 || self.langs == ALL);
        for (s, e) in tries {
            if let Some(d) = self.decide(s, e, c7, strict && self.names(s, e).len() == 1) {
                return vec![d];
            }
        }
        // Each token alone, with its initials before it and suffixes after it (a particle
        // belongs to a full name only: "la Francia de Luis XIV" is not "de Luis").
        names.iter().filter_map(|&k| self.decide(self.single_start(a, k), self.single_end(k, b), c7, strict)).collect()
    }

    /// The run ends at `b` only because a German genitive or article ends it, before a name-shaped
    /// word that would have joined it ("Heidis Hand", "Gregor das Kriechen").
    fn cut_after(&self, b: usize) -> bool {
        let next = |k: usize| self.toks.get(k).filter(|t| t.space_before);
        let article = |t: &Token| t.kind == Kind::Particle && matches!(t.folded.as_ref(), "das" | "dem" | "den" | "der" | "des");
        if self.toks[b].genitive {
            return next(b + 1).is_some_and(|t| t.kind == Kind::Name);
        }
        next(b + 1).is_some_and(article) && next(b + 2).is_some_and(|t| t.kind == Kind::Name)
    }

    /// The first token of name token `k` alone: its initials.
    fn single_start(&self, a: usize, k: usize) -> usize {
        let mut s = k;
        while s > a && matches!(self.toks[s - 1].kind, Kind::Initial | Kind::Punct('.')) {
            s -= 1;
        }
        while self.toks[s].kind == Kind::Punct('.') {
            s += 1;
        }
        s
    }

    /// The last token of name token `k` alone: its suffixes.
    fn single_end(&self, k: usize, b: usize) -> usize {
        let mut e = k;
        while e < b && (self.toks[e + 1].kind == Kind::Suffix || (self.toks[e + 1].punct(".") && self.toks[e].kind == Kind::Suffix)) {
            e += 1;
        }
        e
    }

    /// The decision table N0–N6 for the candidate `a..=b`; the first rule that matches decides.
    fn decide(&self, a: usize, b: usize, c7: bool, lone: bool) -> Option<Decision> {
        let names = self.names(a, b);
        let n = names.len();
        if n == 0 || self.n0(a, b, n) {
            return None;
        }
        // A place field's value is a place.
        if self.label_at(self.toks[a].start).is_some_and(|l| l.kind == LabelKind::Location) {
            return None;
        }
        let mut classes: Vec<Class> = names.iter().map(|&k| self.class(k)).collect();
        let caps = self.class == LineClass::Caps;
        let german = self.langs & DE != 0;
        let honorific = self.c1(a);
        let field = self.c4(a, b) || self.c5(b);
        let strong = if caps { field } else { honorific.is_some() || field || self.c2(a, b) || self.c3(a, b) || self.c6(a) || c7 };
        // Without a strong context, a lone word opening a sentence is capitalised whatever it is:
        // there an everyday word ("Frank feedback…") is ambiguous (S_l). In a longer run the next
        // capital is evidence ("Frank Miller"), and a bare word opening a sentence takes no
        // possessive ("Frank's notes").
        let positional = !strong && !caps && n == 1 && names[0] == a && !self.toks[a].possessive && self.sentence_start(a);
        if positional {
            classes[0] = Class::of(&self.toks[a], self.start_amb);
        }
        let accept = |rule: Rule, honorific: Option<usize>| Some(Decision { first: a, last: b, rule, honorific, positional });
        if self.in_fence && !field {
            return None;
        }
        // N1: a strong context.
        if strong && n <= 4 {
            if n == 1 && classes[0].known && classes[0].ambiguous {
                // An ambiguous single only under a honorific, which joins the span (S4).
                return match honorific {
                    Some(h) if !caps => accept(Rule::N1, Some(h)),
                    _ => None,
                };
            }
            // German nouns are capitalised: there an unknown single needs a honorific or a
            // sign-off ("Hallo Welt", "Liebe Grüße" are not names).
            let unknown_single = n == 1 && !classes[0].known;
            if !(unknown_single && german && honorific.is_none() && !self.c3(a, b)) {
                return accept(Rule::N1, None);
            }
        }
        if caps {
            // All-caps lines: N0, N1 (C4/C5) and N4 only.
            return (n >= 2 && classes.iter().all(|c| c.g_plus() || c.s_plus())).then(|| accept(Rule::N4, None)).flatten();
        }
        // N2: an unambiguous given name first, then any name tokens (in German text, dictionary
        // names only: an unknown capitalised word there is usually a noun).
        if n >= 2 && classes[0].g_plus() && classes[1..].iter().all(|c| c.known || !german) {
            return accept(Rule::N2, None);
        }
        // N3: an ambiguous given name and an unambiguous surname last, with no particle between
        // ("la Francia de Luis" is a prepositional phrase).
        let particles = (a..=b).any(|k| self.toks[k].kind == Kind::Particle);
        if n >= 2 && classes[0].given && classes[0].ambiguous && classes[n - 1].s_plus() && !particles {
            return accept(Rule::N3, None);
        }
        // N4: every token an unambiguous dictionary name. A first given name whose only other
        // sense is a tool or assistant (TECH: "Jules", "Hugo") counts here too: TECH guards a
        // lone use, not a full name ("Jules Verne").
        let tech_only = |k: usize| {
            let v = self.toks[names[k]].value.unwrap_or(0);
            k == 0 && v & GIVEN != 0 && v & self.amb == TECH
        };
        if n >= 2 && classes.iter().enumerate().all(|(k, c)| c.g_plus() || c.s_plus() || tech_only(k)) {
            return accept(Rule::N4, None);
        }
        // N5: an unknown first token and an unambiguous surname, mid-sentence, in running text
        // (not a title-case line).
        if (2..=3).contains(&n)
            && !classes[0].known
            && classes[n - 1].s_plus()
            && !german
            && !self.sentence_start(a)
            && !*self.title.get_or_init(|| is_title_line(self.line))
        {
            return accept(Rule::N5, None);
        }
        // N6: one unambiguous given name of three letters or more. A surname alone needs a
        // context (dev tuning: alone it was a place, company or word more often than a name).
        // A lone given name mid-sentence needs a cue as well (decided 2026-10-05, amendment A2:
        // precision first): "email Jennifer", not "I think Jennifer is right".
        if n == 1 && classes[0].g_plus() && self.toks[names[0]].letters >= 3 {
            if !lone || self.sentence_start(a) {
                return accept(Rule::N6, None);
            }
            if (a..=b).any(|k| self.toks[k].kind == Kind::Suffix) || self.cue(a) {
                return accept(Rule::N6c, None);
            }
        }
        None
    }

    /// N0: place prefixes, locative prepositions, place/organisation/technical head nouns and
    /// curated non-person phrases.
    fn n0(&self, a: usize, b: usize, n: usize) -> bool {
        let toks = self.toks;
        // The word before (skipping an abbreviation dot) and after (skipping a lone apostrophe).
        let mut p = a;
        while p > 0 && toks[p - 1].punct(".") {
            p -= 1;
        }
        let before = p.checked_sub(1).map(|k| &toks[k]);
        if before.is_some_and(|t| t.capitalized && t.has(M_PLACE_PREFIX)) {
            return true;
        }
        // A place prefix that ends the line before ("la velada de San\nJuan": second look).
        if p == 0 && self.place_prefix_ends_previous_line() {
            return true;
        }
        if n == 1 && before.is_some_and(|t| !t.capitalized && t.has(M_LOCATIVE)) {
            return true;
        }
        // A month name in a date (second look).
        if n == 1 && (a..=b).any(|k| toks[k].kind == Kind::Name && toks[k].has(M_MONTH)) && self.date(a, b) {
            return true;
        }
        // An eponym after its head noun: "algoritmo de Dijkstra", "Satz von Bayes", "law of Moore".
        if before.is_some_and(|t| t.has(M_EPONYM_PREPOSITION)) && p >= 2 && toks[p - 2].has(M_HEAD_NOUN) {
            return true;
        }
        let mut q = b + 1;
        while q < toks.len() && toks[q].punct("'’") {
            q += 1;
        }
        if let Some(t) = toks.get(q).filter(|t| t.space_before) {
            // An eponym: a technical head noun after the name, possessive or not ("Floyd's
            // algorithm", "Murphy's law"). It decides before the possessive does.
            if t.has(M_TECH_HEAD) || (!t.capitalized && t.has(M_LOWER_HEAD)) {
                return true;
            }
            if t.has(M_HEAD_NOUN) {
                // After a possessive, a lone given name is a person ("Jennifer's house").
                let lone_given = toks[b].possessive && n == 1 && toks[b].value.is_some_and(|v| v & GIVEN != 0);
                if !lone_given {
                    return true;
                }
            }
        }
        // A club or company marker right before ("FC Carl Zeiss Jena"), read even when the
        // marker itself is an excluded acronym.
        if p > 0 && toks[p - 1].has(M_ORG_PREFIX) {
            return true;
        }
        false
    }

    /// The previous line (right before this one, no blank line between) ends in a capitalised
    /// place prefix ("San", "Saint"). Reads at most its last 16 letters.
    fn place_prefix_ends_previous_line(&self) -> bool {
        let Some(prev) = self.text[..self.line_start].strip_suffix('\n') else { return false };
        let prev = prev.trim_end_matches([' ', '\t', '\r']);
        let Some((i, _)) = prev.char_indices().rev().take_while(|(_, c)| c.is_alphabetic()).take(16).last() else { return false };
        let word = &prev[i..];
        word.starts_with(char::is_uppercase) && entry(&lexicon::fold(word)) & M_PLACE_PREFIX != 0
    }

    /// A date around a month name `a..=b`: a day number before it, with its dot and an "of" or
    /// "de" ("am 8. Julius", "the 4th of August", "8 de Julio"); a number after it, through a
    /// comma ("Julius 1848", "August 5, 1990"); or Anfang, Mitte, Ende, early, late or mid before it.
    fn date(&self, a: usize, b: usize) -> bool {
        let toks = self.toks;
        let digits = |t: &Token| {
            let s = &self.text[t.start..t.end];
            (t.kind == Kind::Excluded).then(|| (s, s.bytes().take_while(u8::is_ascii_digit).count()))
        };
        // A day: one or two digits with an ordinal ending of up to three letters ("8", "4th", "8ten").
        let day = |t: &Token| {
            digits(t).is_some_and(|(s, d)| (1..=2).contains(&d) && s.len() - d <= 3 && s[d..].bytes().all(|c| c.is_ascii_alphabetic()))
        };
        let mut k = a;
        if k > 0 && toks[k - 1].punct(".") {
            k -= 1;
        }
        if k > 0 && matches!(toks[k - 1].folded.as_ref(), "of" | "de") {
            k -= 1;
        }
        if k > 0 && day(&toks[k - 1]) {
            return true;
        }
        // "Mitte Junius", "early June"; "Im Junius" at a sentence start (a lowercase "im"
        // is a locative already).
        if a > 0 && matches!(toks[a - 1].folded.as_ref(), "anfang" | "mitte" | "ende" | "early" | "late" | "mid" | "im" | "in" | "am") {
            return true;
        }
        let mut q = b + 1;
        if toks.get(q).is_some_and(|t| t.punct(",")) {
            q += 1;
        }
        toks.get(q).is_some_and(|t| digits(t).is_some_and(|(s, d)| (1..=4).contains(&d) && d == s.len()))
    }

    /// A sentence start (step 5): after `.`, `!`, `?`, `;`, a `:` that ends no field key, a line
    /// start or a list bullet.
    fn sentence_start(&self, a: usize) -> bool {
        let mut k = a;
        // A sentence adverb or a one-letter conjunction that opens the sentence leaves the name at
        // its start ("Da Reinhard nicht antwortete", "Y Álvaro me contestó": second look).
        if let Some(p) = k.checked_sub(1).map(|p| &self.toks[p]) {
            let opener = p.capitalized
                && matches!(p.kind, Kind::Word | Kind::Particle)
                && ((self.langs & DE != 0 && p.has(M_ADVERB_DE)) || (p.letters == 1 && function_mask(p.lists) & self.langs != 0));
            if opener {
                k -= 1;
            }
        }
        while k > 0 && self.toks[k - 1].punct("\"'“”‘’([{*#>•-–—") {
            k -= 1;
        }
        if k == 0 {
            return true;
        }
        let prev = &self.toks[k - 1];
        if prev.punct(":") {
            // After a field key (`Note:`, `"city":`) the capital is the value's.
            let at = prev.start;
            return self.labels.binary_search_by_key(&at, |l| l.colon).is_err();
        }
        if prev.punct("!?;") {
            return true;
        }
        if prev.punct(".") {
            // Not after an initial or an abbreviated honorific ("Dr. Okonkwo").
            return !(k >= 2 && (self.toks[k - 2].honorific || self.toks[k - 2].kind == Kind::Initial));
        }
        false
    }

    /// The cue of a lone given name mid-sentence (N6, amendment A2): a possessive ("Jennifer's
    /// notes"); a code comment's owner ("TODO(Luis)"); a verb right after it ("Jennifer
    /// told us", "Felix fragen"); or a communication or addressing verb right before it,
    /// possibly through up to two link words ("email Jennifer", "send it to Jennifer",
    /// "pregúntale a Ana", "dis à Inès").
    fn cue(&self, a: usize) -> bool {
        // A possessive ("Jennifer's notes"; not the German genitive -s of S2, which dev showed
        // to be a noun more often: "Remis", "Pios").
        if self.toks[a].possessive {
            return true;
        }
        // A code comment's owner: "TODO(Luis):", "FIXME(Ana)".
        let before = self.text[self.line_start..self.toks[a].start].trim_end_matches(' ').as_bytes();
        let ends = |tag: &[u8]| before.len() >= tag.len() && before[before.len() - tag.len()..].eq_ignore_ascii_case(tag);
        if ends(b"todo(") || ends(b"fixme(") {
            return true;
        }
        if self.toks.get(a + 1).is_some_and(|n| n.space_before && n.has(M_CUE_AFTER)) {
            return true;
        }
        let mut k = a;
        for _ in 0..=CUE_LINKS_MAX {
            let Some(p) = k.checked_sub(1) else { return false };
            let t = &self.toks[p];
            if t.has(M_CUE) {
                return true;
            }
            if !t.has(M_CUE_LINK) {
                return false;
            }
            k = p;
        }
        false
    }

    /// C1: a honorific (chain) directly before; returns the chain's first token.
    fn c1(&self, a: usize) -> Option<usize> {
        let mut k = a;
        let mut first = None;
        loop {
            let mut p = k;
            if p > 0 && self.toks[p - 1].punct(".") {
                p -= 1;
            }
            match p.checked_sub(1).map(|i| &self.toks[i]) {
                Some(t) if t.honorific && matches!(t.kind, Kind::Word | Kind::Initial | Kind::Suffix) => {
                    first = Some(p - 1);
                    k = p - 1;
                }
                _ => return first,
            }
            if a - k > 6 {
                return first;
            }
        }
    }

    /// C2: a greeting starts the line, then the run, then `,` `!` `:` or the line's end.
    fn c2(&self, a: usize, b: usize) -> bool {
        let Some(after) = self.greeting else { return false };
        let mut k = after;
        while k < a && (self.toks[k].honorific || self.toks[k].punct(".")) {
            k += 1;
        }
        k == a && self.toks.get(b + 1).is_none_or(|t| t.punct(",!:"))
    }

    /// C3: the run alone on a line after a sign-off line, or after a sign-off and a comma.
    fn c3(&self, a: usize, b: usize) -> bool {
        let rest_empty = self.toks[b + 1..].iter().all(|t| t.punct(".,!"));
        if !rest_empty {
            return false;
        }
        let before = &self.toks[..a];
        if before.iter().all(|t| t.punct("-–—~")) {
            return self.signed_off;
        }
        // "Thanks, Jennifer" / "Best regards, Jennifer".
        if let Some((comma, words)) = before.split_last() {
            if comma.punct(",") && !words.is_empty() && words.iter().all(|t| !t.folded.is_empty()) {
                let phrase: Vec<&str> = words.iter().map(|t| t.folded.as_ref()).collect();
                return entry(&phrase.join(" ")) & M_SIGN_OFF != 0;
            }
        }
        false
    }

    /// C4: a person label before the run on this line (weak labels need a dictionary name and
    /// no STOP or TECH token in the value), or a CSV person column.
    fn c4(&self, a: usize, b: usize) -> bool {
        if let Some(l) = self.label_at(self.toks[a].start) {
            match l.kind {
                LabelKind::Person => return true,
                LabelKind::Weak => return l.names_only,
                LabelKind::Location | LabelKind::Other => {}
            }
        }
        if let Some(h) = &self.csv {
            // The delimiters before the run, from one scan of the line (it was
            // counted from the line start for every run).
            let column = self.csv_columns.partition_point(|&d| d < self.toks[a].start);
            if h.person.contains(&column) {
                return true;
            }
            if h.weak.contains(&column) {
                return (a..=b).any(|k| self.toks[k].value.is_some());
            }
        }
        false
    }

    /// The field label whose value holds byte `at`.
    fn label_at(&self, at: usize) -> Option<&Label> {
        let i = self.labels.partition_point(|l| l.colon < at).checked_sub(1)?;
        let l = &self.labels[i];
        (at < l.end).then_some(l)
    }

    /// C5: followed by `<address>` or `(address)` (an email barrier).
    fn c5(&self, b: usize) -> bool {
        let rest = &self.text[self.toks[b].end..];
        let skipped = rest.len() - rest.trim_start_matches([' ', '\t']).len();
        let at = self.toks[b].end + skipped;
        if !matches!(self.text[at..].chars().next(), Some('<' | '(')) {
            return false;
        }
        let k = self.barriers.partition_point(|&(s, _)| s < at + 1);
        self.barriers.get(k).is_some_and(|&(s, e)| s == at + 1 && self.text[s..e].contains('@'))
    }

    /// C6: a relational noun right before, after a possessive determiner ("my colleague").
    fn c6(&self, a: usize) -> bool {
        let Some(noun) = a.checked_sub(1) else { return false };
        if !self.toks[noun].has(M_RELATIONAL) {
            return false;
        }
        (noun.saturating_sub(3)..noun).any(|k| self.toks[k].has(M_DETERMINER))
    }

    /// The spans of a decision (S1, S4, S5): one per part when every part is an unambiguous
    /// dictionary name, otherwise one for the whole name. A part is a name token with the
    /// initials and particles before it and the suffixes after it.
    fn spans(&self, d: &Decision) -> Vec<(usize, usize)> {
        let toks = self.toks;
        if let Some(h) = d.honorific {
            return vec![(toks[h].start, toks[d.last].end)];
        }
        let names = self.names(d.first, d.last);
        let class = |k: usize| if d.positional && k == d.first { Class::of(&toks[k], self.start_amb) } else { self.class(k) };
        if !names.iter().all(|&k| class(k).unambiguous()) {
            return vec![(toks[d.first].start, toks[d.last].end)];
        }
        let mut out = Vec::new();
        let mut part: Option<usize> = None;
        let mut k = d.first;
        while k <= d.last {
            match toks[k].kind {
                Kind::Initial | Kind::Particle => {
                    part.get_or_insert(k);
                }
                Kind::Name => {
                    let s = part.take().unwrap_or(k);
                    let mut e = k;
                    while e < d.last
                        && (toks[e + 1].kind == Kind::Suffix || (toks[e + 1].punct(".") && toks[e].kind == Kind::Suffix))
                    {
                        e += 1;
                    }
                    out.push((toks[s].start, toks[e].end));
                    k = e;
                }
                _ => {}
            }
            k += 1;
        }
        out
    }
}
