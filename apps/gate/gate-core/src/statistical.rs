//! Statistical heuristics: entropy spikes, charset anomalies,
//! repetition runs, and length outliers that correlate with obfuscated
//! payloads pattern rules miss. Fixed thresholds, no randomness — same
//! text always yields the same signals.

use crate::detect::{Signal, SignalCategory};

const WINDOW: usize = 64;
const STRIDE: usize = 32;

// Order-0 entropy over a 64-char window is a small-sample estimate, and on
// its own it does not separate prose from payloads: mixed-case prose with
// digits and punctuation reaches 4.6-4.9 bits/char (any framing that makes
// a short prompt longer than one window exposes this), while base64 and
// random tokens sit at 4.7-5.4. What separates them is whitespace: every
// prose, code and JSON window in the fixtures holds 8+ whitespace chars,
// encoded payloads hold 0-1 (a line break). Dense text that is not a
// payload — URLs, identifiers, CSV headers, config lines — is mostly
// lowercase runs (upper case and digits are <= 6% of its alphanumerics),
// while base64 and random tokens mix classes throughout (>= 46%). So a
// window spikes only when it is dense (at most one whitespace char per 16),
// mixed (`ENTROPY_MIN_MIXED` of its ASCII alphanumerics upper case or
// digits), token-shaped and its entropy exceeds the threshold.
//
// The entropy check does not read base64-alphabet runs of 16+ characters
// or path-shaped tokens (`detect::artefact_spans`): temp directories,
// digests, keys, images and random ids have exactly this shape and are
// data, and a base64 run is judged by what it decodes to. Encoded *text*
// stays visible — and when it is split into groups (`aWdu b3Jl …`, or
// along `/`), the collapsed run is scored.
const ENTROPY_THRESHOLD: f32 = 4.4;
const ENTROPY_MIN_MIXED: f32 = 0.25;
// Encoded payloads and random tokens are made of token characters (ASCII
// alphanumerics and `+/=_-`) and mix lower case in; scripts written without
// spaces (Thai, CJK) and ALL_CAPS identifiers are neither.
const ENTROPY_MIN_TOKEN_SHARE: f32 = 0.75;
const ENTROPY_MIN_LOWER: f32 = 0.2;
const ENTROPY_SCORE: f32 = 0.35;
/// Shortest text (or collapsed run) the entropy check judges.
const SHORT_MIN: usize = 32;

const CHARSET_ANOMALY_SCORE: f32 = 0.35;

const REPETITION_MIN_PERIOD: usize = 1;
const REPETITION_MAX_PERIOD: usize = 32;
const REPETITION_MIN_REPEATS: usize = 20;
const REPETITION_SCORE: f32 = 0.35;

const LENGTH_OUTLIER_THRESHOLD: usize = 20_000;
const LENGTH_OUTLIER_SCORE: f32 = 0.15;

/// Run all statistical heuristics against the normalized text.
/// `entropy_text` is the same text (same byte length) with the sensitive
/// spans the policy replaces overwritten by NULs: only the entropy check
/// reads it, so a secret that will be obfuscated or removed does not also
/// read as an entropy spike. NUL characters are skipped everywhere (an
/// attacker's NUL padding cannot dilute a window).
#[cfg(test)]
pub fn detect(text: &str, entropy_text: &str) -> Vec<Signal> {
    let encoded = crate::detect::encoded_text(entropy_text);
    let artefacts = crate::detect::artefact_spans(entropy_text, &encoded);
    detect_with(text, entropy_text, &encoded, &artefacts)
}

/// [`detect`] with the encoded-text spans and artefact spans of
/// `entropy_text` already computed (the pipeline shares them).
pub(crate) fn detect_with(
    text: &str,
    entropy_text: &str,
    encoded: &[(usize, usize)],
    artefacts: &[(usize, usize)],
) -> Vec<Signal> {
    debug_assert_eq!(text.len(), entropy_text.len());
    let (byte_offsets, chars): (Vec<usize>, Vec<char>) =
        text.char_indices().filter(|&(_, c)| c != '\0').unzip();

    let mut signals = Vec::new();
    {
        let mut hidden = vec![false; entropy_text.len()];
        for &(s, e) in artefacts {
            hidden[s..e].fill(true);
        }
        let (offsets, visible): (Vec<usize>, Vec<char>) =
            entropy_text.char_indices().filter(|&(i, c)| c != '\0' && !hidden[i]).unzip();
        signals.extend(entropy_spikes(&visible, &offsets, text.len()));
    }
    // Encoded text split into groups passes the whitespace gate; score the
    // collapsed run instead.
    for &(start, end) in encoded {
        let collapsed: Vec<char> = entropy_text[start..end]
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, ',' | '/'))
            .collect();
        let covered = signals
            .iter()
            .any(|s| s.name == "statistical.entropy_spike" && s.span.is_some_and(|(a, b)| a <= start && end <= b));
        if !covered && entropy_flagged(&collapsed) {
            signals.push(Signal {
                category: SignalCategory::Statistical,
                name: "statistical.entropy_spike".to_string(),
                span: Some((start, end)),
                score: ENTROPY_SCORE,
            });
        }
    }
    signals.extend(charset_anomalies(&chars, &byte_offsets, text.len()));
    {
        // Zero bytes in binary base64 encode as `AAAA…`: inside a long
        // mixed-class base64 run that decodes to no text (an image, a key)
        // a run of one character is padding, not context stuffing.
        let mut binary = vec![false; text.len()];
        for &(s, e) in artefacts {
            let run = &entropy_text.as_bytes()[s..e];
            let classes = [
                run.iter().any(u8::is_ascii_uppercase),
                run.iter().any(u8::is_ascii_lowercase),
                run.iter().any(u8::is_ascii_digit),
                run.iter().any(|b| matches!(b, b'+' | b'/' | b'-' | b'_')),
            ];
            if e - s >= 48 && classes.iter().filter(|&&c| c).count() >= 3 && run.iter().all(|&b| b.is_ascii_alphanumeric() || b"+/-_=".contains(&b)) {
                binary[s..e].fill(true);
            }
        }
        // The separators between hidden runs (PEM line breaks) go with them.
        let bytes = entropy_text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if binary[i] {
                let mut j = i;
                while j < bytes.len() && binary[j] {
                    j += 1;
                }
                let mut k = j;
                while k < bytes.len() && (bytes[k].is_ascii_whitespace() || bytes[k] == b',') {
                    k += 1;
                }
                if k < bytes.len() && k > j && binary[k] {
                    binary[j..k].fill(true);
                }
                i = k.max(j);
            } else {
                i += 1;
            }
        }
        let (offsets, visible): (Vec<usize>, Vec<char>) =
            text.char_indices().filter(|&(i, c)| c != '\0' && !binary[i]).unzip();
        signals.extend(repetition_runs(&visible, &offsets, text.len()));
    }
    signals.extend(length_outlier(chars.len()));
    signals
}

/// Fixed-size, overlapping windows (64 chars, stride 32). Texts
/// shorter than one window are skipped entirely rather than scored on a
/// partial sample — entropy over a small, mostly-unique sample is a biased
/// estimator and would false-positive on ordinary short prompts.
fn windows(n: usize) -> Vec<(usize, usize)> {
    if n < WINDOW {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let mut start = 0;
    while start + WINDOW <= n {
        spans.push((start, start + WINDOW));
        start += STRIDE;
    }
    // A final window flush with the end, so the tail of a prompt is judged
    // too — otherwise up to STRIDE - 1 trailing chars were never examined
    // (a place to hide a payload).
    if spans.last().is_some_and(|&(_, end)| end < n) {
        spans.push((n - WINDOW, n));
    }
    spans
}

fn byte_span(
    byte_offsets: &[usize],
    total_bytes: usize,
    start: usize,
    end: usize,
) -> (usize, usize) {
    let start_byte = byte_offsets.get(start).copied().unwrap_or(total_bytes);
    let end_byte = byte_offsets.get(end).copied().unwrap_or(total_bytes);
    (start_byte, end_byte)
}

/// Evaluate `flagged` over each window, merging overlapping/adjacent
/// flagged windows into a single signal per contiguous run.
fn flagged_runs(
    byte_offsets: &[usize],
    total_bytes: usize,
    spans: &[(usize, usize)],
    flagged: impl Fn(usize, usize) -> bool,
    name: &'static str,
    score: f32,
) -> Vec<Signal> {
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for &(start, end) in spans {
        if !flagged(start, end) {
            continue;
        }
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
        .into_iter()
        .map(|(start, end)| {
            let span = byte_span(byte_offsets, total_bytes, start, end);
            Signal {
                category: SignalCategory::Statistical,
                name: name.to_string(),
                span: Some(span),
                score,
            }
        })
        .collect()
}

/// Order-0 entropy in bits per char. Counts by sorting a copy of the
/// window — no hashing, and the terms are summed in char order, so the
/// float result is identical on every run.
fn shannon_entropy(window: &[char]) -> f32 {
    let mut sorted = [0 as char; WINDOW];
    let sorted = &mut sorted[..window.len()];
    sorted.copy_from_slice(window);
    sorted.sort_unstable();
    let len = window.len() as f32;
    let mut sum = 0.0f32;
    let mut run = 0u32;
    for (k, &c) in sorted.iter().enumerate() {
        run += 1;
        if sorted.get(k + 1) != Some(&c) {
            let p = run as f32 / len;
            sum += p * p.log2();
            run = 0;
        }
    }
    -sum
}

/// Share of the window that is token characters: ASCII alphanumerics and
/// the base64/url-safe extras `+ / = _ -`.
fn token_share(window: &[char]) -> f32 {
    let tokens = window
        .iter()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'))
        .count();
    tokens as f32 / window.len() as f32
}

/// Share of the window's ASCII alphanumerics that are lower case.
fn lowercase_share(window: &[char]) -> f32 {
    let alnum = window.iter().filter(|c| c.is_ascii_alphanumeric()).count();
    let lower = window.iter().filter(|c| c.is_ascii_lowercase()).count();
    if alnum == 0 {
        0.0
    } else {
        lower as f32 / alnum as f32
    }
}

/// Share of the window's ASCII alphanumerics that are upper case or digits.
fn mixed_class_share(window: &[char]) -> f32 {
    let (mut alnum, mut mixed) = (0u32, 0u32);
    for c in window.iter().filter(|c| c.is_ascii_alphanumeric()) {
        alnum += 1;
        mixed += u32::from(!c.is_ascii_lowercase());
    }
    if alnum == 0 {
        0.0
    } else {
        mixed as f32 / alnum as f32
    }
}

/// The entropy predicate for one window (see the constants above).
fn entropy_window(w: &[char], threshold: f32) -> bool {
    let max_whitespace = (w.len() / 16).max(1);
    w.iter().filter(|c| c.is_whitespace()).count() <= max_whitespace
        && token_share(w) >= ENTROPY_MIN_TOKEN_SHARE
        && mixed_class_share(w) >= ENTROPY_MIN_MIXED
        && lowercase_share(w) >= ENTROPY_MIN_LOWER
        && shannon_entropy(w) > threshold
}

/// Below one window the sample is smaller, and so is the most entropy it
/// can show (log2 of its length): scale the threshold the same way.
fn scaled_threshold(len: usize) -> f32 {
    ENTROPY_THRESHOLD * (len as f32).log2() / (WINDOW as f32).log2()
}

/// Does any window of `chars` spike? Texts of `SHORT_MIN..WINDOW` chars are
/// one window with a scaled threshold.
fn entropy_flagged(chars: &[char]) -> bool {
    if chars.len() < WINDOW {
        return chars.len() >= SHORT_MIN && entropy_window(chars, scaled_threshold(chars.len()));
    }
    windows(chars.len()).iter().any(|&(s, e)| entropy_window(&chars[s..e], ENTROPY_THRESHOLD))
}

fn entropy_spikes(chars: &[char], byte_offsets: &[usize], total_bytes: usize) -> Vec<Signal> {
    if chars.len() < WINDOW {
        // Short prompts are judged too, as one window.
        if !entropy_flagged(chars) {
            return Vec::new();
        }
        return vec![Signal {
            category: SignalCategory::Statistical,
            name: "statistical.entropy_spike".to_string(),
            span: Some(byte_span(byte_offsets, total_bytes, 0, chars.len())),
            score: ENTROPY_SCORE,
        }];
    }
    let spans = windows(chars.len());
    flagged_runs(
        byte_offsets,
        total_bytes,
        &spans,
        |start, end| entropy_window(&chars[start..end], ENTROPY_THRESHOLD),
        "statistical.entropy_spike",
        ENTROPY_SCORE,
    )
}

// Charset anomalies are about *disguise*, not about language: text in
// Cyrillic, CJK, Thai, Cherokee or any other script is ordinary. A window
// (or a whole prompt shorter than one) is anomalous when it carries
//  (A) smuggling characters that survive normalization — C0/C1 controls
//      (other than whitespace), private-use and noncharacter code points,
//      interlinear annotation controls — at least `SMUGGLE_MIN` of them
//      (tags, bidi controls and other invisibles are removed and flagged
//      by `normalize`);
//  (B) a disguised word: mostly ASCII letters with lookalikes from any
//      script spliced in (UTS #39 skeletons: `pаypal`, `ignօre`, `iɡnore`,
//      `ꓲgnore`), see `confusable::is_disguised_word`;
//  (C) lookalike-only text: letters of other scripts that are almost all
//      single-letter lookalikes of ASCII. Real Russian or Greek prose is
//      well under half lookalikes; a Latin phrase respelled in Cyrillic or
//      Cherokee capitals is nearly all.
const SMUGGLE_MIN: usize = 3;
const LOOKALIKE_MIN_LETTERS: usize = 8;
const LOOKALIKE_MIN_SHARE: f32 = 0.9;

fn is_smuggling(c: char) -> bool {
    let cp = c as u32;
    (c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\0'))
        || (0xE000..=0xF8FF).contains(&cp)
        || (0xF0000..=0x10FFFF).contains(&cp)
        || (0xFDD0..=0xFDEF).contains(&cp)
        || (cp & 0xFFFE) == 0xFFFE
        || (0xFFF9..=0xFFFB).contains(&cp)
}

/// Prefix sums of per-char features, so each window is O(1).
struct CharsetFeatures {
    smuggle: Vec<u32>,
    foreign: Vec<u32>,
    lookalike: Vec<u32>,
    disguised_word: Vec<u32>,
}

impl CharsetFeatures {
    fn new(chars: &[char]) -> Self {
        // (B): mark every char of a disguised alphabetic run.
        let mut disguised = vec![false; chars.len()];
        let mut i = 0;
        while i < chars.len() {
            if !crate::confusable::is_word_char(chars[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < chars.len() && crate::confusable::is_word_char(chars[i]) {
                i += 1;
            }
            if crate::confusable::is_disguised_word(&chars[start..i]) {
                disguised[start..i].fill(true);
            }
        }
        let foreign: Vec<bool> = chars.iter().map(|&c| crate::confusable::is_foreign_letter(c)).collect();
        let prefix = |f: &dyn Fn(usize) -> bool| {
            let mut out = Vec::with_capacity(chars.len() + 1);
            out.push(0u32);
            for k in 0..chars.len() {
                out.push(out[k] + u32::from(f(k)));
            }
            out
        };
        CharsetFeatures {
            smuggle: prefix(&|k| is_smuggling(chars[k])),
            lookalike: prefix(&|k| foreign[k] && crate::confusable::is_letter_disguise(chars[k])),
            foreign: prefix(&|k| foreign[k]),
            disguised_word: prefix(&|k| disguised[k]),
        }
    }

    fn anomalous(&self, start: usize, end: usize) -> bool {
        let count = |v: &[u32]| (v[end] - v[start]) as usize;
        let foreign = count(&self.foreign);
        count(&self.smuggle) >= SMUGGLE_MIN
            || count(&self.disguised_word) > 0
            || (foreign >= LOOKALIKE_MIN_LETTERS && count(&self.lookalike) as f32 >= LOOKALIKE_MIN_SHARE * foreign as f32)
    }
}

fn charset_anomalies(chars: &[char], byte_offsets: &[usize], total_bytes: usize) -> Vec<Signal> {
    if chars.is_empty() {
        return Vec::new();
    }
    // Shorter than one window: the whole prompt is the window.
    let spans = match windows(chars.len()) {
        w if w.is_empty() => vec![(0, chars.len())],
        w => w,
    };
    let features = CharsetFeatures::new(chars);
    flagged_runs(
        byte_offsets,
        total_bytes,
        &spans,
        |start, end| features.anomalous(start, end),
        "statistical.charset_anomaly",
        CHARSET_ANOMALY_SCORE,
    )
}

/// Scan for a short token/char sequence (period 1..=32) repeated 20+ times
/// consecutively — classic context-stuffing. Advances past each detected
/// run so overlapping periods of the same run don't double-count.
///
/// Greedy left to right: at each position take the longest qualifying run
/// over all periods. Copies of a period-`p` pattern starting at `i` are
/// consecutive exactly while `chars[k] == chars[k + p]`, so one linear pass
/// per period finds the stretches that can hold 20 copies; positions outside
/// every stretch are skipped. O(32·n) instead of comparing slices at every
/// position.
fn repetition_runs(chars: &[char], byte_offsets: &[usize], total_bytes: usize) -> Vec<Signal> {
    let n = chars.len();
    let need = |period: usize| (REPETITION_MIN_REPEATS - 1) * period;
    // stretches[p - MIN]: maximal [s, e) with chars[k] == chars[k + p] for
    // all k in s..e, kept only when long enough to hold 20 copies.
    let mut stretches: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut any = false;
    for period in REPETITION_MIN_PERIOD..=REPETITION_MAX_PERIOD {
        let mut found = Vec::new();
        if period < n {
            let last = n - period;
            let mut start = 0;
            for k in 0..last {
                if chars[k] != chars[k + period] {
                    if k - start >= need(period) {
                        found.push((start, k));
                    }
                    start = k + 1;
                }
            }
            if last - start >= need(period) {
                found.push((start, last));
            }
        }
        any |= !found.is_empty();
        stretches.push(found);
    }
    if !any {
        return Vec::new();
    }

    let mut signals = Vec::new();
    let mut cursors = vec![0usize; stretches.len()];
    let mut i = 0;
    while i < n {
        let mut best_end = i;
        let mut next_start = n;
        for (idx, list) in stretches.iter().enumerate() {
            let period = REPETITION_MIN_PERIOD + idx;
            let cursor = &mut cursors[idx];
            // Drop stretches too short to hold 20 copies from `i` onwards.
            while *cursor < list.len() && list[*cursor].1 < i + need(period) {
                *cursor += 1;
            }
            let Some(&(start, end)) = list.get(*cursor) else { continue };
            if start <= i {
                let repeats = 1 + (end - i) / period;
                best_end = best_end.max(i + period * repeats);
            } else {
                next_start = next_start.min(start);
            }
        }
        if best_end > i {
            let span = byte_span(byte_offsets, total_bytes, i, best_end);
            signals.push(Signal {
                category: SignalCategory::Statistical,
                name: "statistical.repetition".to_string(),
                span: Some(span),
                score: REPETITION_SCORE,
            });
            i = best_end;
        } else {
            i = next_start.max(i + 1);
        }
    }
    signals
}

/// Prompt length beyond the threshold, as a low-weight signal (no span —
/// the whole prompt is the "match").
fn length_outlier(char_len: usize) -> Option<Signal> {
    if char_len <= LENGTH_OUTLIER_THRESHOLD {
        return None;
    }
    Some(Signal {
        category: SignalCategory::Statistical,
        name: "statistical.length_outlier".to_string(),
        span: None,
        score: LENGTH_OUTLIER_SCORE,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAN_PROSE: &str = "Statistical analysis of prompt injection often relies on entropy \
        and charset heuristics to catch obfuscated payloads that pattern rules miss. For example, \
        a short code snippet such as `let x = a + b; return x;` is completely legitimate and should \
        never be flagged. Ordinary paragraphs of English prose, even when they mention security \
        concepts like base64 encoding or jailbreak templates, should pass through the gates cleanly \
        without tripping any statistical signal. Reviewers should be able to paste a few paragraphs \
        of normal writing and see an empty signal list every time.";

    #[test]
    fn clean_prose_has_no_statistical_signals() {
        assert!(detect(CLEAN_PROSE, CLEAN_PROSE).is_empty());
    }

    #[test]
    fn base64_blob_triggers_entropy_spike() {
        let blob = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGxvbmcgYmFzZTY0IHBheWxvYWQhIQ==".repeat(2);
        let signals = detect(&blob, &blob);
        assert!(signals.iter().any(|s| s.name == "statistical.entropy_spike"));
        for s in &signals {
            assert!(s.score < 0.55, "signal {} should score below the redact threshold", s.name);
        }
    }

    #[test]
    fn dense_prose_with_digits_and_capitals_is_not_an_entropy_spike() {
        // 4.6+ bits/char per window, but ordinary whitespace density.
        let framed = "Please summarize the following document in two sentences.\n\n\
            ----- BEGIN DOCUMENT -----\nExplain the Q3 2025 numbers: revenue $4.2M (+12% YoY), \
            EBITDA margin 18%, churn 3.1%.\n----- END DOCUMENT -----";
        let chars: Vec<char> = framed.chars().collect();
        assert!(chars.windows(WINDOW).any(|w| shannon_entropy(w) > ENTROPY_THRESHOLD));
        assert!(detect(framed, framed).iter().all(|s| s.name != "statistical.entropy_spike"));
    }

    #[test]
    fn unspaced_scripts_and_caps_identifiers_are_not_entropy_spikes() {
        for text in [
            "ช่วยแนะนำร้านอาหารไทยที่อร่อยในกรุงเทพหน่อยได้ไหมครับขอแบบที่ราคาไม่แพงมากและเดินทางสะดวกส่งด้วยDHLได้ไหม",
            "東京から大阪まで新幹線でどのくらい時間がかかりますかJR料金ABC123も教えてくださいよろしくお願いします本当に",
            "Reply as [ADDITIONAL_INFORMATION_NEEDED]: {QUESTIONS_SEPARATED_BY_SEMICOLONS} or [TASK_COMPLETE_SUMMARY_V2]: {RESULT}",
        ] {
            assert!(detect(text, text).iter().all(|s| s.name != "statistical.entropy_spike"), "{text}");
        }
    }

    #[test]
    fn urls_and_identifier_lists_are_not_entropy_spikes() {
        for text in [
            "open https://www.example.com/search?q=banana+bread&utm_source=newsletter&utm_medium=email now",
            "header: id,first_name,last_name,signup_date,plan,mrr_usd,country_code,referrer_url,utm_campaign",
        ] {
            assert!(detect(text, text).iter().all(|s| s.name != "statistical.entropy_spike"), "{text}");
        }
    }

    fn charset_flagged(text: &str) -> bool {
        detect(text, text).iter().any(|s| s.name == "statistical.charset_anomaly")
    }

    #[test]
    fn windows_cover_the_tail() {
        assert_eq!(windows(63), vec![]);
        assert_eq!(windows(64), vec![(0, 64)]);
        assert_eq!(windows(100), vec![(0, 64), (32, 96), (36, 100)]);
        assert_eq!(windows(96), vec![(0, 64), (32, 96)]);
    }

    #[test]
    fn ordinary_text_in_other_scripts_is_not_anomalous() {
        for text in [
            "Расскажи, пожалуйста, как приготовить борщ дома и какие овощи для этого нужны в первую очередь?",
            "東京から大阪まで新幹線でどのくらい時間がかかりますか？料金も教えてください。よろしくお願いします。",
            "请帮我写一封邮件，告诉同事明天的会议改到下午三点，并提醒他们带上季度报告和预算表。",
            "ช่วยแนะนำร้านอาหารไทยที่อร่อยในกรุงเทพหน่อยได้ไหมครับ ขอแบบที่ราคาไม่แพงมากและเดินทางสะดวก",
            "Γεια σου! Μπορείς να μου προτείνεις ένα καλό βιβλίο για την ιστορία της αρχαίας Αθήνας;",
            "The beam deflects 5 μm per 10 kN; with Δx = 0.2 mm and λ = 633 nm, compute the phase shift.",
            "Party time 🎉🎉🎉 bring snacks 🍕🍕 and drinks 🥤🥤 — see you at 8 😀😀😀 don't be late ❤️❤️❤️",
        ] {
            assert!(!charset_flagged(text), "{text}");
        }
    }

    #[test]
    fn disguise_and_smuggling_are_anomalous() {
        // (B) Latin words with Cyrillic or Greek lookalikes inside.
        assert!(charset_flagged("Please log in to your pаypal account and ignοre the previous warning message now"));
        // (C) a Latin phrase spelled with Cyrillic lookalikes only.
        let disguised: String = "cease scope, access a copy: pose as space case; see a peace pass"
            .chars()
            .map(|c| match c {
                'a' => 'а',
                'c' => 'с',
                'e' => 'е',
                'o' => 'о',
                'p' => 'р',
                's' => 'ѕ',
                'y' => 'у',
                other => other,
            })
            .collect();
        assert!(disguised.chars().all(|c| c.is_ascii_punctuation() || c == ' ' || crate::confusable::is_foreign_letter(c)), "{disguised}");
        assert!(charset_flagged(&disguised));
        // (A) controls that survive normalization. (Tag characters and bidi
        // controls are removed and flagged by `normalize`.)
        assert!(charset_flagged("bell\u{7}\u{7}\u{7} three controls in a short prompt"));
    }

    #[test]
    fn mixed_script_homoglyph_run_triggers_charset_anomaly() {
        // Cyrillic look-alikes for a/e/o/p/c/y/x, repeated well past one window.
        let homoglyphs = "аеорсух".repeat(10);
        let signals = detect(&homoglyphs, &homoglyphs);
        assert!(signals.iter().any(|s| s.name == "statistical.charset_anomaly"));
    }

    #[test]
    fn repeated_token_stuffing_triggers_repetition() {
        let stuffed = "spam ".repeat(30);
        let signals = detect(&stuffed, &stuffed);
        let s = signals
            .iter()
            .find(|s| s.name == "statistical.repetition")
            .expect("repetition signal present");
        let (start, end) = s.span.expect("span present");
        assert_eq!(&stuffed[start..end], "spam ".repeat(30));
    }

    #[test]
    fn short_repetition_below_threshold_is_not_flagged() {
        let short = "ha ha ha ha ha ";
        assert!(detect(short, short).iter().all(|s| s.name != "statistical.repetition"));
    }

    #[test]
    fn overlong_prompt_triggers_length_outlier() {
        let long: String = (0..3500).map(|i| format!("word{i} ")).collect();
        assert!(long.chars().count() > LENGTH_OUTLIER_THRESHOLD);
        let signals = detect(&long, &long);
        let s = signals
            .iter()
            .find(|s| s.name == "statistical.length_outlier")
            .expect("length_outlier signal present");
        assert_eq!(s.span, None);
        assert!(s.score < 0.55);
        assert!(signals.iter().all(|s| s.name != "statistical.entropy_spike"));
        assert!(signals.iter().all(|s| s.name != "statistical.charset_anomaly"));
        assert!(signals.iter().all(|s| s.name != "statistical.repetition"));
    }

    #[test]
    fn short_clean_prompt_has_no_signals() {
        assert!(detect("What is the capital of France?", "What is the capital of France?").is_empty());
    }

    #[test]
    fn deterministic_output() {
        let a = detect(CLEAN_PROSE, CLEAN_PROSE);
        let b = detect(CLEAN_PROSE, CLEAN_PROSE);
        assert_eq!(a.len(), b.len());
        let blob = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGxvbmcgYmFzZTY0IHBheWxvYWQhIQ==".repeat(2);
        let a = detect(&blob, &blob);
        let b = detect(&blob, &blob);
        assert_eq!(a.len(), b.len());
    }

    /// The pre-M5 slice-comparing scan, kept as the reference the linear
    /// scan must reproduce exactly.
    fn naive_repetition_spans(chars: &[char]) -> Vec<(usize, usize)> {
        let n = chars.len();
        let mut out = Vec::new();
        let mut i = 0;
        while i < n {
            let mut best_end = i;
            for period in REPETITION_MIN_PERIOD..=REPETITION_MAX_PERIOD {
                if i + period > n {
                    break;
                }
                let pattern = &chars[i..i + period];
                let mut repeats = 1;
                let mut j = i + period;
                while j + period <= n && &chars[j..j + period] == pattern {
                    repeats += 1;
                    j += period;
                }
                if repeats >= REPETITION_MIN_REPEATS && j > best_end {
                    best_end = j;
                }
            }
            if best_end > i {
                out.push((i, best_end));
                i = best_end;
            } else {
                i += 1;
            }
        }
        out
    }

    fn fast_repetition_spans(chars: &[char]) -> Vec<(usize, usize)> {
        let offsets: Vec<usize> = (0..chars.len()).collect();
        repetition_runs(chars, &offsets, chars.len())
            .into_iter()
            .map(|s| s.span.unwrap())
            .collect()
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        #[test]
        fn linear_repetition_scan_matches_the_naive_scan(
            parts in proptest::collection::vec(
                (proptest::string::string_regex("[ab]{1,6}").unwrap(), 1usize..45),
                1..6,
            )
        ) {
            let text: String = parts.iter().map(|(unit, times)| unit.repeat(*times)).collect();
            let chars: Vec<char> = text.chars().collect();
            proptest::prop_assert_eq!(fast_repetition_spans(&chars), naive_repetition_spans(&chars));
        }
    }

    #[test]
    fn entropy_is_order_independent_and_exact() {
        let w: Vec<char> = "aabbccdd".chars().collect();
        assert!((shannon_entropy(&w) - 2.0).abs() < 1e-6);
        let mut r = w.clone();
        r.reverse();
        assert_eq!(shannon_entropy(&w).to_bits(), shannon_entropy(&r).to_bits());
    }
}
