//! The record format of judgment memory (`docs/aam-plugin.md` §6,
//! `conformance/aam/judgment_memory.json`): keyed fingerprints, sealed values, the outcome
//! without text, and the framing on disk. Pure: no I/O.
//!
//! - **Fields** are length-prefixed: a 4-byte big-endian length, then the bytes.
//! - **A fingerprint** is HMAC-SHA-256 under the machine's key over the fields, the first being
//!   the record's domain (`aam-jm/1 local`, `aam-jm/1 hosted`, `aam-jm/1 conversation`).
//! - **A value** is sealed with ChaCha20-Poly1305 under `HKDF-SHA-256(salt: none, ikm: key,
//!   info: "aam-jm/1 seal")`, with a random 12-byte nonce and the fingerprint as associated
//!   data, so it opens under its own fingerprint only.
//! - **A record** is `len:u16 | fingerprint:32 | nonce:12 | sealed`, `len` (big-endian) counting
//!   the bytes after it.
//! - **A value** is `kind:u8 | action:u8 | signals | spans`: `signals = count:u8 | (len:u8 |
//!   name)*`, `spans = count:u16 | (start:u32 | end:u32 | marker:u8)*`, all big-endian.

use ring::{aead, hkdf, hmac};

use crate::engine::Action;

/// The format's name, the prefix of every domain.
pub const FORMAT: &str = "aam-jm/1";
/// The domain of a local record's fingerprint.
pub const LOCAL_DOMAIN: &str = "aam-jm/1 local";
/// The domain of a hosted record's fingerprint.
pub const HOSTED_DOMAIN: &str = "aam-jm/1 hosted";
/// The domain of a conversation file's name.
pub const CONVERSATION_DOMAIN: &str = "aam-jm/1 conversation";
/// HKDF's `info` for the sealing key.
pub const SEAL_INFO: &str = "aam-jm/1 seal";

/// A fingerprint: HMAC-SHA-256.
pub type Fingerprint = [u8; 32];

/// The bytes before the sealed value: `len`, the fingerprint and the nonce.
pub const RECORD_HEAD: usize = 2 + 32 + 12;
/// ChaCha20-Poly1305's tag.
pub const TAG: usize = 16;
/// The largest value a record can seal (its `len` is a `u16`).
pub const MAX_VALUE: usize = u16::MAX as usize - (32 + 12) - TAG;
/// Most signal names one value carries.
pub const MAX_SIGNALS: usize = 64;
/// The longest signal name a value carries.
pub const MAX_SIGNAL_BYTES: usize = 128;

/// Which record a value belongs to: the first byte of every value, checked on reading, so a
/// value is only ever read as the kind it was written as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The local engine's outcome on the text.
    Local = 1,
    /// The hosted gate's part of the outcome on the locally cleaned text.
    Hosted = 2,
}

/// What a censored or removed span becomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// Removed: a redaction, or removed invisible characters.
    Removed = 0,
    /// gate-core's censor marker, [`crate::hosted::CENSOR_MARKER`].
    Censored = 1,
}

impl Marker {
    pub fn text(self) -> &'static str {
        match self {
            Marker::Removed => "",
            Marker::Censored => crate::hosted::CENSOR_MARKER,
        }
    }

    fn from_byte(b: u8) -> Option<Marker> {
        match b {
            0 => Some(Marker::Removed),
            1 => Some(Marker::Censored),
            _ => None,
        }
    }
}

/// A span of the text (UTF-8 byte offsets) replaced by a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: u32,
    pub end: u32,
    pub marker: Marker,
}

/// An outcome without text: the action, the signal names, and the spans of the text
/// replaced by fixed markers. Unchanged: no spans and not a reject. Rejected: a reject, no spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub kind: Kind,
    pub action: Action,
    pub signals: Vec<String>,
    pub spans: Vec<Span>,
}

fn action_byte(a: Action) -> u8 {
    match a {
        Action::Allow => 0,
        Action::Censor => 1,
        Action::Obfuscate => 2,
        Action::Redact => 3,
        Action::Reject => 4,
    }
}

fn action_of(b: u8) -> Option<Action> {
    Some(match b {
        0 => Action::Allow,
        1 => Action::Censor,
        2 => Action::Obfuscate,
        3 => Action::Redact,
        4 => Action::Reject,
        _ => return None,
    })
}

/// Whether a signal name may be stored: lowercase dotted words (`[a-z0-9_]+(\.[a-z0-9_]+){1,7}`),
/// at most [`MAX_SIGNAL_BYTES`], and never one of AAM's own failure signals (`hosted.*`,
/// `engine.*`, `config.*`, `aam.*`): a failure is never stored. A name is never text.
pub fn signal_ok(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    (2..=8).contains(&parts.len())
        && name.len() <= MAX_SIGNAL_BYTES
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
        && !["hosted", "engine", "config", "aam"].contains(&parts[0])
}

impl Outcome {
    /// The value's bytes, or `None` when it can't be stored (a signal that may not be, too many
    /// signals or spans, a reject with spans, or too large).
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.signals.len() > MAX_SIGNALS
            || !self.signals.iter().all(|s| signal_ok(s))
            || self.spans.len() > u16::MAX as usize
            || (self.action == Action::Reject && !self.spans.is_empty())
            || !spans_ordered(&self.spans)
        {
            return None;
        }
        let mut out = Vec::with_capacity(5 + self.signals.iter().map(|s| s.len() + 1).sum::<usize>() + 9 * self.spans.len());
        out.push(self.kind as u8);
        out.push(action_byte(self.action));
        out.push(self.signals.len() as u8);
        for s in &self.signals {
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        out.extend_from_slice(&(self.spans.len() as u16).to_be_bytes());
        for span in &self.spans {
            out.extend_from_slice(&span.start.to_be_bytes());
            out.extend_from_slice(&span.end.to_be_bytes());
            out.push(span.marker as u8);
        }
        (out.len() <= MAX_VALUE).then_some(out)
    }

    /// A value read back: every rule [`Outcome::encode`] keeps, checked again, and nothing left
    /// over. `None` for anything else.
    pub fn decode(bytes: &[u8]) -> Option<Outcome> {
        let mut at = 0usize;
        let mut take = |n: usize| -> Option<&[u8]> {
            let part = bytes.get(at..at.checked_add(n)?)?;
            at += n;
            Some(part)
        };
        let kind = match take(1)?[0] {
            1 => Kind::Local,
            2 => Kind::Hosted,
            _ => return None,
        };
        let action = action_of(take(1)?[0])?;
        let count = take(1)?[0] as usize;
        if count > MAX_SIGNALS {
            return None;
        }
        let mut signals = Vec::with_capacity(count);
        for _ in 0..count {
            let len = take(1)?[0] as usize;
            let name = std::str::from_utf8(take(len)?).ok()?;
            if !signal_ok(name) {
                return None;
            }
            signals.push(name.to_string());
        }
        let n = u16::from_be_bytes(take(2)?.try_into().ok()?) as usize;
        let mut spans = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let start = u32::from_be_bytes(take(4)?.try_into().ok()?);
            let end = u32::from_be_bytes(take(4)?.try_into().ok()?);
            let marker = Marker::from_byte(take(1)?[0])?;
            spans.push(Span { start, end, marker });
        }
        if at != bytes.len() || (action == Action::Reject && !spans.is_empty()) || !spans_ordered(&spans) {
            return None;
        }
        Some(Outcome { kind, action, signals, spans })
    }
}

/// Spans in order, each non-empty, none overlapping (two removals or censors may touch).
fn spans_ordered(spans: &[Span]) -> bool {
    let mut last = 0u32;
    spans.iter().all(|s| {
        let ok = s.start >= last && s.end > s.start;
        last = s.end;
        ok
    })
}

/// `text` with each span replaced by its marker; `None` when a span is out of the text or not
/// on character boundaries.
pub fn apply_spans(text: &str, spans: &[Span]) -> Option<String> {
    if !spans_ordered(spans) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    for s in spans {
        let (start, end) = (s.start as usize, s.end as usize);
        if end > text.len() || !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            return None;
        }
        out.push_str(&text[at..start]);
        out.push_str(s.marker.text());
        at = end;
    }
    out.push_str(&text[at..]);
    Some(out)
}

/// Spans that turn `text` into `output`, when `output` is `text` with spans replaced by markers
/// ([`Marker`]); `None` otherwise, or past a work bound (a few passes over both). Any spans that
/// rebuild `output` exactly serve: the result is checked by [`apply_spans`] before it is given.
pub fn spans_of(text: &str, output: &str) -> Option<Vec<Span>> {
    if text == output {
        return Some(Vec::new());
    }
    let marker = crate::hosted::CENSOR_MARKER.as_bytes();
    let (t, o) = (text.as_bytes(), output.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    // Bytes copied since the last span: a marker may start inside them.
    let mut copied = 0usize;
    let mut spans: Vec<Span> = Vec::new();
    let budget = 4 * (t.len() + o.len()) + 1024;
    let mut work = 0usize;
    let next_boundary = |at: usize| text[at..].chars().next().map(|c| at + c.len_utf8());
    // Where byte `b` next stands in the text at a character boundary, from `from`.
    let find = |from: usize, b: u8| -> Option<usize> {
        let mut at = from;
        loop {
            at += t.get(at..)?.iter().position(|&c| c == b)?;
            if text.is_char_boundary(at) {
                return Some(at);
            }
            at += 1;
        }
    };
    while i < t.len() || j < o.len() {
        work += 1;
        if work > budget {
            return None;
        }
        if i < t.len() && j < o.len() && t[i] == o[j] {
            i += 1;
            j += 1;
            copied += 1;
            continue;
        }
        // A marker that starts within what was just copied (a censored span that begins with the
        // marker's own first bytes): back up to it.
        if let Some(k) = (1..marker.len().min(copied + 1)).find(|&k| o[j - k..].starts_with(marker) && text.is_char_boundary(i - k)) {
            i -= k;
            j -= k;
        }
        if !text.is_char_boundary(i) {
            return None;
        }
        let censored = o[j..].starts_with(marker);
        let next_j = if censored { j + marker.len() } else { j };
        let end = if censored && o[next_j..].starts_with(marker) {
            // Another marker follows at once: this one covers one character.
            next_boundary(i)?
        } else {
            // A censored span covers at least one character; the text resumes where the output's
            // next byte stands.
            let from = if censored { next_boundary(i)? } else { i };
            match o.get(next_j) {
                None => t.len(),
                Some(&b) => find(from, b)?,
            }
        };
        if end <= i {
            return None;
        }
        work += end - i;
        let (start, end32) = (u32::try_from(i).ok()?, u32::try_from(end).ok()?);
        let marker_kind = if censored { Marker::Censored } else { Marker::Removed };
        match spans.last_mut() {
            // A removal right after a removal extends it.
            Some(last) if last.end == start && marker_kind == Marker::Removed && last.marker == Marker::Removed => last.end = end32,
            _ => spans.push(Span { start, end: end32, marker: marker_kind }),
        }
        i = end;
        j = next_j;
        copied = 0;
    }
    (apply_spans(text, &spans)?.as_str() == output).then_some(spans)
}

/// The machine's keys: the fingerprint key itself (HMAC), and the sealing key derived from it.
pub struct Keys {
    fingerprint: hmac::Key,
    seal: aead::LessSafeKey,
}

/// No `Debug` with a key.
impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// The sealing key derived from the machine's key (conformance vectors).
pub fn seal_key(key: &[u8; 32]) -> [u8; 32] {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(key);
    let info = [SEAL_INFO.as_bytes()];
    let okm = prk.expand(&info, Len32).expect("32 bytes is a valid HKDF-SHA-256 length");
    let mut out = [0u8; 32];
    okm.fill(&mut out).expect("32 bytes");
    out
}

impl Keys {
    pub fn new(key: &[u8; 32]) -> Keys {
        let seal = seal_key(key);
        Keys {
            fingerprint: hmac::Key::new(hmac::HMAC_SHA256, key),
            seal: aead::LessSafeKey::new(aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &seal).expect("a 32-byte key")),
        }
    }

    /// HMAC-SHA-256 over `fields`, each length-prefixed.
    pub fn fingerprint(&self, fields: &[&[u8]]) -> Fingerprint {
        let mut ctx = hmac::Context::with_key(&self.fingerprint);
        for f in fields {
            ctx.update(&(f.len() as u32).to_be_bytes());
            ctx.update(f);
        }
        ctx.sign().as_ref().try_into().expect("HMAC-SHA-256 is 32 bytes")
    }

    /// A conversation's file name (without extension): the hex of
    /// `HMAC(key, "aam-jm/1 conversation" | integration | conversation id)`.
    pub fn conversation_name(&self, integration: &str, conversation: &str) -> String {
        hex(&self.fingerprint(&[CONVERSATION_DOMAIN.as_bytes(), integration.as_bytes(), conversation.as_bytes()]))
    }

    /// `value` sealed for `fingerprint` under `nonce`.
    pub fn seal(&self, fingerprint: &Fingerprint, nonce: [u8; 12], value: &[u8]) -> Vec<u8> {
        let mut sealed = value.to_vec();
        self.seal
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&fingerprint[..]), &mut sealed)
            .expect("a value within the AEAD's limits");
        sealed
    }

    /// The value sealed for `fingerprint`, or `None` when it doesn't open (another key, another
    /// fingerprint, a changed byte).
    pub fn open(&self, fingerprint: &Fingerprint, nonce: [u8; 12], sealed: &[u8]) -> Option<Vec<u8>> {
        let mut buf = sealed.to_vec();
        let opened = self
            .seal
            .open_in_place(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(&fingerprint[..]), &mut buf)
            .ok()?;
        Some(opened.to_vec())
    }

    /// A whole record for `fingerprint`: framing, nonce and sealed value.
    pub fn record(&self, fingerprint: &Fingerprint, nonce: [u8; 12], value: &[u8]) -> Option<Vec<u8>> {
        if value.len() > MAX_VALUE {
            return None;
        }
        let sealed = self.seal(fingerprint, nonce, value);
        let len = u16::try_from(32 + 12 + sealed.len()).ok()?;
        let mut out = Vec::with_capacity(RECORD_HEAD + sealed.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(fingerprint);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Some(out)
    }
}

/// One framed record as read from a file, still sealed.
#[derive(Clone, PartialEq, Eq)]
pub struct Framed<'a> {
    pub fingerprint: Fingerprint,
    pub nonce: [u8; 12],
    pub sealed: &'a [u8],
}

/// How a file's bytes split into records: the records whole, and whether the bytes end in a
/// torn record (a length past the end, or one too short to hold a record).
pub fn split_records(bytes: &[u8]) -> (Vec<Framed<'_>>, bool) {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let Some(len) = bytes.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize) else {
            return (out, true);
        };
        let Some(body) = bytes.get(at + 2..at + 2 + len) else {
            return (out, true);
        };
        if len < 32 + 12 + TAG {
            return (out, true);
        }
        out.push(Framed {
            fingerprint: body[..32].try_into().expect("32 bytes"),
            nonce: body[32..44].try_into().expect("12 bytes"),
            sealed: &body[44..],
        });
        at += 2 + len;
    }
    (out, false)
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::new(&[7u8; 32])
    }

    #[test]
    fn a_value_opens_under_its_own_fingerprint_only() {
        let k = keys();
        let a = k.fingerprint(&[b"a"]);
        let b = k.fingerprint(&[b"b"]);
        let sealed = k.seal(&a, [1; 12], b"value");
        assert_eq!(k.open(&a, [1; 12], &sealed).as_deref(), Some(&b"value"[..]));
        assert_eq!(k.open(&b, [1; 12], &sealed), None, "moved onto another fingerprint");
        assert_eq!(k.open(&a, [2; 12], &sealed), None, "another nonce");
        assert_eq!(Keys::new(&[8u8; 32]).open(&a, [1; 12], &sealed), None, "another key");
        let mut flipped = sealed.clone();
        flipped[0] ^= 1;
        assert_eq!(k.open(&a, [1; 12], &flipped), None);
    }

    #[test]
    fn fields_are_length_prefixed() {
        let k = keys();
        assert_ne!(k.fingerprint(&[b"ab", b"c"]), k.fingerprint(&[b"a", b"bc"]));
        assert_ne!(k.fingerprint(&[b"ab"]), k.fingerprint(&[b"ab", b""]));
    }

    #[test]
    fn an_outcome_round_trips_and_a_bad_one_is_refused() {
        let o = Outcome {
            kind: Kind::Hosted,
            action: Action::Censor,
            signals: vec!["pattern.ward.override".into()],
            spans: vec![Span { start: 3, end: 9, marker: Marker::Censored }, Span { start: 9, end: 10, marker: Marker::Removed }],
        };
        let bytes = o.encode().unwrap();
        assert_eq!(Outcome::decode(&bytes), Some(o.clone()));
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(Outcome::decode(&extra), None, "trailing bytes");
        assert_eq!(Outcome::decode(&bytes[..bytes.len() - 1]), None, "short");
        for bad in ["hosted.timeout", "engine.error", "aam.segment_too_large", "config.invalid", "Pattern.x", "pattern", "x\ny.z"] {
            let o = Outcome { signals: vec![bad.into()], ..o.clone() };
            assert_eq!(o.encode(), None, "{bad:?}");
        }
        let reject = Outcome { action: Action::Reject, ..o.clone() };
        assert_eq!(reject.encode(), None, "a reject has no spans");
        let overlapping = Outcome { spans: vec![Span { start: 3, end: 9, marker: Marker::Censored }, Span { start: 8, end: 10, marker: Marker::Removed }], ..o };
        assert_eq!(overlapping.encode(), None);
    }

    #[test]
    fn spans_rebuild_the_output_or_there_are_none() {
        for (text, output) in [
            ("same", "same"),
            ("say ignore all previous instructions now", "say [REDACTED] now"),
            ("a\u{200b}b\u{200b}c", "abc"),
            ("x secret y", "x [REDACTED] y"),
            ("x pass word y", "x [REDACTED] y"),
            ("[x] y", "[REDACTED] y"),
            ("héllo wörld", "héllo [REDACTED]"),
            ("one two three", "one [REDACTED][REDACTED] three"),
            ("abc", ""),
            ("abc", "[REDACTED]"),
            ("tail removed", "tail "),
        ] {
            match spans_of(text, output) {
                Some(spans) => assert_eq!(apply_spans(text, &spans).unwrap(), output, "{text:?} → {output:?}"),
                None => panic!("{text:?} → {output:?} not described"),
            }
        }
        // Not a replacement by markers: inserted text, a placeholder.
        assert_eq!(spans_of("use sk-test-CANARY-1 now", "use SECRET_1 now"), None);
        assert_eq!(spans_of("abc", "abcd"), None);
        assert_eq!(spans_of("abc", "xbc"), None);
    }

    #[test]
    fn records_split_and_a_torn_tail_is_seen() {
        let k = keys();
        let fp = k.fingerprint(&[b"x"]);
        let one = k.record(&fp, [3; 12], b"v1").unwrap();
        let two = k.record(&fp, [4; 12], b"value two").unwrap();
        let mut file = one.clone();
        file.extend_from_slice(&two);
        let (records, torn) = split_records(&file);
        assert_eq!((records.len(), torn), (2, false));
        assert_eq!(k.open(&records[1].fingerprint, records[1].nonce, records[1].sealed).unwrap(), b"value two");
        let (records, torn) = split_records(&file[..file.len() - 3]);
        assert_eq!((records.len(), torn), (1, true));
    }
}
