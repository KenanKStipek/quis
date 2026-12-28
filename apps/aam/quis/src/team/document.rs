//! A team's guardrails as the gate signed them, and what quis takes (`conformance/aam/team.json`: `take_cases`,
//! `start_cases`). The signature first, then the document: nothing of one that doesn't verify is looked at.

use std::collections::HashSet;

use aam_core::engine::CustomTerm;
use aam_core::team::{PiiKind, TeamRules};
use base64::Engine as _;
use ed25519_dalek::Signature;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use super::keys;

pub const FORMAT: u64 = 1;
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_WORDS: usize = 1000;
pub const MAX_WORD_BYTES: usize = 256;
pub const MAX_VERSION: u64 = (1 << 53) - 1;
/// How far a version may be ahead of the gate's clock: one near [`MAX_VERSION`] would leave this computer stuck on it.
pub const AHEAD_SECONDS: i64 = 86_400;
/// What a signature is made over: this, then the document's bytes.
pub const DOMAIN: &[u8] = b"archangel.team.v1\n";

/// What a document asks for. No `Debug`: it holds the team's words.
#[derive(Clone, PartialEq, Eq)]
pub struct Document {
    pub team: String,
    pub version: u64,
    pub rules: TeamRules,
    pub numbers: bool,
    /// Something in it is from later: what this quis knows of it holds, and quis needs an update.
    pub update: bool,
}

/// Why an answer isn't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    TooLarge,
    Unreadable,
    UnknownKey,
    BadSignature,
    NewerFormat,
    Broken,
    Foreign,
    Ahead,
    Older,
    Conflict,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::TooLarge => "too_large",
            Refusal::Unreadable => "unreadable",
            Refusal::UnknownKey => "unknown_key",
            Refusal::BadSignature => "bad_signature",
            Refusal::NewerFormat => "newer_format",
            Refusal::Broken => "broken",
            Refusal::Foreign => "foreign",
            Refusal::Ahead => "ahead",
            Refusal::Older => "older",
            Refusal::Conflict => "conflict",
        }
    }

    /// Whether a newer quis would take it.
    pub fn needs_an_update(self) -> bool {
        matches!(self, Refusal::NewerFormat | Refusal::UnknownKey)
    }
}

/// JSON without a key twice in one object, at any depth.
struct NoTwins;

impl<'de> Deserialize<'de> for NoTwins {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Look;
        impl<'de> Visitor<'de> for Look {
            type Value = NoTwins;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, _: bool) -> Result<NoTwins, E> {
                Ok(NoTwins)
            }
            fn visit_i64<E>(self, _: i64) -> Result<NoTwins, E> {
                Ok(NoTwins)
            }
            fn visit_u64<E>(self, _: u64) -> Result<NoTwins, E> {
                Ok(NoTwins)
            }
            fn visit_f64<E>(self, _: f64) -> Result<NoTwins, E> {
                Ok(NoTwins)
            }
            fn visit_str<E>(self, _: &str) -> Result<NoTwins, E> {
                Ok(NoTwins)
            }
            fn visit_unit<E>(self) -> Result<NoTwins, E> {
                Ok(NoTwins)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoTwins, A::Error> {
                while seq.next_element::<NoTwins>()?.is_some() {}
                Ok(NoTwins)
            }
            // A number comes this way too, as one key and its digits (`arbitrary_precision`).
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoTwins, A::Error> {
                let mut seen = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key) {
                        return Err(A::Error::custom("a key twice"));
                    }
                    map.next_value::<NoTwins>()?;
                }
                Ok(NoTwins)
            }
        }
        d.deserialize_any(Look)
    }
}

/// JSON as both ends read it. (A lone half of a surrogate pair is none here.)
pub fn read_json(text: &str) -> Option<Value> {
    serde_json::from_str::<NoTwins>(text).ok()?;
    serde_json::from_str(text).ok()
}

fn whole(v: &Value, from: u64, to: u64) -> Option<u64> {
    v.as_u64().filter(|n| (from..=to).contains(n))
}

/// A word the account's list could hold.
fn word(v: &Value) -> Option<CustomTerm> {
    let (value, category) = (v.get("value")?.as_str()?, v.get("category")?.as_str()?);
    let fits = !value.is_empty() && value.len() <= MAX_WORD_BYTES && !value.contains('\0') && category.len() <= MAX_WORD_BYTES;
    let named = category.starts_with(|c: char| c.is_ascii_uppercase()) && category.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    (fits && named).then(|| CustomTerm { value: value.into(), category: category.into() })
}

/// A document whose signature holds.
pub fn read(text: &str) -> Result<Document, Refusal> {
    const KNOWN: [&str; 7] = ["v", "team", "version", "pii", "hold_when_failing", "numbers", "words"];
    let d = read_json(text).ok_or(Refusal::Broken)?;
    let map = d.as_object().ok_or(Refusal::Broken)?;
    let at = |key: &str| map.get(key).ok_or(Refusal::Broken);
    if whole(at("v")?, 1, MAX_VERSION).ok_or(Refusal::Broken)? > FORMAT {
        return Err(Refusal::NewerFormat);
    }
    let names: Vec<&str> = at("pii")?.as_array().and_then(|all| all.iter().map(Value::as_str).collect()).ok_or(Refusal::Broken)?;
    if names.iter().collect::<HashSet<_>>().len() != names.len() {
        return Err(Refusal::Broken);
    }
    let words = at("words")?.as_array().filter(|all| all.len() <= MAX_WORDS).ok_or(Refusal::Broken)?;
    let words = words.iter().map(word).collect::<Option<Vec<_>>>().ok_or(Refusal::Broken)?;
    let yes = |key: &str| at(key)?.as_bool().ok_or(Refusal::Broken);
    Ok(Document {
        team: at("team")?.as_str().filter(|t| !t.is_empty()).ok_or(Refusal::Broken)?.into(),
        version: whole(at("version")?, 1, MAX_VERSION).ok_or(Refusal::Broken)?,
        rules: TeamRules { pii: PiiKind::ALL.into_iter().filter(|k| names.contains(&k.id())).collect(), hold_when_failing: yes("hold_when_failing")?, words },
        numbers: yes("numbers")?,
        update: map.keys().any(|k| !KNOWN.contains(&k.as_str())) || names.iter().any(|n| PiiKind::parse(n).is_none()),
    })
}

/// The gate's answer that carries a document: the signature, then what it says.
pub fn open(answer: &Value) -> Result<Document, Refusal> {
    let text = |key: &str| answer.get(key).and_then(Value::as_str).ok_or(Refusal::Unreadable);
    let (document, name, signature) = (text("document")?, text("key_id")?, text("signature")?);
    if document.len() > MAX_BYTES {
        return Err(Refusal::TooLarge);
    }
    let key = keys::trusted(name).ok_or(Refusal::UnknownKey)?;
    let raw = base64::engine::general_purpose::STANDARD.decode(signature).map_err(|_| Refusal::BadSignature)?;
    let signature = Signature::from_slice(&raw).map_err(|_| Refusal::BadSignature)?;
    // Strict: a scalar that isn't reduced, or a key or a commitment of small order, is none.
    key.verify_strict(&[DOMAIN, document.as_bytes()].concat(), &signature).map_err(|_| Refusal::BadSignature)?;
    read(document)
}

/// A document in force: what it says, and its exact text.
#[derive(Clone, PartialEq, Eq)]
pub struct InForceNow {
    pub document: Document,
    pub text: String,
}

/// A document of this team's.
fn of_the_team(team: &str, answer: &Value) -> Result<InForceNow, Refusal> {
    let document = open(answer)?;
    if document.team != team {
        return Err(Refusal::Foreign);
    }
    Ok(InForceNow { document, text: answer["document"].as_str().unwrap_or_default().into() })
}

/// Whether its version is one that the gate can have given by now (`gate_now_ms`, its own clock).
pub fn in_time(document: &Document, gate_now_ms: i64) -> Result<(), Refusal> {
    let most = gate_now_ms.saturating_add(AHEAD_SECONDS * 1000);
    if i64::try_from(document.version).is_ok_and(|v| v <= most) { Ok(()) } else { Err(Refusal::Ahead) }
}

/// What an answer brings, `have` being what is in force: `Ok(None)`, the same again. A refused one changes nothing.
pub fn take(team: &str, have: Option<&InForceNow>, answer: &Value, gate_now_ms: i64) -> Result<Option<InForceNow>, Refusal> {
    let new = of_the_team(team, answer)?;
    let document = &new.document;
    if have.is_some_and(|now| now.text == new.text) {
        return Ok(None);
    }
    in_time(document, gate_now_ms)?;
    if let Some(now) = have {
        if document.version <= now.document.version {
            return Err(if document.version == now.document.version { Refusal::Conflict } else { Refusal::Older });
        }
    }
    Ok(Some(new))
}

/// Why this computer's copy of its team's guardrails can't be used: then no prompt is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadCopy {
    Missing,
    Bad,
    NeedsUpdate,
}

/// The copy in the folder (`text`), for a computer in `team`.
pub fn start(team: &str, text: Option<&str>) -> Result<InForceNow, BadCopy> {
    let answer = read_json(text.ok_or(BadCopy::Missing)?).ok_or(BadCopy::Bad)?;
    of_the_team(team, &answer).map_err(|why| if why.needs_an_update() { BadCopy::NeedsUpdate } else { BadCopy::Bad })
}

/// The copy's text: what quis keeps of an answer.
pub fn copy_of(answer: &Value) -> String {
    serde_json::json!({"document": answer["document"], "key_id": answer["key_id"], "signature": answer["signature"]}).to_string()
}
