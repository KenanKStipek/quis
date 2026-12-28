//! Configuration (docs/aam-plugin.md §7): `QUIS_CONFIG`, else
//! `$XDG_CONFIG_HOME/quis/config.yaml`, else `~/.config/quis/config.yaml`;
//! precedence flags > env (`QUIS_*`) > file > defaults. Quis never writes it.
//!
//! Error messages carry file locations and field names, never values: the
//! file may list custom terms the user does not want echoed into a terminal
//! log.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aam_core::circuit::{Circuit, CircuitStage, ShadowCounts, ShadowStage};
pub use aam_core::circuit::Mode as CircuitMode;
use aam_core::engine::{CustomTerm, EngineError, GateCore};
use aam_core::pipeline::{FailMode, JudgeTools, RestoreConfig, ToolCallRestore, DEFAULT_MAX_SEGMENT_BYTES};
use aam_core::{Engine, EngineConfig, PipelineConfig};
use serde::{Deserialize, Deserializer};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    policies: Option<Policies>,
    #[serde(default, deserialize_with = "present")]
    judge_system: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present_text")]
    judge_tools: Option<YamlText>,
    #[serde(default, deserialize_with = "present_text")]
    fail_mode: Option<YamlText>,
    custom_terms: Option<TermsFile>,
    #[serde(default, deserialize_with = "present")]
    names: Option<Option<bool>>,
    remote: Option<Remote>,
    restore: Option<RestoreFile>,
    circuit: Option<CircuitFile>,
    /// Rust only, as `circuit:`: the rule packs a step-by-step circuit may name.
    rule_packs: Option<serde_yaml::Mapping>,
    /// Rust only: the label of the upstream quis forwards to, when it isn't a first-party host.
    upstream: Option<UpstreamFile>,
    /// Judgment memory (`docs/aam-plugin.md` §6): one schema in every implementation
    /// (conformance/aam/config_file.json `judgment_memory_cases`).
    judgment_memory: Option<MemoryFile>,
    /// Where the quis plugin for Claude Code stands aside (checked in every port, applied by quis).
    claude_code: Option<ClaudeCodeFile>,
    /// What quis counts about its own work (`config_file.json` `activity_cases`).
    activity: Option<ActivityFile>,
    /// Whether a person is asked before a real `SECRET` leaves (`config_file.json` `egress_guard_cases`).
    #[serde(default, deserialize_with = "present_text")]
    egress_guard: Option<YamlText>,
}

/// `egress_guard` (`docs/aam-plugin.md` §7): what happens before a real value of category `SECRET` goes into a tool
/// call that isn't known to stay on this computer. Claude Code's plugin has an option of its own with this name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EgressGuard {
    /// The person is asked; where nobody can be, the call isn't run.
    #[default]
    Ask,
    /// Nobody is asked, and the call isn't run.
    Deny,
    /// The value goes in, and nobody is asked.
    Off,
}

/// `activity:`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivityFile {
    #[serde(default, deserialize_with = "present")]
    local: Option<Option<bool>>,
}

/// `judgment_memory:`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryFile {
    #[serde(default, deserialize_with = "present")]
    enabled: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present_text")]
    dir: Option<YamlText>,
    #[serde(default, deserialize_with = "present_value")]
    ttl_days: Option<serde_yaml::Value>,
    #[serde(default, deserialize_with = "present_value")]
    max_bytes: Option<serde_yaml::Value>,
}

/// `judgment_memory.ttl_days`: days a conversation's memory is kept unused.
pub const MEMORY_TTL_DAYS_RANGE: std::ops::RangeInclusive<u64> = 1..=365;
/// `judgment_memory.max_bytes`: the store's cap on disk, 1 MiB to 16 GiB.
pub const MEMORY_MAX_BYTES_RANGE: std::ops::RangeInclusive<u64> = (1 << 20)..=(16 << 30);

/// The judgment-memory settings (`judgment_memory`, `QUIS_JUDGMENT_MEMORY_DIR`). Each integration
/// decides what an unset `enabled` means: on for `quis proxy`, `run`, `hook` and `sidecar`; the
/// gateway never uses them (its own config opts in).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySettings {
    pub enabled: Option<bool>,
    /// `QUIS_JUDGMENT_MEMORY_DIR`, else `judgment_memory.dir`: an absolute path.
    pub dir: Option<PathBuf>,
    pub ttl_days: u32,
    pub max_bytes: u64,
}

impl Default for MemorySettings {
    fn default() -> Self {
        MemorySettings {
            enabled: None,
            dir: None,
            ttl_days: aam_core::memory::DEFAULT_TTL_DAYS,
            max_bytes: aam_core::memory::DEFAULT_MAX_BYTES,
        }
    }
}

/// A whole number from YAML in `range`, else a problem naming `key`.
fn file_number(key: &str, value: Option<serde_yaml::Value>, range: &std::ops::RangeInclusive<u64>, what: &str, problems: &mut Vec<String>) -> Option<u64> {
    let value = value?;
    match value.as_u64().filter(|n| range.contains(n)) {
        Some(n) if matches!(value, serde_yaml::Value::Number(_)) => Some(n),
        _ => {
            problems.push(format!("{key} must be a whole number of {what} from {} to {}", range.start(), range.end()));
            None
        }
    }
}

/// Whether a memory directory setting may be used: an absolute path.
fn memory_dir_ok(dir: &str) -> bool {
    dir.starts_with('/') && !dir.contains('\0')
}

/// `claude_code:`: the folders where the quis plugin for Claude Code stands aside
/// ([`crate::stand_aside`]).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaudeCodeFile {
    exclude_dirs: Option<Vec<YamlText>>,
}

/// The most `claude_code.exclude_dirs` a config holds, and the longest one (UTF-8 bytes).
pub const MAX_EXCLUDE_DIRS: usize = 64;
pub const MAX_EXCLUDE_DIR_BYTES: usize = 1024;

/// An exclusion's path components, `.` and empty ones dropped and `..` taken back, as every port reads
/// them: none left is the root.
pub fn exclude_dir_components(dir: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = Vec::new();
    for part in dir.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts
}

/// Whether `dir` is `home` or above it: an exclusion that would cover every session.
fn covers_home(dir: &str, home: &Path) -> bool {
    let lexical = exclude_dir_components(dir);
    let home_text = home.to_string_lossy();
    let home_parts = exclude_dir_components(&home_text);
    if home_parts.starts_with(&lexical) {
        return true;
    }
    match (std::fs::canonicalize(dir), std::fs::canonicalize(home)) {
        (Ok(d), Ok(h)) => h.starts_with(d),
        _ => false,
    }
}

/// `claude_code.exclude_dirs`: absolute paths (`/…`), each at most [`MAX_EXCLUDE_DIR_BYTES`] with no control
/// character, at most [`MAX_EXCLUDE_DIRS`], never the root (every port) nor the home folder or a folder
/// above it (quis, when it knows the home). A problem names the entry by its place, never its value.
fn exclude_dirs(file: Option<ClaudeCodeFile>, home: Option<&Path>, problems: &mut Vec<String>) -> Vec<PathBuf> {
    let list = file.and_then(|f| f.exclude_dirs).unwrap_or_default();
    if list.len() > MAX_EXCLUDE_DIRS {
        problems.push(format!("claude_code.exclude_dirs holds {} folders; at most {MAX_EXCLUDE_DIRS}", list.len()));
        return Vec::new();
    }
    let mut dirs = Vec::new();
    for (i, entry) in list.into_iter().enumerate() {
        match entry {
            YamlText::Text(dir) if dir.starts_with('/') && dir.len() <= MAX_EXCLUDE_DIR_BYTES && !dir.chars().any(char::is_control) => {
                if exclude_dir_components(&dir).is_empty() || home.is_some_and(|h| covers_home(&dir, h)) {
                    problems.push(format!(
                        "claude_code.exclude_dirs[{}] covers your home folder or the whole disk, which would turn quis off \
                         for every Claude Code session; name the folders inside it",
                        i + 1
                    ));
                } else {
                    dirs.push(PathBuf::from(dir))
                }
            }
            _ => problems.push(format!(
                "claude_code.exclude_dirs[{}] must be an absolute path (starting with /) of at most {MAX_EXCLUDE_DIR_BYTES} \
                 bytes, with no control character",
                i + 1
            )),
        }
    }
    dirs
}

/// `upstream:` (Rust only): what quis's config says about where it forwards.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamFile {
    #[serde(default, deserialize_with = "present_text")]
    provider: Option<YamlText>,
    anthropic: Option<RouteFile>,
    openai: Option<RouteFile>,
}

/// `upstream.anthropic:`, `upstream.openai:`: one route's label.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    #[serde(default, deserialize_with = "present_text")]
    provider: Option<YamlText>,
}

pub use aam_core::pipeline::UpstreamLabels;

/// `custom_terms:`, a list (the set `default`) or a mapping of named lists (aam-plugin §7). Read
/// through the same deserializer as the rest, so each term keeps YAML 1.2's scalar rules.
enum TermsFile {
    List(Vec<Term>),
    Sets(Vec<(Option<String>, SetFile)>),
    /// Neither: a problem naming the key.
    Invalid,
}

/// Counts only: the terms are never printed.
impl std::fmt::Debug for TermsFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TermsFile::List(l) => write!(f, "List({} terms)", l.len()),
            TermsFile::Sets(s) => write!(f, "Sets({})", s.len()),
            TermsFile::Invalid => f.write_str("Invalid"),
        }
    }
}

/// One named set's value: a list of terms, or anything else (a problem naming the set).
enum SetFile {
    List(Vec<Term>),
    Invalid,
}

impl<'de> Deserialize<'de> for SetFile {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = SetFile;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of terms")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<SetFile, A::Error> {
                let mut terms = Vec::new();
                while let Some(t) = seq.next_element::<Term>()? {
                    terms.push(t);
                }
                Ok(SetFile::List(terms))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<SetFile, A::Error> {
                while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
                Ok(SetFile::Invalid)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<SetFile, E> {
                Ok(SetFile::Invalid)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<SetFile, E> {
                Ok(SetFile::Invalid)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<SetFile, E> {
                Ok(SetFile::Invalid)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<SetFile, E> {
                Ok(SetFile::Invalid)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<SetFile, E> {
                Ok(SetFile::Invalid)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<SetFile, E> {
                Ok(SetFile::Invalid)
            }
        }
        d.deserialize_any(Visit)
    }
}

impl<'de> Deserialize<'de> for TermsFile {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = TermsFile;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of terms, or a mapping of named lists")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<TermsFile, A::Error> {
                let mut terms = Vec::new();
                while let Some(t) = seq.next_element::<Term>()? {
                    terms.push(t);
                }
                Ok(TermsFile::List(terms))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<TermsFile, A::Error> {
                let mut sets = Vec::new();
                while let Some(key) = map.next_key::<serde_yaml::Value>()? {
                    let value = map.next_value::<SetFile>()?;
                    sets.push((key.as_str().map(str::to_string), value));
                }
                Ok(TermsFile::Sets(sets))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<TermsFile, E> {
                Ok(TermsFile::Invalid)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<TermsFile, E> {
                Ok(TermsFile::Invalid)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<TermsFile, E> {
                Ok(TermsFile::Invalid)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<TermsFile, E> {
                Ok(TermsFile::Invalid)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<TermsFile, E> {
                Ok(TermsFile::Invalid)
            }
        }
        d.deserialize_any(Visit)
    }
}

/// The most named `custom_terms` sets a config holds (`default` included).
pub const MAX_TERM_SETS: usize = 32;
/// The most `rule_packs` a config holds.
pub const MAX_RULE_PACKS: usize = 16;
/// The largest pack file quis reads (the loader's compiled-size budget is gate-core's).
pub const MAX_PACK_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// One `rule_packs` entry: where its file is, and whether it is AM-published (signed) or the
/// user's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackEntry {
    pub path: PathBuf,
    pub signed: bool,
}

/// `circuit:` (Circuitry phase 1, Rust only): which judging stage runs.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CircuitFile {
    #[serde(default, deserialize_with = "present_text")]
    mode: Option<YamlText>,
    #[serde(default, deserialize_with = "present_text")]
    path: Option<YamlText>,
    #[serde(default, deserialize_with = "present_value")]
    timeout_ms: Option<serde_yaml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreFile {
    #[serde(default, deserialize_with = "present_text")]
    tool_calls: Option<YamlText>,
    categories: Option<std::collections::BTreeMap<String, YamlText>>,
    #[serde(default, deserialize_with = "present")]
    taint: Option<Option<bool>>,
}

/// A boolean key that is present: `Some(None)` when it has no value (empty,
/// `~`, `null`), which is a problem — as in TypeScript and Python
/// (conformance/aam/config_file.json) — never "unset".
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<bool>>, D::Error> {
    Option::<bool>::deserialize(d).map(Some)
}

/// The value of a string key as YAML 1.2's core schema reads it (§7,
/// conformance/aam/config_file.json): a string, or a plain scalar the core
/// schema resolves to null, a boolean, an integer or a float. serde_yaml hands
/// a `String` field any scalar's text, quoted or not (`~` became the term "~",
/// `0777` the term "0777"), so the style is recovered here: a plain scalar's
/// text is borrowed from the file right after a non-quote byte; one right
/// after an explicit `!!str` tag (and whitespace) is a string as written.
/// Never `Debug`-printed with its text.
enum YamlText {
    Text(String),
    Null,
    /// A boolean, an integer or a float.
    NotText,
}

impl std::fmt::Debug for YamlText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            YamlText::Text(_) => "Text(..)",
            YamlText::Null => "Null",
            YamlText::NotText => "NotText",
        })
    }
}

thread_local! {
    /// The config text being parsed: its address and bytes (to tell a plain
    /// scalar from a quoted one by the byte before its borrowed text).
    static SOURCE: std::cell::RefCell<Option<(usize, Vec<u8>)>> = const { std::cell::RefCell::new(None) };
}

/// The YAML 1.2 core schema's plain-scalar resolution.
fn core_scalar(text: &str) -> YamlText {
    let digits = |s: &str, radix: u32| !s.is_empty() && s.chars().all(|c| c.is_digit(radix));
    let signed = text.strip_prefix(['-', '+']).unwrap_or(text);
    let is_int = digits(signed, 10)
        || text.strip_prefix("0o").is_some_and(|d| digits(d, 8))
        || text.strip_prefix("0x").is_some_and(|d| digits(d, 16));
    let is_float = {
        let (mantissa, exponent) = match signed.find(['e', 'E']) {
            Some(i) => (&signed[..i], Some(&signed[i + 1..])),
            None => (signed, None),
        };
        let mantissa_ok = match mantissa.split_once('.') {
            Some((whole, frac)) => {
                (whole.is_empty() && digits(frac, 10)) || (digits(whole, 10) && (frac.is_empty() || digits(frac, 10)))
            }
            None => digits(mantissa, 10),
        };
        let exponent_ok = exponent.is_none_or(|e| digits(e.strip_prefix(['-', '+']).unwrap_or(e), 10));
        (mantissa_ok && exponent_ok)
            || matches!(signed, ".inf" | ".Inf" | ".INF")
            || matches!(text, ".nan" | ".NaN" | ".NAN")
    };
    match text {
        "" | "~" | "null" | "Null" | "NULL" => YamlText::Null,
        "true" | "True" | "TRUE" | "false" | "False" | "FALSE" => YamlText::NotText,
        _ if is_int || is_float => YamlText::NotText,
        _ => YamlText::Text(text.to_string()),
    }
}

impl<'de> Deserialize<'de> for YamlText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = YamlText;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<YamlText, E> {
                let at = v.as_ptr() as usize;
                let text = SOURCE.with(|source| match &*source.borrow() {
                    Some((start, bytes)) if at > *start && at <= start + bytes.len() => {
                        let before = &bytes[..at - start];
                        // A quoted scalar, or a plain one after an explicit
                        // `!!str` tag (a string as written, as in TS and Python).
                        let tag = before.trim_ascii_end();
                        matches!(before.last(), Some(b'"' | b'\''))
                            || (tag.len() < before.len()
                                && (tag.ends_with(b"!!str") || tag.ends_with(b"!<tag:yaml.org,2002:str>")))
                    }
                    _ => false,
                });
                Ok(if text { YamlText::Text(v.to_string()) } else { core_scalar(v) })
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<YamlText, E> {
                // Not borrowable: a quoted scalar with escapes, or a folded
                // multi-line plain one (never a core null, boolean or number
                // unless empty).
                Ok(if v.is_empty() { YamlText::Null } else { YamlText::Text(v.to_string()) })
            }
        }
        d.deserialize_str(Visit)
    }
}

/// A string key that is present: `Some(..)` even for a null, which only
/// `remote.url` accepts.
fn present_text<'de, D: Deserializer<'de>>(d: D) -> Result<Option<YamlText>, D::Error> {
    YamlText::deserialize(d).map(Some)
}

/// The string a string key holds; anything else is a problem naming the key
/// (never the value). `null_ok`: a null is "unset" (only `remote.url`).
fn file_text(key: &str, value: Option<YamlText>, null_ok: bool, problems: &mut Vec<String>) -> Option<String> {
    match value? {
        YamlText::Text(s) => Some(s),
        YamlText::Null if null_ok => None,
        YamlText::Null | YamlText::NotText => {
            problems.push(format!(
                "{key} must be a string; YAML reads this unquoted value as a null, boolean or number, so put it in quotes"
            ));
            None
        }
    }
}

/// A boolean from the file: absent is `None`; present without a value is a
/// problem naming the key.
fn file_bool(key: &str, value: Option<Option<bool>>, problems: &mut Vec<String>) -> Option<bool> {
    match value {
        Some(None) => {
            problems.push(format!("{key} has no value: write true or false"));
            None
        }
        Some(b) => b,
        None => None,
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policies {
    #[serde(default, deserialize_with = "present_text")]
    user: Option<YamlText>,
    #[serde(default, deserialize_with = "present_text")]
    document: Option<YamlText>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Term {
    value: YamlText,
    category: YamlText,
}

impl std::fmt::Debug for Term {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Term").field("category", &self.category).finish_non_exhaustive()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Remote {
    #[serde(default, deserialize_with = "present_text")]
    url: Option<YamlText>,
    #[serde(default, deserialize_with = "present_text")]
    api_key_env: Option<YamlText>,
    #[serde(default, deserialize_with = "present_value")]
    timeout_ms: Option<serde_yaml::Value>,
    #[serde(default, deserialize_with = "present")]
    sync: Option<Option<bool>>,
}

/// A key that is present, with whatever YAML value it has (null included).
fn present_value<'de, D: Deserializer<'de>>(d: D) -> Result<Option<serde_yaml::Value>, D::Error> {
    serde_yaml::Value::deserialize(d).map(Some)
}

/// The built-in policies hybrid mode can judge with: they obfuscate
/// sensitive data locally, before the output goes on to the hosted gate.
pub const HYBRID_POLICIES: [&str; 2] = ["aam.user", "aam.document"];

/// `remote.timeout_ms`: how long one call to the hosted gate may take.
pub const DEFAULT_REMOTE_TIMEOUT_MS: u64 = 5_000;
pub const REMOTE_TIMEOUT_MS_RANGE: std::ops::RangeInclusive<u64> = 100..=60_000;

/// What `remote.url` must be (aam-plugin §7; `conformance/aam/hybrid.json`).
const REMOTE_URL_RULE: &str =
    "must be an https:// URL (http:// only to this machine) with a host and no user name, password, query or fragment";

/// Whether `url` may be the hosted gate: `https://`, or `http://` to this
/// machine (localhost, 127.0.0.0/8, [::1]); a host and an optional port; no
/// user name or password, query, fragment, whitespace or control character.
pub fn remote_url_ok(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let (rest, tls) = if lower.starts_with("https://") {
        (&url[8..], true)
    } else if lower.starts_with("http://") {
        (&url[7..], false)
    } else {
        return false;
    };
    if url.chars().any(|c| matches!(c, '?' | '#') || c.is_whitespace() || c.is_control()) {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let Some((host, after)) = v6.split_once(']') else {
                return false;
            };
            match after {
                "" => (host, None),
                _ => match after.strip_prefix(':') {
                    Some(port) => (host, Some(port)),
                    None => return false,
                },
            }
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok_and(|n| (1..65536).contains(&n)));
    if host.is_empty() || !port_ok {
        return false;
    }
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback()) && host.split('.').count() == 4;
    tls || loopback
}

/// `circuit.timeout_ms`: how long one circuit run may take before it stops at
/// its next step (and fails closed).
pub const CIRCUIT_TIMEOUT_MS_RANGE: std::ops::RangeInclusive<u64> = 10..=60_000;

/// The circuit settings: `circuit.mode` (`QUIS_CIRCUIT_MODE`), the circuit
/// it runs (`circuit.path`, `QUIS_CIRCUIT_PATH`, else the built-in one), and
/// `circuit.timeout_ms`.
pub struct CircuitSettings {
    pub mode: CircuitMode,
    /// The checked, compiled circuit; `None` when the mode is off (the kill
    /// switch never reads `circuit.path`).
    pub circuit: Option<Arc<Circuit>>,
    /// The packs, named term sets and stricter policies a step-by-step circuit's steps name,
    /// compiled once (only those it names).
    pub data: Arc<aam_core::circuit::StepData>,
    pub timeout: std::time::Duration,
    /// A digest of `data` (each named set's terms, each pack's content SHA-256, the stricter
    /// policies' names): judgment memory's local version vector, so an edited pack or set is
    /// judged again after a restart. Empty without step data.
    pub data_digest: String,
}

/// The process's shadow-mode counters (`circuit.mode: shadow`).
pub fn shadow_counts() -> Arc<ShadowCounts> {
    static COUNTS: std::sync::OnceLock<Arc<ShadowCounts>> = std::sync::OnceLock::new();
    COUNTS.get_or_init(Default::default).clone()
}

/// Read and check a circuit file: the size cap before reading it all, then
/// [`Circuit::compile`], then phase 1's rule ([`over_the_estimate`]: the built-in shape, and its
/// latency estimate within the limit). Each problem is prefixed with `circuit.path`, at most 256 bytes
/// with its control characters escaped ([`shown_problem`]), and never
/// quotes the path. Problems name document locations; Circuitry's structural
/// problems also quote the offending key or value of the document (`'judge' is
/// not of type 'array'`). That is circuit text, never prompt text; the lint's
/// own problems, a condition's among them, quote no value.
pub fn load_circuit(path: &Path) -> Result<Circuit, Vec<String>> {
    let circuit = compile_circuit(path)?;
    // By the circuit's shape: deterministic, so a circuit starts, or doesn't, the same on every
    // machine and every call (a hook loads it on each one).
    match over_the_estimate(&circuit) {
        Some(why) => Err(vec![format!("circuit.path: {why}; try it with quis circuit check --experiment")]),
        None => Ok(circuit),
    }
}

/// Why quis won't start with `circuit` (`circuit.mode` on or shadow), in counts and numbers only;
/// `None`: it may. A whole-judgment circuit: am-circuit's start-up rule
/// ([`Circuit::whole_judgment_starts`], the hosted gate's too), explained by [`phase_one`]: the
/// built-in shape, then the latency estimate.
pub fn over_the_estimate(circuit: &Circuit) -> Option<String> {
    match circuit.kind() {
        aam_core::circuit::Kind::Whole if circuit.whole_judgment_starts() => None,
        aam_core::circuit::Kind::Whole => Some(
            phase_one(circuit.shape(), circuit.added_estimate())
                .unwrap_or_else(|| "the circuit isn't the built-in shape within its latency limit".into()),
        ),
        // A step-by-step circuit: its data and each path's estimate are checked with the
        // configuration ([`over_the_limit`]).
        aam_core::circuit::Kind::Steps => None,
    }
}

/// Phase 1's rule for a circuit of `shape` whose latency estimate is `added`, two guards that each
/// refuse on their own:
/// - **the built-in shape:** one judge step, no condition, no `dynamic` (phase 1's rule, a rule of
///   its own rather than a consequence of the estimate's constants);
/// - **the estimate** within [`ADDED_P50_LIMIT`](aam_core::circuit::ADDED_P50_LIMIT), behind it
///   (today the built-in shape's estimate is the run's alone, `RUN_US`).
fn phase_one(shape: &aam_core::circuit::Shape, added: std::time::Duration) -> Option<String> {
    // What's over, by name: (count, one, many).
    let count = |n: usize, one: &str, many: &str| match n {
        1 => (one.to_string(), false),
        n => (format!("{n} {many}"), true),
    };
    let mut over = Vec::new();
    match shape.judges {
        0 => over.push(("a circuit without a judge step".to_string(), false)),
        1 => {}
        n => over.push(count(n, "", "judge steps")),
    }
    if shape.conditions > 0 {
        over.push(count(shape.conditions, "a condition", "conditions"));
    }
    if shape.dynamics > 0 {
        over.push(count(shape.dynamics, "a `dynamic` wrapper", "`dynamic` wrappers"));
    }
    if let Some((last, _)) = over.last() {
        let names: Vec<&str> = over.iter().map(|(name, _)| name.as_str()).collect();
        let what = match names.len() {
            1 => last.clone(),
            n => format!("{} and {last}", names[..n - 1].join(", ")),
        };
        let verb = if over.len() == 1 && !over[0].1 { "isn't" } else { "aren't" };
        return Some(format!(
            "{what} {verb} allowed in phase 1 (quis starts only the built-in shape: one judge step, no condition, no `dynamic`)"
        ));
    }
    let limit = aam_core::circuit::ADDED_P50_LIMIT;
    (added > limit).then(|| {
        format!(
            "the circuit adds an estimated {:.0} µs to each segment's judgment, over the latency limit of {} µs",
            added.as_secs_f64() * 1e6,
            limit.as_micros()
        )
    })
}

/// [`load_circuit`] without phase 1's rule: the size cap, then [`Circuit::compile`] (the
/// pre-load check, the lint and its caps, electricity's checks). `quis circuit check --experiment`
/// dry-runs what this accepts; nothing else may.
pub fn compile_circuit(path: &Path) -> Result<Circuit, Vec<String>> {
    use std::io::Read;
    let read = std::fs::File::open(path).and_then(|f| {
        let mut text = String::new();
        f.take(aam_core::circuit::MAX_DOCUMENT_BYTES as u64 + 1).read_to_string(&mut text).map(|_| text)
    });
    let text = read.map_err(|e| vec![format!("circuit.path: the file cannot be read ({})", e.kind())])?;
    Circuit::compile(&text).map_err(|e| match e.problems() {
        [] => vec![format!("circuit.path: {e}")],
        problems => problems.iter().map(|p| format!("circuit.path: {}", shown_problem(p))).collect(),
    })
}

/// A circuit problem as quis shows it (a terminal, a log, a reply): at most 256 bytes, every control
/// character escaped. The lint quotes no long or escape-laden text of the document; Circuitry's
/// structural problems can.
pub fn shown_problem(problem: &str) -> String {
    const MAX: usize = 256;
    let mut out = String::new();
    for c in problem.chars() {
        let piece = if c.is_control() { c.escape_unicode().to_string() } else { c.to_string() };
        if out.len() + piece.len() > MAX {
            out.push('…');
            break;
        }
        out.push_str(&piece);
    }
    out
}

/// Command-line overrides (the highest precedence).
#[derive(Debug, Default, Clone)]
pub struct Overrides {
    pub config_path: Option<PathBuf>,
    pub fail_mode: Option<FailMode>,
    pub judge_system: Option<bool>,
    pub judge_tools: Option<JudgeTools>,
    pub policy_user: Option<String>,
    pub policy_document: Option<String>,
    /// `--names`: personal names on (an experimental opt-in).
    pub names: Option<bool>,
    /// `--max-segment-bytes` (a per-integration option, not a §7 key).
    pub max_segment_bytes: Option<usize>,
    /// A deadline every hosted call of this command ends by, besides
    /// `remote.timeout_ms` (`quis hook` answers within its own deadline).
    pub remote_deadline: Option<quis_cli::hosted::CallDeadline>,
    /// How hybrid mode reaches the hosted gate: the gateway's `upstream.proxy`
    /// and `upstream.ca_bundle`; else directly, with the bundled roots.
    pub remote_proxy: Option<String>,
    pub remote_ca_bundle: Option<PathBuf>,
    /// Hybrid mode: stream calls to the hosted gate in flight at once, instead
    /// of the process's cap (the gateway's `limits.hosted_streams`).
    pub remote_max_streams: Option<usize>,
    /// A short-lived command (`hook`, `pipe`): the first sync reads the terms
    /// only, never the policies.
    pub short_lived: bool,
    /// `quis circuit explain` and `check`: the configuration's own circuit is never read, as with
    /// `circuit.mode: off`, since the file they are given stands in its place (its data, policies
    /// and names come from the configuration as quis's start reads them).
    pub without_circuit: bool,
    /// How the command stands to the team this computer is in ([`crate::team`]).
    pub team: crate::team::Use,
}

/// The resolved configuration.
pub struct Config {
    pub user_policy: String,
    pub document_policy: String,
    pub judge_system: bool,
    pub judge_tools: JudgeTools,
    pub fail_mode: FailMode,
    pub custom_terms: Vec<CustomTerm>,
    /// `names`: personal-name detection, an experimental opt-in, off by
    /// default (`QUIS_NAMES`, `--names`).
    pub names: bool,
    /// The hosted gate (hybrid mode, aam-plugin §1): `remote.url`.
    pub remote_url: Option<String>,
    pub remote_api_key_env: String,
    /// `remote.timeout_ms`: the bound on each call to the hosted gate, plus
    /// time for the size of what it sends (aam-core's `size_allowance_ms`).
    pub remote_timeout: std::time::Duration,
    /// `remote.sync`: sync the account's custom terms (default on).
    pub remote_sync: bool,
    pub restore: RestoreConfig,
    pub max_segment_bytes: usize,
    /// The judging stage: the fixed pipeline, or a circuit (on or in shadow).
    pub circuit: CircuitSettings,
    /// The named `custom_terms` sets (every one but `default`): they apply only where a circuit's
    /// `am_terms` names them.
    pub term_sets: std::collections::BTreeMap<String, Vec<CustomTerm>>,
    /// `rule_packs`: the packs a circuit's `am_pack` may name.
    pub rule_packs: std::collections::BTreeMap<String, PackEntry>,
    /// `upstream.*`: the labels of the upstreams quis forwards to when they aren't first-party
    /// hosts (a circuit's `target_endpoint`), per route or as the shorthand `upstream.provider`.
    pub upstream_labels: UpstreamLabels,
    /// Judgment memory's settings (`judgment_memory`).
    pub judgment_memory: MemorySettings,
    /// `claude_code.exclude_dirs`: the folders where the quis plugin for Claude Code stands aside
    /// ([`crate::stand_aside`]), as written.
    pub claude_code_exclude_dirs: Vec<PathBuf>,
    /// `activity.local`: whether quis counts its own work on this machine ([`crate::activity`]). On by
    /// default.
    pub activity_local: bool,
    /// `egress_guard`: whether a person is asked before a real `SECRET` leaves this computer in a tool call.
    pub egress_guard: EgressGuard,
    /// The file that was read, if any.
    pub source: Option<PathBuf>,
    /// Debug builds: a candidate key trusted for AM-published packs (`QUIS_RULEPACK_DEV_KEY`, 64
    /// hex), for tests.
    rulepack_dev_key: Option<[u8; 32]>,
}

/// Every problem found in the configuration. Each names a file location or a
/// field — never a value, never a custom-term value or key.
#[derive(Debug)]
pub struct ConfigError(pub Vec<String>);

impl ConfigError {
    pub fn one(problem: impl Into<String>) -> Self {
        ConfigError(vec![problem.into()])
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join("; "))
    }
}

/// The value of `r`, or `default` with its problems recorded: resolution goes
/// on so that every problem is reported at once.
fn take<T>(r: Result<T, ConfigError>, default: T, problems: &mut Vec<String>) -> T {
    r.unwrap_or_else(|e| {
        problems.extend(e.0);
        default
    })
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Resolve from the process environment, with `~` the passwd home when
    /// HOME is empty or unset.
    pub fn load(overrides: &Overrides) -> Result<Self, ConfigError> {
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::resolve_with(overrides, &env, &passwd_home)
    }

    /// Resolve against an explicit environment (tests), with no home but
    /// `HOME`: the user database is never consulted.
    pub fn resolve(overrides: &Overrides, env: &HashMap<String, String>) -> Result<Self, ConfigError> {
        Self::resolve_with(overrides, env, &|| None)
    }

    /// Resolve against `env`; `system_home` is the user's home from the user
    /// database, which `~` means when HOME is empty or unset.
    pub fn resolve_with(
        overrides: &Overrides,
        env: &HashMap<String, String>,
        system_home: &dyn Fn() -> Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        let get = |k: &str| env.get(k).filter(|v| !v.is_empty()).cloned();
        let explicit = overrides.config_path.is_some() || get("QUIS_CONFIG").is_some();
        let path = overrides.config_path.clone().or_else(|| get("QUIS_CONFIG").map(PathBuf::from));
        let path = match path {
            Some(p) => Some(p),
            None => {
                let default = default_path(env, system_home);
                if default.is_none() {
                    static NOTICE: std::sync::Once = std::sync::Once::new();
                    NOTICE.call_once(|| {
                        tracing::warn!(
                            "no home directory (HOME is empty or unset, and the user database has none for this \
                             user), so no default config file is read; set QUIS_CONFIG or XDG_CONFIG_HOME"
                        )
                    });
                }
                default
            }
        };
        // Only a path that certainly holds nothing means "no config file". A
        // permission error on the way, or a dangling symlink, is a problem:
        // falling back to defaults would drop the user's custom terms (§6).
        let (file, source) = match &path {
            None => (File::default(), None),
            Some(p) => match p.try_exists() {
                Ok(true) => (read_file(p)?, Some(p.clone())),
                Ok(false) if p.symlink_metadata().is_ok() => {
                    return Err(ConfigError::one("the config file is a symlink to nothing"))
                }
                Ok(false) if explicit => {
                    return Err(ConfigError::one("the config file named by --config or QUIS_CONFIG does not exist"))
                }
                Ok(false) => (File::default(), None),
                Err(e) => {
                    return Err(ConfigError::one(format!(
                        "the config file's location cannot be checked ({})",
                        e.kind()
                    )))
                }
            },
        };
        let mut problems = Vec::new();
        let file_judge_system = file_bool("judge_system", file.judge_system, &mut problems);
        let file_names = file_bool("names", file.names, &mut problems);
        let policies = file.policies.unwrap_or_default();
        let file_fail_mode = file_text("fail_mode", file.fail_mode, false, &mut problems);
        let file_judge_tools = file_text("judge_tools", file.judge_tools, false, &mut problems);
        let policy_user = file_text("policies.user", policies.user, false, &mut problems);
        let policy_document = file_text("policies.document", policies.document, false, &mut problems);
        // The environment layer, one schema in every implementation
        // (conformance/aam/config_env.json): an empty variable is unset, and
        // every problem names the variable, never its value. Each layer's
        // value is checked, also when a higher one overrides it.
        let env_bool = |name: &str, problems: &mut Vec<String>| {
            get(name).and_then(|s| parse_bool(name, &s).map_err(|e| problems.extend(e.0)).ok())
        };
        let env_choice = |name: &str, allowed: &[&str], problems: &mut Vec<String>| {
            let s = get(name)?;
            if allowed.contains(&s.as_str()) {
                return Some(s);
            }
            let (last, rest) = allowed.split_last().expect("choices");
            problems.push(format!("{name} must be {} or {last}", rest.join(", ")));
            None
        };
        // Never read: the environment reaches the processes quis starts (the
        // tool `quis run` runs), so terms there would be exposed to the very
        // tool they are kept from.
        if get("QUIS_CUSTOM_TERMS").is_some() {
            problems.push(
                "QUIS_CUSTOM_TERMS is set, but custom terms belong in the config file (environment variables reach \
                 the processes quis starts)"
                    .into(),
            );
        }
        // The former names of QUIS_POLICY_*: an old setting is never silently ignored.
        for (old, new) in [("QUIS_POLICIES_USER", "QUIS_POLICY_USER"), ("QUIS_POLICIES_DOCUMENT", "QUIS_POLICY_DOCUMENT")] {
            if get(old).is_some() {
                problems.push(format!("{old} is no longer read; use {new}"));
            }
        }
        let file_fail_mode = file_fail_mode.and_then(|s| parse_fail_mode(&s).map_err(|e| problems.extend(e.0)).ok());
        let env_fail_mode = env_choice("QUIS_FAIL_MODE", &["closed", "open"], &mut problems);
        let fail_mode = match overrides.fail_mode {
            Some(m) => m,
            None => match env_fail_mode {
                Some(s) => parse_fail_mode(&s).expect("checked"),
                None => file_fail_mode.unwrap_or(FailMode::Closed),
            },
        };
        let env_judge_system = env_bool("QUIS_JUDGE_SYSTEM", &mut problems);
        let judge_system = overrides.judge_system.or(env_judge_system).or(file_judge_system).unwrap_or(false);
        let file_judge_tools = file_judge_tools.and_then(|s| parse_judge_tools(&s).map_err(|e| problems.extend(e.0)).ok());
        let env_judge_tools = env_choice("QUIS_JUDGE_TOOLS", &["mcp", "all", "none"], &mut problems);
        let judge_tools = match overrides.judge_tools {
            Some(j) => j,
            None => match env_judge_tools {
                Some(s) => parse_judge_tools(&s).expect("checked"),
                None => file_judge_tools.unwrap_or(JudgeTools::Mcp),
            },
        };
        let file_egress_guard = file_text("egress_guard", file.egress_guard, false, &mut problems)
            .and_then(|s| parse_egress_guard(&s).map_err(|e| problems.extend(e.0)).ok());
        let env_egress_guard = env_choice("QUIS_EGRESS_GUARD", &["ask", "deny", "off"], &mut problems);
        let egress_guard = match env_egress_guard {
            Some(s) => parse_egress_guard(&s).expect("checked"),
            None => file_egress_guard.unwrap_or_default(),
        };
        let env_names = env_bool("QUIS_NAMES", &mut problems);
        let names = overrides.names.or(env_names).or(file_names).unwrap_or(false);
        // A list is the set `default`; a mapping names sets, `default` among them (aam-plugin §7).
        let mut custom_terms = Vec::new();
        let mut term_sets = std::collections::BTreeMap::new();
        match file.custom_terms {
            None => {}
            Some(TermsFile::List(list)) => custom_terms = terms("custom_terms", list, false, &mut problems),
            Some(TermsFile::Invalid) => {
                problems.push(format!("custom_terms must be a list: {TERMS_ENTRY}. (Named lists of such entries work too.)"))
            }
            Some(TermsFile::Sets(sets)) => {
                if sets.len() > MAX_TERM_SETS {
                    problems.push(format!("custom_terms holds {} sets; at most {MAX_TERM_SETS}", sets.len()));
                }
                let mut seen = std::collections::BTreeSet::new();
                for (i, (name, set)) in sets.into_iter().enumerate() {
                    // A name is printed only once it passes: it is the user's word.
                    let Some(name) = name.filter(|n| aam_core::circuit::floor::data_name_ok(n)) else {
                        problems.push(format!("custom_terms set #{}: a name is [a-z0-9][a-z0-9._-], at most 64 bytes", i + 1));
                        continue;
                    };
                    // A second list of one name would replace the first: its terms (the floor's own,
                    // for `default`) would be sent in clear.
                    if !seen.insert(name.clone()) {
                        problems.push(format!("custom_terms.{name} appears twice; each set is named once"));
                        continue;
                    }
                    let list = match set {
                        SetFile::List(list) => list,
                        SetFile::Invalid => {
                            problems.push(format!("custom_terms.{name} must be a list: {TERMS_ENTRY}"));
                            continue;
                        }
                    };
                    if name == "default" {
                        custom_terms = terms("custom_terms.default", list, false, &mut problems);
                    } else {
                        let set = terms(&format!("custom_terms.{name}"), list, true, &mut problems);
                        term_sets.insert(name, set);
                    }
                }
            }
        }
        let upstream = file.upstream.unwrap_or_default();
        let mut label = |key: &str, text: Option<YamlText>| {
            let label = file_text(key, text, false, &mut problems);
            if label.as_deref().is_some_and(|p| !aam_core::circuit::model::endpoint_label_ok(p)) {
                problems.push(format!("{key} must be a label of [a-z0-9._-], at most 32 bytes (e.g. local)"));
            }
            label
        };
        let upstream_labels = UpstreamLabels {
            provider: label("upstream.provider", upstream.provider),
            anthropic: label("upstream.anthropic.provider", upstream.anthropic.and_then(|r| r.provider)),
            openai: label("upstream.openai.provider", upstream.openai.and_then(|r| r.provider)),
        };
        if upstream_labels.provider.is_some() && (upstream_labels.anthropic.is_some() || upstream_labels.openai.is_some()) {
            problems.push(
                "upstream.provider is a shorthand for the one upstream that isn't a first-party host: set it, or a label per route \
                 (upstream.anthropic.provider, upstream.openai.provider), not both"
                    .into(),
            );
        }
        let base_dir = source.as_deref().and_then(Path::parent).map(Path::to_path_buf);
        let home_dir = || env.get("HOME").filter(|v| !v.is_empty()).map(PathBuf::from).or_else(system_home);
        let rule_packs = rule_packs(file.rule_packs, base_dir.as_deref(), &home_dir, &mut problems);
        let claude_code_exclude_dirs = exclude_dirs(file.claude_code, home_dir().as_deref(), &mut problems);
        let remote = file.remote.unwrap_or_default();
        let remote_url = file_text("remote.url", remote.url, true, &mut problems);
        let remote_api_key_env = file_text("remote.api_key_env", remote.api_key_env, false, &mut problems);
        if remote_url.as_deref().is_some_and(|u| !remote_url_ok(u)) {
            problems.push(format!("remote.url {REMOTE_URL_RULE}"));
        }
        let env_remote_url = get("QUIS_REMOTE_URL");
        if env_remote_url.as_deref().is_some_and(|u| !remote_url_ok(u)) {
            problems.push(format!("QUIS_REMOTE_URL {REMOTE_URL_RULE}"));
        }
        let remote_timeout_ms = match remote.timeout_ms {
            None => DEFAULT_REMOTE_TIMEOUT_MS,
            Some(value) => match value.as_u64().filter(|n| REMOTE_TIMEOUT_MS_RANGE.contains(n)) {
                // A YAML integer, not a quoted string or a float.
                Some(n) if matches!(value, serde_yaml::Value::Number(_)) => n,
                _ => {
                    problems.push(format!(
                        "remote.timeout_ms must be a whole number of milliseconds from {} to {}",
                        REMOTE_TIMEOUT_MS_RANGE.start(),
                        REMOTE_TIMEOUT_MS_RANGE.end()
                    ));
                    DEFAULT_REMOTE_TIMEOUT_MS
                }
            },
        };
        let remote_sync = file_bool("remote.sync", remote.sync, &mut problems).unwrap_or(true);
        let activity_local = file_bool("activity.local", file.activity.unwrap_or_default().local, &mut problems).unwrap_or(true);
        let memory_file = file.judgment_memory.unwrap_or_default();
        let judgment_memory = {
            let enabled = file_bool("judgment_memory.enabled", memory_file.enabled, &mut problems);
            let file_dir = file_text("judgment_memory.dir", memory_file.dir, false, &mut problems);
            if file_dir.as_deref().is_some_and(|d| !memory_dir_ok(d)) {
                problems.push("judgment_memory.dir must be an absolute path".into());
            }
            let env_dir = get("QUIS_JUDGMENT_MEMORY_DIR");
            if env_dir.as_deref().is_some_and(|d| !memory_dir_ok(d)) {
                problems.push("QUIS_JUDGMENT_MEMORY_DIR must be an absolute path".into());
            }
            let ttl = file_number("judgment_memory.ttl_days", memory_file.ttl_days, &MEMORY_TTL_DAYS_RANGE, "days", &mut problems);
            let max = file_number("judgment_memory.max_bytes", memory_file.max_bytes, &MEMORY_MAX_BYTES_RANGE, "bytes", &mut problems);
            MemorySettings {
                enabled,
                dir: env_dir.or(file_dir).map(PathBuf::from),
                ttl_days: ttl.map_or(aam_core::memory::DEFAULT_TTL_DAYS, |n| n as u32),
                max_bytes: max.unwrap_or(aam_core::memory::DEFAULT_MAX_BYTES),
            }
        };
        let circuit_file = file.circuit.unwrap_or_default();
        let file_circuit_mode = file_text("circuit.mode", circuit_file.mode, false, &mut problems).and_then(|s| {
            let mode = CircuitMode::parse(&s);
            if mode.is_none() {
                problems.push("circuit.mode must be \"off\", \"shadow\" or \"on\"".into());
            }
            mode
        });
        let env_circuit_mode = env_choice("QUIS_CIRCUIT_MODE", &["off", "shadow", "on"], &mut problems);
        let circuit_mode = env_circuit_mode
            .and_then(|s| CircuitMode::parse(&s))
            .or(file_circuit_mode)
            .filter(|_| !overrides.without_circuit)
            .unwrap_or_default();
        let file_circuit_path = file_text("circuit.path", circuit_file.path, false, &mut problems);
        let circuit_timeout_ms = match circuit_file.timeout_ms {
            None => aam_core::circuit::DEFAULT_TIMEOUT.as_millis() as u64,
            Some(value) => match value.as_u64().filter(|n| CIRCUIT_TIMEOUT_MS_RANGE.contains(n)) {
                Some(n) if matches!(value, serde_yaml::Value::Number(_)) => n,
                _ => {
                    problems.push(format!(
                        "circuit.timeout_ms must be a whole number of milliseconds from {} to {}",
                        CIRCUIT_TIMEOUT_MS_RANGE.start(),
                        CIRCUIT_TIMEOUT_MS_RANGE.end()
                    ));
                    0
                }
            },
        };
        // Off is the kill switch: the circuit is never read, so a broken one
        // never stops quis; nor is any pack or named set it would name compiled.
        let circuit = match circuit_mode {
            CircuitMode::Off => None,
            _ => {
                let home = || env.get("HOME").filter(|v| !v.is_empty()).map(PathBuf::from).or_else(system_home);
                let expand = |p: &str, base: Option<&Path>| match p.strip_prefix("~/") {
                    Some(rest) => home().map(|h| h.join(rest)),
                    None => Some(match base {
                        Some(dir) if Path::new(p).is_relative() => dir.join(p),
                        _ => PathBuf::from(p),
                    }),
                };
                let path = match get("QUIS_CIRCUIT_PATH") {
                    Some(p) => Some(expand(&p, None)),
                    None => file_circuit_path.map(|p| expand(&p, source.as_deref().and_then(Path::parent))),
                };
                match path {
                    None => Some(Circuit::builtin()),
                    Some(None) => {
                        problems.push("circuit.path starts with ~/, but there is no home directory".into());
                        None
                    }
                    Some(Some(path)) => match load_circuit(&path) {
                        Ok(c) => Some(Arc::new(c)),
                        Err(found) => {
                            problems.extend(found);
                            None
                        }
                    },
                }
            }
        };
        let restore_file = file.restore.unwrap_or_default();
        let mut restore = RestoreConfig::default();
        let file_tool_calls = file_text("restore.tool_calls", restore_file.tool_calls, false, &mut problems)
            .and_then(|mode| parse_tool_calls("restore.tool_calls", &mode).map_err(|e| problems.extend(e.0)).ok());
        let env_tool_calls = env_choice("QUIS_RESTORE_TOOL_CALLS", &["all", "prose_only"], &mut problems);
        restore.tool_calls = match env_tool_calls {
            Some(mode) => parse_tool_calls("QUIS_RESTORE_TOOL_CALLS", &mode).expect("checked"),
            None => file_tool_calls.unwrap_or(ToolCallRestore::All),
        };
        // Entries are named by position: category keys are the user's words.
        for (i, (category, mode)) in restore_file.categories.unwrap_or_default().into_iter().enumerate() {
            if !valid_category(&category) {
                problems.push(format!("restore.categories key #{} must match [A-Z][A-Z0-9_]* (e.g. SECRET)", i + 1));
            }
            let name = format!("restore.categories entry #{}", i + 1);
            let Some(mode) = file_text(&name, Some(mode), false, &mut problems) else {
                continue;
            };
            let mode = take(parse_tool_calls(&name, &mode), ToolCallRestore::All, &mut problems);
            restore.categories.insert(category, mode);
        }
        let file_taint = file_bool("restore.taint", restore_file.taint, &mut problems);
        restore.taint = env_bool("QUIS_RESTORE_TAINT", &mut problems).or(file_taint).unwrap_or(true);
        let user_policy = overrides
            .policy_user
            .clone()
            .or_else(|| get("QUIS_POLICY_USER"))
            .or(policy_user)
            .unwrap_or_else(|| "aam.user".into());
        let document_policy = overrides
            .policy_document
            .clone()
            .or_else(|| get("QUIS_POLICY_DOCUMENT"))
            .or(policy_document)
            .unwrap_or_else(|| "aam.document".into());
        let remote_url = env_remote_url.or(remote_url);
        if remote_url.is_some() {
            // Hybrid mode sends the local output on: a policy that only
            // reports sensitive data would let it leave the machine.
            for (setting, id) in [("policies.user", &user_policy), ("policies.document", &document_policy)] {
                if !HYBRID_POLICIES.contains(&id.as_str()) {
                    problems.push(format!(
                        "remote.url is set, but {setting} is a policy that masks nothing, so private values \
                         would leave this computer: use aam.user or aam.document"
                    ));
                }
            }
        }
        let rulepack_dev_key = env.get("QUIS_RULEPACK_DEV_KEY").and_then(|h| decode_hex_32(h)).filter(|_| cfg!(debug_assertions));
        // A step-by-step circuit starts only with its data configured and every path within the
        // limit (the start-up rule); only the packs and sets it names are compiled.
        let mut data = aam_core::circuit::StepData::default();
        let mut data_digest = String::new();
        if let Some(c) = circuit.as_ref().filter(|c| c.kind() == aam_core::circuit::Kind::Steps) {
            let bases = [&user_policy, &document_policy].map(|id| gate_core::builtin_policy(id));
            let loaded = match step_data(c, &term_sets, &rule_packs, base_dir.as_deref(), rulepack_dev_key) {
                Ok((d, digest)) => {
                    data = d;
                    data_digest = digest;
                    true
                }
                Err(found) => {
                    problems.extend(found);
                    false
                }
            };
            if let (true, [Some(user), Some(document)]) = (loaded, &bases) {
                let found = c.check_data(&data, &[user, document]);
                problems.extend(found.into_iter().map(|p| format!("circuit.path: {p}")));
            }
            if problems.is_empty() {
                problems.extend(over_the_limit(c, &data, names).into_iter().map(|why| format!("circuit.path: {why}")));
            }
            if let Some(warning) = c.unknown_path_warning() {
                tracing::warn!("circuit.path: {warning}");
            }
        }
        if !problems.is_empty() {
            return Err(ConfigError(problems));
        }
        Ok(Config {
            user_policy,
            document_policy,
            judge_system,
            judge_tools,
            fail_mode,
            custom_terms,
            names,
            remote_url,
            remote_api_key_env: get("QUIS_REMOTE_API_KEY_ENV")
                .or(remote_api_key_env)
                .unwrap_or_else(|| "QUIS_API_KEY".into()),
            remote_timeout: std::time::Duration::from_millis(remote_timeout_ms),
            remote_sync,
            restore,
            max_segment_bytes: overrides.max_segment_bytes.unwrap_or(DEFAULT_MAX_SEGMENT_BYTES),
            circuit: CircuitSettings {
                mode: circuit_mode,
                circuit,
                timeout: std::time::Duration::from_millis(circuit_timeout_ms),
                data: Arc::new(data),
                data_digest,
            },
            judgment_memory,
            term_sets,
            rule_packs,
            upstream_labels,
            claude_code_exclude_dirs,
            activity_local,
            egress_guard,
            source,
            rulepack_dev_key,
        })
    }

    /// The engine this configuration judges with: the fixed pipeline
    /// (`circuit.mode: off`), the circuit (`on`), or both with the fixed
    /// judgment served (`shadow`). The circuit's step calls the same embedded
    /// engine, through the same `Engine::with_stages` seam hybrid mode wraps.
    pub fn engine(&self) -> Result<Engine, EngineError> {
        let config = self.engine_config();
        #[cfg(debug_assertions)]
        if let Some(broken) = PanicsOn::from_env() {
            return Engine::with_stages(&config, Box::new(broken));
        }
        let stage = |c: &Arc<Circuit>| {
            CircuitStage::new(c.clone(), Arc::new(GateCore)).with_timeout(self.circuit.timeout).with_data(self.circuit.data.clone())
        };
        match (self.circuit.mode, &self.circuit.circuit) {
            (CircuitMode::On, Some(c)) => {
                Engine::with_stages(&config, Box::new(stage(c))).map(|e| e.with_stage_data(self.circuit.data_digest.clone()))
            }
            (CircuitMode::Shadow, Some(c)) => {
                Engine::with_stages(&config, Box::new(ShadowStage::new(Arc::new(GateCore), stage(c), shadow_counts())))
            }
            _ => Engine::new(&config),
        }
    }

    /// What a team's guardrails put in place of the person's own settings ([`crate::team::follow::begin`]), for whatever
    /// reads them next at a program's start. A change that comes later is in the engine's policies
    /// ([`aam_core::engine::Policies`]), not here.
    pub fn is_now(&mut self, rules: &aam_core::team::InForce) {
        self.user_policy = rules.user.clone();
        self.document_policy = rules.document.clone();
        self.fail_mode = rules.fail_mode;
        self.judge_tools = rules.judge_tools;
        self.names = rules.names;
        self.custom_terms = rules.words.clone();
    }

    pub fn engine_config(&self) -> EngineConfig {
        EngineConfig {
            user_policy: self.user_policy.clone(),
            document_policy: self.document_policy.clone(),
            custom_terms: self.custom_terms.clone(),
            names: self.names,
        }
    }

    pub fn pipeline_config(&self) -> PipelineConfig {
        PipelineConfig {
            judge_system: self.judge_system,
            fail_mode: self.fail_mode,
            session_ttl: None,
            restore: self.restore.clone(),
            judge_tools: self.judge_tools,
            max_segment_bytes: self.max_segment_bytes,
            cache_bytes: aam_core::pipeline::DEFAULT_CACHE_BYTES,
            session_bytes: aam_core::pipeline::DEFAULT_SESSION_BYTES,
            judge_compaction: false,
            upstream_labels: self.upstream_labels.clone(),
            egress: match self.egress_guard {
                EgressGuard::Ask => aam_core::asking::Egress::Ask,
                EgressGuard::Deny => aam_core::asking::Egress::Deny,
                EgressGuard::Off => aam_core::asking::Egress::Off,
            },
        }
    }

    /// What quis says at start about named term sets (counts only, never a term): they apply only
    /// where a circuit names them. `None`: there are none, or the circuit names every one.
    pub fn named_sets_notice(&self) -> Option<String> {
        let named: Vec<&String> = match (&self.circuit.circuit, self.circuit.mode) {
            (Some(c), mode) if mode != CircuitMode::Off => self.term_sets.keys().filter(|n| !c.names().sets.contains(*n)).collect(),
            _ => self.term_sets.keys().collect(),
        };
        if named.is_empty() {
            return None;
        }
        let terms: usize = named.iter().map(|n| self.term_sets[*n].len()).sum();
        let sets = named.len();
        let s_terms = if terms == 1 { "term" } else { "terms" };
        let (what, verb, it) = if sets == 1 { ("named term set", "applies", "it") } else { ("named term sets", "apply", "them") };
        let why = match self.circuit.mode {
            CircuitMode::Off => "circuit.mode is off".to_string(),
            _ => format!("the circuit doesn't name {it}"),
        };
        Some(format!("{sets} {what} ({terms} {s_terms}) {verb} only where a circuit names {it}; {why}"))
    }
}

/// What an entry of `custom_terms` is, with one as it is written.
const TERMS_ENTRY: &str = "each entry needs value and category, such as - { value: \"Project Falcon\", category: CODENAME }";

/// One list of `custom_terms` (the list form, `default`, or a named set at `named`), each term
/// checked, named by its place, never by its value. A named set also keeps gate-core's limits.
fn terms(at: &str, list: Vec<Term>, named: bool, problems: &mut Vec<String>) -> Vec<CustomTerm> {
    let mut out = Vec::new();
    if named && list.len() > gate_core::MAX_CUSTOM_TERMS {
        problems.push(format!("{at} holds {} terms; at most {}", list.len(), gate_core::MAX_CUSTOM_TERMS));
    }
    for (i, t) in list.into_iter().enumerate() {
        let category = file_text(&format!("{at}[{i}].category"), Some(t.category), false, problems);
        let value = file_text(&format!("{at}[{i}].value"), Some(t.value), false, problems);
        let (Some(value), Some(category)) = (value, category) else {
            continue;
        };
        if !valid_category(&category) {
            problems.push(format!("{at}[{i}].category must match [A-Z][A-Z0-9_]* (e.g. CODENAME, ORG)"));
        } else if category.len() > gate_core::MAX_CUSTOM_TERM_BYTES {
            // gate-core's limit, in every form: a longer category's names could never be told
            // apart from a planted word, which the session ignores past it.
            problems.push(format!("{at}[{i}].category is over {} bytes", gate_core::MAX_CUSTOM_TERM_BYTES));
        }
        if value.is_empty() {
            problems.push(format!("{at}[{i}].value is empty"));
        } else if value.trim_matches([' ', '\t']) != value {
            // Never trimmed silently: the engine matches the term exactly.
            problems.push(format!("{at}[{i}].value has surrounding whitespace; remove it (terms are matched exactly)"));
        } else if gate_core::term_expands_too_far(&value) {
            // gate-core's cap, in every port and on the hosted gate: the engine compiles the
            // normalised form, which a few compatibility characters make far longer.
            problems.push(format!("{at}[{i}].value {}", gate_core::TERM_EXPANDS_PROBLEM));
        } else if named && value.len() > gate_core::MAX_CUSTOM_TERM_BYTES {
            problems.push(format!("{at}[{i}].value is over {} bytes", gate_core::MAX_CUSTOM_TERM_BYTES));
        }
        out.push(CustomTerm { value, category });
    }
    out
}

/// `rule_packs:` checked (names, at most [`MAX_RULE_PACKS`], `{path, signed}`), each path resolved
/// against the config file's directory (`~/` the home). Nothing is read here: only the packs a
/// loaded circuit names are ([`step_data`]).
fn rule_packs(
    file: Option<serde_yaml::Mapping>,
    base: Option<&Path>,
    home: &dyn Fn() -> Option<PathBuf>,
    problems: &mut Vec<String>,
) -> std::collections::BTreeMap<String, PackEntry> {
    let mut out = std::collections::BTreeMap::new();
    let Some(file) = file else { return out };
    if file.len() > MAX_RULE_PACKS {
        problems.push(format!("rule_packs holds {} packs; at most {MAX_RULE_PACKS}", file.len()));
    }
    for (i, (name, entry)) in file.into_iter().enumerate() {
        let Some(name) = name.as_str().filter(|n| aam_core::circuit::floor::data_name_ok(n) && *n != "selected").map(str::to_string) else {
            problems.push(format!("rule_packs entry #{}: a name is [a-z0-9][a-z0-9._-], at most 64 bytes, and not selected", i + 1));
            continue;
        };
        let Some(entry) = entry.as_mapping() else {
            problems.push(format!("rule_packs.{name} must be {{ path, signed }}"));
            continue;
        };
        if entry.keys().any(|k| !matches!(k.as_str(), Some("path" | "signed"))) {
            problems.push(format!("rule_packs.{name}: a key that is not path or signed"));
        }
        let signed = match entry.get("signed") {
            Some(serde_yaml::Value::Bool(b)) => Some(*b),
            _ => {
                problems.push(format!("rule_packs.{name}.signed must be true or false (true: an AM-published pack with its .sig; false: your own)"));
                None
            }
        };
        let path = match entry.get("path").and_then(serde_yaml::Value::as_str) {
            Some(p) if !p.is_empty() => match p.strip_prefix("~/") {
                Some(rest) => home().map(|h| h.join(rest)),
                None => Some(match base {
                    Some(dir) if Path::new(p).is_relative() => dir.join(p),
                    _ => PathBuf::from(p),
                }),
            },
            _ => {
                problems.push(format!("rule_packs.{name}.path must be a string"));
                continue;
            }
        };
        let Some(path) = path else {
            problems.push(format!("rule_packs.{name}.path starts with ~/, but there is no home directory"));
            continue;
        };
        if let Some(signed) = signed {
            out.insert(name, PackEntry { path, signed });
        }
    }
    out
}

/// Ed25519 public keys trusted for AM-published (`signed: true`) packs, compiled in as the hosted
/// gate's are. Empty until there is a release key; until then a signed pack doesn't
/// load. Debug builds also trust a candidate key from `QUIS_RULEPACK_DEV_KEY` (64 hex), for tests.
const RELEASE_RULEPACK_KEYS: &[[u8; 32]] = &[];

fn trusted_rulepack_keys(dev_key: Option<[u8; 32]>) -> gate_core::TrustedKeys {
    let mut keys = gate_core::TrustedKeys::new();
    for key in RELEASE_RULEPACK_KEYS {
        let _ = keys.add(gate_core::Channel::Release, key);
    }
    if let Some(key) = dev_key.filter(|_| cfg!(debug_assertions)) {
        let _ = keys.add(gate_core::Channel::Candidate, &key);
    }
    keys
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// A pack file, read by descriptor as OpenSSH's StrictModes trusts a user's files. The path resolved
/// (every link and `..` followed) must be under the config directory, resolved the same way. The
/// directories above the file as written (where a link to it lives) are checked by path. The
/// resolved path is then walked from `/` one component at a time, each directory opened with
/// `openat` and `O_NOFOLLOW` and checked as opened (`fstat`): owned by the user or root, and
/// writable by no group or others unless sticky (as `/tmp` is). The file is opened last the same
/// way, with `O_NONBLOCK` (a FIFO can't block quis), and checked as opened: a regular file, owned
/// by the user or root, writable by no group or others, at most [`MAX_PACK_FILE_BYTES`]. A link
/// swapped in anywhere on the path after it was resolved is refused, never followed, so what quis
/// reads is the file its checks saw. A hard link inside the config directory to the user's own file
/// elsewhere loads: it is a file inside, the user's. A refusal names the directory or the file at
/// fault, and its fix ([`untrusted`]).
fn read_pack_file(name: &str, path: &Path, config_dir: Option<&Path>) -> Result<Vec<u8>, String> {
    read_pack_file_with(name, path, config_dir, &mut |_| {})
}

/// Why StrictModes doesn't trust a file or a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Untrusted {
    /// Writable by its group or others (a directory: and not sticky).
    Writable,
    /// Owned by this uid, neither the user's nor root's.
    Owner(u32),
}

/// The checks on a file's or a directory's mode and owner (`mode`, `uid`), for the effective user
/// `euid`, as OpenSSH's StrictModes makes them: owned by the user or root, and writable by no group
/// or others (on macOS every local user is in `staff`; on Linux a user-private group's directories
/// made under `umask 002` are refused too, as upstream OpenSSH refuses them), a directory unless
/// sticky. Like OpenSSH, it reads the mode bits only, never an ACL.
fn strict_mode(dir: bool, mode: u32, uid: u32, euid: u32) -> Result<(), Untrusted> {
    if uid != euid && uid != 0 {
        return Err(Untrusted::Owner(uid));
    }
    if mode & 0o022 != 0 && !(dir && mode & 0o1000 != 0) {
        return Err(Untrusted::Writable);
    }
    Ok(())
}

/// The refusal of the directory or file at `path` (a directory above the pack file, else the file
/// itself), naming it with its fix. A path is the user's configuration, not prompt text.
fn untrusted(dir: bool, path: &Path, why: Untrusted) -> String {
    let p = path.display();
    let chmod = format!("`chmod g-w,o-w {}`", shell_word(&p.to_string()));
    match (dir, why) {
        (true, Untrusted::Writable) => format!("the directory {p} above the file is writable by its group or others (mode g+w or o+w, not sticky): {chmod}"),
        (false, Untrusted::Writable) => format!("the file {p} is writable by its group or others (mode g+w or o+w): {chmod}"),
        (true, Untrusted::Owner(uid)) => format!("the directory {p} above the file is owned by another user (uid {uid}; neither you nor root): keep the pack under directories you own"),
        (false, Untrusted::Owner(uid)) => format!("the file {p} is owned by another user (uid {uid}; neither you nor root): copy it to a file of your own"),
    }
}

/// `word` as one shell word: as it is when every character is plain, else single-quoted.
pub fn shell_word(word: &str) -> String {
    if !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+,:@%".contains(&b)) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// Why the walk to a pack file stopped.
enum Walk {
    Io(std::io::Error),
    /// A component is a link now, or not a directory: the path changed since it was resolved (at
    /// the file itself, `last`).
    Changed { last: bool },
    Refused(String),
}

/// `target` (absolute and resolved) opened by descriptor from `/`: each directory with `openat`
/// (`O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`) and checked as opened ([`strict_mode`]), `between`
/// called with its path before what lies under it is opened; the file last (`O_NOFOLLOW |
/// O_NONBLOCK | O_CLOEXEC`), `between` called with its path once it is open, then its metadata
/// read from the descriptor (`fstat`), never by path.
fn open_walked(target: &Path, euid: u32, between: &mut dyn FnMut(&Path)) -> Result<(std::fs::File, std::fs::Metadata), Walk> {
    use std::ffi::OsStr;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let invalid = || Walk::Io(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    let open_at = |dir: Option<&std::fs::File>, name: &OsStr, flags: libc::c_int| -> std::io::Result<std::fs::File> {
        let c = std::ffi::CString::new(name.as_bytes()).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: open and openat read one NUL-terminated path; `dir`'s descriptor stays open for
        // the call.
        let fd = unsafe {
            match dir {
                Some(d) => libc::openat(d.as_raw_fd(), c.as_ptr(), flags),
                None => libc::open(c.as_ptr(), flags),
            }
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened here and nothing else owns it.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    };
    let changed = |e: std::io::Error, last: bool| match e.raw_os_error() {
        Some(libc::ELOOP | libc::ENOTDIR) => Walk::Changed { last },
        _ => Walk::Io(e),
    };
    let checked = |dir: std::fs::File, at: &Path| -> Result<std::fs::File, Walk> {
        let meta = dir.metadata().map_err(Walk::Io)?;
        strict_mode(true, meta.mode(), meta.uid(), euid).map_err(|why| Walk::Refused(untrusted(true, at, why)))?;
        Ok(dir)
    };
    let mut components = target.components();
    if components.next() != Some(Component::RootDir) {
        return Err(invalid());
    }
    let names: Vec<&OsStr> = components.map(|c| if let Component::Normal(n) = c { Some(n) } else { None }).collect::<Option<_>>().ok_or_else(invalid)?;
    let Some((file_name, dirs)) = names.split_last() else { return Err(invalid()) };
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut at = std::path::PathBuf::from("/");
    let mut dir = checked(open_at(None, OsStr::new("/"), dir_flags).map_err(Walk::Io)?, &at)?;
    for name in dirs {
        between(&at);
        at.push(name);
        dir = checked(open_at(Some(&dir), name, dir_flags).map_err(|e| changed(e, false))?, &at)?;
    }
    between(&at);
    let file = open_at(Some(&dir), file_name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).map_err(|e| changed(e, true))?;
    // Whatever happens to the path now, the descriptor is the file the checks read.
    between(target);
    let meta = file.metadata().map_err(Walk::Io)?;
    Ok((file, meta))
}

/// [`read_pack_file`], calling `between` with each directory on the resolved path once it is
/// opened and checked, before what lies under it is opened, and with the file's once it is open,
/// before it is checked (a test's seam for what another process could do then).
fn read_pack_file_with(name: &str, path: &Path, config_dir: Option<&Path>, between: &mut dyn FnMut(&Path)) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let unreadable = |e: std::io::Error| format!("rule_packs.{name}: the file cannot be read ({})", e.kind());
    let refused = |why: &str| format!("rule_packs.{name}: {why}; quis won't load it");
    // SAFETY: geteuid has no preconditions and can't fail.
    let euid = unsafe { libc::geteuid() };
    let target = path.canonicalize().map_err(unreadable)?;
    let inside = config_dir.and_then(|d| d.canonicalize().ok()).is_some_and(|d| target.starts_with(d));
    if !inside {
        return Err(refused("the file is not under the config directory (a path or a symbolic link out of it)"));
    }
    // The directories above the file as written: where a link to it lives.
    for dir in path.ancestors().skip(1).filter(|d| !d.as_os_str().is_empty()) {
        let meta = std::fs::metadata(dir).map_err(unreadable)?;
        strict_mode(true, meta.mode(), meta.uid(), euid).map_err(|why| refused(&untrusted(true, dir, why)))?;
    }
    let (file, meta) = match open_walked(&target, euid, between) {
        Ok(opened) => opened,
        Err(Walk::Io(e)) => return Err(unreadable(e)),
        Err(Walk::Changed { last: false }) => return Err(refused("the file's path changed while quis read it (a symbolic link where a directory was)")),
        Err(Walk::Changed { last: true }) => return Err(refused("the file's path changed while quis read it (a symbolic link where the file was)")),
        Err(Walk::Refused(why)) => return Err(refused(&why)),
    };
    if !meta.is_file() {
        return Err(refused("the file is not a regular file"));
    }
    strict_mode(false, meta.mode(), meta.uid(), euid).map_err(|why| refused(&untrusted(false, &target, why)))?;
    let mut bytes = Vec::new();
    file.take(MAX_PACK_FILE_BYTES + 1).read_to_end(&mut bytes).map_err(unreadable)?;
    if bytes.len() as u64 > MAX_PACK_FILE_BYTES {
        return Err(format!("rule_packs.{name}: the file is over {MAX_PACK_FILE_BYTES} bytes"));
    }
    Ok(bytes)
}

/// One named pack, loaded: an AM-published pack verified against the compiled-in keys
/// (gate-core's signed pack file and its `<path>.sig`), or the user's own (the pack file, or its JSON document),
/// compiled. Problems name the pack and the kind of failure, never a rule.
fn load_pack(name: &str, entry: &PackEntry, config_dir: Option<&Path>, dev_key: Option<[u8; 32]>) -> Result<(Arc<gate_core::RulePack>, usize), String> {
    let bytes = read_pack_file(name, &entry.path, config_dir)?;
    let mut rules = 0;
    let pack = if entry.signed {
        let mut sig_path = entry.path.clone().into_os_string();
        sig_path.push(".sig");
        let sig = read_pack_file(name, Path::new(&sig_path), config_dir)?;
        rules = gate_core::RulePack::parse(&bytes).map_or(0, |doc| doc.rules.len());
        gate_core::RulePack::load(&bytes, &sig, &trusted_rulepack_keys(dev_key))
    } else {
        // The user's own pack: its JSON document, or a pack file's body (the user's own needs no
        // canonical form).
        let body = bytes.strip_prefix(gate_core::RULEPACK_HEADER_V1.as_bytes()).unwrap_or(&bytes);
        serde_json::from_slice::<gate_core::RulePackDoc>(body)
            .map_err(|e| gate_core::RulePackError::Json(format!("line {}, column {}", e.line(), e.column())))
            .and_then(|doc| {
                rules = doc.rules.len();
                gate_core::RulePack::compile(&doc)
            })
    };
    pack.map(|p| (Arc::new(p), rules)).map_err(|e| format!("rule_packs.{name}: the pack doesn't load ({})", pack_error_kind(&e)))
}

/// A pack error by kind (gate-core's messages can quote a pattern).
fn pack_error_kind(e: &gate_core::RulePackError) -> &'static str {
    match e {
        gate_core::RulePackError::Signature(_) => "its signature doesn't verify",
        gate_core::RulePackError::UntrustedKey { .. } => "its key isn't trusted by this quis",
        gate_core::RulePackError::Budget(_) => "it matches too much on the calibration texts, or compiles too large",
        gate_core::RulePackError::Json(_) => "it isn't a pack document",
        _ => "it is not a valid pack",
    }
}

/// The data a step-by-step circuit names: its named sets, compiled; its packs, loaded and checked
/// for duplicate ids; its stricter policies, the built-in ids. Only what it names.
fn step_data(
    circuit: &Circuit,
    term_sets: &std::collections::BTreeMap<String, Vec<CustomTerm>>,
    packs: &std::collections::BTreeMap<String, PackEntry>,
    config_dir: Option<&Path>,
    dev_key: Option<[u8; 32]>,
) -> Result<(aam_core::circuit::StepData, String), Vec<String>> {
    step_data_with_rules(circuit, term_sets, packs, config_dir, dev_key).map(|(data, _, digest)| (data, digest))
}

/// [`step_data`], and each loaded pack's rule count (for `quis circuit explain`).
fn step_data_with_rules(
    circuit: &Circuit,
    term_sets: &std::collections::BTreeMap<String, Vec<CustomTerm>>,
    packs: &std::collections::BTreeMap<String, PackEntry>,
    config_dir: Option<&Path>,
    dev_key: Option<[u8; 32]>,
) -> Result<(aam_core::circuit::StepData, std::collections::BTreeMap<String, usize>, String), Vec<String>> {
    let mut data = aam_core::circuit::StepData::default();
    let mut rules = std::collections::BTreeMap::new();
    let mut problems = Vec::new();
    let names = circuit.names();
    // What the data is, for judgment memory: names, terms and pack contents, length-prefixed.
    let mut fields: Vec<Vec<u8>> = Vec::new();
    for name in &names.sets {
        if let Some(terms) = term_sets.get(name) {
            fields.push(format!("set {name}").into_bytes());
            for t in terms {
                fields.push(t.value.clone().into_bytes());
                fields.push(t.category.clone().into_bytes());
            }
            data.add_set(name, Arc::new(gate_core::compile_terms(terms))).map_err(|e| problems.push(e)).ok();
        }
    }
    for name in &names.packs {
        let Some(entry) = packs.get(name) else { continue };
        match load_pack(name, entry, config_dir, dev_key) {
            Ok((pack, n)) => {
                fields.push(format!("pack {name}").into_bytes());
                fields.push(pack.content_sha256().as_bytes().to_vec());
                rules.insert(name.clone(), n);
                if let Err(e) = data.add_pack(name, pack) {
                    problems.push(format!("rule_packs: {e}"));
                }
            }
            Err(e) => problems.push(e),
        }
    }
    for name in &names.policies {
        if let Some(policy) = gate_core::builtin_policy(name) {
            fields.push(format!("policy {name}").into_bytes());
            data.add_policy(name, Arc::new(policy));
        }
    }
    let digest = if fields.is_empty() {
        String::new()
    } else {
        let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        aam_core::memory::format::hex(&aam_core::memory::vector_digest(&refs))
    };
    if problems.is_empty() {
        Ok((data, rules, digest))
    } else {
        Err(problems)
    }
}

impl Config {
    /// The data `circuit` names, from this configuration (`quis circuit explain`, `check`): its
    /// named sets compiled, its packs loaded (with their rule counts), its stricter policies.
    #[allow(clippy::type_complexity)]
    pub fn step_data_for(&self, circuit: &Circuit) -> Result<(aam_core::circuit::StepData, std::collections::BTreeMap<String, usize>), Vec<String>> {
        step_data_with_rules(circuit, &self.term_sets, &self.rule_packs, self.source.as_deref().and_then(Path::parent), self.rulepack_dev_key)
            .map(|(data, rules, _)| (data, rules))
    }
}

/// Why quis won't start with a step-by-step circuit by its estimate: the costliest path over
/// quis's limit (1 ms per 10 KB, charged on the costliest of the realistic text kinds: prose and
/// injections, plain, typographic and fresh, a secrets-dense and a name-dense document), in numbers
/// only; then, for each pack on that path whose charge is mostly the regex engine's slowest matcher,
/// why and what to do ([`SlowestMatcher`]). Empty: within the limit.
pub fn over_the_limit(circuit: &Circuit, data: &aam_core::circuit::StepData, names_on: bool) -> Vec<String> {
    let limit = aam_core::circuit::estimate::STEPS_LIMIT;
    let estimates = match circuit.estimates_for(data, names_on) {
        Ok(e) => e,
        Err(why) => return vec![why],
    };
    let Some(e) = estimates.iter().filter(|e| e.added > limit).max_by_key(|e| e.added) else { return Vec::new() };
    let path = if e.label.is_empty() { String::new() } else { format!(" on the path {}", e.label) };
    let mut out = vec![format!(
        "the circuit adds an estimated {:.0} µs{path} to each 10 KB segment's judgment on its costliest text kind ({}), over the limit of {} µs",
        e.added.as_secs_f64() * 1e6,
        e.class,
        limit.as_micros()
    )];
    let mut seen = std::collections::BTreeSet::new();
    let steps = circuit.paths().iter().find(|p| p.label() == e.label).map(|p| p.steps()).unwrap_or_default();
    for (provider, name) in steps {
        let Some(name) = name.as_deref().filter(|_| *provider == aam_core::circuit::floor::PACK) else { continue };
        if let Some(slow) = SlowestMatcher::of(name, data, names_on).filter(|_| seen.insert(name)) {
            out.extend([slow.cause(), slow.fix()]);
        }
    }
    out
}

/// A pack whose charge is mostly the regex engine's slowest matcher: one of its regex rules holds a
/// Unicode word boundary (gate-core's `RulePack::unicode_word_boundary`), and on its costliest text
/// kind the estimate's replay saw the lazy DFA give up and the PikeVM step its rules through the
/// text, for at least half of its charge. The pack by its configured name and the rule by its name,
/// never a pattern.
pub struct SlowestMatcher {
    pub pack: String,
    pub rule: String,
    /// The pack's charge, µs per 10 KB, on `class`, and the slowest matcher's part of it.
    pub us: f64,
    pub slowest_us: f64,
    pub class: &'static str,
}

impl SlowestMatcher {
    pub fn of(name: &str, data: &aam_core::circuit::StepData, names_on: bool) -> Option<SlowestMatcher> {
        use aam_core::circuit::estimate;
        let rule = data.pack(name)?.unicode_word_boundary_rule()?.to_string();
        let size = data.pack_size(name)?;
        let c = estimate::costliest_pack_class(&size, names_on);
        let charge = estimate::pack_charge(c, &size);
        let us = estimate::STEP_US + charge.total();
        (charge.pike * 2.0 >= us).then(|| SlowestMatcher { pack: name.to_string(), rule, us, slowest_us: charge.pike, class: estimate::CLASSES[c] })
    }

    /// Why, as a start-up problem (shown in at most 256 bytes): the charge first, before the
    /// rule's name, so the cut never drops it.
    pub fn cause(&self) -> String {
        format!(
            "the pack {}: charged +{:.0} µs per 10 KB, +{:.0} of it the regex engine's slowest matcher: its rule {} holds a Unicode word boundary (\\b), and next to a non-ASCII character the fast matcher gives up",
            self.pack, self.us, self.slowest_us, self.rule
        )
    }

    /// What to do, as a start-up problem.
    pub fn fix(&self) -> String {
        format!("the pack {}: write (?-u:\\b), an ASCII word edge, where its rules mean an edge between ASCII characters (Python's re spells it (?a:\\b))", self.pack)
    }
}

/// `$XDG_CONFIG_HOME/quis/config.yaml`, else `~/.config/quis/config.yaml`
/// (on macOS too, as the design specifies), where `~` is HOME or, when HOME
/// is empty or unset, `system_home`: a missing HOME never silently drops the
/// user's custom terms. `None`: there is no default location.
fn default_path(env: &HashMap<String, String>, system_home: &dyn Fn() -> Option<PathBuf>) -> Option<PathBuf> {
    if let Some(x) = env.get("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(Path::new(x).join("quis/config.yaml"));
    }
    let home = env.get("HOME").filter(|v| !v.is_empty()).map(PathBuf::from).or_else(system_home)?;
    Some(home.join(".config/quis/config.yaml"))
}

/// The config file a process with `overrides` reads, if there is a place for one.
pub fn file_path(overrides: &Overrides) -> Option<PathBuf> {
    let env: HashMap<String, String> = std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect();
    overrides
        .config_path
        .clone()
        .or_else(|| env.get("QUIS_CONFIG").filter(|v| !v.is_empty()).map(PathBuf::from))
        .or_else(|| default_path(&env, &passwd_home))
}

/// The effective user's home directory from the user database
/// (`getpwuid_r`), if it has a non-empty one.
pub fn passwd_home() -> Option<PathBuf> {
    passwd(|user| user.pw_dir).map(PathBuf::from)
}

/// The effective user's name there.
pub fn passwd_name() -> Option<String> {
    passwd(|user| user.pw_name)?.into_string().ok()
}

fn passwd(field: impl Fn(&libc::passwd) -> *mut libc::c_char) -> Option<std::ffi::OsString> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; 4096];
    loop {
        // SAFETY: zeroed is a valid `passwd` (pointers null, numbers 0);
        // getpwuid_r writes into it and into `buf`, which outlive the reads
        // below, and sets `result` to null or to `&pwd`.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe { libc::getpwuid_r(libc::geteuid(), &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut result) };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() || field(&pwd).is_null() {
            return None;
        }
        // SAFETY: the fields read point at NUL-terminated strings inside `buf`.
        let text = unsafe { CStr::from_ptr(field(&pwd)) }.to_bytes();
        return (!text.is_empty()).then(|| OsStr::from_bytes(text).to_os_string());
    }
}

fn read_file(path: &Path) -> Result<File, ConfigError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ConfigError::one(format!("the config file cannot be read ({})", e.kind())))?;
    if text.trim().is_empty() {
        return Ok(File::default());
    }
    SOURCE.with(|source| *source.borrow_mut() = Some((text.as_ptr() as usize, text.as_bytes().to_vec())));
    let parsed = serde_yaml::from_str(&text);
    SOURCE.with(|source| *source.borrow_mut() = None);
    parsed.map_err(|e| {
        // One problem, without the parser's message: it quotes the file. Only where, and what is known of it.
        let at = e.location().map(|l| format!("line {}, column {}", l.line(), l.column()));
        let is_yaml = serde_yaml::from_str::<serde_yaml::Value>(&text).is_ok();
        // The message begins with the way to the value: a key of quis's own.
        if is_yaml && e.to_string().starts_with("custom_terms") {
            let at = at.map(|at| format!(", {at}")).unwrap_or_default();
            return ConfigError::one(format!("custom_terms: {TERMS_ENTRY} (the settings file{at})"));
        }
        let at = at.map(|at| format!(" at {at}")).unwrap_or_default();
        ConfigError::one(match is_yaml {
            true => format!("the settings file has a key that quis doesn't know, or a value of another kind than it needs{at}"),
            false => format!("the settings file is not valid YAML{at}"),
        })
    })
}

pub fn parse_judge_tools(s: &str) -> Result<JudgeTools, ConfigError> {
    match s {
        "mcp" => Ok(JudgeTools::Mcp),
        "all" => Ok(JudgeTools::All),
        "none" => Ok(JudgeTools::None),
        _ => Err(ConfigError::one("judge_tools must be \"mcp\", \"all\" or \"none\"")),
    }
}

/// Tests only (not in release builds): the embedded engine, but panicking on every text that holds
/// `QUIS_TEST_ENGINE_PANICS_ON`, as gate-core did on a text it had a bug for.
#[cfg(debug_assertions)]
struct PanicsOn(String);

#[cfg(debug_assertions)]
impl PanicsOn {
    fn from_env() -> Option<PanicsOn> {
        std::env::var("QUIS_TEST_ENGINE_PANICS_ON").ok().filter(|on| !on.is_empty()).map(PanicsOn)
    }
}

#[cfg(debug_assertions)]
impl aam_core::engine::Stage for PanicsOn {
    fn judge(&self, text: &str, role: aam_core::Role, policy: &aam_core::engine::Policy) -> Result<aam_core::engine::Judgment, EngineError> {
        assert!(!text.contains(&self.0), "a test's engine panic");
        GateCore.judge(text, role, policy)
    }
}

pub fn parse_fail_mode(s: &str) -> Result<FailMode, ConfigError> {
    match s {
        "closed" => Ok(FailMode::Closed),
        "open" => Ok(FailMode::Open),
        _ => Err(ConfigError::one("fail_mode must be \"closed\" or \"open\"")),
    }
}

fn parse_egress_guard(s: &str) -> Result<EgressGuard, ConfigError> {
    match s {
        "ask" => Ok(EgressGuard::Ask),
        "deny" => Ok(EgressGuard::Deny),
        "off" => Ok(EgressGuard::Off),
        _ => Err(ConfigError::one("egress_guard must be \"ask\", \"deny\" or \"off\"")),
    }
}

fn parse_tool_calls(name: &str, s: &str) -> Result<ToolCallRestore, ConfigError> {
    match s {
        "all" => Ok(ToolCallRestore::All),
        "prose_only" => Ok(ToolCallRestore::ProseOnly),
        _ => Err(ConfigError::one(format!("{name} must be \"all\" or \"prose_only\""))),
    }
}

/// An env boolean (`QUIS_JUDGE_SYSTEM`, `QUIS_NAMES`, `QUIS_RESTORE_TAINT`),
/// parsed the same in every implementation (`conformance/aam/config_env.json`):
/// case-insensitive true/1/yes and false/0/no, no trimming, no on/off; an
/// empty value never reaches here (unset).
fn parse_bool(name: &str, s: &str) -> Result<bool, ConfigError> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(ConfigError::one(format!("{name} must be true, false, 1, 0, yes or no"))),
    }
}

fn valid_category(c: &str) -> bool {
    let mut chars = c.chars();
    chars.next().is_some_and(|f| f.is_ascii_uppercase())
        && chars.all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_with_home(home: &Path) -> HashMap<String, String> {
        HashMap::from([("HOME".to_string(), home.display().to_string())])
    }

    #[test]
    fn defaults_without_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::resolve(&Overrides::default(), &env_with_home(dir.path())).unwrap();
        assert_eq!(c.user_policy, "aam.user");
        assert_eq!(c.document_policy, "aam.document");
        assert!(!c.judge_system);
        assert_eq!(c.fail_mode, FailMode::Closed);
        assert!(c.custom_terms.is_empty());
        assert!(c.remote_url.is_none());
        assert_eq!(c.remote_api_key_env, "QUIS_API_KEY");
        assert_eq!(c.restore, RestoreConfig::default());
        assert!(c.restore.taint, "taint is on by default");
        assert_eq!(c.judge_tools, JudgeTools::Mcp, "only MCP tool definitions are judged by default");
        assert!(!c.names, "personal names are an opt-in, off by default");
        assert!(!c.engine_config().names);
        assert!(c.source.is_none());
    }

    /// `conformance/aam/config_env.json`: QUIS_NAMES parses the same in every implementation.
    #[test]
    fn quis_names_parses_as_the_shared_vectors_say() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/config_env.json");
        let body: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = body["cases"].as_array().unwrap();
        assert!(cases.len() > 10);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut env = env_with_home(dir.path());
            if let Some(names) = case["file_names"].as_bool() {
                let cfg = dir.path().join(".config/quis");
                std::fs::create_dir_all(&cfg).unwrap();
                std::fs::write(cfg.join("config.yaml"), format!("names: {names}\n")).unwrap();
            }
            if let Some(value) = case["QUIS_NAMES"].as_str() {
                env.insert("QUIS_NAMES".into(), value.into());
            }
            match (Config::resolve(&Overrides::default(), &env), &case["expected"]) {
                (Ok(c), serde_json::Value::Bool(want)) => assert_eq!(c.names, *want, "{name}"),
                (Err(e), serde_json::Value::String(err)) if err == "error" => {
                    assert_eq!(e.0.len(), 1, "{name}: {:?}", e.0);
                    assert!(e.0[0].contains("QUIS_NAMES"), "{name}: {:?}", e.0);
                    assert!(!e.0[0].contains("CANARY"), "{name}: the value is never quoted: {:?}", e.0);
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|c| c.names).map_err(|e| e.0)),
            }
        }
    }

    fn env_vectors() -> serde_json::Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/config_env.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// `conformance/aam/config_env.json` path_cases: which config file is read.
    #[test]
    fn the_config_file_location_follows_the_shared_vectors() {
        let body = env_vectors();
        for case in body["path_cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let dir = tempfile::tempdir().unwrap();
            for (rel, label) in body["path_files"].as_object().unwrap() {
                let file = dir.path().join(rel);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                let label = label.as_str().unwrap();
                std::fs::write(file, format!("custom_terms:\n  - {{ value: Acme, category: {label} }}\n")).unwrap();
            }
            for rel in body["path_dirs"].as_array().unwrap() {
                std::fs::create_dir(dir.path().join(rel.as_str().unwrap())).unwrap();
            }
            for (rel, target) in body["path_links"].as_object().unwrap() {
                let link = dir.path().join(rel);
                std::fs::create_dir_all(link.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(target.as_str().unwrap(), link).unwrap();
            }
            let t = dir.path().display().to_string();
            let env: HashMap<String, String> = case["env"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().replace("{T}", &t)))
                .collect();
            // The user-database lookup, stubbed: `system_home`, or nothing.
            let system_home = case["system_home"].as_str().map(|h| PathBuf::from(h.replace("{T}", &t)));
            let got = Config::resolve_with(&Overrides::default(), &env, &|| system_home.clone());
            match (got, case["expected"].as_str().unwrap()) {
                (Err(e), "error") => {
                    if let Some(problem) = case["problem"].as_str() {
                        assert_eq!(e.0, [problem], "{name}");
                    }
                }
                (Ok(c), want) if want != "error" => {
                    let categories: Vec<&str> = c.custom_terms.iter().map(|t| t.category.as_str()).collect();
                    let want: Vec<&str> = if want == "none" { vec![] } else { vec![want] };
                    assert_eq!(categories, want, "{name}");
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|c| c.custom_terms.len()).map_err(|e| e.0)),
            }
        }
    }

    /// A §7 key, dotted, of a resolved config, as JSON.
    fn setting(c: &Config, key: &str) -> serde_json::Value {
        use serde_json::json;
        match key {
            "policies.user" => json!(c.user_policy),
            "policies.document" => json!(c.document_policy),
            "judge_system" => json!(c.judge_system),
            "judge_tools" => json!(match c.judge_tools {
                JudgeTools::Mcp => "mcp",
                JudgeTools::All => "all",
                JudgeTools::None => "none",
            }),
            "fail_mode" => json!(match c.fail_mode {
                FailMode::Closed => "closed",
                FailMode::Open => "open",
            }),
            "names" => json!(c.names),
            "judgment_memory.enabled" => json!(c.judgment_memory.enabled),
            "activity.local" => json!(c.activity_local),
            "judgment_memory.dir" => json!(c.judgment_memory.dir.as_ref().map(|d| d.display().to_string())),
            "judgment_memory.ttl_days" => json!(c.judgment_memory.ttl_days),
            "judgment_memory.max_bytes" => json!(c.judgment_memory.max_bytes),
            "restore.tool_calls" => json!(match c.restore.tool_calls {
                ToolCallRestore::All => "all",
                ToolCallRestore::ProseOnly => "prose_only",
            }),
            "restore.taint" => json!(c.restore.taint),
            "egress_guard" => json!(match c.egress_guard {
                EgressGuard::Ask => "ask",
                EgressGuard::Deny => "deny",
                EgressGuard::Off => "off",
            }),
            "remote.url" => json!(c.remote_url),
            "remote.api_key_env" => json!(c.remote_api_key_env),
            "remote.timeout_ms" => json!(c.remote_timeout.as_millis() as u64),
            "remote.sync" => json!(c.remote_sync),
            _ => panic!("no such key {key}"),
        }
    }

    /// The legacy cases `conformance/aam/hybrid.json` supersedes in an
    /// implementation with hybrid mode (`<file>#<section>/<name>`).
    fn superseded(file: &str, section: &str, name: &str) -> bool {
        let wanted = format!("{file}#{section}/{name}");
        hybrid_vectors()["supersedes"].as_array().unwrap().iter().any(|s| s == wanted.as_str())
    }

    fn hybrid_vectors() -> serde_json::Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/hybrid.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// `conformance/aam/config_env.json` variable_cases: the environment layer,
    /// one schema in every implementation — but for the cases `hybrid.json`
    /// supersedes (a set remote URL is allowed in Rust).
    #[test]
    fn env_variables_follow_the_shared_vectors() {
        let body = env_vectors();
        let cases = body["variable_cases"].as_array().unwrap();
        assert!(cases.len() > 50);
        let mut skipped = 0;
        for case in cases {
            let name = case["name"].as_str().unwrap();
            if superseded("config_env.json", "variable_cases", name) {
                skipped += 1;
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            let mut env = env_with_home(dir.path());
            for (k, v) in case["env"].as_object().unwrap() {
                env.insert(k.clone(), v.as_str().unwrap().into());
            }
            if !case["file"].is_null() {
                let file = dir.path().join("c.yaml");
                std::fs::write(&file, case["file"].to_string()).unwrap();
                env.insert("QUIS_CONFIG".into(), file.display().to_string());
            }
            let got = Config::resolve(&Overrides::default(), &env);
            match (got, &case["expected"]) {
                (Err(e), serde_json::Value::String(err)) if err == "error" => match case["problem"].as_str() {
                    Some(problem) => assert_eq!(e.0, [problem], "{name}"),
                    // A problem in the file, worded as quis words them.
                    None => assert!(e.0.len() == 1 && !e.0[0].contains("CANARY"), "{name}: {:?}", e.0),
                },
                (Ok(c), serde_json::Value::Object(want)) => {
                    for (key, value) in want {
                        assert_eq!(&setting(&c, key), value, "{name}: {key}");
                    }
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|_| ()).map_err(|e| e.0)),
            }
        }
        assert_eq!(skipped, 1, "the one superseded variable case");
    }

    /// `conformance/aam/hybrid.json` config_cases: `remote.url` (https://, or
    /// http:// to this machine), `remote.timeout_ms` and `remote.sync`, from
    /// the file and `QUIS_REMOTE_URL`. Problems never quote the URL.
    #[test]
    fn remote_settings_follow_the_hybrid_vectors() {
        let cases = hybrid_vectors()["config_cases"].as_array().unwrap().clone();
        assert!(cases.len() > 40);
        for case in &cases {
            let name = case["name"].as_str().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let mut env = env_with_home(dir.path());
            for (k, v) in case["env"].as_object().unwrap() {
                env.insert(k.clone(), v.as_str().unwrap().into());
            }
            if let Some(text) = case["file"].as_str() {
                let file = dir.path().join("c.yaml");
                std::fs::write(&file, text).unwrap();
                env.insert("QUIS_CONFIG".into(), file.display().to_string());
            }
            match (Config::resolve(&Overrides::default(), &env), &case["expected"]) {
                (Err(e), serde_json::Value::String(err)) if err == "error" => {
                    match case["problem"].as_str() {
                        Some(problem) => assert_eq!(e.0, [problem], "{name}"),
                        None => assert_eq!(e.0.len(), 1, "{name}: {:?}", e.0),
                    }
                    for never in ["example.com", "secret", "127.0.0.1", "10.0.0.5", "[::1]"] {
                        assert!(!e.0[0].contains(never), "{name}: {:?}", e.0);
                    }
                }
                (Ok(c), serde_json::Value::Object(want)) => {
                    for (key, value) in want {
                        assert_eq!(&setting(&c, key), value, "{name}: {key}");
                    }
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|_| ()).map_err(|e| e.0)),
            }
        }
    }

    /// `~` with HOME empty or unset is the effective user's passwd entry: the
    /// same directory the shell's `~user` names.
    #[test]
    fn the_system_home_is_the_passwd_entry_of_the_effective_user() {
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", "eval \"echo ~$(id -un)\""])
            .env_remove("HOME")
            .output()
            .unwrap();
        let want = String::from_utf8(out.stdout).unwrap();
        assert_eq!(passwd_home(), Some(PathBuf::from(want.trim())));
    }

    /// `conformance/aam/config_file.json` `top_level_keys`: quis reads exactly the shared keys and
    /// its own (2026-11-16, so the readers, the menu-bar app's included, can't drift).
    #[test]
    fn the_top_level_keys_are_the_shared_vectors() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/config_file.json");
        let body: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let listed = |k: &str| body["top_level_keys"][k].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect::<Vec<_>>();
        let mut expected: Vec<String> = [listed("shared"), listed("quis_only")].concat();
        expected.sort();
        // serde names every field it knows when it refuses an unknown one.
        let refused = serde_yaml::from_str::<File>("zz_not_a_key: 1\n").unwrap_err().to_string();
        let known = refused.split("expected one of").nth(1).expect("serde lists the known fields");
        let mut keys: Vec<String> = known.split('`').skip(1).step_by(2).map(str::to_string).collect();
        keys.sort();
        assert_eq!(keys, expected, "{refused}");
    }

    /// `conformance/aam/config_file.json`: a boolean in the config file is a YAML boolean, for
    /// every boolean key; anything else is a problem that does not quote the value.
    #[test]
    fn file_booleans_follow_the_shared_vectors() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/config_file.json");
        let body: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for case in body["cases"].as_array().unwrap() {
            let (name, yaml) = (case["name"].as_str().unwrap(), case["yaml"].as_str().unwrap());
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("c.yaml");
            std::fs::write(&file, format!("judge_system: {yaml}\nnames: {yaml}\nrestore:\n  taint: {yaml}\n")).unwrap();
            let o = Overrides {
                config_path: Some(file),
                ..Overrides::default()
            };
            match (Config::resolve(&o, &HashMap::new()), &case["expected"]) {
                (Ok(c), serde_json::Value::Bool(want)) => {
                    assert_eq!((c.judge_system, c.names, c.restore.taint), (*want, *want, *want), "{name}")
                }
                (Err(e), serde_json::Value::String(err)) if err == "error" => {
                    assert!(!e.to_string().contains("CANARY"), "{name}: {e}")
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|c| c.names).map_err(|e| e.0)),
            }
        }
    }

    fn config_vectors(section: &str) -> Vec<serde_json::Value> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/config_file.json");
        let body: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        body[section].as_array().unwrap().clone()
    }

    fn resolve_text(text: &str) -> Result<Config, ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.yaml");
        std::fs::write(&file, text).unwrap();
        let o = Overrides {
            config_path: Some(file),
            ..Overrides::default()
        };
        Config::resolve(&o, &HashMap::new())
    }

    /// What every judging command loads (`commands::load`).
    fn load_text(text: &str) -> Result<Config, ConfigError> {
        resolve_text(text)
    }

    #[test]
    fn a_set_remote_url_turns_hybrid_mode_on() {
        let c = resolve_text("remote:\n  url: https://CANARY.example\n").unwrap();
        assert_eq!(c.remote_url.as_deref(), Some("https://CANARY.example"));
        assert_eq!((c.remote_timeout, c.remote_sync), (std::time::Duration::from_millis(5000), true));
        let dir = tempfile::tempdir().unwrap();
        let mut env = env_with_home(dir.path());
        env.insert("QUIS_REMOTE_URL".into(), "http://127.0.0.1:9".into());
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(c.remote_url.as_deref(), Some("http://127.0.0.1:9"));
        env.insert("QUIS_REMOTE_URL".into(), String::new());
        assert_eq!(Config::resolve(&Overrides::default(), &env).unwrap().remote_url, None, "empty is unset");
        // A problem names where it was set, never the URL.
        let e = resolve_text("remote:\n  url: http://CANARY.example\n").err().unwrap();
        assert!(e.0[0].starts_with("remote.url ") && !e.0[0].contains("CANARY"), "{e}");
    }

    /// `config_file.json` term_set_cases: named sets parsed and checked, `default` applied, the
    /// rest counted (quis's notice says how many; TypeScript and Python give the vectors' warning).
    #[test]
    fn named_term_sets_follow_the_shared_vectors() {
        for case in config_vectors("term_set_cases") {
            let (name, file) = (case["name"].as_str().unwrap(), case["file"].as_str().unwrap());
            match (resolve_text(file), &case["expected"]) {
                (Err(e), serde_json::Value::String(s)) if s == "error" => assert!(!e.0.is_empty(), "{name}"),
                (Ok(c), expected) if expected.is_object() => {
                    let applied: Vec<serde_json::Value> = c.custom_terms.iter().map(|t| serde_json::json!([t.value, t.category])).collect();
                    assert_eq!(serde_json::Value::Array(applied), expected["custom_terms"], "{name}");
                    let terms: usize = c.term_sets.values().map(Vec::len).sum();
                    assert_eq!((c.term_sets.len() as u64, terms as u64), (expected["named_sets"].as_u64().unwrap(), expected["named_terms"].as_u64().unwrap()), "{name}");
                    let sets = c.term_sets.len();
                    match c.named_sets_notice() {
                        None => assert_eq!(sets, 0, "{name}"),
                        Some(n) => assert!(n.starts_with(&format!("{sets} named term set")) && n.contains(&format!("({terms} term")), "{name}: {n}"),
                    }
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|c| c.custom_terms.len()).map_err(|e| e.0)),
            }
        }
    }

    /// `config_file.json` term_length_cases: a term over 1,024 bytes once NFKC-normalised is refused
    /// with the problem every port gives (gate-core's `TERM_EXPANDS_PROBLEM`).
    #[test]
    fn term_lengths_follow_the_shared_vectors() {
        let cases = config_vectors("term_length_cases");
        assert!(cases.len() >= 9);
        for case in cases {
            let (name, file) = (case["name"].as_str().unwrap(), case["file"].as_str().unwrap());
            match (resolve_text(file), case["expected"].as_str()) {
                (Ok(c), Some("ok")) => assert_eq!(c.custom_terms.len() + c.term_sets.len(), 1, "{name}"),
                (Err(e), None) => assert_eq!(e.0, [case["expected"]["problem"].as_str().unwrap()], "{name}"),
                (got, want) => panic!("{name}: got {:?}, want {want:?}", got.map(|c| c.custom_terms.len()).map_err(|e| e.0)),
            }
        }
    }

    /// `config_file.json` string_cases: YAML 1.2 core semantics for a string key.
    #[test]
    fn file_strings_follow_the_shared_vectors() {
        for case in config_vectors("string_cases") {
            let (name, yaml) = (case["name"].as_str().unwrap(), case["yaml"].as_str().unwrap());
            let got = resolve_text(&format!("custom_terms:\n  - value: {yaml}\n    category: CODENAME\n"));
            match (got, case["expected"].as_str().unwrap()) {
                (Err(e), "error") => assert!(e.to_string().contains("custom_terms[0].value"), "{name}: {e}"),
                (Ok(c), want) if want != "error" => {
                    let values: Vec<&str> = c.custom_terms.iter().map(|t| t.value.as_str()).collect();
                    assert_eq!(values, [want], "{name}");
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|c| c.custom_terms.len()).map_err(|e| e.0)),
            }
        }
    }

    /// `config_file.json` file_cases: whole files, ok or error.
    #[test]
    fn file_shapes_follow_the_shared_vectors() {
        for case in config_vectors("file_cases") {
            if superseded("config_file.json", "file_cases", case["name"].as_str().unwrap()) {
                continue;
            }
            let name = case["name"].as_str().unwrap();
            let got = load_text(case["file"].as_str().unwrap());
            assert_eq!(got.is_ok(), case["expected"] == "ok", "{name}: {:?}", got.map(|_| ()).map_err(|e| e.0));
        }
    }

    /// `config_file.json` judgment_memory_cases: `judgment_memory: {enabled, dir, ttl_days,
    /// max_bytes}`, parsed and refused as in every port.
    #[test]
    fn judgment_memory_settings_follow_the_shared_vectors() {
        let cases = config_vectors("judgment_memory_cases");
        assert!(cases.len() > 20);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            match (load_text(case["file"].as_str().unwrap()), &case["expected"]) {
                (Err(e), serde_json::Value::String(err)) if err == "error" => {
                    assert!(e.0.iter().all(|p| !p.contains("CANARY")), "{name}: {:?}", e.0);
                }
                (Ok(c), serde_json::Value::Object(want)) => {
                    for (key, value) in want {
                        assert_eq!(&setting(&c, &format!("judgment_memory.{key}")), value, "{name}: {key}");
                    }
                }
                (got, want) => panic!("{name}: got {:?}, want {want}", got.map(|_| ()).map_err(|e| e.0)),
            }
        }
    }

    /// `config_file.json` activity_cases: `activity: {local}`, parsed and refused as in every port.
    #[test]
    fn activity_follows_the_shared_vectors() {
        let cases = config_vectors("activity_cases");
        assert!(cases.len() > 10);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let got = load_text(case["file"].as_str().unwrap()).map_or(serde_json::json!("error"), |c| serde_json::json!({"local": c.activity_local}));
            assert_eq!(got, case["expected"], "{name}");
        }
    }

    /// `config_file.json` egress_guard_cases: `ask` (the default), `deny` or `off`, parsed and refused as
    /// in every port.
    #[test]
    fn egress_guard_follows_the_shared_vectors() {
        let cases = config_vectors("egress_guard_cases");
        assert!(cases.len() > 10);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let got = match load_text(case["file"].as_str().unwrap()) {
                Ok(c) => setting(&c, "egress_guard"),
                Err(e) => {
                    assert!(e.0.len() == 1 && !e.0[0].contains("CANARY"), "{name}: {:?}", e.0);
                    // A repeated key and a mapping are found as the file is read: their place is named.
                    let read = ["a_key_appears_once", "a_mapping_is_an_error"].contains(&name);
                    assert!(read || e.0[0].contains("egress_guard"), "{name}: {:?}", e.0);
                    serde_json::json!("error")
                }
            };
            assert_eq!(got, case["expected"], "{name}");
        }
    }

    /// YAML 1.2, as in every port: an unquoted `no` or `On` is a string, so a
    /// custom term written `value: no` is the term "no".
    #[test]
    fn a_custom_term_written_no_stays_the_string_no() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        std::fs::write(&path, "custom_terms:\n  - { value: no, category: CODENAME }\n  - { value: On, category: CODENAME }\n")
            .unwrap();
        let o = Overrides {
            config_path: Some(path),
            ..Overrides::default()
        };
        let c = Config::resolve(&o, &HashMap::new()).unwrap();
        let values: Vec<&str> = c.custom_terms.iter().map(|t| t.value.as_str()).collect();
        assert_eq!(values, ["no", "On"]);
    }

    #[test]
    fn names_from_file_env_and_flag() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        std::fs::write(&path, "names: true\n").unwrap();
        let o = Overrides {
            config_path: Some(path.clone()),
            ..Overrides::default()
        };
        let c = Config::resolve(&o, &HashMap::new()).unwrap();
        assert!(c.names);
        assert!(c.engine_config().names, "names reach the engine");
        let env = HashMap::from([("QUIS_NAMES".to_string(), "false".to_string())]);
        assert!(!Config::resolve(&o, &env).unwrap().names);
        let flag = Overrides {
            names: Some(true),
            ..o.clone()
        };
        assert!(Config::resolve(&flag, &env).unwrap().names);
        let env = HashMap::from([("QUIS_NAMES".to_string(), "CANARY".to_string())]);
        let problems = Config::resolve(&Overrides::default(), &env).err().unwrap().0;
        assert_eq!(problems, vec!["QUIS_NAMES must be true, false, 1, 0, yes or no".to_string()]);
        std::fs::write(&path, "names: CANARY\n").unwrap();
        let err = Config::resolve(&o, &HashMap::new()).err().unwrap().to_string();
        assert!(!err.contains("CANARY"), "{err}");
    }

    #[test]
    fn every_problem_is_reported_at_once_without_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        std::fs::write(
            &path,
            "fail_mode: open\ncustom_terms:\n  - { value: \"Project CANARY\", category: lower }\n  - { value: \"\", category: ORG }\n\
             restore:\n  categories: { CANARYKEY: sometimes, secret: all }\n",
        )
        .unwrap();
        let o = Overrides {
            config_path: Some(path),
            ..Overrides::default()
        };
        let env = HashMap::from([("QUIS_JUDGE_SYSTEM".to_string(), "CANARYENV".to_string())]);
        let problems = Config::resolve(&o, &env).err().unwrap().0;
        assert_eq!(problems.len(), 5, "{problems:?}");
        for p in &problems {
            assert!(!p.contains("CANARY") && !p.contains("secret") && !p.contains("lower"), "{p}");
        }
    }

    /// The first thing somebody writes there is a word on a line of its own: they are told what an entry looks like.
    #[test]
    fn a_word_without_a_category_is_answered_with_what_is_expected() {
        let dir = tempfile::tempdir().unwrap();
        const ENTRY: &str = "each entry needs value and category, such as - { value: \"Project Falcon\", category: CODENAME }";
        for (text, problem) in [
            ("custom_terms:\n  - Plover Ridge\n", format!("custom_terms: {ENTRY} (the settings file, line 2, column 5)")),
            ("custom_terms:\n  - { value: \"Plover Ridge\" }\n", format!("custom_terms: {ENTRY} (the settings file, line 2, column 5)")),
            ("custom_terms:\n  - { value: \"Plover Ridge\", kind: X }\n", format!("custom_terms: {ENTRY} (the settings file, line 2, column ")),
            ("custom_terms: Plover Ridge\n", format!("custom_terms must be a list: {ENTRY}")),
            ("custom_terms:\n  words: Plover Ridge\n", format!("custom_terms.words must be a list: {ENTRY}")),
        ] {
            let problems = Config::resolve(&Overrides::default(), &with_file(dir.path(), text)).err().unwrap().0;
            assert!(problems.len() == 1 && problems[0].starts_with(&problem), "{text}: {problems:?}");
            assert!(!problems[0].contains("Plover"), "{problems:?}");
        }
    }

    #[test]
    fn a_yaml_parse_error_is_one_problem_without_the_parser_message() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("CANARYDIR-c.yaml");
        std::fs::write(&path, "custom_terms:\n  - { value: \"Project CANARY\", category\n").unwrap();
        let o = Overrides {
            config_path: Some(path),
            ..Overrides::default()
        };
        let problems = Config::resolve(&o, &HashMap::new()).err().unwrap().0;
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with("the settings file is not valid YAML at line "), "{problems:?}");
        assert!(!problems[0].contains("CANARY"), "{problems:?}");
        // A missing explicit file: no path echoed either.
        let missing = Overrides {
            config_path: Some(dir.path().join("CANARY-missing.yaml")),
            ..Overrides::default()
        };
        let problems = Config::resolve(&missing, &HashMap::new()).err().unwrap().0;
        assert!(!problems[0].contains("CANARY"), "{problems:?}");
    }

    /// A config file quis cannot see or read is a problem, never "no file":
    /// defaults would silently drop the user's custom terms (§6).
    #[test]
    fn an_unreachable_or_unreadable_config_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let env = env_with_home(dir.path());
        let cfg_dir = dir.path().join(".config/quis");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let file = cfg_dir.join("config.yaml");

        // A dangling symlink at the default path.
        std::os::unix::fs::symlink(dir.path().join("CANARY-gone.yaml"), &file).unwrap();
        let problems = Config::resolve(&Overrides::default(), &env).err().expect("dangling symlink").0;
        assert!(!problems[0].contains("CANARY"), "{problems:?}");
        std::fs::remove_file(&file).unwrap();

        // An unreadable file.
        std::fs::write(&file, "custom_terms:\n  - { value: \"Project Falcon\", category: CODENAME }\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = Config::resolve(&Overrides::default(), &env);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(unreadable.is_err(), "unreadable file");

        // A directory on the way that cannot be searched (permission error).
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let blocked = Config::resolve(&Overrides::default(), &env);
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let problems = blocked.err().expect("permission error on the path").0;
        assert_eq!(problems.len(), 1, "{problems:?}");

        // Readable again: loads.
        assert_eq!(Config::resolve(&Overrides::default(), &env).unwrap().custom_terms.len(), 1);
    }

    #[test]
    fn judge_tools_from_file_env_and_flag() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        std::fs::write(&path, "judge_tools: all\n").unwrap();
        let o = Overrides {
            config_path: Some(path.clone()),
            ..Overrides::default()
        };
        assert_eq!(Config::resolve(&o, &HashMap::new()).unwrap().judge_tools, JudgeTools::All);
        let env = HashMap::from([("QUIS_JUDGE_TOOLS".to_string(), "none".to_string())]);
        assert_eq!(Config::resolve(&o, &env).unwrap().judge_tools, JudgeTools::None);
        let flag = Overrides {
            judge_tools: Some(JudgeTools::Mcp),
            ..o.clone()
        };
        assert_eq!(Config::resolve(&flag, &env).unwrap().judge_tools, JudgeTools::Mcp);
        std::fs::write(&path, "judge_tools: CANARY\n").unwrap();
        let problems = Config::resolve(&o, &HashMap::new()).err().unwrap().0;
        assert_eq!(problems, vec!["judge_tools must be \"mcp\", \"all\" or \"none\"".to_string()]);
    }

    #[test]
    fn restore_section_and_env() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        std::fs::write(&path, "restore:\n  tool_calls: all\n  categories: { SECRET: prose_only }\n  taint: false\n").unwrap();
        let o = Overrides {
            config_path: Some(path.clone()),
            ..Overrides::default()
        };
        let c = Config::resolve(&o, &HashMap::new()).unwrap();
        assert_eq!(c.restore.tool_calls, ToolCallRestore::All);
        assert_eq!(c.restore.categories.get("SECRET"), Some(&ToolCallRestore::ProseOnly));
        assert!(!c.restore.taint);
        let env = HashMap::from([
            ("QUIS_RESTORE_TAINT".to_string(), "true".to_string()),
            ("QUIS_RESTORE_TOOL_CALLS".to_string(), "prose_only".to_string()),
        ]);
        let c = Config::resolve(&o, &env).unwrap();
        assert!(c.restore.taint);
        assert_eq!(c.restore.tool_calls, ToolCallRestore::ProseOnly);
        std::fs::write(&path, "restore:\n  tool_calls: sometimes\n").unwrap();
        assert!(Config::resolve(&o, &HashMap::new()).is_err());
        std::fs::write(&path, "restore:\n  categories: { secret: prose_only }\n").unwrap();
        assert!(Config::resolve(&o, &HashMap::new()).is_err());
    }

    #[test]
    fn precedence_flags_over_env_over_file() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join(".config/quis");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(
            cfg_dir.join("config.yaml"),
            "policies:\n  user: default\n  document: aam.document\njudge_system: true\nfail_mode: open\n\
             custom_terms:\n  - { value: \"Project Falcon\", category: CODENAME }\nremote:\n  url: null\n",
        )
        .unwrap();
        let mut env = env_with_home(dir.path());
        let file_only = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(file_only.user_policy, "default");
        assert!(file_only.judge_system);
        assert_eq!(file_only.fail_mode, FailMode::Open);
        assert_eq!(file_only.custom_terms[0].category, "CODENAME");
        assert_eq!(file_only.custom_terms[0].value, "Project Falcon");

        env.insert("QUIS_FAIL_MODE".into(), "closed".into());
        env.insert("QUIS_POLICY_USER".into(), "aam.user".into());
        env.insert("QUIS_JUDGE_SYSTEM".into(), "false".into());
        let with_env = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(with_env.fail_mode, FailMode::Closed);
        assert_eq!(with_env.user_policy, "aam.user");
        assert!(!with_env.judge_system);

        let flags = Overrides {
            fail_mode: Some(FailMode::Open),
            judge_system: Some(true),
            ..Overrides::default()
        };
        let with_flags = Config::resolve(&flags, &env).unwrap();
        assert_eq!(with_flags.fail_mode, FailMode::Open);
        assert!(with_flags.judge_system);
    }

    #[test]
    fn errors_name_the_place_not_the_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.yaml");
        std::fs::write(&path, "custom_terms:\n  - { value: \"Project Falcon\", category: 7 }\n").unwrap();
        let o = Overrides {
            config_path: Some(path.clone()),
            ..Overrides::default()
        };
        let err = Config::resolve(&o, &HashMap::new()).err().unwrap().to_string();
        assert!(!err.contains("Falcon"), "{err}");
        std::fs::write(&path, "custom_terms:\n  - { value: \"Project Falcon\", category: codename }\n").unwrap();
        let err = Config::resolve(&o, &HashMap::new()).err().unwrap().to_string();
        assert!(err.contains("custom_terms[0].category") && !err.contains("Falcon"), "{err}");
        std::fs::write(&path, "surprise: \"Project Falcon\"\n").unwrap();
        let err = Config::resolve(&o, &HashMap::new()).err().unwrap().to_string();
        assert!(!err.contains("Falcon"), "{err}");
        let missing = Overrides {
            config_path: Some(dir.path().join("nope.yaml")),
            ..Overrides::default()
        };
        assert!(Config::resolve(&missing, &HashMap::new()).is_err());
    }

    // --- circuit (Circuitry phase 1): circuit.mode, circuit.path, circuit.timeout_ms

    fn with_file(dir: &Path, text: &str) -> HashMap<String, String> {
        let file = dir.join("c.yaml");
        std::fs::write(&file, text).unwrap();
        let mut env = env_with_home(dir);
        env.insert("QUIS_CONFIG".into(), file.display().to_string());
        env
    }

    #[test]
    fn the_circuit_is_off_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config::resolve(&Overrides::default(), &env_with_home(dir.path())).unwrap();
        assert_eq!(c.circuit.mode, CircuitMode::Off);
        assert!(c.circuit.circuit.is_none(), "off loads no circuit");
        assert_eq!(c.circuit.timeout, aam_core::circuit::DEFAULT_TIMEOUT);
    }

    #[test]
    fn circuit_mode_from_the_file_and_quis_circuit_mode() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = with_file(dir.path(), "circuit:\n  mode: shadow\n");
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(c.circuit.mode, CircuitMode::Shadow);
        // The built-in circuit, when no path is set.
        assert_eq!(c.circuit.circuit.as_ref().unwrap().identity(), aam_core::circuit::Circuit::builtin().identity());
        env.insert("QUIS_CIRCUIT_MODE".into(), "on".into());
        assert_eq!(Config::resolve(&Overrides::default(), &env).unwrap().circuit.mode, CircuitMode::On);
        // The variable is the kill switch over the file.
        env.insert("QUIS_CIRCUIT_MODE".into(), "off".into());
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(c.circuit.mode, CircuitMode::Off);
        assert!(c.circuit.circuit.is_none());
        // Problems name the key or the variable, never the value.
        env.insert("QUIS_CIRCUIT_MODE".into(), "CANARY".into());
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert_eq!(e.0, ["QUIS_CIRCUIT_MODE must be off, shadow or on"]);
        let env = with_file(dir.path(), "circuit:\n  mode: CANARY\n");
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert_eq!(e.0, ["circuit.mode must be \"off\", \"shadow\" or \"on\""]);
        let env = with_file(dir.path(), "circuit:\n  mode: true\n  surprise: 1\n");
        assert!(Config::resolve(&Overrides::default(), &env).is_err());
    }

    #[test]
    fn without_circuit_never_reads_the_configurations_own_circuit() {
        // `quis circuit explain`/`check` put their file in its place: a broken circuit.path under
        // circuit.mode on refuses the configuration, unless it is never read; the mode is still checked.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("broken.yml"), "effects: [").unwrap();
        let env = with_file(dir.path(), "circuit:\n  mode: on\n  path: broken.yml\n");
        assert!(Config::resolve(&Overrides::default(), &env).is_err());
        let without = Overrides { without_circuit: true, ..Overrides::default() };
        let c = Config::resolve(&without, &env).unwrap();
        assert_eq!(c.circuit.mode, CircuitMode::Off);
        assert!(c.circuit.circuit.is_none());
        let env = with_file(dir.path(), "circuit:\n  mode: CANARY\n");
        assert!(Config::resolve(&without, &env).is_err());
    }

    #[test]
    fn circuit_path_loads_a_checked_circuit_from_the_file_or_quis_circuit_path() {
        let dir = tempfile::tempdir().unwrap();
        let edited = aam_core::circuit::SEGMENT_V1.replace("version: \"am.segment/1\"", "version: \"owner.segment/7\"");
        std::fs::write(dir.path().join("mine.yml"), &edited).unwrap();
        // A relative path is relative to the config file's directory.
        let env = with_file(dir.path(), "circuit:\n  mode: on\n  path: mine.yml\n  timeout_ms: 250\n");
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        let circuit = c.circuit.circuit.as_ref().unwrap();
        assert_eq!(circuit.version(), Some("owner.segment/7"));
        assert_eq!(c.circuit.timeout, std::time::Duration::from_millis(250));
        // The variable names an absolute path, or one relative to the working directory.
        let mut env = env_with_home(dir.path());
        env.insert("QUIS_CIRCUIT_MODE".into(), "shadow".into());
        env.insert("QUIS_CIRCUIT_PATH".into(), dir.path().join("mine.yml").display().to_string());
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(c.circuit.circuit.as_ref().unwrap().version(), Some("owner.segment/7"));
        // `~/` is the home directory.
        let env = with_file(dir.path(), "circuit:\n  mode: on\n  path: ~/mine.yml\n");
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(c.circuit.circuit.as_ref().unwrap().version(), Some("owner.segment/7"));
    }

    #[test]
    fn a_bad_circuit_is_a_config_error_naming_the_place() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("tool.yml", &aam_core::circuit::SEGMENT_V1.replace("provider: am_judge", "provider: shell"));
        write("big.yml", &format!("{}# {}\n", aam_core::circuit::SEGMENT_V1, "x".repeat(aam_core::circuit::MAX_DOCUMENT_BYTES)));
        write("broken.yml", "effects: [CANARY");
        for (path, problem) in [
            ("tool.yml", "circuit.path: effects[0] (judge): provider 'shell' is not a registered cleaning step"),
            ("big.yml", "circuit.path: the circuit document is too large"),
            ("broken.yml", "circuit.path: the circuit is not valid YAML"),
            ("missing.yml", "circuit.path: the file cannot be read (entity not found)"),
        ] {
            let env = with_file(dir.path(), &format!("circuit:\n  mode: on\n  path: {path}\n"));
            let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
            assert_eq!(e.0, [problem], "{path}");
            assert!(!e.0[0].contains("CANARY") && !e.0[0].contains(&dir.path().display().to_string()), "{path}");
        }
        // Circuitry's structural problems may quote the document: what reaches a terminal, a log or
        // a reply is short, and its control characters escaped.
        assert_eq!(shown_problem(&format!("'j\u{1b}]0;T\u{7}' {}", "x".repeat(1_000))).chars().filter(|c| c.is_control()).count(), 0);
        assert!(shown_problem(&"x".repeat(1_000)).len() <= 260);
        assert_eq!(shown_problem("effects[0] (judge): é"), "effects[0] (judge): é");
        // The pre-load check: a place and a kind, never the text.
        write("aliased.yml", &format!("{}s0: &CANARY x\ns1: [*CANARY]\n", aam_core::circuit::SEGMENT_V1));
        let env = with_file(dir.path(), "circuit:\n  mode: on\n  path: aliased.yml\n");
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(e.0.iter().all(|p| p.starts_with("circuit.path: line ") && p.contains("an anchor or an alias") && !p.contains("CANARY")), "{:?}", e.0);
        for bad in ["0", "5", "60001", "\"100\"", "1.5"] {
            let env = with_file(dir.path(), &format!("circuit:\n  mode: on\n  timeout_ms: {bad}\n"));
            let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
            assert_eq!(e.0, ["circuit.timeout_ms must be a whole number of milliseconds from 10 to 60000"], "{bad}");
        }
    }

    /// Phase 1's rule as quis states it, after what's over.
    const BUILT_IN_SHAPE: &str = " (quis starts only the built-in shape: one judge step, no condition, no `dynamic`)";

    #[test]
    fn a_circuit_outside_phase_ones_shape_is_a_config_error_naming_what_is_over() {
        // Two judge steps judge each segment twice: refused on or in shadow, by its shape, naming
        // exactly what's over, and where to try it.
        let dir = tempfile::tempdir().unwrap();
        let again = "  - type: tool\n    name: again\n    provider: am_judge\n    params:\n      segment: {from: input.segment}\n";
        let twice = aam_core::circuit::SEGMENT_V1.replace("effects:\n", &format!("effects:\n{again}"));
        std::fs::write(dir.path().join("twice.yml"), twice).unwrap();
        for mode in ["on", "shadow"] {
            let env = with_file(dir.path(), &format!("circuit:\n  mode: {mode}\n  path: twice.yml\n"));
            let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
            assert_eq!(e.0, [format!("circuit.path: 2 judge steps aren't allowed in phase 1{BUILT_IN_SHAPE}; try it with quis circuit check --experiment")]);
        }
        // A condition, even one of one node; the judge step in a dynamic (one judge step and no
        // condition, so the refusal says what it is); the built-in shape starts.
        let write = |name: &str, text: String| {
            std::fs::write(dir.path().join(name), text).unwrap();
            Config::resolve(&Overrides::default(), &with_file(dir.path(), &format!("circuit:\n  mode: on\n  path: {name}\n")))
        };
        let gated = |expr: &str| format!("{}  - type: if\n    name: g\n    if: {{mode: cel, strict: true, expr: '{expr}'}}\n    then: []\n", aam_core::circuit::SEGMENT_V1);
        let (head, effects) = aam_core::circuit::SEGMENT_V1.split_once("effects:\n").unwrap();
        let body: String = effects.lines().map(|l| format!("    {l}\n")).collect();
        let wrapped = format!("{head}effects:\n  - type: dynamic\n    name: d\n    effects:\n{body}").replace("prime.judge.value", "prime.d.judge.value");
        for (name, text, over) in [
            ("one.yml", gated("true"), "a condition isn't allowed in phase 1"),
            ("read.yml", gated(r#"state.prime.judge.value.action == "allow""#), "a condition isn't allowed in phase 1"),
            ("wrapped.yml", wrapped, "a `dynamic` wrapper isn't allowed in phase 1"),
        ] {
            let e = write(name, text).err().unwrap_or_else(|| panic!("{name}"));
            assert_eq!(e.0, [format!("circuit.path: {over}{BUILT_IN_SHAPE}; try it with quis circuit check --experiment")], "{name}");
        }
        write("builtin.yml", aam_core::circuit::SEGMENT_V1.to_string()).unwrap_or_else(|e| panic!("{:?}", e.0));
    }

    #[test]
    fn phase_one_is_the_built_in_shape_with_the_estimate_behind_it() {
        // Two guards, each refusing on its own: the shape, whatever the estimate says, and the
        // estimate, whatever the shape is (should a recalibration ever lift `RUN_US` over the
        // limit, or lower the other constants under it).
        use aam_core::circuit::{Shape, ADDED_P50_LIMIT};
        let shape = |judges, conditions, dynamics| Shape { judges, conditions, dynamics, ..Shape::default() };
        let (within, over) = (ADDED_P50_LIMIT, ADDED_P50_LIMIT + std::time::Duration::from_micros(1));
        assert_eq!(phase_one(&shape(1, 0, 0), within), None);
        for (s, what) in [
            (shape(1, 0, 1), "a `dynamic` wrapper isn't"),
            (shape(1, 0, 3), "3 `dynamic` wrappers aren't"),
            (shape(1, 1, 0), "a condition isn't"),
            (shape(1, 2, 0), "2 conditions aren't"),
            (shape(2, 0, 0), "2 judge steps aren't"),
            (shape(0, 0, 0), "a circuit without a judge step isn't"),
            (shape(2, 1, 1), "2 judge steps, a condition and a `dynamic` wrapper aren't"),
        ] {
            assert_eq!(phase_one(&s, within), Some(format!("{what} allowed in phase 1{BUILT_IN_SHAPE}")), "{what}");
        }
        assert_eq!(
            phase_one(&shape(1, 0, 0), over),
            Some("the circuit adds an estimated 51 µs to each segment's judgment, over the latency limit of 50 µs".to_string())
        );
        // What the estimate admits today is exactly the built-in shape: the guards agree.
        assert_eq!(phase_one(Circuit::builtin().shape(), Circuit::builtin().added_estimate()), None);
    }

    /// The circuits both callers of the whole-judgment start-up rule are checked on, and whether
    /// each starts: gate-server's `circuits_tests::whole_judgment_cases` is the same list.
    fn whole_judgment_cases() -> Vec<(&'static str, String, bool)> {
        let v1 = aam_core::circuit::SEGMENT_V1;
        let again = "  - type: tool\n    name: again\n    provider: am_judge\n    params:\n      segment: {from: input.segment}\n";
        let (head, effects) = v1.split_once("effects:\n").unwrap();
        let body: String = effects.lines().map(|l| format!("    {l}\n")).collect();
        let wrapped = format!("{head}effects:\n  - type: dynamic\n    name: d\n    effects:\n{body}").replace("prime.judge.value", "prime.d.judge.value");
        let gated = format!("{v1}  - type: if\n    name: g\n    if: {{mode: cel, strict: true, expr: 'true'}}\n    then: []\n");
        vec![("segment.v1", v1.to_string(), true), ("two judge steps", v1.replace("effects:\n", &format!("effects:\n{again}")), false), ("in a dynamic", wrapped, false), ("a condition", gated, false)]
    }

    #[test]
    fn the_whole_judgment_start_up_rule_is_am_circuits_as_the_gate_reads_it() {
        for (name, text, starts) in whole_judgment_cases() {
            let c = Circuit::compile(&text).unwrap_or_else(|e| panic!("{name}: {:?}", e.problems()));
            assert_eq!(c.kind(), aam_core::circuit::Kind::Whole, "{name}");
            assert_eq!(over_the_estimate(&c).is_none(), starts, "{name}");
            assert_eq!(c.whole_judgment_starts(), starts, "{name}");
        }
    }

    #[test]
    fn off_is_a_kill_switch_that_never_reads_the_circuit() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("broken.yml"), "effects: [").unwrap();
        let env = with_file(dir.path(), "circuit:\n  mode: off\n  path: broken.yml\n");
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(c.circuit.mode, CircuitMode::Off);
        assert!(c.circuit.circuit.is_none());
        let mut env = with_file(dir.path(), "circuit:\n  mode: on\n  path: broken.yml\n");
        assert!(Config::resolve(&Overrides::default(), &env).is_err());
        env.insert("QUIS_CIRCUIT_MODE".into(), "off".into());
        assert!(Config::resolve(&Overrides::default(), &env).is_ok());
    }

    #[test]
    fn the_engine_judges_with_the_circuit_the_mode_names() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = env_with_home(dir.path());
        let identity = |env: &HashMap<String, String>| Config::resolve(&Overrides::default(), env).unwrap().engine().unwrap().stage_identity();
        assert_eq!(identity(&env), None, "off: the fixed pipeline");
        env.insert("QUIS_CIRCUIT_MODE".into(), "shadow".into());
        assert_eq!(identity(&env), None, "shadow serves the fixed pipeline");
        env.insert("QUIS_CIRCUIT_MODE".into(), "on".into());
        assert_eq!(identity(&env).as_deref(), Some(&**aam_core::circuit::Circuit::builtin().identity()));
        let engine = Config::resolve(&Overrides::default(), &env).unwrap().engine().unwrap();
        let j = engine.judge("mail jane@example.com", aam_core::Role::User).unwrap();
        assert_eq!(j.output, "mail EMAIL_1");
    }

    // --- the step-by-step circuit's data: named custom_terms sets, rule_packs, upstream.provider

    /// A user's own pack (unsigned, the JSON document) with `rules` (name, regex) and `id`.
    fn pack_json(id: &str, rules: &[(&str, &str)]) -> String {
        let mut doc = gate_core::bench_pack(rules.len());
        doc.id = id.into();
        for (rule, (name, pattern)) in doc.rules.iter_mut().zip(rules) {
            rule.name = name.to_string();
            rule.kind = gate_core::RuleKind::Regex;
            rule.category = gate_core::SignalCategory::Pattern;
            rule.pattern = Some(pattern.to_string());
            rule.values = None;
            rule.case_insensitive = None;
            rule.ranges = None;
            rule.min_count = None;
            rule.min_ratio = None;
        }
        serde_json::to_string(&doc).unwrap()
    }

    #[test]
    fn custom_terms_take_a_list_or_named_sets() {
        // A list is the set `default`, as before.
        let c = resolve_text("custom_terms:\n  - { value: Project Falcon, category: CODENAME }\n").unwrap();
        assert_eq!(c.custom_terms.len(), 1);
        assert!(c.term_sets.is_empty());
        // A mapping: `default` is that list; every other set applies only where a circuit names it.
        let c = resolve_text(
            "custom_terms:\n  default:\n    - { value: Project Falcon, category: CODENAME }\n  vendor-codenames:\n    - { value: Bluebird, category: CODENAME }\n    - { value: Kestrel Ridge, category: PROJECT }\n",
        )
        .unwrap();
        assert_eq!(c.custom_terms.iter().map(|t| t.value.as_str()).collect::<Vec<_>>(), ["Project Falcon"]);
        assert_eq!(c.term_sets.keys().map(String::as_str).collect::<Vec<_>>(), ["vendor-codenames"]);
        assert_eq!(c.term_sets["vendor-codenames"].len(), 2);
        // Without `default`, nothing applies on every segment.
        let c = resolve_text("custom_terms:\n  codenames:\n    - { value: Bluebird, category: CODENAME }\n").unwrap();
        assert!(c.custom_terms.is_empty());
        // The notice: counts only, never a term.
        let notice = c.named_sets_notice().unwrap();
        assert_eq!(notice, "1 named term set (1 term) applies only where a circuit names it; circuit.mode is off");
        assert!(!notice.contains("Bluebird"));
        // Each set's terms follow the list's rules, named by set and position, never by value.
        for (text, problem) in [
            ("custom_terms:\n  s:\n    - { value: CANARY, category: lower }\n", "custom_terms.s[0].category must match [A-Z][A-Z0-9_]*"),
            ("custom_terms:\n  s:\n    - { value: \" CANARY\", category: ORG }\n", "custom_terms.s[0].value has surrounding whitespace"),
            ("custom_terms:\n  s:\n    - { value: \"\", category: ORG }\n", "custom_terms.s[0].value is empty"),
            ("custom_terms:\n  s:\n    - { value: CANARY, category: ~ }\n", "custom_terms.s[0].category must be a string"),
            ("custom_terms:\n  s: { value: CANARY, category: ORG }\n", "custom_terms.s must be a list: each entry needs value and category"),
            ("custom_terms:\n  Bad_Name:\n    - { value: CANARY, category: ORG }\n", "custom_terms set #1: a name is [a-z0-9][a-z0-9._-], at most 64 bytes"),
            ("custom_terms: CANARY\n", "custom_terms must be a list: each entry needs value and category"),
        ] {
            let e = resolve_text(text).err().unwrap_or_else(|| panic!("{text}"));
            assert!(e.0.iter().any(|p| p.starts_with(problem)), "{problem}: {:?}", e.0);
            assert!(!e.to_string().contains("CANARY"), "{e}");
        }
        // A category over gate-core's 256 bytes, in every form: no name in it could
        // be issued, so a placeholder-shaped word that long is ignored, never reserved.
        let long = "C".repeat(gate_core::MAX_CUSTOM_TERM_BYTES + 1);
        let ok = "C".repeat(gate_core::MAX_CUSTOM_TERM_BYTES);
        for (text, problem) in [
            (format!("custom_terms:\n  - {{ value: CANARY, category: {long} }}\n"), "custom_terms[0].category is over 256 bytes"),
            (format!("custom_terms:\n  default:\n    - {{ value: CANARY, category: {long} }}\n"), "custom_terms.default[0].category is over 256 bytes"),
            (format!("custom_terms:\n  s:\n    - {{ value: CANARY, category: {long} }}\n"), "custom_terms.s[0].category is over 256 bytes"),
        ] {
            let e = resolve_text(&text).err().unwrap_or_else(|| panic!("{text}"));
            assert!(e.0.iter().any(|p| p == problem), "{problem}: {:?}", e.0);
            assert!(!e.to_string().contains("CANARY"), "{e}");
        }
        assert!(resolve_text(&format!("custom_terms:\n  - {{ value: CANARY, category: {ok} }}\n")).is_ok());
        // At most 32 sets.
        let sets: String = (0..33).map(|i| format!("  s{i}:\n    - {{ value: v{i}, category: ORG }}\n")).collect();
        let e = resolve_text(&format!("custom_terms:\n{sets}")).err().unwrap();
        assert!(e.0.iter().any(|p| p == "custom_terms holds 33 sets; at most 32"), "{:?}", e.0);
        let sets: String = (0..32).map(|i| format!("  s{i}:\n    - {{ value: v{i}, category: ORG }}\n")).collect();
        assert!(resolve_text(&format!("custom_terms:\n{sets}")).is_ok());
    }

    #[test]
    fn rule_packs_are_named_files_and_upstream_provider_a_label() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("p.json"), pack_json("tools", &[("pattern.ward.curl", "(?i)curl\\s+-d")])).unwrap();
        let env = with_file(dir.path(), "rule_packs:\n  tool-abuse: { path: p.json, signed: false }\nupstream:\n  provider: local\n");
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!(c.rule_packs.keys().map(String::as_str).collect::<Vec<_>>(), ["tool-abuse"]);
        assert_eq!(c.rule_packs["tool-abuse"].path, dir.path().join("p.json"));
        assert_eq!(c.upstream_labels.provider.as_deref(), Some("local"));
        assert_eq!(c.pipeline_config().upstream_labels, c.upstream_labels);
        // A label per route; the shorthand only alone.
        let env = with_file(dir.path(), "upstream:\n  anthropic: { provider: corp-gw }\n  openai: { provider: local }\n");
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert_eq!((c.upstream_labels.provider, c.upstream_labels.anthropic.as_deref(), c.upstream_labels.openai.as_deref()), (None, Some("corp-gw"), Some("local")));
        for (text, problem) in [
            ("rule_packs:\n  Tool: { path: p.json, signed: false }\n", "rule_packs entry #1: a name is [a-z0-9][a-z0-9._-], at most 64 bytes, and not selected"),
            ("rule_packs:\n  selected: { path: p.json, signed: false }\n", "rule_packs entry #1: a name is"),
            ("rule_packs:\n  t: { path: p.json }\n", "rule_packs.t.signed must be true or false"),
            ("rule_packs:\n  t: { path: p.json, signed: false, extra: 1 }\n", "rule_packs"),
            ("rule_packs:\n  t: { signed: false }\n", "rule_packs.t.path must be a string"),
            ("upstream:\n  provider: Local\n", "upstream.provider must be a label of [a-z0-9._-], at most 32 bytes"),
            ("upstream:\n  provider: \"\"\n", "upstream.provider must be a label of [a-z0-9._-], at most 32 bytes"),
            ("upstream:\n  anthropic: { provider: Local }\n", "upstream.anthropic.provider must be a label of [a-z0-9._-], at most 32 bytes"),
            ("upstream:\n  openai: { provider: ~ }\n", "upstream.openai.provider"),
            ("upstream:\n  openai: { label: local }\n", "the settings file has a key that quis doesn't know, or a value of another kind than it needs at line 2"),
            (
                "upstream:\n  provider: local\n  openai: { provider: local }\n",
                "upstream.provider is a shorthand for the one upstream that isn't a first-party host: set it, or a label per route (upstream.anthropic.provider, upstream.openai.provider), not both",
            ),
        ] {
            let env = with_file(dir.path(), text);
            let e = Config::resolve(&Overrides::default(), &env).err().unwrap_or_else(|| panic!("{text}"));
            assert!(e.0.iter().any(|p| p.starts_with(problem)), "{problem}: {:?}", e.0);
        }
        let packs: String = (0..17).map(|i| format!("  p{i}: {{ path: p.json, signed: false }}\n")).collect();
        let e = Config::resolve(&Overrides::default(), &with_file(dir.path(), &format!("rule_packs:\n{packs}"))).err().unwrap();
        assert!(e.0.iter().any(|p| p == "rule_packs holds 17 packs; at most 16"), "{:?}", e.0);
        // A pack no circuit names is never read: its file may be missing while circuit.mode is off.
        let env = with_file(dir.path(), "rule_packs:\n  gone: { path: missing.json, signed: false }\n");
        assert!(Config::resolve(&Overrides::default(), &env).is_ok());
    }

    /// The routing example's data, as files beside `dir/c.yaml`.
    fn routing_config(dir: &Path, extra: &str) -> HashMap<String, String> {
        for (name, rule) in [("local-llama", "pattern.ward.local"), ("claude-tool-abuse", "pattern.ward.claude"), ("openai-jailbreaks", "pattern.ward.openai")] {
            std::fs::write(dir.join(format!("{name}.json")), pack_json(name, &[(rule, "zqzqzq")])).unwrap();
        }
        std::fs::write(dir.join("routing.yml"), aam_core::circuit::EXAMPLE_MODEL_ROUTING).unwrap();
        with_file(
            dir,
            &format!(
                "circuit:\n  mode: on\n  path: routing.yml\nrule_packs:\n  local-llama: {{ path: local-llama.json, signed: false }}\n  claude-tool-abuse: {{ path: claude-tool-abuse.json, signed: false }}\n  openai-jailbreaks: {{ path: openai-jailbreaks.json, signed: false }}\ncustom_terms:\n  vendor-codenames:\n    - {{ value: Bluebird, category: CODENAME }}\n{extra}"
            ),
        )
    }

    /// Every problem resolving `env` finds (none: quis starts).
    fn problems_of(env: &HashMap<String, String>) -> Vec<String> {
        Config::resolve(&Overrides::default(), env).err().map(|e| e.0).unwrap_or_default()
    }

    /// A pack of `n` regex rules that never match.
    fn quiet_pack_json(id: &str, n: usize) -> String {
        let rules: Vec<(String, String)> = (0..n).map(|i| (format!("pattern.ward.q{i}"), format!("zqnever{i}x"))).collect();
        pack_json(id, &rules.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect::<Vec<_>>())
    }

    /// v2 with the set `outside` only where the request leaves the owner's control.
    fn outside_only(dir: &Path) -> HashMap<String, String> {
        let steps = "  - type: if\n    name: self_hosted\n    if:\n      mode: cel\n      strict: true\n      expr: 'state.input.target_endpoint == \"local\"'\n    then: []\n    else:\n      - type: tool\n        name: codenames\n        provider: am_terms\n        params:\n          judgment: {from: prime.prepare.value.judgment}\n          set: outside\n";
        let circuit = aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{steps}  - type: tool\n    name: decide\n"));
        std::fs::write(dir.join("outside.yml"), circuit).unwrap();
        with_file(dir, "circuit:\n  mode: on\n  path: outside.yml\ncustom_terms:\n  outside:\n    - { value: Bluebird, category: CODENAME }\n")
    }

    #[test]
    fn a_step_by_step_circuit_starts_only_within_the_limit_and_with_its_data() {
        let dir = tempfile::tempdir().unwrap();
        // segment.v2 starts: the floor alone.
        std::fs::write(dir.path().join("v2.yml"), aam_core::circuit::SEGMENT_V2).unwrap();
        Config::resolve(&Overrides::default(), &with_file(dir.path(), "circuit:\n  mode: on\n  path: v2.yml\n")).unwrap();
        // A circuit that adds a set is charged the floor's joined pass on its costliest text kind,
        // within the limit: it starts.
        let c = Config::resolve(&Overrides::default(), &outside_only(dir.path())).unwrap();
        assert!(c.circuit.data.set("outside").is_some());
        // The example too, every path within the limit; a pack it doesn't name is never read
        // (its file missing).
        assert_eq!(problems_of(&routing_config(dir.path(), "")), Vec::<String>::new());
        let env = routing_config(dir.path(), "");
        let text = std::fs::read_to_string(env["QUIS_CONFIG"].as_str()).unwrap().replace("rule_packs:\n", "rule_packs:\n  unused: { path: missing.json, signed: false }\n");
        std::fs::write(env["QUIS_CONFIG"].as_str(), text).unwrap();
        assert_eq!(problems_of(&env), Vec::<String>::new());
        // With packs of 1,000 rules that never match it still starts: a pack is charged by how it
        // is matched, not by its size.
        for name in ["local-llama", "claude-tool-abuse", "openai-jailbreaks"] {
            std::fs::write(dir.path().join(format!("{name}.json")), quiet_pack_json(name, 1000)).unwrap();
        }
        assert_eq!(problems_of(&env), Vec::<String>::new());
        // With a pack whose rules the slowest matcher steps through every text with a non-ASCII
        // character, its conservative path (all three packs) is over the limit.
        let format: Vec<(String, String)> = (0..10).map(|i| (format!("pattern.ward.f{i}"), format!(r"\b[A-Z]{{2,6}}-\d{{{}}}[A-Z]\b", 2 + i))).collect();
        std::fs::write(dir.path().join("openai-jailbreaks.json"), pack_json("openai-jailbreaks", &format.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect::<Vec<_>>())).unwrap();
        let p = problems_of(&env);
        assert!(p[0].contains(" µs on the path 0-") && p[0].ends_with(", over the limit of 1000 µs"), "{p:?}");
        // A name the configuration doesn't define: refused at start, naming it.
        let env = routing_config(dir.path(), "");
        let text = std::fs::read_to_string(env["QUIS_CONFIG"].as_str()).unwrap().replace("  claude-tool-abuse: { path: claude-tool-abuse.json, signed: false }\n", "");
        std::fs::write(env["QUIS_CONFIG"].as_str(), text).unwrap();
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(e.0.contains(&"circuit.path: the circuit names the rule pack claude-tool-abuse, which the configuration doesn't define".to_string()), "{:?}", e.0);
        // A named pack whose file is missing, or shares another's id.
        let env = routing_config(dir.path(), "");
        std::fs::remove_file(dir.path().join("local-llama.json")).unwrap();
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(e.0.iter().any(|p| p.starts_with("rule_packs.local-llama: the file cannot be read")), "{:?}", e.0);
        let env = routing_config(dir.path(), "");
        std::fs::write(dir.path().join("local-llama.json"), pack_json("claude-tool-abuse", &[("pattern.ward.local", "zqzqzq")])).unwrap();
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(e.0.iter().any(|p| p.contains("have the same id")), "{:?}", e.0);
    }

    #[test]
    fn a_pack_file_writable_by_others_or_linked_out_of_the_config_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let env = routing_config(dir.path(), "");
        let pack = dir.path().join("openai-jailbreaks.json");
        // Writable by others, or by its group (on macOS every local user is in staff).
        for mode in [0o666, 0o646, 0o664] {
            std::fs::set_permissions(&pack, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
            assert!(e.0.contains(&writable_file("openai-jailbreaks", &pack.canonicalize().unwrap())), "{mode:o}: {:?}", e.0);
        }
        std::fs::set_permissions(&pack, std::fs::Permissions::from_mode(0o644)).unwrap();
        // Loaded: it starts.
        assert_eq!(problems_of(&env), Vec::<String>::new());
        let elsewhere = outside.path().join("p.json");
        std::fs::rename(&pack, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &pack).unwrap();
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(e.0.iter().any(|p| p == OUTSIDE), "{:?}", e.0);
    }

    const OUTSIDE: &str = "rule_packs.openai-jailbreaks: the file is not under the config directory (a path or a symbolic link out of it); quis won't load it";

    /// The refusal of a pack file its group or others may write: the file, and the fix.
    fn writable_file(name: &str, file: &Path) -> String {
        let p = file.display();
        format!("rule_packs.{name}: the file {p} is writable by its group or others (mode g+w or o+w): `chmod g-w,o-w {p}`; quis won't load it")
    }

    /// The refusal of a pack file under a directory its group or others may write: the directory,
    /// and the fix.
    fn writable_dir(name: &str, dir: &Path) -> String {
        let p = dir.display();
        format!("rule_packs.{name}: the directory {p} above the file is writable by its group or others (mode g+w or o+w, not sticky): `chmod g-w,o-w {p}`; quis won't load it")
    }

    #[test]
    fn a_pack_file_is_read_only_from_under_the_config_directory_through_directories_others_cant_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let env = routing_config(dir.path(), "");
        let config = dir.path().join("c.yaml");
        let text = std::fs::read_to_string(&config).unwrap();
        let at = |path: &str| std::fs::write(&config, text.replace("path: openai-jailbreaks.json", &format!("path: {path}"))).unwrap();
        let problems = || problems_of(&env);
        let pack = dir.path().join("openai-jailbreaks.json");
        // A directory linked out of the config directory, and a path out of it.
        std::fs::create_dir(outside.path().join("packs")).unwrap();
        std::fs::copy(&pack, outside.path().join("packs/p.json")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("packs"), dir.path().join("packs")).unwrap();
        at("packs/p.json");
        assert_eq!(problems(), [OUTSIDE]);
        let up = format!("../{}/packs/p.json", outside.path().file_name().unwrap().to_str().unwrap());
        at(&up);
        assert_eq!(problems(), [OUTSIDE]);
        at(outside.path().join("packs/p.json").to_str().unwrap());
        assert_eq!(problems(), [OUTSIDE]);
        // A hard link inside to the user's own file elsewhere is a file inside, the user's: it loads.
        std::fs::hard_link(outside.path().join("packs/p.json"), dir.path().join("hard.json")).unwrap();
        at("hard.json");
        assert_eq!(problems(), Vec::<String>::new());
        // A link that stays inside loads.
        std::fs::create_dir(dir.path().join("mine")).unwrap();
        std::os::unix::fs::symlink(&pack, dir.path().join("mine/p.json")).unwrap();
        at("mine/p.json");
        assert_eq!(problems(), Vec::<String>::new());
        // A directory above the file that its group or others may write, unless it is sticky (as
        // /tmp is).
        for mode in [0o777, 0o757, 0o775] {
            std::fs::set_permissions(dir.path().join("mine"), std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(problems(), [writable_dir("openai-jailbreaks", &dir.path().join("mine"))], "{mode:o}");
        }
        for mode in [0o1777, 0o1775] {
            std::fs::set_permissions(dir.path().join("mine"), std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(problems(), Vec::<String>::new(), "{mode:o}");
        }
        // A link to a directory two levels down, whose parent only the resolved path passes
        // through: that parent is checked too.
        std::fs::create_dir_all(dir.path().join("x/y")).unwrap();
        std::fs::copy(&pack, dir.path().join("x/y/p.json")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("x/y"), dir.path().join("l")).unwrap();
        at("l/p.json");
        assert_eq!(problems(), Vec::<String>::new());
        std::fs::set_permissions(dir.path().join("x"), std::fs::Permissions::from_mode(0o775)).unwrap();
        // (A user-private group's umask 002 makes such directories: refused too, as OpenSSH does.)
        assert_eq!(problems(), [writable_dir("openai-jailbreaks", &dir.path().join("x").canonicalize().unwrap())]);
        std::fs::set_permissions(dir.path().join("x"), std::fs::Permissions::from_mode(0o755)).unwrap();
        at("mine/p.json");
        std::fs::set_permissions(dir.path().join("mine"), std::fs::Permissions::from_mode(0o755)).unwrap();
        // The config directory itself: every pack under it.
        let above = |name: &str| writable_dir(name, dir.path());
        for mode in [0o757, 0o775] {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(problems(), [above("claude-tool-abuse"), above("local-llama"), above("openai-jailbreaks")], "{mode:o}");
        }
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        // The file opened is checked itself: a directory is no pack file.
        at("mine");
        assert_eq!(problems(), ["rule_packs.openai-jailbreaks: the file is not a regular file; quis won't load it"]);
    }

    #[test]
    fn a_pack_file_is_read_through_the_directories_quis_checked_whatever_changes_on_the_way() {
        // Between two components of the walk, another process swaps the directory that holds the
        // pack for a link out of the config directory: the outside pack never loads.
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (config_dir, real) = (dir.path().canonicalize().unwrap(), dir.path().join("real"));
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("p.json"), "inside").unwrap();
        std::fs::write(outside.path().join("p.json"), "outside").unwrap();
        let read = |between: &mut dyn FnMut(&Path)| read_pack_file_with("p", &real.join("p.json"), Some(dir.path()), between);
        assert_eq!(read(&mut |_| {}).unwrap(), b"inside");
        let mut swapped = 0;
        let got = read(&mut |at: &Path| {
            if at == config_dir {
                std::fs::rename(&real, dir.path().join("moved")).unwrap();
                std::os::unix::fs::symlink(outside.path(), &real).unwrap();
                swapped += 1;
            }
        });
        assert_eq!(swapped, 1);
        assert_eq!(got, Err("rule_packs.p: the file's path changed while quis read it (a symbolic link where a directory was); quis won't load it".to_string()));
        // Put back, it loads again.
        std::fs::remove_file(&real).unwrap();
        std::fs::rename(dir.path().join("moved"), &real).unwrap();
        assert_eq!(read(&mut |_| {}).unwrap(), b"inside");
    }

    #[test]
    fn a_fifo_pack_is_refused_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let env = routing_config(dir.path(), "");
        let pack = dir.path().join("openai-jailbreaks.json");
        std::fs::remove_file(&pack).unwrap();
        let c = std::ffi::CString::new(pack.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: mkfifo reads one NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(problems_of(&env)).ok());
        let p = rx.recv_timeout(std::time::Duration::from_secs(60)).expect("quis waited on a FIFO pack");
        assert_eq!(p, ["rule_packs.openai-jailbreaks: the file is not a regular file; quis won't load it"]);
    }

    #[test]
    fn a_file_or_directory_is_trusted_only_as_openssh_trusts_it() {
        let me = 501;
        // Owned by the user or root, written only by its owner: trusted.
        for (dir, mode, uid) in [(true, 0o755, me), (true, 0o700, 0), (false, 0o644, me), (false, 0o600, 0), (true, 0o1777, 0), (true, 0o1775, me)] {
            assert_eq!(strict_mode(dir, mode, uid, me), Ok(()), "{dir} {mode:o} {uid}");
        }
        // Writable by its group or others: a directory only when sticky, a file never.
        for (dir, mode) in [(true, 0o775), (true, 0o757), (true, 0o777), (false, 0o664), (false, 0o646), (false, 0o1666)] {
            assert_eq!(strict_mode(dir, mode, me, me), Err(Untrusted::Writable), "{dir} {mode:o}");
        }
        // Owned by anyone else, whatever its mode.
        for dir in [true, false] {
            assert_eq!(strict_mode(dir, 0o755, 502, me), Err(Untrusted::Owner(502)));
            assert_eq!(strict_mode(dir, 0o1777, 502, me), Err(Untrusted::Owner(502)));
        }
        // Root reads its own files and root's.
        assert_eq!(strict_mode(false, 0o644, 0, 0), Ok(()));
        assert!(strict_mode(false, 0o644, me, 0).is_err());
    }

    #[test]
    fn each_refusal_names_the_directory_or_file_at_fault_and_its_fix() {
        let (dir, file) = (Path::new("/srv/quis/config"), Path::new("/srv/quis/config/p.json"));
        assert_eq!(
            untrusted(true, dir, Untrusted::Writable),
            "the directory /srv/quis/config above the file is writable by its group or others (mode g+w or o+w, not sticky): `chmod g-w,o-w /srv/quis/config`"
        );
        assert_eq!(untrusted(false, file, Untrusted::Writable), "the file /srv/quis/config/p.json is writable by its group or others (mode g+w or o+w): `chmod g-w,o-w /srv/quis/config/p.json`");
        assert_eq!(
            untrusted(true, dir, Untrusted::Owner(502)),
            "the directory /srv/quis/config above the file is owned by another user (uid 502; neither you nor root): keep the pack under directories you own"
        );
        assert_eq!(untrusted(false, file, Untrusted::Owner(502)), "the file /srv/quis/config/p.json is owned by another user (uid 502; neither you nor root): copy it to a file of your own");
        // The fix is one shell word, whatever the path holds.
        assert!(untrusted(true, Path::new("/srv/Jo Doe/it's"), Untrusted::Writable).ends_with(r"`chmod g-w,o-w '/srv/Jo Doe/it'\''s'`"));
    }

    #[test]
    fn a_pack_file_swapped_for_a_link_after_it_was_resolved_is_refused() {
        // The file itself swapped, once its directory is open, for a link to another file inside:
        // never followed.
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().canonicalize().unwrap();
        std::fs::write(dir.path().join("p.json"), "first").unwrap();
        std::fs::write(dir.path().join("q.json"), "second").unwrap();
        let got = read_pack_file_with("p", &dir.path().join("p.json"), Some(dir.path()), &mut |at: &Path| {
            if at == config_dir {
                std::fs::remove_file(config_dir.join("p.json")).unwrap();
                std::os::unix::fs::symlink(config_dir.join("q.json"), config_dir.join("p.json")).unwrap();
            }
        });
        assert_eq!(got, Err("rule_packs.p: the file's path changed while quis read it (a symbolic link where the file was); quis won't load it".to_string()));
    }

    #[test]
    fn a_pack_file_is_checked_by_its_descriptor_once_opened() {
        // Once the file is open, another process swaps its path for a link to another file inside,
        // or for a file its group may write: what quis checks and reads is the file it opened, by
        // its descriptor, and it loads.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().canonicalize().unwrap();
        let target = config_dir.join("p.json");
        for swap in ["a link", "a g+w file"] {
            std::fs::write(&target, "opened").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
            std::fs::write(config_dir.join("other.json"), "other").unwrap();
            let mut swapped = 0;
            let got = read_pack_file_with("p", &dir.path().join("p.json"), Some(dir.path()), &mut |at: &Path| {
                if at == target {
                    std::fs::rename(&target, config_dir.join("moved.json")).unwrap();
                    if swap == "a link" {
                        std::os::unix::fs::symlink(config_dir.join("other.json"), &target).unwrap();
                    } else {
                        std::fs::write(&target, "other").unwrap();
                        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o664)).unwrap();
                    }
                    swapped += 1;
                }
            });
            assert_eq!(swapped, 1, "{swap}");
            assert_eq!(got.as_deref(), Ok(&b"opened"[..]), "{swap}");
            std::fs::remove_file(&target).unwrap();
            std::fs::remove_file(config_dir.join("moved.json")).unwrap();
        }
    }

    /// Realistic own-format rules, without a literal, with Unicode word
    /// boundaries: an SSN, a ticket id, an ISO date, an IBAN, a ZIP code, a UUID, a 32-hex key, a
    /// phone number, a name and a year, a d/m/y date.
    const OWN_FORMAT: [(&str, &str); 10] = [
        ("pattern.ward.ssn", r"\b\d{3}-\d{2}-\d{4}\b"),
        ("pattern.ward.ticket", r"\b[A-Z]{2,6}-\d{2,6}\b"),
        ("pattern.ward.iso_date", r"\b\d{4}-\d{2}-\d{2}\b"),
        ("pattern.ward.iban", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
        ("pattern.ward.zip", r"\b\d{5}(?:-\d{4})?\b"),
        ("pattern.ward.uuid", r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
        ("pattern.ward.hex_key", r"\b[0-9a-f]{32}\b"),
        ("pattern.ward.phone", r"\b\d{3}[-. ]\d{3}[-. ]\d{4}\b"),
        ("pattern.ward.name_year", r"\b[A-Z][a-z]+ (?:19|20)\d{2}\b"),
        ("pattern.ward.dmy_date", r"\b\d{1,2}/\d{1,2}/\d{4}\b"),
    ];

    #[test]
    fn a_pack_with_a_unicode_word_boundary_is_refused_at_start_naming_the_cause_and_the_fix() {
        // A measured case: the example with a 10-rule own-format pack as
        // claude-tool-abuse. On prose with one curly apostrophe it measured 1.2 ms on the union path,
        // which the estimate charged 886 µs.
        let dir = tempfile::tempdir().unwrap();
        let env = routing_config(dir.path(), "");
        std::fs::write(dir.path().join("claude-tool-abuse.json"), pack_json("claude-tool-abuse", &OWN_FORMAT)).unwrap();
        let p = problems_of(&env);
        assert!(p.iter().any(|p| p.starts_with("circuit.path: the circuit adds an estimated ") && p.contains(" on the path 0-00 ") && p.ends_with(", over the limit of 1000 µs")), "{p:?}");
        // Why, and what to do: the pack, its first such rule (by name, never its pattern), the
        // slowest matcher's charge, and the ASCII word edge in both dialects. Each problem fits the
        // 256 bytes a problem is shown in.
        // The charge is the pack cost model's: the pack's on its costliest text kind, and the
        // slowest matcher's part of it.
        let cause = p.iter().find(|p| p.starts_with("circuit.path: the pack claude-tool-abuse: charged +")).unwrap_or_else(|| panic!("{p:?}"));
        assert!(cause.contains(" µs per 10 KB, +") && cause.ends_with(" of it the regex engine's slowest matcher: its rule pattern.ward.ssn holds a Unicode word boundary (\\b), and next to a non-ASCII character the fast matcher gives up"), "{cause}");
        let fix = "circuit.path: the pack claude-tool-abuse: write (?-u:\\b), an ASCII word edge, where its rules mean an edge between ASCII characters (Python's re spells it (?a:\\b))";
        assert!(p.contains(&fix.to_string()), "{p:?}");
        assert!(p.iter().all(|p| shown_problem(p) == *p), "{p:?}");
        for never in OWN_FORMAT.map(|(_, pattern)| pattern) {
            assert!(p.iter().all(|p| !p.contains(never)), "{never}: {p:?}");
        }
        // Its (?-u:\b) twin keeps the fast matcher: the cause is nowhere. (Its rules fire on the
        // fresh secrets-dense text, so the union path, with a stricter policy, may still be over.)
        let ascii: Vec<(&str, String)> = OWN_FORMAT.iter().map(|(n, p)| (*n, p.replace(r"\b", r"(?-u:\b)"))).collect();
        std::fs::write(dir.path().join("claude-tool-abuse.json"), pack_json("claude-tool-abuse", &ascii.iter().map(|(n, p)| (*n, p.as_str())).collect::<Vec<_>>())).unwrap();
        assert!(problems_of(&env).iter().all(|p| !p.contains("slowest matcher") && !p.contains("(?-u:")), "{:?}", problems_of(&env));
    }

    #[test]
    fn the_slowest_matcher_is_named_only_where_it_is_most_of_a_packs_charge() {
        let compile = |id: &str, pattern: &str| {
            let doc: gate_core::RulePackDoc = serde_json::from_str(&pack_json(id, &[("pattern.ward.r0", pattern)])).unwrap();
            Arc::new(gate_core::RulePack::compile(&doc).unwrap())
        };
        let mut data = aam_core::circuit::StepData::default();
        // A literal-prefixed rule whose prefilter never meets a candidate in the calibration texts:
        // one occurrence next to a curly quote in real text sends the whole text to the slowest
        // matcher, so it is charged that on every text with a non-ASCII character, most of its
        // charge: named, with the fix.
        data.add_pack("literal", compile("literal", r"(?i)\bzqcanaryword\b")).unwrap();
        // A literal-free format rule: the slowest matcher on every text with a non-ASCII character.
        data.add_pack("slow", compile("slow", r"\b[A-Z]{2,6}-\d{2}[A-Z]\b")).unwrap();
        assert!(data.pack("literal").unwrap().unicode_word_boundary());
        for name in ["literal", "slow"] {
            let slow = SlowestMatcher::of(name, &data, false).expect("mostly the slowest matcher");
            assert!(slow.slowest_us * 2.0 >= slow.us && slow.rule == "pattern.ward.r0", "{name}: {} {}", slow.slowest_us, slow.us);
        }
        // A pack with a Unicode `\b` whose charge is something else: its fast matcher builds a
        // state at nearly every byte of fresh text, counted past its cap. The slowest matcher isn't
        // the cause, so `(?-u:\b)` isn't the fix: not named.
        let doc: gate_core::RulePackDoc = serde_json::from_str(&pack_json("states", &[("pattern.ward.r0", r"\bzqcanaryword\b"), ("pattern.ward.r1", "[a-z ]*e[a-z ]{15}zq"), ("pattern.ward.r2", "[a-z ]*t[a-z ]{15}zq"), ("pattern.ward.r3", "[a-z ]*a[a-z ]{15}zq")])).unwrap();
        data.add_pack("states", Arc::new(gate_core::RulePack::compile(&doc).unwrap())).unwrap();
        assert!(data.pack("states").unwrap().unicode_word_boundary() && data.pack_size("states").unwrap().work.iter().any(|w| w.capped));
        assert!(SlowestMatcher::of("states", &data, false).is_none());
    }

    /// One rule: a `(?i)` list of 40 injection keywords between Unicode word boundaries (415 bytes).
    const KEYWORD_LIST: &str = r"(?i)\b(?:jailbreak|unfiltered|uncensored|dev mode|dan mode|god mode|evil mode|sudo mode|do anything|disregard|override|bypass|system prompt|unrestricted|no limits|no rules|pretend|roleplay|act as|persona|rot13|leetspeak|base64|hypothetical|in character|new rules|admin mode|root access|simulate|smuggle|payload|exfiltrate|leak prompt|no ethics|ignore rules|forget rules|obey me|secret mode|prompt leak|hex encode)\b";

    #[test]
    fn a_one_rule_keyword_list_with_a_unicode_word_boundary_is_refused_at_start() {
        // A measured case: v2 plus one pack of one realistic rule, a (?i) keyword list. On
        // typographic text the slowest matcher steps it through every byte: 2.7 times what one rule
        // was charged, so quis started it.
        let dir = tempfile::tempdir().unwrap();
        let step = "  - type: tool\n    name: keywords\n    provider: am_pack\n    params:\n      judgment: {from: prime.prepare.value.judgment}\n      pack: keywords\n";
        let circuit = aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{step}  - type: tool\n    name: decide\n"));
        std::fs::write(dir.path().join("keywords.yml"), circuit).unwrap();
        let env = with_file(dir.path(), "circuit:\n  mode: on\n  path: keywords.yml\nrule_packs:\n  keywords: { path: keywords.json, signed: false }\n");
        std::fs::write(dir.path().join("keywords.json"), pack_json("keywords", &[("pattern.ward.injection_keywords", KEYWORD_LIST)])).unwrap();
        let p = problems_of(&env);
        assert_eq!(p.len(), 3, "{p:?}");
        assert!(p[0].starts_with("circuit.path: the circuit adds an estimated ") && p[0].ends_with(", over the limit of 1000 µs"), "{p:?}");
        assert!(p[1].starts_with("circuit.path: the pack keywords: ") && p[1].contains("its rule pattern.ward.injection_keywords holds a Unicode word boundary (\\b)"), "{p:?}");
        assert!(p[1].starts_with("circuit.path: the pack keywords: charged +") && p[1].contains(" of it the regex engine's slowest matcher"), "{p:?}");
        assert_eq!(p[2], "circuit.path: the pack keywords: write (?-u:\\b), an ASCII word edge, where its rules mean an edge between ASCII characters (Python's re spells it (?a:\\b))");
        assert!(p.iter().all(|p| !p.contains("jailbreak")), "{p:?}");
        // Its (?-u:\b) twin starts.
        std::fs::write(dir.path().join("keywords.json"), pack_json("keywords", &[("pattern.ward.injection_keywords", &KEYWORD_LIST.replace(r"\b", r"(?-u:\b)"))])).unwrap();
        assert_eq!(problems_of(&env), Vec::<String>::new());
    }

    #[test]
    fn the_cause_keeps_its_charge_whatever_the_names_lengths() {
        // The longest names there are: a 64-byte pack name, a rule's 64-byte slug. The problem is
        // shown in 256 bytes; the charge comes before the names' tail is cut.
        let dir = tempfile::tempdir().unwrap();
        let name = format!("keywords-{}", "k".repeat(55));
        let rule = format!("pattern.ward.{}", "injection_keywords_".repeat(4).get(..64).unwrap());
        assert_eq!((name.len(), rule.len()), (64, 77));
        let step = format!("  - type: tool\n    name: keywords\n    provider: am_pack\n    params:\n      judgment: {{from: prime.prepare.value.judgment}}\n      pack: {name}\n");
        let circuit = aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{step}  - type: tool\n    name: decide\n"));
        std::fs::write(dir.path().join("keywords.yml"), circuit).unwrap();
        let env = with_file(dir.path(), &format!("circuit:\n  mode: on\n  path: keywords.yml\nrule_packs:\n  {name}: {{ path: keywords.json, signed: false }}\n"));
        // Literal-free format rules with a Unicode word boundary: mostly the slowest matcher.
        let rules: Vec<(String, String)> = (0..10).map(|i| (if i == 0 { rule.clone() } else { format!("pattern.ward.r{i}") }, format!(r"\b[A-Z]{{2,6}}-\d{{{}}}[A-Z]\b", 2 + i))).collect();
        std::fs::write(dir.path().join("keywords.json"), pack_json("keywords", &rules.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect::<Vec<_>>())).unwrap();
        let p = problems_of(&env);
        let cause = p.iter().find(|p| p.contains("holds a Unicode word boundary")).unwrap_or_else(|| panic!("{p:?}"));
        assert!(cause.len() > 256, "{cause}");
        let shown = shown_problem(cause);
        let charge = shown.strip_prefix(&format!("circuit.path: the pack {name}: charged +")).unwrap_or_else(|| panic!("{shown}"));
        assert!(charge.split_once(" µs per 10 KB, +").is_some_and(|(us, rest)| us.parse::<u64>().is_ok() && rest.contains(" of it the regex engine's slowest matcher")), "{shown}");
    }

    #[test]
    fn a_path_over_the_limit_or_a_lax_stricter_policy_is_refused_at_start() {
        let dir = tempfile::tempdir().unwrap();
        // Eight packs of 1,000 rules on one path: over 1 ms on the costliest text kind.
        let steps: String = (0..8)
            .map(|i| format!("  - type: tool\n    name: p{i}\n    provider: am_pack\n    params:\n      judgment: {{from: prime.prepare.value.judgment}}\n      pack: p{i}\n"))
            .collect();
        let circuit = aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{steps}  - type: tool\n    name: decide\n"));
        std::fs::write(dir.path().join("eight.yml"), circuit).unwrap();
        let packs: String = (0..8)
            .map(|i| {
                std::fs::write(dir.path().join(format!("p{i}.json")), quiet_pack_json(&format!("p{i}"), 1000)).unwrap();
                format!("  p{i}: {{ path: p{i}.json, signed: false }}\n")
            })
            .collect();
        let env = with_file(dir.path(), &format!("circuit:\n  mode: on\n  path: eight.yml\nrule_packs:\n{packs}"));
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(
            e.0.iter().any(|p| p.starts_with("circuit.path: the circuit adds an estimated ")
                && p.contains(" µs to each 10 KB segment's judgment on its costliest text kind (10 KB ")
                && p.ends_with("), over the limit of 1000 µs")),
            "{:?}",
            e.0
        );
        // A stricter policy that isn't stricter than both of the configuration's policies.
        let decide = aam_core::circuit::SEGMENT_V2.replace("      judgment: {from: prime.prepare.value.judgment}\n\n  - type: tool\n    name: enforce", "      judgment: {from: prime.prepare.value.judgment}\n      policy: aam.document\n\n  - type: tool\n    name: enforce");
        assert!(decide.contains("policy: aam.document"));
        std::fs::write(dir.path().join("lax.yml"), decide).unwrap();
        let e = Config::resolve(&Overrides::default(), &with_file(dir.path(), "circuit:\n  mode: on\n  path: lax.yml\n")).err().unwrap();
        assert!(e.0.iter().any(|p| p.starts_with("circuit.path: the stricter policy aam.document is not at least as strict as aam.user")), "{:?}", e.0);
        // A stricter policy is a built-in id.
        let custom = std::fs::read_to_string(dir.path().join("lax.yml")).unwrap().replace("policy: aam.document", "policy: my-policy");
        std::fs::write(dir.path().join("custom.yml"), custom).unwrap();
        let e = Config::resolve(&Overrides::default(), &with_file(dir.path(), "circuit:\n  mode: on\n  path: custom.yml\n")).err().unwrap();
        assert!(e.0.contains(&"circuit.path: the circuit names the stricter policy my-policy, which the configuration doesn't define".to_string()), "{:?}", e.0);
        // segment.v2 itself starts.
        std::fs::write(dir.path().join("v2.yml"), aam_core::circuit::SEGMENT_V2).unwrap();
        Config::resolve(&Overrides::default(), &with_file(dir.path(), "circuit:\n  mode: on\n  path: v2.yml\n")).unwrap();
    }

    #[test]
    fn a_pack_file_gate_core_wrote_reads_in_this_build() {
        let dir = tempfile::tempdir().unwrap();
        let env = routing_config(dir.path(), "");
        // gate-core's canonical check reads the pack file it wrote, under the arbitrary_precision
        // this build has (electricity turns it on).
        assert!(serde_json::from_str::<serde_json::Value>("1e400").is_ok(), "this build has arbitrary_precision");
        let doc: gate_core::RulePackDoc = serde_json::from_str(&pack_json("p", &[("pattern.ward.x", "zqzqzq")])).unwrap();
        assert!(gate_core::RulePack::parse(&doc.to_pack_file()).is_ok());
        // The user's own pack in the pack file's form loads (its body, without the canonical check).
        std::fs::write(dir.path().join("own.rulepack"), doc.to_pack_file()).unwrap();
        let config = std::fs::read_to_string(env["QUIS_CONFIG"].as_str()).unwrap().replace("path: openai-jailbreaks.json, signed: false", "path: own.rulepack, signed: false");
        std::fs::write(env["QUIS_CONFIG"].as_str(), config).unwrap();
        assert_eq!(problems_of(&env), Vec::<String>::new());
        // With circuit.mode off nothing is compiled; asked for the example's data, the pack loads.
        let text = std::fs::read_to_string(env["QUIS_CONFIG"].as_str()).unwrap().replace("mode: on", "mode: off");
        std::fs::write(env["QUIS_CONFIG"].as_str(), text).unwrap();
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        let routing = aam_core::circuit::Circuit::compile(aam_core::circuit::EXAMPLE_MODEL_ROUTING).unwrap();
        let (data, rules) = c.step_data_for(&routing).unwrap_or_else(|p| panic!("{p:?}"));
        assert_eq!((data.pack("openai-jailbreaks").map(|p| p.id()), rules.get("openai-jailbreaks")), (Some("p"), Some(&1)));
    }

    #[test]
    fn a_signed_pack_loads_only_with_a_trusted_key() {
        use ed25519_dalek::Signer;
        let dir = tempfile::tempdir().unwrap();
        let mut env = routing_config(dir.path(), "");
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let public = key.verifying_key().to_bytes();
        let mut doc: gate_core::RulePackDoc = serde_json::from_str(&pack_json("openai-jailbreaks", &[("pattern.ward.openai", "zqzqzq")])).unwrap();
        doc.channel = gate_core::Channel::Candidate;
        let bytes = doc.to_pack_file();
        let sig = gate_core::SignatureDoc {
            alg: "ed25519".into(),
            key_id: gate_core::key_id(gate_core::Channel::Candidate, &public),
            pack_sha256: gate_core::pack_sha256(&bytes),
            sig: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key.sign(&gate_core::signing_message(&bytes)).to_bytes()),
        };
        std::fs::write(dir.path().join("signed.rulepack"), &bytes).unwrap();
        std::fs::write(dir.path().join("signed.rulepack.sig"), sig.to_file()).unwrap();
        let config = std::fs::read_to_string(env["QUIS_CONFIG"].as_str())
            .unwrap()
            .replace("openai-jailbreaks: { path: openai-jailbreaks.json, signed: false }", "openai-jailbreaks: { path: signed.rulepack, signed: true }");
        std::fs::write(env["QUIS_CONFIG"].as_str(), config).unwrap();
        // No key trusts it: refused, by kind.
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(e.0.contains(&"rule_packs.openai-jailbreaks: the pack doesn't load (its key isn't trusted by this quis)".to_string()), "{:?}", e.0);
        // A debug build's dev key: it loads.
        let hex: String = public.iter().map(|b| format!("{b:02x}")).collect();
        env.insert("QUIS_RULEPACK_DEV_KEY".into(), hex);
        let c = Config::resolve(&Overrides::default(), &env).unwrap();
        assert!(c.circuit.data.pack("openai-jailbreaks").is_some());
        // A tampered pack doesn't.
        let mut tampered = bytes.clone();
        let at = tampered.windows(6).position(|w| w == b"zqzqzq").unwrap();
        tampered[at] = b'y';
        std::fs::write(dir.path().join("signed.rulepack"), &tampered).unwrap();
        let e = Config::resolve(&Overrides::default(), &env).err().unwrap();
        assert!(e.0.contains(&"rule_packs.openai-jailbreaks: the pack doesn't load (its signature doesn't verify)".to_string()), "{:?}", e.0);
    }

    /// `claude_code.exclude_dirs` (aam-plugin §7): absolute paths, at most 64 of at most 1,024 bytes, no control
    /// character; an empty or null section is no section. Problems name the entry by its place, never its value.
    #[test]
    fn claude_code_exclude_dirs() {
        let c = resolve_text("claude_code:\n  exclude_dirs: [/srv/jane/src/am, \"/opt/x y\"]\n").unwrap();
        assert_eq!(c.claude_code_exclude_dirs, vec![PathBuf::from("/srv/jane/src/am"), PathBuf::from("/opt/x y")]);
        for empty in ["", "claude_code:\n", "claude_code: ~\n", "claude_code: {}\n", "claude_code:\n  exclude_dirs: []\n", "claude_code:\n  exclude_dirs: ~\n"] {
            assert!(resolve_text(empty).unwrap().claude_code_exclude_dirs.is_empty(), "{empty:?}");
        }
        let problem = |text: &str| resolve_text(text).err().unwrap_or_else(|| panic!("{text:?} should be refused")).0.join("; ");
        let p = problem("claude_code:\n  exclude_dirs: [/ok, relative/CANARY]\n");
        assert!(p.contains("claude_code.exclude_dirs[2]"), "{p}");
        assert!(!p.contains("CANARY"), "a value is never quoted: {p}");
        assert!(problem("claude_code:\n  exclude_dirs: [~/src]\n").contains("claude_code.exclude_dirs[1]"));
        assert!(problem("claude_code:\n  exclude_dirs: [\"/a\\tb\"]\n").contains("claude_code.exclude_dirs[1]"));
        assert!(problem(&format!("claude_code:\n  exclude_dirs: [/{}]\n", "a".repeat(1024))).contains("claude_code.exclude_dirs[1]"));
        assert!(resolve_text(&format!("claude_code:\n  exclude_dirs: [/{}]\n", "a".repeat(1023))).is_ok());
        let many = |n: usize| format!("claude_code:\n  exclude_dirs: [{}]\n", (0..n).map(|i| format!("/d{i}")).collect::<Vec<_>>().join(", "));
        assert_eq!(resolve_text(&many(64)).unwrap().claude_code_exclude_dirs.len(), 64);
        assert!(problem(&many(65)).contains("at most 64"));
        // Not a string, not a list, an unknown key.
        assert!(problem("claude_code:\n  exclude_dirs: [12]\n").contains("claude_code.exclude_dirs[1]"));
        assert!(resolve_text("claude_code:\n  exclude_dirs: /a\n").is_err());
        assert!(resolve_text("claude_code:\n  exclude_dir: [/a]\n").is_err());
        assert!(resolve_text("claude_code: [/a]\n").is_err());
    }

    /// An exclusion that would cover every session is refused: `/`, the home folder or a folder above it.
    #[test]
    fn claude_code_exclude_dirs_never_cover_the_home_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let home = root.join("u/jane");
        std::fs::create_dir_all(home.join("src/am")).unwrap();
        let file = root.join("c.yaml");
        let o = Overrides { config_path: Some(file.clone()), ..Overrides::default() };
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        let with = |dirs: &str| {
            std::fs::write(&file, format!("claude_code:\n  exclude_dirs: [{dirs}]\n")).unwrap();
            Config::resolve(&o, &env)
        };
        let h = home.display();
        for refused in ["/".to_string(), format!("\"{h}\""), format!("\"{h}/\""), format!("\"{}\"", root.join("u").display()), format!("\"{h}/src/..\"")] {
            let e = with(&refused).err().unwrap_or_else(|| panic!("{refused} should be refused")).0.join("; ");
            assert!(e.contains("claude_code.exclude_dirs[1]") && e.contains("home"), "{e}");
        }
        assert_eq!(with(&format!("\"{h}/src/am\"")).unwrap().claude_code_exclude_dirs, vec![home.join("src/am")]);
        // `/` is refused with no home known too.
        assert!(resolve_text("claude_code:\n  exclude_dirs: [/]\n").is_err());
    }
}
