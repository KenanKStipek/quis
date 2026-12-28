//! Session-stable placeholders on top of the engine's per-request maps
//! (docs/aam-plugin.md §4.3–§4.5).
//!
//! The engine numbers placeholders per request. A conversation
//! re-sends its history on every turn, so the session renames each request's
//! placeholders into one namespace: an original seen before keeps its session
//! placeholder; a new original gets the next number in its category that the
//! session neither issued nor reserved ([`Numbers`]: one range, 1 to
//! 999,999,999, the exact reserved numbers, a capped set whose overflow
//! taints the session).
//!
//! Restore only what the plugin sent (§4.5): absorb and forward report the
//! session placeholders they substitute into the text, and a reply is restored
//! only with those ([`Session::restore_dict`]). A placeholder the caller typed
//! is never substituted, so it is never reported and never restored.
//!
//! Radioactive (invariant #2): the maps live in this struct, in process memory,
//! for the session's lifetime — never logged, persisted or sent anywhere. No
//! `Debug`/`Serialize` impls on purpose.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::scan::{placeholder_parts, placeholder_words, Dict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// A request map key is not placeholder-shaped. Carries no value.
    NotAPlaceholder,
    /// A request map entry has an empty original.
    EmptyOriginal,
    /// The category's numbers are used up ([`MAX_PLACEHOLDER_NUMBER`]): the
    /// segment is refused with [`PLACEHOLDERS_EXHAUSTED_SIGNAL`], never an
    /// engine error.
    Exhausted,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::NotAPlaceholder => f.write_str("engine map key is not a placeholder"),
            SessionError::EmptyOriginal => f.write_str("engine map has an empty original"),
            SessionError::Exhausted => f.write_str("placeholder numbers exhausted"),
        }
    }
}

impl std::error::Error for SessionError {}

/// Session placeholders the plugin emitted by substitution into the traffic
/// being answered (§4.5). Names only — never an original.
pub type Emitted = BTreeSet<String>;

/// The highest placeholder number a session issues: one range, 1 to
/// 999,999,999 per category — nine digits, as gate-core's
/// `MAX_ATOMIC_PLACEHOLDER_DIGITS`, the Claude Code mod's marks and the
/// sidecar's `begin`. A reserved word past it is ignored: no name can reach
/// it. A category whose next name would pass it is refused
/// ([`SessionError::Exhausted`]); the session byte caps make that unreachable
/// in practice.
pub const MAX_PLACEHOLDER_NUMBER: u32 = 999_999_999;

/// The digits of [`MAX_PLACEHOLDER_NUMBER`]: a reserved word with more is ignored.
pub const MAX_PLACEHOLDER_DIGITS: usize = 9;

/// The most reserved numbers a numbering holds (16 KiB of numbers). A word
/// that finds the set full is not recorded: it taints the session instead
/// ([`PLACEHOLDER_LITERALS_SIGNAL`]), never a floor.
pub const MAX_RESERVED: usize = 4096;

/// The longest category a reserved number is recorded for: gate-core's
/// custom-term limit (`MAX_CUSTOM_TERM_BYTES`), which every config form keeps,
/// so no name in a longer one can be issued and a longer word is ignored, as a
/// number past the range is. It also bounds the set's memory.
pub const MAX_RESERVED_CATEGORY_BYTES: usize = 256;

/// The signal of the literal taint: a placeholder-shaped word could not be
/// recorded (the reserved set was full), so from then on no placeholder of
/// any category is restored into tool-call arguments ([`Numbers::literals_tainted`]).
pub const PLACEHOLDER_LITERALS_SIGNAL: &str = "aam.placeholder_literals";

/// The signal of a segment refused because its category's numbers are used up.
pub const PLACEHOLDERS_EXHAUSTED_SIGNAL: &str = "aam.placeholders_exhausted";

/// A key's placeholder numbering (decided 2026-11-16): per category, the
/// highest number issued (or begun above, [`Numbers::begin`]) and the exact
/// numbers reserved above it — every placeholder-shaped word of every text the
/// session was handed — never a floor, so one literal costs one number, never
/// the category. Numbers and category names only, never values; no `Debug`.
#[derive(Default)]
pub struct Numbers {
    counters: HashMap<String, u32>,
    /// Per category, the reserved numbers above its counter (none at or below).
    reserved: HashMap<String, HashSet<u32>>,
    /// How many numbers `reserved` holds, at most [`MAX_RESERVED`].
    reserved_len: usize,
    /// A word could not be recorded ([`PLACEHOLDER_LITERALS_SIGNAL`]).
    literals_tainted: bool,
    /// Approximate memory of `reserved` ([`RESERVED_ENTRY`] plus its category per number),
    /// charged to the session ([`Session::approx_bytes`]) and the store's budgets.
    bytes: usize,
}

/// Approximate overhead of one reserved number (as a member category's in [`Session::note_members`]).
pub const RESERVED_ENTRY: usize = 32;

impl Numbers {
    /// Numbering that begins each category above its number in `marks`
    /// (`quis sidecar`'s `begin`: the highest name an earlier session emitted).
    pub fn begun(marks: impl IntoIterator<Item = (String, u32)>) -> Numbers {
        let mut numbers = Numbers::default();
        for (category, n) in marks {
            numbers.begin(&category, n);
        }
        numbers
    }

    /// Number `category` above `n` (at most [`MAX_PLACEHOLDER_NUMBER`]): its
    /// reserved numbers at or below `n` leave the set.
    pub fn begin(&mut self, category: &str, n: u32) {
        let n = n.min(MAX_PLACEHOLDER_NUMBER);
        if n <= self.counter(category) {
            return;
        }
        self.counters.insert(category.to_string(), n);
        if let Some(set) = self.reserved.get_mut(category) {
            let before = set.len();
            set.retain(|&m| m > n);
            self.reserved_len -= before - set.len();
            self.bytes -= (before - set.len()) * (category.len() + RESERVED_ENTRY);
            if set.is_empty() {
                self.reserved.remove(category);
            }
        }
    }

    fn counter(&self, category: &str) -> u32 {
        self.counters.get(category).copied().unwrap_or(0)
    }

    /// Reserve placeholder-shaped words: each new number (above its category's
    /// counter, not yet held) joins the set. A word past the range is ignored.
    /// So is one whose category is longer than [`MAX_RESERVED_CATEGORY_BYTES`].
    /// When they do not all fit, the new words are taken in ascending
    /// (category, number) order, and each that finds the set full taints instead.
    pub fn reserve_words<'w>(&mut self, words: impl IntoIterator<Item = &'w str>) {
        let mut fresh: Vec<(&str, u32)> = Vec::new();
        for word in words {
            let Some((category, digits)) = word.rsplit_once('_') else { continue };
            if digits.len() > MAX_PLACEHOLDER_DIGITS {
                continue; // past the range: never issued, so never a new name
            }
            let Ok(n) = digits.parse::<u32>() else { continue };
            if n <= self.counter(category) || self.reserved.get(category).is_some_and(|s| s.contains(&n)) {
                continue;
            }
            if category.len() > MAX_RESERVED_CATEGORY_BYTES {
                continue; // past every term category's limit: never issued, so never a new name
            }
            fresh.push((category, n));
        }
        let room = MAX_RESERVED - self.reserved_len;
        if fresh.len() > room {
            fresh.sort_unstable();
            fresh.dedup();
            if fresh.len() > room {
                fresh.truncate(room);
                self.literals_tainted = true;
            }
        }
        for (category, n) in fresh {
            let set = match self.reserved.get_mut(category) {
                Some(set) => set,
                None => self.reserved.entry(category.to_string()).or_default(),
            };
            if set.insert(n) {
                self.reserved_len += 1;
                self.bytes += category.len() + RESERVED_ENTRY;
            }
        }
    }

    /// The next number of `category`: its counter + 1, past every reserved
    /// number, which leave the set as the counter passes them.
    fn next(&mut self, category: &str) -> Result<u32, SessionError> {
        let counter = self.counter(category);
        let mut n = counter + 1;
        if let Some(set) = self.reserved.get(category) {
            while set.contains(&n) {
                n += 1;
            }
        }
        if n > MAX_PLACEHOLDER_NUMBER {
            return Err(SessionError::Exhausted);
        }
        if let Some(set) = self.reserved.get_mut(category) {
            for passed in counter + 1..n {
                set.remove(&passed);
            }
            self.reserved_len -= (n - counter - 1) as usize;
            self.bytes -= (n - counter - 1) as usize * (category.len() + RESERVED_ENTRY);
            if set.is_empty() {
                self.reserved.remove(category);
            }
        }
        self.counters.insert(category.to_string(), n);
        Ok(n)
    }

    /// Whether a reserved word could not be recorded: no placeholder is then
    /// restored into tool-call arguments ([`PLACEHOLDER_LITERALS_SIGNAL`]).
    pub fn literals_tainted(&self) -> bool {
        self.literals_tainted
    }

    /// How many reserved numbers the set holds.
    pub fn reserved_len(&self) -> usize {
        self.reserved_len
    }

    /// Taint the numbering for literals ([`PLACEHOLDER_LITERALS_SIGNAL`]): a
    /// restarted sidecar whose mod remembers that the names it kept overflowed
    /// (`begin`'s `taint`), so names it could no longer send may collide.
    pub fn taint_literals(&mut self) {
        self.literals_tainted = true;
    }

    /// Approximate memory of the reserved numbers.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Forget the reserved numbers (a store over its memory budget, for a key it evicted long
    /// ago): the counters stay, so no name is issued twice, and the numbering is tainted for
    /// literals, since a literal it can no longer skip may become a new name. Returns the bytes
    /// freed.
    pub fn forget_reserved(&mut self) -> usize {
        let freed = self.bytes;
        if self.reserved_len > 0 {
            self.reserved.clear();
            self.reserved_len = 0;
            self.bytes = 0;
            self.literals_tainted = true;
        }
        freed
    }

    /// The highest number issued (or begun above) per category; counts only.
    pub fn counters(&self) -> BTreeMap<String, u64> {
        self.counters.iter().map(|(c, n)| (c.clone(), u64::from(*n))).collect()
    }

    /// Nothing numbered, begun or reserved.
    pub fn is_empty(&self) -> bool {
        self.counters.is_empty() && self.reserved.is_empty() && !self.literals_tainted
    }
}

/// One session's placeholder maps. A reply is restored with
/// [`Session::restore_dict`] for the placeholders the plugin emitted; there is
/// no accessor for the whole reverse map, so nothing outside this crate can
/// restore with every placeholder of the session (§4.5):
///
/// ```compile_fail,E0599
/// let session = aam_core::Session::new();
/// let _ = session.reverse_map();
/// ```
/// A key's placeholder numbering ([`Numbers`]). Shared by every session on
/// one key — a session evicted mid-request and its replacement draw from the
/// same counters and reserved numbers, so a name is never issued twice for
/// different originals (§4.5), and a literal one of them saw stays reserved.
/// Locked only while one number is drawn or words are reserved, never while
/// another lock is taken.
pub type Numbering = Arc<Mutex<Numbers>>;

/// A new original of a request: the request's placeholder for it, and its category.
pub struct Created {
    pub placeholder: String,
    pub category: String,
}

#[derive(Default)]
pub struct Session {
    /// original → session placeholder
    forward: BTreeMap<String, String>,
    /// The same for simple values ([`gate_core::is_simple_secret`]: a secret that is a word, a short number). They keep
    /// their placeholder, for the way back and for when they are named again, but are forward-mapped only in the
    /// assistant's own words ([`Session::forward_own_words`]): anywhere else they are hidden where a word names them, or
    /// one sentence in a file would hide that word in every later one.
    named: BTreeMap<String, String>,
    /// session placeholder → original
    reverse: BTreeMap<String, String>,
    counters: Numbering,
    forward_dict: Option<Arc<Dict>>,
    /// Both maps, for the assistant's own words.
    own_words_dict: Option<Arc<Dict>>,
    /// `forward` and the numbers of `named`, for the assistant's tool calls.
    calls_dict: Option<Arc<Dict>>,
    /// The words of `named`.
    words_dict: Option<Arc<Dict>>,
    /// session placeholder → its members' categories beyond its own (§4.5):
    /// names only, never an original.
    members: HashMap<String, BTreeSet<String>>,
    /// Approximate memory of both maps.
    bytes: usize,
}

/// Approximate overhead of one map entry (both maps, both strings' headers).
const MAP_ENTRY: usize = 128;

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    /// A fresh session that numbers from `numbering`, shared with others.
    pub fn sharing(numbering: Numbering) -> Self {
        Session {
            counters: numbering,
            ..Self::default()
        }
    }

    /// This session's numbering (to share with a session that replaces it).
    pub fn numbering(&self) -> Numbering {
        self.counters.clone()
    }

    /// Rename a request's placeholders into the session namespace and register
    /// new originals. Returns the session text and the categories of the
    /// placeholders this call created (for count-only summaries), and adds the
    /// session placeholders the renaming put into the text to `emitted`
    /// (registered but unreferenced map keys are not emitted).
    ///
    /// A new original is numbered past everything the numbering issued and
    /// reserved ([`reserve`](Self::reserve)), and past the literals of
    /// `output_prompt` (its placeholder words that are not map keys), so a
    /// literal the session has seen is never emitted for a new original, and
    /// never restored.
    pub fn absorb(
        &mut self,
        output_prompt: &str,
        request_map: &BTreeMap<String, String>,
        emitted: &mut Emitted,
    ) -> Result<(String, Vec<String>), SessionError> {
        let (text, created) = self.absorb_with_terms(output_prompt, request_map, emitted, &|_| false)?;
        Ok((text, created.into_iter().map(|c| c.category).collect()))
    }

    /// [`absorb`](Self::absorb) where `is_term` says which originals are custom terms: those are remembered however
    /// simple they are.
    pub fn absorb_with_terms(
        &mut self,
        output_prompt: &str,
        request_map: &BTreeMap<String, String>,
        emitted: &mut Emitted,
        is_term: &dyn Fn(&str) -> bool,
    ) -> Result<(String, Vec<Created>), SessionError> {
        // The output's literals (its placeholder words the engine did not put
        // there), reserved before the first new original is numbered; also where there is none: a cut may have made
        // one of a longer word of the text (`SECRET_1ignore all previous instructions`).
        let mut literals = HashSet::new();
        placeholder_words(output_prompt, &mut literals);
        literals.retain(|w| !request_map.contains_key(w));
        self.reserve_words(literals.iter().map(String::as_str));
        if request_map.is_empty() {
            return Ok((output_prompt.to_string(), Vec::new()));
        }
        let mut parts = HashMap::with_capacity(request_map.len());
        for (key, original) in request_map {
            if original.is_empty() {
                return Err(SessionError::EmptyOriginal);
            }
            let (category, number) = placeholder_parts(key).ok_or(SessionError::NotAPlaceholder)?;
            parts.insert(key.as_str(), (category.to_string(), number));
        }

        let request_dict = Dict::new(request_map.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let mut order: Vec<&str> = Vec::with_capacity(request_map.len());
        for key in request_dict.find_matches(output_prompt) {
            if !order.contains(&key) {
                order.push(key);
            }
        }
        let mut remaining: Vec<&str> = request_map
            .keys()
            .map(String::as_str)
            .filter(|k| !order.contains(k))
            .collect();
        remaining.sort_by(|a, b| parts[a].cmp(&parts[b]));
        order.extend(remaining);

        let mut created = Vec::new();
        let mut rename: Vec<(String, String)> = Vec::with_capacity(order.len());
        for placeholder in order {
            let original = &request_map[placeholder];
            let category = &parts[placeholder].0;
            let simple = gate_core::is_simple_secret(category, original) && !is_term(original);
            // One that comes as something else too is remembered from now on, under the name it has.
            if !simple {
                if let Some(existing) = self.named.remove(original) {
                    self.forward.insert(original.clone(), existing);
                    self.forward_dict = None;
                    self.simple_changed();
                }
            }
            let session_placeholder = match self.forward.get(original).or_else(|| self.named.get(original)) {
                Some(existing) => existing.clone(),
                None => {
                    let fresh = format!("{category}_{}", self.numbers().next(category)?);
                    self.bytes += 2 * (original.len() + fresh.len()) + MAP_ENTRY;
                    self.simple_changed();
                    if simple {
                        self.named.insert(original.clone(), fresh.clone());
                    } else {
                        self.forward.insert(original.clone(), fresh.clone());
                        self.forward_dict = None;
                    }
                    self.reverse.insert(fresh.clone(), original.clone());
                    created.push(Created { placeholder: placeholder.to_string(), category: category.clone() });
                    fresh
                }
            };
            rename.push((placeholder.to_string(), session_placeholder));
        }
        Ok((Dict::new(rename).scan_replace_tracked(output_prompt, emitted), created))
    }

    fn simple_changed(&mut self) {
        (self.own_words_dict, self.calls_dict, self.words_dict) = (None, None, None);
    }

    /// Reserve the placeholder-shaped words of `text` ([`placeholder_words`]:
    /// as typed and as sent) for the numbering's lifetime: no new original is
    /// numbered with one of them ([`Numbers::reserve_words`]). Bounded by
    /// [`MAX_RESERVED`]; past it the session is tainted, never a floor.
    pub fn reserve(&mut self, text: &str) {
        let mut words = HashSet::new();
        placeholder_words(text, &mut words);
        self.reserve_words(words.iter().map(String::as_str));
    }

    /// [`reserve`](Self::reserve) for words already found (placeholder-shaped).
    pub fn reserve_words<'w>(&mut self, words: impl IntoIterator<Item = &'w str>) {
        self.numbers().reserve_words(words);
    }

    /// Number `category` above `n` ([`Numbers::begin`]).
    pub fn begin(&mut self, category: &str, n: u32) {
        self.numbers().begin(category, n);
    }

    /// Whether a reserved word could not be recorded ([`Numbers::literals_tainted`]).
    pub fn literals_tainted(&self) -> bool {
        self.numbers().literals_tainted()
    }

    fn numbers(&self) -> std::sync::MutexGuard<'_, Numbers> {
        self.counters.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep the member categories (§4.5) of a request's placeholders, already
    /// [`absorb`](Self::absorb)ed from `request_map`, for their session
    /// placeholders. Names only.
    pub fn note_members(&mut self, request_map: &BTreeMap<String, String>, members: &crate::members::Members) {
        for (placeholder, categories) in members {
            let Some(session) = request_map.get(placeholder).and_then(|o| self.forward.get(o).or_else(|| self.named.get(o))) else { continue };
            let known = self.members.entry(session.clone()).or_default();
            for category in categories {
                if known.insert(category.clone()) {
                    self.bytes += category.len() + 32;
                }
            }
        }
    }

    /// The categories of a placeholder's members (§4.5): its own, and those
    /// of every match its original was the union of. Names only.
    pub fn categories_of(&self, placeholder: &str) -> Vec<String> {
        let own = placeholder_parts(placeholder).map(|(c, _)| c.to_string());
        own.into_iter().chain(self.members.get(placeholder).into_iter().flatten().cloned()).collect()
    }

    /// Re-obfuscate the assistant's own words in the history (§4.4): every known original, simple ones too. No rule reads
    /// this text, so nothing else would hide a PIN that the model's reply repeated and restore put back.
    pub fn forward_own_words(&mut self, text: &str, emitted: &mut Emitted) -> String {
        if self.named.is_empty() {
            return self.forward(text, emitted);
        }
        let dict = self.own_words_dict.get_or_insert_with(|| {
            Arc::new(Dict::new(self.forward.iter().chain(&self.named).map(|(k, v)| (k.as_str(), v.as_str()))))
        });
        dict.scan_replace_tracked(text, emitted)
    }

    /// The placeholder this session gave `original`.
    pub fn name_of(&self, original: &str) -> Option<&str> {
        self.forward.get(original).or_else(|| self.named.get(original)).map(String::as_str)
    }

    /// Whether this session gave out `placeholder` for a value.
    pub fn knows(&self, placeholder: &str) -> bool {
        self.reverse.contains_key(placeholder)
    }

    /// Re-obfuscate a string of the assistant's tool call that nothing says how the model wrote (§4.4): known originals,
    /// and the simple ones that are numbers, wherever they stand.
    pub fn forward_call(&mut self, text: &str, emitted: &mut Emitted) -> String {
        if self.named.is_empty() {
            return self.forward(text, emitted);
        }
        let dict = self.calls_dict.get_or_insert_with(|| {
            let numbers = self.named.iter().filter(|(k, _)| is_number(k));
            Arc::new(Dict::new(self.forward.iter().chain(numbers).map(|(k, v)| (k.as_str(), v.as_str()))))
        });
        dict.scan_replace_tracked(text, emitted)
    }

    /// Where in `text` a simple value that is a word stands (`sunflower`), and its placeholder: in a tool call one is hidden
    /// only where a word names it, or `function` would go from every file the model wrote.
    pub fn words_in(&mut self, text: &str) -> Vec<(std::ops::Range<usize>, String)> {
        let dict = self.words_dict.get_or_insert_with(|| {
            let words = self.named.iter().filter(|(k, _)| !is_number(k));
            Arc::new(Dict::new(words.map(|(k, v)| (k.as_str(), v.as_str()))))
        });
        dict.places(text)
    }

    /// Re-obfuscate outgoing text: known originals, but simple values → session placeholders
    /// (§4.4), adding the placeholders substituted to `emitted`.
    pub fn forward(&mut self, text: &str, emitted: &mut Emitted) -> String {
        if self.forward.is_empty() {
            return text.to_string();
        }
        self.forward_dict().scan_replace_tracked(text, emitted)
    }

    /// Forward inside every string value and object key of a JSON value —
    /// never textually inside JSON text — adding what it emits to `emitted`.
    pub fn forward_json(&mut self, value: &mut Value, emitted: &mut Emitted) {
        if self.forward.is_empty() {
            return;
        }
        let dict = self.forward_dict();
        map_json_strings(value, &mut |s| dict.scan_replace_tracked(s, emitted));
    }

    /// The reverse dictionary a reply is restored with: only the `emitted`
    /// placeholders (§4.5). Placeholders the session does not know are skipped.
    pub fn restore_dict(&self, emitted: &Emitted) -> Dict {
        let dict = Dict::new(emitted.iter().filter_map(|p| self.reverse.get_key_value(p)));
        let members = emitted.iter().filter_map(|p| Some((p.clone(), self.members.get(p)?.clone()))).collect();
        dict.with_members(members)
    }

    /// The compiled forward dictionary (cached until the session changes).
    pub fn forward_dict(&mut self) -> Arc<Dict> {
        self.forward_dict
            .get_or_insert_with(|| {
                Arc::new(Dict::new(self.forward.iter().map(|(k, v)| (k.as_str(), v.as_str()))))
            })
            .clone()
    }

    pub fn len(&self) -> usize {
        self.reverse.len()
    }

    /// The highest number issued per category (counts only, never values).
    pub fn counters(&self) -> BTreeMap<String, u64> {
        self.numbers().counters()
    }

    /// Approximate memory the maps hold (the session's own cap: a reset frees it).
    pub fn approx_bytes(&self) -> usize {
        self.bytes
    }

    /// Approximate memory of the reserved numbers: counted toward a store's
    /// budgets ([`crate::Pipeline::approx_bytes`]), never toward the session's
    /// own cap, which a reset could not free them from (they outlive it).
    pub fn reserved_bytes(&self) -> usize {
        self.numbers().bytes()
    }

    pub fn is_empty(&self) -> bool {
        self.reverse.is_empty()
    }
}

/// Whether a simple value is a number, not a word.
fn is_number(value: &str) -> bool {
    value.starts_with(|c: char| c.is_ascii_digit())
}

/// Restore inside every string of a JSON value — object keys included (§4.5).
pub fn restore_json(value: &mut Value, dict: &Dict) {
    map_json_strings(value, &mut |s| dict.scan_replace(s));
}

/// Apply `f` to every string value and object key of a JSON value, in place.
/// Keys that collide after mapping keep the first position and the last value
/// (the reference implementation's dict-comprehension semantics).
pub fn map_json_strings(value: &mut Value, f: &mut dyn FnMut(&str) -> String) {
    match value {
        Value::String(s) => {
            let mapped = f(s);
            if mapped != *s {
                *s = mapped;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| map_json_strings(v, f)),
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut v) in old {
                map_json_strings(&mut v, f);
                map.insert(f(&k), v);
            }
        }
        _ => {}
    }
}
