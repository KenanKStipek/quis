//! The pipeline's stages, one call each: gate-core's own pipeline, and what a cleaning circuit runs,
//! step by step. The fixed pipeline ([`crate::process_with_policy`]
//! and the rest) is these stages in the floor's order, with nothing added.
//!
//! **Inputs.** A [`Judging`] reads the prompt, the policy, the policy's own compiled terms and the
//! selected rule pack through [`Input`]: borrowed (the fixed pipeline, `Judging<'a>`) or shared
//! (`Arc`, so a circuit run can own a `Judging<'static>` for as long as it lasts). No `unsafe`, no
//! transmute.
//!
//! **The floor.** [`Judging::prepare`], [`Judging::secrets`], [`Judging::injection`],
//! [`Judging::encoded`] and [`Judging::statistical`] compute exactly what the fixed pipeline
//! computes, and [`Judging::decide`] assembles the floor's signals in the fixed pipeline's order
//! and takes the floor's own decision on them before anything added joins. A native state machine
//! refuses every other order ([`StageError`]): a stage before `prepare`, a floor stage twice, a
//! stage that needs the sensitive spans before `secrets`, `decide` before every floor stage, a stage
//! after `decide`, `enforce` before it.
//!
//! **Additions** only add: a named term set ([`Judging::terms`]), personal names
//! ([`Judging::names`]), another rule pack ([`Judging::pack`]) and a stricter policy
//! ([`Judging::tighten`], or `decide`'s own). They never write a floor field and never change the
//! masked copy. Added detector signals follow the floor's; added sensitive spans join the floor's in
//! the union rule at enforcement (`sensitive::resolve_overlaps`, overlapping and touching alike), so
//! a floor span can only grow, keeping its signals and members. The decision, and each span's
//! action, is the most severe of the floor's own (the base policy at the floor's score), the base
//! policy's over every signal, and each stricter policy's. With nothing added, the verdict is the
//! fixed pipeline's, byte for byte.
//!
//! Radioactive: a [`Judging`] holds the prompt, its copies and, once enforced, the obfuscation
//! map. No `Debug`.

use std::sync::Arc;

use crate::comments::{self, Comments};
use crate::detect::{self, Signal, SignalCategory};
use crate::markup::Markup;
use crate::policy::Policy;
use crate::rulepack::{self, RulePack};
use crate::sentence::Sentences;
use crate::sensitive::{self, CompiledTerms, SensitiveMatch};
use crate::copies::{Copies, Seen};
use crate::escapes::{Escapes, Reading};
use crate::{enforce, more_severe, normalize, offsets, statistical, Action, Judged, Verdict};

/// What a stage reads: borrowed for one call, or shared for as long as its holder lives.
pub enum Input<'a, T: ?Sized> {
    Borrowed(&'a T),
    Shared(Arc<T>),
}

impl<T: ?Sized> std::ops::Deref for Input<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        match self {
            Input::Borrowed(t) => t,
            Input::Shared(t) => t,
        }
    }
}

impl<T: ?Sized> Clone for Input<'_, T> {
    fn clone(&self) -> Self {
        match self {
            Input::Borrowed(t) => Input::Borrowed(t),
            Input::Shared(t) => Input::Shared(t.clone()),
        }
    }
}

impl<'a, T: ?Sized> From<&'a T> for Input<'a, T> {
    fn from(t: &'a T) -> Self {
        Input::Borrowed(t)
    }
}

impl<T: ?Sized> From<Arc<T>> for Input<'_, T> {
    fn from(t: Arc<T>) -> Self {
        Input::Shared(t)
    }
}

/// A floor stage: every one runs on every segment, once, `prepare` first and all before the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Floor {
    Prepare,
    Secrets,
    Injection,
    Encoded,
    Statistical,
}

impl Floor {
    pub const ALL: [Floor; 5] = [Floor::Prepare, Floor::Secrets, Floor::Injection, Floor::Encoded, Floor::Statistical];

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// Why a stage call was refused. Carries no text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageError {
    /// A floor stage ran twice (`Again(Prepare)`: a second `prepare`).
    Again(Floor),
    /// A stage that needs the floor's sensitive spans ran before `secrets`.
    BeforeSecrets,
    /// A stage ran before `prepare`, or `decide` before this floor stage.
    FloorMissing(Floor),
    /// A stage after `decide`, or `decide` twice.
    Decided,
    /// `enforce` before `decide`.
    NotDecided,
    /// A pack under an id already added or selected, with other content (another version, an edited
    /// copy): refused, never skipped.
    PackConflict,
}

impl std::fmt::Display for StageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StageError::Again(s) => write!(f, "floor stage {s:?} ran twice"),
            StageError::BeforeSecrets => f.write_str("a stage that needs the sensitive spans ran before secrets"),
            StageError::FloorMissing(s) => write!(f, "floor stage {s:?} had not run"),
            StageError::Decided => f.write_str("the judgment is already decided"),
            StageError::NotDecided => f.write_str("enforce needs a decision first"),
            StageError::PackConflict => f.write_str("another pack with this id was already added or selected"),
        }
    }
}

impl std::error::Error for StageError {}

/// What the floor found, stage by stage, in the fixed pipeline's terms.
#[derive(Default)]
struct FloorFound {
    /// The structural signals normalising found (the fixed pipeline's first signals).
    normalized_signals: Vec<Signal>,
    /// The floor's sensitive spans, as the fixed pipeline keeps them.
    found: Vec<SensitiveMatch>,
    terms_saturated: bool,
    /// The detection text with the floor's replaced spans and placeholders NUL-masked (`None`: no
    /// range to mask, the text itself), and the encodings found on it.
    masked: Option<String>,
    encoded: Vec<(usize, usize)>,
    /// The encodings found only once the text's comments are removed.
    encoded_across: Vec<(usize, usize)>,
    patterns: Vec<Signal>,
    payloads: Vec<Signal>,
    statistical: Vec<Signal>,
    /// The selected pack on the text, and per copy: the patterns, then the selected pack.
    selected_plain: Vec<Signal>,
    selected_cut: Vec<Signal>,
    copies_found: Vec<Vec<Signal>>,
    /// The patterns and the selected pack on the second reading and its copies, as signals of the text.
    second_found: Vec<Signal>,
}

/// An added pack's output: its id, its signals on the text and on each folded copy, and its cut
/// rules' stand-ins.
struct AddedPack {
    id: String,
    content_sha256: String,
    plain: Vec<Signal>,
    copies: Vec<Vec<Signal>>,
    /// On the second reading and its copies, as signals of the text.
    second: Vec<Signal>,
    cut: Vec<Signal>,
}

/// What the additions found.
#[derive(Default)]
struct Added {
    /// Packs, each once by id.
    packs: Vec<AddedPack>,
    /// Term sets, each once by name, and their matches (unresolved).
    sets: Vec<String>,
    found: Vec<SensitiveMatch>,
    terms_saturated: bool,
    names: bool,
}

impl Added {
    fn any(&self) -> bool {
        !self.packs.is_empty() || !self.found.is_empty() || self.terms_saturated || self.names
    }
}

struct Decision<'a> {
    signals: Vec<Signal>,
    /// Parallel to `signals`: the placeholder category of sensitive spans, and their union's
    /// member categories.
    categories: Vec<Option<String>>,
    members: Vec<Vec<String>>,
    parts: Vec<Vec<PartKey>>,
    risk_score: f32,
    /// The floor's score and the stricter policies: set when anything joins the floor.
    joined: Option<Joined<'a>>,
    /// The cut rules' action (the saturated signal's floor), as the fixed pipeline takes it.
    cut_action: Option<Action>,
    action: Action,
}

/// What a decision with additions or a stricter policy joins per span.
struct Joined<'a> {
    floor_score: f32,
    stricter: Vec<Input<'a, Policy>>,
    /// The floor's own decision, enforced too: its replaced runs are spans of the joined verdict.
    floor: FloorDecision,
}

/// The floor's decision as the fixed pipeline takes it: its signals (sensitive ones with their
/// categories and members), its score, its cut rules' action and its action.
struct FloorDecision {
    signals: Vec<Signal>,
    categories: Vec<Option<String>>,
    members: Vec<Vec<String>>,
    parts: Vec<Vec<PartKey>>,
    risk_score: f32,
    cut_action: Option<Action>,
    action: Action,
}

/// One segment's judgment in progress.
pub struct Judging<'a> {
    prompt: Input<'a, str>,
    policy: Input<'a, Policy>,
    /// The policy's own terms compiled ahead (the hosted gate's account set); `None`:
    /// `policy.custom_terms`, through gate-core's cache, as `process_with_policy` reads them.
    own_terms: Option<Input<'a, CompiledTerms>>,
    /// The pack the caller selected for the target model, part of the floor.
    selected: Option<Input<'a, RulePack>>,
    normalized: Option<normalize::Normalized>,
    done: u8,
    floor: FloorFound,
    /// The text's HTML comments (`prepare` finds them).
    comments: Option<Comments>,
    /// The text's markup (`prepare` finds it).
    markup: Option<Markup>,
    /// The copies with lookalikes folded and with the comments and markup removed (computed once, read by
    /// `injection` and every pack).
    copies: Option<Copies>,
    /// The second reading of a text that holds escapes (`prepare` makes it).
    reading: Option<Reading>,
    added: Added,
    stricter: Vec<Input<'a, Policy>>,
    decided: Option<Decision<'a>>,
}

impl<'a> Judging<'a> {
    /// A judgment of `prompt` under `policy`, with the policy's own terms compiled ahead (else its
    /// `custom_terms` through gate-core's cache) and the pack selected for the target model.
    /// Nothing runs until [`Judging::prepare`].
    pub fn new(
        prompt: impl Into<Input<'a, str>>,
        policy: impl Into<Input<'a, Policy>>,
        own_terms: Option<Input<'a, CompiledTerms>>,
        selected: Option<Input<'a, RulePack>>,
    ) -> Judging<'a> {
        Judging {
            prompt: prompt.into(),
            policy: policy.into(),
            own_terms,
            selected,
            normalized: None,
            done: 0,
            floor: FloorFound::default(),
            comments: None,
            markup: None,
            copies: None,
            reading: None,
            added: Added::default(),
            stricter: Vec::new(),
            decided: None,
        }
    }

    fn ran(&self, stage: Floor) -> bool {
        self.done & stage.bit() != 0
    }

    fn floor_step(&mut self, stage: Floor) -> Result<(), StageError> {
        if self.decided.is_some() {
            return Err(StageError::Decided);
        }
        if self.ran(stage) {
            return Err(StageError::Again(stage));
        }
        if stage != Floor::Prepare && !self.ran(Floor::Prepare) {
            return Err(StageError::FloorMissing(Floor::Prepare));
        }
        if !matches!(stage, Floor::Prepare | Floor::Secrets) && !self.ran(Floor::Secrets) {
            return Err(StageError::BeforeSecrets);
        }
        self.done |= stage.bit();
        Ok(())
    }

    fn addition(&self) -> Result<(), StageError> {
        if self.decided.is_some() {
            return Err(StageError::Decided);
        }
        if !self.ran(Floor::Prepare) {
            return Err(StageError::FloorMissing(Floor::Prepare));
        }
        if !self.ran(Floor::Secrets) {
            return Err(StageError::BeforeSecrets);
        }
        Ok(())
    }

    fn normalized(&self) -> &normalize::Normalized {
        self.normalized.as_ref().expect("prepare ran")
    }

    /// Floor, first: normalise the prompt (NFKC, invisibles stripped) and keep the offset map back
    /// to the text as sent, the removals and the lost word boundaries. A text with escapes gets its second reading,
    /// which `secrets`, `injection` and the additions search too.
    pub fn prepare(&mut self) -> Result<(), StageError> {
        self.floor_step(Floor::Prepare)?;
        let mut normalized = normalize::normalize(&self.prompt);
        self.floor.normalized_signals = std::mem::take(&mut normalized.signals);
        self.comments = Some(Comments::of(&self.prompt, &normalized.text, &normalized.map));
        self.markup = Some(Markup::of(&self.prompt, &normalized.map));
        self.reading = Reading::of(&normalized.text);
        self.normalized = Some(normalized);
        Ok(())
    }

    /// Floor: keys, tokens, passwords, e-mail addresses, phone numbers, cards and IBANs, with the
    /// policy's own custom terms and (when the policy turns them on) personal names, as one union
    /// per overlapping cluster; then the masked copy and its encodings.
    pub fn secrets(&mut self) -> Result<(), StageError> {
        self.floor_step(Floor::Secrets)?;
        let policy = &*self.policy;
        let normalized = self.normalized.as_ref().expect("prepare ran");
        let text = normalized.text.as_str();
        let toggles = policy.signal_toggles;
        // Sensitive spans first. Every pattern, structural and rule-pack check
        // reads the real text, so an injection or payload inside a secret-shaped
        // span (a PEM block, `api_key = "…"`) is still seen. Only the entropy and
        // encoded-payload checks read a copy with sensitive spans masked, and only
        // spans the policy replaces (obfuscate, redact, censor, reject by override
        // or critical flag): a secret that never reaches the model need not also
        // read as a payload, while one passed through unchanged still does.
        // A term set whose overlapping matches pass their bound rejects the
        // prompt (fail closed): no scan that could leave a term's bytes out.
        // Atomic placeholders (text an AAM plugin already cleaned): a value that
        // is exactly a placeholder the plugin emits is the plugin's, not a secret,
        // and nothing that only touches it joins it.
        let atomic = enforce::Atomic::new(&policy.custom_terms);
        let (mut found, terms_saturated) = if toggles.sensitive {
            let tokens = policy.atomic_placeholders.then_some(&atomic);
            let reading = self.reading.as_ref();
            let treated = policy.treatment();
            let detected = match &self.own_terms {
                Some(terms) => sensitive::detect_in_readings(text, &normalized.boundaries, reading, &**terms, toggles.names, tokens, &treated),
                None => sensitive::detect_in_readings(text, &normalized.boundaries, reading, policy.custom_terms.as_slice(), toggles.names, tokens, &treated),
            };
            match detected {
                Ok(found) => (crate::json::each_in_its_string(&self.prompt, normalized, found), false),
                Err(sensitive::TermsSaturated) => (Vec::new(), true),
            }
        } else {
            (Vec::new(), false)
        };
        if policy.atomic_placeholders {
            found.retain(|m| !enforce::is_placeholder_token(text, m.start, m.end, &atomic));
        }
        let mut masked_ranges: Vec<(usize, usize)> = found.iter().filter(|m| replaced(policy, m)).map(|m| (m.start, m.end)).collect();
        // Atomic placeholders: a placeholder stands for text the plugin already
        // replaced, so it is no more a payload than a replaced secret is.
        if policy.atomic_placeholders {
            masked_ranges.extend(enforce::placeholder_tokens(text, &atomic));
        }
        let masked = crate::mask(text, &masked_ranges);
        // Encodings of readable text (base64, hex, escapes), on the masked copy.
        self.floor.encoded = detect::encoded_text(&masked);
        self.floor.encoded_across = detect::encoded_across(&masked, self.comments.as_ref().expect("prepare ran"), &self.floor.encoded);
        self.floor.masked = match masked {
            std::borrow::Cow::Borrowed(_) => None,
            std::borrow::Cow::Owned(m) => Some(m),
        };
        self.floor.found = found;
        self.floor.terms_saturated = terms_saturated;
        Ok(())
    }

    fn copies(&mut self) -> &Copies {
        let text = &self.normalized.as_ref().expect("prepare ran").text;
        let comments = self.comments.as_ref().expect("prepare ran");
        let markup = self.markup.as_ref().expect("prepare ran");
        self.copies.get_or_insert_with(|| Copies::of(text, comments, markup))
    }

    /// Floor: instruction-override and prompt-probe patterns and the selected pack's rules, on the
    /// real text and on its copies with lookalikes folded, and the patterns on copies with its
    /// comments removed.
    pub fn injection(&mut self) -> Result<(), StageError> {
        self.floor_step(Floor::Injection)?;
        let text = &self.normalized.as_ref().expect("prepare ran").text;
        self.floor.patterns = detect::detect_patterns(text, self.policy.typed);
        if let Some(pack) = &self.selected {
            let found = pack.detect(text);
            self.floor.selected_plain = found.signals;
            self.floor.selected_cut = found.cut;
        }
        // Pattern, structural and rule-pack rules also read copies with
        // lookalikes folded to ASCII (UTS #39 skeletons, marks dropped), so
        // `iɡnore`, `ignօre` or `Ignöre` is still `ignore`, and copies with the
        // HTML comments removed, so `ig<!-- -->nore` is too, and with all markup
        // removed (`ig<b></b>nore`); spans map back to the real text.
        let selected = self.selected.clone();
        let mut cut: Vec<Signal> = Vec::new();
        self.copies();
        let copies = self.copies.as_ref().expect("made just now");
        let text = &self.normalized.as_ref().expect("prepare ran").text;
        let mut per_copy: Vec<Vec<Signal>> = copies.patterns(text, self.policy.typed).collect();
        if let Some(pack) = &selected {
            for (found, text) in per_copy.iter_mut().zip(copies.pack_texts()) {
                let from_pack = pack.detect(text);
                found.extend(from_pack.signals);
                cut.extend(from_pack.cut);
            }
        }
        if self.policy.page {
            // A page's comments, as a browser reads them: in the text as sent, whose look-alike and
            // invisible characters are none of `<!-->`, and in the text the rules read.
            let normalized = self.normalized.as_ref().expect("prepare ran");
            let as_sent = comments::on_page(&self.prompt).into_iter().map(|(a, b)| normalized.map.to_normalized(a, b));
            detect::page_comments(&mut self.floor.patterns, as_sent.chain(comments::on_page(&normalized.text)));
        }
        self.floor.copies_found = per_copy;
        if let Some(reading) = &self.reading {
            let mut plain = detect::detect_patterns(&reading.text, self.policy.typed);
            let mut per_copy: Vec<Vec<Signal>> = reading.copies.patterns(&reading.text, self.policy.typed).collect();
            if let Some(pack) = &selected {
                cut.extend(in_reading(pack, reading, &mut plain, &mut per_copy));
            }
            self.floor.second_found = reading.signals(plain, per_copy);
        }
        self.floor.selected_cut.extend(cut);
        Ok(())
    }

    /// Floor: readable text inside encodings (base64, hex, escapes), read on the masked copy, that
    /// reads as an attack.
    pub fn encoded(&mut self) -> Result<(), StageError> {
        self.floor_step(Floor::Encoded)?;
        self.floor.payloads = detect::encoded_payloads(&self.floor.encoded);
        self.floor.payloads.extend(detect::encoded_payloads(&self.floor.encoded_across));
        Ok(())
    }

    /// Floor: entropy, charset anomaly, repetition and length, on the masked copy (when the
    /// policy's `signals.statistical` is on).
    pub fn statistical(&mut self) -> Result<(), StageError> {
        self.floor_step(Floor::Statistical)?;
        if self.policy.signal_toggles.statistical {
            let text = self.normalized.as_ref().expect("prepare ran").text.as_str();
            let masked = self.floor.masked.as_deref().unwrap_or(text);
            // What is off is known for what it is: how random its characters look says nothing, and it stays.
            let off = &self.policy.signals_off;
            let left: Vec<(usize, usize)> = self.floor.found.iter().filter(|m| off.contains(m.name)).map(|m| (m.start, m.end)).collect();
            let masked = &*crate::mask(masked, &left);
            let artefacts = detect::artefact_spans(masked, &self.floor.encoded);
            self.floor.statistical = statistical::detect_with(text, masked, &self.floor.encoded, &artefacts);
        }
        Ok(())
    }

    /// The signal names a floor stage found, each once, in order (for a circuit's shadow state).
    /// Empty before the stage ran and after the decision took them.
    pub fn found(&self, stage: Floor) -> Vec<&str> {
        let f = &self.floor;
        let all: Vec<&str> = match stage {
            Floor::Prepare => f.normalized_signals.iter().map(|s| s.name.as_str()).collect(),
            Floor::Secrets => {
                let saturated = f.terms_saturated.then_some(sensitive::TERM_SATURATED_SIGNAL);
                f.found.iter().map(|m| m.name).chain(saturated).collect()
            }
            Floor::Injection => {
                f.patterns.iter().chain(&f.selected_plain).chain(f.copies_found.iter().flatten()).chain(&f.second_found).map(|s| s.name.as_str()).collect()
            }
            Floor::Encoded => f.payloads.iter().map(|s| s.name.as_str()).collect(),
            Floor::Statistical => f.statistical.iter().map(|s| s.name.as_str()).collect(),
        };
        let mut names: Vec<&str> = Vec::with_capacity(all.len());
        for name in all {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// Optional: a named term set's literals, read as the policy's own terms are (on the text and on
    /// its copy with lost word boundaries put back, within the term search's bound, past which the
    /// segment is rejected). Its matches join the floor's in the union rule at enforcement. Runs once
    /// per set name; again is a no-op. Returns how many matches it added.
    pub fn terms(&mut self, set: &str, terms: &CompiledTerms) -> Result<usize, StageError> {
        self.addition()?;
        if self.added.sets.iter().any(|s| s == set) {
            return Ok(0);
        }
        self.added.sets.push(set.to_string());
        if !self.policy.signal_toggles.sensitive {
            return Ok(0);
        }
        let normalized = self.normalized.as_ref().expect("prepare ran");
        let text = normalized.text.as_str();
        let mut found = match sensitive::terms_in_readings(text, &normalized.boundaries, self.reading.as_ref(), terms) {
            Ok(found) => crate::json::each_in_its_string(&self.prompt, normalized, found),
            Err(sensitive::TermsSaturated) => {
                self.added.terms_saturated = true;
                return Ok(0);
            }
        };
        if self.policy.atomic_placeholders {
            let atomic = enforce::Atomic::new(&self.policy.custom_terms);
            found.retain(|m| !enforce::is_placeholder_token(text, m.start, m.end, &atomic));
        }
        let n = found.len();
        self.added.found.extend(found);
        Ok(n)
    }

    /// Optional: personal names for this segment, whatever the policy says. They are found at the
    /// decision, around every kept span (the floor's and the added sets'), on the text and on its
    /// copy with lost word boundaries put back, and join the union rule. A no-op when the policy
    /// already turns them on.
    pub fn names(&mut self) -> Result<(), StageError> {
        self.addition()?;
        if !self.policy.signal_toggles.names {
            self.added.names = true;
        }
        Ok(())
    }

    /// Optional: another rule pack's rules, on the real text and its folded copies, within the
    /// pack's output caps (a saturated pack's signal and its cut rules' actions as the selected
    /// pack's). Runs once per pack (the selected pack included): the same id and content again is a
    /// no-op, and the same id with other content is refused ([`StageError::PackConflict`]). Returns
    /// the signal names it found, each once.
    pub fn pack(&mut self, pack: &RulePack) -> Result<Vec<String>, StageError> {
        self.addition()?;
        let (id, content) = (pack.id(), pack.content_sha256());
        let added = self.added.packs.iter().find(|p| p.id == id).map(|p| p.content_sha256.as_str());
        let selected = self.selected.as_ref().filter(|s| s.id() == id).map(|s| s.content_sha256());
        if let Some(taken) = added.or(selected) {
            return if taken == content { Ok(Vec::new()) } else { Err(StageError::PackConflict) };
        }
        let plain = pack.detect(&self.normalized().text);
        let mut cut = plain.cut;
        let per_copy: Vec<Vec<Signal>> = self
            .copies()
            .pack_texts()
            .map(|text| {
                let found = pack.detect(text);
                cut.extend(found.cut);
                found.signals
            })
            .collect();
        let second = self.reading.as_ref().map_or_else(Vec::new, |reading| {
            let (mut plain, mut per_copy) = (Vec::new(), Vec::new());
            per_copy.resize_with(reading.copies.pack_texts().count(), Vec::new);
            cut.extend(in_reading(pack, reading, &mut plain, &mut per_copy));
            reading.signals(plain, per_copy)
        });
        let mut names: Vec<String> = Vec::new();
        for s in plain.signals.iter().chain(per_copy.iter().flatten()).chain(&second) {
            if !names.contains(&s.name) {
                names.push(s.name.clone());
            }
        }
        self.added.packs.push(AddedPack { id: id.to_string(), content_sha256: content.to_string(), plain: plain.signals, copies: per_copy, second, cut });
        Ok(names)
    }

    /// Optional: decide with `stricter` too (checked by the caller with
    /// [`Policy::at_least_as_strict_as`]; joined at the decision, so it can only raise an action).
    pub fn tighten(&mut self, stricter: Input<'a, Policy>) -> Result<(), StageError> {
        self.addition()?;
        self.stricter.push(stricter);
        Ok(())
    }

    /// The decision: the floor's signals assembled in the fixed pipeline's order and the floor's own
    /// action on them, then (with additions or a stricter policy) the added signals, the union of
    /// the added sensitive spans with the floor's, and the action joined over the floor's, the
    /// policy's over every signal, and each stricter policy's (`stricter` too). Refused until every
    /// floor stage has run.
    pub fn decide(&mut self, stricter: Option<Input<'a, Policy>>) -> Result<Action, StageError> {
        if self.decided.is_some() {
            return Err(StageError::Decided);
        }
        if let Some(missing) = Floor::ALL.into_iter().find(|&f| !self.ran(f)) {
            return Err(StageError::FloorMissing(missing));
        }
        self.stricter.extend(stricter);
        let policy = self.policy.clone();
        let toggles = policy.signal_toggles;
        let floor = std::mem::take(&mut self.floor);
        let copies = self.copies.take().expect("injection ran");
        let added = std::mem::take(&mut self.added);
        let any_added = added.any() || !self.stricter.is_empty();

        let mut signals = floor.normalized_signals;
        signals.extend(floor.patterns);
        signals.extend(floor.payloads);
        signals.extend(floor.statistical);
        // A saturated pack's stand-ins for the rules its caps cut (span-less).
        let mut pack_cut = floor.selected_cut;
        signals.extend(floor.selected_plain);
        let mut seen: Option<Seen> = None;
        if !floor.copies_found.is_empty() {
            let seen = seen.get_or_insert_with(|| Seen::new(&signals));
            copies.report(floor.copies_found, seen, &mut signals);
        }
        if let Some(reading) = self.reading.as_ref().filter(|_| !floor.second_found.is_empty()) {
            seen.get_or_insert_with(|| Seen::new(&signals)).join(floor.second_found, &reading.escapes, &mut signals);
        }
        pack_cut.retain(|s| toggles.is_enabled(s.category));
        // The added packs' signals, on the text then on its copies, deduplicated against every signal
        // so far (the floor's before its toggles, as the copies' are).
        let mut added_signals: Vec<Signal> = Vec::new();
        let mut added_cut: Vec<Signal> = Vec::new();
        if !added.packs.is_empty() {
            let seen = seen.get_or_insert_with(|| Seen::new(&signals));
            for AddedPack { plain, copies: per_copy, second, cut, .. } in added.packs {
                for s in plain {
                    if seen.insert(&s) {
                        added_signals.push(s);
                    }
                }
                copies.report(per_copy, seen, &mut added_signals);
                if let Some(reading) = &self.reading {
                    seen.join(second, &reading.escapes, &mut added_signals);
                }
                added_cut.extend(cut);
            }
            added_cut.retain(|s| toggles.is_enabled(s.category));
            added_signals.retain(|s| toggles.is_enabled(s.category) || (s.name == rulepack::SATURATED_SIGNAL && !added_cut.is_empty()));
        }
        // The saturated signal stays while any rule it stands for is on.
        signals.retain(|s| toggles.is_enabled(s.category) || (s.name == rulepack::SATURATED_SIGNAL && !pack_cut.is_empty()));
        let saturated_signal = || Signal {
            category: SignalCategory::Sensitive,
            name: sensitive::TERM_SATURATED_SIGNAL.to_string(),
            span: None,
            score: 0.0,
        };
        let floor_detectors = signals.len();
        if floor.terms_saturated {
            signals.push(saturated_signal());
        }
        // Parallel to `signals`: the placeholder category of sensitive spans,
        // and their union's member categories.
        let mut categories: Vec<Option<String>> = vec![None; signals.len()];
        let mut members: Vec<Vec<String>> = vec![Vec::new(); signals.len()];
        let mut parts: Vec<Vec<PartKey>> = vec![Vec::new(); signals.len()];
        let text = self.normalized.as_ref().expect("prepare ran").text.as_str();
        let atomic = enforce::Atomic::new(&policy.custom_terms);
        let tokens = PartTokens::new(text, policy.atomic_placeholders.then_some(&atomic));
        let sensitive_signal = |m: &SensitiveMatch| Signal {
            category: SignalCategory::Sensitive,
            name: m.name.to_string(),
            span: Some((m.start, m.end)),
            // Sensitive data says what a prompt contains, not how hostile it
            // is: it never raises the risk score. Policies act on it through
            // category overrides (`sensitive → obfuscate`).
            score: 0.0,
        };
        // With additions the floor's spans are resolved again with them, so they are kept.
        let mut floor_found = Vec::new();
        if !any_added {
            for m in floor.found {
                signals.push(sensitive_signal(&m));
                parts.push(tokens.keys(&m));
                categories.push(Some(m.category));
                members.push(m.members);
            }
        } else {
            signals.extend(floor.found.iter().map(sensitive_signal));
            floor_found = floor.found;
        }
        let floor_categories_from = signals.len() - floor_found.len();

        let risk_score = crate::score(&signals);
        // What the matches a pack's caps cut would have got: the saturated
        // signal, which spans every match not recorded, takes at least that.
        let cut_action = pack_cut.iter().map(|s| policy.action_in_own_text(risk_score, s)).reduce(more_severe);
        let floor_action = if floor.terms_saturated {
            Action::Reject
        } else {
            let decided = policy.decide_own_text(risk_score, &signals);
            cut_action.map_or(decided, |cut| more_severe(decided, cut))
        };
        if !any_added {
            self.decided = Some(Decision { signals, categories, members, parts, risk_score, joined: None, cut_action, action: floor_action });
            return Ok(floor_action);
        }

        // Additions: the added detectors after the floor's, then the saturated term search, then the
        // sensitive spans, the added ones joined with the floor's by the union rule.
        let floor_score = risk_score;
        let floor_decision = FloorDecision {
            signals: signals.clone(),
            categories: (0..signals.len()).map(|i| (i >= floor_categories_from).then(|| floor_found[i - floor_categories_from].category.clone())).collect(),
            members: (0..signals.len()).map(|i| if i >= floor_categories_from { floor_found[i - floor_categories_from].members.clone() } else { Vec::new() }).collect(),
            parts: (0..signals.len()).map(|i| if i >= floor_categories_from { tokens.keys(&floor_found[i - floor_categories_from]) } else { Vec::new() }).collect(),
            risk_score,
            cut_action,
            action: floor_action,
        };
        signals.truncate(floor_detectors);
        signals.extend(added_signals);
        if floor.terms_saturated || added.terms_saturated {
            signals.push(saturated_signal());
        }
        let normalized = self.normalized.as_ref().expect("prepare ran");
        let sensitive = if added.found.is_empty() && !added.names {
            floor_found
        } else {
            let mut all: Vec<SensitiveMatch> = floor_found;
            all.extend(added.found);
            let treated = policy.treatment();
            if added.names && toggles.sensitive {
                let barriers = sensitive::barriers(&all, &treated);
                let names = added_names(text, &normalized.boundaries, self.reading.as_ref(), barriers, policy.atomic_placeholders.then_some(&atomic));
                all.extend(names);
            }
            sensitive::resolve_apart(all, text, |m| sensitive::is_atomic_token(text, m, policy.atomic_placeholders.then_some(&atomic)), &treated)
        };
        categories = vec![None; signals.len()];
        members = vec![Vec::new(); signals.len()];
        parts = vec![Vec::new(); signals.len()];
        for m in sensitive {
            signals.push(sensitive_signal(&m));
            parts.push(tokens.keys(&m));
            categories.push(Some(m.category));
            members.push(m.members);
        }
        let risk_score = crate::score(&signals);
        let stricter: Vec<Input<'a, Policy>> = std::mem::take(&mut self.stricter);
        // The cut rules' action: the floor's at its score, the policy's and each stricter one's at the
        // full score, over every cut rule.
        let all_cut: Vec<&Signal> = pack_cut.iter().chain(&added_cut).collect();
        let cut_action = std::iter::once(cut_action)
            .chain(std::iter::once(all_cut.iter().map(|s| policy.action_in_own_text(risk_score, s)).reduce(more_severe)))
            .chain(stricter.iter().map(|p| all_cut.iter().map(|s| p.action_for(risk_score, s)).reduce(more_severe)))
            .flatten()
            .reduce(more_severe);
        let action = if floor.terms_saturated || added.terms_saturated {
            Action::Reject
        } else {
            // The policy at the floor's score over every signal too: each span's action joins it, so a
            // span that rejects (a policy not monotone in its score) rejects the segment.
            let mut action = more_severe(floor_action, policy.decide_own_text(risk_score, &signals));
            action = more_severe(action, policy.decide_own_text(floor_score, &signals));
            for p in &stricter {
                action = more_severe(action, p.decide(risk_score, &signals));
            }
            cut_action.map_or(action, |cut| more_severe(action, cut))
        };
        self.decided = Some(Decision {
            signals,
            categories,
            members,
            parts,
            risk_score,
            joined: Some(Joined { floor_score, stricter, floor: floor_decision }),
            cut_action,
            action,
        });
        Ok(action)
    }

    /// Spans back to the prompt as sent, enforcement (reject, censor, redact, obfuscate; the
    /// placeholders, the map and their members), the verdict.
    pub fn enforce(self) -> Result<Verdict, StageError> {
        self.enforce_judged().map(|j| j.verdict)
    }

    pub(crate) fn enforce_judged(self) -> Result<Judged, StageError> {
        let Judging { prompt, policy, normalized, decided, .. } = self;
        let Decision { mut signals, categories, members, parts, risk_score, joined, cut_action, action } = decided.ok_or(StageError::NotDecided)?;
        let normalized = normalized.expect("decided after prepare");
        let prompt = &*prompt;
        let (mut spans, detection_spans) =
            action_spans(prompt, &normalized, &policy, &mut signals, categories, members, parts, risk_score, joined.as_ref(), cut_action);
        let mut floor_saturated = false;
        let input = enforce::InputMap { text: &normalized.text, map: &normalized.map, boundaries: &normalized.boundaries };
        // With anything joined, the floor alone is enforced too, and its replaced runs join this
        // verdict's spans: every byte the floor replaces is painted here, whatever an addition raised
        // or grew (the stray pass renames repeats of obfuscated originals only).
        if let Some(Joined { floor, .. }) = &joined {
            if action != Action::Reject && floor.action != Action::Reject && !floor_pass_never() {
                let mut floor_signals = floor.signals.clone();
                let (floor_spans, _) = action_spans(
                    prompt,
                    &normalized,
                    &policy,
                    &mut floor_signals,
                    floor.categories.clone(),
                    floor.members.clone(),
                    floor.parts.clone(),
                    floor.risk_score,
                    None,
                    floor.cut_action,
                );
                // Without a stray key (an obfuscated span, or a sensitive one the floor replaces) the
                // floor has no stray to lose: every byte it replaces is one of its spans', which this
                // verdict's contain at least as severe. With the floor's spans exactly (an addition that
                // found nothing, a stricter policy that changes no action), this enforcement is the
                // floor's.
                let keyed = |s: &enforce::ActionSpan| {
                    s.action == Action::Obfuscate || (s.category.is_some() && matches!(s.action, Action::Redact | Action::Censor))
                };
                if floor_spans.iter().any(keyed) && !(exact_skips() && enforce::same_spans(&spans, &floor_spans)) {
                    let floor_enforced = enforce::apply_mapped(floor.action, prompt, &floor_spans, &normalized.removals, Some(input));
                    // The floor alone would reject: so does this verdict.
                    floor_saturated = floor_enforced.saturated;
                    enforce::join_floor_runs(&mut spans, &floor_enforced);
                }
            }
        }
        let mut enforced = enforce::apply_mapped(action, prompt, &spans, &normalized.removals, Some(input));
        let action = stray_saturated(action, &mut signals, &mut enforced, floor_saturated);

        debug_assert!(signals.iter().all(|s| crate::signals::is_listed(&s.name)), "not on `SIGNALS`: {:?}", signals.iter().map(|s| &s.name).collect::<Vec<_>>());
        let verdict = Verdict {
            action,
            risk_score,
            signals,
            output_prompt: enforced.output,
            obfuscation_map: enforced.map,
            policy_id: policy.id.clone(),
            policy_version: policy.version.clone(),
            members: enforced.members,
        };
        Ok(Judged { verdict, runs: enforced.runs, strays: enforced.strays, detection_spans })
    }

}

/// When a decision with anything joined enforces the floor too (tests compare and measure them).
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FloorPass {
    /// As built: skipped where it is exact to (no stray key; the floor's spans exactly).
    Skips,
    /// Every time there is a stray key, the floor's spans or not.
    EveryTime,
    /// Never: unsafe, for measuring the pass's own cost only.
    Never,
}

#[cfg(test)]
thread_local! {
    pub(crate) static FLOOR_PASS: std::cell::Cell<FloorPass> = const { std::cell::Cell::new(FloorPass::Skips) };
}

fn exact_skips() -> bool {
    #[cfg(test)]
    return FLOOR_PASS.with(std::cell::Cell::get) == FloorPass::Skips;
    #[cfg(not(test))]
    true
}

fn floor_pass_never() -> bool {
    #[cfg(test)]
    return FLOOR_PASS.with(std::cell::Cell::get) == FloorPass::Never;
    #[cfg(not(test))]
    false
}

/// A segment whose stray pass still found repeats after its last round (`enforced`'s, or the floor's when
/// anything joined it) is rejected whatever the policy says, with its own signal: nothing is sent that
/// could hold an original no round looked for. Returns the verdict's action.
pub(crate) fn stray_saturated(action: Action, signals: &mut Vec<Signal>, enforced: &mut enforce::Enforced, floor: bool) -> Action {
    if !(enforced.saturated || floor) {
        return action;
    }
    signals.push(Signal { category: SignalCategory::Sensitive, name: enforce::STRAY_SATURATED_SIGNAL.to_string(), span: None, score: 0.0 });
    *enforced = enforce::Enforced {
        output: None,
        map: None,
        runs: Vec::new(),
        strays: enforced.strays,
        members: Default::default(),
        saturated: true,
    };
    Action::Reject
}

/// The decision's spans back to the prompt as sent (`signals`' spans are rewritten in place: mapped,
/// an attack's that is taken out widened to its sentence, all widened to placeholder tokens under atomic placeholders) and their actions: the policy's at the
/// score, joined (with anything added) with the policy's at the floor's score and every stricter
/// policy's; the saturated signal's with its cut rules'. In JSON, a span that is taken out and goes over more than one
/// string's inside is each string's own ([`crate::json`]), one signal each. Returns them with the signals' detection
/// spans.
#[allow(clippy::too_many_arguments)]
fn action_spans(
    prompt: &str,
    normalized: &normalize::Normalized,
    policy: &Policy,
    signals: &mut Vec<Signal>,
    categories: Vec<Option<String>>,
    members: Vec<Vec<String>>,
    parts: Vec<Vec<PartKey>>,
    risk_score: f32,
    joined: Option<&Joined<'_>>,
    cut_action: Option<Action>,
) -> (Vec<enforce::ActionSpan>, Vec<Option<(usize, usize)>>) {
    let text = normalized.text.as_str();
    // Output fidelity: spans go back to the prompt as sent, widened
    // to whole normalization segments, and enforcement rewrites only them.
    let mut detection_spans: Vec<Option<(usize, usize)>> = signals.iter().map(|s| s.span).collect();
    // Atomic placeholders: no span starts or ends inside a word that holds one,
    // so a placeholder is enforced whole or not at all. Any placeholder shape
    // counts here, not only what the plugin emits: widening only enforces
    // more, and it keeps a span out of a local file term's placeholder too.
    let tokens = if policy.atomic_placeholders { enforce::placeholder_runs(prompt) } else { Vec::new() };
    // No span cuts an escape in two either.
    let escapes = Escapes::of(prompt);
    // The text's sentences, looked at once an attack is taken out.
    let sentences = std::cell::LazyCell::new(|| Sentences::of(prompt, &escapes));
    // The strings of a prompt that is JSON, once something is taken out of it.
    let json = std::cell::LazyCell::new(|| crate::json::Strings::of(prompt));
    let mut more = Vec::new();
    let mut spans = Vec::new();
    for ((signal, ((category, members), parts)), detected) in signals.iter_mut().zip(categories.into_iter().zip(members).zip(parts)).zip(&detection_spans) {
        let takes_out = |action: Action| matches!(action, Action::Censor | Action::Redact);
        let mut action = policy.action_in_own_text(risk_score, signal);
        let mut taken = takes_out(action);
        // Joined with the floor's own (the policy at the floor's score) and every stricter
        // policy's: an addition never lowers one, nor narrows what one takes out.
        if let Some(joined) = joined {
            let floor = std::iter::once(policy.action_in_own_text(joined.floor_score, signal));
            for other in floor.chain(joined.stricter.iter().map(|p| p.action_for(risk_score, signal))) {
                taken |= takes_out(other);
                action = more_severe(action, other);
            }
        }
        if signal.name == rulepack::SATURATED_SIGNAL {
            action = cut_action.map_or(action, |cut| more_severe(action, cut));
        }
        let Some((start, end)) = signal.span else { continue };
        let (start, end) = normalized.map.span_to_input(prompt, start, end);
        let (mut start, mut end) = escapes.whole(prompt, start, end);
        let takes = signal.takes().filter(|_| policy.whole_sentences && taken && start < end);
        if let Some(mut takes) = takes {
            // In text a plugin cleaned, every rule's ends with its line: the client may not know it ([`Takes::cut`]).
            takes.cut = policy.atomic_placeholders;
            (start, end) = sentences.around(start, end, takes);
        }
        let (start, end) = enforce::widen_to_tokens(&tokens, start, end);
        let mut pieces = vec![(start, end)];
        if category.is_none() && !matches!(action, Action::Allow | Action::Reject) {
            pieces = in_json(&json, start, end);
        }
        // The first is the signal's, the others are signals like it. Where none is taken out, it says what it found.
        signal.span = Some(pieces.first().copied().unwrap_or((start, end)));
        more.extend(pieces.iter().skip(1).map(|&piece| (Signal { span: Some(piece), ..signal.clone() }, *detected)));
        // The stray pass's key: an obfuscated span's text, or a replaced sensitive span's.
        let detection = match (action, *detected) {
            // A word or a number of any text ([`sensitive::is_simple_secret`]) has none, unless it is a term.
            (_, Some((a, b))) if signal.name != sensitive::CUSTOM_TERM_SIGNAL && sensitive::is_simple_secret(category.as_deref().unwrap_or(""), &text[a..b]) => String::new(),
            (Action::Obfuscate, Some((a, b))) => text[a..b].to_string(),
            (Action::Redact | Action::Censor, Some((a, b))) if category.is_some() => text[a..b].to_string(),
            _ => String::new(),
        };
        let from_names = signal.name == sensitive::PERSON_SIGNAL;
        let span = enforce::ActionSpan { start, end, action, category, detection, from_names, members, parts, whole: takes.is_some() };
        // An enforced span takes the invisibles around it along.
        spans.extend(pieces.into_iter().map(|(start, end)| {
            let (start, end) = if start < end { offsets::absorb_invisibles(prompt, start, end) } else { (start, end) };
            enforce::ActionSpan { start, end, ..span.clone() }
        }));
    }
    for (signal, detected) in more {
        signals.push(signal);
        detection_spans.push(detected);
    }
    (spans, detection_spans)
}

/// What is taken out for a signal that is no sensitive data, over `[start, end)` of the prompt: all of it, or in JSON
/// (`json`: its strings) what its strings hold. All of it as well where they are more than can be said: a page's comment goes
/// over any number of them.
pub(crate) fn in_json(json: &Option<crate::json::Strings>, start: usize, end: usize) -> Vec<(usize, usize)> {
    use crate::json::Taken;
    match json.as_ref().filter(|_| start < end).map(|strings| strings.taken(start, end)) {
        None | Some(Taken::Whole | Taken::TooMany) => vec![(start, end)],
        Some(Taken::Parts(parts)) => parts,
    }
}

/// A union member's own text in the detection text, its category, and whether the name detector
/// found it: a stray-pass key ([`enforce::ActionSpan::parts`]).
pub(crate) type PartKey = (String, String, bool);

/// The atomic placeholders of the detection text, collected once when a union has parts: a member
/// that is one of the plugin's placeholders (lies within one) never keys the stray pass, so the
/// plugin's other occurrences of it stay its own; one that only contains one keys it as any member.
pub(crate) struct PartTokens<'t> {
    text: &'t str,
    atomic: Option<&'t enforce::Atomic<'t>>,
    tokens: std::cell::OnceCell<Vec<(usize, usize)>>,
}

impl<'t> PartTokens<'t> {
    pub(crate) fn new(text: &'t str, atomic: Option<&'t enforce::Atomic<'t>>) -> Self {
        PartTokens { text, atomic, tokens: std::cell::OnceCell::new() }
    }

    /// `m`'s members' own texts, each once, but those within a placeholder.
    pub(crate) fn keys(&self, m: &SensitiveMatch) -> Vec<PartKey> {
        if m.parts.is_empty() {
            return Vec::new();
        }
        let tokens = self.tokens.get_or_init(|| self.atomic.map_or_else(Vec::new, |a| enforce::placeholder_tokens(self.text, a)));
        m.parts
            .iter()
            .filter(|p| {
                // The first placeholder ending after the part's start (they are sorted and disjoint).
                let k = tokens.partition_point(|&(_, b)| b <= p.start);
                !tokens.get(k).is_some_and(|&(a, b)| a <= p.start && p.end <= b)
            })
            .filter(|p| !sensitive::is_simple_secret(&p.category, &self.text[p.start..p.end]))
            .map(|p| (self.text[p.start..p.end].to_string(), p.category.clone(), p.person))
            .collect()
    }
}

/// `pack`'s rules on a second reading (`plain`) and on each of its copies that a pack reads (`per_copy`): what they find
/// is added there, and the cut rules' stand-ins are given back.
fn in_reading(pack: &RulePack, reading: &Reading, plain: &mut Vec<Signal>, per_copy: &mut [Vec<Signal>]) -> Vec<Signal> {
    let found = pack.detect(&reading.text);
    plain.extend(found.signals);
    let mut cut = found.cut;
    for (found, text) in per_copy.iter_mut().zip(reading.copies.pack_texts()) {
        let from_pack = pack.detect(text);
        found.extend(from_pack.signals);
        cut.extend(from_pack.cut);
    }
    cut
}

/// Personal names an addition turned on: around the kept spans (the floor's and the added
/// sets': `barriers`), on the detection text, on its copy with the lost word boundaries put back and on its second
/// reading, as the policy's own names are read; placeholders under `atomic` skipped. Their parts on each side
/// of a boundary touch, so the union rule joins them.
fn added_names(text: &str, boundaries: &[usize], reading: Option<&Reading>, mut barriers: Vec<(usize, usize)>, atomic: Option<&enforce::Atomic<'_>>) -> Vec<SensitiveMatch> {
    barriers.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(barriers.len());
    for (a, b) in barriers {
        match merged.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    let token = |start: usize, end: usize| atomic.is_some_and(|a| enforce::is_placeholder_token(text, start, end, a));
    let mut out: Vec<SensitiveMatch> =
        crate::names::detect(text, &merged).into_iter().filter(|&(a, b)| !token(a, b)).map(|(a, b)| SensitiveMatch::person(a, b)).collect();
    if !boundaries.is_empty() {
        let (spaced, inserted) = sensitive::spaced_copy(text, boundaries);
        // A text offset in the copy: a start after the spaces inserted at or before it, an end after
        // those before it.
        let start_in = |s: usize| s + inserted.iter().enumerate().take_while(|&(k, &q)| q - k <= s).count();
        let end_in = |e: usize| e + inserted.iter().enumerate().take_while(|&(k, &q)| q - k < e).count();
        let spaced_barriers: Vec<(usize, usize)> = merged.iter().map(|&(a, b)| (start_in(a), end_in(b))).collect();
        let back = |s: usize| s - inserted.partition_point(|&q| q < s);
        for (a, b) in crate::names::detect(&spaced, &spaced_barriers) {
            let (start, end) = (back(a), back(b));
            if start < end && !token(start, end) {
                out.push(SensitiveMatch::person(start, end));
            }
        }
    }
    if let Some(reading) = reading {
        let barriers: Vec<(usize, usize)> = merged.iter().map(|&(a, b)| reading.of_text(a, b)).collect();
        let found = crate::names::detect(&reading.text, &barriers).into_iter().map(|(a, b)| reading.on_text(a, b));
        out.extend(found.filter(|&(a, b)| !token(a, b)).map(|(a, b)| SensitiveMatch::person(a, b)));
    }
    out
}

/// A sensitive span the policy replaces (obfuscate, redact, censor, reject by override or
/// critical flag): masked for the encoded-payload and statistical checks.
fn replaced(policy: &Policy, m: &SensitiveMatch) -> bool {
    let probe = Signal { category: SignalCategory::Sensitive, name: m.name.to_string(), span: None, score: 0.0 };
    matches!(policy.forced_action(&probe), Some(Action::Obfuscate | Action::Redact | Action::Censor | Action::Reject))
}

impl Policy {
    /// Whether this policy is at least as strict as `base` in every decision: for every score and
    /// every signal name, its action is at least as severe (thresholds, the default action,
    /// category overrides and critical flags), ranking Redact above Obfuscate (stricter than the
    /// decision's join, where they tie). Exact: the thresholds are a step function of the score,
    /// right-continuous at each `min_score`, so the scores 0, 1 and every breakpoint of either
    /// policy cover every score; a name's override and critical action depend only on which keys
    /// match it, a chain of dotted prefixes whose longest member matches exactly that set, so each
    /// key of either policy as a name, each signal that either leaves alone, and one name no key matches, cover every name. `Err` names
    /// what isn't (a score, never a value). Detection settings (toggles, terms, atomic
    /// placeholders) aren't compared: a stricter policy only decides.
    pub fn at_least_as_strict_as(&self, base: &Policy) -> Result<(), String> {
        let severity = |a: Action| match a {
            Action::Allow => 0,
            Action::Censor => 1,
            Action::Obfuscate => 2,
            Action::Redact => 3,
            Action::Reject => 4,
        };
        let mut scores: Vec<f32> = self.thresholds.iter().chain(&base.thresholds).map(|t| t.min_score).collect();
        scores.extend([0.0, 1.0]);
        let mut keys: Vec<&str> = self.category_overrides.iter().chain(&self.critical_signals).map(|(k, _)| k.as_str()).collect();
        keys.extend(base.category_overrides.iter().chain(&base.critical_signals).map(|(k, _)| k.as_str()));
        keys.extend(self.signals_off.names().iter().chain(base.signals_off.names()));
        keys.push("\u{0}unmatched");
        for &r in &scores {
            if severity(self.threshold_action(r)) < severity(base.threshold_action(r)) {
                return Err(format!("its action with no signal at score {r} is less severe"));
            }
            for &k in &keys {
                let probe = Signal { category: SignalCategory::Pattern, name: k.to_string(), span: None, score: 0.0 };
                if severity(self.action_for(r, &probe)) < severity(base.action_for(r, &probe)) {
                    return Err(format!("its action for a signal at score {r} is less severe"));
                }
            }
        }
        Ok(())
    }
}
