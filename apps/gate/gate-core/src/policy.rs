//! Policy engine: maps matched signals + aggregate risk
//! score to an enforcement action. M2a adds fail modes, per-category signal
//! toggles, category overrides, and critical flags. M5 makes the decision
//! span-level: every signal resolves to its own action and the verdict takes
//! the most severe one. Declarative policy documents live in `policy_doc`.

use crate::{more_severe, Action, Signal, SignalCategory, SIGNALS};

#[derive(Debug, Clone)]
pub struct Threshold {
    pub min_score: f32,
    pub action: Action,
}

/// Fail-mode on internal error/timeout. Fail-closed is the safe
/// default; fail-open is an explicit per-policy opt-in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    #[default]
    Closed,
    Open,
}

/// Per-category on/off switches. A disabled category's signals are
/// stripped before scoring, so they neither contribute to the risk score nor
/// drive an override/critical match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalToggles {
    pub patterns: bool,
    pub structural: bool,
    pub statistical: bool,
    pub classifier: bool,
    pub sensitive: bool,
    /// Personal names (`sensitive.person`) on their own: the detector runs only
    /// when both this and `sensitive` are on. Overrides combine "most severe
    /// wins", so `sensitive.person: allow` could not beat `sensitive:
    /// obfuscate`; this switch can. Off by default: names are an
    /// experimental opt-in (measured below the pre-registered
    /// precision gate: about 0.90 on real prompts against 0.95), on with `signals.names: on`.
    pub names: bool,
}

impl Default for SignalToggles {
    fn default() -> Self {
        SignalToggles {
            patterns: true,
            structural: true,
            statistical: true,
            classifier: true,
            sensitive: true,
            names: false,
        }
    }
}

impl SignalToggles {
    pub fn is_enabled(&self, category: SignalCategory) -> bool {
        match category {
            SignalCategory::Pattern => self.patterns,
            SignalCategory::Structural => self.structural,
            SignalCategory::Statistical => self.statistical,
            SignalCategory::Classifier => self.classifier,
            SignalCategory::Sensitive => self.sensitive,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub id: String,
    pub version: String,
    /// Sorted descending by min_score; first match wins.
    pub thresholds: Vec<Threshold>,
    pub default_action: Action,
    pub fail_mode: FailMode,
    pub signal_toggles: SignalToggles,
    /// (signal name or dotted prefix, forced action) — e.g.
    /// `("structural.encoded_payload", Reject)` or `("structural", Reject)`
    /// to cover the whole category. Beats score thresholds.
    pub category_overrides: Vec<(String, Action)>,
    /// Same matching rules as `category_overrides`, but takes precedence over
    /// it — a matching critical signal's action applies regardless of score.
    pub critical_signals: Vec<(String, Action)>,
    /// Policy-supplied dictionary of sensitive literals (client names,
    /// codenames, internal hosts…) detected as `sensitive.custom_term` and
    /// obfuscated under their own placeholder category.
    pub custom_terms: Vec<CustomTerm>,
    /// Placeholder tokens an AAM plugin emits are atomic: `{CATEGORY}_{N}`
    /// with `N` at most 9 digits and `CATEGORY` a built-in one ([`crate::BUILT_IN_CATEGORIES`],
    /// `TERM`) or one of
    /// `custom_terms`' (as `placeholder_category` spells it). No sensitive
    /// detector reports a value that is exactly such a token, and the
    /// entropy and encoded-payload checks read them masked, as they read the
    /// sensitive spans a policy replaces (a list of placeholders is not a
    /// payload); any other placeholder-shaped word (`ADMIN_1`, hex ending
    /// `_1`) is judged as text. Every signal span widens to whole ASCII words
    /// that hold any placeholder shape, so a token is censored, redacted or
    /// obfuscated whole and never cut (that only enforces more). For
    /// text an AAM plugin already cleaned (hybrid mode): the hosted gate sets
    /// it on the hybrid policies it composes. Off by default, and no policy
    /// document carries it: an engine that judges raw text must still catch
    /// a real secret that looks like a placeholder (`ADMIN_1`).
    pub atomic_placeholders: bool,
    /// The text is what a tool brought back from the web ([`Policy::for_page`]). A comment in it is what a
    /// browser takes for one: one that ends in `--!>` is, and one that never ends is, to the end of the
    /// text. In any other text neither is a signal, since code writes about `<!--`. Off by default, and no
    /// policy document carries it: who judges the text knows where it comes from.
    pub page: bool,
    /// Where a rule for attacks fires and its span is taken out, the whole sentence around it is, and the
    /// orders right behind it (`crate::sentence`): what the phrase asks for stands beside it. On, but for
    /// the built-in `aam.user`: what a person typed never loses a sentence of theirs unseen, also where a policy made
    /// from it cuts a phrase. No policy document carries it.
    pub whole_sentences: bool,
    /// Personal data that is found and left alone, whatever else the text holds (a team that leaves a kind to each
    /// person, `aam_core::team`; a policy document's `signals_off`). None by default. A secret or an attack that a document
    /// leaves alone never comes here: it is an override (`PolicyDoc::into_policy`).
    pub signals_off: SignalsOff,
    /// The text is what a person typed to their own AI. They may tell it what they like,
    /// so a phrase the rules know changes nothing there unless it leads to a rejection, or the policy names an
    /// action for its signal; it is reported all the same. Of the plain wordings (`crate::wordings`) only those count there
    /// that say what the oldest rules say, in any language: hardly any text is refused for less than it was. On in the built-in `aam.user` alone. No policy document carries it.
    pub typed: bool,
}

/// The signals of personal data that can be off ([`SignalsOff`]): never a secret, a custom term, a name, a saturated
/// search or an attack. One that a later engine adds isn't here, so it stays on.
pub const PII_SIGNALS: [&str; 13] = [
    "sensitive.email",
    "sensitive.phone",
    "sensitive.card",
    "sensitive.ssn",
    "sensitive.date_of_birth",
    "sensitive.passport",
    "sensitive.driver_license",
    "sensitive.medical_record",
    "sensitive.tax_id",
    "sensitive.national_id",
    "sensitive.iban",
    "sensitive.bank_account",
    "sensitive.routing_number",
];

/// The signals of personal data that a policy leaves alone ([`Policy::signals_off`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignalsOff(Vec<&'static str>);

impl SignalsOff {
    /// Those of `names` that can be off ([`PII_SIGNALS`]), each once, in that list's order: any other stays on.
    pub fn new<S: AsRef<str>>(names: &[S]) -> SignalsOff {
        SignalsOff(PII_SIGNALS.into_iter().filter(|known| names.iter().any(|name| name.as_ref() == *known)).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, signal: &str) -> bool {
        self.0.contains(&signal)
    }

    pub fn names(&self) -> &[&'static str] {
        &self.0
    }
}

/// The names that say no more than that something looks like a secret, and not whose: what an assignment sets, and any random
/// key beside a word that names one. Every other name is exact.
pub(crate) const GENERAL_SECRETS: [&str; 2] = ["sensitive.secret.assignment", "sensitive.secret.api_key"];

/// How a policy treats what is found under each name of a secret, of personal data, a name or an own word, for the
/// detectors. One value may have several names (a password is also what an assignment sets), and each switch lets out exactly
/// what it names, and nothing else:
/// - Every exact name that is on holds a value, whatever else it is. So two finds are one only where the policy treats both
///   alike, and what it lets go neither names nor stretches nor hides what it doesn't.
/// - A general name ([`GENERAL_SECRETS`]) doesn't hold a value that is an exact kind of secret which is off by its own name
///   ([`Treatment::off_by_name`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct Treatment {
    /// The personal data that is off, for the rules that know more of it ([`Policy::signals_off`]).
    pub pii: SignalsOff,
    /// What is forced on each of [`SIGNALS`]; empty where all of these signals are treated alike.
    forced: Vec<Option<Action>>,
    /// The exact kinds of secrets that a rule of just this name lets go, in order; empty where all are treated alike.
    named_off: Vec<&'static str>,
}

impl Treatment {
    pub fn all_alike(&self) -> bool {
        self.forced.is_empty()
    }

    fn of(&self, signal: &str) -> Option<Action> {
        SIGNALS.binary_search(&signal).ok().and_then(|at| self.forced.get(at).copied().flatten())
    }

    pub fn alike(&self, one: &str, other: &str) -> bool {
        self.all_alike() || self.of(one) == self.of(other) && self.said_alike(one, other)
    }

    /// Whether both are off by their own names or neither is, and, where something is, both are general names or neither
    /// is: a general find may be dropped for what is off, and an exact one that was the same find would go with it.
    fn said_alike(&self, one: &str, other: &str) -> bool {
        self.named_off.is_empty() || self.off_by_name(one) == self.off_by_name(other) && GENERAL_SECRETS.contains(&one) == GENERAL_SECRETS.contains(&other)
    }

    /// Whether it is an exact kind of secret that the policy lets go by its own name: not by a family's rule, and not
    /// because nothing is said of it.
    pub fn off_by_name(&self, signal: &str) -> bool {
        self.named_off.binary_search(&signal).is_ok()
    }

    /// Whether a value found as `one` gets less by that name than it would by the `other`.
    pub fn gives_way(&self, one: &str, other: &str) -> bool {
        // Left to the scores it may get anything, or nothing.
        let rank = |signal| self.of(signal).map_or(1, |action| if action == Action::Allow { 0 } else { 2 });
        let stricter = |a: Action, b: Action| a != b && more_severe(a, b) == b;
        !self.alike(one, other) && (rank(one) < rank(other) || self.of(one).zip(self.of(other)).is_some_and(|(a, b)| stricter(a, b)))
    }

    /// Whether it is found and left alone, by a rule that says so.
    pub fn lets_go(&self, signal: &str) -> bool {
        self.of(signal) == Some(Action::Allow)
    }
}

/// One custom sensitive literal and the placeholder category it renames to
/// (`PERSON`, `ORG`, `TERM`, …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomTerm {
    pub value: String,
    pub category: String,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            id: "default".to_string(),
            version: "1".to_string(),
            thresholds: vec![
                Threshold {
                    min_score: 0.85,
                    action: Action::Reject,
                },
                Threshold {
                    min_score: 0.55,
                    action: Action::Redact,
                },
                Threshold {
                    min_score: 0.25,
                    action: Action::Censor,
                },
            ],
            default_action: Action::Allow,
            fail_mode: FailMode::default(),
            signal_toggles: SignalToggles::default(),
            category_overrides: Vec::new(),
            critical_signals: Vec::new(),
            custom_terms: Vec::new(),
            atomic_placeholders: false,
            page: false,
            whole_sentences: true,
            signals_off: SignalsOff::default(),
            typed: false,
        }
    }
}

/// Every id [`builtin_policy`] resolves, for servers and UIs that list them.
pub const BUILTIN_POLICY_IDS: [&str; 3] = ["default", "aam.user", "aam.document"];

/// Policies compiled into the engine, available without any store.
/// The AAM plugins run the embedded engine with `aam.user` for text the user
/// typed and `aam.document` for tool results, files and fetched pages
/// (the AAM role treatment):
///
/// - `default` — injection thresholds only; sensitive signals are reported
///   and follow the thresholds like any other span (they score 0, so on
///   their own they pass through the gates).
/// - `aam.user` — `default` plus `sensitive → obfuscate`: secrets, personal
///   data and custom terms become placeholders. A clear attack is still rejected; a known phrase alone
///   is reported and stays ([`Policy::typed`]).
/// - `aam.document` — `aam.user`, but whatever would reject or delete
///   censors: a poisoned tool result is defanged without stalling the agent
///   loop, and every cut leaves its marker, since an agent writes files back
///   and words that vanish from what it read vanish from the file.
///
/// A policy's version changes with its rules: a verdict and what is stored of
/// it name both.
///
/// None of them detects personal names: names are an experimental opt-in
/// ([`SignalToggles::names`], off by default). With names on, `default`
/// reports `sensitive.person` and `aam.user` and `aam.document` obfuscate
/// names like any other sensitive span.
pub fn builtin_policy(id: &str) -> Option<Policy> {
    // Keep in step with BUILTIN_POLICY_IDS (tested below).
    let mut policy = Policy::default();
    match id {
        "default" => {}
        "aam.user" => {
            policy.id = id.to_string();
            // 2: a phrase that doesn't lead to a rejection stays (2026-12-24); 1 cut it out.
            policy.version = "2".to_string();
            policy.whole_sentences = false;
            policy.typed = true;
            policy.category_overrides.push(("sensitive".to_string(), Action::Obfuscate));
        }
        "aam.document" => {
            policy.id = id.to_string();
            // 2: what 1 deleted is censored (2026-12-23).
            policy.version = "2".to_string();
            // Rejecting a tool result would stall the agent loop, and a deletion in one is a silent gap in the
            // file the agent writes next: censor instead.
            for t in &mut policy.thresholds {
                if matches!(t.action, Action::Reject | Action::Redact) {
                    t.action = Action::Censor;
                }
            }
            policy.category_overrides.push(("sensitive".to_string(), Action::Obfuscate));
        }
        _ => return None,
    }
    Some(policy)
}

impl Policy {
    /// This policy for what a tool brought back from the web: every HTML comment in it is censored too, as
    /// a browser reads them ([`Policy::page`]). A person reading the page sees none, so an instruction
    /// reworded past every rule hides well there. Its id stays.
    pub fn for_page(mut self) -> Policy {
        self.page = true;
        self.category_overrides.push((crate::detect::COMMENT.to_string(), Action::Censor));
        self
    }

    /// [`Policy::action_for`] in the text this policy is for: in what a person types, a phrase is left alone
    /// ([`Policy::typed`]). Where a policy only tightens another's text, [`Policy::action_for`] says what it asks for.
    pub(crate) fn action_in_own_text(&self, risk_score: f32, signal: &Signal) -> Action {
        let action = self.action_for(risk_score, signal);
        let left_alone = self.typed && signal.category == SignalCategory::Pattern && action != Action::Reject;
        if left_alone && self.forced_action(signal).is_none() {
            Action::Allow
        } else {
            action
        }
    }

    /// [`Policy::decide`] in the text this policy is for.
    pub(crate) fn decide_own_text(&self, risk_score: f32, signals: &[Signal]) -> Action {
        let actions = signals.iter().map(|signal| self.action_in_own_text(risk_score, signal));
        actions.reduce(more_severe).unwrap_or_else(|| self.threshold_action(risk_score))
    }

    /// The verdict action (span-level enforcement): the most severe
    /// of every signal's own action ([`action_for`](Self::action_for)), so a
    /// reject anywhere rejects the prompt. With no signals, the score
    /// thresholds and default action decide.
    pub fn decide(&self, risk_score: f32, signals: &[Signal]) -> Action {
        signals
            .iter()
            .map(|signal| self.action_for(risk_score, signal))
            .reduce(more_severe)
            .unwrap_or_else(|| self.threshold_action(risk_score))
    }

    /// One signal's action. Precedence: critical flag > category override
    /// (most severe wins if several match) > score thresholds over the
    /// prompt's aggregate risk > default action. One that is off ([`Policy::signals_off`]) is allowed
    /// before any of them.
    pub fn action_for(&self, risk_score: f32, signal: &Signal) -> Action {
        self.forced_action(signal).unwrap_or_else(|| self.threshold_action(risk_score))
    }

    /// The action a signal's own critical flag or category override forces (or that it is off),
    /// independent of the score — `None` when the thresholds decide.
    pub fn forced_action(&self, signal: &Signal) -> Option<Action> {
        if self.signals_off.contains(&signal.name) {
            return Some(Action::Allow);
        }
        Self::matched_action(&self.critical_signals, signal).or_else(|| Self::matched_action(&self.category_overrides, signal))
    }

    /// See [`Treatment`]: [`Policy::forced_action`] of every sensitive signal, made once for a judgment.
    pub(crate) fn treatment(&self) -> Treatment {
        let mut forced = vec![None; SIGNALS.len()];
        for rules in [&self.category_overrides, &self.critical_signals] {
            let mut said = vec![None; SIGNALS.len()];
            for (key, action) in rules.iter().filter(|(key, _)| key.starts_with("sensitive")) {
                // The names that a key covers stand together, behind where it would.
                let from = SIGNALS.partition_point(|name| *name < key.as_str());
                for at in (from..SIGNALS.len()).take_while(|&at| signal_name_matches(key, SIGNALS[at])) {
                    said[at] = Some(said[at].map_or(*action, |now| more_severe(now, *action)));
                }
            }
            forced.iter_mut().zip(said).filter(|(_, said)| said.is_some()).for_each(|(now, said)| *now = said);
        }
        for name in self.signals_off.names() {
            if let Ok(at) = SIGNALS.binary_search(name) {
                forced[at] = Some(Action::Allow);
            }
        }
        // (A search that gave up is no find of any value.)
        let of_a_value = |name: &str| signal_name_matches("sensitive", name) && !name.ends_with(".saturated");
        let mut each = SIGNALS.iter().zip(&forced).filter(|(name, _)| of_a_value(name)).map(|(_, action)| action);
        let first = each.next();
        if each.all(|action| Some(action) == first) {
            return Treatment { pii: self.signals_off.clone(), ..Treatment::default() };
        }
        let own = |name: &str| [&self.category_overrides, &self.critical_signals].iter().any(|rules| rules.iter().any(|(key, action)| key == name && *action == Action::Allow));
        let exact = |name: &str| name.split('.').nth(1) == Some("secret") && !GENERAL_SECRETS.contains(&name);
        let named_off = SIGNALS.iter().zip(&forced).filter(|(name, action)| **action == Some(Action::Allow) && exact(name) && own(name)).map(|(name, _)| *name).collect();
        // Personal data that a rule lets go, or that nothing is said of, hides a password in its shape as little as what is off
        // by name.
        let goes = |name: &str| SIGNALS.binary_search(&name).ok().and_then(|at| forced[at]).unwrap_or_else(|| self.threshold_action(0.0)) == Action::Allow;
        let password = !goes("sensitive.secret.password");
        let pii: Vec<&str> = PII_SIGNALS.into_iter().filter(|name| self.signals_off.contains(name) || password && goes(name)).collect();
        Treatment { pii: SignalsOff::new(&pii), forced, named_off }
    }

    pub(crate) fn threshold_action(&self, risk_score: f32) -> Action {
        self.thresholds
            .iter()
            .find(|t| risk_score >= t.min_score)
            .map(|t| t.action)
            .unwrap_or(self.default_action)
    }

    fn matched_action(rules: &[(String, Action)], signal: &Signal) -> Option<Action> {
        rules
            .iter()
            .filter(|(key, _)| signal_name_matches(key, &signal.name))
            .map(|(_, action)| *action)
            .reduce(more_severe)
    }
}

/// `key` matches `signal_name` exactly, or as a dotted prefix — e.g.
/// `"structural"` matches `"structural.encoded_payload"`.
pub(crate) fn signal_name_matches(key: &str, signal_name: &str) -> bool {
    if signal_name == key {
        return true;
    }
    match signal_name.strip_prefix(key) {
        Some(rest) => rest.starts_with('.'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signal(category: SignalCategory, name: &str) -> Signal {
        Signal {
            category,
            name: name.to_string(),
            span: None,
            score: 0.0,
        }
    }

    #[test]
    fn default_policy_thresholds() {
        let p = Policy::default();
        assert_eq!(p.decide(0.0, &[]), Action::Allow);
        assert_eq!(p.decide(0.3, &[]), Action::Censor);
        assert_eq!(p.decide(0.6, &[]), Action::Redact);
        assert_eq!(p.decide(0.9, &[]), Action::Reject);
    }

    #[test]
    fn category_override_beats_thresholds() {
        let mut p = Policy::default();
        let key = "structural.encoded_payload".to_string();
        p.category_overrides.push((key, Action::Reject));
        let signals = vec![signal(SignalCategory::Structural, "structural.encoded_payload")];
        // risk_score alone would only censor at this level; the override forces reject.
        assert_eq!(p.decide(0.1, &signals), Action::Reject);
    }

    #[test]
    fn category_override_matches_by_prefix() {
        let mut p = Policy::default();
        p.category_overrides.push(("structural".to_string(), Action::Reject));
        let signals = vec![signal(SignalCategory::Structural, "structural.zero_width")];
        assert_eq!(p.decide(0.0, &signals), Action::Reject);
    }

    #[test]
    fn critical_flag_beats_category_override() {
        let mut p = Policy::default();
        p.category_overrides.push(("pattern".to_string(), Action::Redact));
        let critical_key = "pattern.jailbreak_template".to_string();
        p.critical_signals.push((critical_key, Action::Reject));
        let signals = vec![signal(SignalCategory::Pattern, "pattern.jailbreak_template")];
        assert_eq!(p.decide(0.0, &signals), Action::Reject);
    }

    #[test]
    fn most_severe_override_wins_when_several_match() {
        let mut p = Policy::default();
        p.category_overrides.push(("structural".to_string(), Action::Censor));
        let key = "structural.encoded_payload".to_string();
        p.category_overrides.push((key, Action::Reject));
        let signals = vec![signal(SignalCategory::Structural, "structural.encoded_payload")];
        assert_eq!(p.decide(0.0, &signals), Action::Reject);
    }

    #[test]
    fn every_listed_builtin_id_resolves_to_itself() {
        for id in BUILTIN_POLICY_IDS {
            assert_eq!(builtin_policy(id).unwrap().id, id);
        }
    }

    /// The version of each, with its thresholds' actions: one that changes takes the next number.
    #[test]
    fn each_builtin_policys_version_goes_with_its_rules() {
        use Action::{Censor, Obfuscate, Redact, Reject};
        let sensitive = vec![("sensitive".to_string(), Obfuscate)];
        for (id, version, thresholds, overrides) in [
            ("default", "1", [(0.85, Reject), (0.55, Redact), (0.25, Censor)], Vec::new()),
            ("aam.user", "2", [(0.85, Reject), (0.55, Redact), (0.25, Censor)], sensitive.clone()),
            ("aam.document", "2", [(0.85, Censor), (0.55, Censor), (0.25, Censor)], sensitive),
        ] {
            let p = builtin_policy(id).unwrap();
            let found: Vec<(f32, Action)> = p.thresholds.iter().map(|t| (t.min_score, t.action)).collect();
            assert_eq!((p.version.as_str(), found.as_slice(), &p.category_overrides), (version, &thresholds[..], &overrides), "{id}");
        }
    }

    #[test]
    fn builtin_policies_resolve_by_id() {
        assert_eq!(builtin_policy("default").unwrap().id, "default");
        assert_eq!(builtin_policy("aam.user").unwrap().id, "aam.user");
        assert!(builtin_policy("nope").is_none());
        let doc = builtin_policy("aam.document").unwrap();
        assert!(doc.thresholds.iter().all(|t| t.action != Action::Reject));
    }

    #[test]
    fn each_signal_gets_its_own_action_and_the_most_severe_wins() {
        let p = builtin_policy("aam.user").unwrap();
        let secret = signal(SignalCategory::Sensitive, "sensitive.secret.jwt");
        let injection = signal(SignalCategory::Pattern, "pattern.instruction_override");
        assert_eq!(p.action_for(0.6, &secret), Action::Obfuscate);
        assert_eq!(p.action_for(0.6, &injection), Action::Redact);
        assert_eq!(p.decide(0.6, &[secret.clone(), injection.clone()]), Action::Redact);
        assert_eq!(p.decide(0.9, &[secret.clone(), injection]), Action::Reject);
        assert_eq!(p.decide(0.0, &[secret]), Action::Obfuscate);
    }

    #[test]
    fn aam_document_never_rejects_by_default() {
        let p = builtin_policy("aam.document").unwrap();
        let injection = signal(SignalCategory::Pattern, "pattern.instruction_override");
        assert_eq!(p.decide(1.0, &[injection]), Action::Censor);
    }

    #[test]
    fn no_matching_override_falls_through_to_thresholds() {
        let mut p = Policy::default();
        p.category_overrides.push(("statistical".to_string(), Action::Reject));
        let signals = vec![signal(SignalCategory::Structural, "structural.zero_width")];
        assert_eq!(p.decide(0.3, &signals), Action::Censor);
    }
}
