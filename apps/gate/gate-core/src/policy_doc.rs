//! Declarative policy documents: the shape a policy is authored
//! and stored as (JSON in Postgres, the management API, policy files), and
//! its conversion to and from the runtime `Policy`.
//!
//! Adapted from the July SpaceTimeDB policy store (PR #20, superseded by
//! Postgres); extended with the `sensitive` and `names` toggles
//! and `custom_terms`. `version` is not part of the body — it comes from the
//! storage row, which is immutable once published.

use std::collections::BTreeMap;

use crate::signals::{self, SIGNALS};
use crate::{Action, CustomTerm, FailMode, Policy, SignalToggles, SignalsOff, Threshold};

/// Raw policy document. Unknown fields are rejected so a typo in
/// a policy never silently weakens it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDoc {
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_mode: Option<FailMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_action: Option<Action>,
    #[serde(default)]
    pub thresholds: Vec<ThresholdDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<SignalTogglesDoc>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub category_overrides: BTreeMap<String, Action>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub critical_signals: BTreeMap<String, Action>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_terms: Vec<CustomTermDoc>,
    /// Signals that are found and left alone, by their exact names, whatever a prefix in `category_overrides` or
    /// `critical_signals` says of their family. Everything else that the prefix covers stays on, also what a later
    /// engine learns. A name that this engine doesn't know changes nothing ([`PolicyDoc::check_signals_off`] refuses it
    /// where a document is saved).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals_off: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdDoc {
    pub min_score: f32,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalTogglesDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patterns: Option<Flag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural: Option<Flag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statistical: Option<Flag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classifier: Option<Flag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<Flag>,
    /// Personal names on their own; default off (an experimental
    /// opt-in, `names: on`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Flag>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomTermDoc {
    pub value: String,
    pub category: String,
}

/// Policies write toggles as `on`/`off`; those and booleans are accepted,
/// nothing else (packages/api-contract `Toggle`).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Flag {
    Bool(bool),
    Str(String),
}

impl Flag {
    fn into_bool(self) -> Result<bool, PolicyDocError> {
        match self {
            Flag::Bool(b) => Ok(b),
            // Exactly the contract's `Toggle`: `on`/`off` or a boolean.
            Flag::Str(s) => match s.as_str() {
                "on" => Ok(true),
                "off" => Ok(false),
                other => Err(PolicyDocError::InvalidSignalToggle(other.to_string())),
            },
        }
    }
}

#[derive(Debug)]
pub enum PolicyDocError {
    Json(serde_json::Error),
    InvalidSignalToggle(String),
    InvalidThreshold(f32),
    EmptyCustomTerm,
    TooManyCustomTerms(usize),
    CustomTermTooLong,
    /// Past [`MAX_NORMALIZED_TERM_BYTES`] once NFKC-normalised ([`term_expands_too_far`]).
    CustomTermExpandsTooFar,
    EmptyPolicyId,
    /// The entry of `signals_off` at this place names no signal that can be off.
    UnknownSignalOff(usize),
    /// The entry of `signals_off` at this place has an action of its own in the same document.
    SignalOffHasAction(usize),
}

/// Limits on a policy's dictionary: each term is a literal the gate scans
/// every prompt for, and the compiled automaton lives in every replica.
pub const MAX_CUSTOM_TERMS: usize = 1000;
pub const MAX_CUSTOM_TERM_BYTES: usize = 256;

/// The most bytes a custom term may take once NFKC-normalised, in every port: the hosted gate,
/// quis, the TypeScript and Python packages (`conformance/aam/config_file.json`
/// `term_length_cases`). 4 × [`MAX_CUSTOM_TERM_BYTES`]. The engine compiles a term's normalised
/// form, and a few compatibility characters expand far (U+FDFA: 3 bytes, 33 normalised; the CJK
/// squares: 3, up to 18), so without it a short term compiles as kilobytes of pattern. Ordinary
/// text in any script stays well under (most compatibility forms at most triple).
pub const MAX_NORMALIZED_TERM_BYTES: usize = 4 * MAX_CUSTOM_TERM_BYTES;

/// What every port says of a term past [`MAX_NORMALIZED_TERM_BYTES`], after the term's place
/// (`custom_terms[0].value …`); never the value.
pub const TERM_EXPANDS_PROBLEM: &str = "is over 1,024 bytes once NFKC-normalised (terms are matched in that form)";

/// A term's length in UTF-8 bytes once NFKC-normalised, as the engine compiles it.
pub fn normalized_term_bytes(value: &str) -> usize {
    use unicode_normalization::UnicodeNormalization;
    value.nfkc().map(char::len_utf8).sum()
}

/// Whether a term is past [`MAX_NORMALIZED_TERM_BYTES`] once NFKC-normalised.
pub fn term_expands_too_far(value: &str) -> bool {
    normalized_term_bytes(value) > MAX_NORMALIZED_TERM_BYTES
}

impl std::fmt::Display for PolicyDocError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyDocError::Json(e) => write!(f, "invalid policy document: {e}"),
            PolicyDocError::InvalidSignalToggle(v) => write!(f, "invalid signal toggle value: {v}"),
            PolicyDocError::InvalidThreshold(v) => write!(f, "threshold min_score {v} is outside 0.0..=1.0"),
            PolicyDocError::EmptyCustomTerm => write!(f, "custom term values must not be empty"),
            PolicyDocError::TooManyCustomTerms(n) => write!(f, "{n} custom terms; at most {MAX_CUSTOM_TERMS}"),
            PolicyDocError::CustomTermTooLong => write!(f, "custom terms are at most {MAX_CUSTOM_TERM_BYTES} bytes"),
            PolicyDocError::CustomTermExpandsTooFar => write!(f, "a custom term {TERM_EXPANDS_PROBLEM}"),
            PolicyDocError::EmptyPolicyId => write!(f, "policy id must not be empty"),
            PolicyDocError::UnknownSignalOff(at) => write!(f, "signals_off[{at}] is not the exact name of a signal that can be off"),
            PolicyDocError::SignalOffHasAction(at) => {
                write!(f, "signals_off[{at}] also has an action of its own in category_overrides or critical_signals")
            }
        }
    }
}

impl std::error::Error for PolicyDocError {}

impl From<serde_json::Error> for PolicyDocError {
    fn from(e: serde_json::Error) -> Self {
        PolicyDocError::Json(e)
    }
}

impl PolicyDoc {
    pub fn from_json(json: &str) -> Result<PolicyDoc, PolicyDocError> {
        Ok(serde_json::from_str(json)?)
    }

    pub fn from_value(value: serde_json::Value) -> Result<PolicyDoc, PolicyDocError> {
        Ok(serde_json::from_value(value)?)
    }

    /// What a document's `signals_off` may not say where it is saved: a name that isn't one of the engine's, so that a
    /// typing error is told, and a name that the document gives an action too.
    pub fn check_signals_off(&self) -> Result<(), PolicyDocError> {
        for (at, name) in self.signals_off.iter().enumerate() {
            if !signals::can_be_off(name) {
                return Err(PolicyDocError::UnknownSignalOff(at));
            }
            if self.has_action(name) {
                return Err(PolicyDocError::SignalOffHasAction(at));
            }
        }
        Ok(())
    }

    /// Whether the document gives this very signal an action that does something.
    fn has_action(&self, name: &str) -> bool {
        [&self.critical_signals, &self.category_overrides].iter().any(|rules| rules.get(name).is_some_and(|action| *action != Action::Allow))
    }

    /// Validate and build the runtime policy at `version`.
    pub fn into_policy(self, version: impl Into<String>) -> Result<Policy, PolicyDocError> {
        self.into_policy_knowing(version, SIGNALS)
    }

    /// [`PolicyDoc::into_policy`] for an engine that knows these signals.
    fn into_policy_knowing(self, version: impl Into<String>, known: &[&str]) -> Result<Policy, PolicyDocError> {
        if self.policy.trim().is_empty() {
            return Err(PolicyDocError::EmptyPolicyId);
        }
        // What is stored was checked when it was saved, by the engine of that day: a name that this one doesn't know changes
        // nothing, and one with an action of its own keeps it.
        let named = |name: &&str| self.signals_off.iter().any(|off| off == name) && signals::can_be_off(name) && !self.has_action(name);
        let off: Vec<&str> = known.iter().copied().filter(named).collect();
        let defaults = SignalToggles::default();
        let toggles = self.signals.unwrap_or_default();
        let flag = |f: Option<Flag>, default: bool| f.map(Flag::into_bool).transpose().map(|v| v.unwrap_or(default));
        let signal_toggles = SignalToggles {
            patterns: flag(toggles.patterns, defaults.patterns)?,
            structural: flag(toggles.structural, defaults.structural)?,
            statistical: flag(toggles.statistical, defaults.statistical)?,
            classifier: flag(toggles.classifier, defaults.classifier)?,
            sensitive: flag(toggles.sensitive, defaults.sensitive)?,
            names: flag(toggles.names, defaults.names)?,
        };

        let mut thresholds = Vec::with_capacity(self.thresholds.len());
        for t in self.thresholds {
            if !(0.0..=1.0).contains(&t.min_score) {
                return Err(PolicyDocError::InvalidThreshold(t.min_score));
            }
            thresholds.push(Threshold {
                min_score: t.min_score,
                action: t.action,
            });
        }
        // `decide` takes the first matching threshold: sort descending.
        thresholds.sort_by(|a, b| b.min_score.total_cmp(&a.min_score));

        if self.custom_terms.len() > MAX_CUSTOM_TERMS {
            return Err(PolicyDocError::TooManyCustomTerms(self.custom_terms.len()));
        }
        let mut custom_terms = Vec::with_capacity(self.custom_terms.len());
        for term in self.custom_terms {
            if term.value.is_empty() {
                return Err(PolicyDocError::EmptyCustomTerm);
            }
            if term.value.len() > MAX_CUSTOM_TERM_BYTES || term.category.len() > MAX_CUSTOM_TERM_BYTES {
                return Err(PolicyDocError::CustomTermTooLong);
            }
            if term_expands_too_far(&term.value) {
                return Err(PolicyDocError::CustomTermExpandsTooFar);
            }
            custom_terms.push(CustomTerm {
                value: term.value,
                category: term.category,
            });
        }

        let signals_off = SignalsOff::new(&off);
        // The rules for personal data that is off know more than an override can say (`Policy::signals_off`): a password in the
        // shape of an email address stays on. Nothing else ever goes there.
        let others: Vec<&str> = off.iter().copied().filter(|name| !signals_off.contains(name)).collect();
        // Personal data alone needs no list: it is asked for before any rule.
        let taken_out = if others.is_empty() { &[][..] } else { &off };
        let mut category_overrides = signals::all_but(self.category_overrides, taken_out, known);
        category_overrides.extend(others.iter().map(|name| (name.to_string(), Action::Allow)));

        Ok(Policy {
            id: self.policy,
            version: version.into(),
            thresholds,
            default_action: self.default_action.unwrap_or(Action::Allow),
            fail_mode: self.fail_mode.unwrap_or_default(),
            signal_toggles,
            // BTreeMap iteration is sorted — deterministic override order.
            category_overrides: category_overrides.into_iter().collect(),
            critical_signals: signals::all_but(self.critical_signals, taken_out, known).into_iter().collect(),
            custom_terms,
            // Never from a document: see `Policy::atomic_placeholders`.
            atomic_placeholders: false,
            page: false,
            whole_sentences: true,
            typed: false,
            signals_off,
        })
    }

    /// The document for a runtime policy (round-trips through `into_policy`). A family with a kind taken out is in it as
    /// the list it became, so this is no document to store.
    pub fn from_policy(policy: &Policy) -> PolicyDoc {
        let t = policy.signal_toggles;
        PolicyDoc {
            policy: policy.id.clone(),
            fail_mode: Some(policy.fail_mode),
            default_action: Some(policy.default_action),
            thresholds: policy
                .thresholds
                .iter()
                .map(|t| ThresholdDoc {
                    min_score: t.min_score,
                    action: t.action,
                })
                .collect(),
            signals: Some(SignalTogglesDoc {
                patterns: Some(Flag::Bool(t.patterns)),
                structural: Some(Flag::Bool(t.structural)),
                statistical: Some(Flag::Bool(t.statistical)),
                classifier: Some(Flag::Bool(t.classifier)),
                sensitive: Some(Flag::Bool(t.sensitive)),
                names: Some(Flag::Bool(t.names)),
            }),
            category_overrides: policy.category_overrides.iter().cloned().collect(),
            critical_signals: policy.critical_signals.iter().cloned().collect(),
            custom_terms: policy
                .custom_terms
                .iter()
                .map(|t| CustomTermDoc {
                    value: t.value.clone(),
                    category: t.category.clone(),
                })
                .collect(),
            signals_off: policy.signals_off.names().iter().map(|name| name.to_string()).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A full policy document, as JSON.
    const SPEC_EXAMPLE: &str = r#"{
      "policy": "strict-inbound",
      "fail_mode": "closed",
      "default_action": "obfuscate",
      "thresholds": [
        { "min_score": 0.6, "action": "redact" },
        { "min_score": 0.9, "action": "reject" }
      ],
      "signals": { "patterns": "on", "structural": "on", "statistical": true,
                   "sensitive": "on", "classifier": "off" },
      "category_overrides": { "structural.encoded_payload": "reject", "sensitive": "obfuscate" },
      "custom_terms": [{ "value": "Project Falcon", "category": "CODENAME" }]
    }"#;

    #[test]
    fn parses_the_spec_example() {
        let policy = PolicyDoc::from_json(SPEC_EXAMPLE).unwrap().into_policy("v3").unwrap();
        assert_eq!(policy.id, "strict-inbound");
        assert_eq!(policy.version, "v3");
        assert_eq!(policy.fail_mode, FailMode::Closed);
        assert_eq!(policy.default_action, Action::Obfuscate);
        assert_eq!(policy.thresholds[0].min_score, 0.9);
        assert_eq!(policy.thresholds[1].action, Action::Redact);
        assert!(policy.signal_toggles.sensitive);
        assert!(!policy.signal_toggles.classifier);
        assert_eq!(
            policy.category_overrides,
            vec![
                ("sensitive".to_string(), Action::Obfuscate),
                ("structural.encoded_payload".to_string(), Action::Reject)
            ]
        );
        assert_eq!(policy.custom_terms[0].category, "CODENAME");
    }

    #[test]
    fn round_trips_runtime_policies() {
        for id in ["default", "aam.user", "aam.document"] {
            let policy = crate::builtin_policy(id).unwrap();
            let doc = PolicyDoc::from_policy(&policy);
            let json = serde_json::to_string(&doc).unwrap();
            let back = PolicyDoc::from_json(&json).unwrap().into_policy(policy.version.clone()).unwrap();
            assert_eq!(PolicyDoc::from_policy(&back), doc);
        }
    }

    #[test]
    fn toggles_accept_exactly_what_the_contract_says() {
        for ok in [r#"true"#, r#"false"#, r#""on""#, r#""off""#] {
            let doc = PolicyDoc::from_json(&format!(r#"{{"policy":"p","signals":{{"patterns":{ok}}}}}"#)).unwrap();
            assert!(doc.into_policy("1").is_ok(), "{ok}");
        }
        for bad in [r#""yes""#, r#""true""#, r#""ON""#, r#""no""#, r#"1"#] {
            let parsed = PolicyDoc::from_json(&format!(r#"{{"policy":"p","signals":{{"patterns":{bad}}}}}"#));
            assert!(parsed.map_or(true, |d| d.into_policy("1").is_err()), "{bad} accepted");
        }
    }

    #[test]
    fn rejects_invalid_documents() {
        assert!(matches!(PolicyDoc::from_json(r#"{"fail_mode":"closed"}"#), Err(PolicyDocError::Json(_))));
        assert!(matches!(PolicyDoc::from_json(r#"{"policy":"p","default_action":"yeet"}"#), Err(PolicyDocError::Json(_))));
        assert!(matches!(PolicyDoc::from_json(r#"{"policy":"p","tresholds":[]}"#), Err(PolicyDocError::Json(_))));
        let doc = PolicyDoc::from_json(r#"{"policy":"p","signals":{"patterns":"maybe"}}"#).unwrap();
        assert!(matches!(doc.into_policy("1"), Err(PolicyDocError::InvalidSignalToggle(_))));
        let doc = PolicyDoc::from_json(r#"{"policy":"p","thresholds":[{"min_score":2,"action":"reject"}]}"#).unwrap();
        assert!(matches!(doc.into_policy("1"), Err(PolicyDocError::InvalidThreshold(_))));
        let doc = PolicyDoc::from_json(r#"{"policy":"p","custom_terms":[{"value":"","category":"ORG"}]}"#).unwrap();
        assert!(matches!(doc.into_policy("1"), Err(PolicyDocError::EmptyCustomTerm)));
        let many: Vec<_> = (0..=MAX_CUSTOM_TERMS).map(|i| serde_json::json!({ "value": format!("t{i}"), "category": "ORG" })).collect();
        let doc = PolicyDoc::from_value(serde_json::json!({ "policy": "p", "custom_terms": many })).unwrap();
        assert!(matches!(doc.into_policy("1"), Err(PolicyDocError::TooManyCustomTerms(_))));
        let long = PolicyDoc::from_value(serde_json::json!({ "policy": "p", "custom_terms": [{ "value": "x".repeat(257), "category": "ORG" }] })).unwrap();
        assert!(matches!(long.into_policy("1"), Err(PolicyDocError::CustomTermTooLong)));
        // Under the stored limit, but past the normalised one (U+FDFA: 3 bytes, 33 in NFKC).
        let grows = PolicyDoc::from_value(serde_json::json!({ "policy": "p", "custom_terms": [{ "value": format!("NN{}", "\u{fdfa}".repeat(31)), "category": "ORG" }] })).unwrap();
        let error = grows.into_policy("1").unwrap_err();
        assert!(matches!(error, PolicyDocError::CustomTermExpandsTooFar), "{error}");
        assert_eq!(error.to_string(), format!("a custom term {TERM_EXPANDS_PROBLEM}"));
    }

    /// An engine that knows a signal more: with the same stored document it is on. On the list of signals it has to be: a
    /// signal that the list leaves out is what an old set let through.
    #[test]
    fn a_signal_that_a_later_engine_learns_is_on() {
        const NEW: &str = "sensitive.secret.zz_invented_key";
        let doc = PolicyDoc::from_json(r#"{"policy":"p","category_overrides":{"sensitive":"obfuscate"},"signals_off":["sensitive.secret.password"]}"#).unwrap();
        let probe = |name: &str| crate::Signal { category: crate::SignalCategory::Sensitive, name: name.into(), span: None, score: 0.0 };
        let later: Vec<&str> = SIGNALS.iter().copied().chain([NEW]).collect();
        let policy = doc.clone().into_policy_knowing("1", &later).unwrap();
        assert_eq!(policy.action_for(0.0, &probe(NEW)), Action::Obfuscate);
        assert_eq!(policy.action_for(0.0, &probe("sensitive.secret.password")), Action::Allow);
        let not_on_the_list = doc.into_policy("1").unwrap();
        assert_eq!(not_on_the_list.action_for(0.0, &probe(NEW)), Action::Allow);
        // Where no kind of a secret is off, the prefix stays a prefix, and needs no list.
        let doc = PolicyDoc::from_json(r#"{"policy":"p","category_overrides":{"sensitive":"obfuscate"},"signals_off":["sensitive.email"]}"#).unwrap();
        let policy = doc.into_policy("1").unwrap();
        assert_eq!(policy.category_overrides, [("sensitive".to_string(), Action::Obfuscate)]);
        assert_eq!(policy.action_for(0.0, &probe(NEW)), Action::Obfuscate);
    }

    /// The cap every port keeps on a term (`conformance/aam/config_file.json` `term_length_cases`):
    /// at most 1,024 bytes once NFKC-normalised, the form the engine matches; the bytes as written
    /// are not the measure.
    #[test]
    fn a_term_is_measured_in_its_normalised_form() {
        assert_eq!(MAX_NORMALIZED_TERM_BYTES, 1024);
        let at = format!("N{}", "\u{fdfa}".repeat(31));
        assert_eq!((at.len(), normalized_term_bytes(&at)), (94, 1024));
        assert!(!term_expands_too_far(&at));
        assert!(term_expands_too_far(&format!("N{at}")));
        // ㌖ (U+3316): 3 bytes, キロメートル in NFKC, 18.
        assert_eq!(normalized_term_bytes(&"\u{3316}".repeat(57)), 1026);
        assert!(term_expands_too_far(&"\u{3316}".repeat(57)));
        // Plain text is its own length: 1,024 bytes pass, 1,025 do not.
        let plain = format!("{}Fa", "Falcon ".repeat(146));
        assert_eq!(normalized_term_bytes(&plain), 1024);
        assert!(!term_expands_too_far(&plain) && term_expands_too_far(&format!("{plain}l")));
        for ordinary in ["Project Falcon", "Société Générale", "東京支店", "서울특별시", "Ｆｕｌｌｗｉｄｔｈ Ｃｏｒｐ", &"ﬁ".repeat(85)] {
            assert!(!term_expands_too_far(ordinary), "{ordinary}");
        }
        assert_eq!(TERM_EXPANDS_PROBLEM, "is over 1,024 bytes once NFKC-normalised (terms are matched in that form)");
    }
}
