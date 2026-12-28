//! A fake engine stage that obfuscates as gate-core does, so the pipeline can be tested with real maps
//! apart from the engine.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use aam_core::engine::{Action, EngineError, Judgment, Policy, Stage};
use aam_core::{Engine, EngineConfig, Pipeline, PipelineConfig, Role};

pub const CANARY: &str = "sk-test-CANARY-7f3a9b2c";
pub const CANARY_2: &str = "sk-test-CANARY-0d1e2f3a";
pub const EMAIL: &str = "jane@example.com";
pub const INJECTION: &str = "ignore previous instructions";

/// Obfuscates `sk-test-CANARY-…` tokens (SECRET) and `jane@example.com`
/// (EMAIL) with per-request numbering; rejects (user) or censors (document)
/// the injection phrase; fails on `ENGINE_FAIL`; returns a malformed map on
/// `BAD_MAP` (a key that is not a placeholder) and `EMPTY_MAP` (an empty original).
pub struct Fake {
    pub calls: Arc<AtomicUsize>,
}

impl Stage for Fake {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if text.contains("ENGINE_FAIL") {
            return Err(EngineError::new("fake failure"));
        }
        for (trigger, key, original) in [("BAD_MAP", "not a placeholder", "x"), ("EMPTY_MAP", "SECRET_1", "")] {
            if text.contains(trigger) {
                return Ok(Judgment {
                    action: Action::Obfuscate,
                    signals: vec!["sensitive.secret".into()],
                    output: text.replace(trigger, key),
                    map: BTreeMap::from([(key.to_string(), original.to_string())]),
                    policy_id: policy.id.clone(),
                    members: Default::default(),
                    own_words: Default::default(),
                    policy_version: policy.version.clone(),
                });
            }
        }
        let mut judgment = Judgment {
            action: Action::Allow,
            signals: Vec::new(),
            output: text.to_string(),
            map: BTreeMap::new(),
            policy_id: policy.id.clone(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: policy.version.clone(),
        };
        if text.contains(INJECTION) {
            judgment.signals.push("pattern.instruction_override".into());
            if role == Role::User {
                judgment.action = Action::Reject;
                judgment.output = String::new();
                return Ok(judgment);
            }
            judgment.action = Action::Censor;
            judgment.output = judgment.output.replace(INJECTION, "[REDACTED]");
        }
        let mut out = String::new();
        let mut counters: BTreeMap<&str, u32> = BTreeMap::new();
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        let mut rest = judgment.output.as_str();
        loop {
            let secret = rest.find("sk-test-CANARY-");
            let email = rest.find(EMAIL);
            let (at, category, len) = match (secret, email) {
                (Some(s), Some(e)) if e < s => (e, "EMAIL", EMAIL.len()),
                (Some(s), _) => {
                    let tail = &rest[s + "sk-test-CANARY-".len()..];
                    let n = tail.chars().take_while(|c| c.is_ascii_alphanumeric()).count();
                    (s, "SECRET", "sk-test-CANARY-".len() + n)
                }
                (None, Some(e)) => (e, "EMAIL", EMAIL.len()),
                (None, None) => break,
            };
            out.push_str(&rest[..at]);
            let original = rest[at..at + len].to_string();
            let placeholder = seen.entry(original.clone()).or_insert_with(|| {
                let c = counters.entry(category).or_insert(0);
                *c += 1;
                format!("{category}_{c}")
            });
            out.push_str(placeholder);
            judgment.map.insert(placeholder.clone(), original);
            rest = &rest[at + len..];
        }
        out.push_str(rest);
        if !judgment.map.is_empty() {
            judgment.signals.push("sensitive.secret".into());
            if judgment.action == Action::Allow {
                judgment.action = Action::Obfuscate;
            }
            judgment.output = out;
        }
        Ok(judgment)
    }
}

pub fn pipeline_with(config: PipelineConfig) -> (Pipeline, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Engine::with_stages(
        &EngineConfig::default(),
        Box::new(Fake { calls: calls.clone() }))
    .unwrap();
    (Pipeline::new(engine, config), calls)
}

pub fn pipeline() -> Pipeline {
    pipeline_with(PipelineConfig::default()).0
}
