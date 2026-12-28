//! How quis reads a judgment off the wire: a `ProcessResult` (`/v1/process`, a stream's
//! `verdict`) into a [`HostedVerdict`], and the stream's event names. What quis remembers of a
//! hosted judgment (judgment memory) is what this reads, so this file is an input of aam-core's
//! build id (`aam_core::BUILD_ID`, quis's client build): a fix here judges again. The transport,
//! retries and classification of refusals stay in `hosted.rs`, which is not, since a refusal is
//! never remembered.

use std::collections::BTreeMap;

use aam_core::engine::Action;
use aam_core::hosted::{HostedError, HostedSignal, HostedVerdict, RulePackRef};
use serde::Deserialize;

/// A stream item's judgment.
pub const VERDICT: &str = "verdict";
/// A stream item that was not judged (`{"message", "code"}`).
pub const ERROR: &str = "error";
/// The stream's end.
pub const DONE: &str = "done";

#[derive(Deserialize)]
struct WireResult {
    action: Action,
    #[serde(default)]
    signals: Vec<WireSignal>,
    /// Required, and null only on reject: an answer without it is not a verdict.
    #[serde(deserialize_with = "present_or_null")]
    output_prompt: Option<String>,
    #[serde(default)]
    obfuscation_map: Option<BTreeMap<String, String>>,
    policy_id: String,
    policy_version: String,
    #[serde(default)]
    terms_version: u64,
    #[serde(default)]
    rule_pack: Option<WirePack>,
    /// Read leniently ([`aam_core::hosted::judging_version_of`]): any JSON value.
    #[serde(default)]
    judging_version: Option<serde_json::Value>,
}

fn present_or_null<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

#[derive(Deserialize)]
struct WireSignal {
    name: String,
    #[serde(default)]
    span: Option<(usize, usize)>,
}

#[derive(Deserialize)]
struct WirePack {
    id: String,
    version: String,
}

/// A `ProcessResult` (`/v1/process`), leniently: unknown fields are ignored, but
/// `action`, `output_prompt` (possibly null), the policy and each signal's
/// name are required.
pub fn parse_result(text: &str) -> Result<HostedVerdict, HostedError> {
    let wire: WireResult = serde_json::from_str(text).map_err(|_| HostedError::Invalid)?;
    Ok(HostedVerdict {
        action: wire.action,
        signals: wire
            .signals
            .into_iter()
            .map(|s| HostedSignal { name: s.name, span: s.span })
            .collect(),
        output_prompt: wire.output_prompt,
        map: wire.obfuscation_map.unwrap_or_default(),
        policy_id: wire.policy_id,
        policy_version: wire.policy_version,
        terms_version: wire.terms_version,
        rule_pack: wire.rule_pack.map(|p| RulePackRef { id: p.id, version: p.version }),
        judging_version: aam_core::hosted::judging_version_of(wire.judging_version.as_ref()),
    })
}
