//! `conformance/aam/judgment_memory.json`: judgment memory's record format and key derivation,
//! the same in every language (one machine, one key: TypeScript and Python read what quis writes).

use aam_core::engine::{Action, Judgment};
use aam_core::memory::format::{self, Keys, Kind, Marker, Outcome, Span};
use aam_core::memory::{hosted_fingerprint, local_fingerprint, merged_judgment};
use serde_json::{json, Value};

fn vectors() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/judgment_memory.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

fn action(name: &str) -> Action {
    serde_json::from_value(json!(name)).unwrap()
}

fn action_name(a: Action) -> String {
    serde_json::to_value(a).unwrap().as_str().unwrap().to_string()
}

fn outcome(v: &Value) -> Outcome {
    Outcome {
        kind: if v["kind"] == "local" { Kind::Local } else { Kind::Hosted },
        action: action(v["action"].as_str().unwrap()),
        signals: v["signals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect(),
        spans: v["spans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| Span {
                start: s[0].as_u64().unwrap() as u32,
                end: s[1].as_u64().unwrap() as u32,
                marker: if s[2] == 0 { Marker::Removed } else { Marker::Censored },
            })
            .collect(),
    }
}

fn outcome_json(o: &Outcome) -> Value {
    json!({
        "kind": if o.kind == Kind::Local { "local" } else { "hosted" },
        "action": action_name(o.action),
        "signals": o.signals,
        "spans": o.spans.iter().map(|s| json!([s.start, s.end, s.marker as u8])).collect::<Vec<_>>(),
    })
}

#[test]
fn the_record_format_and_key_derivation_follow_the_shared_vectors() {
    let v = vectors();
    let key: [u8; 32] = arr(v["key"].as_str().unwrap());
    let keys = Keys::new(&key);
    assert_eq!(format::hex(&format::seal_key(&key)), v["seal_key"]);
    // The merge rules this build merges by are the vectors': a merge change moves both, and the hosted key.
    assert_eq!(aam_core::hosted::MERGE_RULES, v["merge_rules"], "update hosted::MERGE_RULES with the merge's vectors");
    for c in v["conversation_cases"].as_array().unwrap() {
        assert_eq!(keys.conversation_name(c["integration"].as_str().unwrap(), c["conversation"].as_str().unwrap()), c["expected"]);
    }
    for c in v["fingerprint_cases"].as_array().unwrap() {
        let fields: Vec<Vec<u8>> = c["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| match f.as_str() {
                Some(s) => s.as_bytes().to_vec(),
                None => unhex(f["hex"].as_str().unwrap()),
            })
            .collect();
        let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        assert_eq!(format::hex(&keys.fingerprint(&refs)), c["expected"], "{}", c["name"]);
    }
    for c in v["local_cases"].as_array().unwrap() {
        let vector: [u8; 32] = arr(c["vector"].as_str().unwrap());
        let fp = local_fingerprint(&keys, &vector, c["policy_id"].as_str().unwrap(), c["policy_version"].as_str().unwrap(), c["text"].as_str().unwrap());
        assert_eq!(format::hex(&fp), c["expected"], "{}", c["name"]);
    }
    for c in v["hosted_cases"].as_array().unwrap() {
        let placeholders: Vec<&str> = c["placeholders"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
        let fp = hosted_fingerprint(
            &keys,
            c["judging_version"].as_str().unwrap(),
            c["merge_rules"].as_str().unwrap(),
            c["client_build"].as_str().unwrap(),
            c["policy_id"].as_str().unwrap(),
            c["target_model"].as_str(),
            &placeholders,
            c["cleaned"].as_str().unwrap(),
        );
        assert_eq!(format::hex(&fp), c["expected"], "{}", c["name"]);
    }
    for c in v["value_cases"].as_array().unwrap() {
        let got = outcome(&c["outcome"]).encode().map_or("error".to_string(), |b| format::hex(&b));
        assert_eq!(got, c["expected"], "{}", c["name"]);
        if c["expected"] != "error" {
            assert_eq!(Outcome::decode(&unhex(c["expected"].as_str().unwrap())).map(|o| outcome_json(&o)), Some(c["outcome"].clone()));
        }
    }
    for c in v["decode_cases"].as_array().unwrap() {
        let got = Outcome::decode(&unhex(c["value"].as_str().unwrap())).map_or(json!("error"), |o| outcome_json(&o));
        assert_eq!(got, c["expected"], "{}", c["name"]);
    }
    for c in v["record_cases"].as_array().unwrap() {
        let fp: [u8; 32] = arr(c["fingerprint"].as_str().unwrap());
        let nonce: [u8; 12] = arr(c["nonce"].as_str().unwrap());
        let record = keys.record(&fp, nonce, &unhex(c["value"].as_str().unwrap())).unwrap();
        assert_eq!(format::hex(&record), c["expected"], "{}", c["name"]);
    }
    for c in v["open_cases"].as_array().unwrap() {
        let bytes = unhex(c["record"].as_str().unwrap());
        let (records, torn) = format::split_records(&bytes);
        assert_eq!((records.len(), torn), (1, false));
        let fp: [u8; 32] = arr(c["fingerprint"].as_str().unwrap());
        let got = keys.open(&fp, records[0].nonce, records[0].sealed).map_or("error".to_string(), |b| format::hex(&b));
        assert_eq!(got, c["expected"], "{}", c["name"]);
    }
    for c in v["file_cases"].as_array().unwrap() {
        let file: Vec<u8> = c["file"].as_array().unwrap().iter().flat_map(|part| unhex(part.as_str().unwrap())).collect();
        let (records, torn) = format::split_records(&file);
        assert_eq!(json!({"records": records.len(), "torn": torn}), c["expected"], "{}", c["name"]);
    }
    for c in v["spans_cases"].as_array().unwrap() {
        let o = outcome(&json!({"kind": "local", "action": "censor", "signals": [], "spans": c["spans"]}));
        let got = format::apply_spans(c["text"].as_str().unwrap(), &o.spans).map_or(json!("error"), |s| json!(s));
        assert_eq!(got, c["expected"], "{}", c["name"]);
    }
    for c in v["merge_cases"].as_array().unwrap() {
        let l = &c["local"];
        let local = Judgment {
            action: action(l["action"].as_str().unwrap()),
            signals: l["signals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect(),
            output: l["output"].as_str().unwrap().to_string(),
            map: l["placeholders"].as_array().into_iter().flatten().map(|p| (p.as_str().unwrap().to_string(), "an original".to_string())).collect(),
            members: Default::default(),
            own_words: Default::default(),
            policy_id: "aam.user".into(),
            policy_version: "1".into(),
        };
        let got = merged_judgment(&local, &outcome(&c["hosted"]))
            .map_or(json!("error"), |m| json!({"action": action_name(m.action), "signals": m.signals, "output": m.output}));
        assert_eq!(got, c["expected"], "{}", c["name"]);
    }
}
