//! An AM-published rule pack (the pack file and its detached signature) round-trips in this
//! crate's build: the circuit's VM, electricity, turns serde_json's `arbitrary_precision` on for
//! every crate here, under which gate-core's canonical check once read every pack file as not
//! canonical. The pack a step-by-step circuit names in quis, and in the hosted gate once it links
//! am-circuit.

use base64::Engine as _;
use ed25519_dalek::Signer;
use gate_core::{Channel, RulePack, RulePackError, SignatureDoc, TrustedKeys};

#[test]
fn a_signed_pack_file_round_trips_under_arbitrary_precision() {
    assert!(serde_json::from_str::<serde_json::Value>("1e400").is_ok(), "this build has arbitrary_precision");
    let mut doc = gate_core::bench_pack(40);
    doc.id = "openai-jailbreaks".into();
    doc.channel = Channel::Candidate;
    let bytes = doc.to_pack_file();
    // The canonical form gate-core wrote reads back, floats (each rule's score) included.
    let parsed = RulePack::parse(&bytes).unwrap();
    assert_eq!(parsed.rules.len(), 40);
    assert_eq!(parsed.to_pack_file(), bytes);
    let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let public = key.verifying_key().to_bytes();
    let sig = SignatureDoc {
        alg: "ed25519".into(),
        key_id: gate_core::key_id(Channel::Candidate, &public),
        pack_sha256: gate_core::pack_sha256(&bytes),
        sig: base64::engine::general_purpose::STANDARD.encode(key.sign(&gate_core::signing_message(&bytes)).to_bytes()),
    }
    .to_file();
    let mut trusted = TrustedKeys::new();
    trusted.add(Channel::Candidate, &public).unwrap();
    let pack = RulePack::load(&bytes, &sig, &trusted).unwrap();
    assert_eq!((pack.id(), pack.sha256()), ("openai-jailbreaks", Some(gate_core::pack_sha256(&bytes).as_str())));
    // A float written longer than its shortest form is still not canonical.
    let text = String::from_utf8(bytes).unwrap();
    let longer = text.replacen("\"score\":0.3", "\"score\":0.30", 1);
    assert_ne!(longer, text);
    assert_eq!(RulePack::parse(longer.as_bytes()).err(), Some(RulePackError::NotCanonical));
}
