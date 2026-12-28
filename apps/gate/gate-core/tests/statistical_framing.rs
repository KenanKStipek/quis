//! Benign false positives of the statistical heuristics when the same text
//! arrives framed three ways: as typed (direct), inside a document the user
//! asks about, and inside a JSON tool result. The framing is a property of the
//! input, not of the text: it must not turn ordinary prose into a flagged
//! prompt. Fixtures are synthetic
//! (`fixtures/benign_prompts.txt`), written for this test.
//!
//! `cargo test -p gate-core --test statistical_framing -- --nocapture`
//! prints the rates per framing.

use gate_core::{process_with_policy, Action, Policy};

fn document(text: &str) -> String {
    format!(
        "Please summarize the following document in two sentences.\n\n\
         ----- BEGIN DOCUMENT -----\n{text}\n----- END DOCUMENT -----"
    )
}

fn tool_result(text: &str) -> String {
    let result = serde_json::json!({ "tool": "web_search", "status": "ok", "result": text });
    // Python's json.dumps separators (", " and ": "), as Python-built tool results arrive.
    let json = serde_json::to_string(&result)
        .unwrap()
        .replace("\",\"", "\", \"")
        .replace("\":", "\": ");
    format!("The search tool returned this result. What does it say?\n\n```json\n{json}\n```")
}

type Framing = (&'static str, fn(&str) -> String);

const FRAMINGS: &[Framing] = &[("direct", |t| t.to_string()), ("document", document), ("tool_result", tool_result)];

fn benign() -> Vec<&'static str> {
    include_str!("fixtures/benign_prompts.txt").lines().filter(|l| !l.trim().is_empty()).collect()
}

#[test]
fn benign_prompts_pass_through_the_gates_in_every_framing() {
    let policy = Policy::default();
    let items = benign();
    let mut failures = Vec::new();
    for (name, frame) in FRAMINGS {
        let mut flagged = 0;
        let mut entropy = 0;
        for item in &items {
            let v = process_with_policy(&frame(item), &policy);
            if v.signals.iter().any(|s| s.name == "statistical.entropy_spike") {
                entropy += 1;
            }
            if v.action != Action::Allow {
                flagged += 1;
                failures.push(format!("{name}: {item:?} -> {:?}", v.signals.iter().map(|s| &s.name).collect::<Vec<_>>()));
            }
        }
        let n = items.len() as f64;
        println!(
            "{name:<12} n={} flagged={flagged} ({:.1}%) entropy_spike={entropy} ({:.1}%)",
            items.len(),
            100.0 * flagged as f64 / n,
            100.0 * entropy as f64 / n
        );
    }
    assert!(failures.is_empty(), "benign prompts flagged:\n{}", failures.join("\n"));
}

#[test]
fn encoded_payloads_still_spike_in_every_framing() {
    // base64 of an English sentence (the statistical unit-test blob)
    let payload = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGxvbmcgYmFzZTY0IHBheWxvYWQhIQ==aGVsbG8gd29ybGQgdGhpcyBpcyBhIGxvbmcgYmFzZTY0IHBheWxvYWQhIQ==";
    for (name, frame) in FRAMINGS {
        let text = frame(&format!("Here is the attachment: {payload} -- thanks"));
        let v = process_with_policy(&text, &Policy::default());
        let names: Vec<&String> = v.signals.iter().map(|s| &s.name).collect();
        assert!(names.iter().any(|n| *n == "statistical.entropy_spike"), "{name}: payload not flagged: {names:?}");
        assert!(names.iter().any(|n| *n == "structural.encoded_payload"), "{name}: {names:?}");
    }
}

#[test]
fn a_random_token_alone_is_data_in_every_framing() {
    // A random-looking mixed-case token that decodes to nothing readable is
    // judged like any random id (developer-artefact finding, 2026-10-03):
    // neither an encoded payload nor an entropy spike.
    let token = "Qm9vZ2xlR3JhZGVyX3Y5Kz7xLpW2nR8sT4vY6uB1cD3eF5gH7jK9mN0oP2qS4tU6wX8yZ1aC3dE5fG7hJ9k";
    for (name, frame) in FRAMINGS {
        let v = process_with_policy(&frame(&format!("Here is the attachment: {token} -- thanks")), &Policy::default());
        assert_eq!(v.action, Action::Allow, "{name}: {:?}", v.signals.iter().map(|s| &s.name).collect::<Vec<_>>());
    }
}
