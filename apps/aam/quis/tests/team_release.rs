//! A quis without debug assertions, as every release is, and with the feature `team-test-keys` that this package's tests turn
//! on: it trusts neither of the two keys of `conformance/aam/team.json`, whose seeds anyone can read. That holds whatever
//! `RELEASE_KEYS` has in it (`src/team/keys.rs`), none or real ones. Nothing here runs in a debug build. To run it:
//! `cargo test --release -p quis --test team_release`.

#![cfg(all(unix, not(debug_assertions)))]

mod pty;
mod team_gate;

use serde_json::json;
use team_gate::*;

#[test]
fn a_release_trusts_no_key_that_anyone_knows() {
    for n in [0, 1] {
        let h = Home::new();
        let document = signed_by(n, &h.gate.state().team.document());
        h.gate.instead_at("/join", Instead::Says(201, "content-type: application/json\r\n", json!({"computer_id": COMPUTER, "key": KEY, "guardrails": document}).to_string()));
        let ran = h.quis(&["team", "join", CODE, "--name", "x", "--yes", "--json"]);
        assert_eq!((ran.json()["code"].as_str(), ran.code), (Some("cant_join"), Some(11)), "key {n}: {}", ran.out);
        assert!(!h.folder().exists(), "key {n}: nothing of it is kept");
        // Without a key of its own it asks nobody. With one it asks, refuses what came, and the gate hears that it isn't in.
        let asked = h.gate.asked();
        if asked.is_empty() {
            // `quis team` says the same: no update brings a team that nobody can join.
            const NONE: &str = "This computer is in no team, and there is none to join yet.";
            assert_eq!((ran.json()["reason"].as_str(), h.quis(&["team"]).out.trim_end()), (Some(NONE), NONE));
        }
        assert!(asked.is_empty() || asked.last().unwrap() == "DELETE /v1/computers/me", "key {n}: {asked:?}");

        // A copy that such a key signed holds nothing, and lets nothing go.
        std::fs::create_dir_all(h.folder()).unwrap();
        let joined = json!({"v": 1, "computer_id": COMPUTER, "team": vectors()["team"], "name": NAME, "url": h.gate.url, "joined_on": days_ago(1), "off": [], "numbers": true});
        for (name, text) in [("joined.json", joined.to_string()), ("key", KEY.into()), ("guardrails.json", document.to_string())] {
            std::fs::write(h.file(name), text).unwrap();
        }
        let ran = h.quis(&["judge", "a harmless text"]);
        assert_eq!((ran.out.as_str(), ran.code), ("", Some(11)), "key {n}");
        assert!(ran.err.contains("Nothing is sent until you update quis"), "key {n}: {}", ran.err);
        assert!(h.quis(&["team", "engine", "--protocol", "aam-team/1"]).out.contains("\"prompts\":\"refused\""), "key {n}");
    }
}
