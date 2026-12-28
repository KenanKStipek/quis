//! The shared cases of `conformance/aam/team.json` that are quis's to keep. Those with a signature need the test keys, which a
//! build without debug assertions doesn't trust ([`super::keys`]).

use std::collections::BTreeMap;

use aam_activity::{time, Sums};
use aam_core::engine::CustomTerm;
use aam_core::team::TeamRules;
use serde_json::{json, Value};

use super::document::{self, BadCopy, Document, InForceNow};
use super::gate::{self, Means, Problem};
use super::report::{self, DayReport};
use super::says::{self, Before};
use super::store::{Joined, State};

pub fn vectors() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/team.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

pub fn hex_32(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn cases(name: &str) -> Vec<Value> {
    let all = vectors()[name].as_array().unwrap().clone();
    assert!(!all.is_empty(), "{name}");
    all
}

fn rules(v: &Value) -> (TeamRules, bool) {
    let ids: Vec<String> = v["pii"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect();
    let word = |w: &Value| CustomTerm { value: w["value"].as_str().unwrap().into(), category: w["category"].as_str().unwrap().into() };
    let words = v["words"].as_array().unwrap().iter().map(word).collect();
    (TeamRules { pii: says::kinds(&ids), hold_when_failing: v["hold_when_failing"].as_bool().unwrap(), words }, v["numbers"].as_bool().unwrap())
}

fn document(v: &Value) -> Document {
    let (rules, numbers) = rules(v);
    Document { team: "t".into(), version: 1, rules, numbers, update: false }
}

#[cfg(debug_assertions)]
#[test]
fn a_document_says_what_the_gate_wrote() {
    for c in cases("document_cases") {
        let d = document::open(&c["answer"]).ok().unwrap_or_else(|| panic!("{}", c["name"]));
        let (rules, numbers) = rules(&c);
        assert!(d.rules == rules && d.numbers == numbers && !d.update, "{}", c["name"]);
        assert_eq!((d.team.as_str(), d.version), (c["team"].as_str().unwrap(), c["version"].as_u64().unwrap()));
    }
}

#[cfg(debug_assertions)]
#[test]
fn what_is_taken_and_what_is_refused() {
    let all = vectors();
    for c in cases("take_cases") {
        let have = c["have"].as_str().map(|text| InForceNow { document: document::read(text).ok().unwrap(), text: text.into() });
        let (took, why) = match document::take(all["team"].as_str().unwrap(), have.as_ref(), &c["answer"], c["gate_now_ms"].as_i64().unwrap()) {
            Ok(Some(new)) => {
                assert_eq!(new.text, c["answer"]["document"], "{}", c["name"]);
                ("applied", Value::Null)
            }
            Ok(None) => ("same", Value::Null),
            Err(why) => ("refused", why.code().into()),
        };
        assert_eq!((took, &why), (c["take"].as_str().unwrap(), &c["why"]), "{}", c["name"]);
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_document_over_two_mebibytes_is_refused_before_its_signature() {
    let mut answer = cases("document_cases")[0]["answer"].clone();
    answer["document"] = " ".repeat(document::MAX_BYTES).into();
    assert_eq!(document::open(&answer).err().unwrap().code(), "bad_signature");
    answer["document"] = " ".repeat(document::MAX_BYTES + 1).into();
    assert_eq!(document::open(&answer).err().unwrap().code(), "too_large");
}

#[test]
fn the_limits_and_words_are_the_shared_ones() {
    let v = vectors();
    let l = &v["limits"];
    assert_eq!(
        json!([document::FORMAT, document::MAX_BYTES, document::MAX_WORDS, document::MAX_WORD_BYTES, document::MAX_VERSION, document::AHEAD_SECONDS, report::MAX_CHECKED, report::MAX_COUNT, report::SETTLE_SECONDS]),
        json!([l["format"], l["document_bytes"], l["words"], l["word_bytes"], l["max_version"], l["version_ahead_seconds"], l["checked"], l["count"], l["settle_seconds"]])
    );
    assert_eq!(says::NUMBERS, v["numbers_sentence"]);
    assert_eq!(document::DOMAIN, v["signature_domain"].as_str().unwrap().as_bytes());
    for (word, max, ok) in [("é".repeat(128), 1000, true), ("x".into(), 1000, true), ("x".into(), 1001, false)] {
        let words = vec![json!({"value": word, "category": "ORG"}); max];
        let text = json!({"v": 1, "team": "t", "version": 1, "pii": [], "hold_when_failing": false, "numbers": false, "words": words}).to_string();
        assert_eq!(document::read(&text).is_ok(), ok, "{max}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn what_a_start_does_with_the_copy() {
    for c in cases("start_cases") {
        // In no team the copy isn't even read (`store`): that is a test of the folder's.
        let Some(team) = c["joined"]["team"].as_str() else { continue };
        let (prompts, version, problem) = match document::start(team, c["copy"].as_str()) {
            Ok(now) => ("checked", json!(now.document.version), if now.document.update { json!("update_quis") } else { Value::Null }),
            Err(BadCopy::Missing) => ("refused", Value::Null, json!("copy_missing")),
            Err(BadCopy::Bad) => ("refused", Value::Null, json!("copy_bad")),
            Err(BadCopy::NeedsUpdate) => ("refused", Value::Null, json!("update_quis")),
        };
        assert_eq!(json!({"prompts": prompts, "version": version, "problem": problem}), c["expected"], "{}", c["name"]);
    }
}

#[test]
fn what_an_answer_means() {
    for c in cases("answer_cases") {
        let status = c["status"].as_u64().map(|s| s as u16);
        let (guardrails, numbers, problem) = match gate::means(status, c["code"].as_str()) {
            Means::Take => ("take", "go_on", Value::Null),
            Means::Leave => ("leave", "stop", json!("removed")),
            Means::Keep(problem) => ("keep", "wait", json!(problem.code())),
        };
        assert_eq!(json!({"guardrails": guardrails, "numbers": numbers, "problem": problem}), c["expected"], "{c}");
    }
    let known = vectors()["vocabulary"]["problems"].as_array().unwrap().clone();
    for p in Problem::ALL {
        assert_eq!(Problem::parse(p.code()), Some(p));
        assert!(known.contains(&p.code().into()), "{p:?}");
    }
}

#[test]
fn the_line_after_a_change() {
    for c in cases("change_cases") {
        let (before, after) = (document(&c["before"]), document(&c["after"]));
        let off: Vec<String> = c["off"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().into()).collect();
        let says = Before::of(&before).and(&before.rules, &after.rules, &says::kinds(&off)).changed(&after);
        assert_eq!(says.map(Value::from).unwrap_or_default(), c["says"], "{}", c["name"]);
    }
}

/// Somebody who comes back after three changes reads one line that holds them all.
#[test]
fn several_changes_are_one_line() {
    let g = |pii: &[&str], hold: bool, words: &[&str]| {
        let words: Vec<Value> = words.iter().map(|w| json!({"value": w, "category": "ORG"})).collect();
        document(&json!({"pii": pii, "hold_when_failing": hold, "numbers": false, "words": words}))
    };
    let steps = [g(&["emails"], true, &["a"]), g(&["emails", "phones"], false, &["a", "b"]), g(&["emails", "phones", "cards"], true, &["b", "c"])];
    let one = Before::of(&steps[0]).and(&steps[0].rules, &steps[1].rules, &says::kinds(&["phones".into()]));
    // By then nothing is off any more; that phone numbers were stays known.
    let two = one.and(&steps[1].rules, &steps[2].rules, &[]);
    assert_eq!(
        two.changed(&steps[2]).unwrap(),
        "Your team changed the guardrails. Phone numbers and card numbers are on for everyone now. Phone numbers are masked here again. 2 words were added to the team's list. 1 word was taken off the team's list."
    );
    // There and back again: nothing to read.
    let back = Before::of(&steps[0]).and(&steps[0].rules, &g(&[], true, &["a"]).rules, &[]).and(&g(&[], true, &["a"]).rules, &steps[0].rules, &[]);
    assert_eq!(back.changed(&steps[0]), None);
}

/// A kind that the person has masked again by themselves isn't one that the team takes back.
#[test]
fn only_what_the_team_took_back_is_masked_again() {
    let g = |pii: &[&str]| document(&json!({"pii": pii, "hold_when_failing": true, "numbers": false, "words": []}));
    let phones = says::kinds(&["phones".into()]);
    let cards = Before::of(&g(&[])).and(&g(&[]).rules, &g(&["cards"]).rules, &phones);
    let both = cards.and(&g(&["cards"]).rules, &g(&["cards", "phones"]).rules, &[]);
    assert_eq!(both.changed(&g(&["cards", "phones"])).unwrap(), "Your team changed the guardrails. Phone numbers and card numbers are on for everyone now.");
}

/// Something from later in it: what is known holds, and quis says that it needs an update.
#[test]
fn a_key_or_a_kind_from_later_asks_for_an_update() {
    let of = |pii: Value, more: &str| document::read(&format!("{{\"v\":1,\"team\":\"t\",\"version\":1,\"pii\":{pii},\"hold_when_failing\":true,\"numbers\":false,\"words\":[]{more}}}")).ok().unwrap();
    assert!(!of(json!(["emails"]), "").update);
    assert!(of(json!(["emails"]), ",\"colour\":\"blue\"").update);
    let later = of(json!(["emails", "addresses"]), "");
    assert!(later.update && says::ids(&later.rules.pii) == ["emails"]);
}

#[test]
fn whether_quis_is_on() {
    let at = |v: &Value| v.as_str().map(|t| time::parse(t).unwrap());
    for c in cases("state_cases") {
        assert_eq!(report::state(at(&c["now"]).unwrap(), at(&c["failing_since"]), at(&c["paused_since"]), c["folders_off"].as_bool().unwrap()), c["state"], "{c}");
    }
}

fn sums(v: &Value) -> Sums {
    let map = |v: &Value| v.as_object().unwrap().iter().map(|(k, n)| (k.clone(), n.as_u64().unwrap())).collect::<BTreeMap<_, _>>();
    Sums { judged: v["judged"].as_u64().unwrap(), judged_hosted: v["judged_hosted"].as_u64().unwrap(), masked: map(&v["masked"]), cut: map(&v["cut"]), blocked: map(&v["blocked"]), stopped: map(&v["stopped"]) }
}

#[test]
fn a_days_report_byte_for_byte() {
    for c in cases("report_cases") {
        let report = DayReport::of(c["day"].as_str().unwrap(), &sums(&c["sums"]));
        assert_eq!(report.map(|r| r.json().to_string()).map(Value::from).unwrap_or_default(), c["counts"], "{}", c["name"]);
    }
}

#[test]
fn a_syncs_body_byte_for_byte() {
    for c in cases("sync_cases") {
        let counts: Option<DayReport> = serde_json::from_value(c["counts"].clone()).unwrap();
        assert_eq!(report::sync_body(c["have"].as_u64().unwrap(), c["quis"].as_str().unwrap(), c["state"].as_str().unwrap(), counts.as_ref()), c["body"].as_str().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn which_day_is_due() {
    for c in cases("due_cases") {
        let mut of = |day: &str| Sums { judged: c["checked"][day].as_u64().unwrap_or(0), ..Sums::default() };
        let wants = c["team_numbers"].as_bool().unwrap() && c["own_numbers"].as_bool().unwrap();
        let due = if wants { report::due(time::parse(c["now"].as_str().unwrap()).unwrap(), c["told_on"].as_str(), c["counted_through"].as_str(), &mut of) } else { None };
        assert_eq!(due.map(|r| Value::from(r.day)).unwrap_or_default(), c["day"], "{}", c["name"]);
    }
}

#[test]
fn a_code_as_it_is_typed() {
    for c in cases("code_cases") {
        assert_eq!(super::typed_code(c["typed"].as_str().unwrap()).map(Value::from).unwrap_or_default(), c["code"], "{c}");
    }
}

#[test]
fn a_name_as_the_gate_takes_it() {
    for (typed, name) in [("  Jane's laptop\n", Some("Jane's laptop")), ("é", Some("é")), ("", None), ("--", None), ("a\nb", None), ("a\u{202e}b", None), ("\u{200b}", None)] {
        assert_eq!(super::typed_name(typed).as_deref(), name, "{typed:?}");
    }
    assert!(super::typed_name(&"é".repeat(64)).is_some() && super::typed_name(&"é".repeat(65)).is_none());
}

#[test]
fn the_files_byte_for_byte() {
    let files = &vectors()["files"];
    let joined: Joined = serde_json::from_str(files["joined_example"].as_str().unwrap()).unwrap();
    assert_eq!(format!("{}\n", serde_json::to_string(&joined).unwrap()), files["joined_example"].as_str().unwrap());
    let state: State = serde_json::from_str(files["state_example"].as_str().unwrap()).unwrap();
    assert_eq!(format!("{}\n", serde_json::to_string(&state).unwrap()), files["state_example"].as_str().unwrap());
    let names = [super::store::JOINED, super::store::KEY, super::store::COPY, super::store::STATE];
    assert_eq!(names, ["joined", "key", "copy", "state"].map(|k| files[k].as_str().unwrap()));
}

#[test]
fn whoever_uses_sudo_is_told_to_go_without() {
    use super::store::{is_sudos, InTheWay};
    assert!(is_sudos(0, true) && !is_sudos(0, false) && !is_sudos(501, true));
    let says = InTheWay::Sudo.says();
    assert!(says.contains("without sudo") && !says.contains("chown"));
}

/// Only what is quis's own to use is named: a folder, no further up than `.config`, and not where a link leads.
#[test]
fn what_is_in_the_way_is_a_folder_of_quiss_own() {
    use super::store::{Folder, InTheWay};
    let dir = tempfile::tempdir().unwrap();
    let (config, team) = (dir.path().join(".config"), dir.path().join(".config/quis/team"));
    std::fs::write(&config, "").unwrap();
    assert_eq!(Folder::new(team.clone()).in_the_way(), None, "a file");
    std::fs::remove_file(&config).unwrap();
    // `/usr` is root's. (Nothing there is changed, and root itself sees nothing in the way.)
    if crate::config::passwd_name().as_deref() != Some("root") {
        assert_eq!(Folder::new("/usr/quis/team".into()).in_the_way(), Some(InTheWay::Anothers("/usr".into())));
        std::os::unix::fs::symlink("/usr", &config).unwrap();
        assert_eq!(Folder::new(team).in_the_way(), None, "a link");
    }
}

/// The command is one that a shell takes as it is, whatever the folder is called.
#[test]
fn a_command_to_copy_holds_the_folder_as_one_word() {
    let says = super::store::InTheWay::Anothers("/Users/Jane O'Hara/x".into()).says();
    assert!(says.lines().last().unwrap().ends_with(r"'/Users/Jane O'\''Hara/x'"), "{says}");
}

#[test]
fn only_the_last_things_that_were_said_are_kept() {
    let mut state = State::default();
    for n in 0..20 {
        let id = format!("changed-{n}");
        state.changed = Some(super::store::Unread { id: id.clone(), text: "x".into(), before: None, until: None, of: 0 });
        assert!(!state.told("changed-99", 0, None, None) && state.told(&id, 0, None, None));
    }
    assert_eq!((state.said.len(), state.said.last().map(String::as_str)), (8, Some("changed-19")));
}

/// The day the sentence was read is never one before a day that is known to have come: a clock that was set back would else
/// open days on which nobody had read it.
#[test]
fn the_day_it_was_read_is_never_too_early() {
    let joined = Joined::new("c", "t", "n", "https://x", "2026-12-19");
    let document = document(&json!({"pii": [], "hold_when_failing": true, "numbers": true, "words": []}));
    let at = time::parse("2026-11-01T12:00:00Z").unwrap();
    for (state, told_on) in [
        (State::default(), "2026-12-19"),
        (State { heard_at: Some("2026-12-24T07:58:12Z".into()), ..State::default() }, "2026-12-24"),
        (State { counted_through: Some("2026-12-26".into()), ..State::default() }, "2026-12-26"),
    ] {
        let mut state = state;
        assert!(state.told("numbers", at, Some(&joined), Some(&document)));
        assert_eq!(state.told_on.as_deref(), Some(told_on));
        assert!(!state.told("numbers", at, Some(&joined), Some(&document)), "once");
    }
    // Nothing to read: nobody can have read it, whoever says so.
    let quiet = Document { numbers: false, ..document.clone() };
    let no = Joined { numbers: false, ..joined.clone() };
    for (j, d) in [(Some(&joined), Some(&quiet)), (Some(&no), Some(&document)), (None, None)] {
        let mut state = State::default();
        assert!(!state.told("numbers", at, j, d) && state.told_on.is_none());
    }
}
