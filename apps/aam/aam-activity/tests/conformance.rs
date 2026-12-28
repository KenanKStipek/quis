//! `conformance/aam/activity.json`: the reader, the sums, and how an outcome becomes a count.

use std::path::Path;

use aam_activity::book::{Book, Lasting, Note};
use aam_activity::format::{self, Blocked, Cut, Failing, HeldBack, Kind, Prompts};
use aam_activity::{sums, time, Event, Live};
use serde_json::{json, Value};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/activity.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("activity.json")).expect("JSON")
}

fn cases<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    let cases = v[key].as_array().unwrap_or_else(|| panic!("{key}"));
    assert!(!cases.is_empty(), "{key}");
    cases
}

fn names(all: &[&'static str]) -> Value {
    json!(all)
}

#[test]
fn the_vocabulary_and_the_limits() {
    let v = vectors();
    let mut vocabulary = v["vocabulary"].clone();
    // The kinds are written in alphabetical order here.
    for key in ["masked", "cut"] {
        vocabulary[key].as_array_mut().unwrap().sort_by_key(|k| k.as_str().unwrap().to_string());
    }
    macro_rules! all { ($t:ty) => { names(&<$t>::ALL.iter().map(|x| x.name()).collect::<Vec<_>>()) } }
    assert_eq!(
        vocabulary,
        json!({"tool": all!(format::Tool), "state": all!(format::State), "what": all!(format::What), "in": all!(format::Place),
               "masked": all!(Kind), "cut": all!(Cut), "blocked": all!(Blocked), "call": all!(format::Call),
               "stopped": all!(format::Stopped), "held_back": all!(HeldBack), "failing": all!(Failing), "prompts": all!(Prompts)})
    );
    assert_eq!(
        v["limits"],
        json!({"line_bytes": format::LINE_BYTES, "days": format::DAYS, "lines_a_minute": format::LINES_A_MINUTE,
               "live_writes_a_second": 1, "start_tolerance_seconds": format::START_TOLERANCE})
    );
}

#[test]
fn lines() {
    let v = vectors();
    for c in cases(&v, "line_cases") {
        let mut got = Event::parse(c["line"].as_str().unwrap()).map_or(Value::Null, |e| e.json());
        let expected = &c["expected"];
        if let Some(n) = got.get("n_hosted").filter(|_| expected.get("n_hosted").is_none()).cloned() {
            assert_eq!(n, 0);
            got.as_object_mut().unwrap().remove("n_hosted");
        }
        assert_eq!(&got, expected, "{}", c["name"]);
    }
}

#[test]
fn what_lines_add_up_to() {
    let v = vectors();
    for c in cases(&v, "sum_cases") {
        let events: Vec<Event> = c["lines"].as_array().unwrap().iter().filter_map(|l| Event::parse(l.as_str().unwrap())).collect();
        assert_eq!(sums(&events).json(), c["expected"], "{}", c["name"]);
    }
}

#[test]
fn live_files() {
    let v = vectors();
    for c in cases(&v, "live_cases") {
        let got = Live::parse(c["file"].as_str().unwrap(), c["content"].as_str().unwrap());
        assert_eq!(got.map_or(Value::Null, |f| f.json()), c["expected"], "{}", c["name"]);
    }
}

#[test]
fn which_days_go() {
    let v = vectors();
    for c in cases(&v, "day_cases") {
        assert_eq!(json!(format::day_goes(c["name"].as_str().unwrap(), c["today"].as_str().unwrap())), c["deleted"], "{c}");
    }
}

#[test]
fn how_an_outcome_becomes_a_count() {
    let v = vectors();
    for c in cases(&v, "kind_cases") {
        assert_eq!(json!(Kind::of_category(c["category"].as_str().unwrap()).map(Kind::name)), c["kind"], "{c}");
    }
    for c in cases(&v, "signal_cases") {
        let signals: Vec<&str> = c["signals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        assert_eq!(json!(Cut::of_signals(&signals).map(Cut::name)), c["cut"], "{c}");
        assert_eq!(json!(Blocked::of_signals(&signals).name()), c["blocked"], "{c}");
        assert_eq!(json!(HeldBack::of_signals(&signals).map(HeldBack::name)), c["held_back"], "{c}");
    }
    for c in cases(&v, "failing_cases") {
        let signal = c["signal"].as_str().unwrap();
        let why = Failing::of_signal(signal);
        assert_eq!(json!(why.map(Failing::name)), c["why"], "{c}");
        assert_eq!(json!(why.map(|_| Prompts::under_open(signal).name())), c["open"], "{c}");
    }
}

/// A prompt that would only have had values masked: an own word is the reason if every value is one, whatever else was
/// seen and did nothing. Anything else, one that says nothing too, is a private value as before.
#[test]
fn a_prompt_with_values_that_cannot_be_masked() {
    for (signals, why) in [
        (&["sensitive.custom_term"][..], Blocked::OwnWord),
        (&["sensitive.custom_term", "statistical.length_outlier", "pattern.role_swap"], Blocked::OwnWord),
        (&["sensitive.custom_term", "sensitive.email"], Blocked::Sensitive),
        (&["sensitive.secret.jwt"], Blocked::Sensitive),
        (&["pattern.role_swap"], Blocked::Sensitive),
        (&[], Blocked::Sensitive),
    ] {
        assert_eq!(Blocked::of_values(signals), why, "{signals:?}");
    }
}

/// The notes of one step, in the order its keys are listed in the vectors' description.
fn notes(step: &Value) -> Vec<Note> {
    let place = |v: &Value| format::Place::parse(v["in"].as_str().unwrap()).unwrap();
    let n = |v: &Value| v.as_u64().unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let mut out = Vec::new();
    if let Some(j) = step.get("judged") {
        out.push(Note::Judged { n: n(&j["n"]), hosted: n(&j["n_hosted"]) });
    }
    if let Some(m) = step.get("masked") {
        for (category, count) in m["categories"].as_object().unwrap() {
            if let Some(kind) = Kind::of_category(category) {
                out.push(Note::Masked { place: place(m), kind, n: n(count) });
            }
        }
    }
    if let Some(c) = step.get("cut") {
        for (kind, count) in c["kinds"].as_object().unwrap() {
            out.push(Note::Cut { place: place(c), kind: Cut::parse(kind).unwrap(), n: n(count) });
        }
    }
    if let Some(why) = step.get("blocked") {
        out.push(Note::Blocked(Blocked::parse(&text(why)).unwrap()));
    }
    if let Some(s) = step.get("stopped") {
        out.push(Note::Stopped { call: format::Call::parse(&text(&s["call"])).unwrap(), why: format::Stopped::parse(&text(&s["why"])).unwrap() });
    }
    if let Some(why) = step.get("held_back") {
        out.push(Note::HeldBack(HeldBack::parse(&text(why)).unwrap()));
    }
    if step.get("session").is_some() {
        out.push(Note::NewConversation);
    }
    if let Some(why) = step.get("failing") {
        out.push(Note::Failing(Failing::parse(&text(why)).unwrap(), step.get("prompts").map_or(Prompts::Refused, |p| Prompts::parse(&text(p)).unwrap())));
    }
    if step.get("recovered").is_some() {
        out.push(Note::Recovered);
    }
    out
}

#[test]
fn what_a_recorder_writes() {
    let v = vectors();
    for c in cases(&v, "record_cases") {
        let start = time::parse("2026-12-23T23:50:01Z").unwrap();
        let tool = format::Tool::parse(c["tool"].as_str().unwrap()).unwrap();
        let mut book = Book::new(tool, 4242, start, start, Lasting::Process);
        for step in c["steps"].as_array().unwrap() {
            let at = time::parse(step["at"].as_str().unwrap()).unwrap();
            book.tick(at);
            for _ in 0..step.get("times").map_or(1, |t| t.as_u64().unwrap()) {
                notes(step).into_iter().for_each(|note| book.note(at, 0, tool, note));
            }
            if step.get("end").is_some() {
                book.end(at);
            }
        }
        let mut days = json!({});
        for line in book.take_lines() {
            assert!(line.text.ends_with('\n') && line.text.len() <= format::LINE_BYTES);
            let day = days.as_object_mut().unwrap().entry(line.day).or_insert_with(|| json!([]));
            day.as_array_mut().unwrap().push(json!(line.text.trim_end_matches('\n')));
        }
        assert_eq!(days, c["expected_days"], "{}", c["name"]);
        assert_eq!(json!(book.live()), c["expected_live"], "{}", c["name"]);
    }
}
