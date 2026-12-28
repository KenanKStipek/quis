//! What checking a hosted answer costs: linear, or `S log S` in its signals, never quadratic (the
//! coverage of the spans, the renumbering of new keys, the censoring alignment, bounded by its work
//! on a hostile answer). Each case is accepted, so every check runs to the end.
//!
//! Two kinds of test, each case in a child process (this test binary, running only `child_case`),
//! which the parent kills at its budget: a slow check is stopped, never left running beside the
//! next attempt or test.
//! - **Scaling** (`scaling_*`, always on, any build): the coverage, renumbering, members and
//!   marker-run cases at
//!   sizes N and 4N, each merged once to warm up, then five times each, interleaved, timed by the
//!   thread's CPU clock (what the merge costs, whatever else the machine runs); the ratio of the
//!   best of each must stay at most 8 (linear and `n log n` give about 4, quadratic about 16). A
//!   ratio doesn't drift with load the way an absolute time does.
//! - **Absolute budgets** (`cost_*`, ignored: an optimised build, by
//!   `apps/aam/scripts/hosted-cost.sh`): each budget is at least ten times the quiet-machine time,
//!   so load doesn't fail them (the honest names document's about eight times, so that comparing
//!   every key with every signal, 246 ms, fails it), and a case passes when one of three attempts
//!   ends within it. With
//!   `AAM_HOSTED_COST_OUT=<file>`, the honest names document's case is written there (gate-core's
//!   answers as `/v1/process` returns them) for the TypeScript and Python cost tests.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aam_core::engine::{Action, Judgment};
use aam_core::hosted::{self, HostedError, HostedGate, HostedItem, HostedSignal, HostedVerdict, Probe, RemoteWork};
use serde_json::{json, Value};

#[path = "../../../gate/gate-core/tests/support/cost.rs"]
mod cost;

/// A seeded LCG, so every run builds the same text.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % n
    }
}

fn verdict(action: Action, signals: Vec<HostedSignal>, output: &str, map: BTreeMap<String, String>) -> HostedVerdict {
    HostedVerdict {
        action,
        signals,
        output_prompt: Some(output.to_string()),
        map,
        policy_id: "aam.document".into(),
        policy_version: "1".into(),
        terms_version: 0,
        rule_pack: None,
        judging_version: None,
    }
}

fn local(output: &str) -> Judgment {
    Judgment {
        action: Action::Allow,
        signals: Vec::new(),
        output: output.to_string(),
        map: BTreeMap::new(),
        policy_id: "aam.document".into(),
        members: Default::default(),
        own_words: Default::default(),
        policy_version: "1".into(),
    }
}

/// A case, built: the local judgment, the pieces and the probes with their verdicts.
struct Case {
    local: Judgment,
    pieces: Vec<(String, HostedVerdict)>,
    probes: Vec<(String, usize, HostedVerdict)>,
}

impl Case {
    fn of(pieces: Vec<(String, HostedVerdict)>) -> Case {
        let sent: String = pieces.iter().map(|(p, _)| p.as_str()).collect();
        Case { local: local(&sent), pieces, probes: Vec::new() }
    }

    fn merge(&self) -> Result<Judgment, HostedError> {
        let pieces: Vec<(&str, &HostedVerdict)> = self.pieces.iter().map(|(p, v)| (p.as_str(), v)).collect();
        let probes: Vec<(Probe<'_>, &HostedVerdict)> =
            self.probes.iter().map(|(t, cut, v)| (Probe { text: t, cut: *cut }, v)).collect();
        hosted::merge(&self.local, &pieces, &probes)
    }
}

/// Coverage: `bytes` unit spans on a piece of `bytes` bytes (every other byte, each reported twice), the
/// output the piece itself. The coverage of each cut is computed once, from the merged spans.
fn coverage(bytes: usize) -> Case {
    let mut rng = Lcg(7);
    let piece: String = (0..bytes).map(|_| (b'a' + rng.next(26) as u8) as char).collect();
    let signals: Vec<HostedSignal> = (0..bytes / 2)
        .flat_map(|i| {
            ["pattern.ward.r1", "pattern.ward.r2"].map(|name| HostedSignal { name: name.into(), span: Some((2 * i, 2 * i + 1)) })
        })
        .collect();
    let v = verdict(Action::Censor, signals, &piece, BTreeMap::new());
    Case::of(vec![(piece, v)])
}

/// Renumbering: `pieces` pieces of `words` distinct five-letter words, each obfuscated as a name (`PERSON_1`,
/// … in order: gate-core numbers each piece on its own) under one span over its piece. Every key is
/// renumbered; the next number per category is kept, never recomputed over the map.
fn renumbering(pieces: usize, words: usize) -> Case {
    let mut rng = Lcg(11);
    let mut seen = std::collections::HashSet::new();
    let pieces = (0..pieces)
        .map(|_| {
            let mut piece = String::new();
            let mut output = String::new();
            let mut map = BTreeMap::new();
            while map.len() < words {
                let word: String =
                    (0..5).map(|i| if i == 0 { (b'A' + rng.next(26) as u8) as char } else { (b'a' + rng.next(26) as u8) as char }).collect();
                if !seen.insert(word.clone()) {
                    continue;
                }
                let key = format!("PERSON_{}", map.len() + 1);
                piece.push_str(&word);
                piece.push(' ');
                output.push_str(&key);
                output.push(' ');
                map.insert(key, word);
            }
            let signals = vec![HostedSignal { name: "sensitive.person".into(), span: Some((0, piece.len())) }];
            let v = verdict(Action::Obfuscate, signals, &output, map);
            (piece, v)
        })
        .collect();
    Case::of(pieces)
}

/// Members: one piece of `words` distinct five-letter words, each obfuscated as a name (`PERSON_1`, …)
/// with one `sensitive.person` signal on its own word: the hosted keys' member categories (§4.5) are
/// derived in time linear in the keys and the signals, never by comparing every key with every signal.
fn members(words: usize) -> Case {
    let mut rng = Lcg(13);
    let mut seen = std::collections::HashSet::new();
    let (mut piece, mut output, mut map, mut signals) = (String::new(), String::new(), BTreeMap::new(), Vec::new());
    while map.len() < words {
        let word: String =
            (0..5).map(|i| if i == 0 { (b'A' + rng.next(26) as u8) as char } else { (b'a' + rng.next(26) as u8) as char }).collect();
        if !seen.insert(word.clone()) {
            continue;
        }
        let key = format!("PERSON_{}", map.len() + 1);
        signals.push(HostedSignal { name: "sensitive.person".into(), span: Some((piece.len(), piece.len() + word.len())) });
        piece.push_str(&word);
        piece.push(' ');
        output.push_str(&key);
        output.push(' ');
        map.insert(key, word);
    }
    let v = verdict(Action::Obfuscate, signals, &output, map);
    Case::of(vec![(piece, v)])
}

/// Alignments: `pieces` pieces of one repeated character, `bytes` each, a unit span on every byte
/// and an output of 7 of the character: the shape that held every alignment the censoring check's
/// old bound allowed (8) open for every part.
fn alignments(pieces: usize, bytes: usize) -> Case {
    let piece = "a".repeat(bytes);
    let output = "a".repeat(7);
    let signals: Vec<HostedSignal> = (0..bytes).map(|i| HostedSignal { name: "pattern.ward.r1".into(), span: Some((i, i + 1)) }).collect();
    let v = verdict(Action::Censor, signals, &output, BTreeMap::new());
    Case::of((0..pieces).map(|_| (piece.clone(), v.clone())).collect())
}

/// The censoring search at its work bound: `pieces` pieces of nested parts (`a`, `aa`, `aaa`, … up to
/// `bytes` bytes, one censor span over the piece, cut between parts), each with the longest output of
/// `a`s that stays within the bound (found by bisection), so the check runs to the end reading the
/// output at every position as deep as the longest part.
fn work(pieces: usize, bytes: usize) -> Case {
    let mut piece = String::new();
    let mut cuts = Vec::new();
    for k in 1.. {
        if piece.len() + k > bytes {
            break;
        }
        piece.push_str(&"a".repeat(k));
        cuts.push(piece.len());
    }
    cuts.pop();
    let signals: Vec<HostedSignal> = std::iter::once(HostedSignal { name: "pattern.ward.r1".into(), span: Some((0, piece.len())) })
        .chain(cuts.iter().map(|&c| HostedSignal { name: "pattern.ward.r2".into(), span: Some((c, c)) }))
        .collect();
    let one = |n: usize| Case::of(vec![(piece.clone(), verdict(Action::Censor, signals.clone(), &"a".repeat(n), BTreeMap::new()))]);
    let (mut lo, mut hi) = (0, piece.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if one(mid).merge().is_ok() {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    assert!(lo > 0 && one(lo + 1).merge().is_err(), "no output at the bound");
    let v = verdict(Action::Censor, signals, &"a".repeat(lo), BTreeMap::new());
    Case::of((0..pieces).map(|_| (piece.clone(), v.clone())).collect())
}

/// The censoring search reading every output marker deep: `pieces` pieces of `bytes` bytes, one censor
/// span over the piece, cut at every character of a run of `x`s and then between every prefix (of
/// length 1 to `longest`) of a stream of markers (`[`, `[R`, …), each part censored to a marker. Each
/// output marker's position is read as deep as the longest prefix; `longest` is the largest the work
/// bound accepts (found by bisection, up to where longer prefixes leave fewer markers to read), so
/// the check runs to the end.
fn prefixes(pieces: usize, bytes: usize) -> Case {
    let one = |longest: usize| {
        let stream = hosted::CENSOR_MARKER.repeat(longest.div_ceil(hosted::CENSOR_MARKER.len()));
        let xs = bytes - longest * (longest + 1) / 2;
        let mut piece = "x".repeat(xs);
        let mut cuts: Vec<usize> = (1..=xs).collect();
        for k in 1..=longest {
            piece.push_str(&stream[..k]);
            cuts.push(piece.len());
        }
        cuts.pop();
        let signals: Vec<HostedSignal> = std::iter::once(HostedSignal { name: "pattern.ward.r1".into(), span: Some((0, piece.len())) })
            .chain(cuts.iter().map(|&c| HostedSignal { name: "pattern.ward.r2".into(), span: Some((c, c)) }))
            .collect();
        let v = verdict(Action::Censor, signals, &hosted::CENSOR_MARKER.repeat(xs + longest), BTreeMap::new());
        (piece, v)
    };
    let ok = |longest: usize| Case::of(vec![one(longest)]).merge().is_ok();
    let (mut lo, mut hi) = (0, (2 * bytes / 3).isqrt());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if ok(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    assert!(lo > 0 && !ok(lo + 1), "no answer at the bound");
    eprintln!("prefixes: the longest prefix within the bound is {lo}");
    let (piece, v) = one(lo);
    Case::of((0..pieces).map(|_| (piece.clone(), v.clone())).collect())
}

/// Originals looked for in the piece: one piece of `bytes` random letters and digits, obfuscated
/// under one span with a key for each 10-character stretch of its second half (`A_1 A_2 …`, as many
/// as a censoring's length allows), so each original is text of the piece only far into it. Refused
/// (the output is no censoring), after every original is looked for.
fn originals(bytes: usize) -> Case {
    let mut rng = Lcg(17);
    let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let piece: String = (0..bytes).map(|_| alphabet[rng.next(alphabet.len())] as char).collect();
    let mut seen = std::collections::HashSet::new();
    let (mut map, mut output) = (BTreeMap::new(), Vec::new());
    for at in bytes / 2..bytes - 10 {
        if seen.insert(&piece[at..at + 10]) {
            let key = format!("A_{}", map.len() + 1);
            map.insert(key.clone(), piece[at..at + 10].to_string());
            output.push(key);
        }
    }
    let signals = vec![HostedSignal { name: "sensitive.person".into(), span: Some((0, piece.len())) }];
    let v = verdict(Action::Obfuscate, signals, &output.join(" "), map);
    Case::of(vec![(piece, v)])
}

/// ASCII punctuation but `_`: no word characters, none an `a`.
const SYMBOLS: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^`{|}~";
/// Letters and digits.
const ALNUM: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Originals that start where the piece's first half does, but only stand in its second: one piece
/// of `chars` characters, its first half `a`s, its second `a`s and arrows (U+2190 to U+21AE) at
/// random, obfuscated under one span with a key for each distinct stretch of two to six characters
/// of the second half that starts with an `a` (21,550). Looking for each in the piece reads every
/// `a` of the first half as a false start. Refused (the output is no censoring), after every
/// original is looked for.
fn originals_false_starts(chars: usize) -> Case {
    let mut rng = Lcg(19);
    let mut text: Vec<char> = vec!['a'; chars / 2];
    for _ in chars / 2..chars {
        text.push(if rng.next(2) == 0 { 'a' } else { char::from_u32(0x2190 + rng.next(31) as u32).unwrap() });
    }
    let piece: String = text.iter().collect();
    let mut seen = std::collections::HashSet::new();
    let (mut map, mut output) = (BTreeMap::new(), Vec::new());
    for at in (chars / 2..=chars - 6).filter(|&at| text[at] == 'a') {
        for n in 2..=6 {
            let original: String = text[at..at + n].iter().collect();
            if seen.insert(original.clone()) {
                let key = format!("A_{}", map.len() + 1);
                map.insert(key.clone(), original);
                output.push(key);
            }
        }
    }
    let signals = vec![HostedSignal { name: "sensitive.person".into(), span: Some((0, piece.len())) }];
    let v = verdict(Action::Obfuscate, signals, &output.join(" "), map);
    Case::of(vec![(piece, v)])
}

/// The same false starts under an honest answer: `pieces` pieces of `bytes` bytes, the first half
/// `a`s (then a space), the second `bytes / 10` distinct four-character originals (an `a`, a symbol,
/// two letters or digits), each followed by a space and obfuscated under a span of its own, so each
/// is text of the piece, no word of it, only past the `a`s. Merged.
fn originals_accepted(pieces: usize, bytes: usize) -> Case {
    let (symbols, alnum) = (SYMBOLS.as_bytes(), ALNUM.as_bytes());
    let mut piece = format!("{} ", "a".repeat(bytes / 2 - 1));
    let mut output = piece.clone();
    let (mut map, mut signals) = (BTreeMap::new(), Vec::new());
    for i in 0..bytes / 10 {
        let original: String = [
            b'a',
            symbols[i % symbols.len()],
            alnum[i / symbols.len() % alnum.len()],
            alnum[i / (symbols.len() * alnum.len()) % alnum.len()],
        ]
        .iter()
        .map(|&b| b as char)
        .collect();
        signals.push(HostedSignal { name: "sensitive.person".into(), span: Some((piece.len(), piece.len() + 4)) });
        piece.push_str(&original);
        piece.push(' ');
        output.push_str(&format!("A_{} ", i + 1));
        map.insert(format!("A_{}", i + 1), original);
    }
    let v = verdict(Action::Obfuscate, signals, &output, map);
    Case::of((0..pieces).map(|_| (piece.clone(), v.clone())).collect())
}

/// Probes read to the end: `count` probes of nested parts (`a`, `aa`, … up to the probe's 4,000
/// characters), each with a pattern span across its cut and a name over all of it, cut between parts
/// by empty sensitive spans, under an obfuscating verdict whose output is the longest run of `a`s the
/// search over the sensitive spans takes within its work bound (found by bisection): every probe is
/// read by a search at its bound, and none flags. Its `count + 1` pieces of 50,000 bytes are allowed.
/// `astral`: the parts are of `𝒜` (four bytes), and the verdict carries as many sensitive spans as a
/// verdict on the probe may carry signals (one per byte, 15,664), the cuts' repeated.
fn probes(count: usize, astral: bool) -> Case {
    let part = if astral { '𝒜' } else { 'a' };
    let mut chars = 0;
    let mut cuts = Vec::new();
    for k in 1.. {
        if chars + k > 2 * hosted::HOSTED_PROBE_CHARS {
            break;
        }
        chars += k;
        cuts.push(chars * part.len_utf8());
    }
    cuts.pop();
    let text = part.to_string().repeat(chars);
    let mut spans = vec![("pattern.ward.r1", (0, text.len())), ("sensitive.person", (0, text.len()))];
    let empty = if astral { text.len() - spans.len() } else { cuts.len() };
    spans.extend(cuts.iter().cycle().take(empty).map(|&c| ("sensitive.person", (c, c))));
    let signals: Vec<HostedSignal> =
        spans.into_iter().map(|(name, span)| HostedSignal { name: name.into(), span: Some(span) }).collect();
    let piece = "x".repeat(hosted::HOSTED_CHUNK_CHARS);
    let allowed = verdict(Action::Allow, Vec::new(), &piece, BTreeMap::new());
    let cut = chars / 2 * part.len_utf8();
    let one = |n: usize, count: usize| {
        let v = verdict(Action::Obfuscate, signals.clone(), &part.to_string().repeat(n), BTreeMap::new());
        let mut case = Case::of((0..=count).map(|_| (piece.clone(), allowed.clone())).collect());
        case.probes = (0..count).map(|_| (text.clone(), cut, v.clone())).collect();
        case
    };
    let ok = |n: usize| one(n, 1).merge().is_ok_and(|m| m.action != Action::Reject);
    let (mut lo, mut hi) = (0, chars);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if ok(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    assert!(lo > 0 && !ok(lo + 1), "no output at the bound");
    one(lo, count)
}

/// A run of `n` literal markers already in the text, a local placeholder, a name or a comma after
/// each, under gate-core's honest answer: an entropy spike's censor over the run, the names in it
/// obfuscated (so the output is a marker, then each name's placeholder and a marker).
fn markers(n: usize) -> Case {
    let name = |i: usize| {
        let mut w = String::from("Nm");
        let mut x = i;
        for _ in 0..4 {
            w.push((b'a' + (x % 26) as u8) as char);
            x /= 26;
        }
        w
    };
    let mut piece = String::from("header: ");
    let mut output = piece.clone();
    let (mut local_map, mut map, mut signals) = (BTreeMap::new(), BTreeMap::new(), Vec::new());
    let start = piece.len();
    output.push_str(hosted::CENSOR_MARKER);
    for i in 0..n {
        piece.push_str(hosted::CENSOR_MARKER);
        match i % 3 {
            0 => {
                let key = format!("EMAIL_{}", local_map.len() + 1);
                piece.push_str(&key);
                local_map.insert(key, format!("ana{i}@example.com"));
            }
            1 => {
                let (word, key) = (name(i), format!("PERSON_{}", map.len() + 1));
                piece.push(' ');
                signals.push(HostedSignal { name: "sensitive.person".into(), span: Some((piece.len(), piece.len() + word.len())) });
                piece.push_str(&word);
                piece.push(' ');
                output.push_str(&key);
                output.push_str(hosted::CENSOR_MARKER);
                map.insert(key, word);
            }
            _ => piece.push_str(", "),
        }
    }
    signals.push(HostedSignal { name: "statistical.entropy_spike".into(), span: Some((start, piece.len())) });
    piece.push_str(" tail\n");
    output.push_str(" tail\n");
    let v = verdict(Action::Obfuscate, signals, &output, map);
    let mut case = Case::of(vec![(piece, v)]);
    case.local.action = Action::Obfuscate;
    case.local.map = local_map;
    case
}

/// gate-core as the hosted gate runs `aam.document` with names on (as a tenant's names would), in
/// process. Records each answer's wire JSON.
struct NamesGate(gate_core::Policy, std::sync::Mutex<std::collections::HashMap<String, String>>);

impl HostedGate for NamesGate {
    fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, hosted::HostedError>> {
        items
            .iter()
            .map(|item| {
                let v = gate_core::process_with_policy(&item.prompt, &self.0);
                self.1.lock().unwrap().insert(item.prompt.clone(), serde_json::to_string(&v).unwrap());
                let signals = v.signals.iter().map(|s| HostedSignal { name: s.name.clone(), span: s.span }).collect();
                Ok(verdict(v.action, signals, v.output_prompt.as_deref().unwrap_or(""), v.obfuscation_map.unwrap_or_default().into_iter().collect()))
            })
            .collect()
    }
}

/// An honest names document: letters to people named from gate-core's own
/// lists, four pieces, thousands of hosted keys (written to `AAM_HOSTED_COST_OUT` when set).
fn honest() -> Case {
    let lists = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../gate/gate-core/data/names");
    let names = |file: &str| -> Vec<String> {
        std::fs::read_to_string(lists.join(file))
            .unwrap()
            .lines()
            .skip(1)
            .filter_map(|l| {
                let mut cols = l.split('\t');
                let key = cols.next()?;
                (cols.next() == Some("2") && key.len() > 3 && key.bytes().all(|b| b.is_ascii_lowercase()))
                    .then(|| format!("{}{}", key[..1].to_ascii_uppercase(), &key[1..]))
            })
            .collect()
    };
    let (given, surnames) = (names("given.tsv"), names("surnames.tsv"));
    let mut rng = Lcg(3);
    let mut doc = String::new();
    while doc.len() < 3 * hosted::HOSTED_CHUNK_CHARS + hosted::HOSTED_CHUNK_CHARS / 2 {
        let (first, middle, last) = (&given[rng.next(given.len())], &given[rng.next(given.len())], &surnames[rng.next(surnames.len())]);
        doc.push_str(&format!("Dear {first} {middle} {last}, thank you for your letter of last week.\n"));
    }
    let mut policy = gate_core::builtin_policy("aam.document").unwrap();
    policy.signal_toggles.names = true;
    policy.atomic_placeholders = true;
    let gate = NamesGate(policy, Default::default());
    let judged = hosted::remote_judge(&gate, &[RemoteWork { text: &doc, policy_id: "aam.document" }], None).remove(0);
    assert_eq!(judged.pieces.len(), 4);
    let keys: usize = judged.pieces.iter().map(|(_, v)| v.map.len()).sum();
    assert!(keys > 6_000, "{keys} hosted keys");
    if let Some(out) = std::env::var_os("AAM_HOSTED_COST_OUT") {
        let wire = gate.1.lock().unwrap();
        let case = json!({
            "local": { "action": "allow", "output": doc, "map": {}, "signals": [] },
            "pieces": judged.pieces.iter().map(|(p, _)| json!({ "text": p, "wire": wire[*p] })).collect::<Vec<_>>(),
            "probes": judged.probes.iter().map(|(p, _)| json!({ "text": p.text, "cut": p.cut, "wire": wire[p.text] })).collect::<Vec<_>>(),
        });
        std::fs::write(out, case.to_string()).unwrap();
    }
    Case {
        local: Judgment { policy_id: "aam.document".into(), ..local(&doc) },
        pieces: judged.pieces.into_iter().map(|(p, v)| (p.to_string(), v)).collect(),
        probes: judged.probes.into_iter().map(|(p, v)| (p.text.to_string(), p.cut, v)).collect(),
    }
}

/// A case by name: `coverage:<bytes>`, `renumbering:<pieces>:<words>`, `members:<words>`,
/// `alignments:<pieces>:<bytes>`, `work:<pieces>:<bytes>`, `prefixes:<pieces>:<bytes>`, `originals:<bytes>`,
/// `originals-false-starts:<chars>`, `originals-accepted:<pieces>:<bytes>`, `markers:<n>`, `probes:<count>`,
/// `probes-astral:<count>` or `honest`.
fn build(spec: &str) -> Case {
    let parts: Vec<&str> = spec.split(':').collect();
    let n = |i: usize| parts[i].parse::<usize>().unwrap();
    match parts[0] {
        "coverage" => coverage(n(1)),
        "renumbering" => renumbering(n(1), n(2)),
        "members" => members(n(1)),
        "alignments" => alignments(n(1), n(2)),
        "work" => work(n(1), n(2)),
        "prefixes" => prefixes(n(1), n(2)),
        "originals" => originals(n(1)),
        "originals-false-starts" => originals_false_starts(n(1)),
        "originals-accepted" => originals_accepted(n(1), n(2)),
        "markers" => markers(n(1)),
        "probes" => probes(n(1), false),
        "probes-astral" => probes(n(1), true),
        "honest" => honest(),
        other => panic!("no cost case {other}"),
    }
}

/// The thread's CPU time `case` takes to merge, in seconds.
fn cpu_timed(case: &Case) -> f64 {
    cost::of(|| case.merge()).as_secs_f64()
}

/// How long `case` takes to merge (wall time), and what it gives.
fn timed(case: &Case) -> (f64, Value) {
    let started = Instant::now();
    let merged = case.merge();
    let took = started.elapsed().as_secs_f64();
    let result = match merged {
        Ok(m) => json!({ "action": m.action, "keys": m.map.len(), "last_word": m.output.split_whitespace().last() }),
        Err(e) => json!({ "action": e.signal(), "keys": 0, "last_word": null }),
    };
    (took, result)
}

/// The environment variable that makes `child_case` run a case.
const CHILD: &str = "AAM_HOSTED_COST_CHILD";
/// The prefix of the child's protocol lines on its standard output.
const LINE: &str = "AAM-COST ";

/// A child process's work (`in_child`): builds its case(s), prints `ready`, merges and prints the
/// result as one JSON line. `<spec>`: one case, timed once. `scale <small> <large>`: both built,
/// each merged once to warm up, then five times each, interleaved, by CPU time. Does nothing
/// without `AAM_HOSTED_COST_CHILD`.
#[test]
#[ignore = "a cost case's child process: run by the cost and scaling tests"]
fn child_case() {
    let Ok(spec) = std::env::var(CHILD) else { return };
    let words: Vec<&str> = spec.split(' ').collect();
    if let ["scale", small, large] = words[..] {
        let (small, large) = (build(small), build(large));
        println!("{LINE}ready");
        cpu_timed(&small);
        cpu_timed(&large);
        let mut times = (Vec::new(), Vec::new());
        for _ in 0..5 {
            times.0.push(cpu_timed(&small));
            times.1.push(cpu_timed(&large));
        }
        println!("{LINE}{}", json!({ "small": times.0, "large": times.1 }));
    } else {
        let case = build(&spec);
        println!("{LINE}ready");
        let (took, result) = timed(&case);
        println!("{LINE}{}", json!({ "s": took, "result": result }));
    }
}

/// Runs `spec` in a child process (this test binary, running only [`child_case`]): its result, or
/// why not. The child may take `setup` to build its case, then `budget` to merge; past either it is
/// killed. It is always killed and reaped before this returns, so an overrun is stopped, never left
/// running beside the next attempt or test.
fn in_child(spec: &str, setup: Duration, budget: Duration) -> Result<Value, String> {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["child_case", "--exact", "--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD, spec)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{spec}: {e}"))?;
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(at) = line.find(LINE) {
                if tx.send(line[at + LINE.len()..].to_string()).is_err() {
                    break;
                }
            }
        }
    });
    let result = (|| {
        match rx.recv_timeout(setup) {
            Ok(line) if line == "ready" => {}
            Ok(line) => return Err(format!("{spec}: {line}")),
            Err(_) => return Err(format!("{spec}: not ready within {setup:?}")),
        }
        let line = rx.recv_timeout(budget).map_err(|_| format!("{spec}: over its budget of {budget:?}"))?;
        serde_json::from_str::<Value>(&line).map_err(|e| format!("{spec}: {e}: {line}"))
    })();
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    result
}

/// Building a case may take this long; its merge then gets its budget.
const SETUP: Duration = Duration::from_secs(300);

/// `spec`'s merge time and result, from the first of three attempts to end within `budget`.
fn within(spec: &str, budget: Duration) -> (Duration, Value) {
    let mut why = Vec::new();
    for _ in 0..3 {
        match in_child(spec, SETUP, budget) {
            Ok(v) => return (Duration::from_secs_f64(v["s"].as_f64().unwrap()), v["result"].clone()),
            Err(e) => why.push(e),
        }
    }
    panic!("three attempts failed: {why:?}")
}

/// The ratio of the best of five merges at `large` (4N) and at `small` (N), by CPU time, in a
/// child process stopped by a watchdog; at most 8 (linear about 4, quadratic about 16).
fn scaling(small: &str, large: &str) {
    let v = in_child(&format!("scale {small} {large}"), SETUP, Duration::from_secs(600)).unwrap();
    let best = |key: &str| v[key].as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).fold(f64::MAX, f64::min);
    let (small_s, large_s) = (best("small"), best("large"));
    let ratio = large_s / small_s.max(1e-6);
    println!("{small} {small_s:.4} s, {large} {large_s:.4} s (CPU): ratio {ratio:.1}");
    assert!(ratio <= 8.0, "{large} took {ratio:.1} times as long as {small} (linear is about 4): {v}");
}

#[test]
fn scaling_coverage_is_linear_in_the_spans() {
    scaling("coverage:8000", "coverage:32000");
}

#[test]
fn scaling_renumbering_is_linear_in_the_keys() {
    scaling("renumbering:8:250", "renumbering:16:500");
}

#[test]
fn scaling_members_are_linear_in_the_keys_and_signals() {
    scaling("members:1000", "members:4000");
}

#[test]
fn scaling_marker_runs_are_linear_in_the_run() {
    scaling("markers:1000", "markers:4000");
}

/// The marker-run case is merged (so its scaling times the whole check): the names' placeholders
/// between the markers, the run's local placeholders censored with it.
#[test]
fn the_marker_run_case_is_merged() {
    let merged = build("markers:1000").merge().expect("merged");
    assert_eq!(merged.action, Action::Obfuscate);
    assert!(merged.output.starts_with("header: [REDACTED]PERSON_1[REDACTED]PERSON_2[REDACTED]"), "{}", &merged.output[..80]);
    assert!(!merged.output.contains("EMAIL_"));
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_fifty_thousand_unit_spans_merge_quickly() {
    let (took, result) = within("coverage:50000", Duration::from_millis(500));
    assert_eq!(result["action"], "censor");
    println!("50,000 unit spans: {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_sixty_four_pieces_of_four_thousand_new_keys_merge_quickly() {
    let (took, result) = within("renumbering:64:4000", Duration::from_secs(5));
    assert_eq!(result["keys"], 64 * 4_000);
    assert_eq!(result["last_word"], "PERSON_256000");
    println!("64 pieces x 4,000 new keys: {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_eight_pieces_holding_every_alignment_open_merge_quickly() {
    let (took, result) = within("alignments:8:50000", Duration::from_secs(2));
    assert_eq!(result["action"], "censor");
    println!("8 pieces x 50,000 unit spans, every alignment the old bound allowed open: {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_eight_pieces_at_the_alignment_work_bound_merge_quickly() {
    let (took, result) = within("work:8:50000", Duration::from_secs(2));
    assert_eq!(result["action"], "censor");
    println!(
        "8 pieces x 50,000 bytes of nested parts, the search at its work bound ({} x (2 x the piece + 1)): {took:?}",
        hosted::ALIGNMENT_WORK
    );
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_eight_pieces_with_every_output_marker_read_deep_merge_quickly() {
    let (took, result) = within("prefixes:8:50000", Duration::from_secs(2));
    assert_eq!(result["action"], "censor");
    println!("8 pieces x 50,000 bytes of unit parts and marker prefixes, each marker read deep: {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_originals_looked_for_far_into_the_piece_are_refused_quickly() {
    let (took, result) = within("originals:50000", Duration::from_secs(2));
    assert_eq!(result["action"], "hosted.invalid");
    println!("25,000 originals of a 50,000-byte piece, each found only in its second half: refused in {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_originals_read_past_every_false_start_are_refused_quickly() {
    let (took, result) = within("originals-false-starts:50000", Duration::from_secs(2));
    assert_eq!(result["action"], "hosted.invalid");
    println!("21,550 originals of two to six characters past 25,000 false starts each: refused in {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_eight_pieces_of_originals_each_past_every_false_start_merge_quickly() {
    let (took, result) = within("originals-accepted:8:50000", Duration::from_secs(2));
    assert_eq!((&result["action"], &result["keys"]), (&json!("obfuscate"), &json!(5_000)));
    println!("8 pieces x 5,000 four-character originals past 25,000 false starts each: {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_sixty_three_probes_each_read_at_the_work_bound_merge_quickly() {
    let (took, result) = within("probes:63", Duration::from_secs(2));
    assert_eq!(result["action"], "allow");
    println!("63 probes of 4,000 bytes, each read by a search at its work bound, and 64 pieces of 50,000: {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_sixty_three_astral_probes_each_with_every_sensitive_span_it_may_carry_merge_quickly() {
    let (took, result) = within("probes-astral:63", Duration::from_secs(2));
    assert_eq!(result["action"], "allow");
    println!("63 probes of 15,664 bytes of 𝒜, each with 15,662 sensitive spans and read at the work bound: {took:?}");
}

#[test]
#[ignore = "cost: run optimised, by apps/aam/scripts/hosted-cost.sh"]
fn cost_an_honest_names_document_merges_quickly() {
    let (took, result) = within("honest", Duration::from_millis(150));
    assert_eq!(result["action"], "obfuscate");
    assert!(result["keys"].as_u64().unwrap() > 5_000, "{result}");
    println!("an honest names document, 4 pieces, {} keys: {took:?}", result["keys"]);
}
