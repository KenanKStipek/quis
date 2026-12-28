//! Personal-name detection measured on evaluation sets (the sets we measured with aren't
//! published). Each input is JSONL:
//!
//!   {"id", "set", "lang", "text", "gold": [{"span": [s, e], "kind"?, "running"?, …}] | [] | null,
//!    "family"?, "pool"?}
//!
//! Every item is judged under `aam.user` with `signals.names: on` (names are an opt-in); its
//! `sensitive.person` spans are compared with the gold (UTF-8 byte offsets). Metrics:
//!
//! - span precision: a detected span is correct when it overlaps a gold person mention (gold
//!   sets), or when its label says `person` (`--labels`, unlabelled sets);
//! - full-cover recall: a gold mention counts as found only if PERSON spans cover every letter
//!   of it; partial recall (any overlap) alongside;
//! - items with a wrong span: the added false-positive rate (`[]` sets: every span is wrong).
//!
//! Precision comes with its Wilson 95% interval. Breakdowns: per set, language, family, pool and
//! mention kind; R1 is the full-cover recall of full names from the common pool whose given name
//! is in the lexicon, in running text, per language.
//!
//!   cargo run --release -p gate-core --example names_eval -- [--counts-only] [--errors N]
//!       [--labels labels.jsonl] [--emit-spans out.jsonl] [--json summary.json] set.jsonl…
//!
//! `--counts-only` prints numbers only, never text: use it for measure-only sets (UNER). The
//! closing "by rule" table counts correct and wrong spans by the rule that accepted them, the
//! span's word count and whether it starts a sentence: diagnostics without text. `--context`
//! adds the kind of word before and after each span (start, determiner, preposition, capitalised,
//! lowercase, punctuation, end) and, for items carrying the other gold entities (`"other":
//! [{"span", "type"}]`), the type a span overlaps: still counts only. `--buckets keys.tsv` (folded
//! key, label) adds a table by the labels of the span's words (say, a lowercase-share bucket).
//! `--cue-words words.txt` (folded words, one per line) labels each span instead by the nearest
//! listed word among the three words before it (`before:<word>`), the listed word right after it
//! (`after:<word>`), a possessive (`poss`) or `-`: counts of the analyst's own words, no text.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;

use gate_core::{builtin_policy, explain_person_spans, process_with_policy};
use serde_json::Value;

#[derive(Default, Clone, Copy)]
struct Tally {
    items: u64,
    /// Items with at least one wrong span.
    items_wrong: u64,
    items_with_spans: u64,
    spans: u64,
    spans_correct: u64,
    spans_wrong: u64,
    /// Spans without a gold or label verdict.
    spans_unjudged: u64,
    gold: u64,
    full: u64,
    partial: u64,
}

impl Tally {
    fn add(&mut self, o: &Tally) {
        self.items += o.items;
        self.items_wrong += o.items_wrong;
        self.items_with_spans += o.items_with_spans;
        self.spans += o.spans;
        self.spans_correct += o.spans_correct;
        self.spans_wrong += o.spans_wrong;
        self.spans_unjudged += o.spans_unjudged;
        self.gold += o.gold;
        self.full += o.full;
        self.partial += o.partial;
    }
}

/// Wilson score interval, 95%.
fn wilson(k: u64, n: u64) -> (f64, f64) {
    if n == 0 {
        return (f64::NAN, f64::NAN);
    }
    let (k, n, z) = (k as f64, n as f64, 1.959_964);
    let p = k / n;
    let d = 1.0 + z * z / n;
    let c = (p + z * z / (2.0 * n)) / d;
    let h = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt() / d;
    (c - h, c + h)
}

fn ratio(k: u64, n: u64) -> String {
    if n == 0 {
        "-".into()
    } else {
        format!("{:.3}", k as f64 / n as f64)
    }
}

fn row(name: &str, t: &Tally) -> String {
    let judged = t.spans_correct + t.spans_wrong;
    let (lo, _) = wilson(t.spans_correct, judged);
    format!(
        "{name:<44} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6} {:>7} {:>7} {:>7} {:>6}",
        t.items,
        t.spans,
        ratio(t.spans_correct, judged),
        if judged == 0 { "-".into() } else { format!("{lo:.3}") },
        t.spans_unjudged,
        t.gold,
        ratio(t.full, t.gold),
        ratio(t.partial, t.gold),
        ratio(t.items_wrong, t.items),
        t.items_wrong,
    )
}

fn header() -> String {
    format!(
        "{:<44} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6} {:>7} {:>7} {:>7} {:>6}",
        "group", "items", "spans", "prec", "prec_lo", "unjud", "gold", "full_r", "part_r", "fp_rate", "fp_it"
    )
}

fn letters(text: &str, s: usize, e: usize) -> Vec<usize> {
    text[s..e].char_indices().filter(|(_, c)| c.is_alphabetic()).map(|(i, _)| s + i).collect()
}

/// The kind of word right before byte `s` (`--context`; a class, never the word).
fn word_before(text: &str, s: usize) -> &'static str {
    let before = text[..s].trim_end_matches([' ', '\t']);
    let Some(last) = before.chars().next_back() else { return "start" };
    if !last.is_alphanumeric() {
        return if matches!(last, '.' | '!' | '?' | ':' | '\n') { "start" } else { "punct" };
    }
    let word = before.rsplit(|c: char| !c.is_alphanumeric()).next().unwrap_or("");
    let lower = word.to_lowercase();
    const DETERMINERS: &[&str] = &[
        "the", "a", "an", "this", "that", "these", "those", "my", "our", "your", "his", "her", "their", "its", "der", "die",
        "das", "dem", "den", "des", "ein", "eine", "einen", "einem", "el", "la", "los", "las", "un", "una", "le", "les",
        "une",
    ];
    const PREPOSITIONS: &[&str] = &[
        "in", "at", "on", "to", "from", "with", "by", "for", "of", "about", "near", "into", "via", "von", "mit", "bei",
        "zu", "nach", "aus", "für", "de", "en", "con", "por", "para", "à", "au", "aux", "chez", "avec", "pour",
    ];
    if DETERMINERS.contains(&lower.as_str()) {
        "det"
    } else if PREPOSITIONS.contains(&lower.as_str()) {
        "prep"
    } else if word.starts_with(char::is_uppercase) {
        "cap"
    } else if word.starts_with(char::is_numeric) {
        "digit"
    } else {
        "low"
    }
}

/// `--cue-words`: the nearest listed word among the three words before the span (stopping at
/// sentence punctuation), else a possessive, else the listed word right after, else `-`.
fn cue_label(text: &str, s: usize, e: usize, words: &std::collections::HashSet<String>) -> String {
    let before = &text[..s];
    let cut = before
        .char_indices()
        .rev()
        .find(|&(_, c)| matches!(c, '.' | '!' | '?' | ':' | ';' | '\n' | '(' | '"' | '“' | '„'))
        .map_or(0, |(i, c)| i + c.len_utf8());
    for w in before[cut..].split(|c: char| !(c.is_alphanumeric() || c == '\'' || c == '’')).filter(|w| !w.is_empty()).rev().take(3) {
        let f = gate_core::fold_name_key(w);
        if words.contains(&f) {
            return format!("before:{f}");
        }
    }
    let after = &text[e..];
    if after.starts_with("'s") || after.starts_with("’s") {
        return "poss".into();
    }
    if let Some(w) = after.trim_start().split(|c: char| !c.is_alphanumeric()).next() {
        let f = gate_core::fold_name_key(w);
        if words.contains(&f) {
            return format!("after:{f}");
        }
    }
    "-".into()
}

/// The kind of word right after byte `e` (`--context`).
fn word_after(text: &str, e: usize) -> &'static str {
    let after = text[e..].trim_start_matches([' ', '\t']);
    match after.chars().next() {
        None | Some('\n') => "end",
        Some(c) if c.is_uppercase() => "cap",
        Some(c) if c.is_lowercase() => "low",
        Some(c) if c.is_numeric() => "digit",
        Some(_) => "punct",
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut counts_only = false;
    let mut errors = 0usize;
    let mut labels_path: Option<String> = None;
    let mut emit: Option<String> = None;
    let mut json_out: Option<String> = None;
    let mut context = false;
    let mut buckets: HashMap<String, String> = HashMap::new();
    let mut cue_words: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut files = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--counts-only" => counts_only = true,
            "--errors" => errors = args.next().and_then(|n| n.parse().ok()).expect("--errors N"),
            "--labels" => labels_path = args.next(),
            "--emit-spans" => emit = args.next(),
            "--json" => json_out = args.next(),
            "--context" => context = true,
            "--cue-words" => {
                let path = args.next().expect("--cue-words words.txt");
                cue_words = std::fs::read_to_string(path).expect("cue words").lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
            }
            "--buckets" => {
                let path = args.next().expect("--buckets keys.tsv");
                for line in std::fs::read_to_string(path).expect("buckets file").lines() {
                    if let Some((k, v)) = line.split_once('\t') {
                        buckets.insert(k.to_string(), v.to_string());
                    }
                }
            }
            _ => files.push(a),
        }
    }
    if counts_only && (errors > 0 || emit.is_some()) {
        eprintln!("--counts-only prints no text: drop --errors and --emit-spans");
        std::process::exit(2);
    }
    // Labels: (item id, start, end) → person?
    let mut labels: HashMap<(String, usize, usize), Option<bool>> = HashMap::new();
    if let Some(p) = &labels_path {
        for line in std::fs::read_to_string(p).expect("labels file").lines().filter(|l| !l.trim().is_empty()) {
            let v: Value = serde_json::from_str(line).expect("label JSON");
            let span = v["span"].as_array().expect("span");
            let key = (v["id"].as_str().unwrap().to_string(), span[0].as_u64().unwrap() as usize, span[1].as_u64().unwrap() as usize);
            let verdict = match v["label"].as_str() {
                Some("person") => Some(true),
                Some("not_person") => Some(false),
                _ => None,
            };
            labels.insert(key, verdict);
        }
    }
    // Names are an opt-in (`signals.names: on`), off by default: measured on.
    let mut policy = builtin_policy("aam.user").unwrap();
    policy.signal_toggles.names = true;
    let mut groups: BTreeMap<String, Tally> = BTreeMap::new();
    let mut emit_file = emit.as_ref().map(|p| std::fs::File::create(p).expect("emit file"));
    let mut shown = 0usize;
    // (set, rule, class, words, sentence start) → [correct, wrong]
    let mut by_rule: BTreeMap<(String, &'static str, &'static str, usize, bool), [u64; 2]> = BTreeMap::new();
    // --context: (set, rule, class, sentence start, before, after, other entity) → [correct, wrong]
    type ContextKey = (String, &'static str, &'static str, bool, &'static str, &'static str, String);
    let mut by_context: BTreeMap<ContextKey, [u64; 2]> = BTreeMap::new();
    // --buckets: (set, rule, class, sentence start, bucket) → [correct, wrong]
    let mut by_bucket: BTreeMap<(String, &'static str, &'static str, bool, String), [u64; 2]> = BTreeMap::new();
    for file in &files {
        for line in std::fs::read_to_string(file).expect("set file").lines().filter(|l| !l.trim().is_empty()) {
            let item: Value = serde_json::from_str(line).expect("item JSON");
            let id = item["id"].as_str().unwrap_or("").to_string();
            let set = item["set"].as_str().unwrap_or("?").to_string();
            let lang = item["lang"].as_str().unwrap_or("?").to_string();
            let text = item["text"].as_str().unwrap_or("");
            let v = process_with_policy(text, &policy);
            let spans: Vec<(usize, usize)> = v.signals.iter().filter(|s| s.name == "sensitive.person").filter_map(|s| s.span).collect();
            let explained = explain_person_spans(text);
            if let Some(f) = emit_file.as_mut() {
                if !spans.is_empty() {
                    // The rule behind each span (diagnostics; the labelling sheet reads `spans` only).
                    let rules: Vec<&str> = spans
                        .iter()
                        .map(|&(s, e)| explained.iter().find(|&&(a, b, _, _)| a < e && s < b).map_or("?", |&(_, _, r, _)| r))
                        .collect();
                    let out = serde_json::json!({ "id": id, "set": set, "lang": lang, "text": text, "spans": spans, "rules": rules });
                    writeln!(f, "{out}").unwrap();
                }
            }
            let rule_of = |s: usize, e: usize| {
                explained.iter().find(|&&(a, b, _, _)| a < e && s < b).map_or(("?", "?"), |&(_, _, r, c)| (r, c))
            };
            let shape = |s: usize, e: usize| {
                let words = text[s..e].split_whitespace().count().min(3);
                let before = text[..s].trim_end_matches([' ', '"', '\'', '(', '*', '-', '#']);
                let start = before.is_empty() || before.ends_with(['.', '!', '?', ':', '\n']);
                // Diagnostics: a possessive right after the span ("Wendy's") counts as 10 words more.
                let possessive = text[e..].starts_with("'s") || text[e..].starts_with("’s");
                (words + if possessive { 10 } else { 0 }, start)
            };
            let gold: Option<Vec<Value>> = item["gold"].as_array().cloned();
            let mut t = Tally { items: 1, items_with_spans: u64::from(!spans.is_empty()), spans: spans.len() as u64, ..Tally::default() };
            let mut wrong = 0u64;
            let mut mentions: Vec<(Value, bool, bool)> = Vec::new();
            match &gold {
                Some(g) => {
                    let gs: Vec<(usize, usize)> =
                        g.iter().map(|m| (m["span"][0].as_u64().unwrap() as usize, m["span"][1].as_u64().unwrap() as usize)).collect();
                    for &(s, e) in &spans {
                        let label = labels.get(&(id.clone(), s, e)).copied().flatten();
                        let ok = label.unwrap_or_else(|| gs.iter().any(|&(a, b)| s < b && a < e));
                        let (words, start) = shape(s, e);
                        let (rule, class) = rule_of(s, e);
                        by_rule.entry((set.clone(), rule, class, words, start)).or_default()[usize::from(!ok)] += 1;
                        if context {
                            let other = item["other"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .find(|o| o["span"][0].as_u64().unwrap() < e as u64 && (s as u64) < o["span"][1].as_u64().unwrap())
                                .and_then(|o| o["type"].as_str())
                                .unwrap_or("-")
                                .to_string();
                            let key = (set.clone(), rule, class, start, word_before(text, s), word_after(text, e), other);
                            by_context.entry(key).or_default()[usize::from(!ok)] += 1;
                        }
                        if !cue_words.is_empty() {
                            let bucket = cue_label(text, s, e, &cue_words);
                            by_bucket.entry((set.clone(), rule, class, start, bucket)).or_default()[usize::from(!ok)] += 1;
                        } else if !buckets.is_empty() {
                            // A longer span: the labels of its words, joined.
                            let bucket = text[s..e]
                                .split_whitespace()
                                .map(|w| {
                                    let w = w.trim_end_matches(['\'', '’', ',', '.']);
                                    buckets.get(&gate_core::fold_name_key(w)).map_or("none", String::as_str)
                                })
                                .collect::<Vec<_>>()
                                .join("+");
                            by_bucket.entry((set.clone(), rule, class, start, bucket)).or_default()[usize::from(!ok)] += 1;
                        }
                        if ok {
                            t.spans_correct += 1;
                        } else {
                            t.spans_wrong += 1;
                            wrong += 1;
                            if shown < errors {
                                shown += 1;
                                println!("FP {set} {id}: {:?} in {:?}", &text[s..e], text);
                            }
                        }
                    }
                    for (m, &(a, b)) in g.iter().zip(&gs) {
                        let full = letters(text, a, b).iter().all(|&i| spans.iter().any(|&(s, e)| s <= i && i < e));
                        let partial = spans.iter().any(|&(s, e)| s < b && a < e);
                        if !full && shown < errors {
                            shown += 1;
                            println!("FN {set} {id} ({}): {:?} in {:?}", m["kind"].as_str().unwrap_or(""), &text[a..b], text);
                        }
                        mentions.push((m.clone(), full, partial));
                    }
                }
                None => {
                    for &(s, e) in &spans {
                        match labels.get(&(id.clone(), s, e)).copied().flatten() {
                            Some(true) => t.spans_correct += 1,
                            Some(false) => {
                                t.spans_wrong += 1;
                                wrong += 1;
                            }
                            None => t.spans_unjudged += 1,
                        }
                    }
                }
            }
            t.items_wrong = u64::from(wrong > 0);
            let family = item["family"].as_str().unwrap_or("");
            let pool = item["pool"].as_str().unwrap_or("");
            let mut keys = vec![set.to_string(), format!("{set} / {lang}")];
            if !family.is_empty() {
                keys.push(format!("{set} / family {family}"));
            }
            if !pool.is_empty() {
                keys.push(format!("{set} / {lang} / pool {pool}"));
            }
            for k in &keys {
                groups.entry(k.clone()).or_default().add(&t);
            }
            // Mention-level breakdowns (recall only).
            for (m, full, partial) in mentions {
                let mt = Tally { gold: 1, full: u64::from(full), partial: u64::from(partial), ..Tally::default() };
                for k in &keys {
                    let g = groups.entry(k.clone()).or_default();
                    g.gold += mt.gold;
                    g.full += mt.full;
                    g.partial += mt.partial;
                }
                if let Some(kind) = m["kind"].as_str() {
                    groups.entry(format!("{set} / {lang} / kind {kind}")).or_default().add(&mt);
                }
                let r1 = m["kind"] == "full" && item["running"] == true && pool == "common" && m["given_in_lexicon"] == true;
                if r1 {
                    groups.entry(format!("R1 {set} / {lang}")).or_default().add(&mt);
                }
            }
        }
    }
    println!("{}", header());
    for (k, t) in &groups {
        println!("{}", row(k, t));
    }
    if !by_rule.is_empty() {
        println!("\n{:<28} {:>5} {:>6} {:>6} {:>6} {:>8} {:>6}", "set (gold-judged spans)", "rule", "class", "words", "start", "correct", "wrong");
        for ((set, rule, class, words, start), [ok, wrong]) in &by_rule {
            let words = match *words {
                w if w >= 10 => format!("{}'s", (w - 10).min(3)),
                w if w >= 3 => "3+".to_string(),
                w => w.to_string(),
            };
            println!("{set:<28} {rule:>5} {class:>6} {words:>6} {:>6} {ok:>8} {wrong:>6}", if *start { "yes" } else { "no" });
        }
    }
    if !by_context.is_empty() {
        println!(
            "\n{:<28} {:>5} {:>6} {:>6} {:>7} {:>7} {:>6} {:>8} {:>6}",
            "set (context)", "rule", "class", "start", "before", "after", "other", "correct", "wrong"
        );
        for ((set, rule, class, start, before, after, other), [ok, wrong]) in &by_context {
            println!(
                "{set:<28} {rule:>5} {class:>6} {:>6} {before:>7} {after:>7} {other:>6} {ok:>8} {wrong:>6}",
                if *start { "yes" } else { "no" }
            );
        }
    }
    if !by_bucket.is_empty() {
        println!("\n{:<28} {:>5} {:>6} {:>6} {:>12} {:>8} {:>6}", "set (bucket)", "rule", "class", "start", "bucket", "correct", "wrong");
        for ((set, rule, class, start, bucket), [ok, wrong]) in &by_bucket {
            println!("{set:<28} {rule:>5} {class:>6} {:>6} {bucket:>12} {ok:>8} {wrong:>6}", if *start { "yes" } else { "no" });
        }
    }
    if let Some(p) = json_out {
        let summary: BTreeMap<&String, Value> = groups
            .iter()
            .map(|(k, t)| {
                let judged = t.spans_correct + t.spans_wrong;
                let (lo, hi) = wilson(t.spans_correct, judged);
                (
                    k,
                    serde_json::json!({
                        "items": t.items, "items_with_spans": t.items_with_spans, "items_wrong": t.items_wrong,
                        "spans": t.spans, "spans_correct": t.spans_correct, "spans_wrong": t.spans_wrong,
                        "spans_unjudged": t.spans_unjudged, "precision_wilson95": [lo, hi],
                        "gold": t.gold, "full_cover": t.full, "partial": t.partial,
                    }),
                )
            })
            .collect();
        std::fs::write(p, serde_json::to_string_pretty(&summary).unwrap() + "\n").expect("write summary");
    }
}
