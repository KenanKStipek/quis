//! `quis circuit explain <file> [--model <m>] [--endpoint <e>] [--json]` (docs/aam-plugin.md
//! §8.1): a numbered, plain-language summary of a circuit for people and AIs reading it. What each
//! step checks (its provider's catalogue sentence), which steps are the floor, the conditions, the
//! paths and the steps each runs: facts the lint and the specialiser established, nothing else. A
//! step's own `description` is its author's, printed indented as "author's note" (in `--json`, its
//! own `author_description` field). From the configuration, read as quis's start reads it (the
//! global options, `QUIS_CONFIG`, else the default file): the names a circuit uses, a pack's rule
//! and calibrated match counts, a set's term count; never a term's value or a rule's pattern. The
//! file stands in for the configuration's own circuit, which is never read (`circuit.mode` and
//! `circuit.path` don't matter here). It runs the pre-load check and the lint first and prints
//! nothing else for a document they refuse.
//!
//! Exit 0 for a valid circuit quis would start with, 11 for an invalid one (the problems as
//! `quis circuit check` prints them), a configuration quis's start refuses (for any circuit), or
//! one the configuration can't run (a name it doesn't define, a path over the limit), after the
//! explanation.

use std::collections::BTreeMap;
use std::path::Path;

use aam_core::circuit::estimate::{DenseLine, PathEstimate, STEPS_LIMIT};
use aam_core::circuit::explain::{catalogue, Node};
use aam_core::circuit::model::Input;
use aam_core::circuit::{floor, Circuit, Kind, StepData, ADDED_P50_LIMIT};
use serde_json::{json, Value};

/// What the configuration says of the circuit's data.
pub(crate) struct Facts {
    pub data: StepData,
    /// The configuration's policies turn personal names on.
    pub names_on: bool,
    pub rules: BTreeMap<String, usize>,
    pub problems: Vec<String>,
    /// Why the circuit can't be estimated with this configuration, when it can't.
    pub unestimated: &'static str,
}

const LACKS_A_NAME: &str = "the configuration lacks a name the circuit uses";

pub fn exec(file: &Path, model: Option<&str>, endpoint: Option<&str>, as_json: bool, overrides: &crate::config::Overrides) -> i32 {
    // The lint first: nothing of a refused document is printed.
    let circuit = match crate::config::compile_circuit(file) {
        Ok(c) => c,
        Err(problems) => {
            let n = problems.len();
            eprintln!("quis: the circuit is invalid ({n} {}); quis would refuse to start with it:", if n == 1 { "problem" } else { "problems" });
            for p in problems {
                eprintln!("  - {p}");
            }
            return super::EXIT_USAGE;
        }
    };
    let endpoint = match endpoint {
        Some(e) if aam_core::circuit::model::endpoint_label_ok(e) => Some(e.to_string()),
        Some(_) => {
            eprintln!("quis: --endpoint must be a label of [a-z0-9._-], at most 32 bytes (e.g. local)");
            return super::EXIT_USAGE;
        }
        None => None,
    };
    let facts = facts(&circuit, overrides);
    let estimates = circuit.estimates_for(&facts.data, facts.names_on).ok();
    let dense = circuit.dense_lines(&facts.data, facts.names_on).ok();
    let mut problems = facts.problems.clone();
    if estimates.is_some() {
        let why = match circuit.kind() {
            Kind::Steps => crate::config::over_the_limit(&circuit, &facts.data, facts.names_on),
            Kind::Whole => crate::config::over_the_estimate(&circuit).into_iter().collect(),
        };
        problems.extend(why.into_iter().map(|why| format!("circuit.path: {why}")));
    }
    let request = (model.is_some() || endpoint.is_some()).then(|| request(&circuit, model, endpoint.as_deref()));
    if as_json {
        println!("{}", serde_json::to_string_pretty(&to_json(&circuit, &facts, estimates.as_deref(), dense.as_deref(), request.as_ref(), &problems)).unwrap_or_default());
    } else {
        for line in text(&circuit, &facts, estimates.as_deref(), dense.as_deref(), request.as_ref()) {
            println!("{line}");
        }
    }
    if problems.is_empty() {
        super::EXIT_ALLOW
    } else {
        let n = problems.len();
        eprintln!("quis: quis won't start with this circuit and configuration ({n} {}):", if n == 1 { "problem" } else { "problems" });
        for p in problems {
            eprintln!("  - {}", crate::config::shown_problem(&p));
        }
        super::EXIT_USAGE
    }
}

/// The configuration's problems for any circuit, as quis's start reads it with `overrides`, and
/// its data for the circuit's names (a step-by-step circuit's only).
pub(crate) fn facts(circuit: &Circuit, overrides: &crate::config::Overrides) -> Facts {
    let none = || Facts { data: StepData::default(), names_on: false, rules: BTreeMap::new(), problems: Vec::new(), unestimated: LACKS_A_NAME };
    // The file stands in for the configuration's own circuit, which is never read: refused (over the
    // limit, say), it would refuse the configuration this circuit is estimated with.
    let config = match crate::config::Config::load(&crate::config::Overrides { without_circuit: true, ..overrides.clone() }) {
        Ok(c) => c,
        Err(e) => {
            let problems = e.0.into_iter().map(|p| format!("the configuration: {p}")).collect();
            return Facts { problems, unestimated: "the configuration is refused (its problems are listed below)", ..none() };
        }
    };
    if circuit.kind() != Kind::Steps {
        return Facts { names_on: config.names, ..none() };
    }
    let (data, rules, mut problems, unestimated) = match config.step_data_for(circuit) {
        Ok((data, rules)) => (data, rules, Vec::new(), LACKS_A_NAME),
        Err(problems) => (StepData::default(), BTreeMap::new(), problems, "the data it names doesn't load (the problems are listed below)"),
    };
    if problems.is_empty() {
        let bases = [&config.user_policy, &config.document_policy].map(|id| gate_core::builtin_policy(id));
        if let [Some(user), Some(document)] = &bases {
            problems.extend(circuit.check_data(&data, &[user, document]).into_iter().map(|p| format!("circuit.path: {p}")));
        }
    }
    Facts { data, names_on: config.names, rules, problems, unestimated }
}

/// A request's inputs as a run holds them, and the path they take.
struct Request {
    model: String,
    model_note: String,
    endpoint: String,
    endpoint_note: String,
    path: usize,
}

fn request(circuit: &Circuit, model: Option<&str>, endpoint: Option<&str>) -> Request {
    // A provider is never guessed from a bare model name (no endpoint names one here).
    let normalised = model.and_then(|m| aam_core::hosted::target_model("", m));
    let model_note = match (model, &normalised) {
        (_, Some(_)) => String::new(),
        (Some(m), None) if aam_core::hosted::target_model("openai", m).is_some() => {
            format!(" (unknown; name the provider, e.g. --model openai/{})", m.trim().to_ascii_lowercase())
        }
        (Some(_), None) => " (unknown: not a model id)".into(),
        (None, None) => " (unknown)".into(),
    };
    let endpoint = endpoint.unwrap_or_default().to_string();
    let endpoint_note = if endpoint.is_empty() { " (unknown: treated as outside your control)".into() } else { String::new() };
    let model = normalised.unwrap_or_default();
    let chosen = circuit.path_for(&model, &endpoint);
    let path = circuit.paths().iter().position(|p| p.label() == chosen.label()).unwrap_or(0);
    Request { model, model_note, endpoint, endpoint_note, path }
}

/// `1-5, 6.1, 7-8`: consecutive top-level numbers as ranges.
fn ranges(numbers: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut run: Option<(u32, u32)> = None;
    let flush = |run: &mut Option<(u32, u32)>, out: &mut Vec<String>| {
        if let Some((a, b)) = run.take() {
            out.push(if a == b { a.to_string() } else { format!("{a}-{b}") });
        }
    };
    for n in numbers {
        match n.parse::<u32>() {
            Ok(k) => match run {
                Some((a, b)) if k == b + 1 => run = Some((a, k)),
                _ => {
                    flush(&mut run, &mut out);
                    run = Some((k, k));
                }
            },
            Err(_) => {
                flush(&mut run, &mut out);
                out.push(n.clone());
            }
        }
    }
    flush(&mut run, &mut out);
    out.join(", ")
}

fn flatten(nodes: &[Node], out: &mut Vec<Node>) {
    for n in nodes {
        out.push(n.clone());
        flatten(&n.branches(), out);
    }
}

/// A step's data, with the configuration's counts (names and counts only).
fn data_facts(provider: &str, data: Option<&str>, facts: &Facts) -> String {
    let Some(name) = data else { return String::new() };
    let counts = match provider {
        floor::PACK => match facts.data.pack(name) {
            Some(p) => {
                let rules = facts.rules.get(name).copied().unwrap_or(0);
                let cut = p.calibrated_cut_rules();
                let cut = if cut > 0 { format!("; {} cut on a calibration text", counted(cut, "rule")) } else { String::new() };
                let slowest = if crate::config::SlowestMatcher::of(name, &facts.data, facts.names_on).is_some() { "; mostly the regex engine's slowest matcher, below" } else { "" };
                format!(" ({}; {}{cut}{slowest})", counted(rules, "rule"), counted(p.calibrated_matches(), "calibrated match"))
            }
            None => " (not configured)".into(),
        },
        floor::TERMS => match facts.data.set(name) {
            Some(s) => format!(" ({})", counted(s.terms().len(), "term")),
            None => " (not configured)".into(),
        },
        _ if gate_core::builtin_policy(name).is_none() => " (not a built-in policy)".into(),
        _ => String::new(),
    };
    format!(" {name}{counts}")
}

fn condition_words(model: &Option<aam_core::circuit::model::ModelExpr>) -> (String, String) {
    match model {
        Some(m) => {
            let what = match (m.reads(Input::Model), m.reads(Input::Endpoint)) {
                (true, true) => "the target model and endpoint",
                (false, true) => "the endpoint",
                _ => "the target model",
            };
            (m.describe(), format!("a condition on {what}, resolved when quis starts"))
        }
        None => ("a condition on the steps' findings".into(), "evaluated on every segment".into()),
    }
}

fn outline_lines(nodes: &[Node], indent: usize, top: bool, facts: &Facts, out: &mut Vec<String>) {
    let pad = " ".repeat(indent);
    for n in nodes {
        match n {
            Node::Step { number, name, provider, data, floor, author } => {
                let label = if top { format!("{number}.") } else { number.clone() };
                let name = name.as_deref().map(|n| format!("{n}: ")).unwrap_or_default();
                let kind = if *floor { " (floor)" } else { "" };
                out.push(format!("{pad}{label} {name}{provider}{}{kind}", data_facts(provider, data.as_deref(), facts)));
                let detail = " ".repeat(indent + label.len() + 1);
                out.push(format!("{detail}{}", catalogue(provider)));
                if let Some(a) = author {
                    out.push(format!("{detail}author's note: {}", one_line(a)));
                }
            }
            Node::Condition { number, name, model, author, then, otherwise } => {
                let label = if top { format!("{number}.") } else { number.clone() };
                let name = name.as_deref().map(|n| format!("{n}: ")).unwrap_or_default();
                let (what, how) = condition_words(model);
                out.push(format!("{pad}{label} {name}if {what} ({how})"));
                let branch = " ".repeat(indent + 3);
                if let Some(a) = author {
                    out.push(format!("{branch}author's note: {}", one_line(a)));
                }
                out.push(format!("{branch}then:"));
                outline_lines(then, indent + 5, false, facts, out);
                if !otherwise.is_empty() {
                    out.push(format!("{branch}else:"));
                    outline_lines(otherwise, indent + 5, false, facts, out);
                }
            }
            Node::Group { number, name, author, effects } => {
                let label = if top { format!("{number}.") } else { number.clone() };
                let name = name.as_deref().map(|n| format!("{n}: ")).unwrap_or_default();
                out.push(format!("{pad}{label} {name}in order:"));
                if let Some(a) = author {
                    out.push(format!("{}author's note: {}", " ".repeat(indent + 3), one_line(a)));
                }
                outline_lines(effects, indent + 5, false, facts, out);
            }
        }
    }
}

/// `n` of a thing, singular for one.
fn counted(n: usize, thing: &str) -> String {
    match (n, thing.ends_with("ch")) {
        (1, _) => format!("1 {thing}"),
        (_, true) => format!("{n} {thing}es"),
        _ => format!("{n} {thing}s"),
    }
}

/// An author's description on one line (the lint allows lines and tabs in it).
fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A path's conditions in words.
fn path_words(circuit: &Circuit, index: usize) -> String {
    let path = &circuit.paths()[index];
    let models = circuit.model_conditions();
    let words: Vec<String> = path
        .outcomes()
        .iter()
        .map(|&(i, taken)| match taken {
            true => models[i].describe(),
            false => format!("not ({})", models[i].describe()),
        })
        .collect();
    let mut out = if words.is_empty() { "every request".to_string() } else { words.join("; ") };
    if circuit.paths().len() > 1 && path.label() == circuit.unknown_path().label() {
        out.push_str("  (any other model or endpoint, or unknown: the unknown path)");
    }
    out
}

fn micros(d: std::time::Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn names_line(circuit: &Circuit) -> String {
    let mut steps = Vec::new();
    let mut all = Vec::new();
    flatten(circuit.outline(), &mut all);
    for n in &all {
        if let Node::Step { number, provider, .. } = n {
            if *provider == floor::NAMES {
                steps.push(number.clone());
            }
        }
    }
    // Prose at its costliest kind (clean, typographic, varied, each fresh too), and name-dense text
    // (repeated or fresh).
    let names = aam_core::circuit::estimate::NAMES;
    let (prose, dense) = ([1, 6, 8, 9, 10].map(|c| names[c]).into_iter().fold(0.0, f64::max) / 1e3, names[4].max(names[14]) / 1e3);
    if steps.is_empty() {
        format!(
            "Personal names: not turned on by this circuit (am_names would add about {prose:.1} ms per 10 KB of prose, \
             {dense:.1} ms of name-dense text: the policy's own cost, not counted against the limit)."
        )
    } else {
        format!(
            "Personal names: turned on by step {} (am_names): about {prose:.1} ms per 10 KB of prose, {dense:.1} ms of \
             name-dense text, the policy's own cost, not counted against the limit.",
            steps.join(", ")
        )
    }
}

fn floor_numbers(circuit: &Circuit) -> Vec<String> {
    let mut all = Vec::new();
    flatten(circuit.outline(), &mut all);
    all.iter()
        .filter_map(|n| match n {
            Node::Step { number, floor: true, .. } => Some(number.clone()),
            _ => None,
        })
        .collect()
}

fn limit(circuit: &Circuit) -> std::time::Duration {
    if circuit.kind() == Kind::Steps {
        STEPS_LIMIT
    } else {
        ADDED_P50_LIMIT
    }
}

/// Where a run's `target_endpoint` comes from, for a circuit that reads it.
const ENDPOINT_SOURCES: &str = "target_endpoint is where quis sends the text, which the request can't write: anthropic or openai \
     for their own hosts, whatever a label says; else the label your configuration gives that route's upstream \
     (upstream.anthropic.provider, upstream.openai.provider, or upstream.provider for the one upstream that isn't \
     first-party); else unknown. The Claude Code hook, the mod's sidecar and quis pipe wrapping claude give anthropic \
     (pipe refuses another --endpoint for claude); quis pipe gives its --endpoint for any other command.";

/// The packs the circuit names whose charge is mostly the regex engine's slowest matcher, by name.
fn slowest_matchers(circuit: &Circuit, facts: &Facts) -> Vec<crate::config::SlowestMatcher> {
    circuit.names().packs.iter().filter_map(|name| crate::config::SlowestMatcher::of(name, &facts.data, facts.names_on)).collect()
}

/// Why a pack is charged mostly the slowest matcher, and what to do, in full.
fn slowest_words(s: &crate::config::SlowestMatcher) -> [String; 2] {
    [
        format!(
            "the pack {}: its rule {} holds a Unicode word boundary (\\b). Where a non-ASCII character (one curly apostrophe or dash \
             is enough) sits next to what its rules read, the regex engine's fast matcher gives up and its slowest matcher steps \
             every rule through the whole text: +{:.0} µs of its +{:.0} µs per 10 KB on {}.",
            s.pack, s.rule, s.slowest_us, s.us, s.class
        ),
        "To keep the fast matcher, write (?-u:\\b), an ASCII word edge, where an edge between ASCII characters is meant (IDs, codes, \
         English words). (?-u:\\b) is the regex crate's spelling; Python's re spells it (?a:\\b)."
            .to_string(),
    ]
}

/// Each pack the circuit names: its charge on its costliest text kind and why, by how it is matched
/// (`am_circuit::estimate`), by name and counts only, never a pattern.
struct PackWhy {
    name: String,
    us: f64,
    class: &'static str,
    charge: aam_core::circuit::estimate::PackCharge,
    size: aam_core::circuit::estimate::PackSize,
    work: aam_core::circuit::packcost::Work,
}

fn pack_whys(circuit: &Circuit, facts: &Facts) -> Vec<PackWhy> {
    use aam_core::circuit::estimate;
    circuit
        .names()
        .packs
        .iter()
        .filter_map(|name| {
            let size = facts.data.pack_size(name)?;
            let c = estimate::costliest_pack_class(&size, facts.names_on);
            let charge = estimate::pack_charge(c, &size);
            Some(PackWhy { name: name.clone(), us: estimate::STEP_US + charge.total(), class: estimate::CLASSES[c], charge, size, work: size.work[c] })
        })
        .collect()
}

/// A pack's charge in words: "the pack P: +N µs per 10 KB at most (K): …".
fn pack_words(p: &PackWhy) -> String {
    let (k, w) = (&p.charge, &p.work);
    let mut why = vec![match (p.size.regex_rules, p.size.prefilter) {
        (0, _) => "no regex rules".to_string(),
        (_, true) => "its regex rules share a literal prefilter, so the fast matcher reads only around its candidates".to_string(),
        (_, false) => "its regex rules have no literal prefilter, so the fast matcher reads every byte".to_string(),
    }];
    why.push(format!("reading the text and its copies +{:.0} µs", k.base + k.scan));
    if k.built >= 1.0 {
        why.push(format!("the fast matcher builds {} states on fresh text +{:.0} µs", w.states, k.built));
    }
    if k.pike >= 1.0 {
        why.push(format!(
            "on {} of {} texts, each with a non-ASCII character, its Unicode word boundary sends the fast matcher's work to the slowest matcher (one occurrence of its words next to such a character is enough), which steps {} NFA states +{:.0} µs",
            w.quits, w.texts, w.pike, k.pike
        ));
    }
    if k.fired >= 1.0 {
        why.push(format!("its rules that fire search for their spans +{:.0} µs", k.fired));
    }
    if k.signals >= 1.0 {
        why.push(format!("its signals +{:.0} µs", k.signals));
    }
    if w.capped {
        why.push(format!(
            "its count stopped at its cap (the fast matcher building a state at nearly every byte, or the slowest matcher's steps past {:.0} ms a text): charged at least +{:.0} µs",
            aam_core::circuit::estimate::CAPPED_US / 1e3,
            aam_core::circuit::estimate::CAPPED_US
        ));
    }
    format!("the pack {}: +{:.0} µs per 10 KB at most ({}): {}", p.name, p.us, p.class, why.join("; "))
}

/// A dense line in words: "on text full of its words, up to about X ms per 10 KB".
fn dense_words(d: &DenseLine) -> String {
    let what = if d.set { "the set" } else { "the pack" };
    format!("{what} {}: on text full of its words, up to about {:.1} ms per 10 KB", d.name, micros(d.added) / 1e3)
}

fn text(circuit: &Circuit, facts: &Facts, estimates: Option<&[PathEstimate]>, dense: Option<&[DenseLine]>, request: Option<&Request>) -> Vec<String> {
    let mut out = Vec::new();
    let (effects, _, _) = circuit.size();
    let conditions = circuit.model_conditions().len();
    let paths = circuit.paths().len();
    let conds = match conditions {
        0 => "no condition".to_string(),
        1 => "1 condition".to_string(),
        n => format!("{n} conditions"),
    };
    out.push(format!(
        "Circuit {} (sha256:{}…), {effects} effects; {conds} on the target model or endpoint, {paths} {}.",
        circuit.version().unwrap_or("unversioned"),
        &circuit.sha256()[..8],
        if paths == 1 { "path" } else { "paths" }
    ));
    let reads = |input: Input| circuit.model_conditions().iter().filter(|m| m.reads(input)).count();
    let read = |n: usize| match n {
        0 => "not read by this circuit".to_string(),
        1 => "read by 1 condition, resolved when quis starts".to_string(),
        n => format!("read by {n} conditions, resolved when quis starts"),
    };
    out.push(format!(
        "Inputs: segment (the segment's handle); target_model ({}); target_endpoint ({}).",
        read(reads(Input::Model)),
        read(reads(Input::Endpoint))
    ));
    if reads(Input::Endpoint) > 0 {
        out.push(ENDPOINT_SOURCES.into());
    }
    out.push(String::new());
    out.push("What it does, in order:".into());
    outline_lines(circuit.outline(), 2, true, facts, &mut out);
    out.push(String::new());
    out.push("Which steps run, by path:".into());
    for (i, p) in circuit.paths().iter().enumerate() {
        let label = if p.label().is_empty() { String::new() } else { format!("{}  ", p.label()) };
        out.push(format!("  {label}{}", path_words(circuit, i)));
        let est = estimates.and_then(|e| e.get(i)).map_or(format!("not estimated: {}", facts.unestimated), |e| {
            format!("est. +{:.0} µs per 10 KB on its costliest text kind ({})", micros(e.added), e.class)
        });
        out.push(format!("       steps {}; {est}", ranges(&circuit.path_steps(p))));
    }
    out.push(format!("The floor: steps {}, on every path, in order, with no condition.", ranges(&floor_numbers(circuit))));
    if let Some(r) = request {
        out.push(String::new());
        out.push(format!("target_model: \"{}\"{}", r.model, r.model_note));
        out.push(format!("target_endpoint: \"{}\"{}", r.endpoint, r.endpoint_note));
        let p = &circuit.paths()[r.path];
        let est = estimates.and_then(|e| e.get(r.path)).map_or(String::new(), |e| format!("; est. +{:.0} µs per 10 KB", micros(e.added)));
        let label = if p.label().is_empty() { "the circuit's one path".to_string() } else { format!("the path {}", p.label()) };
        out.push(format!("This request takes {label}: steps {}{est}", ranges(&circuit.path_steps(p))));
    }
    match circuit.unknown_path_warning() {
        Some(w) => out.push(format!("warning: {w}")),
        None if paths > 1 => {
            out.push(format!("The unknown path ({}) runs every optional step any other path runs (the conservative path).", circuit.unknown_path().label()))
        }
        None => {}
    }
    out.push(names_line(circuit));
    let limit = limit(circuit);
    let per = if circuit.kind() == Kind::Steps { "per 10 KB segment on the costliest text kind (prose, injections, secrets, names, each also fresh; prose and injections also typographic; varied and smart-quoted prose)" } else { "per segment" };
    match estimates.and_then(|e| e.iter().max_by_key(|p| p.added)) {
        Some(worst) => {
            let within = if worst.added > limit { "over" } else { "within" };
            out.push(format!("Estimated cost: at most +{:.0} µs {per}, {within} the limit of {} µs.", micros(worst.added), limit.as_micros()));
            if worst.added > limit {
                out.push("  quis won't start with this circuit: a path is over the limit on its costliest text kind (try it with quis circuit check --experiment).".into());
            }
            if paths > 1 {
                out.push(format!("  (the costliest path: {})", worst.label));
            }
        }
        None => out.push(format!("Estimated cost: not estimated: {}.", facts.unestimated)),
    }
    let whys = pack_whys(circuit, facts);
    if !whys.is_empty() {
        out.push("Each pack's charge, by how it is matched (with its step, on its costliest text kind):".into());
        for p in &whys {
            out.push(format!("  {}.", pack_words(p)));
        }
    }
    let slowest = slowest_matchers(circuit, facts);
    if !slowest.is_empty() {
        out.push("Charged mostly the regex engine's slowest matcher:".into());
        for s in &slowest {
            let [cause, fix] = slowest_words(s);
            out.push(format!("  {cause}"));
            out.push(format!("    {fix}"));
        }
    }
    if let Some(dense) = dense.filter(|d| !d.is_empty()) {
        out.push("Not charged: text full of a set's or a pack's own words, which the engine's caps bound, as without circuits:".into());
        for d in dense {
            out.push(format!("  {}.", dense_words(d)));
        }
    }
    out
}

fn to_json(circuit: &Circuit, facts: &Facts, estimates: Option<&[PathEstimate]>, dense: Option<&[DenseLine]>, request: Option<&Request>, problems: &[String]) -> Value {
    let mut all = Vec::new();
    flatten(circuit.outline(), &mut all);
    let steps: Vec<Value> = all
        .iter()
        .map(|n| match n {
            Node::Step { number, name, provider, data, floor: is_floor, author } => {
                let mut v = json!({
                    "number": number, "kind": "step", "name": name, "provider": provider, "floor": is_floor,
                    "checks": catalogue(provider), "data": data, "author_description": author,
                });
                if let Some(d) = data.as_deref() {
                    match *provider {
                        floor::PACK => {
                            v["configured"] = json!(facts.data.pack(d).is_some());
                            if let Some(p) = facts.data.pack(d) {
                                v["rules"] = json!(facts.rules.get(d).copied().unwrap_or(0));
                                v["calibrated_matches"] = json!(p.calibrated_matches());
                                v["calibrated_cut_rules"] = json!(p.calibrated_cut_rules());
                                v["unicode_word_boundary_rule"] = json!(p.unicode_word_boundary_rule());
                            }
                        }
                        floor::TERMS => {
                            v["configured"] = json!(facts.data.set(d).is_some());
                            if let Some(s) = facts.data.set(d) {
                                v["terms"] = json!(s.terms().len());
                            }
                        }
                        _ => v["configured"] = json!(gate_core::builtin_policy(d).is_some()),
                    }
                }
                v
            }
            Node::Condition { number, name, model, author, .. } => {
                let (what, how) = condition_words(model);
                json!({"number": number, "kind": "condition", "name": name, "condition": what, "resolved": how,
                       "model_condition": model.is_some(), "author_description": author})
            }
            Node::Group { number, name, author, .. } => json!({"number": number, "kind": "group", "name": name, "author_description": author}),
        })
        .collect();
    let paths: Vec<Value> = circuit
        .paths()
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let e = estimates.and_then(|e| e.get(i));
            json!({
                "label": p.label(), "identity": &**p.identity(), "conditions": path_words(circuit, i),
                "unknown": circuit.paths().len() > 1 && p.label() == circuit.unknown_path().label(),
                "steps": circuit.path_steps(p), "estimate_us": e.map(|e| micros(e.added).round()), "worst_class": e.map(|e| e.class), "names": e.map(|e| e.names),
            })
        })
        .collect();
    let worst = estimates.and_then(|e| e.iter().map(|p| micros(p.added).round()).reduce(f64::max));
    let mut v = json!({
        "circuit": {"version": circuit.version(), "sha256": circuit.sha256(), "identity": &**circuit.identity()},
        "kind": if circuit.kind() == Kind::Steps { "steps" } else { "whole" },
        "steps": steps,
        "paths": paths,
        "floor": floor_numbers(circuit),
        "estimate_us": worst,
        "limit_us": limit(circuit).as_micros() as u64,
        "names_line": names_line(circuit),
        "dense": dense.unwrap_or_default().iter().map(|d| json!({
            "kind": if d.set { "set" } else { "pack" }, "name": d.name, "up_to_us": micros(d.added).round(), "line": dense_words(d),
        })).collect::<Vec<_>>(),
        "packs": pack_whys(circuit, facts).iter().map(|p| json!({
            "pack": p.name, "charged_us": p.us.round(), "class": p.class, "prefilter": p.size.prefilter, "regex_rules": p.size.regex_rules,
            "parts_us": {"reading": (p.charge.base + p.charge.scan).round(), "states_built": p.charge.built.round(), "slowest_matcher": p.charge.pike.round(),
                         "fired_rules": p.charge.fired.round(), "signals": p.charge.signals.round(), "capped": p.charge.capped.round()},
            "capped": p.work.capped,
            "counts": {"texts": p.work.texts, "slowest_matcher_texts": p.work.quits, "fast_matcher_gave_up": p.work.dfa_quits, "slowest_matcher_steps": p.work.pike, "states_built": p.work.states},
            "line": pack_words(p),
        })).collect::<Vec<_>>(),
        "slowest_matcher": slowest_matchers(circuit, facts).iter().map(|s| json!({
            "pack": s.pack, "rule": s.rule, "charged_us": s.us.round(), "slowest_matcher_us": s.slowest_us.round(), "class": s.class, "lines": slowest_words(s),
        })).collect::<Vec<_>>(),
        "warnings": circuit.unknown_path_warning().into_iter().collect::<Vec<_>>(),
        "problems": problems.iter().map(|p| crate::config::shown_problem(p)).collect::<Vec<_>>(),
    });
    if let Some(r) = request {
        v["request"] = json!({"target_model": r.model, "target_endpoint": r.endpoint, "path": circuit.paths()[r.path].label()});
    }
    v
}

#[cfg(test)]
mod tests {
    use super::counted;

    #[test]
    fn counts_read_as_english() {
        assert_eq!(counted(1, "term"), "1 term");
        assert_eq!(counted(2, "term"), "2 terms");
        assert_eq!(counted(0, "calibrated match"), "0 calibrated matches");
        assert_eq!(counted(1, "rule"), "1 rule");
    }
}
