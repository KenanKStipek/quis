//! Per-path specialisation (docs/aam-plugin.md §5). A circuit's model conditions
//! ([`crate::model`]) are resolved when it loads: each reachable combination of their outcomes is
//! a *path*, and each path is the circuit with every model `if` replaced by the branch the path
//! takes, its effects spliced in place (an `if`'s branch writes to its parent's scope, so the state
//! paths every step reads are the same). Signal conditions stay. A run evaluates the model tests
//! natively on its two inputs and runs its path's program: routing costs a run nothing in
//! electricity.
//!
//! This is a transformation of the loaded, checked document ([`Value`]), never re-serialised and
//! re-read: the pre-load check covers what compiles, and inlining only removes nodes.

use electricity_value::Value;

use crate::floor;
use crate::model::ModelExpr;

/// The most paths a circuit may have: each is compiled when it loads.
pub const MAX_PATHS: usize = 16;
/// The most rule packs one path may run.
pub const MAX_PACKS_PER_PATH: usize = 8;
/// The most term sets one path may run.
pub const MAX_SETS_PER_PATH: usize = 8;

/// One path: the outcome of each model condition it reaches (by its index in document order), and
/// the document with every model `if` resolved.
pub(crate) struct PathDoc {
    pub outcomes: Vec<(usize, bool)>,
    pub document: Value,
}

/// The path's label: one character per model condition, in document order, `1` taken, `0` not,
/// `-` not reached (`1--`, `01-`, …); empty for a circuit with none.
pub fn label(outcomes: &[(usize, bool)], conditions: usize) -> String {
    (0..conditions)
        .map(|i| match outcomes.iter().find(|(c, _)| *c == i) {
            Some((_, true)) => '1',
            Some((_, false)) => '0',
            None => '-',
        })
        .collect()
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_dict().and_then(|d| d.get(&Value::from(key)))
}

fn is_model_if(effect: &Value, next: &mut usize) -> Option<usize> {
    let expr = get(effect, "if").and_then(|c| get(c, "expr")).and_then(Value::as_str)?;
    (get(effect, "type").and_then(Value::as_str) == Some("if") && crate::model::parse_condition(expr).is_some()).then(|| {
        let i = *next;
        *next += 1;
        i
    })
}

/// How many paths `list` has, counted without building them, no further than past [`MAX_PATHS`].
fn count(list: &[Value], next: &mut usize) -> usize {
    let mut total: usize = 1;
    for effect in list {
        let branches = |key: &str, next: &mut usize| match get(effect, key).and_then(Value::as_list) {
            Some(l) => count(l, next),
            None => 1,
        };
        let n = if is_model_if(effect, next).is_some() {
            branches("then", next).saturating_add(branches("else", next))
        } else {
            match get(effect, "type").and_then(Value::as_str) {
                Some("if") => branches("then", next).saturating_mul(branches("else", next)),
                Some("dynamic") => branches("effects", next),
                _ => 1,
            }
        };
        total = total.saturating_mul(n).min(usize::MAX / 2);
    }
    total
}

/// One path through a list: each model condition's outcome (its index, taken or not), and the
/// effects that run.
type Expanded = (Vec<(usize, bool)>, Vec<Value>);

/// Every path of `list`: its outcomes and its effects.
fn expand(list: &[Value], next: &mut usize) -> Vec<Expanded> {
    let mut paths: Vec<Expanded> = vec![(Vec::new(), Vec::new())];
    for effect in list {
        // The alternatives this effect stands for: outcomes and the effects it becomes.
        let alternatives: Vec<Expanded> = if let Some(i) = is_model_if(effect, next) {
            let mut out = Vec::new();
            for (key, taken) in [("then", true), ("else", false)] {
                let branch = get(effect, key).and_then(Value::as_list).unwrap_or_default();
                for (mut outcomes, effects) in expand(branch, next) {
                    outcomes.insert(0, (i, taken));
                    out.push((outcomes, effects));
                }
            }
            out
        } else {
            match get(effect, "type").and_then(Value::as_str) {
                Some("if") => {
                    let then = expand(get(effect, "then").and_then(Value::as_list).unwrap_or_default(), next);
                    let has_else = get(effect, "else").is_some();
                    let otherwise = expand(get(effect, "else").and_then(Value::as_list).unwrap_or_default(), next);
                    let mut out = Vec::new();
                    for (o1, t) in &then {
                        for (o2, e) in &otherwise {
                            let mut copy = effect.clone();
                            if let Some(d) = copy.as_dict_mut() {
                                d.insert(Value::from("then"), Value::List(t.clone()));
                                if has_else {
                                    d.insert(Value::from("else"), Value::List(e.clone()));
                                }
                            }
                            out.push(([o1.clone(), o2.clone()].concat(), vec![copy]));
                        }
                    }
                    out
                }
                Some("dynamic") => expand(get(effect, "effects").and_then(Value::as_list).unwrap_or_default(), next)
                    .into_iter()
                    .map(|(outcomes, effects)| {
                        let mut copy = effect.clone();
                        if let Some(d) = copy.as_dict_mut() {
                            d.insert(Value::from("effects"), Value::List(effects));
                        }
                        (outcomes, vec![copy])
                    })
                    .collect(),
                _ => vec![(Vec::new(), vec![effect.clone()])],
            }
        };
        let mut grown = Vec::with_capacity(paths.len() * alternatives.len());
        for (outcomes, effects) in &paths {
            for (more, added) in &alternatives {
                grown.push(([outcomes.clone(), more.clone()].concat(), [effects.clone(), added.clone()].concat()));
            }
        }
        paths = grown;
    }
    paths
}

/// The tools of `list` at any depth, by provider.
fn tools<'a>(list: &'a [Value], out: &mut Vec<&'a str>) {
    for effect in list {
        match get(effect, "type").and_then(Value::as_str) {
            Some("tool") => out.extend(get(effect, "provider").and_then(Value::as_str)),
            _ => {
                for key in ["then", "else", "effects"] {
                    if let Some(l) = get(effect, key).and_then(Value::as_list) {
                        tools(l, out);
                    }
                }
            }
        }
    }
}

/// Every path of a lint-clean `document` whose model conditions are `models` (document order), or
/// the caps' problems: at most [`MAX_PATHS`] paths, each with at most [`MAX_PACKS_PER_PATH`] packs
/// and [`MAX_SETS_PER_PATH`] term sets (an upper bound: those under signal conditions count too).
pub(crate) fn specialise(document: &Value, models: &[ModelExpr]) -> Result<Vec<PathDoc>, Vec<String>> {
    let effects = get(document, "effects").and_then(Value::as_list).unwrap_or_default();
    let n = count(effects, &mut 0);
    if n > MAX_PATHS {
        return Err(vec![format!("the circuit has {n} paths through its conditions on the target model or endpoint; at most {MAX_PATHS}")]);
    }
    let mut problems = Vec::new();
    let mut out = Vec::new();
    for (outcomes, effects) in expand(effects, &mut 0) {
        let mut providers = Vec::new();
        tools(&effects, &mut providers);
        let at = if models.is_empty() { String::new() } else { format!(" (the path {})", label(&outcomes, models.len())) };
        for (provider, cap, what) in [(floor::PACK, MAX_PACKS_PER_PATH, "rule packs"), (floor::TERMS, MAX_SETS_PER_PATH, "term sets")] {
            let k = providers.iter().filter(|p| **p == provider).count();
            if k > cap {
                problems.push(format!("a path runs {k} {what}; at most {cap}{at}"));
            }
        }
        let mut document = document.clone();
        if let Some(d) = document.as_dict_mut() {
            d.insert(Value::from("effects"), Value::List(effects));
        }
        out.push(PathDoc { outcomes, document });
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        problems.dedup();
        Err(problems)
    }
}
