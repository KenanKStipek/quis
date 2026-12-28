//! What `quis circuit explain` prints (docs/aam-plugin.md §8.1), as facts the lint and the
//! specialiser established: each step numbered, floor or optional by its provider, the provider's
//! catalogue sentence, the conditions (a model condition in words built from its parse, never the
//! document's text), the paths and the steps each runs. A step's own `description` is its author's,
//! kept apart ([`Node::Step::author`]): the lint has checked it (at most 1 KiB, no control or format
//! character), but nothing about it is a fact.

use electricity_value::Value;

use crate::floor;
use crate::model::ModelExpr;

/// One effect of a circuit, numbered as `explain` prints it: top-level `1`, `2`, …; the effects of
/// a condition's branches (then, then else) or of a group under its number, `6.1`, `6.2`, ….
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Step {
        number: String,
        name: Option<String>,
        provider: &'static str,
        /// The configured name its data param holds (a set, a pack, a stricter policy).
        data: Option<String>,
        floor: bool,
        /// The author's description: printed as "author's note", never as a fact.
        author: Option<String>,
    },
    Condition {
        number: String,
        name: Option<String>,
        /// A model condition, read natively; `None`: a condition on the steps' findings.
        model: Option<ModelExpr>,
        author: Option<String>,
        then: Vec<Node>,
        otherwise: Vec<Node>,
    },
    /// A `dynamic`: its effects, in order.
    Group { number: String, name: Option<String>, author: Option<String>, effects: Vec<Node> },
}

impl Node {
    pub fn number(&self) -> &str {
        match self {
            Node::Step { number, .. } | Node::Condition { number, .. } | Node::Group { number, .. } => number,
        }
    }

    /// A condition's branches, then before else; a group's effects; nothing for a step.
    pub fn branches(&self) -> Vec<Node> {
        match self {
            Node::Step { .. } => Vec::new(),
            Node::Condition { then, otherwise, .. } => then.iter().chain(otherwise).cloned().collect(),
            Node::Group { effects, .. } => effects.clone(),
        }
    }
}

/// What each step checks or does, in one plain sentence (the step catalogue).
pub fn catalogue(provider: &str) -> &'static str {
    match provider {
        floor::JUDGE => "Judges the whole segment in one step, exactly as the fixed pipeline does.",
        floor::PREPARE => "Normalises the text (NFKC, invisible characters stripped) and keeps the map back to the text as sent.",
        floor::SECRETS => {
            "Finds private data: keys and tokens, passwords, e-mail addresses, phone numbers, cards, IBANs, your default \
             custom terms, and personal names when the policy turns them on; overlapping or touching matches are replaced as one span."
        }
        floor::INJECTION => {
            "Looks for instruction overrides, fake role and system markers, hidden comments and system-prompt probes, also in \
             look-alike letters (on the hosted gate also with a rule pack, if it has one for the target model)."
        }
        floor::ENCODED => "Decodes base64, hex and escapes, and flags a decoded payload that reads as an attack.",
        floor::STATISTICAL => "Flags text that doesn't read like a prompt: entropy, mixed scripts and look-alikes, repetition, length.",
        floor::NAMES => "Turns personal-name detection on for this segment, whatever the policy says.",
        floor::TERMS => "Finds a named custom-term set's terms and obfuscates them (restored in the reply), in one span with any private data they touch.",
        floor::PACK => "Runs a named rule pack's rules on the text and its look-alike copies, within the pack's caps.",
        floor::TIGHTEN => "Decides with a stricter policy too: it can only raise an action.",
        floor::DECIDE => "Scores the findings and picks the policy's action (thresholds, overrides, critical signals), never below the floor's own.",
        floor::ENFORCE => {
            "Rejects, or censors, redacts or obfuscates each finding in the text as sent (placeholders restored in the reply), \
             and returns the verdict."
        }
        _ => "",
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_dict().and_then(|d| d.get(&Value::from(key)))
}

fn text(v: &Value, key: &str) -> Option<String> {
    get(v, key).and_then(Value::as_str).map(str::to_string)
}

/// The outline of a lint-clean document: `models` is the lint's model conditions in document
/// order (the walk reads them in the same order).
pub(crate) fn outline(document: &Value, models: &[ModelExpr]) -> Vec<Node> {
    fn list(effects: &[Value], prefix: &str, start: usize, models: &mut std::slice::Iter<'_, ModelExpr>) -> Vec<Node> {
        let mut out = Vec::new();
        for (i, effect) in effects.iter().enumerate() {
            let number = if prefix.is_empty() { format!("{}", start + i) } else { format!("{prefix}.{}", start + i) };
            let name = text(effect, "name");
            let author = text(effect, "description");
            match get(effect, "type").and_then(Value::as_str) {
                Some("tool") => {
                    let provider = get(effect, "provider").and_then(Value::as_str).unwrap_or_default();
                    let provider = crate::PROVIDERS.iter().find(|p| **p == provider).copied().unwrap_or("");
                    let data = floor::data_param(provider).and_then(|(key, _)| get(effect, "params").and_then(|p| text(p, key)));
                    out.push(Node::Step { number, name, provider, data, floor: floor::is_floor(provider), author });
                }
                Some("if") => {
                    let expr = get(effect, "if").and_then(|c| text(c, "expr")).unwrap_or_default();
                    let model = crate::model::parse_condition(&expr).map(|_| models.next().cloned()).unwrap_or(None);
                    let then = get(effect, "then").and_then(Value::as_list).unwrap_or_default();
                    let otherwise = get(effect, "else").and_then(Value::as_list).unwrap_or_default();
                    let then_nodes = list(then, &number, 1, models);
                    let else_nodes = list(otherwise, &number, then.len() + 1, models);
                    out.push(Node::Condition { number, name, model, author, then: then_nodes, otherwise: else_nodes });
                }
                _ => {
                    let effects = get(effect, "effects").and_then(Value::as_list).unwrap_or_default();
                    let nodes = list(effects, &number, 1, models);
                    out.push(Node::Group { number, name, author, effects: nodes });
                }
            }
        }
        out
    }
    let effects = get(document, "effects").and_then(Value::as_list).unwrap_or_default();
    list(effects, "", 1, &mut models.iter())
}

/// The numbers of the steps a path runs, in order: model conditions followed as the path's
/// outcomes say (each by its index in document order); a signal condition's steps all listed (they
/// may run).
pub(crate) fn path_numbers(nodes: &[Node], outcomes: &[(usize, bool)]) -> Vec<String> {
    fn walk(nodes: &[Node], outcomes: &[(usize, bool)], next: &mut usize, out: &mut Vec<String>) {
        for n in nodes {
            match n {
                Node::Step { number, .. } => out.push(number.clone()),
                Node::Condition { model: Some(_), then, otherwise, .. } => {
                    let i = *next;
                    *next += 1;
                    let taken = outcomes.iter().find(|(c, _)| *c == i).map(|(_, t)| *t);
                    // Number the conditions in both branches, in document order, whichever is taken.
                    let mut ignore = Vec::new();
                    match taken {
                        Some(true) => {
                            walk(then, outcomes, next, out);
                            walk(otherwise, outcomes, next, &mut ignore);
                        }
                        Some(false) => {
                            walk(then, outcomes, next, &mut ignore);
                            walk(otherwise, outcomes, next, out);
                        }
                        None => {
                            walk(then, outcomes, next, &mut ignore);
                            walk(otherwise, outcomes, next, &mut ignore);
                        }
                    }
                }
                Node::Condition { then, otherwise, .. } => {
                    walk(then, outcomes, next, out);
                    walk(otherwise, outcomes, next, out);
                }
                Node::Group { effects, .. } => walk(effects, outcomes, next, out),
            }
        }
    }
    let mut out = Vec::new();
    walk(nodes, outcomes, &mut 0, &mut out);
    out
}
