//! The am lint: the deterministic profile and the cost caps a cleaning circuit must keep. Runs
//! on the loaded document, before
//! compiling; electricity's own refusal walker runs after compiling, as a second line, and any
//! error recorded in a run fails it, as a third ([`super::Circuit`]).
//!
//! Problems name paths, and keys, provider names and effect types from the document only when they
//! are short plain words; never values from a run, a condition's text, or a control character.
//!
//! **ASCII where a run reads the document.** What electricity parses or evaluates on every run is
//! ASCII: a condition (its lexer caches ASCII only: [`condition_cost`]), the step names, the
//! output's path, the params (exactly the segment's handle) and the fixed words (types, modes,
//! providers). The version, the circuit's identity, is printable ASCII. A description may hold any
//! text but control characters: it is compiled once and never read by a run.
//!
//! **The document's shape.** Before anything else walks the loaded document, the lint counts its
//! nodes ([`MAX_DOCUMENT_NODES`]; the pre-load check, [`super::events`], already counted them on
//! the event stream and refused every anchor and alias), and only then checks it against an exact
//! shape: the top-level keys, the interface (one input, `segment`; one output, `verdict`), the
//! effects (`tool`, `if`, `dynamic`), names, and every string's length. Nothing in a lint-clean
//! document is rendered: a step's `params` is exactly `{segment: {from: input.segment}}`, the
//! segment's handle (electricity renders every param as a template over the state before the
//! step starts, and copies what a `from:` names).
//!
//! **The cost of a condition.** The run's deadline is checked when a step starts, so it bounds
//! steps, not what a CEL condition costs between them; the lint bounds that, statically. A
//! condition is at most [`MAX_CONDITION_BYTES`], and its parse tree (`cel`'s own parser, the one
//! electricity evaluates with):
//! - calls only what [`CALLS`] lists (comparisons, logic, membership, an index, `size`,
//!   `contains`, `startsWith`, `endsWith`), and `+` on numbers; `matches`, conversions and
//!   anything `cel` adds later are refused;
//! - reads the state only at a step's value field, `state.<step>.value.signals`, `.action` or
//!   `.verdict` (any number of named steps deep), never the whole state, a step's node or its
//!   `meta`: each read is at most [`MAX_SHADOW_SIGNALS`](super::MAX_SHADOW_SIGNALS) names, or one
//!   short string;
//! - holds comprehensions (`all`, `exists`, `exists_one`/`existsOne`, `map`, `filter`) only one
//!   level deep, each over such a read, never over a literal, a range or a computed list;
//! - reads, in a comprehension's body, only that comprehension's own variables and literals,
//!   never the state.
//!
//! **One budget per circuit.** Over all of a circuit's conditions, the lint counts their nodes
//! ([`MAX_CONDITION_NODES`]: electricity parses a condition again on every evaluation; every `(`,
//! and every `!` and `-` the parser folds away, counts as one), their bytes
//! ([`MAX_CONDITIONS_BYTES`]: what the lexer pays for, whitespace, escapes and comments), the state
//! reads ([`MAX_STATE_READS`]), the comprehensions ([`MAX_COMPREHENSIONS`]) and the nodes their
//! bodies evaluate per element ([`MAX_LOOP_NODES`]), a list literal's items one by one. Each call
//! is linear in its operands, each read is at most 256 names and each comprehension loops at most
//! 256 times, so a circuit's conditions cost at most a fixed amount of work, whatever the text:
//! `tests/circuit_condition_cost.rs` measures the worst. A condition the parser can't read is
//! refused, never guessed at.

use cel::common::ast::{operators, EntryExpr, Expr, IdedExpr, LiteralValue};
use electricity_value::Value;

use super::floor::{self, Seen};
use super::model::{self, ModelExpr};
use super::{
    MAX_COMPREHENSIONS, MAX_CONDITIONS_BYTES, MAX_CONDITION_BYTES, MAX_CONDITION_NODES, MAX_DEPTH, MAX_DOCUMENT_NODES, MAX_EFFECTS, MAX_LOOP_NODES,
    MAX_NAME_BYTES, MAX_STATE_READS, MAX_TEXT_BYTES, MAX_VERSION_BYTES,
};

const TOP_LEVEL: &[&str] = &["version", "description", "interface", "effects"];
const INTERFACE_KEYS: &[&str] = &["inputs", "outputs"];
const INPUT_KEYS: &[&str] = &["type", "required", "description"];
const OUTPUT_KEYS: &[&str] = &["path", "type", "description"];
const TOOL_KEYS: &[&str] = &["type", "name", "provider", "params", "description", "on_error"];
const IF_KEYS: &[&str] = &["type", "name", "if", "then", "else", "description", "on_error"];
const CONDITION_KEYS: &[&str] = &["mode", "strict", "expr"];
const DYNAMIC_KEYS: &[&str] = &["type", "name", "effects", "description", "on_error", "flow"];
/// The longest output path, in bytes.
const MAX_PATH_BYTES: usize = 256;
/// What a condition may read of a step's value: the judge's output (`am_judge`).
const VALUE_FIELDS: &[&str] = &["signals", "action", "verdict"];
/// Names a step may not take: its own node's keys, the run's roots and CEL's root.
const RESERVED_NAMES: &[&str] = &["value", "meta", "input", "prime", "state"];
/// The most model conditions a circuit may hold: each doubles its paths at most.
pub const MAX_MODEL_CONDITIONS: usize = 8;

/// CEL's comprehension macros: each expands into a loop over its receiver.
const COMPREHENSIONS: &[&str] = &["all", "exists", "exists_one", "existsOne", "map", "filter"];

/// What a condition may call, each linear in its operands: `cel`'s comparison, logical,
/// conditional, membership and index operators (and `@not_strictly_false`, which its macros
/// expand into), `size` and the string tests. `+` is checked apart ([`Scope::plus_ok`]). Anything
/// else is refused: `matches` (a regex compiled on every call), conversions, and whatever `cel`
/// adds later.
const CALLS: &[&str] = &[
    operators::EQUALS,
    operators::NOT_EQUALS,
    operators::LESS,
    operators::LESS_EQUALS,
    operators::GREATER,
    operators::GREATER_EQUALS,
    operators::LOGICAL_AND,
    operators::LOGICAL_OR,
    operators::LOGICAL_NOT,
    operators::CONDITIONAL,
    operators::NOT_STRICTLY_FALSE,
    operators::IN,
    operators::INDEX,
    "size",
    "contains",
    "startsWith",
    "endsWith",
];

/// What a condition costs, as the lint counts it: towards the circuit's budget.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// Parse-tree nodes, a list literal's items one by one, and what the parser pays for without
    /// a node ([`parse_only`]).
    pub nodes: usize,
    /// State reads (`state.<step>.value.<field>`).
    pub reads: usize,
    /// Comprehensions.
    pub comprehensions: usize,
    /// Nodes the comprehensions evaluate per element (their loop conditions and steps).
    pub loop_nodes: usize,
    /// The condition's bytes.
    pub bytes: usize,
    /// Of [`Self::nodes`], what the parser pays for with no node of the tree ([`parse_only`]).
    pub parse_only: usize,
    /// Of [`Self::nodes`], those the parser reaches from the top of its grammar ([`descents`]): a
    /// list's items, a map's keys and values, a named call's arguments.
    pub descents: usize,
}

impl std::ops::AddAssign for Cost {
    fn add_assign(&mut self, other: Cost) {
        self.nodes += other.nodes;
        self.reads += other.reads;
        self.comprehensions += other.comprehensions;
        self.loop_nodes += other.loop_nodes;
        self.bytes += other.bytes;
        self.parse_only += other.parse_only;
        self.descents += other.descents;
    }
}

/// A condition as the lint reads it: why its cost is unbounded, if it is (every reason, each
/// once, by name only, never the condition's text), and what it costs towards the budget.
pub struct Condition {
    pub problems: Vec<String>,
    pub cost: Cost,
    /// A model condition (it tests only the target model or endpoint against literals), read
    /// natively.
    pub model: Option<ModelExpr>,
}

pub fn condition_cost(expr: &str) -> Condition {
    let refused = |why: String| Condition { problems: vec![why], cost: Cost::default(), model: None };
    if expr.len() > MAX_CONDITION_BYTES {
        return refused(format!("a condition is at most {MAX_CONDITION_BYTES} bytes"));
    }
    // electricity's lexer (antlr4rust's) caches its DFA for ASCII only: any other character, in a
    // string or a comment, is a whole simulation of the lexer's automaton on each of a condition's
    // two parses per evaluation (about 7.6 µs a character in a string, 2.2 in a comment, against
    // 0.01 for an ASCII byte; measured, release). A condition compares signal names, actions and
    // verdicts, which are ASCII, and CEL's escapes write any other character in ASCII.
    if !expr.is_ascii() {
        return refused(r"a condition is ASCII only (write any other character as a \u escape)".into());
    }
    let parsed = cel::parser::Parser::new().enable_optional_syntax(true).parse(expr);
    let Ok(tree) = parsed else {
        return refused("the condition could not be checked (it must parse as CEL, and has() takes a field selection)".into());
    };
    let mut found = Found::default();
    found.cost.parse_only = parse_only(expr);
    found.cost.nodes = nodes(&tree.expr) + found.cost.parse_only;
    found.cost.descents = descents(&tree.expr);
    found.cost.bytes = expr.len();
    // A condition on the target model or endpoint: model tests only, each one read towards the
    // budget, resolved when the circuit loads.
    let model = match model::classify(&tree.expr) {
        model::Kind::Signal => {
            cost(&tree.expr, &Scope::TOP, &mut found);
            None
        }
        model::Kind::Model(m) => {
            found.cost.reads = m.tests();
            Some(m)
        }
        model::Kind::Refused(why) => {
            found.problems.push(why);
            None
        }
    };
    found.problems.sort_unstable();
    found.problems.dedup();
    Condition { problems: found.problems.into_iter().map(str::to_string).collect(), cost: found.cost, model }
}

const NESTED: &str = "a comprehension (all, exists, exists_one, map, filter) inside another comprehension is not allowed";
const RANGE: &str = "a comprehension's range must be a path into the state, never a literal, a range or a computed list";
const CALL: &str = "a condition may call only ==, !=, <, <=, >, >=, &&, ||, !, ?:, in, an index, + on numbers, size, \
                    contains, startsWith, endsWith and the comprehension macros";
const BODY: &str = "a comprehension's body may read only its own variable and literals, never the state";
const READ: &str = "a condition reads the state only at a step's value field (state.<step>.value.signals, .action or \
                    .verdict), never the whole state, a step's node or its meta";
const SHADOW: &str = "a comprehension's variable may not be named state";

/// What a walk found.
#[derive(Default)]
struct Found {
    problems: Vec<&'static str>,
    cost: Cost,
}

/// Where a walk is.
struct Scope<'a> {
    /// Within a comprehension (its range or its body).
    inside: bool,
    /// In a comprehension's body: the only identifiers it may read (its variables). `None`: any.
    vars: Option<&'a [&'a str]>,
    /// In a comprehension's body: its accumulator, which its own step adds to.
    accu: Option<&'a str>,
}

impl Scope<'_> {
    const TOP: Scope<'static> = Scope { inside: false, vars: None, accu: None };

    /// `+` on numbers the lint can see are numbers, or a comprehension's own step adding to its
    /// accumulator (`@result + [x]`, `@result + 1`; no condition can name `@result`). Never on
    /// strings or lists of the condition's own: concatenation grows with its operands.
    fn plus_ok(&self, args: &[IdedExpr]) -> bool {
        let accu = |a: &IdedExpr| matches!((&a.expr, self.accu), (Expr::Ident(name), Some(accu)) if name == accu);
        args.first().is_some_and(accu) || args.iter().all(|a| is_number(&a.expr))
    }
}

/// A number the lint can see is one: a numeric literal, `size(…)`, or a `+` of those.
fn is_number(e: &Expr) -> bool {
    match e {
        Expr::Literal(LiteralValue::Int(_) | LiteralValue::UInt(_) | LiteralValue::Double(_)) => true,
        Expr::Call(call) if call.func_name == "size" => true,
        Expr::Call(call) if call.func_name == operators::ADD => call.target.is_none() && call.args.iter().all(|a| is_number(&a.expr)),
        _ => false,
    }
}

/// What electricity's parser pays for with no node of the tree: every `(` (a descent of the whole
/// grammar, as much as a node: 6 µs measured, release), and every `!` but a `!=`'s and every `-`
/// (the parser folds `!!x` and `--x` into `x`). Counted on the text, a string's characters
/// included: conservative, and no second lexer to keep in step with `cel`'s. Whitespace, escapes
/// and comments cost only the lexer, a byte at a time: [`MAX_CONDITIONS_BYTES`] bounds them.
fn parse_only(expr: &str) -> usize {
    let bytes = expr.as_bytes();
    bytes
        .iter()
        .enumerate()
        .filter(|&(i, &b)| b == b'(' || b == b'-' || b == b'!' && bytes.get(i + 1) != Some(&b'='))
        .count()
}

/// The nodes of `e`: every expression in its tree, a list's items and a map's keys and values
/// one by one.
fn nodes(e: &Expr) -> usize {
    1 + match e {
        Expr::Call(call) => call.target.iter().map(|t| nodes(&t.expr)).sum::<usize>() + call.args.iter().map(|a| nodes(&a.expr)).sum::<usize>(),
        Expr::Comprehension(c) => [&c.iter_range, &c.accu_init, &c.loop_cond, &c.loop_step, &c.result].iter().map(|x| nodes(&x.expr)).sum(),
        Expr::List(list) => list.elements.iter().map(|x| nodes(&x.expr)).sum(),
        Expr::Map(map) => map.entries.iter().map(|x| entry_nodes(&x.expr)).sum(),
        Expr::Struct(st) => st.entries.iter().map(|x| entry_nodes(&x.expr)).sum(),
        Expr::Select(select) => nodes(&select.operand.expr),
        Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => 0,
    }
}

/// The nodes of `e` the parser reaches from the top of its grammar, as it does a parenthesis's
/// inside: a list's items, a map's keys and values, a named call's arguments (an operator's
/// operands are reached from its own level). Each costs about as much again as a node (the
/// latency estimate's figures).
fn descents(e: &Expr) -> usize {
    match e {
        Expr::Call(call) => {
            let named = call.func_name.starts_with(|c: char| c.is_ascii_alphabetic());
            (if named { call.args.len() } else { 0 })
                + call.target.iter().map(|t| descents(&t.expr)).sum::<usize>()
                + call.args.iter().map(|a| descents(&a.expr)).sum::<usize>()
        }
        Expr::Comprehension(c) => [&c.iter_range, &c.accu_init, &c.loop_cond, &c.loop_step, &c.result].iter().map(|x| descents(&x.expr)).sum(),
        Expr::List(list) => list.elements.len() + list.elements.iter().map(|x| descents(&x.expr)).sum::<usize>(),
        Expr::Map(map) => {
            2 * map.entries.len()
                + map
                    .entries
                    .iter()
                    .map(|x| match &x.expr {
                        EntryExpr::MapEntry(m) => descents(&m.key.expr) + descents(&m.value.expr),
                        EntryExpr::StructField(f) => descents(&f.value.expr),
                    })
                    .sum::<usize>()
        }
        Expr::Struct(st) => {
            st.entries.len()
                + st.entries
                    .iter()
                    .map(|x| match &x.expr {
                        EntryExpr::MapEntry(m) => descents(&m.key.expr) + descents(&m.value.expr),
                        EntryExpr::StructField(f) => descents(&f.value.expr),
                    })
                    .sum::<usize>()
        }
        Expr::Select(select) => descents(&select.operand.expr),
        Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => 0,
    }
}

fn entry_nodes(e: &EntryExpr) -> usize {
    match e {
        EntryExpr::StructField(f) => nodes(&f.value.expr),
        EntryExpr::MapEntry(m) => nodes(&m.key.expr) + nodes(&m.value.expr),
    }
}

/// Walk `e` in `scope`.
fn cost(e: &Expr, scope: &Scope<'_>, found: &mut Found) {
    // A comprehension's range, then its body, which reads `vars` only; `per_element` is what it
    // evaluates for each element.
    let loop_over = |range: &Expr, vars: &[&str], accu: Option<&str>, body: &mut dyn Iterator<Item = &Expr>, per_element: usize, found: &mut Found| {
        found.cost.comprehensions += 1;
        found.cost.loop_nodes += per_element;
        if scope.inside {
            found.problems.push(NESTED);
        }
        if !is_path(range) {
            found.problems.push(RANGE);
        }
        if vars.contains(&"state") {
            found.problems.push(SHADOW);
        }
        cost(range, &Scope { inside: true, ..*scope }, found);
        let inner = Scope { inside: true, vars: Some(vars), accu };
        body.for_each(|b| cost(b, &inner, found));
    };
    match e {
        Expr::Comprehension(c) => {
            let mut vars = vec![c.iter_var.as_str(), c.accu_var.as_str()];
            vars.extend(c.iter_var2.as_deref());
            loop_over(
                &c.iter_range.expr,
                &vars,
                Some(&c.accu_var),
                &mut [&c.accu_init, &c.loop_cond, &c.loop_step, &c.result].into_iter().map(|b| &b.expr),
                nodes(&c.loop_cond.expr) + nodes(&c.loop_step.expr),
                found,
            )
        }
        // A macro the parser left as a call (one electricity's environment might expand) counts
        // as the comprehension it would be; its first argument names its variable.
        Expr::Call(call) if call.target.is_some() && COMPREHENSIONS.contains(&call.func_name.as_str()) => {
            let range = call.target.as_deref().map(|t| &t.expr).unwrap_or(&Expr::Unspecified);
            let var = match call.args.first().map(|a| &a.expr) {
                Some(Expr::Ident(name)) => name.as_str(),
                _ => "",
            };
            let per_element = call.args.iter().skip(1).map(|a| nodes(&a.expr)).sum();
            loop_over(range, &[var], None, &mut call.args.iter().skip(1).map(|a| &a.expr), per_element, found)
        }
        Expr::Call(call) => {
            let name = call.func_name.as_str();
            if !(CALLS.contains(&name) || name == operators::ADD && scope.plus_ok(&call.args)) {
                found.problems.push(CALL);
            }
            call.target.iter().for_each(|t| cost(&t.expr, scope, found));
            call.args.iter().for_each(|a| cost(&a.expr, scope, found));
        }
        Expr::List(list) => list.elements.iter().for_each(|x| cost(&x.expr, scope, found)),
        Expr::Map(map) => map.entries.iter().for_each(|x| entry(&x.expr, scope, found)),
        Expr::Struct(st) => st.entries.iter().for_each(|x| entry(&x.expr, scope, found)),
        // In a body, a selection reads its own variable (the body rule checks the root).
        Expr::Select(select) if scope.vars.is_some() => cost(&select.operand.expr, scope, found),
        Expr::Select(select) => match dotted(e) {
            Some(path) if value_field(&path) => found.cost.reads += 1,
            Some(_) => found.problems.push(READ),
            // A selection on something computed (an index, a call): walk what it selects from.
            None => cost(&select.operand.expr, scope, found),
        },
        Expr::Ident(name) => match scope.vars {
            Some(vars) if !vars.contains(&name.as_str()) => found.problems.push(BODY),
            Some(_) => {}
            // Outside a body, an identifier is a read of the whole state, or of something that
            // isn't the state: either way, not a step's value field.
            None => found.problems.push(READ),
        },
        Expr::Literal(_) | Expr::Unspecified => {}
    }
}

fn entry(e: &EntryExpr, scope: &Scope<'_>, found: &mut Found) {
    match e {
        EntryExpr::StructField(f) => cost(&f.value.expr, scope, found),
        EntryExpr::MapEntry(m) => {
            cost(&m.key.expr, scope, found);
            cost(&m.value.expr, scope, found);
        }
    }
}

/// The segments of an identifier and the field selections on it (`state.prime.judge.value.signals`),
/// root first; `has()`'s test selection included.
fn dotted(e: &Expr) -> Option<Vec<&str>> {
    match e {
        Expr::Ident(name) => Some(vec![name.as_str()]),
        Expr::Select(select) => {
            let mut path = dotted(&select.operand.expr)?;
            path.push(select.field.as_str());
            Some(path)
        }
        _ => None,
    }
}

/// `state`, one or more step names, `value`, and one of [`VALUE_FIELDS`].
fn value_field(path: &[&str]) -> bool {
    match path {
        ["state", steps @ .., "value", field] => {
            !steps.is_empty() && VALUE_FIELDS.contains(field) && steps.iter().all(|s| !matches!(*s, "value" | "meta"))
        }
        _ => false,
    }
}

/// A comprehension's range: a read of a step's value field, with no `has()` test.
fn is_path(e: &Expr) -> bool {
    fn tested(e: &Expr) -> bool {
        matches!(e, Expr::Select(select) if select.test || tested(&select.operand.expr))
    }
    !tested(e) && dotted(e).is_some_and(|path| value_field(&path))
}

/// What the lint found: every problem (none: the circuit keeps the profile and the caps), and the
/// circuit's size against the caps.
pub struct Lint {
    pub problems: Vec<String>,
    /// Effects, at any depth.
    pub effects: usize,
    /// The deepest nesting (the top-level list is 1).
    pub depth: usize,
    /// What the circuit is made of, for its latency estimate ([`super::estimate`]).
    pub shape: Shape,
}

/// What a circuit is made of: its effects by type, and what its conditions cost between them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// `am_judge` steps (each a whole engine judgment).
    pub judges: usize,
    /// The step-by-step circuit's `am_*` steps (every tool but `am_judge`).
    pub steps: usize,
    /// `if` effects whose condition reads the steps' findings (evaluated by electricity on every
    /// run).
    pub conditions: usize,
    /// `if` effects on the target model or endpoint: resolved when the circuit loads, so they cost
    /// a run nothing ([`crate::paths`]).
    pub model_conditions: usize,
    /// `dynamic` effects.
    pub dynamics: usize,
    /// All of the conditions, as the budget counts them.
    pub cost: Cost,
}

impl Shape {
    /// The built-in shape: one judge step, no condition, no `dynamic` (the whole-judgment
    /// circuit's start-up rule, [`crate::Circuit::whole_judgment_starts`]).
    pub fn is_builtin(&self) -> bool {
        self.judges == 1 && self.conditions == 0 && self.dynamics == 0
    }
}

/// The nodes of `v` (itself, and every key, value and item under it), counted no further than
/// `cap + 1`: a document that expands its aliases into a million nodes is refused without visiting
/// them all.
pub(crate) fn document_nodes(v: &Value, cap: usize) -> usize {
    fn walk(v: &Value, n: &mut usize, cap: usize) {
        *n += 1;
        match v {
            Value::List(items) => {
                for item in items {
                    if *n > cap {
                        return;
                    }
                    walk(item, n, cap);
                }
            }
            Value::Dict(d) => {
                for (k, v) in d {
                    if *n > cap {
                        return;
                    }
                    walk(k, n, cap);
                    walk(v, n, cap);
                }
            }
            _ => {}
        }
    }
    let mut n = 0;
    walk(v, &mut n, cap);
    n
}

/// Lint `document`. `providers` are the step providers the embedding registers.
#[cfg(any(test, feature = "testing"))]
pub fn lint(document: &Value, providers: &[&str]) -> Lint {
    lint_with(document, providers).0
}

/// [`lint`], and the model conditions it read, in document order.
pub(crate) fn lint_with(document: &Value, providers: &[&str]) -> (Lint, Vec<ModelExpr>) {
    if document_nodes(document, MAX_DOCUMENT_NODES) > MAX_DOCUMENT_NODES {
        let why = format!(
            "the document holds more than {MAX_DOCUMENT_NODES} nodes; a cleaning circuit holds at most {MAX_DOCUMENT_NODES}"
        );
        return (Lint { problems: vec![why], effects: 0, depth: 0, shape: Shape::default() }, Vec::new());
    }
    let mut out = Vec::new();
    let Some(top) = document.as_dict() else {
        return (Lint { problems: vec!["the document is not a mapping".into()], effects: 0, depth: 0, shape: Shape::default() }, Vec::new());
    };
    for key in top.keys() {
        match key.as_str() {
            Some(k) if TOP_LEVEL.contains(&k) => {}
            Some(k) => out.push(match plain(k) {
                Some(k) => format!("top-level key '{k}' is not allowed in a cleaning circuit"),
                None => "a top-level key that is not allowed in a cleaning circuit".into(),
            }),
            None => out.push("a top-level key is not a string".into()),
        }
    }
    // The version is the circuit's identity, which quis prints: printable ASCII only, so no
    // control or format character (a right-to-left override) reaches a terminal.
    let printable = |s: &str| s.len() <= MAX_VERSION_BYTES && s.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if get(document, "version").is_some_and(|v| !v.as_str().is_some_and(printable)) {
        out.push(format!("version must be a string of at most {MAX_VERSION_BYTES} bytes of printable ASCII"));
    }
    text(&mut out, get(document, "description"), "description", MAX_TEXT_BYTES);
    match get(document, "interface") {
        Some(interface) => self::interface(&mut out, interface),
        None => out.push("interface.outputs.verdict must be declared".into()),
    }
    let top = get(document, "effects").and_then(Value::as_list);
    // The am_prepare step's name, which every step's judgment param names.
    let prepare = top
        .and_then(|t| t.first())
        .filter(|e| str_of(e, "provider") == Some(floor::PREPARE))
        .and_then(|e| str_of(e, "name"))
        .filter(|n| name_ok(n));
    let mut walk = Walk { providers, prepare, effects: 0, depth: 0, shape: Shape::default(), seen: Vec::new(), models: Vec::new(), names: Vec::new(), out };
    match top {
        Some(effects) if !effects.is_empty() => walk.effects(effects, "effects", 1, true),
        _ => walk.out.push("effects must be a non-empty list".into()),
    }
    // A step-by-step circuit keeps the floor.
    if walk.seen.iter().any(|s| s.provider != floor::JUDGE) {
        let output = get(document, "interface")
            .and_then(|i| get(i, "outputs"))
            .and_then(|o| get(o, "verdict"))
            .and_then(|v| v.as_str().or_else(|| str_of(v, "path")));
        floor::floor(&mut walk.out, top.unwrap_or_default(), &walk.seen, output);
    }
    if walk.shape.model_conditions > MAX_MODEL_CONDITIONS {
        walk.out.push(format!(
            "the circuit has {} conditions on the target model or endpoint; at most {MAX_MODEL_CONDITIONS}",
            walk.shape.model_conditions
        ));
    }
    if walk.effects > MAX_EFFECTS {
        walk.out.push(format!(
            "the circuit has {} effects; a cleaning circuit has at most {MAX_EFFECTS} (each step costs a judgment)",
            walk.effects
        ));
    }
    let Cost { nodes, reads, comprehensions, loop_nodes, bytes, .. } = walk.shape.cost;
    if nodes > MAX_CONDITION_NODES {
        walk.out.push(format!("the circuit's conditions hold {nodes} nodes; at most {MAX_CONDITION_NODES}"));
    }
    if bytes > MAX_CONDITIONS_BYTES {
        walk.out.push(format!("the circuit's conditions hold {bytes} bytes; at most {MAX_CONDITIONS_BYTES}"));
    }
    if reads > MAX_STATE_READS {
        walk.out.push(format!("the circuit's conditions read the state {reads} times; at most {MAX_STATE_READS}"));
    }
    if comprehensions > MAX_COMPREHENSIONS {
        walk.out.push(format!("the circuit's conditions hold {comprehensions} comprehensions; at most {MAX_COMPREHENSIONS}"));
    }
    if loop_nodes > MAX_LOOP_NODES {
        walk.out.push(format!(
            "the circuit's conditions evaluate {loop_nodes} nodes per element in their comprehensions; at most {MAX_LOOP_NODES}"
        ));
    }
    let lint = Lint { problems: walk.out, effects: walk.effects, depth: walk.depth, shape: walk.shape };
    (lint, walk.models)
}

/// When present, a description must be a string of at most `max` bytes, without control
/// characters but lines and tabs, without format characters (a bidi override, an isolate, a
/// zero-width character: `quis circuit explain` prints it), and without U+2028 and U+2029 (Zl,
/// Zp: whitespace a terminal or a JSON reader may break a line at). It may hold any other
/// character: electricity compiles it once into the program, and no run parses or evaluates it.
fn text(out: &mut Vec<String>, v: Option<&Value>, here: &str, max: usize) {
    let refused = |c: char| (c.is_control() && !matches!(c, '\n' | '\t')) || floor::invisible(c) || matches!(c, '\u{2028}' | '\u{2029}');
    let ok = |s: &str| s.len() <= max && !s.chars().any(refused);
    if v.is_some_and(|v| !v.as_str().is_some_and(ok)) {
        out.push(format!("{here} must be a string of at most {max} bytes, without control characters or format characters (nor U+2028, U+2029)"));
    }
}

/// An output's path: at most [`MAX_PATH_BYTES`] of ASCII letters, digits, `_`, `-` and `.`.
fn path_ok(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `allowed` keys only, each a string.
fn keys(out: &mut Vec<String>, v: &Value, allowed: &[&str], here: &str) {
    if let Some(d) = v.as_dict() {
        for key in d.keys() {
            match key.as_str() {
                Some(k) if allowed.contains(&k) => {}
                Some(k) => out.push(match plain(k) {
                    Some(k) => format!("{here}: key '{k}' is not allowed in a cleaning circuit"),
                    None => format!("{here}: a key that is not allowed in a cleaning circuit"),
                }),
                None => out.push(format!("{here}: a key is not a string")),
            }
        }
    }
}

/// The interface: the input `segment` (a string, never with a default), and optionally the two the
/// runner seeds natively, `target_model` and `target_endpoint` (strings, never required, never
/// with a default); one output, `verdict` (a path, or `{path, type: string}`).
fn interface(out: &mut Vec<String>, interface: &Value) {
    if interface.as_dict().is_none() {
        out.push("interface must be a mapping".into());
        return;
    }
    keys(out, interface, INTERFACE_KEYS, "interface");
    if let Some(inputs) = get(interface, "inputs") {
        match inputs.as_dict() {
            Some(_) => keys(out, inputs, &["segment", "target_model", "target_endpoint"], "interface.inputs"),
            None => out.push("interface.inputs must be a mapping".into()),
        }
        if let Some(segment) = get(inputs, "segment") {
            let here = "interface.inputs.segment";
            match segment.as_dict() {
                Some(_) => keys(out, segment, INPUT_KEYS, here),
                None => out.push(format!("{here} must be a mapping")),
            }
            if get(segment, "type").is_some_and(|t| t.as_str() != Some("string")) {
                out.push(format!("{here}: type must be string"));
            }
            if get(segment, "required").is_some_and(|r| r.as_bool().is_none()) {
                out.push(format!("{here}: required must be true or false"));
            }
            text(out, get(segment, "description"), &format!("{here}.description"), MAX_TEXT_BYTES);
        }
        for input in ["target_model", "target_endpoint"] {
            let Some(spec) = get(inputs, input) else { continue };
            let here = format!("interface.inputs.{input}");
            match spec.as_dict() {
                Some(_) => keys(out, spec, INPUT_KEYS, &here),
                None => out.push(format!("{here} must be a mapping")),
            }
            if get(spec, "type").is_some_and(|t| t.as_str() != Some("string")) {
                out.push(format!("{here}: type must be string"));
            }
            if get(spec, "required").is_some_and(|r| r.as_bool() != Some(false)) {
                out.push(format!("{here}: required must be false (the runner seeds it, empty when unknown)"));
            }
            text(out, get(spec, "description"), &format!("{here}.description"), MAX_TEXT_BYTES);
        }
    }
    let outputs = get(interface, "outputs");
    if let Some(outputs) = outputs {
        keys(out, outputs, &["verdict"], "interface.outputs");
    }
    let here = "interface.outputs.verdict";
    match outputs.and_then(|o| get(o, "verdict")) {
        None => out.push(format!("{here} must be declared")),
        Some(Value::Str(path)) => {
            if !path_ok(path) {
                out.push(format!("{here} must be a path of at most {MAX_PATH_BYTES} bytes, without control characters"));
            }
        }
        Some(verdict) => {
            keys(out, verdict, OUTPUT_KEYS, here);
            if !str_of(verdict, "path").is_some_and(path_ok) {
                out.push(format!("{here}.path must be a path of at most {MAX_PATH_BYTES} bytes, without control characters"));
            }
            if get(verdict, "type").is_some_and(|t| t.as_str() != Some("string")) {
                out.push(format!("{here}: type must be string"));
            }
            text(out, get(verdict, "description"), &format!("{here}.description"), MAX_TEXT_BYTES);
        }
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_dict().and_then(|d| d.get(&Value::from(key)))
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    get(v, key).and_then(Value::as_str)
}

/// `s` when a problem may quote it: a short plain word (ASCII letters, digits, `_`, `-` and `.`, at
/// most [`MAX_NAME_BYTES`]). A problem never quotes anything else of the document: a long string,
/// or a control character (a terminal escape).
fn plain(s: &str) -> Option<&str> {
    let word = !s.is_empty() && s.len() <= MAX_NAME_BYTES && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    word.then_some(s)
}

/// A step name: `[A-Za-z_][A-Za-z0-9_]*`, at most [`MAX_NAME_BYTES`], none of [`RESERVED_NAMES`].
fn name_ok(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first = bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    first
        && name.len() <= MAX_NAME_BYTES
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !RESERVED_NAMES.contains(&name)
}

/// `{segment: {from: input.segment}}`, and nothing else.
fn segment_handle_only(params: Option<&Value>) -> bool {
    fn only<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        v.as_dict().filter(|d| d.len() == 1).and_then(|d| d.get(&Value::from(key)))
    }
    params.and_then(|p| only(p, "segment")).and_then(|s| only(s, "from")).and_then(Value::as_str) == Some("input.segment")
}

struct Walk<'a, 'd> {
    providers: &'a [&'a str],
    /// The am_prepare step's name, when the circuit starts with one.
    prepare: Option<&'d str>,
    /// Every tool, at any depth.
    seen: Vec<Seen<'d>>,
    /// The model conditions, in document order.
    models: Vec<ModelExpr>,
    /// Every effect name seen so far, at any depth: a name is a place in the run's state
    /// (`prime.<name>`), so a second effect of one name would shadow the first's value (an optional
    /// step named `prepare` would hand every later step its own value, not the judgment).
    names: Vec<&'d str>,
    /// Effects seen so far, at any depth.
    effects: usize,
    /// The deepest level seen.
    depth: usize,
    /// The effects seen so far by type, and what their conditions cost, against the circuit's
    /// budget.
    shape: Shape,
    out: Vec<String>,
}

impl<'d> Walk<'_, 'd> {
    fn effects(&mut self, effects: &'d [Value], path: &str, depth: usize, top: bool) {
        if depth > MAX_DEPTH {
            self.out.push(format!("{path}: nested {depth} deep; a cleaning circuit nests at most {MAX_DEPTH} deep"));
            return;
        }
        self.depth = self.depth.max(depth);
        for (i, effect) in effects.iter().enumerate() {
            // Past the cap, stop walking.
            if self.effects > MAX_EFFECTS {
                return;
            }
            self.effects += 1;
            // A problem names the effect only by a name the lint accepts.
            let name = get(effect, "name");
            let here = match name.and_then(Value::as_str).filter(|n| name_ok(n)) {
                Some(name) => format!("{path}[{i}] ({name})"),
                None => format!("{path}[{i}]"),
            };
            if name.is_some_and(|n| !n.as_str().is_some_and(name_ok)) {
                self.out.push(format!(
                    "{here}: name must be [A-Za-z_][A-Za-z0-9_]*, at most {MAX_NAME_BYTES} bytes, and not {}",
                    "value, meta, input, prime or state"
                ));
            }
            if let Some(n) = name.and_then(Value::as_str).filter(|n| name_ok(n)) {
                if self.names.contains(&n) {
                    self.out.push(format!("{here}: the name {n} is already used; every effect has its own name"));
                } else {
                    self.names.push(n);
                }
            }
            text(&mut self.out, get(effect, "description"), &format!("{here}: description"), MAX_TEXT_BYTES);
            self.effect(effect, &here, depth, top.then_some(i));
        }
    }

    fn on_error(&mut self, effect: &Value, here: &str) {
        match get(effect, "on_error") {
            None => {}
            Some(v) if v.as_str() == Some("fail") => {}
            Some(_) => self.out.push(format!("{here}: on_error must be 'fail' (a skipped step must not pass a prompt)")),
        }
    }

    fn effect(&mut self, effect: &'d Value, here: &str, depth: usize, top: Option<usize>) {
        match str_of(effect, "type") {
            Some("tool") => {
                keys(&mut self.out, effect, TOOL_KEYS, here);
                self.on_error(effect, here);
                let provider = str_of(effect, "provider");
                match provider {
                    Some(p) if self.providers.contains(&p) => {}
                    Some(p) => self.out.push(match plain(p) {
                        Some(p) => format!("{here}: provider '{p}' is not a registered cleaning step"),
                        None => format!("{here}: a provider that is not a registered cleaning step"),
                    }),
                    None => self.out.push(format!("{here}: a tool needs a provider")),
                }
                let params = get(effect, "params");
                match provider {
                    // A step of the step-by-step circuit: it reads the judgment am_prepare made.
                    Some(p) if p != floor::JUDGE && p != floor::PREPARE && floor::STEPS.contains(&p) => {
                        floor::step_params(&mut self.out, here, p, params, self.prepare, name_ok);
                    }
                    // am_judge and am_prepare take the segment's handle.
                    _ if !segment_handle_only(params) => self.out.push(format!(
                        "{here}: params must be exactly {{segment: {{from: input.segment}}}} (the segment's handle; nothing is rendered or copied)"
                    )),
                    _ => {}
                }
                match provider {
                    Some(floor::JUDGE) => self.shape.judges += 1,
                    _ => self.shape.steps += 1,
                }
                if let Some(p) = provider.filter(|p| floor::STEPS.contains(p) || *p == floor::JUDGE) {
                    self.seen.push(Seen { here: here.to_string(), provider: p, top });
                }
            }
            Some("if") => {
                keys(&mut self.out, effect, IF_KEYS, here);
                self.on_error(effect, here);
                let cond = get(effect, "if");
                match cond {
                    Some(c) if c.as_dict().is_some() => keys(&mut self.out, c, CONDITION_KEYS, &format!("{here}.if")),
                    _ => self.out.push(format!("{here}.if must be a mapping")),
                }
                if cond.and_then(|c| str_of(c, "mode")) != Some("cel") {
                    self.out.push(format!("{here}: a condition must be mode: cel (no model calls)"));
                }
                if cond.and_then(|c| get(c, "strict")).and_then(Value::as_bool) != Some(true) {
                    self.out.push(format!("{here}: a condition must be strict: true (an unset path is an error, never false)"));
                }
                match cond.and_then(|c| str_of(c, "expr")) {
                    Some(expr) => {
                        let condition = condition_cost(expr);
                        for why in condition.problems {
                            self.out.push(format!("{here}.if.expr: {why}"));
                        }
                        match condition.model {
                            Some(m) => {
                                self.shape.model_conditions += 1;
                                self.models.push(m);
                            }
                            None => self.shape.conditions += 1,
                        }
                        self.shape.cost += condition.cost;
                    }
                    None => {
                        self.shape.conditions += 1;
                        self.out.push(format!("{here}.if.expr: a condition needs an expr"))
                    }
                }
                for branch in ["then", "else"] {
                    match get(effect, branch) {
                        None => {}
                        Some(Value::List(list)) => self.effects(list, &format!("{here}.{branch}"), depth + 1, false),
                        Some(_) => self.out.push(format!("{here}: {branch} must be a list of effects")),
                    }
                }
            }
            Some("dynamic") => {
                self.shape.dynamics += 1;
                keys(&mut self.out, effect, DYNAMIC_KEYS, here);
                self.on_error(effect, here);
                match get(effect, "flow") {
                    None => {}
                    Some(flow) if flow.as_str() == Some("chain") => {}
                    Some(_) => self.out.push(format!("{here}: flow must be chain (steps run in order)")),
                }
                match get(effect, "effects").and_then(Value::as_list) {
                    Some(list) => self.effects(list, &format!("{here}.effects"), depth + 1, false),
                    None => self.out.push(format!("{here}: a dynamic needs a list of effects")),
                }
            }
            // `loop` too: its iteration bound would be the only bound on its cost, so a cleaning
            // circuit has none (an iteration bound of zero); the runner's step budget backs this.
            Some(other) => self.out.push(match plain(other) {
                Some(other) => format!("{here}: effect type '{other}' is not allowed in a cleaning circuit"),
                None => format!("{here}: an effect type that is not allowed in a cleaning circuit"),
            }),
            None => self.out.push(format!("{here}: an effect needs a type")),
        }
    }
}

#[cfg(test)]
mod tests {
    use cel::common::ast::{CallExpr, Expr, IdedExpr, ListExpr};

    use super::{condition_cost, cost, Found, Scope, BODY, NESTED, RANGE};

    fn ided(expr: Expr) -> IdedExpr {
        IdedExpr { id: 0, expr }
    }

    /// `target.existsOne(x, body)` as a plain call, the shape a parser that doesn't expand the
    /// macro would leave.
    fn call(target: Expr, body: Expr) -> Expr {
        Expr::Call(CallExpr {
            func_name: "existsOne".into(),
            target: Some(Box::new(ided(target))),
            args: vec![ided(Expr::Ident("x".into())), ided(body)],
        })
    }

    fn signals() -> Expr {
        cel::parser::Parser::new().parse("state.prime.judge.value.signals").unwrap().expr
    }

    #[test]
    fn a_macro_left_as_a_call_counts_as_its_comprehension() {
        let mut found = Found::default();
        cost(&call(signals(), call(signals(), Expr::Ident("x".into()))), &Scope::TOP, &mut found);
        // The inner one is nested, and its range reads the state from the outer one's body.
        assert_eq!(found.problems, [NESTED, BODY]);
        assert_eq!((found.cost.comprehensions, found.cost.reads), (2, 1));
        let mut found = Found::default();
        cost(&call(Expr::List(ListExpr::new(Vec::new())), Expr::Ident("x".into())), &Scope::TOP, &mut found);
        assert_eq!(found.problems, [RANGE]);
    }

    #[test]
    fn the_budget_counts_reads_comprehensions_and_what_a_body_evaluates_per_element() {
        let cost_of = |expr: &str| {
            let c = condition_cost(expr);
            assert!(c.problems.is_empty(), "{expr}: {:?}", c.problems);
            c.cost
        };
        let s = "state.prime.judge.value.signals";
        // A read is the identifier and its four selections: 5 nodes.
        let reads = cost_of(&format!(r#""a" in {s} || {s} == [] || state.prime.d.j.value.action == "x""#));
        assert_eq!((reads.reads, reads.comprehensions, reads.loop_nodes), (3, 0, 0));
        assert_eq!(reads.nodes, (1 + 1 + 5) + 1 + (1 + 5 + 1) + 1 + (1 + 6 + 1));
        // exists: the loop condition `@not_strictly_false(!@result)` (3 nodes) and the step
        // `@result || <body>` (2 + the body's), per element.
        let exists = cost_of(&format!(r#"{s}.exists(s, s == "a")"#));
        assert_eq!((exists.reads, exists.comprehensions, exists.loop_nodes), (1, 1, 3 + 2 + 3));
        // A list literal's items count one by one.
        let one = cost_of(&format!(r#"{s}.exists(s, s in ["a"])"#));
        let ten = cost_of(&format!(r#"{s}.exists(s, s in ["a", "a", "a", "a", "a", "a", "a", "a", "a", "a"])"#));
        assert_eq!((ten.loop_nodes - one.loop_nodes, ten.nodes - one.nodes), (9, 9));
        // Two conditions' costs add.
        let mut total = cost_of(&format!("size({s}.map(x, x)) > 0"));
        total += cost_of(&format!(r#"{s}.filter(x, x != "a") == []"#));
        assert_eq!((total.reads, total.comprehensions), (2, 2));
        assert_eq!(cost_of("[1, 2, 3] == [1, 2, 3]").nodes, 9);
    }
}
