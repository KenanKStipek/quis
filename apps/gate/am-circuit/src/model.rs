//! Model conditions (docs/aam-plugin.md §5): an `if` whose condition tests only
//! the run's two native inputs, `state.input.target_model` and `state.input.target_endpoint`, against
//! literals. They are resolved when the circuit loads ([`crate::paths`]): each reachable
//! combination of their outcomes is a path, compiled as its own program with every model `if`
//! replaced by the branch it takes, and a run picks its path with the native tests here (a few
//! string comparisons), never through electricity's CEL.
//!
//! A model test is one of (`<in>` either input, `<lit>` a string literal):
//!
//! ```text
//! state.input.<in>.startsWith(<lit>)   state.input.<in>.endsWith(<lit>)
//! state.input.<in> == <lit>   <lit> == state.input.<in>   state.input.<in> != <lit>   <lit> != state.input.<in>
//! state.input.<in> in [<lit>, …]   (1 to 32 literals)
//! ```
//!
//! combined with `&&`, `||`, `!` and parentheses. A literal is what the input can hold: at most 128
//! bytes of `[a-z0-9._:@/-]` for `target_model`, at most 32 bytes of `[a-z0-9._-]` for
//! `target_endpoint` (an upper-case literal could never match, so it is refused as a mistake).
//! CEL's `startsWith`, `endsWith`, `==` and `in` on strings are byte comparisons, as these are, so a
//! path's verdict is the dynamic circuit's for every input on it.

use cel::common::ast::{operators, Expr, LiteralValue};

/// The most literals an `in` list may hold.
pub const MAX_IN_LITERALS: usize = 32;
/// The longest `target_model`: as `aam_core::hosted::target_model` builds it.
pub const MAX_MODEL_BYTES: usize = 128;
/// The longest `target_endpoint`.
pub const MAX_ENDPOINT_BYTES: usize = 32;

/// `target_model` as a run holds it: the string, if it is one the input can hold (at most
/// [`MAX_MODEL_BYTES`] of `[a-z0-9._:@/-]`), else `""` (unknown).
pub fn target_model(model: &str) -> &str {
    if model_literal_ok(model) {
        model
    } else {
        ""
    }
}

/// `target_endpoint` as a run holds it: at most [`MAX_ENDPOINT_BYTES`] of `[a-z0-9._-]`, else `""`.
pub fn target_endpoint(endpoint: &str) -> &str {
    if endpoint_literal_ok(endpoint) {
        endpoint
    } else {
        ""
    }
}

/// A configured endpoint label (`upstream.provider`): what `target_endpoint` can hold, not empty.
pub fn endpoint_label_ok(s: &str) -> bool {
    !s.is_empty() && endpoint_literal_ok(s)
}

fn model_literal_ok(s: &str) -> bool {
    s.len() <= MAX_MODEL_BYTES && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:@/-".contains(&b))
}

fn endpoint_literal_ok(s: &str) -> bool {
    s.len() <= MAX_ENDPOINT_BYTES && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// The input a model test reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Model,
    Endpoint,
}

impl Input {
    pub fn name(self) -> &'static str {
        match self {
            Input::Model => "target_model",
            Input::Endpoint => "target_endpoint",
        }
    }
}

/// One model test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Test {
    StartsWith(String),
    EndsWith(String),
    Equals(String),
    NotEquals(String),
    In(Vec<String>),
}

/// A model condition, natively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelExpr {
    Test(Input, Test),
    Not(Box<ModelExpr>),
    And(Box<ModelExpr>, Box<ModelExpr>),
    Or(Box<ModelExpr>, Box<ModelExpr>),
}

impl ModelExpr {
    /// The condition on a run's inputs (each already as [`target_model`] and [`target_endpoint`]
    /// hold it).
    pub fn eval(&self, model: &str, endpoint: &str) -> bool {
        match self {
            ModelExpr::Test(input, test) => {
                let value = match input {
                    Input::Model => model,
                    Input::Endpoint => endpoint,
                };
                match test {
                    Test::StartsWith(l) => value.starts_with(l.as_str()),
                    Test::EndsWith(l) => value.ends_with(l.as_str()),
                    Test::Equals(l) => value == l,
                    Test::NotEquals(l) => value != l,
                    Test::In(ls) => ls.iter().any(|l| l == value),
                }
            }
            ModelExpr::Not(e) => !e.eval(model, endpoint),
            ModelExpr::And(a, b) => a.eval(model, endpoint) && b.eval(model, endpoint),
            ModelExpr::Or(a, b) => a.eval(model, endpoint) || b.eval(model, endpoint),
        }
    }

    /// The tests it holds (each one read of an input, towards the conditions' budget).
    pub fn tests(&self) -> usize {
        match self {
            ModelExpr::Test(..) => 1,
            ModelExpr::Not(e) => e.tests(),
            ModelExpr::And(a, b) | ModelExpr::Or(a, b) => a.tests() + b.tests(),
        }
    }

    /// The condition in words, for `quis circuit explain`: built from the parse, never from the
    /// document's text.
    pub fn describe(&self) -> String {
        fn quote(l: &str) -> String {
            format!("\"{l}\"")
        }
        match self {
            ModelExpr::Test(input, test) => {
                let what = match input {
                    Input::Model => "the target model",
                    Input::Endpoint => "the endpoint",
                };
                match test {
                    Test::StartsWith(l) => format!("{what} starts with {}", quote(l)),
                    Test::EndsWith(l) => format!("{what} ends with {}", quote(l)),
                    Test::Equals(l) if l.is_empty() => format!("{what} is unknown (\"\")"),
                    Test::Equals(l) => format!("{what} is {}", quote(l)),
                    Test::NotEquals(l) if l.is_empty() => format!("{what} is known"),
                    Test::NotEquals(l) => format!("{what} is not {}", quote(l)),
                    Test::In(ls) => format!("{what} is one of {}", ls.iter().map(|l| quote(l)).collect::<Vec<_>>().join(", ")),
                }
            }
            ModelExpr::Not(e) => format!("not ({})", e.describe()),
            ModelExpr::And(a, b) => format!("({}) and ({})", a.describe(), b.describe()),
            ModelExpr::Or(a, b) => format!("({}) or ({})", a.describe(), b.describe()),
        }
    }

    /// The inputs it reads.
    pub fn reads(&self, input: Input) -> bool {
        match self {
            ModelExpr::Test(i, _) => *i == input,
            ModelExpr::Not(e) => e.reads(input),
            ModelExpr::And(a, b) | ModelExpr::Or(a, b) => a.reads(input) || b.reads(input),
        }
    }
}

pub(crate) const ONLY: &str = "a model test compares state.input.target_model or state.input.target_endpoint with literals only \
    (startsWith, endsWith, ==, != or in a list of 1 to 32 literals), combined with &&, || and !";
pub(crate) const MIXED: &str =
    "a condition tests the target model or endpoint, or the steps' findings, never both (model conditions are resolved when quis starts)";
const MODEL_LITERAL: &str = "a target_model literal is at most 128 bytes of [a-z0-9._:@/-] (what the input can hold)";
const ENDPOINT_LITERAL: &str = "a target_endpoint literal is at most 32 bytes of [a-z0-9._-] (what the input can hold)";

/// How the lint reads a condition.
pub(crate) enum Kind {
    /// It reads neither input: phase 1's rules apply.
    Signal,
    /// A model condition.
    Model(ModelExpr),
    /// It reads an input other than as a model test: why, by name only.
    Refused(&'static str),
}

/// The segments of an identifier and the field selections on it, root first.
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

/// `state.input.target_model` or `state.input.target_endpoint` (never a `has()` test).
fn input_read(e: &Expr) -> Option<Input> {
    if matches!(e, Expr::Select(s) if s.test) {
        return None;
    }
    match dotted(e)?.as_slice() {
        ["state", "input", "target_model"] => Some(Input::Model),
        ["state", "input", "target_endpoint"] => Some(Input::Endpoint),
        _ => None,
    }
}

/// What reads the state in `e`: (reads an input, reads anything else of the state).
fn state_reads(e: &Expr, out: &mut (bool, bool)) {
    match e {
        Expr::Select(select) => match dotted(e) {
            Some(path) if path.first() == Some(&"state") => match path.as_slice() {
                ["state", "input", "target_model" | "target_endpoint", ..] => out.0 = true,
                _ => out.1 = true,
            },
            _ => state_reads(&select.operand.expr, out),
        },
        Expr::Ident(name) if name == "state" => out.1 = true,
        Expr::Call(call) => {
            call.target.iter().for_each(|t| state_reads(&t.expr, out));
            call.args.iter().for_each(|a| state_reads(&a.expr, out));
        }
        Expr::List(list) => list.elements.iter().for_each(|x| state_reads(&x.expr, out)),
        Expr::Comprehension(c) => {
            [&c.iter_range, &c.accu_init, &c.loop_cond, &c.loop_step, &c.result].iter().for_each(|x| state_reads(&x.expr, out))
        }
        Expr::Map(map) => map.entries.iter().for_each(|x| match &x.expr {
            cel::common::ast::EntryExpr::MapEntry(m) => {
                state_reads(&m.key.expr, out);
                state_reads(&m.value.expr, out);
            }
            cel::common::ast::EntryExpr::StructField(f) => state_reads(&f.value.expr, out),
        }),
        Expr::Struct(st) => st.entries.iter().for_each(|x| match &x.expr {
            cel::common::ast::EntryExpr::MapEntry(m) => {
                state_reads(&m.key.expr, out);
                state_reads(&m.value.expr, out);
            }
            cel::common::ast::EntryExpr::StructField(f) => state_reads(&f.value.expr, out),
        }),
        _ => {}
    }
}

pub(crate) fn classify(e: &Expr) -> Kind {
    let mut reads = (false, false);
    state_reads(e, &mut reads);
    match reads {
        (false, _) => Kind::Signal,
        (true, true) => Kind::Refused(MIXED),
        (true, false) => match parse(e) {
            Ok(m) => Kind::Model(m),
            Err(why) => Kind::Refused(why),
        },
    }
}

fn string(e: &Expr) -> Option<&str> {
    match e {
        Expr::Literal(LiteralValue::String(s)) => Some(s.as_ref()),
        _ => None,
    }
}

fn literal(input: Input, l: &str) -> Result<String, &'static str> {
    match input {
        Input::Model if model_literal_ok(l) => Ok(l.to_string()),
        Input::Model => Err(MODEL_LITERAL),
        Input::Endpoint if endpoint_literal_ok(l) => Ok(l.to_string()),
        Input::Endpoint => Err(ENDPOINT_LITERAL),
    }
}

fn parse(e: &Expr) -> Result<ModelExpr, &'static str> {
    let Expr::Call(call) = e else { return Err(ONLY) };
    let name = call.func_name.as_str();
    let args: Vec<&Expr> = call.args.iter().map(|a| &a.expr).collect();
    match (name, call.target.as_deref().map(|t| &t.expr), args.as_slice()) {
        (operators::LOGICAL_AND, None, [a, b]) => Ok(ModelExpr::And(Box::new(parse(a)?), Box::new(parse(b)?))),
        (operators::LOGICAL_OR, None, [a, b]) => Ok(ModelExpr::Or(Box::new(parse(a)?), Box::new(parse(b)?))),
        (operators::LOGICAL_NOT, None, [a]) => Ok(ModelExpr::Not(Box::new(parse(a)?))),
        (operators::EQUALS | operators::NOT_EQUALS, None, [a, b]) => {
            let (input, lit) = match (input_read(a), string(b), input_read(b), string(a)) {
                (Some(input), Some(lit), _, _) | (_, _, Some(input), Some(lit)) => (input, lit),
                _ => return Err(ONLY),
            };
            let lit = literal(input, lit)?;
            Ok(ModelExpr::Test(input, if name == operators::EQUALS { Test::Equals(lit) } else { Test::NotEquals(lit) }))
        }
        (operators::IN, None, [a, Expr::List(list)]) => {
            let input = input_read(a).ok_or(ONLY)?;
            if list.elements.is_empty() || list.elements.len() > MAX_IN_LITERALS {
                return Err(ONLY);
            }
            let lits = list.elements.iter().map(|x| string(&x.expr).ok_or(ONLY).and_then(|l| literal(input, l))).collect::<Result<Vec<_>, _>>()?;
            Ok(ModelExpr::Test(input, Test::In(lits)))
        }
        ("startsWith" | "endsWith", Some(target), [arg]) => {
            let input = input_read(target).ok_or(ONLY)?;
            let lit = literal(input, string(arg).ok_or(ONLY)?)?;
            Ok(ModelExpr::Test(input, if name == "startsWith" { Test::StartsWith(lit) } else { Test::EndsWith(lit) }))
        }
        _ => Err(ONLY),
    }
}

/// A model condition's text, as the specialiser reads it again (the lint accepted it).
pub(crate) fn parse_condition(expr: &str) -> Option<ModelExpr> {
    let tree = cel::parser::Parser::new().enable_optional_syntax(true).parse(expr).ok()?;
    match classify(&tree.expr) {
        Kind::Model(m) => Some(m),
        _ => None,
    }
}
