//! The step-by-step circuit's floor, as the lint enforces it (docs/aam-plugin.md §5):
//! a circuit that names any `am_*` step but `am_judge` starts with `am_prepare`, `am_secrets`,
//! `am_injection`, `am_encoded` and `am_statistical`, in this order, at the top level, and ends
//! with `am_decide` then `am_enforce`; each runs once, at its own place, never under a condition or
//! in a `dynamic`. Everything between is optional (`am_names`, `am_terms`, `am_pack`,
//! `am_tighten`), at any depth. There is no `am_judge` beside the steps. Every step reads the
//! judgment `am_prepare` made, `{from: prime.<its name>.value.judgment}` exactly, and the output
//! is `am_enforce`'s verdict. A step that names data takes one plain configured name besides it.
//!
//! gate-core's own state machine ([`gate_core::Judging`]) is the line behind this one, and the
//! decision's join with the floor's own decision the third.

use electricity_value::Value;

pub const JUDGE: &str = "am_judge";
pub const PREPARE: &str = "am_prepare";
pub const SECRETS: &str = "am_secrets";
pub const INJECTION: &str = "am_injection";
pub const ENCODED: &str = "am_encoded";
pub const STATISTICAL: &str = "am_statistical";
pub const NAMES: &str = "am_names";
pub const TERMS: &str = "am_terms";
pub const PACK: &str = "am_pack";
pub const TIGHTEN: &str = "am_tighten";
pub const DECIDE: &str = "am_decide";
pub const ENFORCE: &str = "am_enforce";

/// The floor's checks, in the order a circuit runs them, first.
pub const FLOOR_CHECKS: [&str; 5] = [PREPARE, SECRETS, INJECTION, ENCODED, STATISTICAL];
/// The optional steps: between the floor's checks and its decision, under conditions or not.
pub const OPTIONAL: [&str; 4] = [NAMES, TERMS, PACK, TIGHTEN];
/// Every step provider of a step-by-step circuit.
pub const STEPS: [&str; 11] = [PREPARE, SECRETS, INJECTION, ENCODED, STATISTICAL, NAMES, TERMS, PACK, TIGHTEN, DECIDE, ENFORCE];

/// The longest name a step's data param holds.
pub const MAX_DATA_NAME_BYTES: usize = 64;

/// Whether `provider` is one of the floor's.
pub fn is_floor(provider: &str) -> bool {
    FLOOR_CHECKS.contains(&provider) || provider == DECIDE || provider == ENFORCE
}

/// What one step names besides the judgment: its data param's key, if it takes one, and whether
/// it may be left out.
pub fn data_param(provider: &str) -> Option<(&'static str, bool)> {
    match provider {
        TERMS => Some(("set", false)),
        PACK => Some(("pack", false)),
        TIGHTEN => Some(("policy", false)),
        DECIDE => Some(("policy", true)),
        _ => None,
    }
}

/// A configured name: `[a-z0-9][a-z0-9._-]*`, at most [`MAX_DATA_NAME_BYTES`]. No `{` can appear,
/// so it is never a template, and it is a plain string, never a `from:`.
pub fn data_name_ok(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.len() <= MAX_DATA_NAME_BYTES
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// A tool the lint walked past.
pub(crate) struct Seen<'d> {
    /// Where it is (`effects[3] (name)`).
    pub here: String,
    pub provider: &'d str,
    /// Its index in the top-level list, when it is there.
    pub top: Option<usize>,
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_dict().and_then(|d| d.get(&Value::from(key)))
}

/// The message for a step whose params aren't exactly its form.
fn exact(provider: &str) -> String {
    let judgment = "judgment: {from: prime.<the am_prepare step's name>.value.judgment}";
    match data_param(provider) {
        Some((key, false)) => format!("params must be exactly {{{judgment}, {key}: <name>}}"),
        Some((key, true)) => format!("params must be exactly {{{judgment}}}, or with {key}: <name>"),
        None => format!("params must be exactly {{{judgment}}}"),
    }
}

/// A step's params, checked against its provider's exact form: the judgment `am_prepare` made
/// (`prepare`: its name; any valid name when the circuit has no `am_prepare` first, which the floor
/// check refuses on its own), and its data param's plain configured name.
pub(crate) fn step_params(out: &mut Vec<String>, here: &str, provider: &str, params: Option<&Value>, prepare: Option<&str>, name_ok: fn(&str) -> bool) {
    let judgment_ok = |v: &Value| {
        let Some(from) = v.as_dict().filter(|d| d.len() == 1).and_then(|d| d.get(&Value::from("from"))).and_then(Value::as_str) else {
            return false;
        };
        let Some(step) = from.strip_prefix("prime.").and_then(|f| f.strip_suffix(".value.judgment")) else {
            return false;
        };
        match prepare {
            Some(p) => step == p,
            None => name_ok(step),
        }
    };
    let Some(d) = params.and_then(Value::as_dict) else {
        out.push(format!("{here}: {}", exact(provider)));
        return;
    };
    let data = data_param(provider);
    let keys_ok = d.keys().all(|k| match k.as_str() {
        Some("judgment") => true,
        Some(k) => data.is_some_and(|(key, _)| key == k),
        None => false,
    });
    let has_data = data.is_some_and(|(key, _)| d.contains_key(&Value::from(key)));
    let data_ok = match data {
        Some((_, optional)) => has_data || optional,
        None => true,
    };
    if !keys_ok || !data_ok || !d.get(&Value::from("judgment")).is_some_and(judgment_ok) {
        out.push(format!("{here}: {}", exact(provider)));
        return;
    }
    let Some((key, _)) = data else { return };
    let Some(value) = d.get(&Value::from(key)) else { return };
    match value.as_str() {
        Some(name) if data_name_ok(name) => match (key, name) {
            ("set", "default") => out.push(format!(
                "{here}: set: default is the floor's own set (am_secrets applies it on every segment); name another set"
            )),
            ("pack", "selected") => out.push(format!(
                "{here}: pack: selected is reserved (the hosted gate's pack for the target model, which am_injection runs)"
            )),
            _ => {}
        },
        _ => out.push(format!(
            "{here}: {key} must name configured data: a plain string of [a-z0-9][a-z0-9._-], at most {MAX_DATA_NAME_BYTES} bytes (never a template or a from:)"
        )),
    }
}

/// The floor's rules over a step-by-step circuit's tools (`seen`, every tool at any depth) and
/// its top-level list (`top`); `output` is `interface.outputs.verdict`'s path.
pub(crate) fn floor(out: &mut Vec<String>, top: &[Value], seen: &[Seen<'_>], output: Option<&str>) {
    let n = top.len();
    let provider_at = |i: usize| top.get(i).filter(|e| get(e, "type").and_then(Value::as_str) == Some("tool")).and_then(|e| get(e, "provider")).and_then(Value::as_str);
    let here_at = |i: usize| match top.get(i).and_then(|e| get(e, "name")).and_then(Value::as_str).filter(|n| plain_name(n)) {
        Some(name) => format!("effects[{i}] ({name})"),
        None => format!("effects[{i}]"),
    };
    // Each floor provider's own place.
    let mut places: Vec<(usize, &str)> = FLOOR_CHECKS.iter().enumerate().map(|(i, p)| (i, *p)).collect();
    if n >= 7 {
        places.push((n - 2, DECIDE));
    }
    if n >= 6 {
        places.push((n - 1, ENFORCE));
    }
    for &(i, provider) in &places {
        if provider_at(i) != Some(provider) {
            let rule = if i < FLOOR_CHECKS.len() {
                "a step-by-step circuit starts with am_prepare, am_secrets, am_injection, am_encoded and am_statistical, in this \
                 order, at the top level, with no condition"
            } else {
                "a step-by-step circuit ends with am_decide then am_enforce, at the top level"
            };
            match top.get(i) {
                Some(_) => out.push(format!("{}: must be {provider}, a floor step: {rule}", here_at(i))),
                None => out.push(format!("effects[{i}]: must be {provider}, a floor step: {rule}")),
            }
        }
    }
    if n < 7 {
        out.push("a step-by-step circuit has seven floor steps: am_prepare, am_secrets, am_injection, am_encoded, am_statistical, am_decide and am_enforce".into());
    }
    for s in seen {
        if s.provider == JUDGE {
            out.push(format!(
                "{}: am_judge judges the whole segment in one step; a step-by-step circuit doesn't use it (use segment.v1's shape, or the steps)",
                s.here
            ));
        } else if is_floor(s.provider) && !places.iter().any(|&(i, p)| p == s.provider && s.top == Some(i)) {
            out.push(format!(
                "{}: {} is a floor step and runs once, at its own place in the floor (never under a condition, in a dynamic, or twice)",
                s.here, s.provider
            ));
        }
    }
    // The output: the verdict the floor's last step returns.
    let enforce = (n >= 6 && provider_at(n - 1) == Some(ENFORCE)).then(|| top[n - 1].clone());
    if let Some(name) = enforce.as_ref().and_then(|e| get(e, "name")).and_then(Value::as_str) {
        if output != Some(format!("prime.{name}.value.verdict").as_str()) {
            out.push("interface.outputs.verdict must be prime.<the am_enforce step's name>.value.verdict in a step-by-step circuit".into());
        }
    }
}

fn plain_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Unicode 16's format characters (general category Cf) and default-ignorable code points: none is
/// visible, and a bidi override, an isolate or a zero-width character can make printed text read
/// as something else. Refused in every string of a circuit that a tool prints.
pub fn invisible(c: char) -> bool {
    matches!(c as u32,
        // Cf
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 | 0x180E
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F
        // Default_Ignorable_Code_Point beyond them
        | 0x034F | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F | 0x3164 | 0xFE00..=0xFE0F | 0xFFA0
        | 0xFFF0..=0xFFF8 | 0xE0000..=0xE0FFF)
}
