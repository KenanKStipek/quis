//! Terminal output in the Burnished style (near-black, gilt, jewel verdict colors): a gilt
//! box-drawing verdict frame and jewel verdict colors — truecolor when
//! `COLORTERM` is `truecolor`/`24bit`, 16-color otherwise, plain text under
//! `NO_COLOR` or when stdout is not a terminal.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::api::{Action, Signal, Verdict};

/// How much color the terminal can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorLevel {
    None,
    Ansi16,
    TrueColor,
}

/// `--color` choices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

/// Output style: color level plus whether to draw the frame with ASCII.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    pub color: ColorLevel,
    pub ascii: bool,
}

impl Style {
    pub const PLAIN: Style = Style {
        color: ColorLevel::None,
        ascii: true,
    };

    /// Decide the style from the environment. `NO_COLOR` (any non-empty value)
    /// and `TERM=dumb` turn color off; a non-TTY gets plain ASCII output.
    /// `--color always` shows color even when piped; `never` forces plain.
    pub fn detect(
        choice: ColorChoice,
        is_tty: bool,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Style {
        let set = |name: &str| env(name).map(|v| !v.is_empty()).unwrap_or(false);
        match choice {
            ColorChoice::Never => return Style::PLAIN,
            ColorChoice::Auto if !is_tty => return Style::PLAIN,
            ColorChoice::Auto if set("NO_COLOR") => {
                return Style {
                    color: ColorLevel::None,
                    ascii: false,
                }
            }
            _ => {}
        }
        if choice == ColorChoice::Auto && env("TERM").as_deref() == Some("dumb") {
            return Style::PLAIN;
        }
        let truecolor = matches!(
            env("COLORTERM").as_deref(),
            Some("truecolor") | Some("24bit")
        );
        Style {
            color: if truecolor {
                ColorLevel::TrueColor
            } else {
                ColorLevel::Ansi16
            },
            ascii: false,
        }
    }
}

/// Palette roles. Hex values are the design-language tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `gold` #d9ad55 — the frame.
    Gold,
    /// `ivory` #f4ecdc — primary text (left to the terminal's default in 16-color).
    Ivory,
    /// `ash` #9a917f — captions.
    Ash,
    /// `emerald` #3ed88c — allow.
    Emerald,
    /// `topaz` #f2b544 — censor / redact.
    Topaz,
    /// `sapphire` #5cc8f5 — obfuscate.
    Sapphire,
    /// `ruby` #ff5d73 — reject.
    Ruby,
}

impl Role {
    pub fn for_action(action: Action) -> Role {
        match action {
            Action::Allow => Role::Emerald,
            Action::Censor | Action::Redact => Role::Topaz,
            Action::Obfuscate => Role::Sapphire,
            Action::Reject => Role::Ruby,
        }
    }

    fn rgb(self) -> (u8, u8, u8) {
        match self {
            Role::Gold => (0xd9, 0xad, 0x55),
            Role::Ivory => (0xf4, 0xec, 0xdc),
            Role::Ash => (0x9a, 0x91, 0x7f),
            Role::Emerald => (0x3e, 0xd8, 0x8c),
            Role::Topaz => (0xf2, 0xb5, 0x44),
            Role::Sapphire => (0x5c, 0xc8, 0xf5),
            Role::Ruby => (0xff, 0x5d, 0x73),
        }
    }

    fn ansi16(self) -> &'static str {
        match self {
            Role::Gold => "33",
            Role::Ivory => "37",
            Role::Ash => "90",
            Role::Emerald => "92",
            Role::Topaz => "93",
            Role::Sapphire => "96",
            Role::Ruby => "91",
        }
    }
}

impl Style {
    pub fn paint(&self, role: Role, bold: bool, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let weight = if bold { "1;" } else { "" };
        match self.color {
            ColorLevel::None => text.to_string(),
            ColorLevel::Ansi16 => format!("\x1b[{weight}{}m{text}\x1b[0m", role.ansi16()),
            ColorLevel::TrueColor => {
                let (r, g, b) = role.rgb();
                format!("\x1b[{weight}38;2;{r};{g};{b}m{text}\x1b[0m")
            }
        }
    }
}

/// Bidirectional controls: they reorder the text around them, so a prompt can
/// show one thing and say another (`U+202E` and friends).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Unicode format characters (Cf) and the line and paragraph separators
/// (Zl, Zp). Invisible, but they can hide text, reorder it or break a line.
fn is_format_or_separator(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn escape(c: char, out: &mut String) {
    out.push_str(&format!("\\u{{{:04x}}}", c as u32));
}

/// Make multi-line text — a prompt — safe for a terminal: control characters
/// (ESC, C1, …), bidi controls and the line/paragraph separators become visible
/// `\u{…}` escapes. Newlines and tabs stay. Everything the gate sends is
/// untrusted and must not drive the terminal.
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\t' => out.push(c),
            c if c.is_control() || is_bidi_control(c) || matches!(c, '\u{2028}' | '\u{2029}') => {
                escape(c, &mut out)
            }
            c => out.push(c),
        }
    }
    out
}

/// [`sanitize`] for a field that must stay on one line — signal names, policy
/// ids and versions, rule packs, error text. Also escapes newlines and tabs and
/// every format character, so nothing can break the line or hide in it.
pub fn sanitize_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || is_format_or_separator(c) {
            escape(c, &mut out);
        } else {
            out.push(c);
        }
    }
    out
}

fn width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// A styled run of text; a frame line is a list of these.
type Seg = (Role, bool, String);

struct Frame {
    style: Style,
    inner: usize,
    lines: Vec<Vec<Seg>>,
    /// Indices of lines that are dividers rather than content.
    dividers: Vec<usize>,
}

/// Verdict frame content width (columns between the side bars, padding excluded).
const INNER: usize = 68;
const MAX_SIGNALS: usize = 12;
const MAX_OUTPUT_LINES: usize = 40;

impl Frame {
    fn new(style: Style) -> Self {
        Frame {
            style,
            inner: INNER,
            lines: Vec::new(),
            dividers: Vec::new(),
        }
    }

    fn push(&mut self, segs: Vec<Seg>) {
        let segs = if self.style.ascii {
            segs.into_iter()
                .map(|(r, b, t)| (r, b, asciify(&t)))
                .collect()
        } else {
            segs
        };
        self.lines.push(segs);
    }

    fn divider(&mut self) {
        self.dividers.push(self.lines.len());
        self.lines.push(Vec::new());
    }

    fn glyphs(&self) -> [&'static str; 9] {
        // tl, tr, bl, br, horizontal, vertical, t-left, t-right, (spare)
        if self.style.ascii {
            ["+", "+", "+", "+", "-", "|", "+", "+", " "]
        } else {
            ["╭", "╮", "╰", "╯", "─", "│", "├", "┤", " "]
        }
    }

    fn render(&self) -> String {
        let [tl, tr, bl, br, h, v, tee_l, tee_r, _] = self.glyphs();
        let gold = |s: &str| self.style.paint(Role::Gold, false, s);
        let rule = h.repeat(self.inner + 2);
        let mut out = String::new();
        out.push_str(&gold(&format!("{tl}{rule}{tr}")));
        out.push('\n');
        for (i, segs) in self.lines.iter().enumerate() {
            if self.dividers.contains(&i) {
                out.push_str(&gold(&format!("{tee_l}{rule}{tee_r}")));
            } else {
                let used: usize = segs.iter().map(|(_, _, t)| width(t)).sum();
                let pad = " ".repeat(self.inner.saturating_sub(used));
                out.push_str(&gold(v));
                out.push(' ');
                for (role, bold, text) in segs {
                    out.push_str(&self.style.paint(*role, *bold, text));
                }
                out.push_str(&pad);
                out.push(' ');
                out.push_str(&gold(v));
            }
            out.push('\n');
        }
        out.push_str(&gold(&format!("{bl}{rule}{br}")));
        out.push('\n');
        out
    }
}

/// The few typographic characters the frame uses, in ASCII, for piped output.
fn asciify(text: &str) -> String {
    text.replace('—', "-")
        .replace('×', "x")
        .replace('…', "...")
        .replace('·', "|")
}

/// Word-wrap `text` to `max` display columns; very long words are split.
fn wrap(text: &str, max: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for logical in text.split('\n') {
        let logical = logical.replace('\t', "  ");
        let mut cur = String::new();
        let mut cur_w = 0;
        let flush = |cur: &mut String, cur_w: &mut usize, lines: &mut Vec<String>| {
            lines.push(std::mem::take(cur));
            *cur_w = 0;
        };
        for word in logical.split_inclusive(' ') {
            let ww = width(word);
            if cur_w + ww > max && cur_w > 0 {
                flush(&mut cur, &mut cur_w, &mut lines);
            }
            if ww > max {
                for c in word.chars() {
                    let cw = c.width().unwrap_or(0);
                    if cur_w + cw > max {
                        flush(&mut cur, &mut cur_w, &mut lines);
                    }
                    cur.push(c);
                    cur_w += cw;
                }
            } else {
                cur.push_str(word);
                cur_w += ww;
            }
        }
        lines.push(cur);
    }
    lines
        .into_iter()
        .map(|l| l.trim_end().to_string())
        .collect()
}

/// A result as a person reads it, the site's four words. The API has its own names.
pub fn verdict_label(action: Action) -> &'static str {
    match action {
        Action::Allow => "PASSED",
        Action::Reject => "BLOCKED",
        Action::Censor | Action::Redact => "REMOVED",
        Action::Obfuscate => "MASKED",
    }
}

/// `SECRET ×1, EMAIL ×2` — placeholder categories only, never values.
pub fn map_summary(map: &std::collections::BTreeMap<String, String>) -> String {
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for placeholder in map.keys() {
        let category = placeholder
            .rsplit_once('_')
            .map(|(c, _)| c)
            .unwrap_or(placeholder);
        *counts.entry(category).or_default() += 1;
    }
    counts
        .iter()
        .map(|(c, n)| format!("{} ×{n}", sanitize_line(c)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The human verdict frame for one judged prompt.
pub fn verdict_frame(style: Style, v: &Verdict) -> String {
    let jewel = Role::for_action(v.action);
    let bullet = if style.ascii { "*" } else { "◆" };
    let mut f = Frame::new(style);

    let title = "ARCHANGEL MICHAEL".to_string();
    let label = format!("{bullet} {}", verdict_label(v.action));
    let gap = INNER.saturating_sub(width(&title) + width(&label));
    f.push(vec![
        (Role::Gold, true, title),
        (Role::Ivory, false, " ".repeat(gap)),
        (jewel, true, label),
    ]);
    f.divider();

    let mut meta = format!(
        "risk {:.2}  ·  policy {} v{}",
        v.risk_score,
        sanitize_line(&v.policy_id),
        sanitize_line(&v.policy_version)
    );
    if let Some(ms) = v.latency_ms {
        meta.push_str(&format!("  ·  {ms:.1} ms"));
    }
    f.push(vec![(Role::Ash, false, meta)]);
    if let Some(pack) = &v.rule_pack {
        f.push(vec![(
            Role::Ash,
            false,
            format!(
                "rule pack {} v{}",
                sanitize_line(&pack.id),
                sanitize_line(&pack.version)
            ),
        )]);
    }

    if !v.signals.is_empty() {
        f.divider();
        f.push(vec![(
            Role::Gold,
            false,
            format!("found ({})", v.signals.len()),
        )]);
        for s in v.signals.iter().take(MAX_SIGNALS) {
            f.push(vec![
                (jewel, false, format!("  {bullet} ")),
                (Role::Ivory, false, signal_line_text(s, INNER - 4)),
            ]);
        }
        if v.signals.len() > MAX_SIGNALS {
            f.push(vec![(
                Role::Ash,
                false,
                format!("  … and {} more", v.signals.len() - MAX_SIGNALS),
            )]);
        }
        // A comment or indentation alone, or a secret under a policy that only reports it.
        if v.action == Action::Allow {
            f.push(vec![(
                Role::Ash,
                false,
                "  reported only: this policy doesn't act on it".to_string(),
            )]);
        }
    }

    f.divider();
    match (&v.output_prompt, v.action) {
        (None, _) | (_, Action::Reject) => {
            f.push(vec![(Role::Gold, false, "what is sent".to_string())]);
            f.push(vec![(
                Role::Ash,
                false,
                "  nothing: a blocked text is never sent".to_string(),
            )]);
        }
        (Some(out), _) => {
            f.push(vec![(Role::Gold, false, "what is sent".to_string())]);
            let wrapped = wrap(&sanitize(out), INNER - 2);
            for line in wrapped.iter().take(MAX_OUTPUT_LINES) {
                f.push(vec![(Role::Ivory, false, format!("  {line}"))]);
            }
            if wrapped.len() > MAX_OUTPUT_LINES {
                f.push(vec![(
                    Role::Ash,
                    false,
                    format!("  … {} more lines", wrapped.len() - MAX_OUTPUT_LINES),
                )]);
            }
        }
    }

    if let Some(map) = v.obfuscation_map.as_ref().filter(|m| !m.is_empty()) {
        f.divider();
        f.push(vec![(
            Role::Sapphire,
            false,
            format!("masked ({}): {}", map.len(), map_summary(map)),
        )]);
        f.push(vec![(
            Role::Ash,
            false,
            "  the real values aren't shown; --emit-map writes them down".to_string(),
        )]);
    }
    f.render()
}

fn signal_line_text(s: &Signal, max: usize) -> String {
    let span = match s.span {
        Some((a, b)) => format!("[{a}, {b}]"),
        None => String::new(),
    };
    let score = format!("{:.2}", s.score);
    let tail = if span.is_empty() {
        score
    } else {
        format!("{score}  {span}")
    };
    let name = sanitize_line(&s.name);
    let room = max.saturating_sub(width(&tail) + 2);
    let name_w = width(&name);
    let name = if name_w > room {
        crate::render::clip(&name, room)
    } else {
        name
    };
    let pad = max.saturating_sub(width(&name) + width(&tail)).max(2);
    format!("{name}{}{tail}", " ".repeat(pad))
}

/// Cut to at most `max` display columns, ending in `…` when clipped.
pub fn clip(s: &str, max: usize) -> String {
    if width(s) <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0;
    for c in s.chars() {
        let cw = c.width().unwrap_or(0);
        if w + cw + 1 > max {
            break;
        }
        out.push(c);
        w += cw;
    }
    out.push('…');
    out
}

/// One line printed as a signal arrives during `--stream`.
pub fn signal_stream_line(style: Style, s: &Signal) -> String {
    let bullet = if style.ascii { "*" } else { "◆" };
    let span = match s.span {
        Some((a, b)) => format!("  [{a}, {b}]"),
        None => String::new(),
    };
    format!(
        "{} {}  {}{}",
        style.paint(Role::Gold, false, bullet),
        style.paint(Role::Ivory, false, &sanitize_line(&s.name)),
        style.paint(Role::Ash, false, &format!("{:.2}", s.score)),
        style.paint(Role::Ash, false, &span),
    )
}

/// A one-line error for the terminal (stderr).
pub fn error_line(style: Style, message: &str) -> String {
    format!(
        "{} {}",
        style.paint(Role::Ruby, true, "quis:"),
        sanitize_line(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn color_level_follows_colorterm_and_tty() {
        let tty = |pairs: &[(&str, &str)]| Style::detect(ColorChoice::Auto, true, &env_of(pairs));
        assert_eq!(
            tty(&[("COLORTERM", "truecolor")]).color,
            ColorLevel::TrueColor
        );
        assert_eq!(tty(&[("COLORTERM", "24bit")]).color, ColorLevel::TrueColor);
        assert_eq!(tty(&[("COLORTERM", "yes")]).color, ColorLevel::Ansi16);
        assert_eq!(tty(&[]).color, ColorLevel::Ansi16);
        assert_eq!(tty(&[("TERM", "dumb")]), Style::PLAIN);
    }

    #[test]
    fn no_color_and_non_tty_give_plain_text() {
        let env = env_of(&[("COLORTERM", "truecolor"), ("NO_COLOR", "1")]);
        let s = Style::detect(ColorChoice::Auto, true, &env);
        assert_eq!(s.color, ColorLevel::None);
        assert!(!s.ascii, "NO_COLOR keeps the box-drawing frame");
        let piped = Style::detect(
            ColorChoice::Auto,
            false,
            &env_of(&[("COLORTERM", "truecolor")]),
        );
        assert_eq!(piped, Style::PLAIN);
        assert_eq!(
            Style::detect(ColorChoice::Never, true, &env_of(&[])),
            Style::PLAIN
        );
        let forced = Style::detect(ColorChoice::Always, false, &env_of(&[("NO_COLOR", "1")]));
        assert_eq!(forced.color, ColorLevel::Ansi16);
    }

    #[test]
    fn sanitize_neutralises_terminal_escapes() {
        let s = sanitize("a\u{1b}[31mb\u{7}\nc\u{9b}");
        assert!(!s.contains('\u{1b}') && !s.contains('\u{7}') && !s.contains('\u{9b}'));
        assert!(s.contains('\n'));
        assert!(s.contains("\\u{001b}"));
    }

    #[test]
    fn bidi_and_format_controls_are_escaped_in_prompts_and_fields() {
        let nasty = "a\u{202e}b\u{2066}c\u{2069}d\u{2028}e\u{2029}f\u{200b}g\u{feff}h";
        // A prompt keeps its newlines and tabs but loses every reordering control.
        let p = sanitize(&format!("{nasty}\n\tz"));
        for c in ['\u{202e}', '\u{2066}', '\u{2069}', '\u{2028}', '\u{2029}'] {
            assert!(!p.contains(c), "{c:?} in {p:?}");
        }
        assert!(p.contains("\\u{202e}") && p.ends_with("\n\tz"));
        // A single-line field loses newlines, tabs and every format character too.
        let l = sanitize_line(&format!("{nasty}\n\tz"));
        assert!(!l.contains(['\n', '\t', '\u{202e}', '\u{200b}', '\u{feff}', '\u{2028}']));
        assert!(l.contains("\\u{000a}") && l.contains("\\u{0009}"));
        // Ordinary text, including non-ASCII, is untouched.
        assert_eq!(sanitize_line("naïve — 日本語 ✓"), "naïve — 日本語 ✓");
    }

    #[test]
    fn wrap_respects_width_and_splits_long_words() {
        for line in wrap("aaa bbb ccc dddddddddddddddd", 8) {
            assert!(width(&line) <= 8, "{line:?}");
        }
        assert_eq!(wrap("a\n\nb", 10), vec!["a", "", "b"]);
    }

    #[test]
    fn map_summary_counts_categories_without_values() {
        let mut m = std::collections::BTreeMap::new();
        m.insert("SECRET_1".to_string(), "sk-test-CANARY-1".to_string());
        m.insert("API_KEY_1".to_string(), "x".to_string());
        m.insert("API_KEY_2".to_string(), "y".to_string());
        let s = map_summary(&m);
        assert_eq!(s, "API_KEY ×2, SECRET ×1");
        assert!(!s.contains("CANARY"));
    }
}
