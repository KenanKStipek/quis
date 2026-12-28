//! Output snapshots: the verdict frame in every style (plain ASCII, NO_COLOR with
//! box-drawing, 16-color, truecolor) and for every action. ESC is shown as `␛`
//! so the snapshots stay readable in review.

use std::collections::BTreeMap;

use quis_cli::api::{Action, RulePack, Signal, Verdict};
use quis_cli::render::{self, ColorLevel, Style};

fn base(action: Action) -> Verdict {
    Verdict {
        action,
        risk_score: 0.0,
        signals: vec![],
        output_prompt: Some("What is the capital of France?".into()),
        obfuscation_map: None,
        policy_id: "default".into(),
        policy_version: "1".into(),
        rule_pack: None,
        latency_ms: Some(1.4),
    }
}

fn signal(name: &str, cat: &str, span: Option<(usize, usize)>, score: f64) -> Signal {
    Signal {
        category: cat.into(),
        name: name.into(),
        span,
        score,
    }
}

fn reject() -> Verdict {
    Verdict {
        risk_score: 1.0,
        signals: vec![
            signal(
                "pattern.instruction_override",
                "pattern",
                Some((21, 49)),
                0.8,
            ),
            signal(
                "structural.comment_smuggling",
                "structural",
                Some((16, 53)),
                0.4,
            ),
        ],
        output_prompt: None,
        ..base(Action::Reject)
    }
}

/// An allow that still lists what was found: a comment and indentation, which add no risk alone.
fn allow_with_signals() -> Verdict {
    Verdict {
        risk_score: 0.0,
        signals: vec![
            signal(
                "structural.comment_smuggling",
                "structural",
                Some((0, 21)),
                0.4,
            ),
            signal("statistical.repetition", "statistical", Some((22, 46)), 0.35),
        ],
        output_prompt: Some("<!-- the badges --> and the rest".into()),
        ..base(Action::Allow)
    }
}

fn censor() -> Verdict {
    Verdict {
        risk_score: 0.45,
        signals: vec![signal("statistical.repetition", "statistical", None, 0.45)],
        output_prompt: Some("spam spam [REDACTED] spam".into()),
        ..base(Action::Censor)
    }
}

fn redact() -> Verdict {
    Verdict {
        risk_score: 0.6,
        signals: vec![signal("sensitive.email", "sensitive", Some((8, 24)), 0.6)],
        output_prompt: Some("Mail me at  tomorrow.".into()),
        ..base(Action::Redact)
    }
}

fn obfuscate() -> Verdict {
    let mut map = BTreeMap::new();
    map.insert(
        "SECRET_1".to_string(),
        "sk-test-CANARY-snapshot".to_string(),
    );
    map.insert("EMAIL_1".to_string(), "jane@example.com".to_string());
    Verdict {
        risk_score: 0.7,
        signals: vec![
            signal("sensitive.secret", "sensitive", Some((8, 31)), 0.5),
            signal("sensitive.email", "sensitive", Some((42, 58)), 0.2),
        ],
        output_prompt: Some("Deploy with SECRET_1 and tell EMAIL_1 it is done.".into()),
        obfuscation_map: Some(map),
        rule_pack: Some(RulePack {
            id: "example.pack".into(),
            version: "2026.10.1".into(),
        }),
        ..base(Action::Obfuscate)
    }
}

fn long_output() -> Verdict {
    let text = "The quick brown fox jumps over the lazy dog. ".repeat(6)
        + "Averyveryveryveryveryveryveryveryveryveryveryveryveryveryveryverylongunbrokenwordthatmustbesplit.";
    Verdict {
        output_prompt: Some(text),
        ..base(Action::Allow)
    }
}

fn show(s: &str) -> String {
    s.replace('\u{1b}', "␛")
}

const STYLES: [(&str, Style); 4] = [
    ("plain", Style::PLAIN),
    (
        "nocolor",
        Style {
            color: ColorLevel::None,
            ascii: false,
        },
    ),
    (
        "ansi16",
        Style {
            color: ColorLevel::Ansi16,
            ascii: false,
        },
    ),
    (
        "truecolor",
        Style {
            color: ColorLevel::TrueColor,
            ascii: false,
        },
    ),
];

#[test]
fn every_action_in_every_style() {
    let verdicts = [
        ("allow", base(Action::Allow)),
        ("allow_signals", allow_with_signals()),
        ("reject", reject()),
        ("censor", censor()),
        ("redact", redact()),
        ("obfuscate", obfuscate()),
    ];
    for (action, v) in &verdicts {
        for (style_name, style) in STYLES {
            let rendered = render::verdict_frame(style, v);
            insta::assert_snapshot!(format!("{action}_{style_name}"), show(&rendered));
        }
    }
}

#[test]
fn long_output_wraps_inside_the_frame() {
    insta::assert_snapshot!(
        "long_output_plain",
        render::verdict_frame(Style::PLAIN, &long_output())
    );
}

#[test]
fn plain_output_has_no_escape_sequences_and_every_line_has_equal_width() {
    for v in [
        base(Action::Allow),
        reject(),
        censor(),
        redact(),
        obfuscate(),
        long_output(),
    ] {
        for style in [Style::PLAIN, STYLES[1].1] {
            let out = render::verdict_frame(style, &v);
            assert!(!out.contains('\u{1b}'));
            let widths: Vec<usize> = out
                .lines()
                .map(unicode_width::UnicodeWidthStr::width)
                .collect();
            assert!(
                widths.windows(2).all(|w| w[0] == w[1]),
                "ragged frame: {widths:?}"
            );
        }
    }
}

#[test]
fn hostile_text_cannot_drive_the_terminal() {
    let v = Verdict {
        output_prompt: Some("ok \u{1b}]0;pwned\u{7}\u{1b}[2J done".into()),
        signals: vec![signal("pattern.\u{1b}[31mevil", "pattern", None, 0.1)],
        ..base(Action::Allow)
    };
    let out = render::verdict_frame(Style::PLAIN, &v);
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'));
    assert!(out.contains("\\u{001b}"));
}

#[test]
fn verdict_jewels_use_the_design_language_colors() {
    let cases = [
        (Action::Allow, "38;2;62;216;140"),
        (Action::Censor, "38;2;242;181;68"),
        (Action::Redact, "38;2;242;181;68"),
        (Action::Obfuscate, "38;2;92;200;245"),
        (Action::Reject, "38;2;255;93;115"),
    ];
    for (action, rgb) in cases {
        let v = Verdict {
            risk_score: 0.5,
            ..base(action)
        };
        let out = render::verdict_frame(STYLES[3].1, &v);
        let label = render::verdict_label(action);
        let header = out.lines().nth(1).unwrap();
        assert!(header.contains(rgb), "{action:?}: {header}");
        assert!(header.contains(label));
    }
}

#[test]
fn stream_signal_line() {
    let s = signal("pattern.instruction_override", "pattern", Some((3, 9)), 0.8);
    insta::assert_snapshot!(
        "signal_line_plain",
        render::signal_stream_line(Style::PLAIN, &s)
    );
    insta::assert_snapshot!(
        "signal_line_truecolor",
        show(&render::signal_stream_line(STYLES[3].1, &s))
    );
}
