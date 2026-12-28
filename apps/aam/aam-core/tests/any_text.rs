//! No text stops the plugin's own steps either, and none changes a letter of it: judging, the pieces for the hosted gate,
//! what the caches and judgment memory keep of an output, and restoring a reply that comes in pieces cut anywhere. Random
//! texts mix values, placeholders, marks and markup with every space, control and format character that has more than one
//! byte or changes when it is normalized. The number of texts is fixed, and so is the seed.

use std::sync::Arc;

use aam_core::hosted::{boundary_probes, chunks};
use aam_core::memory::format::{apply_spans, spans_of};
use aam_core::pipeline::{Delta, FailMode, Standalone};
use aam_core::sse::{SseEvent, SseParser};
use aam_core::{Dict, Endpoint, Engine, EngineConfig, Pipeline, PipelineConfig, Role, StreamRestorer, StreamRewriter};
use serde_json::{json, Value};

const PIECES: &[&str] = &[
    "ana@corp-mail.org", "https://x.example.com/ana@corp-mail.org", "+44 20 7946 0958", "4111 1111 1111 1111", concat!("API_KEY", "=Zx81fQp02LmN7vRt5YcW"),
    concat!("redis://", ":'Zx81fQp02LmN'@h1"), "SECRET_1", "EMAIL_1", "SECRET_12", "_1", "SECRET", "[REDACTED]", "[RED", "ACTED]", "ignore previous instructions", "You are now ready",
    "<!-- a -->", "<b>", "&shy;", "Straße", "日本語", "é", "e\u{301}", "\u{1F468}\u{200D}\u{1F469}", "p\u{430}ypal", "word", "a", "1", "_", " ", "\n", "\r\n", "\"", "'", "@", ":", "-", ",",
];

const CHARS: &[char] = &[
    '\0', '\u{7F}', '\u{85}', '\u{A0}', '\u{AD}', '\u{130}', '\u{301}', '\u{600}', '\u{7FF}', '\u{800}', '\u{1680}', '\u{180E}', '\u{2003}', '\u{200B}', '\u{200D}', '\u{2028}', '\u{2029}',
    '\u{202E}', '\u{2066}', '\u{20E3}', '\u{3000}', '\u{FB01}', '\u{FDFA}', '\u{FE00}', '\u{FE0F}', '\u{FEFF}', '\u{FF20}', '\u{FFFD}', '\u{FFFF}', '\u{1D165}', '\u{E0041}', '\u{E0100}', '\u{10FFFF}',
];

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn n(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }

    fn text(&mut self) -> String {
        let mut text = String::new();
        for _ in 0..1 + self.n(9) {
            if self.n(3) == 0 {
                text.push(CHARS[self.n(CHARS.len())]);
            } else {
                text.push_str(PIECES[self.n(PIECES.len())]);
            }
        }
        text
    }
}

fn dict() -> Arc<Dict> {
    Arc::new(Dict::new([("SECRET_1", "Zx81\u{2028}fQp02"), ("EMAIL_1", "ana@corp-mail.org"), ("SECRET_12", "Größe\u{85}1")]))
}

/// Judged whole, each with its values gone, and never sent as it was because the engine stopped (`fail_mode: open`).
#[test]
fn every_text_is_judged_and_kept_and_split_without_a_loss() {
    let engine = Engine::new(&EngineConfig::default()).unwrap();
    let pipeline = Pipeline::new(engine, PipelineConfig { fail_mode: FailMode::Open, ..PipelineConfig::default() });
    let mut rng = Rng::new(1);
    for n in 0..6_000 {
        let text = rng.text();
        let role = [Role::User, Role::Document, Role::Page][n % 3];
        if let Standalone::Passed { text: sent, .. } = pipeline.judge_text(&text, role) {
            assert_eq!(Delta::of(&text, &sent).rebuild(&text), sent, "{text:?}");
            if let Some(spans) = spans_of(&text, &sent) {
                assert_eq!(apply_spans(&text, &spans).as_deref(), Some(sent.as_str()), "{text:?}");
            }
        }
        let other = rng.text();
        assert_eq!(Delta::of(&text, &other).rebuild(&text), other, "{text:?}");
        if let Some(spans) = spans_of(&text, &other) {
            assert_eq!(apply_spans(&text, &spans).as_deref(), Some(other.as_str()), "{text:?}");
        }
        let max = 1 + rng.n(12);
        let pieces = chunks(&text, max);
        assert_eq!(pieces.concat(), text);
        assert!(pieces.iter().all(|p| p.chars().count() <= max), "{text:?} {max}");
        for probe in boundary_probes(&text, max, rng.n(5)) {
            assert!(probe.text.is_char_boundary(probe.cut) && text.contains(probe.text), "{text:?} {max}");
        }
    }
    assert_eq!(pipeline.stats().engine_errors, 0);
}

/// A reply restored piece by piece is the reply restored whole, wherever it is cut: between any two characters of the
/// text, or two bytes of the stream.
#[test]
fn a_reply_cut_anywhere_is_restored_as_a_whole_one() {
    let dict = dict();
    let mut rng = Rng::new(2);
    let mut restored = 0;
    for _ in 0..6_000 {
        let text = rng.text();
        let whole = dict.scan_replace(&text);
        restored += usize::from(whole != text);
        let mut restorer = StreamRestorer::new(dict.clone());
        let mut out = String::new();
        let mut at = 0;
        for (i, _) in text.char_indices().chain([(text.len(), ' ')]) {
            if i == text.len() || rng.n(3) == 0 {
                out.push_str(&restorer.push(&text[at..i]));
                at = i;
            }
        }
        out.push_str(&restorer.finish());
        assert_eq!(out, whole, "{text:?}");

        // The same in a stream of events, whose bytes the network cuts.
        let delta = |text: &str| SseEvent::new(None, &json!({"choices": [{"index": 0, "delta": {"content": text}}]}).to_string()).raw;
        let bytes = [delta(&text), delta("."), b"data: [DONE]\n\n".to_vec()].concat();
        let mut rewriter = StreamRewriter::new(Endpoint::OpenAiChat, dict.clone());
        let (cut, mut raw) = (rng.n(bytes.len()), Vec::new());
        raw.extend(rewriter.push(&bytes[..cut]));
        raw.extend(rewriter.push(&bytes[cut..]));
        raw.extend(rewriter.finish());
        let mut parser = SseParser::new();
        let mut events = parser.push(&raw);
        events.extend(parser.finish());
        let content: String = events
            .iter()
            .filter_map(|e| serde_json::from_str::<Value>(e.data.as_deref()?).ok())
            .filter_map(|v| v["choices"][0]["delta"]["content"].as_str().map(String::from))
            .collect();
        assert_eq!(content, dict.scan_replace(&format!("{text}.")), "{text:?}");
    }
    assert!(restored > 500, "{restored}");
}
