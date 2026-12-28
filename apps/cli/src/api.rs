//! The `/v1` API as the CLI sees it: result types and a small
//! blocking client for `POST /v1/process` and `POST /v1/process/stream` (SSE).
//! Responses are read leniently — fields the CLI does not know are ignored.

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::validate_url;
use crate::exit::CliError;
use crate::sse::{Event, EventReader};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Reject,
    Censor,
    Redact,
    Obfuscate,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Reject => "reject",
            Action::Censor => "censor",
            Action::Redact => "redact",
            Action::Obfuscate => "obfuscate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    pub category: String,
    pub name: String,
    #[serde(default)]
    pub span: Option<(usize, usize)>,
    #[serde(default)]
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RulePack {
    pub id: String,
    pub version: String,
}

/// The API's `Result`. The `--json` output is this shape minus the
/// obfuscation map (see [`Verdict::without_map`]).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub action: Action,
    pub risk_score: f64,
    #[serde(default)]
    pub signals: Vec<Signal>,
    #[serde(default)]
    pub output_prompt: Option<String>,
    /// Radioactive: placeholder → original. Never printed, logged or
    /// stored by the CLI; it reaches the caller only through `--emit-map`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscation_map: Option<BTreeMap<String, String>>,
    pub policy_id: String,
    pub policy_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_pack: Option<RulePack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
}

// A derived Debug would print the map's originals into any `{:?}`.
impl std::fmt::Debug for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verdict")
            .field("action", &self.action)
            .field("risk_score", &self.risk_score)
            .field("signals", &self.signals)
            .field("output_prompt", &self.output_prompt)
            .field(
                "obfuscation_map",
                &self
                    .obfuscation_map
                    .as_ref()
                    .map(|m| format!("<{} placeholders>", m.len())),
            )
            .field("policy_id", &self.policy_id)
            .field("policy_version", &self.policy_version)
            .field("rule_pack", &self.rule_pack)
            .field("latency_ms", &self.latency_ms)
            .finish()
    }
}

impl Verdict {
    /// The verdict as `--json` prints it: everything but the obfuscation map.
    pub fn without_map(&self) -> Verdict {
        Verdict {
            obfuscation_map: None,
            ..self.clone()
        }
    }
}

/// One prompt to judge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    pub prompt: String,
    pub policy_id: Option<String>,
    pub target_model: Option<String>,
}

pub struct Client {
    agent: ureq::Agent,
    base: String,
    api_key: Option<String>,
}

impl Client {
    pub fn new(api_url: &str, api_key: Option<String>) -> Result<Self, CliError> {
        validate_url(api_url)?;
        // No redirects: the Authorization header must only ever go where the
        // user pointed it.
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(30))
            .user_agent(concat!("quis/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Client {
            agent,
            base: api_url.trim_end_matches('/').to_string(),
            api_key,
        })
    }

    fn post(&self, path: &str) -> ureq::Request {
        let mut req = self.agent.post(&format!("{}{}", self.base, path));
        if let Some(key) = &self.api_key {
            req = req.set("Authorization", &format!("Bearer {key}"));
        }
        req
    }

    fn body(req: &Request) -> serde_json::Value {
        let mut body = serde_json::json!({ "prompt": req.prompt });
        if let Some(p) = &req.policy_id {
            body["policy_id"] = p.clone().into();
        }
        if let Some(m) = &req.target_model {
            body["target_model"] = m.clone().into();
        }
        body
    }

    /// `POST /v1/process`.
    pub fn process(&self, req: &Request) -> Result<Verdict, CliError> {
        let resp = self
            .post("/v1/process")
            .set("Accept", "application/json")
            .send_json(Self::body(req))
            .map_err(classify)?;
        reject_redirect(resp.status())?;
        let text = resp.into_string().map_err(|_| {
            CliError::Network("the connection broke while the result came in".into())
        })?;
        parse_verdict(&text)
    }

    /// `POST /v1/process/stream` (SSE). `on_event` sees every event as it
    /// arrives; the stream ends at `done` or when the server closes it.
    pub fn stream(
        &self,
        req: &Request,
        on_event: &mut dyn FnMut(StreamEvent) -> Result<(), CliError>,
    ) -> Result<(), CliError> {
        let resp = self
            .post("/v1/process/stream")
            .set("Accept", "text/event-stream")
            .send_json(Self::body(req))
            .map_err(classify)?;
        reject_redirect(resp.status())?;
        read_stream(resp.into_reader(), on_event)
    }
}

/// Redirects are never followed (the key goes only where the user pointed it);
/// say so instead of failing to read a redirect body.
fn reject_redirect(status: u16) -> Result<(), CliError> {
    if (300..400).contains(&status) {
        return Err(CliError::Usage(format!(
            "the hosted service sent quis to another address (HTTP {status}): check --api-url"
        )));
    }
    Ok(())
}

/// An SSE event from `/v1/process/stream`, decoded.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamEvent {
    Signal(Signal),
    Verdict(Verdict),
    /// Per-item processing error reported by the server.
    Error(String),
    Done,
}

pub fn parse_verdict(text: &str) -> Result<Verdict, CliError> {
    let mut v: Verdict = serde_json::from_str(text)
        .map_err(|_| CliError::Server("the hosted service gave an answer that quis can't read".into()))?;
    // gate-core sums an empty f32 list to -0.0; show and emit a plain 0.0.
    v.risk_score += 0.0;
    Ok(v)
}

fn decode_event(event: Event) -> Result<Option<StreamEvent>, CliError> {
    let unreadable =
        |name: &str| CliError::Server(format!("the hosted service gave an answer that quis can't read ({name})"));
    Ok(match event.name.as_str() {
        "signal" => Some(StreamEvent::Signal(
            serde_json::from_str(&event.data).map_err(|_| unreadable("signal"))?,
        )),
        "verdict" => Some(StreamEvent::Verdict(parse_verdict(&event.data)?)),
        "error" => Some(StreamEvent::Error(error_text(&event.data))),
        "done" => Some(StreamEvent::Done),
        // Unknown events are additive API growth; skip them.
        _ => None,
    })
}

/// Drive an SSE body, handing each event to `on_event`, until `done` or the end
/// of the body. `done` is not required, but a verdict is: a body that ends
/// without having delivered one (with or without `done`) is an error — the
/// prompt was never judged, so the CLI fails closed. An `Err` from `on_event`
/// stops the stream at once and is returned.
pub fn read_stream(
    body: impl Read,
    on_event: &mut dyn FnMut(StreamEvent) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut reader = EventReader::new(BufReader::new(body));
    let mut verdicts = 0usize;
    loop {
        let event = match reader.next_event() {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(_) => {
                return Err(CliError::Network("the connection broke in the middle".into()));
            }
        };
        let Some(decoded) = decode_event(event)? else {
            continue;
        };
        let finished = decoded == StreamEvent::Done;
        if matches!(decoded, StreamEvent::Verdict(_)) {
            verdicts += 1;
        }
        on_event(decoded)?;
        if finished {
            break;
        }
    }
    if verdicts == 0 {
        return Err(CliError::Server(
            "the answer ended without a result".into(),
        ));
    }
    Ok(())
}

/// Pull a short message out of an error body: `{"error": "…"}` or
/// `{"error": {"message": "…"}}`; anything else is summarised, never dumped.
fn error_text(body: &str) -> String {
    let value: Option<serde_json::Value> = serde_json::from_str(body).ok();
    let msg = value.as_ref().and_then(|v| {
        let e = v.get("error").or_else(|| v.get("message"))?;
        e.as_str()
            .map(str::to_owned)
            .or_else(|| e.get("message")?.as_str().map(str::to_owned))
    });
    let msg = msg.unwrap_or_else(|| "no details".to_string());
    crate::render::sanitize_line(&truncate(&msg, 200))
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

fn classify(err: ureq::Error) -> CliError {
    match err {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            classify_answer(code, &body)
        }
        ureq::Error::Transport(t) => {
            // The transport message carries the URL and OS error, never the key.
            CliError::Network(format!("can't reach the hosted service: {}", t.kind()))
        }
    }
}

/// A refused call by its status and its body: a 402 names what to
/// do (`plan_required`: no plan and no active trial; else no active plan and the trial used up), and a
/// 403 the gate did not write (no JSON error code: a proxy's or an edge's
/// page) is not called a refused key. The rest is [`classify_status`].
pub fn classify_answer(code: u16, body: &str) -> CliError {
    let error_code = aam_core::hosted::error_body_code(Some(body));
    match (code, error_code.as_deref()) {
        (402, Some("plan_required")) => CliError::Server(
            "this account has no plan and no active trial, so the hosted service checks nothing for it (HTTP 402 \
             plan_required; a new account's trial starts once its email is verified): choose a plan in the console"
                .into(),
        ),
        (402, _) => CliError::Server(
            "the hosted service is paused for this account: it has no active plan, and its trial allowance is used up \
             (HTTP 402 hosted_paused): choose or renew a plan in the console"
                .into(),
        ),
        (403, None) => CliError::Network(
            "something between this computer and the hosted service refused the request (HTTP 403, not the service's \
             own answer: a proxy, a firewall or an IP allowlist): check the network and the service's address"
                .into(),
        ),
        _ => classify_status(code, &error_text(body)),
    }
}

pub fn classify_status(code: u16, detail: &str) -> CliError {
    match code {
        401 | 403 => CliError::Auth(format!(
            "the hosted service refused the API key (HTTP {code}): run quis login, or set QUIS_API_KEY"
        )),
        408 | 504 => CliError::Network(format!("the hosted service took too long (HTTP {code})")),
        400 | 404 | 405 | 413 | 415 | 422 => CliError::Usage(format!(
            "the hosted service refused the request (HTTP {code}): {detail}"
        )),
        429 => CliError::Server("too many requests with this key (HTTP 429): try again in a moment".into()),
        _ => CliError::Server(format!("the hosted service failed (HTTP {code}): {detail}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(body: &str) -> (Vec<StreamEvent>, Result<(), CliError>) {
        let mut events = Vec::new();
        let res = read_stream(body.as_bytes(), &mut |e| {
            events.push(e);
            Ok(())
        });
        (events, res)
    }

    #[test]
    fn stream_decodes_signals_then_verdict_then_done() {
        let body = "event: signal\ndata: {\"category\":\"pattern\",\"name\":\"pattern.x\",\"span\":[1,4],\"score\":0.5}\n\n\
                    event: verdict\ndata: {\"action\":\"allow\",\"risk_score\":0.0,\"policy_id\":\"default\",\"policy_version\":\"1\",\"output_prompt\":\"hi\"}\n\n\
                    event: done\ndata: {}\n\n";
        let (events, res) = collect(body);
        res.unwrap();
        assert!(matches!(events[0], StreamEvent::Signal(_)));
        assert!(matches!(events[1], StreamEvent::Verdict(_)));
        assert_eq!(events[2], StreamEvent::Done);
    }

    #[test]
    fn events_are_delivered_before_the_next_bytes_are_read() {
        use std::cell::RefCell;
        use std::rc::Rc;

        /// Hands out one chunk per `read`, logging each request for more bytes.
        struct Paced {
            chunks: Vec<&'static [u8]>,
            log: Rc<RefCell<Vec<String>>>,
        }
        impl Read for Paced {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.chunks.is_empty() {
                    self.log.borrow_mut().push("eof".into());
                    return Ok(0);
                }
                let chunk = self.chunks.remove(0);
                self.log.borrow_mut().push(format!("read {}", chunk.len()));
                buf[..chunk.len()].copy_from_slice(chunk);
                Ok(chunk.len())
            }
        }

        let log = Rc::new(RefCell::new(Vec::new()));
        let body = Paced {
            chunks: vec![
                b"event: signal\ndata: {\"category\":\"p\",\"name\":\"n\",\"score\":0.1}\n\n",
                b"event: verdict\ndata: {\"action\":\"allow\",\"risk_score\":0.0,\"policy_id\":\"d\",\"policy_version\":\"1\"}\n\nevent: done\ndata: {}\n\n",
            ],
            log: log.clone(),
        };
        let sink = log.clone();
        read_stream(body, &mut |e| {
            sink.borrow_mut().push(match e {
                StreamEvent::Signal(_) => "signal".into(),
                StreamEvent::Verdict(_) => "verdict".into(),
                StreamEvent::Done => "done".into(),
                StreamEvent::Error(_) => "error".into(),
            });
            Ok(())
        })
        .unwrap();
        let log = log.borrow();
        let signal_at = log.iter().position(|l| l == "signal").unwrap();
        let second_read = log.iter().rposition(|l| l.starts_with("read")).unwrap();
        assert!(
            signal_at < second_read,
            "the signal must surface before the next read: {log:?}"
        );
    }

    #[test]
    fn stream_without_verdict_fails_closed() {
        let (_, res) =
            collect("event: signal\ndata: {\"category\":\"p\",\"name\":\"n\",\"score\":0.1}\n\n");
        assert_eq!(res.unwrap_err().code(), crate::exit::SERVER);
    }

    #[test]
    fn status_codes_map_to_error_classes() {
        assert_eq!(classify_status(401, "").code(), crate::exit::AUTH);
        assert_eq!(classify_status(403, "").code(), crate::exit::AUTH);
        assert_eq!(classify_status(400, "x").code(), crate::exit::USAGE);
        assert_eq!(classify_status(413, "x").code(), crate::exit::USAGE);
        assert_eq!(classify_status(500, "x").code(), crate::exit::SERVER);
        assert_eq!(classify_status(429, "x").code(), crate::exit::SERVER);
        assert_eq!(classify_status(504, "x").code(), crate::exit::NETWORK);
    }

    /// A 402 says what to do (no plan and no trial, or a used-up trial), and a 403 the
    /// gate did not write (a proxy's or an edge's page) is not called a refused key: it exits as a
    /// network failure, as hybrid mode's `hosted.blocked` does. A 402 exits as before.
    #[test]
    fn a_402_and_an_edges_403_say_what_to_do() {
        let fixture = |name: &str| std::fs::read_to_string(format!("{}/tests/fixtures/contract/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let no_plan = classify_answer(402, &fixture("Error.402_plan_required.json"));
        assert_eq!(no_plan.code(), crate::exit::SERVER);
        assert!(no_plan.to_string().contains("no plan and no active trial") && no_plan.to_string().contains("choose a plan"), "{no_plan}");
        assert!(no_plan.to_string().contains("once its email is verified"), "{no_plan}");
        let paused = classify_answer(402, &fixture("Error.402_hosted_paused.json"));
        // True for a lapsed subscriber too, never "your trial" alone.
        assert!(paused.to_string().contains("no active plan, and its trial allowance is used up") && paused.to_string().contains("choose or renew a plan"), "{paused}");
        let page = "<html><body><h1>403 Forbidden</h1></body></html>";
        let blocked = classify_answer(403, page);
        assert_eq!(blocked.code(), crate::exit::NETWORK, "as hybrid mode's hosted.blocked");
        assert!(blocked.to_string().contains("not the service's") && !blocked.to_string().contains("refused the API key"), "{blocked}");
        let scope = classify_answer(403, &fixture("Error.403_scope_sync.json"));
        assert!(scope.to_string().contains("refused the API key"), "{scope}");
    }

    #[test]
    fn error_text_extracts_message_and_strips_controls() {
        assert_eq!(
            error_text("{\"error\":\"unknown policy_id: x\"}"),
            "unknown policy_id: x"
        );
        assert_eq!(error_text("{\"error\":{\"message\":\"m\"}}"), "m");
        assert_eq!(error_text("<html>"), "no details");
        assert!(!error_text("{\"error\":\"a\\u001b[31mred\"}").contains('\u{1b}'));
    }
}
