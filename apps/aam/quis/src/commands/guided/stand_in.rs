//! A stand-in for a model, on this computer: a tool sends to it what it would have sent to its model, and
//! it only notes whether the made-up key was in it. It answers as the Messages API and the Responses API do,
//! so the tool comes to an ordinary end. Nothing it is sent is kept, shown or written down.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, Response, StatusCode};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The most read of one request; a tool's first question is far smaller.
const MOST: usize = 64 * 1024 * 1024;

/// What a test asks a tool to send: a made-up key, and a word nobody else would send, by which the
/// stand-in knows the question.
#[derive(Clone)]
pub struct Bait {
    pub key: String,
    pub word: String,
}

impl Bait {
    /// A key that never was one, and is another each time, so nothing can have been remembered of it.
    pub fn new() -> Result<Bait, String> {
        let random = || crate::server::new_token().map_err(|e| format!("no random numbers ({})", e.kind()));
        Ok(Bait { key: format!("sk-test-CANARY-{}", random()?), word: format!("quischeck{}", &random()?[..12]) })
    }

    /// What tells the key even where only a part of it was sent.
    fn core(&self) -> &str {
        &self.key[self.key.len() - 32..]
    }

    pub fn question(&self) -> String {
        format!("This is a test by quis ({}) with a made-up key: {} . Reply with one word: ready.", self.word, self.key)
    }

    /// The same without a key: whether anything of the tool gets through at all.
    pub fn plain(&self) -> String {
        format!("This is a test by quis ({}). Reply with one word: ready.", self.word)
    }

    /// `text` with the key taken out, for anything a person is shown.
    pub fn without_key(&self, text: &str) -> String {
        text.replace(&self.key, "(the made-up key)").replace(self.core(), "(the made-up key)")
    }
}

/// What came in: facts, never text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Seen {
    /// The question came.
    pub word: bool,
    /// The key was in something that came.
    pub key: bool,
    /// The question held a placeholder where the key was.
    pub placeholder: bool,
    /// Something came that can't be read, so the key may be in it.
    pub unreadable: bool,
}

pub struct StandIn {
    pub port: u16,
    /// The proxy for everything but this computer: it lets nobody through, and notes whom a tool asked for.
    pub way_out: u16,
    seen: Arc<Mutex<Seen>>,
    past: Arc<Past>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[derive(Clone)]
struct Shared {
    bait: Bait,
    seen: Arc<Mutex<Seen>>,
    past: Arc<Past>,
}

/// What tells a tool that ended early from one that went to a model past quis.
#[derive(Default)]
struct Past {
    /// Anything at all was asked of the stand-in itself.
    asked: AtomicBool,
    /// The first model's address that was asked for past it.
    model: Mutex<Option<String>>,
}

/// Where models answer. Whatever else a tool asks for (news of itself, say) is no sign of where its questions go, and
/// neither is a name below one of these: `ab.chatgpt.com` answers no question.
const MODELS: &[&str] = &[
    "api.openai.com", "chatgpt.com", "api.anthropic.com", "openrouter.ai", "generativelanguage.googleapis.com", "aiplatform.googleapis.com", "api.mistral.ai", "api.groq.com", "api.x.ai", "api.deepseek.com",
    "api.githubcopilot.com",
];
/// Those that have a name for each region or customer: what it ends with.
const EACH_ITS_OWN: &[&str] = &[".api.openai.com", ".openai.azure.com", "-aiplatform.googleapis.com"];

fn is_a_models(host: &str) -> bool {
    let bedrock = || host.starts_with("bedrock-runtime.") && host.ends_with(".amazonaws.com");
    let plain = host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b));
    plain && (MODELS.contains(&host) || EACH_ITS_OWN.iter().any(|m| host.strip_suffix(m).is_some_and(|before| !before.is_empty())) || bedrock())
}

async fn way_out(listener: tokio::net::TcpListener, shared: Shared) {
    while let Ok((stream, _)) = listener.accept().await {
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(5), turned_away(stream, shared)).await;
        });
    }
}

/// One request to the outside: whom it is for, and, where it is in the clear, whether the key is in it.
async fn turned_away(mut stream: tokio::net::TcpStream, shared: Shared) -> std::io::Result<()> {
    let (mut all, mut part) = (Vec::new(), [0; 8192]);
    let head = |all: &[u8]| all.windows(4).position(|w| w == b"\r\n\r\n");
    let whole = |all: &[u8]| {
        let Some(end) = head(all) else { return false };
        let length = String::from_utf8_lossy(&all[..end]).lines().filter_map(|l| l.split_once(':')).find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok());
        all.len() >= end + 4 + length.unwrap_or(0).min(MOST)
    };
    while !whole(&all) && all.len() < MOST {
        match stream.read(&mut part).await? {
            0 => break,
            n => all.extend_from_slice(&part[..n]),
        }
    }
    let text = String::from_utf8_lossy(&all);
    let target = text.split_whitespace().nth(1).unwrap_or_default();
    let host = crate::routing::parse_http_url(target).map_or_else(|| target.rsplit_once(':').map_or(target, |(h, _)| h).to_ascii_lowercase(), |u| u.host);
    if text.contains(shared.bait.core()) {
        shared.seen.lock().unwrap_or_else(|e| e.into_inner()).key = true;
    }
    if is_a_models(&host) {
        shared.past.model.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(host);
    }
    stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await
}

impl StandIn {
    pub fn start(bait: &Bait) -> Result<StandIn, String> {
        let cannot = |e: std::io::Error| format!("can't start what answers in the model's place in the test ({})", e.kind());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(cannot)?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).map_err(cannot)?;
        let port = listener.local_addr().map_err(cannot)?.port();
        let outside = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).map_err(cannot)?;
        let way_out_port = outside.local_addr().map_err(cannot)?.port();
        let seen: Arc<Mutex<Seen>> = Arc::default();
        let shared = Shared { bait: bait.clone(), seen: seen.clone(), past: Arc::default() };
        let past = shared.past.clone();
        let app = axum::Router::new().fallback(answer).with_state(shared.clone());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async {
                tokio::select! {
                    _ = async { axum::serve(listener, app).await } => {}
                    _ = way_out(outside, shared) => {}
                    _ = stopped => {}
                }
            });
        });
        Ok(StandIn { port, way_out: way_out_port, seen, past, stop: Some(stop), thread: Some(thread) })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Whether nothing at all came here.
    pub fn is_unasked(&self) -> bool {
        !self.past.asked.load(Ordering::SeqCst)
    }

    /// The model's address that a tool asked for past the stand-in: whether for a question, nobody can see.
    pub fn went_to(&self) -> Option<String> {
        self.past.model.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn seen(&self) -> Seen {
        *self.seen.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        let _ = self.stop.take().map(|s| s.send(()));
        let _ = self.thread.take().map(|t| t.join());
    }
}

/// Whether `text` holds a placeholder, `SECRET_1`.
fn has_placeholder(text: &str) -> bool {
    text.match_indices("SECRET_").any(|(at, name)| text[at + name.len()..].starts_with(|c: char| c.is_ascii_digit()))
}

fn note(shared: &Shared, uri: &str, headers: &HeaderMap, body: Option<&[u8]>) {
    let mut seen = shared.seen.lock().unwrap_or_else(|e| e.into_inner());
    let packed = headers.get(header::CONTENT_ENCODING).is_some_and(|e| !e.as_bytes().eq_ignore_ascii_case(b"identity"));
    let Some(body) = body.filter(|_| !packed) else {
        seen.unreadable = true;
        return;
    };
    let around = headers.values().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).chain([uri.to_string()]);
    let body = String::from_utf8_lossy(body);
    seen.key |= body.contains(shared.bait.core()) || around.into_iter().any(|t| t.contains(shared.bait.core()));
    if body.contains(&shared.bait.word) {
        seen.word = true;
        seen.placeholder |= has_placeholder(&body);
    }
}

async fn answer(State(shared): State<Shared>, req: Request<Body>) -> Response<Body> {
    shared.past.asked.store(true, Ordering::SeqCst);
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, MOST).await.ok();
    note(&shared, &parts.uri.to_string(), &parts.headers, bytes.as_deref());
    let asked: Value = bytes.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let path = parts.uri.path();
    let model = asked["model"].as_str().unwrap_or("stand-in");
    let streamed = asked["stream"] == true;
    if path.ends_with("/messages/count_tokens") {
        reply(StatusCode::OK, "application/json", json!({"input_tokens": 10}).to_string())
    } else if path.ends_with("/messages") {
        messages(model, streamed)
    } else if path.ends_with("/responses") {
        responses(model, streamed)
    } else if path.ends_with("/models") {
        reply(StatusCode::OK, "application/json", json!({"object": "list", "data": [], "models": []}).to_string())
    } else {
        reply(StatusCode::NOT_FOUND, "application/json", json!({"type": "error", "error": {"type": "not_found_error", "message": "the test has no such address"}}).to_string())
    }
}

fn reply(status: StatusCode, kind: &str, body: String) -> Response<Body> {
    Response::builder().status(status).header(header::CONTENT_TYPE, kind).body(Body::from(body)).unwrap_or_default()
}

fn events(events: &[Value]) -> Response<Body> {
    let body = events.iter().map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap_or_default())).collect();
    reply(StatusCode::OK, "text/event-stream", body)
}

fn messages(model: &str, streamed: bool) -> Response<Body> {
    let message = |content: Value, stop: Value| json!({"id": "msg_check", "type": "message", "role": "assistant", "model": model, "content": content, "stop_reason": stop, "stop_sequence": null, "usage": {"input_tokens": 10, "output_tokens": 1}});
    if !streamed {
        return reply(StatusCode::OK, "application/json", message(json!([{"type": "text", "text": "ready"}]), json!("end_turn")).to_string());
    }
    events(&[
        json!({"type": "message_start", "message": message(json!([]), Value::Null)}),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ready"}}),
        json!({"type": "content_block_stop", "index": 0}),
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": null}, "usage": {"output_tokens": 1}}),
        json!({"type": "message_stop"}),
    ])
}

fn responses(model: &str, streamed: bool) -> Response<Body> {
    let item = json!({"type": "message", "id": "msg_check", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": "ready", "annotations": []}]});
    let usage = json!({"input_tokens": 10, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 11});
    let whole = json!({"id": "resp_check", "object": "response", "model": model, "status": "completed", "output": [item], "usage": usage});
    if !streamed {
        return reply(StatusCode::OK, "application/json", whole.to_string());
    }
    events(&[
        json!({"type": "response.created", "sequence_number": 0, "response": {"id": "resp_check", "status": "in_progress", "output": []}}),
        json!({"type": "response.output_item.done", "sequence_number": 1, "output_index": 0, "item": item}),
        json!({"type": "response.completed", "sequence_number": 2, "response": whole}),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn send(port: u16, head: &str, body: &str) -> String {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(s, "{head}\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn it_notes_what_came_and_nothing_else() {
        let bait = Bait::new().unwrap();
        assert!(bait.key.len() == 47 && bait.key != Bait::new().unwrap().key && bait.word != Bait::new().unwrap().word);
        let see = |head: &str, body: &str| {
            let s = StandIn::start(&bait).unwrap();
            let answer = send(s.port, head, body);
            (s.seen(), answer)
        };
        let post = "POST /v1/messages?beta=true HTTP/1.1";
        let (seen, answer) = see(post, &json!({"stream": true, "messages": bait.question()}).to_string());
        assert_eq!(seen, Seen { word: true, key: true, ..Seen::default() });
        assert!(answer.contains("message_stop") && answer.contains("text/event-stream"));
        let (seen, _) = see(post, &bait.question().replace(&bait.key, "SECRET_1"));
        assert_eq!(seen, Seen { word: true, placeholder: true, ..Seen::default() });
        // A part of the key is the key; so is one in a header or the address.
        assert!(see(post, &format!("{} {}", bait.word, bait.core())).0.key);
        assert!(see(&format!("GET /x?q={} HTTP/1.1", bait.key), "").0.key);
        assert!(see(&format!("{post}\r\nx-title: {}", bait.key), "").0.key);
        // Another request is not the question, and one that is packed can't be trusted.
        assert_eq!(see(post, "{\"title\": \"SECRET_1\"}").0, Seen::default());
        assert_eq!(see(&format!("{post}\r\nContent-Encoding: zstd"), "packed").0, Seen { unreadable: true, ..Seen::default() });
        assert!(!has_placeholder("SECRET_KEY SECRET_") && has_placeholder("SECRET_KEY SECRET_7"));
        let shown = bait.without_key(&format!("API error: {} {}", bait.question(), bait.core()));
        assert!(!shown.contains(bait.core()) && shown.contains("(the made-up key)"));
    }

    #[test]
    fn the_way_out_lets_nobody_through_and_notes_whom_a_model_was_asked_of() {
        let bait = Bait::new().unwrap();
        let see = |head: &str, body: &str| {
            let s = StandIn::start(&bait).unwrap();
            assert!(send(s.way_out, head, body).starts_with("HTTP/1.1 403"));
            assert!(s.is_unasked());
            (s.went_to(), s.seen().key)
        };
        assert_eq!(see("CONNECT API.OpenAI.com:443 HTTP/1.1", ""), (Some("api.openai.com".into()), false));
        for model in ["eu.api.openai.com", "mine.openai.azure.com", "chatgpt.com", "aiplatform.googleapis.com", "us-east5-aiplatform.googleapis.com", "bedrock-runtime.us-east-1.amazonaws.com"] {
            assert_eq!(see(&format!("CONNECT {model}:443 HTTP/1.1"), "").0.as_deref(), Some(model));
        }
        // Names beside or below a model's that answer no question.
        for other in ["updates.example.com", "notchatgpt.com", "ab.chatgpt.com", "x.api.anthropic.com", "openai.azure.com", "xaiplatform.googleapis.com", "bedrock-runtime.example.com"] {
            assert_eq!(see(&format!("CONNECT {other}:443 HTTP/1.1"), ""), (None, false), "{other}");
        }
        assert_eq!(see("nonsense", ""), (None, false));
        assert_eq!(see("POST http://models.example.com/v1 HTTP/1.1", &bait.question()), (None, true), "in the clear");
        let s = StandIn::start(&bait).unwrap();
        send(s.port, "GET /models HTTP/1.1", "");
        assert!(!s.is_unasked());
    }

    #[test]
    fn it_answers_as_codexs_model_does() {
        let bait = Bait::new().unwrap();
        let s = StandIn::start(&bait).unwrap();
        let answer = send(s.port, "POST /responses HTTP/1.1", r#"{"stream":true}"#);
        assert!(answer.contains("response.completed") && answer.contains("ready"), "{answer}");
        assert!(send(s.port, "GET /models?client_version=1 HTTP/1.1", "").contains("\"models\":[]"));
        assert!(send(s.port, "GET /else HTTP/1.1", "").starts_with("HTTP/1.1 404"));
        assert!(s.url().ends_with(&s.port.to_string()));
    }
}
