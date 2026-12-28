//! A small axum app standing in for the gate (`/v1/process`, `/v1/process/stream`).
//! Binds an ephemeral port on 127.0.0.1; tests never touch a real host.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::Router;

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub accept: Option<String>,
    pub body: String,
}

pub enum Reply {
    Json(u16, String),
    /// An SSE body delivered in chunks, pausing between them.
    Sse(Vec<String>),
    /// Send one signal, then break the connection mid-stream.
    Broken,
}

type Handler = dyn Fn(&Recorded) -> Reply + Send + Sync;

struct AppState {
    handler: Box<Handler>,
    seen: Arc<Mutex<Vec<Recorded>>>,
}

pub struct MockServer {
    pub url: String,
    seen: Arc<Mutex<Vec<Recorded>>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MockServer {
    pub fn start(handler: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) -> Self {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(AppState {
            handler: Box::new(handler),
            seen: seen.clone(),
        });
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                addr_tx.send(listener.local_addr().unwrap()).unwrap();
                let app = Router::new().fallback(serve).with_state(state);
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    })
                    .await
                    .unwrap();
            });
        });
        let addr = addr_rx.recv().unwrap();
        MockServer {
            url: format!("http://{addr}"),
            seen,
            shutdown: Some(shutdown),
            thread: Some(thread),
        }
    }

    /// Always answer `/v1/process` with this JSON body.
    pub fn json(status: u16, body: &str) -> Self {
        let body = body.to_string();
        Self::start(move |_| Reply::Json(status, body.clone()))
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

async fn serve(State(state): State<Arc<AppState>>, req: Request<Body>) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let rec = Recorded {
        method: parts.method.to_string(),
        path: parts.uri.path().to_string(),
        authorization: header("authorization"),
        accept: header("accept"),
        body: String::from_utf8_lossy(&bytes).into_owned(),
    };
    state.seen.lock().unwrap().push(rec.clone());
    match (state.handler)(&rec) {
        Reply::Json(status, body) => Response::builder()
            .status(StatusCode::from_u16(status).unwrap())
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap(),
        Reply::Sse(chunks) => Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(Body::from_stream(paced(chunks)))
            .unwrap(),
        Reply::Broken => Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(Body::from_stream(broken()))
            .unwrap(),
    }
}

type ChunkResult = Result<Vec<u8>, std::io::Error>;

/// Chunks with a short pause between them, so the client sees them arrive one
/// at a time.
fn paced(chunks: Vec<String>) -> impl futures_util::Stream<Item = ChunkResult> {
    futures_util::stream::unfold((chunks.into_iter(), true), |(mut it, first)| async move {
        if !first {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let chunk = it.next()?;
        Some((Ok(chunk.into_bytes()), (it, false)))
    })
}

/// One signal, a pause long enough for it to be flushed, then a broken connection.
fn broken() -> impl futures_util::Stream<Item = ChunkResult> {
    futures_util::stream::unfold(0, |step| async move {
        match step {
            0 => Some((
                Ok(b"event: signal\ndata: {\"category\":\"pattern\",\"name\":\"pattern.x\",\"score\":0.5}\n\n".to_vec()),
                1,
            )),
            1 => {
                tokio::time::sleep(Duration::from_millis(150)).await;
                Some((Err(std::io::Error::other("connection reset")), 2))
            }
            _ => None,
        }
    })
}
