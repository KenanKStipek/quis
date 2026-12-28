//! The four calls of a team's computer to our cloud (`/v1/computers` in the API contract), and what an answer means
//! (`team.json`, `answer_cases`). Nothing else goes there: the code or the key, the name the person typed, quis's version and
//! what [`super::report`] makes.
//!
//! The network is the person's own: the proxy and the certificates that the environment names, as the proxy to the models
//! uses them. That is safe for the guardrails, which carry a signature of their own.

use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{json, Value};

use super::report::{self, DayReport};

pub const QUIS: &str = env!("CARGO_PKG_VERSION");
const CONNECT: Duration = Duration::from_secs(5);
/// One call, from its start to the last byte of its answer.
const WHOLE: Duration = Duration::from_secs(20);
/// The same for the last one: the person waits for it, and it changes nothing here.
const LAST: Duration = Duration::from_secs(5);
/// The largest answer read: a document of 2 MiB, escaped twice.
const MOST: usize = 16 * 1024 * 1024;

/// What came back. No `Debug`: a key or a word may be in it.
#[derive(Clone, Default)]
pub struct Answer {
    /// `None`: no answer.
    pub status: Option<u16>,
    /// The body, where it is JSON.
    pub body: Value,
    /// `Retry-After`, in seconds.
    pub retry_after: Option<u64>,
    /// The gate's clock (`Date`), in seconds since 1970.
    pub date: Option<i64>,
}

/// What a sync's answer means for the guardrails and the numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Means {
    /// Take the guardrails in it; the numbers go on.
    Take,
    /// The gate took this computer out of its team: the only answer on which anything is deleted.
    Leave,
    /// Everything stays, and the numbers wait.
    Keep(Problem),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    UnknownComputer,
    /// The key can't be read here, so nobody was asked.
    KeyBad,
    NoPlan,
    Unreachable,
    /// It answered, and what came was refused.
    BadAnswer,
    UpdateQuis,
}

impl Problem {
    pub const ALL: [Problem; 6] = [Problem::UnknownComputer, Problem::KeyBad, Problem::NoPlan, Problem::Unreachable, Problem::BadAnswer, Problem::UpdateQuis];

    pub fn code(self) -> &'static str {
        match self {
            Problem::UnknownComputer => "unknown_computer",
            Problem::KeyBad => "key_bad",
            Problem::NoPlan => "no_plan",
            Problem::Unreachable => "unreachable",
            Problem::BadAnswer => "bad_answer",
            Problem::UpdateQuis => "update_quis",
        }
    }

    pub fn parse(code: &str) -> Option<Problem> {
        Problem::ALL.into_iter().find(|p| p.code() == code)
    }
}

/// What a sync's final answer means (`status` `None`: none came). A proxy's 401, or a gate that doesn't know the key after a
/// restore, changes nothing.
pub fn means(status: Option<u16>, code: Option<&str>) -> Means {
    match (status, code) {
        (Some(200), _) => Means::Take,
        (Some(401), Some("computer_removed")) => Means::Leave,
        (Some(401), Some("unauthorized")) => Means::Keep(Problem::UnknownComputer),
        (Some(402), Some("plan_required" | "hosted_paused")) => Means::Keep(Problem::NoPlan),
        _ => Means::Keep(Problem::Unreachable),
    }
}

impl Answer {
    /// The gate's own code for what went wrong.
    pub fn code(&self) -> Option<&str> {
        self.body.get("code").and_then(Value::as_str)
    }
}

/// The gate at `base`. No `Debug`: a request holds the key.
pub struct Gate {
    base: String,
}

impl Gate {
    pub fn new(base: &str) -> Gate {
        Gate { base: base.trim_end_matches('/').into() }
    }

    /// What the team behind a code asks for. The code stays good.
    pub fn preview(&self, code: &str) -> Answer {
        self.call(reqwest::Method::POST, "/v1/computers/preview", None, Some(json!({"code": code}).to_string()), WHOLE)
    }

    pub fn join(&self, code: &str, name: &str) -> Answer {
        self.call(reqwest::Method::POST, "/v1/computers/join", None, Some(json!({"code": code, "name": name, "quis": QUIS}).to_string()), WHOLE)
    }

    pub fn sync(&self, key: &str, have: u64, state: &str, counts: Option<&DayReport>) -> Answer {
        self.call(reqwest::Method::POST, "/v1/computers/me/sync", Some(key), Some(report::sync_body(have, QUIS, state, counts)), WHOLE)
    }

    /// Whether the gate has this computer in its team no more.
    pub fn leave(&self, key: &str) -> bool {
        let answer = self.call(reqwest::Method::DELETE, "/v1/computers/me", Some(key), None, LAST);
        answer.status.is_some_and(|s| (200..300).contains(&s)) || means(answer.status, answer.code()) == Means::Leave
    }

    fn call(&self, method: reqwest::Method, path: &str, key: Option<&str>, body: Option<String>, most: Duration) -> Answer {
        let url = format!("{}{path}", self.base);
        let key = key.map(str::to_string);
        // On a thread of its own: some callers are inside a runtime.
        let answer = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
            runtime.block_on(async { tokio::time::timeout(most, ask(method, &url, key, body)).await.ok().flatten() })
        });
        let answer = answer.join().ok().flatten().unwrap_or_default();
        tracing::debug!(path, status = answer.status, code = answer.code().filter(|c| c.len() < 32), "the team's gate");
        answer
    }
}

async fn ask(method: reqwest::Method, url: &str, key: Option<String>, body: Option<String>) -> Option<Answer> {
    let mut client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).connect_timeout(CONNECT).user_agent(concat!("quis/", env!("CARGO_PKG_VERSION")));
    // `http://` is only ever this computer itself: no proxy knows it.
    if url.starts_with("http://") {
        client = client.no_proxy();
    }
    for cert in crate::server::extra_roots() {
        client = client.add_root_certificate(cert);
    }
    let mut request = client.build().ok()?.request(method, url).header("accept", "application/json");
    if let Some(key) = key {
        request = request.bearer_auth(key);
    }
    if let Some(body) = body {
        request = request.header("content-type", "application/json").body(body);
    }
    let response = request.send().await.ok()?;
    let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok());
    let mut answer = Answer {
        status: Some(response.status().as_u16()),
        body: Value::Null,
        retry_after: header("retry-after").and_then(|v| v.trim().parse().ok()),
        date: header("date").and_then(http_date),
    };
    let mut bytes = Vec::new();
    let mut parts = response.bytes_stream();
    while let Some(part) = parts.next().await {
        // Cut off, or too long: an answer without its body is none.
        bytes.extend_from_slice(&part.ok()?);
        if bytes.len() > MOST {
            return None;
        }
    }
    answer.body = serde_json::from_slice(&bytes).unwrap_or_default();
    Some(answer)
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`, the one form that is written today.
fn http_date(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let parts: Vec<&str> = text.split_once(", ")?.1.split(' ').collect();
    let [day, month, year, clock, "GMT"] = parts[..] else { return None };
    let month = MONTHS.iter().position(|m| *m == month)? + 1;
    aam_activity::time::parse(&format!("{year}-{month:02}-{day:0>2}T{clock}Z"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gates_clock() {
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        for none in ["", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994", "Sun, 31 Feb 1994 08:49:37 GMT", "Sun, 06 Nov 1994 08:49:37 CET"] {
            assert_eq!(http_date(none), None, "{none}");
        }
    }
}
