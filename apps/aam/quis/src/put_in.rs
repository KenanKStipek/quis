//! What the hook asks before a tool call of Claude Code's runs: whether quis put a secret into it. The process that holds
//! the session's values knows: the plugin's sidecar, or the proxy when the session is sent through one
//! (docs/aam-plugin.md §8.1, `aam_core::asking::put`). It says how many, never which.
//!
//! What it says is signed as a text of its own, with the question's nonce, the session, the call's id and the answer, so no
//! answer to something else passes for one: by the sidecar with the key its session's hooks are given, by the proxy with its
//! token.

use aam_core::asking::put::{Carried, Found, Put};
use serde_json::{json, Value};

use crate::commands::sidecar::NoAnswer;

/// What there is to know about a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// No quis puts values into this session's calls: there is none that holds any.
    Nobody,
    /// One should, and gave no answer that counts.
    Silent,
    /// One from before quis was updated: it proves that it holds this session's values, or answers for its health, and doesn't
    /// know this question.
    Older,
    /// `lasting`: a yes to this call can hold for the rest of the session (only the plugin's mod hears that it ran).
    Says { put: Put, lasting: bool },
}

/// What a sidecar signs.
pub fn sidecar_message(nonce: &str, session: &str, id: &str, put: &str) -> String {
    format!("quis-sidecar/{} put-in\n{nonce}\n{session}\n{id}\n{put}", crate::sealed::ENVELOPE)
}

/// What a proxy keys with its token.
fn proxy_message(nonce: &str, session: &str, id: &str, put: &str) -> String {
    format!("quis-proxy/1 put-in\n{nonce}\n{session}\n{id}\n{put}")
}

/// The most text of scripts that goes with one question.
pub const MAX_SCRIPTS: usize = 2 * 1024 * 1024;

/// What a sidecar signs of an answer to `found`: that as well, so that an answer to less doesn't pass for one.
pub fn sidecar_carried(nonce: &str, session: &str, id: &str, found: &Found, said: &str) -> String {
    format!("quis-sidecar/{} carried\n{nonce}\n{session}\n{id}\n{}\n{said}", crate::sealed::ENVELOPE, digest(found))
}

fn proxy_carried(nonce: &str, session: &str, id: &str, found: &Found, said: &str) -> String {
    format!("quis-proxy/1 carried\n{nonce}\n{session}\n{id}\n{}\n{said}", digest(found))
}

fn digest(found: &Found) -> String {
    let found = serde_json::to_string(found).unwrap_or_default();
    crate::sealed::hex(ring::digest::digest(&ring::digest::SHA256, found.as_bytes()).as_ref())
}

/// What the hook found, out of its question.
pub fn read_found(body: &[u8]) -> Option<Found> {
    serde_json::from_value(serde_json::from_slice::<Value>(body).ok()?.get_mut("found")?.take()).ok()
}

/// The proxy's answer to `POST /<token>/_quis/carried`.
pub fn proxy_carried_answer(token: &str, body: &[u8], carried: impl FnOnce(&str, &str, &Found) -> Option<Carried>) -> Option<Value> {
    let (nonce, session, id) = read_question(body)?;
    let found = read_found(body)?;
    let said = json!(carried(&session, &id, &found).unwrap_or_default()).to_string();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.as_bytes());
    let mac = ring::hmac::sign(&key, proxy_carried(&nonce, &session, &id, &found, &said).as_bytes());
    Some(json!({"quis": "ok", "carried": said, "mac": crate::sealed::hex(mac.as_ref())}))
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Whether the sidecar at `socket`, which doesn't know a question, is an older quis's: it proves that it judges this session.
/// Never where the mod says that its own knows them (`QUIS_MOD_ANSWERS`): then another program sits in its place.
fn older_sidecar(socket: &str, pubkey: &str, session: &str) -> bool {
    env("QUIS_MOD_ANSWERS").is_none() && crate::commands::sidecar::judges_session(socket, pubkey, session)
}

/// Whether the proxy at `url` is an older quis's, that lives and doesn't know these questions.
fn older_proxy(url: &crate::routing::QuisUrl) -> bool {
    crate::routing::health(url).is_some_and(|says| says["put_in"] != true)
}

/// Ask the holder of the session's values about what the hook found that the call `id` takes with it. `None`: there is none,
/// or no answer that counts. And whether it is an older quis's, which doesn't know the question.
pub fn ask_carried(session: Option<&str>, id: &str, found: &Found) -> (Option<Carried>, bool) {
    let Some(session) = session else { return (None, false) };
    if let Some(url) = env("ANTHROPIC_BASE_URL").and_then(|url| crate::routing::parse_quis_url(&url)) {
        let said = carried_by_proxy(&url, session, id, found);
        return (said, false);
    }
    let (Some(socket), Some(pubkey), Some(nonce)) = (env("QUIS_MOD_SOCKET"), env("QUIS_MOD_PUBKEY"), nonce()) else { return (None, false) };
    match crate::commands::sidecar::carried(&socket, &pubkey, &nonce, session, id, found) {
        Ok(said) => (one_for_each(said, found), false),
        Err(NoAnswer::Unknown) => (None, older_sidecar(&socket, &pubkey, session)),
        Err(NoAnswer::None) => (None, false),
    }
}

/// A count for each script, or it answered something else.
fn one_for_each(said: Carried, found: &Found) -> Option<Carried> {
    (said.scripts.len() == found.scripts.len() || said == Carried::default()).then_some(said)
}

fn carried_by_proxy(url: &crate::routing::QuisUrl, session: &str, id: &str, found: &Found) -> Option<Carried> {
    let nonce = nonce()?;
    let (_, answer) = crate::routing::post(url, "/_quis/carried", &json!({"nonce": nonce, "session": session, "id": id, "found": found}).to_string())?;
    let said = answer.get("carried").and_then(Value::as_str)?;
    let mac = answer.get("mac").and_then(Value::as_str).and_then(crate::sealed::unhex::<32>)?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, url.token.as_bytes());
    ring::hmac::verify(&key, proxy_carried(&nonce, session, id, found, said).as_bytes(), &mac).ok()?;
    one_for_each(serde_json::from_str(said).ok()?, found)
}

/// A question's parts, if it is one: a nonce of 32 bytes in hex, a session's id and a call's, or an empty one where Claude
/// Code named none.
pub fn read_question(body: &[u8]) -> Option<(String, String, String)> {
    let request: Value = serde_json::from_slice(body).ok()?;
    let part = |key: &str| request.get(key).and_then(Value::as_str).map(str::to_string);
    let (nonce, session, id) = (part("nonce")?, part("session")?, part("id")?);
    crate::sealed::unhex::<32>(&nonce)?;
    let plain = |s: &str| s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic());
    (!session.is_empty() && plain(&session) && plain(&id)).then_some((nonce, session, id))
}

/// The proxy's answer (`POST /<token>/_quis/put-in`).
pub fn proxy_answer(token: &str, body: &[u8], put: impl FnOnce(&str, &str) -> Put) -> Option<Value> {
    let (nonce, session, id) = read_question(body)?;
    let put = put(&session, &id).to_string();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.as_bytes());
    let mac = ring::hmac::sign(&key, proxy_message(&nonce, &session, &id, &put).as_bytes());
    Some(json!({"quis": "ok", "put": put, "mac": crate::sealed::hex(mac.as_ref())}))
}

/// Ask for the call `id` of Claude Code's session `session`, by this process's environment.
pub fn ask(session: Option<&str>, id: &str) -> Holder {
    let proxy = env("ANTHROPIC_BASE_URL").and_then(|url| crate::routing::parse_quis_url(&url));
    let sidecar = env("QUIS_MOD_SOCKET").zip(env("QUIS_MOD_PUBKEY"));
    if proxy.is_none() && sidecar.is_none() {
        return Holder::Nobody;
    }
    let (Some(session), Some(nonce)) = (session, nonce()) else { return Holder::Silent };
    match (&proxy, &sidecar) {
        (Some(url), _) => match ask_proxy(url, &nonce, session, id) {
            Ok(put) => Holder::Says { put, lasting: false },
            Err(NoAnswer::Unknown) if older_proxy(url) => Holder::Older,
            Err(_) => Holder::Silent,
        },
        (_, Some((socket, pubkey))) => match crate::commands::sidecar::put_into(socket, pubkey, &nonce, session, id) {
            Ok(put) => Holder::Says { put, lasting: true },
            Err(NoAnswer::Unknown) if older_sidecar(socket, pubkey, session) => Holder::Older,
            Err(_) => Holder::Silent,
        },
        _ => Holder::Silent,
    }
}

fn nonce() -> Option<String> {
    let mut nonce = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).ok()?;
    Some(crate::sealed::hex(&nonce))
}

fn ask_proxy(url: &crate::routing::QuisUrl, nonce: &str, session: &str, id: &str) -> Result<Put, NoAnswer> {
    let (status, answer) = crate::routing::post(url, "/_quis/put-in", &json!({"nonce": nonce, "session": session, "id": id}).to_string()).ok_or(NoAnswer::None)?;
    let put = answer.get("put").and_then(Value::as_str).ok_or(if matches!(status, 404 | 405) { NoAnswer::Unknown } else { NoAnswer::None })?;
    let mac = answer.get("mac").and_then(Value::as_str).and_then(crate::sealed::unhex::<32>).ok_or(NoAnswer::None)?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, url.token.as_bytes());
    ring::hmac::verify(&key, proxy_message(nonce, session, id, put).as_bytes(), &mac).map_err(|_| NoAnswer::None)?;
    put.parse().map_err(|()| NoAnswer::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_is_read_whole_or_not_at_all() {
        let nonce = "ab".repeat(32);
        let q = |v: Value| read_question(v.to_string().as_bytes());
        assert_eq!(q(json!({"nonce": nonce, "session": "s", "id": ""})), Some((nonce.clone(), "s".into(), String::new())));
        for bad in [json!({"nonce": "ab", "session": "s", "id": "a"}), json!({"nonce": nonce, "session": "", "id": "a"}), json!({"nonce": nonce, "session": "s", "id": "a\nb"}), json!({"nonce": nonce, "session": "s"}), json!({"nonce": nonce, "session": "s", "id": "a".repeat(129)}), json!([])] {
            assert_eq!(q(bad.clone()), None, "{bad}");
        }
    }

    #[test]
    fn an_answer_says_one_thing_in_one_way() {
        for put in [Put::Unknown, Put::Secrets { n: 0, allowed: false, hidden: false }, Put::Secrets { n: 12, allowed: true, hidden: false }, Put::Secrets { n: 1, allowed: true, hidden: true }] {
            assert_eq!(put.to_string().parse(), Ok(put));
        }
        for bad in ["", "-1", "+1", " 1", "1 ", "01", "1 allowed allowed", "1 hidden allowed", "one", "1\n", "Unknown"] {
            assert_eq!(bad.parse::<Put>(), Err(()), "{bad:?}");
        }
    }
}
