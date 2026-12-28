//! A stand-in for our cloud's part for a team's computers (`/v1/computers` in the API contract), on a free port of this
//! computer, and a home folder for a quis that asks it. It signs with the first test key of `conformance/aam/team.json` and
//! records every byte that comes.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

use crate::pty;

pub const QUIS: &str = env!("CARGO_BIN_EXE_quis");
pub const KEY: &str = "am_live_TESTONLYfakeKq7Zk3Lm9Px2Rt8Vw4Yb6Nc1HCANARY";
pub const CODE: &str = "7K3QX-9MZ2T";
pub const COMPUTER: &str = "c5b0a1de-93f4-4d7f-8f0e-6a2d1c9b7e33";
pub const NAME: &str = "Jane's laptop";
pub const WORD: &str = "Project Falcon";

pub fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/team.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn signing_key(n: usize) -> (SigningKey, String) {
    let key = &vectors()["keys"][n];
    let hex = key["seed_hex"].as_str().unwrap();
    let seed: [u8; 32] = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    (SigningKey::from_bytes(&seed), key["id"].as_str().unwrap().into())
}

/// `text` as the gate signs it.
pub fn signed(text: &str) -> Value {
    signed_by(0, text)
}

/// `text`, signed by the n-th of `team.json`'s two test keys.
pub fn signed_by(n: usize, text: &str) -> Value {
    let (key, id) = signing_key(n);
    let signature = key.sign(&[b"archangel.team.v1\n", text.as_bytes()].concat());
    json!({"document": text, "key_id": id, "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())})
}

/// What the team asks for.
#[derive(Clone)]
pub struct Team {
    pub version: u64,
    pub pii: Vec<&'static str>,
    pub hold: bool,
    pub numbers: bool,
    pub words: Vec<(&'static str, &'static str)>,
}

pub const ALL: [&str; 8] = ["emails", "phones", "cards", "social_security", "birth_dates", "passports_licenses", "medical_tax", "bank_accounts"];

impl Team {
    pub fn document(&self) -> String {
        let words: Vec<Value> = self.words.iter().map(|(v, c)| json!({"value": v, "category": c})).collect();
        json!({"v": 1, "team": vectors()["team"], "version": self.version, "pii": self.pii, "hold_when_failing": self.hold, "numbers": self.numbers, "words": words}).to_string()
    }
}

/// What the gate answers instead of what it should.
#[derive(Clone)]
pub enum Instead {
    /// A status, its headers and a body.
    Says(u16, &'static str, String),
    /// Nothing for this long, and then as usual.
    Waits(Duration),
    /// The connection ends.
    HangsUp,
}

pub struct State {
    pub team: Team,
    /// At this path (a part of it), or everywhere ("").
    pub instead: Option<(&'static str, Instead)>,
    /// How far the gate's clock is from this computer's, in seconds.
    pub clock: i64,
    /// Whether its answers have no date.
    pub no_date: bool,
    /// Every request, byte for byte.
    pub seen: Vec<String>,
    /// The reports it took.
    pub taken: Vec<Value>,
    pub counted_through: Option<String>,
    pub removed: bool,
}

#[derive(Clone)]
pub struct Gate {
    pub url: String,
    state: Arc<Mutex<State>>,
}

impl Gate {
    pub fn new() -> Gate {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let team = Team { version: 1_798_146_060_000, pii: vec!["emails"], hold: true, numbers: false, words: vec![(WORD, "CODENAME")] };
        let state = State { team, instead: None, clock: 0, no_date: false, seen: Vec::new(), taken: Vec::new(), counted_through: None, removed: false };
        let gate = Gate { url: format!("http://{}", listener.local_addr().unwrap()), state: Arc::new(Mutex::new(state)) };
        let of = gate.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let of = of.clone();
                std::thread::spawn(move || of.serve(stream));
            }
        });
        gate
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The team changes something: a new version.
    pub fn change(&self, change: impl FnOnce(&mut Team)) {
        let mut state = self.state();
        change(&mut state.team);
        state.team.version += 1;
    }

    pub fn instead(&self, instead: Option<Instead>) {
        self.state().instead = instead.map(|i| ("", i));
    }

    pub fn instead_at(&self, path: &'static str, instead: Instead) {
        self.state().instead = Some((path, instead));
    }

    /// The requests so far, by method and path.
    pub fn asked(&self) -> Vec<String> {
        self.state().seen.iter().map(|r| r.split(" HTTP/").next().unwrap().to_string()).collect()
    }

    pub fn syncs(&self) -> usize {
        self.asked().iter().filter(|a| a.contains("/me/sync")).count()
    }

    /// The bodies of the syncs.
    pub fn sync_bodies(&self) -> Vec<Value> {
        let state = self.state();
        state.seen.iter().filter(|r| r.contains("/me/sync")).map(|r| serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap()).collect()
    }

    fn serve(&self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let (mut raw, mut part) = (Vec::new(), [0; 4096]);
        let whole = |raw: &[u8]| {
            let text = String::from_utf8_lossy(raw).into_owned();
            let (head, body) = text.split_once("\r\n\r\n")?;
            let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse::<usize>().unwrap())).unwrap_or(0);
            (body.len() >= length).then_some(text)
        };
        let request = loop {
            match stream.read(&mut part) {
                Ok(n) if n > 0 => raw.extend_from_slice(&part[..n]),
                _ => return,
            }
            if let Some(request) = whole(&raw) {
                break request;
            }
        };
        let instead = {
            let mut state = self.state();
            state.seen.push(request.clone());
            state.instead.clone().filter(|(at, _)| request.split(" HTTP/").next().unwrap().contains(at)).map(|(_, i)| i)
        };
        let (status, headers, body) = match instead {
            Some(Instead::HangsUp) => return,
            Some(Instead::Says(status, headers, body)) => (status, headers, body),
            Some(Instead::Waits(time)) => {
                std::thread::sleep(time);
                self.answer(&request)
            }
            None => self.answer(&request),
        };
        let date = http_date(now() + self.state().clock);
        let date = if self.state().no_date { String::new() } else { format!("date: {date}\r\n") };
        let _ = write!(stream, "HTTP/1.1 {status} Is\r\n{date}content-length: {}\r\nconnection: close\r\n{headers}\r\n{body}", body.len());
    }

    fn answer(&self, request: &str) -> (u16, &'static str, String) {
        let mut state = self.state();
        let line = request.split(" HTTP/").next().unwrap();
        let body: Value = serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap_or_default();
        let team = state.team.clone();
        let right_code = body["code"] == CODE.replace('-', "");
        let right_key = request.contains(&format!("authorization: Bearer {KEY}\r\n"));
        let (status, body) = match line {
            "POST /v1/computers/preview" | "POST /v1/computers/join" if !right_code => (404, json!({"code": "invalid_code", "error": "no such code"})),
            "POST /v1/computers/preview" => (200, json!({"pii": team.pii, "hold_when_failing": team.hold, "words": team.words.len(), "numbers": team.numbers})),
            "POST /v1/computers/join" => (201, json!({"computer_id": COMPUTER, "key": KEY, "guardrails": signed(&team.document())})),
            _ if !right_key => (401, json!({"code": "unauthorized", "error": "who are you"})),
            _ if state.removed => (401, json!({"code": "computer_removed", "error": "This computer is no longer in its team."})),
            "DELETE /v1/computers/me" => (204, Value::Null),
            "POST /v1/computers/me/sync" => {
                let fate = body.get("counts").map(|counts| {
                    let day = counts["day"].as_str().unwrap().to_string();
                    let today = aam_activity::time::day(now() + state.clock);
                    if !team.numbers {
                        "off"
                    } else if day >= today {
                        "refused"
                    } else if state.counted_through.as_ref().is_some_and(|through| day <= *through) {
                        "already"
                    } else {
                        state.counted_through = Some(day);
                        state.taken.push(counts.clone());
                        "taken"
                    }
                });
                let guardrails = if body["have"] == team.version { Value::Null } else { signed(&team.document()) };
                (200, json!({"guardrails": guardrails, "counts": fate, "counted_through": state.counted_through}))
            }
            _ => (404, json!({"error": "not found"})),
        };
        (status, "content-type: application/json\r\n", if status == 204 { String::new() } else { body.to_string() })
    }
}

fn http_date(at: i64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let text = aam_activity::time::text(at);
    let month: usize = text[5..7].parse().unwrap();
    format!("Thu, {} {} {} {} GMT", &text[8..10], MONTHS[month - 1], &text[..4], &text[11..19])
}

// ---- a home -------------------------------------------------------------------------------------------

pub struct Home {
    pub dir: tempfile::TempDir,
    pub gate: Gate,
    pub env: Vec<(String, String)>,
}

pub struct Ran {
    pub code: Option<i32>,
    pub out: String,
    pub err: String,
}

impl Ran {
    pub fn json(&self) -> Value {
        serde_json::from_str(self.out.trim()).unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", self.out, self.err))
    }
}

impl From<Output> for Ran {
    fn from(o: Output) -> Ran {
        Ran { code: o.status.code(), out: String::from_utf8_lossy(&o.stdout).into_owned(), err: String::from_utf8_lossy(&o.stderr).into_owned() }
    }
}

impl Home {
    pub fn new() -> Home {
        let home = Home { dir: tempfile::tempdir().unwrap(), gate: Gate::new(), env: Vec::new() };
        // `quis status` starts the tools that a terminal finds: here there are none, whatever this computer has.
        for dir in ["bin", "system"] {
            std::fs::create_dir_all(home.root().join(dir)).unwrap();
        }
        std::fs::write(home.root().join(".profile"), format!("export PATH=\"{}\"\n", home.path())).unwrap();
        home
    }

    fn path(&self) -> String {
        format!("{}:/usr/bin:/bin", self.root().join("bin").display())
    }

    /// In the team already.
    pub fn joined() -> Home {
        let home = Home::new();
        home.join();
        home
    }

    pub fn join(&self) {
        let ran = self.quis(&["team", "join", CODE, "--name", NAME, "--yes", "--json"]);
        assert_eq!(ran.out, "{\"v\":1,\"ok\":true,\"changed\":true}\n", "{}", ran.err);
        // And its person has read that it is in one.
        self.quis(&["team", "told", "joined"]);
    }

    pub fn with(mut self, key: &str, value: &str) -> Home {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    pub fn config(&self, text: &str) {
        std::fs::create_dir_all(self.root().join(".config/quis")).unwrap();
        std::fs::write(self.root().join(".config/quis/config.yaml"), text).unwrap();
    }

    pub fn folder(&self) -> PathBuf {
        self.root().join(".config/quis/team")
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.folder().join(name)
    }

    pub fn read(&self, name: &str) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.file(name)).unwrap()).unwrap()
    }

    /// Change a JSON file of the folder's, as quis does: nobody else writes meanwhile, and nobody reads half of it.
    pub fn edit(&self, name: &str, change: impl FnOnce(&mut Value)) {
        use std::os::fd::AsRawFd;
        let folder = std::fs::File::open(self.folder()).unwrap();
        // SAFETY: the descriptor is open for the call.
        assert_eq!(unsafe { libc::flock(folder.as_raw_fd(), libc::LOCK_EX) }, 0);
        let mut v = self.read(name);
        change(&mut v);
        let new = self.root().join("new");
        std::fs::write(&new, format!("{v}\n")).unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&new, self.file(name)).unwrap();
    }

    /// The last sync was long ago, so that the next is due.
    pub fn long_ago(&self) {
        self.edit("state.json", |s| {
            s["heard_at"] = json!(aam_activity::time::text(now() - 1000));
            s.as_object_mut().unwrap().shift_remove("try");
        });
    }

    pub fn counts(&self) -> PathBuf {
        self.root().join("counts")
    }

    /// What quis counted on a day (UTC): so many texts checked and emails masked, and an own word.
    pub fn counted(&self, day: &str, checked: u64, emails: u64) {
        let days = self.counts().join("days").join(day);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&days).unwrap();
        let line = |what: Value| {
            let mut v = json!({"v": 1, "t": format!("{day}T12:00:00Z"), "tool": "codex"});
            v.as_object_mut().unwrap().extend(what.as_object().unwrap().clone());
            format!("{v}\n")
        };
        let text = [
            line(json!({"what": "judged", "n": checked, "n_hosted": 0})),
            line(json!({"what": "masked", "in": "prompt", "kinds": {"EMAIL": emails, "CUSTOM": 40}})),
            line(json!({"what": "blocked", "why": "own_word", "n": 3})),
        ];
        let file = days.join("1-1.jsonl");
        std::fs::write(&file, text.concat()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(QUIS);
        c.args(args)
            .current_dir(self.root())
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("PATH", self.path())
            .env("SHELL", "/bin/bash")
            .env("QUIS_TEST_ROOT", self.root().join("system"))
            .env("QUIS_TEST_SERVICE_MANAGERS", self.root().join("bin"))
            .env("HOME", self.root())
            .env("TMPDIR", self.root())
            .env("QUIS_ACTIVITY_DIR", self.counts())
            .env("QUIS_API_URL", &self.gate.url)
            .env("QUIS_TEST_TEAM_LOOK_MS", "50")
            .env("QUIS_TEST_CLOCK_MOVED_S", clock(0))
            .env("QUIS_LOG", "trace")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in &self.env {
            c.env(k, v);
        }
        c
    }

    pub fn quis(&self, args: &[&str]) -> Ran {
        self.command(args).output().unwrap().into()
    }

    pub fn quis_with(&self, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Ran {
        let mut c = self.command(args);
        c.envs(env.iter().copied());
        let mut child = c.stdin(Stdio::piped()).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        child.wait_with_output().unwrap().into()
    }

    /// A hook of the plugin's, by its event and what is particular to it.
    pub fn hook(&self, event: &str, more: Value, env: &[(&str, &str)]) -> Value {
        let mut input = json!({"session_id": "s-1", "hook_event_name": event, "cwd": self.root()});
        input.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let ran = self.quis_with(&["hook", event], env, &input.to_string());
        assert_eq!(ran.code, Some(0), "{}", ran.err);
        if ran.out.trim().is_empty() { Value::Null } else { ran.json() }
    }
}

#[track_caller]
pub fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(90), "waited for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// How far ahead the clock of these tests goes, for quis, the stand-in and themselves alike. quis finishes a day ten minutes after
/// its midnight (UTC): around one, which days count would hang on the minute, so then it is half an hour later here.
fn ahead() -> i64 {
    static AHEAD: OnceLock<i64> = OnceLock::new();
    *AHEAD.get_or_init(|| if cfg!(debug_assertions) && (aam_activity::time::now() + 900).rem_euclid(aam_activity::time::DAY) < 1800 { 1800 } else { 0 })
}

/// Now, by the clock of these tests.
pub fn now() -> i64 {
    aam_activity::time::now() + ahead()
}

/// `QUIS_TEST_CLOCK_MOVED_S` for a quis whose clock is `by` seconds from these tests' own.
pub fn clock(by: i64) -> String {
    let moved = std::env::var("QUIS_TEST_CLOCK_MOVED_S").ok().and_then(|v| v.parse::<i64>().ok());
    (moved.unwrap_or(0) + ahead() + by).to_string()
}

/// A day so many before today, in UTC.
pub fn days_ago(n: i64) -> String {
    aam_activity::time::day(now() - n * aam_activity::time::DAY)
}

// ---- a person at a terminal ---------------------------------------------------------------------------

/// quis on a terminal of its own, and a person who reads and types.
pub struct Terminal {
    master: std::fs::File,
    child: pty::Ends,
    pub seen: String,
}

impl Terminal {
    pub fn start(h: &Home, args: &[&str], env: &[(&str, &str)]) -> Terminal {
        let (master, slave) = pty::open();
        let mut c = h.command(args);
        c.envs(env.iter().copied());
        c.env("QUIS_LOG", "error").stdin(slave.try_clone().unwrap()).stdout(slave.try_clone().unwrap()).stderr(slave);
        Terminal { master, child: pty::Ends(c.spawn().unwrap()), seen: String::new() }
    }

    fn read(&mut self) {
        use std::os::fd::AsRawFd;
        let mut ready = libc::pollfd { fd: self.master.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut ready, 1, 50) } > 0 {
            let mut part = [0; 4096];
            let n = self.master.read(&mut part).unwrap_or(0);
            self.seen.push_str(&String::from_utf8_lossy(&part[..n]).replace("\r\n", "\n"));
        }
    }

    /// Wait for the question, and type. What was shown until then.
    #[track_caller]
    pub fn answer(&mut self, question: &str, line: &str) -> String {
        let started = Instant::now();
        while !self.seen.contains(question) {
            assert!(started.elapsed() < Duration::from_secs(60), "no {question:?} in {}", self.seen);
            self.read();
        }
        writeln!(self.master, "{line}").unwrap();
        std::mem::take(&mut self.seen)
    }

    /// Read to the end.
    #[track_caller]
    pub fn ends(&mut self, code: i32) -> String {
        let started = Instant::now();
        let status = loop {
            self.read();
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(started.elapsed() < Duration::from_secs(60), "it goes on: {}", self.seen);
        };
        self.read();
        assert_eq!(status.code(), Some(code), "{}", self.seen);
        std::mem::take(&mut self.seen)
    }
}
