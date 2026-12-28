//! Which secrets quis put into which tool call of Claude Code's, by the call's id: what its hook asks for before a call
//! runs (docs/aam-plugin.md §8.1). The value itself says little there: a password looks like any other word once the text
//! beside it is gone. Kept in memory with the session, and never told: the hook gets a count.
//!
//! What a command takes with it although no value stands in it (`curl --data-binary @.env …`) the hook finds itself, since it
//! alone reads files. The holder says whether a yes holds for that, and whether a script the hook read has a value of this
//! session in it ([`PutIn::carried`]).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use gate_core::{carries, look, Carries, Lasting, Look};
use serde_json::{Map, Value};
use ring::hmac;
use sha2::{Digest, Sha256};

use super::takes::{Script, Takes};
use super::{Answers, Dict};

/// The most calls a session remembers.
const MAX_CALLS: usize = 4096;
/// The longest id of a call.
const MAX_ID: usize = 128;

/// Where Claude Code's tools may get real values.
pub enum Restorable {
    /// Every string and key: the tool acts on this machine (a shell, a file)
    /// or is an MCP server's.
    All,
    /// Only these fields.
    Fields(&'static [&'static str]),
    /// None: the arguments reach a model (a subagent's prompt, WebFetch's
    /// prompt, WebSearch's query), a message to another agent, the user's
    /// screen, or a tool quis does not know.
    Nothing,
}

/// The one list for the mod's sidecar and the proxy.
pub fn restorable(tool: &str) -> Restorable {
    match tool {
        t if t.starts_with("mcp__") => Restorable::All,
        "Bash" | "PowerShell" | "Read" | "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "Glob" | "Grep" | "LS" => {
            Restorable::All
        }
        // The URL goes to the site; the prompt goes to a model.
        "WebFetch" => Restorable::Fields(&["url"]),
        // Its command runs here, as Bash's does. A WebSocket's address (`ws`) goes to a site: it keeps its placeholders.
        "Monitor" => Restorable::Fields(&["command"]),
        _ => Restorable::Nothing,
    }
}

/// What the holder of a session's values says of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    /// So many secrets went into it. `allowed`: a lasting yes holds for it. `hidden`: one of them stands in an address the
    /// call names, so that address must not be said.
    Secrets { n: usize, allowed: bool, hidden: bool },
    /// Nothing is known of it, and this session has given out a secret.
    Unknown,
}

/// As it is signed and sent: `2`, `1 allowed`, `1 hidden`, `unknown`.
impl std::fmt::Display for Put {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Put::Unknown => f.write_str("unknown"),
            Put::Secrets { n, allowed, hidden } => write!(f, "{n}{}{}", if *allowed { " allowed" } else { "" }, if *hidden { " hidden" } else { "" }),
        }
    }
}

impl std::str::FromStr for Put {
    type Err = ();

    fn from_str(s: &str) -> Result<Put, ()> {
        if s == "unknown" {
            return Ok(Put::Unknown);
        }
        let mut words = s.split(' ');
        let n = words.next().filter(|n| n.bytes().all(|b| b.is_ascii_digit())).and_then(|n| n.parse().ok()).ok_or(())?;
        let rest: Vec<&str> = words.collect();
        let said = Put::Secrets { n, allowed: rest.contains(&"allowed"), hidden: rest.contains(&"hidden") };
        // Nothing else, and in one way only.
        (said.to_string() == s).then_some(said).ok_or(())
    }
}

/// Finds the passwords and keys in a text by their look.
pub type Looks<'a> = dyn Fn(&str) -> Vec<String> + 'a;

/// A call as it will run, the real values in its arguments.
#[derive(Clone, Copy)]
pub struct Running<'a> {
    pub id: &'a str,
    pub tool: &'a str,
    pub args: &'a Value,
    /// Finds what looks like a password or key in a text, for whoever hears that a call ran: then a yes to one that the AI made
    /// up itself can last as well. The hook looks too, and asks about each that isn't told here.
    pub looks: Option<&'a Looks<'a>>,
}

#[derive(Default)]
struct Call {
    /// The placeholders of the secrets that went into it, and a digest of each that stood in it already ([`own_name`]).
    names: BTreeSet<String>,
    lasting: Option<Lasting>,
    look: Option<Look>,
    same: [u8; 32],
    hidden: bool,
    /// What its command could take with it, by [`carries`], and the keys of what the hook found that it does
    /// ([`Takes::keys`]).
    carries: Carries,
    with: Vec<String>,
    /// The hook asked for it, and nothing had allowed it: the person was asked.
    asked: bool,
    /// The hook has said what the command takes with it ([`PutIn::carried`]), so its question could say what a yes holds for.
    told: bool,
}

/// What went into a session's calls.
#[derive(Default)]
pub struct PutIn(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    calls: HashMap<String, Call>,
    order: VecDeque<String>,
    /// What this session's names stand for, as of the last call.
    values: Arc<Dict>,
    /// Keys the digests of values that no name stands for. Made anew with each session.
    key: Option<hmac::Key>,
}

impl Inner {
    /// What a value goes by that quis gave no name: a digest of it, under a key that nobody else has. The value isn't kept. No
    /// placeholder looks like it.
    fn own_name(&mut self, value: &str) -> Option<String> {
        if self.key.is_none() {
            self.key = hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new()).ok();
        }
        let digest = hmac::sign(self.key.as_ref()?, value.as_bytes());
        Some(format!("own {}", digest.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>()))
    }
}

/// What of a call's arguments a program or a site gets: a shell's command, and not what the call says of itself.
fn sent(tool: &str, args: &Value) -> Vec<String> {
    match args.get("command").and_then(Value::as_str) {
        Some(command) if matches!(tool, "Bash" | "Monitor" | "PowerShell") => vec![command.to_string()],
        _ => super::texts(&serde_json::json!({"type": "function_call", "arguments": args.to_string()})),
    }
}

/// What the hook found that a call takes with it, as it says it.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Found {
    /// Where the command runs.
    pub folder: Option<String>,
    pub files: Vec<String>,
    pub loaded: Vec<String>,
    pub environment: bool,
    pub logins: Vec<String>,
    /// Each script it runs, with what stands in it.
    pub scripts: Vec<(String, String)>,
}

/// What the holder answers to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    /// The holder knows this call: a yes to it can be kept.
    pub known: bool,
    /// How many secrets of this session stand in each script.
    pub scripts: Vec<usize>,
    /// A lasting yes holds for all of it.
    pub allowed: bool,
    /// A secret stands in a file's name, so that name must not be said.
    pub hidden: bool,
}

impl PutIn {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// All that the session's names stand for now: what a script is looked through for.
    pub fn know(&self, values: Arc<Dict>) {
        self.lock().values = values;
    }

    /// `names` went into `call`: those of them that stand for secrets are kept, none being an answer too. An id seen twice
    /// keeps what either got. Whether the person may be asked about it.
    pub fn note(&self, call: Running, names: impl IntoIterator<Item = String>, dict: &Dict, answers: &Answers) -> bool {
        let Running { id, tool, args, looks } = call;
        if id.is_empty() || id.len() > MAX_ID {
            return false;
        }
        let secret = |name: &String| dict.categories(name).any(|c| c == "SECRET");
        let names: BTreeSet<String> = names.into_iter().filter(secret).collect();
        let command = args.get("command").and_then(Value::as_str).filter(|_| matches!(tool, "Bash" | "Monitor"));
        let found = command.map(|c| carries(c, None)).unwrap_or_default();
        let seen = seen(tool, args);
        // Beside what quis put there: what the AI wrote itself.
        let put: Vec<&str> = names.iter().filter_map(|n| dict.get(n)).filter(|v| !v.is_empty()).collect();
        let mut own: BTreeSet<String> = BTreeSet::new();
        if let Some(looks) = looks.filter(|_| !seen.stays) {
            own.extend(sent(tool, args).iter().filter(|text| !text.is_empty()).flat_map(|text| looks(text)));
            own.retain(|value| !value.is_empty() && !put.iter().any(|v| v.contains(value.as_str()) || value.contains(v)));
        }
        let hidden = put.iter().copied().chain(own.iter().map(String::as_str)).any(|v| seen.hosts.iter().any(|h| h.contains(&v.to_lowercase())));
        let mut inner = self.lock();
        let own: Vec<String> = own.iter().filter_map(|value| inner.own_name(value)).collect();
        if !inner.calls.contains_key(id) {
            if inner.order.len() >= MAX_CALLS {
                if let Some(oldest) = inner.order.pop_front() {
                    inner.calls.remove(&oldest);
                }
            }
            inner.order.push_back(id.to_string());
        }
        let call = inner.calls.entry(id.to_string()).or_default();
        call.carries = found;
        if names.is_empty() && own.is_empty() && call.carries == Carries::default() {
            return false;
        }
        call.hidden |= hidden;
        call.names.extend(names.into_iter().chain(own));
        call.same = Sha256::digest(serde_json::json!([tool, without_talk(args)]).to_string().as_bytes()).into();
        call.lasting = Some(if call.hidden { Lasting::Same } else { seen.lasting.clone() });
        // What the hook will find in the files isn't known yet.
        let takes = call.carries != Carries { network: call.carries.network, ..Carries::default() };
        let asks = !seen.stays && (takes || (!call.names.is_empty() && !held(call, &seen, answers)));
        call.look = Some(seen);
        asks
    }

    /// What the hook found that the call `id` takes with it. Only what its command names counts: the hook's connection is one
    /// that every program of the session can reach. `None`: nothing is known of such a call.
    pub fn carried(&self, id: &str, found: &Found, answers: &Answers) -> Option<Carried> {
        let mut inner = self.lock();
        let values = inner.values.clone();
        let call = inner.calls.get_mut(id)?;
        let look = call.look.clone()?;
        call.told = true;
        let its = &call.carries;
        let in_a_folder = |f: &String| its.folders.iter().any(|folder| folder == "." || f.strip_prefix(folder.as_str()).is_some_and(|rest| rest.starts_with('/')));
        let named = |f: &String| its.files.contains(f) || its.loaded.contains(f) || its.others.contains(f) || in_a_folder(f);
        // Those that stand for a secret, by their values.
        let secrets = || values.keys().filter(|name| values.categories(name).any(|c| c == "SECRET")).filter_map(|name| Some((values.get(name)?.to_string(), name.to_string())));
        // Not one that is a plain word or a short number: that stands in many scripts.
        let by_value = Dict::new(secrets().filter(|(value, _)| !value.is_empty() && !gate_core::is_simple_secret("SECRET", value)));
        let mut takes = Takes {
            files: found.files.iter().filter(|f| named(f)).cloned().collect(),
            loaded: found.loaded.iter().filter(|f| named(f)).cloned().collect(),
            services: its.services.clone(),
            environment: found.environment && its.environment,
            logins: found.logins.iter().filter(|l| its.logins.contains(l)).cloned().collect(),
            scripts: Vec::new(),
        };
        let mut said = Carried { known: true, ..Carried::default() };
        for (path, text) in &found.scripts {
            let holds: BTreeSet<&str> = if its.scripts.contains(path) { by_value.find_matches(text).into_iter().collect() } else { BTreeSet::new() };
            said.scripts.push(holds.len());
            if !holds.is_empty() {
                let key = Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
                takes.scripts.push(Script { path: path.clone(), holds: String::new(), key });
            }
        }
        said.hidden = takes.files.iter().chain(&takes.loaded).any(|f| secrets().any(|(value, _)| f.contains(&value)));
        if takes.is_empty() {
            return Some(said);
        }
        call.with = takes.keys(found.folder.as_deref());
        call.lasting = Some(if call.hidden || said.hidden { Lasting::Same } else { takes.lasting(&look, !call.names.is_empty()) });
        let seen = Look { lasting: call.lasting.clone().unwrap_or(Lasting::Same), ..look };
        said.allowed = answers.hold(&call.with, &seen, &call.same);
        call.asked |= !said.allowed;
        Some(said)
    }

    /// What to say of the call `id`. `given`: this session has given out a secret.
    pub fn answer(&self, id: &str, given: bool, answers: &Answers) -> Put {
        let mut inner = self.lock();
        let Some(call) = inner.calls.get_mut(id) else {
            return if given { Put::Unknown } else { Put::Secrets { n: 0, allowed: false, hidden: false } };
        };
        let allowed = call.look.as_ref().is_some_and(|look| held(call, look, answers));
        call.asked |= !allowed && !call.names.is_empty();
        Put::Secrets { n: call.names.len(), allowed, hidden: call.hidden }
    }

    /// The call `id` ran. One that the person was asked about was allowed then, and their yes holds as the question said. Where the
    /// hook got no answer about the files, the environment or a login that the command names, it promised nothing.
    pub fn ran(&self, id: &str, answers: &Answers) {
        let mut inner = self.lock();
        let Some(call) = inner.calls.get_mut(id) else { return };
        let names_more = !(call.carries.files.is_empty() && call.carries.loaded.is_empty() && call.carries.logins.is_empty()) || call.carries.environment;
        if std::mem::take(&mut call.asked) && (call.told || !names_more) && call.look.as_ref().is_some_and(|l| !l.stays) {
            let all: BTreeSet<String> = call.names.iter().chain(&call.with).cloned().collect();
            answers.hold_from_now(&all, call.lasting.as_ref().unwrap_or(&Lasting::Same), call.same);
        }
    }
}

fn held(call: &Call, look: &Look, answers: &Answers) -> bool {
    let names: Vec<String> = call.names.iter().cloned().collect();
    // A host that holds the value itself is no address a yes could be for.
    let look = if call.hidden { &Look { lasting: Lasting::Same, ..look.clone() } } else { look };
    !names.is_empty() && answers.hold(&names, look, &call.same)
}

/// A call's arguments but for what it says of itself, and how long it may take.
fn without_talk(args: &Value) -> Value {
    let mut args = args.clone();
    if let Value::Object(map) = &mut args {
        map.retain(|k, _| !matches!(k.as_str(), "description" | "timeout" | "run_in_background"));
    }
    args
}

/// What a call of Claude Code's does with what stands in it, with the real values in it.
pub fn seen(tool: &str, args: &Value) -> Look {
    let text = |key: &str| args.get(key).and_then(Value::as_str);
    match (tool, text("command"), text("url")) {
        ("Bash" | "Monitor", Some(command), _) => look(command),
        // It goes to its address and nowhere else.
        ("WebFetch", _, Some(url)) if !url.contains('\'') => match look(&format!("curl '{url}'")) {
            seen @ Look { lasting: Lasting::To(_), .. } => seen,
            seen => Look { stays: false, lasting: Lasting::Same, ..seen },
        },
        _ => super::unknown(&super::texts(&serde_json::json!({"type": "function_call", "arguments": args.to_string()})).join("\n")),
    }
}

/// The names of `dict` that stand in the arguments a tool may get values into.
pub fn names_in(tool: &str, args: &Map<String, Value>, dict: &Dict) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut walk = |v: &Value| {
        crate::session::map_json_strings(&mut v.clone(), &mut |s| {
            names.extend(dict.find_matches(s).into_iter().map(String::from));
            s.to_string()
        })
    };
    match restorable(tool) {
        Restorable::All => walk(&Value::Object(args.clone())),
        Restorable::Fields(fields) => fields.iter().filter_map(|f| args.get(*f)).for_each(walk),
        Restorable::Nothing => {}
    }
    names
}
