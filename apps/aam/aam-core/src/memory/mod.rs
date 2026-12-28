//! Judgment memory (`docs/aam-plugin.md` §6): text already judged
//! under the same rules is never judged again, across restarts too. A small local store of
//! **keyed fingerprints** per conversation remembers each judgment that needs no map, so a
//! restarted proxy, a resumed session or a new hook process judges only what's new.
//!
//! **What it holds** ([`format`]): per judged text at most two records, a local one (keyed by
//! the local version vector, the role's policy and the text) and a hosted one (keyed by the
//! gate's `judging_version`, the merge rules, the client's build, the policy, the target model,
//! the local placeholders and the locally cleaned text), each an
//! HMAC-SHA-256 fingerprint and a sealed value: unchanged, edited spans, or rejected, with signal
//! names. **Never text, a map or an original:** a judgment whose output carries a placeholder is
//! not stored (it is judged again, locally, and its cleaned text still finds the hosted record),
//! nor is any failure, a text over the segment limit, or open judging's local verdict after a
//! hosted failure.
//!
//! **Where:** one directory (0700), one file per conversation (0600)
//! `<integration>-<HMAC(key, conversation)>.jm`, the key in the login Keychain or a 0600 file
//! ([`key`]). Appends are one `write(2)` per batch under a shared `flock` on `<file>.lock` (skipped
//! after 50 ms); compaction rewrites to a temporary file and renames it under an exclusive one.
//! A record that is torn or doesn't open is skipped, never trusted, and cut at the next
//! compaction. Caps: 16 MiB per conversation (least recently used records out), the directory's
//! `max_bytes` (least recently used conversations out); a conversation unused for `ttl` is
//! deleted at the next start, at most [`MAX_SCAN`] files looked at.

pub mod format;
pub mod key;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};

use crate::engine::{Action, Engine, HostedPart, Judgment, Policies, Policy, Role};
pub use format::{Fingerprint, Keys, Kind, Marker, Outcome, Span};
pub use key::{KeyInventory, KeyPlace, KeySource, NoKeychain};

/// The default expiry: a conversation unused this long is deleted.
pub const DEFAULT_TTL_DAYS: u32 = 30;
/// The default cap on the whole directory.
pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// The cap on one conversation's file.
pub const CONVERSATION_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// The most conversation files one scan looks at for expiry and the directory's cap, and the most
/// leftovers (orphan lock files, temporary files) it looks at besides.
pub const MAX_SCAN: usize = 1_000;
/// How long an appender waits for its shared lock before it skips its append.
pub const APPEND_LOCK_WAIT: Duration = Duration::from_millis(50);
/// How long compaction waits for its exclusive lock before it leaves it for later.
pub const COMPACT_LOCK_WAIT: Duration = Duration::from_millis(200);
/// How often a start scans for expired conversations at most (a stamp file's age).
pub const SCAN_INTERVAL: Duration = Duration::from_secs(3600);
/// A conversation file's extension.
pub const EXTENSION: &str = "jm";

/// Why the memory can't be used. Never carries a path's or a key's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryError {
    Io(std::io::ErrorKind),
    /// The directory is a symlink, not a directory, or not the user's.
    DirRefused,
    /// The directory is readable or writable by others (it is never chmodded: it may be one the
    /// user chose).
    DirNotPrivate,
    /// The key file is not a regular 32-byte file of the user's, readable by no one else.
    KeyRefused,
    Random,
    /// The caller gave up on the key ([`key::abandon`]: the hook's open budget ran out).
    Abandoned,
}

impl std::fmt::Display for MemoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemoryError::Io(kind) => write!(f, "the folder of quis's memory can't be used ({kind})"),
            MemoryError::DirRefused => f.write_str("the folder of quis's memory is not a private folder of this user's"),
            MemoryError::DirNotPrivate => f.write_str("the folder of quis's memory is readable by others; make it private (chmod 700) or choose another"),
            MemoryError::KeyRefused => f.write_str("the key file of quis's memory is not a private 32-byte file of this user's"),
            MemoryError::Random => f.write_str("no random bytes for the key of quis's memory"),
            MemoryError::Abandoned => f.write_str("the key of quis's memory was given up on"),
        }
    }
}

impl std::error::Error for MemoryError {}

/// How the memory is set up.
#[derive(Debug, Clone)]
pub struct Options {
    pub dir: PathBuf,
    pub key: KeySource,
    /// A conversation unused this long is deleted.
    pub ttl: Duration,
    /// The directory's cap.
    pub max_bytes: u64,
    /// The client's build the local vector and the hosted key name ([`crate::BUILD_ID`]; another
    /// value in tests).
    pub client_build: String,
    /// The merge rules the hosted key names ([`crate::hosted::MERGE_RULES`]; another value in
    /// tests).
    pub merge_rules: String,
}

impl Options {
    /// The defaults, in `dir`, with the key from `key`.
    pub fn new(dir: PathBuf, key: KeySource) -> Options {
        Options {
            dir,
            key,
            ttl: Duration::from_secs(u64::from(DEFAULT_TTL_DAYS) * 86_400),
            max_bytes: DEFAULT_MAX_BYTES,
            client_build: crate::BUILD_ID.to_string(),
            merge_rules: crate::hosted::MERGE_RULES.to_string(),
        }
    }
}

/// A policies snapshot and its policies' digests (user, document, page, call).
type PolicyDigests = (Arc<Policies>, [[u8; 32]; 4]);

/// The memory of one process: the directory and the keys.
pub struct Memory {
    dir: PathBuf,
    keys: Keys,
    key_place: KeyPlace,
    conversation_max: u64,
    /// The policies' digests ([`policy_digest`]), for the snapshot they were taken of.
    digests: Mutex<Option<PolicyDigests>>,
    client_build: String,
    merge_rules: String,
}

impl std::fmt::Debug for Memory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Memory").field("key_place", &self.key_place).finish_non_exhaustive()
    }
}

/// Make `dir` (0700) and its missing parents, or check the one that is there: a private directory
/// of this user's, not a symlink. One readable or writable by others is refused, never chmodded:
/// it may be one the user chose (`judgment_memory.dir`), even their home.
fn private_dir(dir: &Path) -> Result<(), MemoryError> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| MemoryError::Io(e.kind()))?;
    let meta = dir.symlink_metadata().map_err(|e| MemoryError::Io(e.kind()))?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(MemoryError::DirRefused);
    }
    if meta.mode() & 0o077 != 0 {
        return Err(MemoryError::DirNotPrivate);
    }
    Ok(())
}

/// Whether `name` may name an integration: `[a-z0-9]`, `-` inside, at most 32 bytes.
pub fn integration_ok(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// The integration a conversation file belongs to, by its name (`<integration>-<64 hex>.jm`).
fn integration_of(file_name: &str) -> Option<&str> {
    let stem = file_name.strip_suffix(".jm")?;
    let (integration, hex) = stem.rsplit_once('-')?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) && integration_ok(integration)).then_some(integration)
}

impl Memory {
    /// Open the memory in `options.dir`: the directory made private, the key read or made, and
    /// (at most once per [`SCAN_INTERVAL`]) expired conversations deleted and the directory's
    /// cap kept.
    pub fn open(options: &Options) -> Result<Arc<Memory>, MemoryError> {
        private_dir(&options.dir)?;
        let (mut key, key_place) = options.key.load_or_create()?;
        let keys = Keys::new(&key);
        key::wipe(&mut key);
        let memory = Arc::new(Memory {
            dir: options.dir.clone(),
            keys,
            key_place,
            conversation_max: CONVERSATION_MAX_BYTES.min(options.max_bytes),
            digests: Mutex::new(None),
            client_build: options.client_build.clone(),
            merge_rules: options.merge_rules.clone(),
        });
        let stamp = options.dir.join(STAMP);
        let due = stamp.symlink_metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_none_or(|age| age >= SCAN_INTERVAL);
        if due {
            // It also writes the stamp (the scan's cursor), which dates this scan.
            expire(&options.dir, options.ttl, options.max_bytes, SystemTime::now());
        }
        Ok(memory)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Where the key is.
    pub fn key_place(&self) -> KeyPlace {
        self.key_place
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    /// The store of one conversation of `integration` ([`integration_ok`]), not loaded yet.
    /// `None` for a name that isn't one.
    pub fn conversation(self: &Arc<Self>, integration: &str, conversation: &str) -> Option<Arc<Conversation>> {
        if !integration_ok(integration) || conversation.is_empty() {
            return None;
        }
        let name = format!("{integration}-{}.{EXTENSION}", self.keys.conversation_name(integration, conversation));
        Some(Arc::new(Conversation {
            memory: self.clone(),
            path: self.dir.join(&name),
            lock: self.dir.join(format!("{name}.lock")),
            state: Mutex::new(State::default()),
        }))
    }

    /// The digests of the policies of a snapshot (user, document, page), computed once per snapshot.
    fn policy_digests(&self, policies: &Arc<Policies>) -> [[u8; 32]; 4] {
        let mut cached = self.digests.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((p, d)) = cached.as_ref() {
            if Arc::ptr_eq(p, policies) {
                return *d;
            }
        }
        let d = [&policies.user, &policies.document, &policies.page, &policies.call].map(|policy| policy_digest(policy));
        *cached = Some((policies.clone(), d));
        d
    }

    /// The local version vector of a judgment of `role` with `engine` and the snapshot `policies`
    /// on the stage `stage` ([`Engine::stage_identity_for`]): [`local_vector_of`] the engine's
    /// build, the role, the role's policy whole (its terms composed in), the settings' digest (the
    /// policy ids, the file's terms and `names`), the account's synced terms (`synced_digest`),
    /// the stage and its data.
    pub fn local_vector(&self, engine: &Engine, policies: &Arc<Policies>, role: Role, stage: Option<&str>) -> [u8; 32] {
        let digests = self.policy_digests(policies);
        let (role_name, policy) = match role {
            Role::User => ("user", digests[0]),
            Role::Document => ("document", digests[1]),
            Role::Page => ("page", digests[2]),
            Role::Call => ("call", digests[3]),
        };
        local_vector_of(&VectorFields {
            engine_build: gate_core::BUILD_ID,
            client_build: &self.client_build,
            role: role_name,
            policy,
            settings: policies.settings_digest(),
            synced: policies.synced_digest(),
            stage: stage.unwrap_or(""),
            stage_data: engine.stage_data(),
        })
    }

    /// A local record's fingerprint.
    pub fn local_fingerprint(&self, vector: &[u8; 32], policy: &Policy, text: &str) -> Fingerprint {
        local_fingerprint(&self.keys, vector, &policy.id, &policy.version, text)
    }

    /// A hosted record's fingerprint, for the local judgment `local` (its cleaned text and its
    /// placeholders).
    pub fn hosted_fingerprint(&self, judging_version: &str, policy_id: &str, target_model: Option<&str>, local: &Judgment) -> Fingerprint {
        let placeholders: Vec<&str> = local.map.keys().map(String::as_str).collect();
        hosted_fingerprint(&self.keys, judging_version, &self.merge_rules, &self.client_build, policy_id, target_model, &placeholders, &local.output)
    }
}

/// Everything a local judgment depends on beside its text and policy id and version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorFields<'a> {
    /// gate-core's `BUILD_ID`.
    pub engine_build: &'a str,
    /// aam-core's [`crate::BUILD_ID`]: the client's own deciding code (the engine adapter, the
    /// hosted merge, the circuit runner, the crates they compile in).
    pub client_build: &'a str,
    /// `user`, `document` or `page`.
    pub role: &'a str,
    /// [`policy_digest`] of the role's policy.
    pub policy: [u8; 32],
    /// [`Policies::settings_digest`].
    pub settings: [u8; 32],
    /// [`Policies::synced_digest`].
    pub synced: Option<[u8; 32]>,
    /// The stage's identity (`""`: the fixed pipeline).
    pub stage: &'a str,
    /// [`Engine::stage_data`].
    pub stage_data: &'a str,
}

/// The local version vector: SHA-256 over the length-prefixed [`ENGINE_FAMILY`] and every field
/// of `f`, in order (`synced` empty when none): gate-core's build, aam-core's build, the role, the
/// policy, the settings, the synced terms, the stage and its data.
pub fn local_vector_of(f: &VectorFields<'_>) -> [u8; 32] {
    vector_digest(&[
        ENGINE_FAMILY.as_bytes(),
        f.engine_build.as_bytes(),
        f.client_build.as_bytes(),
        f.role.as_bytes(),
        &f.policy,
        &f.settings,
        f.synced.as_ref().map_or(&b""[..], |d| &d[..]),
        f.stage.as_bytes(),
        f.stage_data.as_bytes(),
    ])
}

/// The first field of Rust's local vector: what the engine is (TypeScript's and Python's have
/// their own, so their local records are their own; their hosted keys name their own builds too).
pub const ENGINE_FAMILY: &str = "aam-core gate-core";

/// SHA-256 over length-prefixed fields: a local version vector.
pub fn vector_digest(fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for f in fields {
        hash.update((f.len() as u32).to_be_bytes());
        hash.update(f);
    }
    hash.finalize().into()
}

/// A policy whole, as gate-core holds it: its `Debug` form (every field a `Vec` or plain value,
/// so the same policy always prints the same; gate-core's build is in the vector too).
pub fn policy_digest(policy: &Policy) -> [u8; 32] {
    Sha256::digest(format!("{policy:?}").as_bytes()).into()
}

/// `HMAC(key, "aam-jm/1 local" | vector | policy id | policy version | text)`.
pub fn local_fingerprint(keys: &Keys, vector: &[u8; 32], policy_id: &str, policy_version: &str, text: &str) -> Fingerprint {
    keys.fingerprint(&[format::LOCAL_DOMAIN.as_bytes(), vector, policy_id.as_bytes(), policy_version.as_bytes(), text.as_bytes()])
}

/// `HMAC(key, "aam-jm/1 hosted" | judging version | merge rules | client build | policy id |
/// target model or "" | local placeholders | cleaned)`. The merge rules
/// ([`crate::hosted::MERGE_RULES`], the digest of the merge's conformance vectors) and the client's
/// own build ([`crate::BUILD_ID`]: the merge, the probes, the splitting, this module, the crates
/// they compile in, the compiler) name the client code that turned the gate's verdicts into the
/// stored part, so an upgrade judges a hosted item once more even when its vectors come later or
/// never: hosted records, like local ones, are each client build's own. The local placeholders (the
/// local map's keys, sorted, joined by `,`) are what the merge's checks read the cleaned text by,
/// so a text whose cleaned text is another's but whose map differs (a literal `SECRET_1` against a
/// real secret's `SECRET_1`) never shares its record. Names only: they are in the cleaned text.
#[allow(clippy::too_many_arguments)] // the format's fields, in order
pub fn hosted_fingerprint(
    keys: &Keys,
    judging_version: &str,
    merge_rules: &str,
    client_build: &str,
    policy_id: &str,
    target_model: Option<&str>,
    placeholders: &[&str],
    cleaned: &str,
) -> Fingerprint {
    let mut sorted: Vec<&str> = placeholders.to_vec();
    sorted.sort_unstable();
    let placeholders = sorted.join(",");
    keys.fingerprint(&[
        format::HOSTED_DOMAIN.as_bytes(),
        judging_version.as_bytes(),
        merge_rules.as_bytes(),
        client_build.as_bytes(),
        policy_id.as_bytes(),
        target_model.unwrap_or("").as_bytes(),
        placeholders.as_bytes(),
        cleaned.as_bytes(),
    ])
}

// ---- outcomes ------------------------------------------------------------------------------------

/// A local judgment of `text` as a value, when it needs no map: no placeholder map or
/// members, judged under `policy` itself, and an output that is the text with spans replaced by
/// markers (or a reject). `None` otherwise: it is judged again.
pub fn local_outcome(text: &str, j: &Judgment, policy: &Policy) -> Option<Outcome> {
    if !j.map.is_empty() || !j.members.is_empty() || j.policy_id != policy.id || j.policy_version != policy.version {
        return None;
    }
    let spans = match j.action {
        Action::Reject if j.output.is_empty() => Vec::new(),
        Action::Reject => return None,
        _ => format::spans_of(text, &j.output)?,
    };
    let outcome = Outcome { kind: Kind::Local, action: j.action, signals: j.signals.clone(), spans };
    outcome.encode().map(|_| outcome)
}

/// The local judgment a value describes.
pub fn local_judgment(text: &str, o: &Outcome, policy: &Policy) -> Option<Judgment> {
    if o.kind != Kind::Local {
        return None;
    }
    let output = if o.action == Action::Reject { String::new() } else { format::apply_spans(text, &o.spans)? };
    Some(Judgment {
        action: o.action,
        signals: o.signals.clone(),
        output,
        map: Default::default(),
        members: Default::default(),
        own_words: Default::default(),
        policy_id: policy.id.clone(),
        policy_version: policy.version.clone(),
    })
}

/// The hosted part of a merged judgment as a value, when it needs no map of its own: the
/// merged map and members are the local ones, and the merged output is the local output with
/// spans replaced by markers (or a reject). The value holds the hosted gate's action and signal
/// names ([`HostedPart`]), so it merges with any local judgment of the same cleaned text as the
/// gate's verdicts would ([`crate::hosted::merge`]).
pub fn hosted_outcome(local: &Judgment, merged: &Judgment, part: &HostedPart) -> Option<Outcome> {
    if merged.map != local.map || merged.members != local.members || local.action == Action::Reject || local.output.is_empty() {
        return None;
    }
    let spans = match merged.action {
        Action::Reject if merged.output.is_empty() => Vec::new(),
        Action::Reject => return None,
        _ => format::spans_of(&local.output, &merged.output)?,
    };
    let outcome = Outcome { kind: Kind::Hosted, action: part.action, signals: part.signals.clone(), spans };
    // What it rebuilds must be the merged judgment itself.
    let rebuilt = merged_judgment(local, &outcome)?;
    let same = rebuilt.action == merged.action && rebuilt.signals == merged.signals && rebuilt.output == merged.output;
    (same && outcome.encode().is_some()).then_some(outcome)
}

/// The merged judgment a hosted value describes, on `local` (the local judgment of a text whose
/// cleaned text the value was made for): the stricter action wins, the hosted signal names are
/// added after the local ones (each once), the output is the cleaned text with the hosted spans
/// replaced, and the map is the local one.
pub fn merged_judgment(local: &Judgment, o: &Outcome) -> Option<Judgment> {
    if o.kind != Kind::Hosted || local.action == Action::Reject {
        return None;
    }
    let action = crate::hosted::most_severe(local.action, o.action);
    let mut signals = local.signals.clone();
    for s in &o.signals {
        if !signals.contains(s) {
            signals.push(s.clone());
        }
    }
    let output = if action == Action::Reject { String::new() } else { format::apply_spans(&local.output, &o.spans)? };
    if !respects_placeholders(local, &o.spans, &output) {
        return None;
    }
    Some(Judgment {
        action,
        signals,
        output,
        map: local.map.clone(),
        members: local.members.clone(),
        own_words: local.own_words.clone(),
        policy_id: local.policy_id.clone(),
        policy_version: local.policy_version.clone(),
    })
}

/// The merge's own checks against the local placeholders, run again on what a hosted value
/// rebuilds (the hosted key names the placeholders already; this is the second line): no span
/// starts or ends strictly inside a local placeholder of the cleaned text, and the output holds no
/// more copies of a local placeholder than the cleaned text, so a value never relabels a local
/// placeholder ([`crate::hosted::merge`]'s `apply`).
fn respects_placeholders(local: &Judgment, spans: &[Span], output: &str) -> bool {
    if local.map.is_empty() {
        return true;
    }
    let is_local = |w: &str| local.map.contains_key(w);
    let runs: Vec<(usize, usize)> =
        gate_core::words_among(&local.output, is_local).into_iter().map(|(at, w)| (at, at + w.len())).collect();
    let inside = |x: usize| runs.iter().any(|&(a, b)| a < x && x < b);
    if spans.iter().any(|s| inside(s.start as usize) || inside(s.end as usize)) {
        return false;
    }
    let count = |text: &str| {
        let mut n: HashMap<&str, usize> = HashMap::new();
        for (_, w) in gate_core::words_among(text, is_local) {
            *n.entry(w).or_default() += 1;
        }
        n.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<HashMap<String, usize>>()
    };
    let (before, after) = (count(&local.output), count(output));
    after.iter().all(|(k, n)| *n <= before.get(k).copied().unwrap_or(0))
}

// ---- one conversation ----------------------------------------------------------------------------

/// One record in memory, as read or written.
struct Entry {
    nonce: [u8; 12],
    sealed: Box<[u8]>,
    /// The tick of its last use in this process (0: never used).
    used: u64,
}

#[derive(Default)]
struct State {
    loaded: bool,
    index: HashMap<Fingerprint, Entry>,
    /// Records to append, whole.
    pending: Vec<u8>,
    /// A torn or unopenable record was seen: the next write compacts.
    damaged: bool,
    /// The file's size, as last seen.
    on_disk: u64,
    tick: u64,
    /// Bytes the index holds, approximately.
    bytes: usize,
    stats: ConversationStats,
}

/// What one conversation's store did (counts only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConversationStats {
    /// Records read at load.
    pub loaded: u64,
    /// Lookups answered from the store.
    pub hits: u64,
    /// Records that didn't open or read (skipped, never trusted).
    pub unopenable: u64,
    /// Records written.
    pub written: u64,
    /// Appends skipped (the lock was not had in time, or the write failed).
    pub skipped: u64,
    pub compactions: u64,
}

/// Approximate memory of one index entry beyond its sealed bytes.
const ENTRY_OVERHEAD: usize = 96;

/// The store of one conversation: its file, read once into an index, and the records to append.
pub struct Conversation {
    memory: Arc<Memory>,
    path: PathBuf,
    lock: PathBuf,
    state: Mutex<State>,
}

impl std::fmt::Debug for Conversation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Conversation(..)")
    }
}

/// A file opened without following a symlink, if it is a regular file of this user's.
fn open_own(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(f) => {
            let meta = f.metadata()?;
            // SAFETY: geteuid has no preconditions.
            Ok((meta.is_file() && meta.uid() == unsafe { libc::geteuid() }).then_some(f))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `options` opened at `path` without following a symlink and without waiting (a FIFO without a
/// reader is `ENXIO`), then refused unless what was opened is a regular file of this user's: a
/// FIFO, a device or another user's file planted at a store path never blocks or is written.
fn open_regular(path: &Path, options: &mut std::fs::OpenOptions) -> std::io::Result<std::fs::File> {
    let file = options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file of this user's"));
    }
    Ok(file)
}

/// Set a file's times to now (a conversation used is not expired).
fn touch(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return };
    // SAFETY: a NUL-terminated path; a null `times` means now.
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c.as_ptr(), std::ptr::null(), libc::AT_SYMLINK_NOFOLLOW);
    }
}

/// A `flock` on `path` (made 0600 if absent), shared or exclusive, waited for at most `wait`.
struct Lock(std::fs::File);

impl Lock {
    fn take(path: &Path, exclusive: bool, wait: Duration) -> Option<Lock> {
        let file = open_regular(path, std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600)).ok()?;
        let op = if exclusive { libc::LOCK_EX } else { libc::LOCK_SH } | libc::LOCK_NB;
        let started = Instant::now();
        loop {
            // SAFETY: a valid descriptor owned by `file`.
            if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
                return Some(Lock(file));
            }
            if started.elapsed() >= wait {
                return None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: a valid descriptor; closing it would release the lock too.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn random_nonce() -> Option<[u8; 12]> {
    let mut n = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut n).ok()?;
    Some(n)
}

impl Conversation {
    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn memory(&self) -> &Arc<Memory> {
        &self.memory
    }

    /// The file's path (tests).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read the file into the index, once (later calls do nothing). A torn or unreadable file
    /// only costs judging again.
    pub fn load(&self) {
        let mut state = self.lock_state();
        if state.loaded {
            return;
        }
        state.loaded = true;
        let Ok(Some(mut file)) = open_own(&self.path) else { return };
        let mut bytes = Vec::new();
        // A file far past its cap is not read; it is rewritten at the next write.
        let limit = self.memory.conversation_max.saturating_mul(2).max(1 << 20);
        if Read::by_ref(&mut file).take(limit + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > limit {
            state.damaged = true;
            return;
        }
        state.on_disk = bytes.len() as u64;
        let (records, torn) = format::split_records(&bytes);
        state.damaged |= torn;
        for r in records {
            let entry = Entry { nonce: r.nonce, sealed: r.sealed.into(), used: 0 };
            state.bytes += entry.sealed.len() + ENTRY_OVERHEAD;
            if let Some(old) = state.index.insert(r.fingerprint, entry) {
                state.bytes -= old.sealed.len() + ENTRY_OVERHEAD;
            }
            state.stats.loaded += 1;
        }
        drop(state);
        touch(&self.path);
    }

    /// The outcome stored for `fingerprint`, if it opens and is of `kind`. One that doesn't is
    /// dropped and counted; it never means anything.
    pub fn lookup(&self, fingerprint: &Fingerprint, kind: Kind) -> Option<Outcome> {
        let mut state = self.lock_state();
        let entry = state.index.get(fingerprint)?;
        let opened = self.memory.keys.open(fingerprint, entry.nonce, &entry.sealed).and_then(|v| Outcome::decode(&v));
        match opened {
            Some(o) if o.kind == kind => {
                state.tick += 1;
                let tick = state.tick;
                if let Some(e) = state.index.get_mut(fingerprint) {
                    e.used = tick;
                }
                state.stats.hits += 1;
                Some(o)
            }
            _ => {
                if let Some(old) = state.index.remove(fingerprint) {
                    state.bytes -= old.sealed.len() + ENTRY_OVERHEAD;
                }
                state.stats.unopenable += 1;
                state.damaged = true;
                None
            }
        }
    }

    /// Remember `outcome` under `fingerprint`: sealed, kept for the next [`Conversation::flush`].
    /// `false` when it can't be stored.
    pub fn remember(&self, fingerprint: Fingerprint, outcome: &Outcome) -> bool {
        let Some(value) = outcome.encode() else { return false };
        let Some(nonce) = random_nonce() else { return false };
        let Some(record) = self.memory.keys.record(&fingerprint, nonce, &value) else { return false };
        let mut state = self.lock_state();
        if let Some(e) = state.index.get(&fingerprint) {
            // The same judgment already stored (its value opens to the same outcome): nothing new.
            if self.memory.keys.open(&fingerprint, e.nonce, &e.sealed).and_then(|v| Outcome::decode(&v)).as_ref() == Some(outcome) {
                return true;
            }
        }
        state.tick += 1;
        let tick = state.tick;
        let entry = Entry { nonce, sealed: record[format::RECORD_HEAD..].into(), used: tick };
        state.bytes += entry.sealed.len() + ENTRY_OVERHEAD;
        if let Some(old) = state.index.insert(fingerprint, entry) {
            state.bytes -= old.sealed.len() + ENTRY_OVERHEAD;
        }
        state.pending.extend_from_slice(&record);
        true
    }

    /// Write what was remembered since the last flush: one `write(2)` appending the batch under
    /// a shared lock (skipped after [`APPEND_LOCK_WAIT`]), or a compaction when the file is
    /// damaged or would pass its cap. Returns the records' bytes written.
    pub fn flush(&self) -> usize {
        let mut state = self.lock_state();
        if state.pending.is_empty() {
            return 0;
        }
        let pending = std::mem::take(&mut state.pending);
        let records = format::split_records(&pending).0.len() as u64;
        if state.damaged || state.on_disk + pending.len() as u64 > self.memory.conversation_max {
            return match self.compact(&mut state, &pending) {
                Some(()) => {
                    state.stats.written += records;
                    pending.len()
                }
                None => {
                    state.stats.skipped += 1;
                    0
                }
            };
        }
        let Some(_lock) = Lock::take(&self.lock, false, APPEND_LOCK_WAIT) else {
            state.stats.skipped += 1;
            return 0;
        };
        let written = open_regular(&self.path, std::fs::OpenOptions::new().append(true).create(true).mode(0o600))
            .and_then(|mut f| {
                // One write(2) of whole records: O_APPEND puts it after whatever another process appended.
                let n = f.write(&pending)?;
                if n != pending.len() {
                    return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "a short append"));
                }
                f.metadata().map(|m| m.len())
            });
        match written {
            Ok(size) => {
                state.on_disk = size;
                state.stats.written += records;
                pending.len()
            }
            Err(_) => {
                // A short write leaves a torn tail: the next write compacts.
                state.damaged = true;
                state.stats.skipped += 1;
                0
            }
        }
    }

    /// Rewrite the file under the exclusive lock: what is on disk now (other processes' appends
    /// included) and `pending`, each record that opens, once, the most recently used first
    /// (this process's lookups and writes, then the file's newest), within three quarters of the
    /// cap. Torn and unopenable records, and stale ones (made under another vector: never used
    /// again, so the least recently used), go first.
    fn compact(&self, state: &mut State, pending: &[u8]) -> Option<()> {
        let _lock = Lock::take(&self.lock, true, COMPACT_LOCK_WAIT)?;
        let mut on_disk = Vec::new();
        if let Ok(Some(mut f)) = open_own(&self.path) {
            let limit = self.memory.conversation_max.saturating_mul(2).max(1 << 20);
            Read::by_ref(&mut f).take(limit).read_to_end(&mut on_disk).ok()?;
        }
        // (fingerprint, record bytes, rank): higher rank kept first.
        let mut kept: HashMap<Fingerprint, (Vec<u8>, (u64, u64))> = HashMap::new();
        let keys = &self.memory.keys;
        let mut consider = |framed: format::Framed<'_>, rank: (u64, u64)| {
            if keys.open(&framed.fingerprint, framed.nonce, framed.sealed).and_then(|v| Outcome::decode(&v)).is_none() {
                return;
            }
            let mut record = Vec::with_capacity(format::RECORD_HEAD + framed.sealed.len());
            record.extend_from_slice(&((32 + 12 + framed.sealed.len()) as u16).to_be_bytes());
            record.extend_from_slice(&framed.fingerprint);
            record.extend_from_slice(&framed.nonce);
            record.extend_from_slice(framed.sealed);
            match kept.get_mut(&framed.fingerprint) {
                Some(old) if old.1 > rank => {}
                _ => {
                    kept.insert(framed.fingerprint, (record, rank));
                }
            }
        };
        for (order, r) in format::split_records(&on_disk).0.into_iter().enumerate() {
            let used = state.index.get(&r.fingerprint).map_or(0, |e| e.used);
            consider(r, (used, order as u64 + 1));
        }
        for r in format::split_records(pending).0 {
            let used = state.index.get(&r.fingerprint).map_or(u64::MAX, |e| e.used.max(1));
            consider(r, (used, u64::MAX));
        }
        let mut ranked: Vec<(Vec<u8>, (u64, u64))> = kept.into_values().collect();
        ranked.sort_by_key(|r| std::cmp::Reverse(r.1));
        let target = self.memory.conversation_max / 4 * 3;
        let mut out = Vec::new();
        for (record, _) in ranked {
            if (out.len() + record.len()) as u64 > target {
                break;
            }
            out.extend_from_slice(&record);
        }
        let tmp = self.path.with_extension(format!("{EXTENSION}.tmp-{}", std::process::id()));
        let written = (|| -> std::io::Result<()> {
            let _ = std::fs::remove_file(&tmp);
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
            f.write_all(&out)?;
            std::fs::rename(&tmp, &self.path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return None;
        }
        state.on_disk = out.len() as u64;
        state.damaged = false;
        state.stats.compactions += 1;
        Some(())
    }

    /// Records in the index.
    pub fn len(&self) -> usize {
        self.lock_state().index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What the index holds, approximately (bytes).
    pub fn approx_bytes(&self) -> usize {
        self.lock_state().bytes
    }

    pub fn stats(&self) -> ConversationStats {
        self.lock_state().stats
    }

    /// The local judgment stored for `text`, judged under `policy` with the vector `vector`.
    pub fn local(&self, vector: &[u8; 32], policy: &Policy, text: &str) -> Option<Judgment> {
        let fp = self.memory.local_fingerprint(vector, policy, text);
        local_judgment(text, &self.lookup(&fp, Kind::Local)?, policy)
    }

    /// Remember a local judgment of `text`, if it needs no map. Returns whether it was kept.
    pub fn remember_local(&self, vector: &[u8; 32], policy: &Policy, text: &str, j: &Judgment) -> bool {
        match local_outcome(text, j, policy) {
            Some(o) => self.remember(self.memory.local_fingerprint(vector, policy, text), &o),
            None => false,
        }
    }

    /// The merged judgment stored for `local`'s cleaned text under `judging_version`.
    pub fn merged(&self, judging_version: &str, policy_id: &str, target_model: Option<&str>, local: &Judgment) -> Option<Judgment> {
        let fp = self.memory.hosted_fingerprint(judging_version, policy_id, target_model, local);
        merged_judgment(local, &self.lookup(&fp, Kind::Hosted)?)
    }

    /// Remember the hosted part of `merged` (made from `local` with the gate's `part`), if it
    /// needs no map. Returns whether it was kept.
    pub fn remember_merged(
        &self,
        judging_version: &str,
        policy_id: &str,
        target_model: Option<&str>,
        local: &Judgment,
        merged: &Judgment,
        part: &HostedPart,
    ) -> bool {
        match hosted_outcome(local, merged, part) {
            Some(o) => self.remember(self.memory.hosted_fingerprint(judging_version, policy_id, target_model, local), &o),
            None => false,
        }
    }
}

// ---- the directory -------------------------------------------------------------------------------

/// The stamp in the store's directory: its age dates the last scan, its content is the scan's
/// cursor (the last conversation file it looked at).
pub const STAMP: &str = ".expiry";
/// The most directory entries one scan reads the names of (names only: no file is opened).
pub const MAX_ENTRIES: usize = 100_000;

/// The cursor the last scan left in the stamp, if it names a conversation file.
fn read_cursor(dir: &Path) -> Option<String> {
    let mut file = open_own(&dir.join(STAMP)).ok()??;
    let mut text = String::new();
    Read::by_ref(&mut file).take(256).read_to_string(&mut text).ok()?;
    let name = text.trim().to_string();
    integration_of(&name).is_some().then_some(name)
}

/// Write the cursor into the stamp (made 0600; never through a symlink or into a FIFO).
fn write_cursor(dir: &Path, cursor: Option<&str>) {
    let stamp = dir.join(STAMP);
    if let Ok(mut f) = open_regular(&stamp, std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)) {
        let _ = f.write_all(cursor.unwrap_or("").as_bytes());
    }
    touch(&stamp);
}

/// Delete what expired: conversation files not used for `ttl` (by mtime), with their lock files;
/// leftovers (lock files without their conversation, temporary files a compaction left) an hour
/// old; then, over the directory's cap, the least recently used conversations. Every directory
/// entry's name is read (at most [`MAX_ENTRIES`]), but at most [`MAX_SCAN`] conversation files are
/// looked at, starting after the one the last scan stopped at (the stamp's cursor) and wrapping
/// around, so every one is reached within `conversations / MAX_SCAN` scans however many lock files
/// sit in the directory; and at most [`MAX_SCAN`] leftovers, picked by name first, so live lock
/// files never hide them. A younger temporary file (a compaction under way, or one that crashed
/// within the hour) counts toward the cap. With more conversations than one scan looks at, the cap
/// applies to its share of them. Returns the conversations deleted and the bytes of those it kept
/// (and of the temporary files).
pub fn expire(dir: &Path, ttl: Duration, max_bytes: u64, now: SystemTime) -> (usize, u64) {
    let Ok(entries) = std::fs::read_dir(dir) else { return (0, 0) };
    let mut conversations: Vec<String> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    for entry in entries.take(MAX_ENTRIES).flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        if integration_of(&name).is_some() {
            conversations.push(name);
        } else if owner_of(&name).is_some() {
            others.push(name);
        }
    }
    conversations.sort_unstable();
    let cursor = read_cursor(dir);
    let start = cursor.as_deref().map_or(0, |c| conversations.partition_point(|n| n.as_str() <= c));
    let window: Vec<&String> = conversations[start..].iter().chain(&conversations[..start]).take(MAX_SCAN).collect();
    let remove = |name: &str| -> bool {
        let gone = std::fs::remove_file(dir.join(name)).is_ok();
        if gone {
            let _ = std::fs::remove_file(dir.join(format!("{name}.lock")));
        }
        gone
    };
    // Leftovers, picked by name (no I/O) before the bound: a lock file without its conversation, a
    // compaction's temporary file. An hour old, they go; a younger temporary file is counted.
    let present: std::collections::HashSet<&str> = conversations.iter().map(String::as_str).collect();
    let leftovers = others.iter().filter(|name| {
        let base = &name[..name.find(".jm").map_or(0, |at| at + 3)];
        name.contains(".jm.tmp-") || (name.ends_with(".lock") && !present.contains(base))
    });
    let mut temporary = 0u64;
    for name in leftovers.take(MAX_SCAN) {
        let path = dir.join(name);
        let Ok(meta) = path.symlink_metadata() else { continue };
        let old = meta.modified().ok().and_then(|m| now.duration_since(m).ok()).is_some_and(|age| age > Duration::from_secs(3600));
        if old {
            let _ = std::fs::remove_file(&path);
        } else if meta.is_file() && name.contains(".jm.tmp-") {
            temporary = temporary.saturating_add(meta.len());
        }
    }
    let mut deleted = 0usize;
    let mut live: Vec<(SystemTime, u64, &str)> = Vec::new();
    for name in &window {
        let Ok(meta) = dir.join(name.as_str()).symlink_metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(now);
        if now.duration_since(modified).unwrap_or_default() > ttl {
            deleted += usize::from(remove(name));
        } else {
            live.push((modified, meta.len(), name));
        }
    }
    // The cap: this window's share of it when one scan doesn't see every conversation.
    let share = if window.len() < conversations.len() {
        (u128::from(max_bytes) * window.len() as u128 / conversations.len().max(1) as u128) as u64
    } else {
        max_bytes
    };
    let mut total: u64 = live.iter().map(|(_, len, _)| len).sum::<u64>().saturating_add(temporary);
    live.sort_by_key(|(m, _, _)| *m);
    for (_, len, name) in live {
        if total <= share {
            break;
        }
        if remove(name) {
            deleted += 1;
            total -= len;
        }
    }
    write_cursor(dir, window.last().map(|n| n.as_str()));
    (deleted, total)
}

/// What a directory holds, counts only (`quis memory status`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirStatus {
    /// Conversations and their records' bytes, per integration.
    pub integrations: std::collections::BTreeMap<String, (u64, u64)>,
    /// Records in every file (by their framing; nothing is opened).
    pub records: u64,
    pub bytes: u64,
}

/// Count what `dir` holds (its conversation files among at most [`MAX_ENTRIES`] entries), opening
/// no record.
pub fn status(dir: &Path) -> DirStatus {
    let mut out = DirStatus::default();
    let Ok(entries) = std::fs::read_dir(dir) else { return out };
    for entry in entries.take(MAX_ENTRIES).flatten() {
        let name = entry.file_name();
        let Some(integration) = name.to_str().and_then(integration_of) else { continue };
        let Ok(Some(mut f)) = open_own(&entry.path()) else { continue };
        let mut bytes = Vec::new();
        if Read::by_ref(&mut f).take(CONVERSATION_MAX_BYTES * 2).read_to_end(&mut bytes).is_err() {
            continue;
        }
        out.records += format::split_records(&bytes).0.len() as u64;
        out.bytes += bytes.len() as u64;
        let e = out.integrations.entry(integration.to_string()).or_default();
        e.0 += 1;
        e.1 += bytes.len() as u64;
    }
    out
}

/// The integration a file of the store belongs to: a conversation file, its lock file, or a
/// compaction's temporary file.
fn owner_of(file_name: &str) -> Option<&str> {
    let base = &file_name[..file_name.find(".jm")? + 3];
    let rest = &file_name[base.len()..];
    (rest.is_empty() || rest == ".lock" || rest.starts_with(".tmp-")).then_some(())?;
    integration_of(base)
}

/// What a deletion did: conversations deleted, and entries it couldn't delete.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removal {
    pub conversations: usize,
    /// Entries that are still there.
    pub failed: usize,
    /// Why the first of them is.
    pub first_error: Option<std::io::ErrorKind>,
    /// Where a key was deleted ([`clear`]).
    pub key: Vec<KeyPlace>,
}

/// Delete one integration's conversations (`quis setup … --undo`), their lock and temporary
/// files with them.
pub fn clear_integration(dir: &Path, integration: &str) -> Removal {
    let mut out = Removal::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
        Err(e) => {
            out.failed += 1;
            out.first_error = Some(e.kind());
            return out;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if owner_of(name) == Some(integration) {
            // Every entry is tried; what can't be deleted is counted and reported at the end.
            match std::fs::remove_file(entry.path()) {
                Ok(()) => out.conversations += usize::from(name.ends_with(".jm")),
                Err(e) => {
                    out.failed += 1;
                    out.first_error.get_or_insert(e.kind());
                }
            }
        }
    }
    out
}

/// Whether the file at `path` in the store's folder is the store's own, `pi.key` included; with
/// `integration`, whether it is of that one's conversations. A key is known by what is in it.
pub fn is_own(path: &Path, integration: Option<&str>) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    match integration {
        Some(i) => owner_of(name) == Some(i),
        None if [key::KEY_FILE, "pi.key"].contains(&name) => key::is_a_key(path),
        None if name.starts_with("key.tmp-") || name.starts_with("pi.key.tmp-") => key::is_a_keys_temporary(path),
        None => owner_of(name).is_some() || name == STAMP,
    }
}

/// Delete everything (`quis memory clear`): every conversation, the key (the Keychain item and
/// the file) and, once empty, the directory. Only the store's own files are deleted. Returns the
/// conversations deleted and where a key was.
pub fn clear(dir: &Path, key: &KeySource) -> Removal {
    let mut out = Removal::default();
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let ours = owner_of(name).is_some() || name == STAMP || name.starts_with("key.tmp-") && key::is_a_keys_temporary(&entry.path());
                if ours {
                    match std::fs::remove_file(entry.path()) {
                        Ok(()) => out.conversations += usize::from(integration_of(name).is_some()),
                        Err(e) => {
                            out.failed += 1;
                            out.first_error.get_or_insert(e.kind());
                        }
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            out.failed += 1;
            out.first_error = Some(e.kind());
        }
    }
    match key.delete() {
        Ok(places) => out.key = places,
        Err(e) => {
            out.failed += 1;
            out.first_error.get_or_insert(match e {
                MemoryError::Io(kind) => kind,
                _ => std::io::ErrorKind::Other,
            });
        }
    }
    let _ = std::fs::remove_dir(dir);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integration_names() {
        for ok in ["codex", "claude-code", "pi", "gateway"] {
            assert!(integration_ok(ok), "{ok}");
        }
        for bad in ["", "Codex", "-x", "x-", "a/b", "a.b", &"x".repeat(33)] {
            assert!(!integration_ok(bad), "{bad:?}");
        }
        let hex = "a".repeat(64);
        assert_eq!(integration_of(&format!("claude-code-{hex}.jm")), Some("claude-code"));
        assert_eq!(integration_of(&format!("codex-{hex}.jm.lock")), None);
        assert_eq!(integration_of("key"), None);
        assert_eq!(owner_of(&format!("codex-{hex}.jm.lock")), Some("codex"));
        assert_eq!(owner_of(&format!("codex-{hex}.jm.tmp-42")), Some("codex"));
        assert_eq!(owner_of(&format!("codex-{hex}.jmx")), None);
        assert_eq!(owner_of("key"), None);
    }
}
