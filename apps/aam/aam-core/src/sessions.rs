//! Keyed sessions over one shared engine (`docs/aam-plugin.md` §8.1, `quis
//! proxy`): the daemon keeps one session per Claude Code session, the gateway one
//! per (principal, Desktop session). Nothing is shared between sessions — not
//! the maps, not the judgment cache (a shared cache would let a caller time
//! whether someone else sent a text), not taint. The engine and config are
//! shared and stateless.
//!
//! Memory is bounded at three levels, all approximate:
//! - **per session** (`session_bytes`, a hard cap on maps, judgment cache,
//!   digests and remembered tool-call arguments): a session over it at the end
//!   of a request evicts its least recently used judgments, then, with none
//!   left, is reset — its maps forgotten, its taint and placeholder numbering
//!   kept ([`crate::PipelineConfig::session_bytes`]);
//! - **per key-holder** (`holder_bytes`): over it, the least recently used
//!   judgments of the holder's idle sessions go first (least recently used
//!   session first, only as many as needed), then its own least recently used
//!   sessions — never another holder's;
//! - **in total** (`total_bytes`): the same, across holders — never the session
//!   being looked up. With the
//!   two caps above, one session's growth can push out another holder's
//!   session only while its own holder stays within its budget.
//!
//! Plus `max_sessions`, `max_sessions_per_holder` (least recently used out) and
//! an idle TTL.
//!
//! **Eviction never reissues a name.** Numbering belongs to the key, not to a
//! session: the store keeps each evicted key's numbering object — counts only,
//! never a value, for `idle_ttl` and at most `max_sessions` keys — and a session
//! re-created on that key draws from the same object, as does a request still
//! running on the evicted session. A signed compaction summary written before the
//! eviction may still name `SECRET_1`; it is never emitted again, so it never
//! restores to a different original (§4.5). After those highs expire, or a
//! restart, that is the documented degraded state.
//!
//! **Never waits for a busy session.** Every read the store makes of a session
//! — its bytes, stats and counters — is what the session published at the end
//! of its last request; dropping a cache is a `try_lock`. So a lookup on an
//! async worker never blocks behind a judgment.
//!
//! Radioactive (invariant #2): keys are never logged — they name principals and
//! sessions — and the summary carries counts only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::pipeline::{Pipeline, Stats};
use crate::session::Numbering;

/// A session's key: who holds it (a principal, or the local daemon's token
/// holder) and the client's session id. A lookup only ever reaches sessions
/// under its own holder.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    holder: String,
    session: String,
}

impl SessionKey {
    pub fn new(holder: impl Into<String>, session: impl Into<String>) -> Self {
        SessionKey {
            holder: holder.into(),
            session: session.into(),
        }
    }

    pub fn holder(&self) -> &str {
        &self.holder
    }

    /// The client's session id (never logged).
    pub fn session_id(&self) -> &str {
        &self.session
    }
}

/// Keys name principals and sessions: never printed.
impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

/// The store's bounds. Defaults decided 2026-10-07.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreLimits {
    /// Evict a session idle this long (default 8 h: a working day keeps its map).
    pub idle_ttl: Duration,
    /// The hard cap on one session (default 64 MiB, raised from 16 MiB on
    /// 2026-11-15 so a 20 MB session's judgments fit); half of it is the
    /// session's judgment-cache budget.
    pub session_bytes: usize,
    /// One key-holder's sessions together (default 1 GiB; the gateway sets it
    /// per principal).
    pub holder_bytes: usize,
    /// Every session together (default 1 GiB).
    pub total_bytes: usize,
    /// Sessions in the store (default 10,000).
    pub max_sessions: usize,
    /// Sessions per key-holder (default 64).
    pub max_sessions_per_holder: usize,
}

impl Default for StoreLimits {
    fn default() -> Self {
        StoreLimits {
            idle_ttl: Duration::from_secs(8 * 3600),
            session_bytes: crate::pipeline::DEFAULT_SESSION_BYTES,
            holder_bytes: 1024 * 1024 * 1024,
            total_bytes: 1024 * 1024 * 1024,
            max_sessions: 10_000,
            max_sessions_per_holder: 64,
        }
    }
}

/// What the store did (counts only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreStats {
    pub created: u64,
    /// Evicted after `idle_ttl`.
    pub evicted_idle: u64,
    /// Evicted as the least recently used, for a session cap.
    pub evicted_lru: u64,
    /// Evicted as the least recently used, for a holder's or the total budget.
    pub evicted_budget: u64,
    /// Judgment caches trimmed (their least recently used judgments evicted) for a holder's or the
    /// total budget.
    pub caches_trimmed: u64,
    /// Dropped by [`SessionStore::drop_session`].
    pub dropped: u64,
}

struct Entry {
    pipeline: Arc<Pipeline>,
    last_used: Instant,
    /// Lookup order, for LRU.
    tick: u64,
}

/// An evicted key's numbering: the very object its session drew from (a
/// request still running on it keeps drawing from it), counts only.
struct Highs {
    numbering: Numbering,
    at: Instant,
}

impl Highs {
    /// Its reserved numbers' memory; 0 while a request still running on its
    /// session draws a number (never waits).
    fn bytes(&self) -> usize {
        self.numbering.try_lock().map_or(0, |n| n.bytes())
    }
}

struct Inner {
    sessions: HashMap<SessionKey, Entry>,
    /// Evicted keys' numbering (counts only), so a re-created session never
    /// reissues a name.
    highs: HashMap<SessionKey, Highs>,
    tick: u64,
    /// Counts of sessions no longer in the store.
    retired: Stats,
    stats: StoreStats,
}

/// Why a session leaves the store.
#[derive(Clone, Copy)]
enum Why {
    Idle,
    Lru,
    Budget,
    Dropped,
}

/// Keyed sessions sharing one engine. Cheap to share (`Arc<SessionStore>`):
/// the lock is held only to find, create or evict a session, never while
/// judging, and it never waits for a session.
pub struct SessionStore {
    template: Pipeline,
    limits: StoreLimits,
    inner: Mutex<Inner>,
    /// Each new session's judgment memory, by its key (`None` for a key that has none, such as
    /// a request without a conversation id).
    memory: Option<MemoryFor>,
    /// Who counts what each new session does, by its key.
    tally: Option<TallyFor>,
}

/// Which conversation memory a session key has ([`SessionStore::with_memory`]).
pub type MemoryFor = Arc<dyn Fn(&SessionKey) -> Option<Arc<crate::memory::Conversation>> + Send + Sync>;

/// Who counts what a session key's session does ([`SessionStore::with_tally`]).
pub type TallyFor = Arc<dyn Fn(&SessionKey) -> Option<crate::tally::TallySink> + Send + Sync>;

impl SessionStore {
    /// `template` gives the engine and config every session shares; its own
    /// state is never used.
    pub fn new(template: Pipeline, limits: StoreLimits) -> Self {
        let mut config = template.config().clone();
        config.session_bytes = limits.session_bytes;
        config.cache_bytes = limits.session_bytes / 2;
        // The store's idle TTL replaces a session's own.
        config.session_ttl = None;
        let template = Pipeline::shared(template.engine(), Arc::new(config));
        SessionStore {
            template,
            limits,
            inner: Mutex::new(Inner {
                sessions: HashMap::new(),
                highs: HashMap::new(),
                tick: 0,
                retired: Stats::default(),
                stats: StoreStats::default(),
            }),
            memory: None,
            tally: None,
        }
    }

    /// Give each new session the judgment memory `memory_for` names for its key (`crate::memory`).
    pub fn with_memory(mut self, memory_for: MemoryFor) -> Self {
        self.memory = Some(memory_for);
        self
    }

    /// Give each new session the sink `tally_for` names for its key ([`crate::tally`]).
    pub fn with_tally(mut self, tally_for: TallyFor) -> Self {
        self.tally = Some(tally_for);
        self
    }

    /// Whether sessions get judgment memory.
    pub fn has_memory(&self) -> bool {
        self.memory.is_some()
    }

    pub fn limits(&self) -> &StoreLimits {
        &self.limits
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The session for `key`, created if there is none. Every lookup also
    /// expires idle sessions and keeps the caps and the budgets.
    pub fn session(&self, key: &SessionKey) -> Arc<Pipeline> {
        let now = Instant::now();
        let mut evicted = Vec::new();
        let pipeline = {
            let mut inner = self.lock();
            inner.tick += 1;
            let tick = inner.tick;
            self.expire(&mut inner, now, &mut evicted);
            let pipeline = match inner.sessions.get_mut(key) {
                Some(entry) => {
                    entry.last_used = now;
                    entry.tick = tick;
                    entry.pipeline.clone()
                }
                None => {
                    self.make_room(&mut inner, key, &mut evicted);
                    let session = match inner.highs.remove(key) {
                        Some(highs) => self.template.new_session_sharing(highs.numbering),
                        None => self.template.new_session(),
                    };
                    // Made here, read at the session's first request (never under this lock).
                    let pipeline = Arc::new(
                        session
                            .with_memory(self.memory.as_ref().and_then(|m| m(key)))
                            .with_tally(self.tally.as_ref().and_then(|t| t(key))),
                    );
                    inner.stats.created += 1;
                    inner.sessions.insert(
                        key.clone(),
                        Entry {
                            pipeline: pipeline.clone(),
                            last_used: now,
                            tick,
                        },
                    );
                    pipeline
                }
            };
            self.keep_budgets(&mut inner, key, now, &mut evicted);
            pipeline
        };
        // Freed outside the store lock (a request may still hold one).
        drop(evicted);
        pipeline
    }

    /// The session for `key`, if there is one (no lookup side effects).
    pub fn get(&self, key: &SessionKey) -> Option<Arc<Pipeline>> {
        self.lock().sessions.get(key).map(|e| e.pipeline.clone())
    }

    pub fn contains(&self, key: &SessionKey) -> bool {
        self.lock().sessions.contains_key(key)
    }

    /// Forget a session now (its maps go when the last request using it
    /// ends). Its numbering is kept like any evicted session's.
    pub fn drop_session(&self, key: &SessionKey) -> bool {
        let mut evicted = Vec::new();
        let found = {
            let mut inner = self.lock();
            Self::evict(&mut inner, key, Why::Dropped, Instant::now(), &mut evicted)
        };
        drop(evicted);
        found
    }

    pub fn len(&self) -> usize {
        self.lock().sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every session's memory, approximately, as of its last request, and the
    /// reserved numbers of evicted keys' numbering.
    pub fn bytes(&self) -> usize {
        let inner = self.lock();
        inner.sessions.values().map(|e| e.pipeline.approx_bytes()).sum::<usize>()
            + inner.highs.values().map(Highs::bytes).sum::<usize>()
    }

    pub fn store_stats(&self) -> StoreStats {
        self.lock().stats.clone()
    }

    /// Counts over every session the store has held, live or evicted, as of
    /// each one's last finished request. Never waits for a session.
    pub fn stats(&self) -> Stats {
        let inner = self.lock();
        let mut total = inner.retired.clone();
        for entry in inner.sessions.values() {
            total.merge(&entry.pipeline.published_stats());
        }
        total.memory |= self.memory.is_some();
        total
    }

    /// The count-only exit summary: sessions, evictions, then [`Stats::summary`].
    pub fn summary(&self) -> String {
        let s = self.lock().stats.clone();
        let evicted = s.evicted_idle + s.evicted_lru + s.evicted_budget + s.dropped;
        let mut head = format!("{} {}", s.created, if s.created == 1 { "session" } else { "sessions" });
        if evicted > 0 {
            head.push_str(&format!(", {evicted} forgotten since (idle, or for memory)"));
        }
        if s.caches_trimmed > 0 {
            head.push_str(&format!(", {} shortened for memory", s.caches_trimmed));
        }
        format!("{head} · {}", self.stats().summary())
    }

    /// Remove `key`'s session: keep its numbering and counts, hand its handle
    /// to `evicted` (freed after the store lock).
    fn evict(inner: &mut Inner, key: &SessionKey, why: Why, now: Instant, evicted: &mut Vec<Arc<Pipeline>>) -> bool {
        let Some(entry) = inner.sessions.remove(key) else {
            return false;
        };
        match why {
            Why::Idle => inner.stats.evicted_idle += 1,
            Why::Lru => inner.stats.evicted_lru += 1,
            Why::Budget => inner.stats.evicted_budget += 1,
            Why::Dropped => inner.stats.dropped += 1,
        }
        inner.highs.insert(
            key.clone(),
            Highs {
                numbering: entry.pipeline.numbering(),
                at: now,
            },
        );
        inner.retired.merge(&entry.pipeline.published_stats());
        tracing::debug!("session evicted");
        evicted.push(entry.pipeline);
        true
    }

    fn expire(&self, inner: &mut Inner, now: Instant, evicted: &mut Vec<Arc<Pipeline>>) {
        let ttl = self.limits.idle_ttl;
        let idle: Vec<SessionKey> = inner
            .sessions
            .iter()
            .filter(|(_, e)| now.duration_since(e.last_used) > ttl)
            .map(|(k, _)| k.clone())
            .collect();
        for key in idle {
            Self::evict(inner, &key, Why::Idle, now, evicted);
        }
        // Evicted keys' numbering lives as long as an idle session would, for
        // at most `max_sessions` keys (the oldest go first).
        inner.highs.retain(|_, h| now.duration_since(h.at) <= ttl);
        let cap = self.limits.max_sessions.max(1);
        if inner.highs.len() > cap {
            let mut ages: Vec<(Instant, SessionKey)> = inner.highs.iter().map(|(k, h)| (h.at, k.clone())).collect();
            ages.sort_unstable_by_key(|(at, _)| *at);
            for (_, key) in ages.into_iter().take(inner.highs.len() - cap) {
                inner.highs.remove(&key);
            }
        }
    }

    /// Before creating `key`'s session: keep the per-holder and total caps.
    fn make_room(&self, inner: &mut Inner, key: &SessionKey, evicted: &mut Vec<Arc<Pipeline>>) {
        let now = Instant::now();
        let holder_count = inner.sessions.keys().filter(|k| k.holder == key.holder).count();
        if holder_count >= self.limits.max_sessions_per_holder.max(1) {
            if let Some(lru) = Self::least_recent(inner, |k| k.holder == key.holder) {
                Self::evict(inner, &lru, Why::Lru, now, evicted);
            }
        }
        while inner.sessions.len() >= self.limits.max_sessions.max(1) {
            let Some(lru) = Self::least_recent(inner, |_| true) else {
                break;
            };
            Self::evict(inner, &lru, Why::Lru, now, evicted);
        }
    }

    /// The holder's budget first (only the holder's own sessions), then the
    /// total budget — never `current`'s session.
    fn keep_budgets(&self, inner: &mut Inner, current: &SessionKey, now: Instant, evicted: &mut Vec<Arc<Pipeline>>) {
        let holder = current.holder.clone();
        self.shrink(inner, current, self.limits.holder_bytes, |k| k.holder == holder, now, evicted);
        self.shrink(inner, current, self.limits.total_bytes, |_| true, now, evicted);
    }

    /// Bring the sessions `scope` selects under `budget`: trim their judgment
    /// caches (their least recently used judgments, only as many as needed),
    /// least recently used session first, then evict sessions in the same order.
    fn shrink(
        &self,
        inner: &mut Inner,
        current: &SessionKey,
        budget: usize,
        scope: impl Fn(&SessionKey) -> bool,
        now: Instant,
        evicted: &mut Vec<Arc<Pipeline>>,
    ) {
        let mut total: usize =
            inner.sessions.iter().filter(|(k, _)| scope(k)).map(|(_, e)| e.pipeline.approx_bytes()).sum::<usize>()
                + inner.highs.iter().filter(|(k, _)| scope(k)).map(|(_, h)| h.bytes()).sum::<usize>();
        if total <= budget {
            return;
        }
        let mut order: Vec<(u64, SessionKey)> = inner
            .sessions
            .iter()
            .filter(|(k, _)| *k != current && scope(k))
            .map(|(k, e)| (e.tick, k.clone()))
            .collect();
        order.sort_unstable_by_key(|(tick, _)| *tick);
        for (_, key) in &order {
            if total <= budget {
                return;
            }
            // Its least recently used judgments, only as many as the budget
            // needs. Never blocks: a session serving a request keeps its cache.
            let pipeline = &inner.sessions[key].pipeline;
            let before = pipeline.approx_bytes();
            if pipeline.try_trim_cache(total - budget).is_some_and(|freed| freed > 0) {
                inner.stats.caches_trimmed += 1;
                total -= before.saturating_sub(pipeline.approx_bytes()).min(total);
            }
        }
        for (_, key) in &order {
            if total <= budget {
                return;
            }
            let bytes = inner.sessions[key].pipeline.approx_bytes();
            let kept = inner.sessions[key].pipeline.numbering().try_lock().map_or(0, |n| n.bytes());
            Self::evict(inner, key, Why::Budget, now, evicted);
            // Its reserved numbers stay, with its numbering, until they go below.
            total -= bytes.saturating_sub(kept).min(total);
        }
        // Then evicted keys' reserved numbers, the oldest first: their counters stay.
        let mut old: Vec<(Instant, SessionKey)> =
            inner.highs.iter().filter(|(k, _)| scope(k)).map(|(k, h)| (h.at, k.clone())).collect();
        old.sort_unstable_by_key(|(at, _)| *at);
        for (_, key) in old {
            if total <= budget {
                return;
            }
            if let Ok(mut numbers) = inner.highs[&key].numbering.try_lock() {
                let freed = numbers.forget_reserved();
                if freed > 0 {
                    tracing::warn!("an evicted session's reserved placeholder numbers were dropped for memory; it is tainted for literals");
                }
                total -= freed.min(total);
            }
        }
        if total > budget {
            tracing::warn!("one session alone is over a memory budget; its own cap bounds it");
        }
    }

    fn least_recent(inner: &Inner, eligible: impl Fn(&SessionKey) -> bool) -> Option<SessionKey> {
        inner
            .sessions
            .iter()
            .filter(|(k, _)| eligible(k))
            .min_by_key(|(_, e)| e.tick)
            .map(|(k, _)| k.clone())
    }
}
