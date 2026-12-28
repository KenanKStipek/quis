//! The judging permits: at most `total` judgments at once, shared fairly
//! between holders (a gateway's principals; the loopback proxy has one).
//!
//! The share is elastic. A free permit goes to whoever asks while no one
//! waits, however many that holder has already: a lone principal's burst uses
//! the whole pool. Once permits run out, requests queue; each permit given
//! back goes to the first waiting holder under its `share`, else to the first
//! waiter. So another principal waits at most for the next permit to come
//! back, ahead of the queue a flood has built.
//!
//! A [`Permit`] gives itself back when dropped: a request that completes, is
//! cancelled while it holds one, or panics. A waiter that is cancelled (its
//! future dropped, e.g. at the queue timeout) leaves the queue; a permit
//! handed to it at that moment comes straight back.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::oneshot;

/// A pool of judging permits.
#[derive(Clone)]
pub struct Permits {
    inner: Arc<Inner>,
}

struct Inner {
    total: usize,
    share: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    free: usize,
    /// Permits held, per holder (holders with none are not kept).
    held: HashMap<Arc<str>, usize>,
    /// Waiters, oldest first; only while no permit is free.
    queue: VecDeque<Waiter>,
}

struct Waiter {
    holder: Arc<str>,
    to: oneshot::Sender<Permit>,
}

/// One judging permit; given back when dropped.
pub struct Permit {
    inner: Arc<Inner>,
    /// `None` only once given back.
    holder: Option<Arc<str>>,
}

/// The pool was dropped while a request waited (never, while it is in use).
#[derive(Debug)]
pub struct Closed;

impl Permits {
    /// `total` permits (at least one); a holder under `share` goes first when
    /// one comes back.
    pub fn new(total: usize, share: usize) -> Self {
        let total = total.max(1);
        Permits {
            inner: Arc::new(Inner {
                total,
                share: share.clamp(1, total),
                state: Mutex::new(State {
                    free: total,
                    ..State::default()
                }),
            }),
        }
    }

    pub fn total(&self) -> usize {
        self.inner.total
    }

    /// Permits held now.
    pub fn held(&self) -> usize {
        self.inner.total - self.inner.lock().free
    }

    /// A permit for `holder`: at once if one is free, else in turn.
    pub async fn acquire(&self, holder: &Arc<str>) -> Result<Permit, Closed> {
        let answer = {
            let mut state = self.inner.lock();
            if state.free > 0 {
                state.free -= 1;
                *state.held.entry(holder.clone()).or_default() += 1;
                return Ok(Permit {
                    inner: self.inner.clone(),
                    holder: Some(holder.clone()),
                });
            }
            state.queue.retain(|w| !w.to.is_closed());
            let (to, answer) = oneshot::channel();
            state.queue.push_back(Waiter {
                holder: holder.clone(),
                to,
            });
            answer
        };
        answer.await.map_err(|_| Closed)
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Give `holder`'s permit back and hand it on: to the first waiter under its
/// share, else to the first waiter. A waiter that has just gone away gives it
/// straight back, and the next one is tried.
fn give_back(inner: &Arc<Inner>, mut holder: Arc<str>) {
    loop {
        let (to, next) = {
            let mut guard = inner.lock();
            let state = &mut *guard;
            if let Some(n) = state.held.get_mut(&holder) {
                *n -= 1;
                if *n == 0 {
                    state.held.remove(&holder);
                }
            }
            state.free += 1;
            state.queue.retain(|w| !w.to.is_closed());
            let under = |w: &Waiter| state.held.get(&w.holder).copied().unwrap_or(0) < inner.share;
            let at = state.queue.iter().position(under).or((!state.queue.is_empty()).then_some(0));
            let Some(waiter) = at.and_then(|i| state.queue.remove(i)) else {
                return;
            };
            state.free -= 1;
            *state.held.entry(waiter.holder.clone()).or_default() += 1;
            (waiter.to, waiter.holder)
        };
        let permit = Permit {
            inner: inner.clone(),
            holder: Some(next),
        };
        match to.send(permit) {
            Ok(()) => return,
            Err(mut unwanted) => holder = unwanted.holder.take().expect("a permit not yet given back"),
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(holder) = self.holder.take() {
            give_back(&self.inner, holder);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn who(name: &str) -> Arc<str> {
        Arc::from(name)
    }

    /// `f`'s answer within 10 s, or the test fails: a regression that keeps a
    /// permit from coming fails it instead of hanging it.
    async fn within<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), f).await.unwrap_or_else(|_| panic!("{what}: nothing in 10 s"))
    }

    #[tokio::test]
    async fn a_lone_holder_takes_every_free_permit() {
        let pool = Permits::new(4, 2);
        let a = who("a");
        let mut held = Vec::new();
        for n in 1..=4 {
            held.push(within(&format!("free permit {n} of 4"), pool.acquire(&a)).await.unwrap());
        }
        assert_eq!(pool.held(), 4);
        let fifth = tokio::time::timeout(Duration::from_millis(50), pool.acquire(&a)).await;
        assert!(fifth.is_err(), "none free");
        drop(held);
        assert_eq!(pool.held(), 0);
    }

    #[tokio::test]
    async fn a_returned_permit_goes_to_a_waiter_under_its_share_first() {
        let pool = Permits::new(2, 1);
        let (a, b) = (who("a"), who("b"));
        let first = within("a free permit", pool.acquire(&a)).await.unwrap();
        let second = within("the other free permit", pool.acquire(&a)).await.unwrap();
        // a queues twice, then b: b is under its share and goes first.
        let a3 = tokio::spawn({
            let (pool, a) = (pool.clone(), a.clone());
            async move { pool.acquire(&a).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let b1 = tokio::spawn({
            let (pool, b) = (pool.clone(), b.clone());
            async move { pool.acquire(&b).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(first);
        let b1 = tokio::time::timeout(Duration::from_secs(60), b1).await.expect("b first").unwrap();
        assert!(!a3.is_finished(), "a waits: it is over its share");
        // Only over-share waiters left: first come, first served.
        drop(second);
        let a3 = tokio::time::timeout(Duration::from_secs(60), a3).await.expect("then a").unwrap();
        drop((a3, b1));
        assert_eq!(pool.held(), 0);
    }

    #[tokio::test]
    async fn a_cancelled_waiter_leaves_the_queue() {
        let pool = Permits::new(1, 1);
        let (a, b, c) = (who("a"), who("b"), who("c"));
        let held = pool.acquire(&a).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(20), pool.acquire(&b)).await.is_err());
        let c1 = tokio::spawn({
            let (pool, c) = (pool.clone(), c.clone());
            async move { pool.acquire(&c).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(held);
        let c1 = tokio::time::timeout(Duration::from_secs(60), c1).await.expect("c, not the gone b").unwrap();
        drop(c1);
        assert_eq!(pool.held(), 0);
        assert!(pool.inner.lock().queue.is_empty());
    }

    /// Every permit returned while only holders at or over their share wait
    /// goes to the oldest waiter: queued A1, B1, A2, they are served in that
    /// order (never the newest first).
    #[tokio::test]
    async fn over_share_waiters_are_served_oldest_first() {
        let pool = Permits::new(3, 1);
        let (a, b) = (who("a"), who("b"));
        let mut a_held = vec![
            within("a free permit", pool.acquire(&a)).await.unwrap(),
            within("another free permit", pool.acquire(&a)).await.unwrap(),
        ];
        let b_held = within("the last free permit", pool.acquire(&b)).await.unwrap();
        let (served, mut order) = tokio::sync::mpsc::unbounded_channel();
        let mut waiters = Vec::new();
        for (name, holder) in [("A1", &a), ("B1", &b), ("A2", &a)] {
            let (pool, holder, served) = (pool.clone(), holder.clone(), served.clone());
            waiters.push(tokio::spawn(async move {
                let permit = pool.acquire(&holder).await.unwrap();
                served.send((name, permit)).unwrap();
            }));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pool.inner.lock().queue.len(), 3);
        let next = |order: &mut tokio::sync::mpsc::UnboundedReceiver<(&'static str, Permit)>| order.try_recv();
        let mut kept = Vec::new();
        // a gives one back: a holds 1, b holds 1 — both at their share.
        drop(a_held.pop());
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (name, p) = next(&mut order).expect("served");
        assert_eq!(name, "A1", "the oldest waiter");
        kept.push(p);
        // a again: a 1, b 1 — still nobody under; the oldest left is B1.
        drop(a_held.pop());
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (name, p) = next(&mut order).expect("served");
        assert_eq!(name, "B1");
        kept.push(p);
        drop(b_held);
        tokio::time::sleep(Duration::from_millis(10)).await;
        let (name, p) = next(&mut order).expect("served");
        assert_eq!(name, "A2");
        kept.push(p);
        drop(kept);
        within("the waiters' end", futures_util::future::join_all(waiters)).await;
        assert_eq!(pool.held(), 0);
    }

    /// With two holders under their share waiting at once, a returned permit
    /// goes to the older of them: queued A1 (over its share), B1, C1, they are
    /// served B1, C1, then A1 (never the newest under-share waiter first).
    #[tokio::test]
    async fn under_share_waiters_are_served_oldest_first() {
        let pool = Permits::new(3, 1);
        let (a, b, c) = (who("a"), who("b"), who("c"));
        let mut a_held = Vec::new();
        for n in 1..=3 {
            a_held.push(within(&format!("free permit {n} of 3"), pool.acquire(&a)).await.unwrap());
        }
        let (served, mut order) = tokio::sync::mpsc::unbounded_channel();
        let mut waiters = Vec::new();
        for (name, holder) in [("A1", &a), ("B1", &b), ("C1", &c)] {
            let (pool, holder, served) = (pool.clone(), holder.clone(), served.clone());
            waiters.push(tokio::spawn(async move {
                let permit = pool.acquire(&holder).await.unwrap();
                served.send((name, permit)).unwrap();
            }));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pool.inner.lock().queue.len(), 3);
        let mut kept = Vec::new();
        // b and c hold none (under their share of 1), a holds 3: b, the older, first.
        for expected in ["B1", "C1", "A1"] {
            drop(a_held.pop());
            let (name, p) = within(&format!("{expected} served"), order.recv()).await.expect("served");
            assert_eq!(name, expected);
            kept.push(p);
        }
        drop(kept);
        within("the waiters' end", futures_util::future::join_all(waiters)).await;
        assert_eq!(pool.held(), 0);
    }

    /// The exclusion probe: thousands of waiters whose timeouts
    /// fall on the same timer ticks as permits come back, so some go away in
    /// the instant between being chosen for a permit and receiving it. Never
    /// more than `total` held, nothing hangs, and every permit comes back —
    /// a permit handed to a waiter that has just gone away included.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn permits_come_back_when_waiters_go_away_at_the_hand_over() {
        for total in [1usize, 2, 3, 8] {
            let pool = Permits::new(total, (total / 2).max(1));
            let inside = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let worst = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ total as u64;
            let mut next = move || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            let mut tasks = Vec::new();
            for _ in 0..3000 {
                let (pool, inside, worst) = (pool.clone(), inside.clone(), worst.clone());
                let holder = who(&format!("p{}", next() % 5));
                let (patience, hold) = (Duration::from_micros(next() % 400), Duration::from_micros(next() % 300));
                tasks.push(tokio::spawn(async move {
                    let Ok(Ok(permit)) = tokio::time::timeout(patience, pool.acquire(&holder)).await else {
                        return;
                    };
                    let now = inside.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    worst.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                    if hold.is_zero() {
                        tokio::task::yield_now().await;
                    } else {
                        tokio::time::sleep(hold).await;
                    }
                    inside.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    drop(permit);
                }));
            }
            let ended = tokio::time::timeout(Duration::from_secs(60), futures_util::future::join_all(tasks)).await;
            assert!(ended.is_ok(), "hung at {total} permits");
            assert!(worst.load(std::sync::atomic::Ordering::SeqCst) <= total, "more than {total} held at once");
            // A permit sent to a waiter that then went away comes back when
            // its channel is dropped: allow a moment.
            let settled = std::time::Instant::now();
            while pool.held() > 0 && settled.elapsed() < Duration::from_secs(60) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(pool.held(), 0, "a permit was lost at {total} permits");
            assert!(pool.inner.lock().held.is_empty());
            let z = who("z");
            let refill = futures_util::future::join_all((0..total).map(|_| pool.acquire(&z)));
            let all = tokio::time::timeout(Duration::from_secs(60), refill).await.expect("the pool refills at once");
            assert!(all.iter().all(Result::is_ok));
        }
    }

    /// Many holders; waiters cancelled at random (also at the moment a permit
    /// is handed to them), holders cancelled or panicking while they hold:
    /// every permit comes back, and nothing deadlocks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_permit_comes_back_under_stress() {
        let pool = Permits::new(3, 1);
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut tasks = Vec::new();
        for n in 0..400 {
            let pool = pool.clone();
            let holder = who(&format!("p{}", next() % 9));
            let (patience, hold, fate) = (next() % 8, next() % 5, next() % 4);
            tasks.push(tokio::spawn(async move {
                let Ok(Ok(permit)) =
                    tokio::time::timeout(Duration::from_millis(patience), pool.acquire(&holder)).await
                else {
                    return;
                };
                if fate == 0 && n % 2 == 0 {
                    panic!("a judgment panicked while holding its permit");
                }
                tokio::time::sleep(Duration::from_millis(hold)).await;
                drop(permit);
            }));
        }
        // Cancel some tasks at a random moment: waiting, or holding.
        for (i, task) in tasks.iter().enumerate() {
            if i % 5 == 0 {
                let (task, after) = (task.abort_handle(), Duration::from_millis(next() % 10));
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    task.abort();
                });
            }
        }
        let ended = tokio::time::timeout(Duration::from_secs(30), futures_util::future::join_all(tasks)).await;
        assert!(ended.is_ok(), "deadlocked");
        assert_eq!(pool.held(), 0);
        {
            let state = pool.inner.lock();
            assert!(state.held.is_empty());
            assert_eq!(state.free, 3);
        }
        // And the pool still works.
        let z = who("z");
        let all: Vec<_> =
            within("all 3 permits, free again", futures_util::future::join_all((0..3).map(|_| pool.acquire(&z)))).await;
        assert_eq!(all.iter().filter(|p| p.is_ok()).count(), 3);
    }
}
