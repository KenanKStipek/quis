"""Hybrid mode for the Python integrations (docs/aam-plugin.md §1), as quis does it (`quis::hybrid`): with `remote.url`
set, every pipeline judges locally first, then on the hosted gate. This module holds what the pipelines of one
integration share: the hosted gate (built from the configuration, with its key) and the account's custom terms,
synced (`remote.sync`).

- **The key:** the variable `remote.api_key_env` names (default `QUIS_API_KEY`), from the environment `load_config` was
  given. Without one, hybrid mode refuses to start (a configuration problem naming the variable, never a value). Never
  logged, never in an error; it goes only in `Authorization` to `remote.url`.
- **Sync:** `GET /v1/terms` (with the last ETag) once before anything is judged, then every 5 minutes, or every 15 s
  while there is no usable copy; the terms apply locally, before anything leaves, and live in memory only.
  `GET /v1/policies` is read for the log (counts) and never applied. Nothing is ever uploaded. A key without the `sync`
  scope (403), or a refused key, is a configuration problem: under `fail_mode: closed` hybrid mode refuses to start;
  under open it warns and the hosted gate judges with the terms in force. A transient failure, or a list over the
  hosted API's limits, keeps the last copy; with none, closed sends nothing (`hosted.sync_unavailable`, or
  `hosted.rate_limited` when the rate limit refused the read to the end of its retries) until a sync succeeds, and
  open goes on with the terms in force. A warning comes when the state changes, not on every sync.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass, field

from .config import AamConfig, ConfigError
from .hosted import ADVICE, HostedClient, HostedError, HostedGate, TermsFetch, merge_terms, synced_terms_ok

log = logging.getLogger("archangel_aam")

SYNC_INTERVAL = 300.0  # seconds between syncs once synced…
SYNC_RETRY = 15.0  # …and while there is no usable copy (closed judging waits for one), after
SYNC_BACKOFF = (1.0, 2.0, 4.0, 8.0)  # these first waits (a first sync lost to a rate limit is tried soon)


def sync_retry_after(misses: int) -> float:
    """The wait before the next sync after `misses` syncs in a row without a usable copy."""
    return SYNC_BACKOFF[misses] if misses < len(SYNC_BACKOFF) else SYNC_RETRY


def next_sync_wait(synced: bool, problem: HostedError | None, misses: int) -> tuple[float, int]:
    """The wait before the next sync, and the backoff's next step: SYNC_INTERVAL once synced (the backoff restarts),
    SYNC_RETRY for a failure that needs the user (a refused key, no `sync` scope, paused), else the backoff."""
    if synced:
        return SYNC_INTERVAL, 0
    if problem in (HostedError.UNAUTHORIZED, HostedError.SYNC_FORBIDDEN, HostedError.BLOCKED, HostedError.PAUSED,
                   HostedError.NO_PLAN):
        return SYNC_RETRY, misses
    return sync_retry_after(misses), misses + 1

# The state of the account's synced terms (Rust's `TermsSync`).
SYNC_OFF = "off"  # no sync: remote.sync is false
SYNC_PENDING = "pending"  # not synced yet
SYNC_SYNCED = "synced"  # the last sync succeeded, or a later one failed transiently and the last copy stands
SYNC_FAILED = "failed"  # a sync failed in a way that needs the user, or with no copy to keep


@dataclass(frozen=True)
class Terms:
    """One request's snapshot of the custom terms: the file's merged with the account's synced ones (the file wins on
    a duplicate value), the revision (part of the judgment cache key, so a changed list is judged afresh) and, when
    judging must not go on in hybrid mode, why (`sync_problem`). A request keeps its snapshot, so a sync landing
    mid-request never splits it between two term lists."""

    terms: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    rev: int = 0
    sync_problem: HostedError | None = None


def missing_key_problem(config: AamConfig) -> str:
    """The problem when `remote.url` is set but no key is found. Names the variable (the user's setting), never a
    value. (quis also reads the key `quis login` stored; the Python package reads the environment only.)"""
    return (f"remote.url is set, but there is no API key for it: set {config.remote.api_key_env} (the variable "
            "remote.api_key_env names)")


def sync_problem(error: HostedError) -> str:
    """The configuration problem for a sync failure that needs the user (Rust's wording)."""
    if error is HostedError.SYNC_FORBIDDEN:
        return ("remote.sync is on, but the API key may not sync the account's custom terms: create a key with policy "
                "sync allowed, or set remote.sync: false")
    if error is HostedError.BLOCKED:  # an HTTP 403 the gate did not write (an edge's HTML page)
        return ("something between this machine and the hosted gate refused the sync of the account's custom terms (an "
                "HTTP 403 that is not the gate's own answer: a proxy, a firewall, or the gate's IP allowlist); the API "
                "key was not refused: check the network and remote.url")
    return ("the hosted gate refused the API key while syncing the account's custom terms: check the key in the "
            "variable remote.api_key_env names")


# Most (policy, target model) pairs whose last judging version a `Hybrid` keeps (as TypeScript's and aam-core's).
MAX_JUDGING_KEYS = 1024
# What a pair with no version is looked up under on a gate that sends versions: not of a judging version's form, and
# nothing is ever kept under it (as TypeScript's and aam-core's UNKNOWN_JUDGING_VERSION).
UNKNOWN_JUDGING_VERSION = "?unknown"


class Hybrid:
    """The hosted gate and the synced terms, shared by the pipelines of one integration (`Pipeline(hybrid=...)`).
    Thread-safe. Holds the client (and its key) and the last ETag; its `repr` shows neither."""

    def __init__(self, config: AamConfig, gate: HostedGate, *, sync_client: HostedClient | None = None) -> None:
        """`gate` judges; `sync_client` (when `remote.sync`) fetches the account's terms. `attach` builds both from
        the configuration; tests pass fakes."""
        self.config = config
        self.gate = gate
        self._sync_client = sync_client
        self._lock = threading.Lock()
        self._file_terms = config.terms
        self._terms = Terms(self._file_terms, 0, None)
        self._terms_version: int | None = None
        self._digest: str | None = None  # of the synced list last applied: a changed list applies under any version
        self._warned: HostedError | None = None  # the last sync problem warned about
        self._etag: str | None = None
        self._state = SYNC_PENDING if sync_client is not None else SYNC_OFF
        self._error: HostedError | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # The last judging version a hosted verdict carried, per (policy id, target model), oldest noted first.
        self._judging: OrderedDict[tuple[str, str | None], str | None] = OrderedDict()
        self._versioned = False  # whether any verdict has carried a judging version: the gate sends them

    def __repr__(self) -> str:
        return f"Hybrid(sync={self._state})"

    def judging_versions(self) -> dict[tuple[str, str | None], str | None]:
        """The judging versions last seen (`note_judging_version`), by (policy id, target model), for one request to
        key by: taken once at its start, so what its verdicts carry applies from the next request."""
        with self._lock:
            return dict(self._judging)

    @property
    def versioned(self) -> bool:
        """Whether any verdict has carried a judging version: the gate sends them."""
        with self._lock:
            return self._versioned

    def note_judging_version(self, policy_id: str, target_model: str | None, version: str | None) -> bool:
        """A hosted verdict of `policy_id` for `target_model` carried `version` (None: none). Kept for at most
        `MAX_JUDGING_KEYS` pairs, the one noted longest ago dropped first (a version not known only judges again).
        False, and nothing changes, for a verdict without a version from a gate that sends them: one that was never
        judged under its rules (not to be kept either)."""
        with self._lock:
            if version is None and self._versioned:
                return False
            self._versioned = self._versioned or version is not None
            key = (policy_id, target_model)
            self._judging.pop(key, None)
            self._judging[key] = version
            while len(self._judging) > MAX_JUDGING_KEYS:
                self._judging.popitem(last=False)
            return True

    @property
    def fail_open(self) -> bool:
        return self.config.fail_mode == "open"

    @property
    def sync_state(self) -> str:
        return self._state

    def terms(self) -> Terms:
        """The current snapshot (see `Terms`)."""
        with self._lock:
            return self._terms

    def _set(self, state: str, error: HostedError | None = None) -> None:
        self._state, self._error = state, error
        problem = None
        if state == SYNC_PENDING:
            problem = HostedError.SYNC_UNAVAILABLE
        elif state == SYNC_FAILED:
            problem = error
        self._terms = Terms(self._terms.terms, self._terms.rev, problem)

    def _apply(self, terms_version: int, synced: tuple[tuple[str, str], ...]) -> bool | HostedError:
        """Apply the account's term list; returns whether the terms in force changed. The same list again (by content,
        whatever its version) changes nothing but the state. A list the hosted API could not have sent
        (`synced_terms_ok`) is `HostedError.INVALID` and changes nothing."""
        if not synced_terms_ok(synced):
            return HostedError.INVALID
        digest = hashlib.sha256("\0".join(f"{v}\0{c}" for v, c in synced).encode("utf-8", "surrogatepass")).hexdigest()
        with self._lock:
            self._terms_version = terms_version
            if self._digest == digest:
                self._set(SYNC_SYNCED)
                return False
            self._digest = digest
            self._terms = Terms(merge_terms(self._file_terms, synced), self._terms.rev + 1, None)
            self._set(SYNC_SYNCED)
            return True

    def sync_once(self) -> str:
        """Fetch the account's terms once and apply them. Returns "current", "retry" (a transient failure: the last
        copy stands, or judging waits for one) or "problem" (a failure that needs the user)."""
        client = self._sync_client
        if client is None:
            return "current"
        with self._lock:
            had_copy = self._terms_version is not None
            etag = self._etag if had_copy else None
        fetched = client.fetch_terms(etag)
        if isinstance(fetched, TermsFetch) and fetched.not_modified:
            with self._lock:
                if self._terms_version is not None:
                    self._set(SYNC_SYNCED)
            outcome = "current"
        elif isinstance(fetched, TermsFetch):
            changed = self._apply(fetched.terms_version, fetched.terms)
            if isinstance(changed, HostedError):
                # Nothing of it applies: the last copy stays, and the ETag is not kept.
                with self._lock:
                    if self._state != SYNC_SYNCED:
                        self._set(SYNC_FAILED, HostedError.SYNC_UNAVAILABLE)
                log.warning("the account's term list is over the hosted API's limits (%d terms); not applied",
                            len(fetched.terms))
                outcome = "retry"
            else:
                with self._lock:
                    self._etag = fetched.etag
                # Counts only: never a term's value or category.
                log.info("synced the account's custom terms (%d terms, version %d, changed: %s)", len(fetched.terms),
                         fetched.terms_version, changed)
                outcome = "current"
        elif fetched in (HostedError.SYNC_FORBIDDEN, HostedError.UNAUTHORIZED, HostedError.BLOCKED):
            with self._lock:
                self._set(SYNC_FAILED, fetched)
            outcome = "problem"
        elif fetched in (HostedError.PAUSED, HostedError.NO_PLAN):
            # 402 hosted_paused (a trial used up) or plan_required (no plan and no trial): hosted judging is refused for
            # the account, whatever copy there is. Closed refuses with its advice; the sync retries, so a subscription
            # resumes it.
            with self._lock:
                self._set(SYNC_FAILED, fetched)
            outcome = "retry"
        else:
            # A first sync lost to the rate limit (429 to the end of its retries) names it; a copy stands
            # (conformance/aam/hybrid.json `sync_cases`).
            lost = HostedError.RATE_LIMITED if fetched is HostedError.RATE_LIMITED else HostedError.SYNC_UNAVAILABLE
            with self._lock:
                if self._state != SYNC_SYNCED:
                    self._set(SYNC_FAILED, lost)
            log.warning("could not sync the account's custom terms (%s; kept the last copy: %s)", fetched.value,
                        had_copy)
            outcome = "retry"
        if outcome == "current":
            policies = client.fetch_policies()
            if isinstance(policies, HostedError):
                log.debug("could not read the account's policies (%s)", policies.value)
            else:  # for the log only: synced policies never change local judging
                log.debug("read the account's policies (%d, %d published; not applied locally)", len(policies),
                          sum(p.published_version is not None for p in policies))
        return outcome

    def _note(self) -> None:
        """Warn when the sync state changes (a problem appears, changes or clears), never on every sync. Kinds only."""
        problem = self.terms().sync_problem
        if problem == self._warned:
            return
        if problem is not None:
            log.warning("the account's custom terms are not synced (%s); fail_mode %s", problem.value,
                        "open goes on judging on the hosted gate with the terms in force" if self.fail_open
                        else "closed sends nothing until a sync succeeds")
        elif self._warned is not None:
            log.info("the account's custom terms are synced again")
        self._warned = problem

    def first_sync(self) -> None:
        """The first sync, before anything is judged. Raises `ConfigError` for a problem the user must fix under
        `fail_mode: closed`; under open it is a warning and judging goes on on the hosted gate with the terms in
        force."""
        if self._sync_client is None:
            return
        outcome = self.sync_once()
        self._warned = self.terms().sync_problem  # the start message is the warning for this state
        error = self._error
        if outcome == "problem" and error is not None:
            if not self.fail_open:
                raise ConfigError(sync_problem(error))
            log.warning("%s (fail_mode: open, so the hosted gate judges with the local custom terms)",
                        sync_problem(error))
        elif outcome == "retry" and error is not None and error in (HostedError.PAUSED, HostedError.NO_PLAN):
            log.warning("%s (%s)", ADVICE[error.value], error.value)
        elif outcome == "retry" and self.fail_open:
            log.warning("could not sync the account's custom terms; fail_mode: open, so the hosted gate judges with the "
                        "local ones until a sync succeeds")
        elif outcome == "retry":
            log.warning("could not sync the account's custom terms; nothing is judged until a sync succeeds "
                        "(fail_mode: closed)")

    def keep_synced(self) -> None:
        """Re-sync on a daemon thread for the life of the process (or until `close`): every `SYNC_INTERVAL`, or every
        `SYNC_BACKOFF` and then every `SYNC_RETRY` while there is no usable copy."""
        if self._sync_client is None or self._thread is not None:
            return

        def loop() -> None:
            misses = 0
            while True:
                wait, misses = next_sync_wait(self._state == SYNC_SYNCED, self.terms().sync_problem, misses)
                if self._stop.wait(wait):
                    return
                try:
                    self.sync_once()
                    self._note()
                except Exception as exc:  # noqa: BLE001 -- a failed sync never stops the loop; the state says why
                    log.warning("the terms sync failed (%s)", type(exc).__name__)

        self._thread = threading.Thread(target=loop, name="archangel-aam-sync", daemon=True)
        self._thread.start()

    def close(self) -> None:
        """Stop the sync thread, if any."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=1)


def attach(config: AamConfig, *, keep_synced: bool = True) -> Hybrid | None:
    """Hybrid mode for `config`: None without `remote.url`; else the shared `Hybrid`, its terms synced once when
    `remote.sync` (and kept synced on a daemon thread when `keep_synced`). Raises `ConfigError` for a configuration
    problem: no key; a sync the user must fix, under `fail_mode: closed`."""
    remote = config.remote
    if remote.url is None:
        return None
    if remote.api_key is None:
        raise ConfigError(missing_key_problem(config))
    client = HostedClient(remote.url, remote.api_key.reveal(), remote.timeout_ms / 1000)
    hybrid = Hybrid(config, client, sync_client=client if remote.sync else None)
    log.debug("hybrid mode (sync: %s, timeout_ms: %d)", remote.sync, remote.timeout_ms)
    hybrid.first_sync()
    if keep_synced:
        hybrid.keep_synced()
    return hybrid
