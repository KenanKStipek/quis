"""Hybrid mode (docs/aam-plugin.md §1): the hosted gate as a second judge after the local one.

What leaves the machine is only the **locally cleaned** text — the local engine's output, with its placeholders in
place — with the role's built-in policy id and the request's `target_model`. Never an original, never a map, never a
custom term's value, a header, a path or the key (which goes only in `Authorization` to `remote.url`).

The verdict: the stricter wins (`merge`). A hosted reject rejects; the hosted output (its censor and redact spans
applied to the cleaned text) is what is sent, and must keep the local placeholders intact; restore stays local.

The flow is five steps, each a function with plain data in and out, as in Rust (`aam_core::hosted`): `local_judge`
(`Engine.judge`), `remote_judge` (the hosted call), `merge_verdicts`, `apply` (the hosted spans over the placeholders;
`merge` is the two together) and `restore` (`Session.restorer`). The pipeline orchestrates them: the session cache,
`fail_mode` and the session's placeholder numbering. `HostedClient` is the transport: `POST /v1/process` (one text),
`POST /v1/process/stream` (several: NDJSON in, SSE out), and policy sync's `GET /v1/terms` (with an ETag) and
`GET /v1/policies`, on the standard library's `http.client`. A call asks again after a transient refusal — 429, 503, a
stream item's `rate_limited` or `not_ready`, a connection reset before any answer — as `Retry-After` asks or with a
backoff, within its deadline (`with_retries`, decided 2026-11-14); one process has at most `MAX_CONCURRENT_STREAMS`
stream calls in flight (`Slots`; one-text calls are not capped).
"""

from __future__ import annotations

import bisect
import enum
import http.client
import itertools
import json
import logging
import random
import re
import socket
import ssl
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, Protocol, TypeVar
from urllib.parse import urlencode, urlsplit

from .engine import ENGINE_ERROR, Action, Verdict
from .members import beyond_own, members
from .scan import INVISIBLE_RE, PLACEHOLDER_RE
from .words import words, words_among

log = logging.getLogger("archangel_aam")

_INVISIBLES_RE = re.compile(f"{INVISIBLE_RE.pattern}+")

# The characters on each side of a piece boundary in its probe (`boundary_probes`).
HOSTED_PROBE_CHARS = 2_000
# gate-core's censor marker: what a censored span becomes.
CENSOR_MARKER = "[REDACTED]"
# gate-core's placeholder category for a non-sensitive span obfuscated.
FLAGGED = "FLAGGED"
# Hosted signal names are checked before anything uses them (`hosted_signal_ok`): at most this many signals per
# verdict (or one per UTF-8 byte of the text it judged, if that is more: gate-core reports every name in a document of
# them), of at most this many names, each at most this many bytes (`<category>.ward.<slug>` with a 64-byte slug fits),
# each starting with one of gate-core's signal categories.
MAX_HOSTED_SIGNALS = 256
MAX_HOSTED_SIGNAL_NAMES = 256
MAX_HOSTED_SIGNAL_BYTES = 128
SIGNAL_CATEGORIES = ("pattern", "structural", "statistical", "classifier", "sensitive")
_SIGNAL_NAME = re.compile(r"(" + "|".join(SIGNAL_CATEGORIES) + r")(\.[a-z0-9_]+){1,7}")
# The censoring check's work bound (`_censoring`): steps per character of the piece, counted twice (its parts, and the
# output that copies them), plus one. Honest gate-core answers take under one; an answer that needs more is invalid.
ALIGNMENT_WORK = 8
# Policy sync: the hosted API's per-account limit (gate-core MAX_CUSTOM_TERMS), and MAX_CUSTOM_TERM_BYTES for a synced
# term's value and category.
MAX_SYNCED_TERMS = 1000
MAX_TERM_BYTES = 256
_CATEGORY = re.compile(r"[A-Z][A-Z0-9_]*")
# The most characters one hosted item carries. Longer cleaned texts are split (`chunks`) and each piece judged on its
# own: the gate refuses prompts over its limit (100,000 characters by default).
HOSTED_CHUNK_CHARS = 50_000
# Most items in one stream call, and most bytes of prompts: a long request goes in several calls, each with its own
# deadline.
BATCH_ITEMS = 64
# A lone larger item goes alone; about 1.3 s of a 0.78 MB/s uplink (it was 4 MiB until 2026-11-15).
BATCH_BYTES = 1024 * 1024
ALLOWANCE_BYTES_PER_S = 256 * 1024  # an attempt may take 1 s beyond remote.timeout_ms per this many bytes it uploads
# The largest answer read from the gate (a verdict carries the prompt back).
MAX_ANSWER_BYTES = 64 * 1024 * 1024


class HostedError(str, enum.Enum):
    """Why the hosted gate gave no usable verdict, as the signal a refusal names. Carries no text."""

    TIMEOUT = "hosted.timeout"  # no answer within remote.timeout_ms, or the gate's 408/504
    UNREACHABLE = "hosted.unreachable"  # DNS, connect, TLS, a broken connection
    UNAUTHORIZED = "hosted.unauthorized"  # 401 or 403: the key is missing, wrong or revoked
    PAUSED = "hosted.paused"  # 402 hosted_paused: a used-up trial
    RATE_LIMITED = "hosted.rate_limited"  # 429
    UNAVAILABLE = "hosted.unavailable"  # 5xx but 500
    TOO_LARGE = "hosted.too_large"  # 413
    REFUSED = "hosted.refused"  # another 4xx (an unknown policy id, a malformed request)
    INVALID = "hosted.invalid"  # the gate failed on the text (500), or its answer is malformed, inconsistent or missing
    SYNC_FORBIDDEN = "hosted.sync_forbidden"  # policy sync: a key without the `sync` scope (403)
    SYNC_UNAVAILABLE = "hosted.sync_unavailable"  # policy sync: no copy of the account's terms yet
    NO_PLAN = "hosted.no_plan"  # 402 plan_required: no plan and no trial, nothing to judge under
    BLOCKED = "hosted.blocked"  # a 403 the gate did not write: an edge's or a proxy's page

    @property
    def signal(self) -> str:
        return self.value

    @property
    def open_passes(self) -> bool:
        """Whether `fail_mode: open` sends the local verdict after this failure: only one a text can't cause (a gate
        that is out of reach or too slow, a rate limit, a plan, a key, terms that aren't synced). After any other the
        text is refused, as under closed: the gate failed on it or gave no answer that fits it, it is over the gate's
        limit, or something refused the request, perhaps for the text in it (hybrid.json `open_cases`). It names
        those that pass, so a new one is refused until somebody decides."""
        return self in (HostedError.TIMEOUT, HostedError.UNREACHABLE, HostedError.UNAVAILABLE,
                        HostedError.RATE_LIMITED, HostedError.PAUSED, HostedError.NO_PLAN, HostedError.UNAUTHORIZED,
                        HostedError.SYNC_FORBIDDEN, HostedError.SYNC_UNAVAILABLE)


_RETRY = ("The hosted service did not check it. Try again; with fail_mode: open it is sent after the check on this "
          "computer alone.")
# Only once the retries ran out (`with_retries`). From judging or from policy sync (a first sync lost to 429): the signal
# can't tell which, so both families of limits.
_BUSY = ("The hosted service is busy (rate limited) and stayed busy while Archangel Michael tried again. Try again in a "
         "moment. If it keeps happening, its limits are too low for how many sessions you run (checks: "
         "GATE_PROCESS_MAX_STREAMS, GATE_PROCESS_RATE_<PLAN>; policy sync: GATE_SYNC_RATE_PER_MINUTE, "
         "GATE_SYNC_ACCOUNT_RATE_PER_MINUTE).")
_UPDATE = ("The hosted service could not check it, and the same text ends the same way. Change it; if other texts fail "
           "too, update Archangel Michael.")  # the same text fails again, so no "try again"
# The last line of the rejection reply when hosted judging failed, in place of "Edit the prompt and try again." (the
# prompt is not at fault). Word for word as in Rust (conformance/aam/hybrid.json rejection_cases); names settings and
# commands, never values.
ADVICE: dict[str, str] = {
    HostedError.TIMEOUT.value: _RETRY,
    HostedError.UNREACHABLE.value: _RETRY,
    HostedError.UNAVAILABLE.value: _RETRY,
    HostedError.RATE_LIMITED.value: _BUSY,
    HostedError.UNAUTHORIZED.value: "The hosted service refused the API key. Check the key in the variable that "
                                    "remote.api_key_env names (or, with quis, run `quis login`).",
    HostedError.PAUSED.value: "The hosted service is paused for this account: it has no active plan, and its trial "
                              "allowance is used up. Choose or renew a plan in the console, or unset remote.url to "
                              "check on this computer only.",
    HostedError.NO_PLAN.value: "This account has no plan and no active trial, so the hosted service checks nothing for "
                               "it (a new account's trial starts once its email is verified). Choose a plan in the "
                               "console, or unset remote.url to check on this computer only.",
    HostedError.BLOCKED.value: "Something between this computer and the hosted service refused the request (an HTTP 403 "
                               "that is not the service's own answer: a proxy, a firewall, or an IP allowlist). The API "
                               "key was not refused. Check the network and remote.url.",
    HostedError.TOO_LARGE.value: "The text is over the hosted service's limit. Send less at once, or unset remote.url "
                                 "to check on this computer only.",
    HostedError.REFUSED.value: _UPDATE,
    HostedError.INVALID.value: _UPDATE,
    HostedError.SYNC_FORBIDDEN.value: "The API key may not sync the account's custom terms. Create a key with policy "
                                      "sync allowed, or set remote.sync: false.",
    HostedError.SYNC_UNAVAILABLE.value: "The account's custom terms are not synced yet, so nothing is sent. Try again; "
                                        "with fail_mode: open the hosted service checks with the terms in force.",
}


# ---------------------------------------------------------------------------------------------- plain data


@dataclass(frozen=True)
class HostedItem:
    """One text for the hosted gate: locally cleaned. `repr` never shows it."""

    prompt: str = field(repr=False)
    policy_id: str
    target_model: str | None = None

    def body(self) -> dict[str, str]:
        """The request body: the text, the policy and the target model — nothing else."""
        out = {"prompt": self.prompt, "policy_id": self.policy_id}
        if self.target_model is not None:
            out["target_model"] = self.target_model
        return out


@dataclass(frozen=True)
class HostedSignal:
    """A signal of a hosted verdict: its name and span (UTF-8 byte offsets into the text sent)."""

    name: str
    span: tuple[int, int] | None = None


@dataclass(frozen=True)
class HostedVerdict:
    """The hosted gate's verdict on one item, as `/v1/process` returns it. `output_prompt` and `map` hold text derived
    from the cleaned text only; kept out of `repr`."""

    action: Action
    signals: tuple[HostedSignal, ...] = ()
    output_prompt: str | None = field(default=None, repr=False)
    map: Mapping[str, str] = field(default_factory=dict, repr=False)
    policy_id: str = ""
    policy_version: str = ""
    terms_version: int = 0
    rule_pack: tuple[str, str] | None = None  # (id, version) of the model-specific rule pack that ran
    # Everything that can change the gate's verdict for the account, the policy and the target model, as one opaque
    # value (`ProcessResult.judging_version`, read by `judging_version_of`); None from a gate without it.
    judging_version: str | None = None


_JUDGING_VERSION = re.compile(r"[A-Za-z0-9._:-]{1,128}", re.ASCII)


def judging_version_of(value: Any) -> str | None:
    """A result's `judging_version` as the clients read it: the value when it is a string of the contract's form
    (`JudgingVersionValue`), else None (absent, null, another type, or not of the form). Never makes the result
    invalid: a value the client can't use is a version it doesn't know, as from a gate without the field. As
    aam-core's and TypeScript's (hybrid.json `judging_version_cases`)."""
    return value if isinstance(value, str) and _JUDGING_VERSION.fullmatch(value) else None


class _Mixed:
    """A text's hosted verdicts carry different judging versions (`shared_judging_version`): the gate's rules changed
    between them, so the merged judgment is not kept."""

    def __repr__(self) -> str:
        return "MIXED"


MIXED = _Mixed()


def shared_judging_version(verdicts: Iterable[HostedVerdict]) -> str | None | _Mixed:
    """The judging version `verdicts` share (None: none carries one), or `MIXED` when they differ."""
    versions = {v.judging_version for v in verdicts}
    if len(versions) > 1:
        return MIXED
    return next(iter(versions), None)


@dataclass(frozen=True)
class Judgment:
    """A judgment as plain data (Rust's `aam_core::engine::Judgment`): the action, the signal names, the text to send
    (empty on a reject) and the request's placeholder map. Radioactive (the map holds originals): kept out of
    `repr`."""

    action: Action
    signals: tuple[str, ...]
    output: str = field(repr=False)
    map: Mapping[str, str] = field(default_factory=dict, repr=False)
    # Placeholder -> its members' categories beyond its own (§4.5), where it has any: names only, kept beside the map
    # (a judgment compares by what it sends).
    members: Mapping[str, tuple[str, ...]] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def of(cls, verdict: Verdict, text: str = "", terms: Sequence[tuple[str, str]] = ()) -> Judgment:
        """The local engine's verdict on `text` (judged with `terms`) as a judgment, with each entry's members: the
        engine's own report, or for an engine that reports none, derived from the verdict."""
        mapping = dict(verdict.obfuscation_map or {})
        found = (beyond_own(verdict.members) if verdict.members is not None
                 else members(text, verdict.signals, mapping, terms))
        return cls(verdict.action, verdict.signal_names, verdict.output_prompt or "", mapping, found)


@dataclass(frozen=True)
class RemoteWork:
    """One locally cleaned text for `remote_judge`: what leaves the machine and the role's built-in policy id."""

    text: str = field(repr=False)
    policy_id: str


@dataclass(frozen=True)
class MergedVerdict:
    """What `merge_verdicts` decides: the action and the signal names (local, then each new hosted one)."""

    action: Action
    signals: tuple[str, ...]


@dataclass(frozen=True)
class Applied:
    """What `apply` gives: the text to send and the request's map (radioactive; kept out of `repr`)."""

    output: str = field(repr=False)
    map: Mapping[str, str] = field(repr=False)
    members: Mapping[str, tuple[str, ...]] = field(default_factory=dict, repr=False)


class HostedGate(Protocol):
    """The hosted gate as hybrid mode sees it: one result per item, in order. A result list of another length (or an
    exception) is an invalid answer for every item. A gate may also have `judge_counted(items)`: the results and how
    many times it asked again after a transient refusal (`with_retries`), for the summaries."""

    def judge(self, items: Sequence[HostedItem]) -> Sequence[HostedVerdict | HostedError]: ...


# ---------------------------------------------------------------------------------------------- retries
#
# Decided 2026-11-14: one owner runs many sessions against one gate, and when they all judge at once the account's
# limits refuse some of them (429 `rate_limited`). A moment's wait gets through, so a hosted call — each call of a
# judging request, each policy-sync read — asks again after a transient refusal before the fail-mode rule applies. As
# Rust (`aam_core::hosted::with_retries`); hybrid.json's `hosted_retry`, `retry_after_cases` and `retry_cases` are the
# executable form.

RETRY_AFTER_CAP_MS = 2_000  # the longest one wait, whatever Retry-After asks
RETRY_BACKOFF_MS = 200  # the first wait without Retry-After; it doubles each retry, up to the cap
RETRY_TOTAL_MS = 8_000  # no wait ends later than this after the call began, whatever its deadline
# What a retry needs left before its deadline once its wait is over; and what any attempt needs left to be sent at all
# (`attempt_room_ms`), so a stream also stops queuing for a slot this long before its deadline.
RETRY_ROOM_MS = 250
RETRY_AFTER_FLOOR_MS = 100  # the shortest wait Retry-After gets: a 0 never sends the retries at once
MAX_RETRIES = 6
# /v1/process/stream calls one process has in flight at once (the gate limits an account's concurrent streams); the
# others queue within their deadlines. One-text /v1/process calls and sync reads are not capped: the gate limits their
# rate, and a 429 is retried.
MAX_CONCURRENT_STREAMS = 4

T = TypeVar("T")


def transient_status(code: int) -> bool:
    """Whether a status is worth asking again: 429 (any rate limit) and 503 (the gate loading, or busy). Never another
    4xx: 401, 402 hosted_paused, 403, 413 and 422 need the user."""
    return code in (429, 503)


def transient_code(code: Any) -> bool:
    """Whether a stream item's error code is worth asking again: `rate_limited`, `not_ready`."""
    return code in ("rate_limited", "not_ready")


def retry_after_ms(value: str | None) -> int | None:
    """Retry-After as delay-seconds (1 to 6 ASCII digits, surrounding spaces and tabs ignored), in ms within
    RETRY_AFTER_FLOOR_MS and RETRY_AFTER_CAP_MS; None, so the backoff applies, for anything else: absent, empty, more
    than 6 digits, an HTTP-date, a fraction, a sign."""
    if value is None:
        return None
    v = value.strip(" \t")
    if not v or len(v) > 6 or not all("0" <= c <= "9" for c in v):
        return None
    return max(RETRY_AFTER_FLOOR_MS, min(int(v) * 1000, RETRY_AFTER_CAP_MS))


def attempt_room_ms(deadline_ms: float) -> float:
    """What an attempt needs left before the deadline to be sent: RETRY_ROOM_MS, or the whole budget when that is
    less (a call that starts with less still asks once)."""
    return min(RETRY_ROOM_MS, deadline_ms)


def retry_wait(retry: int, retry_after: int | None, jitter: int, elapsed_ms: float, deadline_ms: float) -> int | None:
    """The wait before retry number `retry` (0 for the first), or None when there is none: after MAX_RETRIES, or when
    the wait and RETRY_ROOM_MS after it would pass the call's deadline or RETRY_TOTAL_MS (both from the call's start).
    The wait is what Retry-After asks, else the backoff (200 ms doubling), plus a jitter of up to a quarter of it
    (`jitter` thousandths of that quarter, 0 to 999), never over RETRY_AFTER_CAP_MS."""
    if retry >= MAX_RETRIES:
        return None
    base = min(retry_after if retry_after is not None else min(RETRY_BACKOFF_MS << min(retry, 16), RETRY_AFTER_CAP_MS),
               RETRY_AFTER_CAP_MS)
    wait = min(RETRY_AFTER_CAP_MS, base + base * min(max(int(jitter), 0), 999) // 4000)
    if elapsed_ms + wait + RETRY_ROOM_MS > min(deadline_ms, RETRY_TOTAL_MS):
        return None
    return wait


@dataclass(frozen=True)
class Failed:
    """Why one item of an attempt has no answer, and whether to ask again."""

    error: HostedError
    transient: bool = False


@dataclass
class Attempt(Generic[T]):
    """One attempt of a hosted call: an answer (or `Failed`) for each item sent, in order, and a refusal's
    Retry-After (ms)."""

    answers: list[T | Failed]
    retry_after: int | None = None


class RetryClock(Protocol):
    """Time for `with_retries`: the real clock in the transport, a virtual one in the vectors."""

    def elapsed_ms(self) -> float: ...  # since the call began
    def sleep_ms(self, ms: int) -> None: ...
    def jitter(self, retry: int) -> int: ...  # 0 to 999, random in a real call


def size_allowance_ms(uploaded: int) -> int:
    """The time an attempt may take beyond remote.timeout_ms for what it uploads: 1 s per ALLOWANCE_BYTES_PER_S."""
    return uploaded * 1000 // ALLOWANCE_BYTES_PER_S


@dataclass(frozen=True)
class BatchSpec:
    """One call of a request: how many items it carries and the bytes it uploads."""

    items: int
    bytes: int = 0


def with_retries(items: int, deadline_ms: float, clock: RetryClock,
                 attempt: Callable[[list[int]], Attempt[T]]) -> tuple[list[T | HostedError], int]:
    """One hosted call of `items` items, with its retries: `retry_request` of one batch, `deadline_ms` its budget."""
    results, retries = retry_request([BatchSpec(items)], deadline_ms, None, clock,
                                     lambda _, pending, _deadline: attempt(pending))
    return results[0], retries


def retry_request(batches: Sequence[BatchSpec], timeout_ms: float, outer_ms: float | None, clock: RetryClock,
                  attempt: Callable[[int, list[int], float], Attempt[T]]) -> tuple[list[list[T | HostedError]], int]:
    """One hosted request of several calls, its batches, sent in order. Each batch has its own deadline (since
    2026-11-15): `timeout_ms` from its first attempt plus `size_allowance_ms` of what it uploads, never past `outer_ms`
    (from the request's start; None: none). RETRY_ROOM_MS and the RETRY_TOTAL_MS window are the batch's, from its first
    attempt; MAX_RETRIES is the request's, shared by its batches.

    Each attempt is sent its batch, the indexes of the batch's items still pending — every item at first, then those
    whose answer was transient — and the batch's deadline (ms from the request's start), and answers each in that
    order; the transport cuts an attempt at the deadline (TIMEOUT). No attempt is sent with less than the room left
    (RETRY_ROOM_MS, or the call's own budget or `outer_ms` when less), nor with nothing left: its items are a timeout.
    An item cut by the deadline after a transient answer keeps that answer (a busy gate reads as busy). When a batch
    ends with its retries or its time run out (a transient answer, or a timeout, stands), no later batch is sent: their
    items take that answer, so closed refuses at once and open sends their local verdicts."""
    out: list[list[T | HostedError]] = []
    retry = 0
    stopped: HostedError | None = None
    for b, spec in enumerate(batches):
        items = spec.items
        if stopped is not None:
            out.append([stopped] * items)
            continue
        start = clock.elapsed_ms()
        own = timeout_ms + size_allowance_ms(spec.bytes)
        deadline = start + own if outer_ms is None else min(start + own, outer_ms)
        budget = deadline - start
        room = min(RETRY_ROOM_MS, own, outer_ms if outer_ms is not None else own)
        results: list[T | HostedError] = [HostedError.INVALID] * items
        last_transient: list[HostedError | None] = [None] * items
        pending = list(range(items))
        while pending:
            left = deadline - clock.elapsed_ms()
            if left <= 0 or left < room:
                for i in pending:  # too late to be answered: never sent
                    results[i] = last_transient[i] or HostedError.TIMEOUT
                stopped = last_transient[pending[0]] or HostedError.TIMEOUT
                break
            answered = attempt(b, pending, deadline)
            again = []
            timed_out: HostedError | None = None
            for k, i in enumerate(pending):
                # An attempt that answers fewer items than it was sent leaves them unjudged: never an allow.
                answer = answered.answers[k] if k < len(answered.answers) else Failed(HostedError.INVALID)
                if isinstance(answer, Failed):
                    error = answer.error
                    if error is HostedError.TIMEOUT:
                        error = last_transient[i] or error
                        timed_out = timed_out or error
                    results[i] = error
                    if answer.transient:
                        again.append(i)
                        last_transient[i] = error
                else:
                    results[i] = answer
            if not again:
                stopped = timed_out
                break
            wait = retry_wait(retry, answered.retry_after, clock.jitter(retry), clock.elapsed_ms() - start, budget)
            if wait is None:
                stopped = last_transient[again[0]]
                break
            clock.sleep_ms(wait)
            retry += 1
            pending = again
        out.append(results)
    return out, retry

class Slots:
    """`/v1/process/stream` calls in flight at once. `Slots.process()` is the process's, shared by every client, so
    one process never holds many of the account's concurrent streams (the gate's limit). A slot is held for one stream
    attempt, never during a retry's wait; one-text `/v1/process` calls and sync reads take none."""

    _process: Slots | None = None
    _process_lock = threading.Lock()

    def __init__(self, max_calls: int) -> None:
        self.max = max(1, int(max_calls))
        self._semaphore = threading.BoundedSemaphore(self.max)

    @classmethod
    def process(cls) -> Slots:
        with cls._process_lock:
            if cls._process is None:
                cls._process = Slots(MAX_CONCURRENT_STREAMS)
            return cls._process

    def acquire(self, deadline: float) -> bool:
        """A slot by `deadline` (`time.monotonic()`), or False — also when one frees just as it passes."""
        if not self._semaphore.acquire(timeout=max(0.0, deadline - time.monotonic())):
            return False
        if time.monotonic() >= deadline:
            self._semaphore.release()
            return False
        return True

    def release(self) -> None:
        self._semaphore.release()


class _Clock:
    """Real time for `with_retries`, from the call's start; the jitter random."""

    def __init__(self) -> None:
        self.started = time.monotonic()

    def elapsed_ms(self) -> float:
        return (time.monotonic() - self.started) * 1000

    def sleep_ms(self, ms: int) -> None:
        time.sleep(ms / 1000)

    def jitter(self, retry: int) -> int:
        return random.randrange(1000)


# ---------------------------------------------------------------------------------------------- the pure steps

# Unicode White_Space, as Rust's `char::is_whitespace` and `str::trim` read it (Python's `str.isspace` also counts
# U+001C..U+001F).
_WHITE_SPACE = frozenset(
    "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029"
    "\u202f\u205f\u3000"
)
_TRIM = "".join(sorted(_WHITE_SPACE))
_MODEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._:@/-")


def target_model(provider: str, model: Any) -> str | None:
    """`target_model` for the hosted gate (`anthropic/claude-opus-5-5`): the request's `model`, trimmed and
    ASCII-lower-cased, prefixed with the endpoint's provider (`anthropic`, `openai`) unless it already names one
    (`vendor/model`). None — no target model, so the gate uses its general pack — for anything that does not read as a
    model id: not a string, empty, longer than 128 bytes, or with a character outside `[a-z0-9._:@/-]`; and for a bare
    model when no provider is known (`provider` empty): a provider is never guessed from a model's name. The model
    field is the client's, so nothing else of it is ever sent."""
    if not isinstance(model, str):
        return None
    m = model.strip(_TRIM)
    m = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in m)

    def ok(s: str) -> bool:
        return 0 < len(s) <= 128 and all(c in _MODEL_CHARS for c in s)

    if not ok(m) or m.startswith("/") or m.endswith("/"):
        return None
    if "/" not in m and not provider:
        return None  # a bare model, no provider known: never guessed
    qualified = m if "/" in m else f"{provider}/{m}"
    return qualified if ok(qualified) else None


def _placeholder_char(c: str) -> bool:
    return "A" <= c <= "Z" or "0" <= c <= "9" or c == "_"


def chunks(text: str, max_chars: int = HOSTED_CHUNK_CHARS) -> list[str]:
    """Split cleaned text into pieces of at most `max_chars` characters, each ending after the last newline in its
    window, else after the last whitespace, else at the last boundary (the window's end included) next to a character
    that cannot be inside a placeholder — so a local placeholder is never cut in two; a window of nothing but
    `[A-Z0-9_]` is cut at its end. Concatenated, the pieces are the text."""
    max_chars = max(max_chars, 1)
    out: list[str] = []
    rest = text
    while len(rest) > max_chars:
        window = rest[:max_chars]
        cut = window.rfind("\n") + 1
        if cut == 0:
            cut = next((i + 1 for i in range(len(window) - 1, -1, -1) if window[i] in _WHITE_SPACE), 0)
        if cut == 0:
            cut = next((i for i in range(max_chars, 0, -1)
                        if not (_placeholder_char(rest[i - 1]) and _placeholder_char(rest[i]))), 0)
        if cut == 0:
            cut = len(window)
        out.append(rest[:cut])
        rest = rest[cut:]
    if rest or not out:
        out.append(rest)
    return out


@dataclass(frozen=True)
class Probe:
    """The text around one piece boundary (`boundary_probes`), and the boundary: a UTF-8 byte offset into it."""

    text: str = field(repr=False)
    cut: int


def boundary_probes(text: str, max_chars: int = HOSTED_CHUNK_CHARS, overlap: int = HOSTED_PROBE_CHARS) -> list[Probe]:
    """For each boundary between two pieces of `text` (`chunks` with `max_chars`), the text around it: up to `overlap`
    characters on each side. Each probe goes to the hosted gate with the pieces, so a phrase a cut splits is still
    judged whole; it counts only for a flagged span across its cut (`merge`)."""
    out, at = [], 0
    for piece in chunks(text, max_chars)[:-1]:
        at += len(piece)
        before = text[max(0, at - overlap) : at]
        out.append(Probe(before + text[at : at + overlap], len(before.encode("utf-8", "surrogatepass"))))
    return out


@dataclass(frozen=True)
class RemoteVerdicts:
    """The hosted verdicts on one text: on each piece, and on each boundary probe, each with the text it judged. Where
    the gate gave no verdict on a part, that part is missing and `failed` says why (`deciding_failure`): `merge_parts`
    makes one judgment of it."""

    pieces: list[tuple[str, HostedVerdict]] = field(repr=False)
    probes: list[tuple[Probe, HostedVerdict]] = field(repr=False)
    failed: HostedError | None = None
    # The pieces without a verdict, each with its place among all of them.
    missing: list[tuple[int, str]] = field(default_factory=list, repr=False)


@dataclass(frozen=True)
class PartlyJudged:
    """A text without a verdict on all of it (`merge_parts`). `open`: what `fail_mode: open` sends it by, the local
    judgment with what the gate asked for in the parts it did answer; None where open refuses it too. Never kept: the
    text is asked about again."""

    error: HostedError
    open: Judgment | None = field(default=None, repr=False)


def deciding_failure(failures: Sequence[HostedError]) -> HostedError | None:
    """Which of a text's failures stands for it: the first that `fail_mode: open` refuses (`HostedError.open_passes`),
    else the first. So a rate limit on one part never hides that the gate failed on another."""
    return next((e for e in failures if not e.open_passes), failures[0] if failures else None)


def remote_judge(gate: HostedGate, work: Sequence[RemoteWork], target_model: str | None) -> list[RemoteVerdicts]:
    """`remote_judge_counted` without the count."""
    return remote_judge_counted(gate, work, target_model)[0]


def remote_judge_counted(gate: HostedGate, work: Sequence[RemoteWork],
                         target_model: str | None) -> tuple[list[RemoteVerdicts], int]:
    """Step `remote_judge`: the hosted gate's verdicts on locally cleaned texts. Each text goes in pieces of at most
    `HOSTED_CHUNK_CHARS` characters (`chunks`), followed by a probe around each cut (`boundary_probes`); every piece and
    probe of every text in one call, with its policy id and `target_model` — nothing else. For each text: its verdicts,
    and the failure that stands for the parts without one. A gate that raises, or answers with another number of results, is
    `HostedError.INVALID` for every text."""
    texts = [(chunks(w.text), boundary_probes(w.text)) for w in work]
    items = [HostedItem(part, w.policy_id, target_model)
             for w, (pieces, probes) in zip(work, texts) for part in [*pieces, *(p.text for p in probes)]]
    retries = 0
    try:
        counted = getattr(gate, "judge_counted", None)
        if counted is not None:
            got, n = counted(items)
            answers = list(got)
            retries = n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0
        else:
            answers = list(gate.judge(items))
    except Exception:  # noqa: BLE001 -- a broken transport is an invalid answer, never an allow
        answers = None
    if answers is None or len(answers) != len(items):
        return [RemoteVerdicts([], [], HostedError.INVALID) for _ in work], retries
    out: list[RemoteVerdicts] = []
    at = 0
    for pieces, probes in texts:
        first, second = answers[at : at + len(pieces)], answers[at + len(pieces) : at + len(pieces) + len(probes)]
        at += len(pieces) + len(probes)
        failures = [v if isinstance(v, HostedError) else HostedError.INVALID
                    for v in [*first, *second] if not isinstance(v, HostedVerdict)]
        out.append(RemoteVerdicts([(p, v) for p, v in zip(pieces, first) if isinstance(v, HostedVerdict)],
                                  [(p, v) for p, v in zip(probes, second) if isinstance(v, HostedVerdict)],
                                  deciding_failure(failures),
                                  [(i, p) for i, (p, v) in enumerate(zip(pieces, first))
                                   if not isinstance(v, HostedVerdict)]))
    return out, retries


_SEVERITY = {Action.ALLOW: 0, Action.CENSOR: 1, Action.OBFUSCATE: 2, Action.REDACT: 3, Action.REJECT: 4}


def most_severe(a: Action, b: Action) -> Action:
    """The severity ordering: reject > redact ≥ obfuscate > censor > allow."""
    return a if _SEVERITY[a] >= _SEVERITY[b] else b


def merge_verdicts(local: Judgment, hosted: Sequence[HostedVerdict]) -> MergedVerdict:
    """Step `merge_verdicts`: the stricter verdict wins. A hosted reject of any piece rejects (reject is the most
    severe action); otherwise the action is the most severe of the local one and every hosted one. Signals accumulate,
    each name once."""
    signals = list(local.signals)
    for verdict in hosted:
        for s in verdict.signals:
            if s.name not in signals:
                signals.append(s.name)
    action = local.action
    for verdict in hosted:
        action = most_severe(action, verdict.action)
    return MergedVerdict(action, tuple(signals))


def hosted_signal_ok(name: Any) -> bool:
    """Whether a hosted signal name may be used: one of `SIGNAL_CATEGORIES` then one to seven `.[a-z0-9_]+` parts, at
    most `MAX_HOSTED_SIGNAL_BYTES` bytes (so never one of ours, `hosted.*`). A hosted answer can so put no free text in a
    rejection reply, a log or a counter."""
    return isinstance(name, str) and len(name) <= MAX_HOSTED_SIGNAL_BYTES and _SIGNAL_NAME.fullmatch(name) is not None


def _char_offsets(text: str) -> Callable[[Any], int | None]:
    """The character offset of a UTF-8 byte offset into `text`, or None (out of range, or inside a character): a
    lookup built once per text, so each span costs a bisection, not a walk of the text."""
    if text.isascii():
        return lambda b: b if isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= len(text) else None
    starts = [0]
    for c in text:
        starts.append(starts[-1] + len(c.encode("utf-8", "surrogatepass")))

    def offset(b: Any) -> int | None:
        if not isinstance(b, int) or isinstance(b, bool) or b < 0:
            return None
        i = bisect.bisect_left(starts, b)
        return i if i < len(starts) and starts[i] == b else None

    return offset


def _checked_spans(text: str, verdict: HostedVerdict) -> list[tuple[int, int]] | None:
    """A hosted verdict's checks before any of it is used: at most `MAX_HOSTED_SIGNALS` signals (or one per byte of
    `text`) of at most `MAX_HOSTED_SIGNAL_NAMES` names, each name `hosted_signal_ok`, each span (UTF-8 bytes) inside
    `text` on character boundaries. Returns the spans as character offsets, or None."""
    names = {s.name for s in verdict.signals}
    limit = max(MAX_HOSTED_SIGNALS, len(text.encode("utf-8", "surrogatepass")))
    if (len(verdict.signals) > limit or len(names) > MAX_HOSTED_SIGNAL_NAMES
            or not all(hosted_signal_ok(n) for n in names)):
        return None
    spans = []
    char_offset = _char_offsets(text)
    for s in verdict.signals:
        if s.span is None:
            continue
        a, b = char_offset(s.span[0]), char_offset(s.span[1])
        if a is None or b is None or a > b:
            return None
        spans.append((a, b))
    return spans


def _merged(spans: Sequence[tuple[int, int]]) -> list[list[int]]:
    """The union of the non-empty spans: sorted, disjoint, touching ones joined."""
    out: list[list[int]] = []
    for a, b in sorted((a, b) for a, b in spans if a < b):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def _replace_tokens(text: str, mapping: Mapping[str, str]) -> str:
    """`text` with every placeholder of `mapping` replaced by its value: the scan's result for placeholder keys
    (`words_among`)."""
    if not mapping:
        return text
    out: list[str] = []
    at = 0
    for start, word in words_among(text, mapping):
        out += text[at:start], mapping[word]
        at = start + len(word)
    out.append(text[at:])
    return "".join(out)


def _expanded_length(text: str, folded: Mapping[str, str], new: Mapping[str, str]) -> int:
    """The length of `text` with each placeholder of `folded`, then of `new`, replaced (what `_replace_tokens` twice
    gives), counted in one pass without building it."""
    expands = {key: len(original) for key, original in new.items()}  # each key -> the characters it expands to
    expands.update({key: len(new.get(local_key, local_key)) for key, local_key in folded.items()})
    if not expands:
        return len(text)
    return len(text) + sum(expands[word] - len(word) for _, word in words_among(text, expands))


def _common(text: str, at: int, other: str) -> int:
    """How many leading characters of `other` stand at `text[at:]`."""
    if text.startswith(other, at):
        return len(other)
    n, end = 0, min(len(other), len(text) - at)
    while n < end and text[at + n] == other[n]:
        n += 1
    return n


def _run_texts(texts: Sequence[str], whole: Sequence[bool], first: int, last: int) -> tuple[dict, dict]:
    """The texts of parts `first..last` (a run), looked up character by character: each node's children by
    `(node, character)`, and at the node where texts end, the parts with that text in order — others, then local
    placeholders."""
    children: dict[tuple[int, str], int] = {}
    ends: dict[int, tuple[list[int], list[int]]] = {}
    for k in range(first, last):
        node = 0
        for c in texts[k]:
            node = children.setdefault((node, c), len(children) + 1)
        ends.setdefault(node, ([], []))[whole[k]].append(k)
    return children, ends


def _with_invisibles(piece: str, spans: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """`spans`, and the invisible characters right beside each (non-empty) one: gate-core takes them along with what it cuts,
    also one that a cleaned text keeps (an emoji's selector), and names the span without them. One look at each run of
    them: what stands in it before its last span's start, and behind its first span's end."""
    if piece.isascii():
        return list(spans)
    starts, ends = sorted(a for a, b in spans if a < b), sorted(b for a, b in spans if a < b)
    out = list(spans)
    for run in _INVISIBLES_RE.finditer(piece):
        x, y = run.span()
        k = bisect.bisect_right(starts, y)
        if k and starts[k - 1] > x:
            out.append((x, starts[k - 1]))
        k = bisect.bisect_left(ends, x)
        if k < len(ends) and ends[k] < y:
            out.append((ends[k], y))
    return out


def _censoring(piece: str, output: str, new_map: Mapping[str, str], spans: Sequence[tuple[int, int]],
               locals_: Sequence[tuple[int, int]], local_keys: set[str]) -> bool:
    """Whether `output` is `piece` censored within `spans`: with each new hosted placeholder (`new_map`) replaced by
    its original, the output must align with the piece cut at every span's ends and at the ends of each local
    placeholder of the piece (`locals_`, sorted), each part copied or — inside a span or an invisible right beside one
    (`_with_invisibles`) — dropped or replaced by
    `CENSOR_MARKER`. So nothing is inserted or rewritten, a new placeholder stands where its original is, and the
    output is no longer than the piece plus its markers.

    A local placeholder of the output (a token that is one of `local_keys`) is a whole copy of the same one of the
    piece, in place: a part that is a local placeholder is copied only as a whole token of the output, and no other
    part overlaps one (nor can a marker: its only word run, `REDACTED`, is no placeholder). So a deletion can't join
    one to the next word (`EMAIL_1 2` -> `EMAIL_12`), form one (`MY_ SECRET_1` -> `MY_SECRET_1`) or move one, through a
    fold or not.

    A part lies between two consecutive cuts, so no span end is inside it: it is covered by a span exactly when it is
    inside the union of the spans, merged once and walked with the cuts.

    The search is reference.py's `censoring`, step for step. The gaps between parts are numbered 0..m, and a run is
    the gaps joined by covered parts: any of them may be dropped, so an output position reached at one gap of a run is
    reached at every later gap of it, and is opened once per run, at the first gap that reaches it. An opened position
    goes on to the marker, to a copy of any later part of its run that stands there (the run's texts, looked up
    character by character), and to a copy of the uncovered part after the run. A position whose rest of the output
    can't fit the parts after its gap is not opened. The work — 1 per opened position, plus the characters it reads
    of the run's texts and of the part after the run — is bounded by `ALIGNMENT_WORK` × (2 × the piece's characters +
    1), whatever the output's length; past it the answer is invalid."""
    expanded = _replace_tokens(output, new_map)
    tokens = _local_runs(expanded, local_keys)
    token_set = set(tokens)
    token_ends = [end for _, end in tokens]

    def fits(a: int, b: int, whole_part: bool) -> bool:
        """A part copied at a..b: a local placeholder part as exactly that token, any other part over none."""
        if whole_part:
            return (a, b) in token_set
        k = bisect.bisect_right(token_ends, a)
        return k == len(tokens) or tokens[k][0] >= b

    spans = _with_invisibles(piece, spans)
    union = _merged(spans)
    interval = local = 0
    cuts = sorted({0, len(piece)} | {x for span in spans for x in span} | {x for r in locals_ for x in r})
    texts: list[str] = []
    covered: list[bool] = []
    whole: list[bool] = []
    for lo, hi in itertools.pairwise(cuts):
        texts.append(piece[lo:hi])
        while interval < len(union) and union[interval][1] <= lo:
            interval += 1
        covered.append(interval < len(union) and union[interval][0] <= lo and hi <= union[interval][1])
        while local < len(locals_) and locals_[local][1] <= lo:
            local += 1
        whole.append(local < len(locals_) and locals_[local] == (lo, hi))
    m = len(texts)
    last = list(range(m + 1))  # the last gap of each gap's run
    for g in range(m - 1, -1, -1):
        if covered[g]:
            last[g] = last[g + 1]
    first = list(range(m + 1))  # and its first
    for g in range(1, m + 1):
        if covered[g - 1]:
            first[g] = first[g - 1]
    longest, shortest = [0] * (m + 1), [0] * (m + 1)  # the images of the parts after each gap
    for g in range(m - 1, -1, -1):
        size = len(texts[g])
        longest[g] = longest[g + 1] + (max(size, len(CENSOR_MARKER)) if covered[g] else size)
        shortest[g] = shortest[g + 1] + (0 if covered[g] else size)
    n = len(expanded)
    budget = ALIGNMENT_WORK * (2 * len(piece) + 1)
    work = 0
    arrivals: list[set[int] | None] = [None] * (m + 1)
    arrivals[0] = {0}

    def arrive(gap: int, at: int) -> None:
        here = arrivals[gap]
        if here is None:
            arrivals[gap] = {at}
        else:
            here.add(at)

    opened: dict[int, set[int]] = {}  # the run's last gap -> the output positions opened in it
    runs: dict[int, tuple[dict, dict]] = {}
    for g in range(m + 1):
        here = arrivals[g]
        if not here:
            continue
        b = last[g]
        seen = opened.setdefault(b, set())
        for x in here:
            rest = n - x
            if x in seen or rest > longest[g] or rest < shortest[g]:
                continue
            seen.add(x)
            work += 1
            if g < b:
                if expanded.startswith(CENSOR_MARKER, x):
                    arrive(g + 1, x + len(CENSOR_MARKER))
                if b - first[g] == 1:  # a run of one part: its text
                    d = _common(expanded, x, texts[g])
                    if d == len(texts[g]) and fits(x, x + d, whole[g]):
                        arrive(g + 1, x + d)
                else:
                    if b not in runs:
                        runs[b] = _run_texts(texts, whole, first[g], b)
                    children, ends = runs[b]
                    node, d = 0, 0
                    while x + d < n:
                        nxt = children.get((node, expanded[x + d]))
                        if nxt is None:
                            break
                        node, d = nxt, d + 1
                        found = ends.get(node)
                        if found is not None:
                            for whole_part, ks in ((False, found[0]), (True, found[1])):
                                if ks and fits(x, x + d, whole_part):
                                    k = bisect.bisect_left(ks, g)
                                    if k < len(ks):
                                        arrive(ks[k] + 1, x + d)
                work += d
            if b < m:
                d = _common(expanded, x, texts[b])
                work += d
                if d == len(texts[b]) and fits(x, x + d, whole[b]):
                    arrive(b + 1, x + d)
            if work > budget:
                return False
    return n in opened.get(m, ())


def _local_runs(text: str, local_keys: set[str]) -> list[tuple[int, int]]:
    """Where the local placeholders (`local_keys`) are tokens of `text`: their character ranges, in order."""
    if not local_keys:
        return []
    return [(start, start + len(word)) for start, word in words_among(text, local_keys)]


def _placeholder_parts(key: Any) -> tuple[str, int] | None:
    """(category, number) of a placeholder name as aam-core reads one (`CATEGORY_N`, N at most 2^64 - 1), or None."""
    m = PLACEHOLDER_RE.fullmatch(key) if isinstance(key, str) else None
    if m is None or int(m.group(2)) >= 2**64:
        return None
    return m.group(1), int(m.group(2))


def _span_end_inside(tokens: Sequence[tuple[int, int]], spans: Sequence[tuple[int, int]]) -> bool:
    """Whether a span starts or ends strictly inside one of `tokens` (sorted, disjoint ranges)."""
    ends = [end for _, end in tokens]

    def inside(x: int) -> bool:
        k = bisect.bisect_right(ends, x)
        return k < len(tokens) and tokens[k][0] < x < tokens[k][1]

    return any(inside(a) or inside(b) for a, b in spans)


def apply(local: Judgment, judged: Sequence[tuple[str, HostedVerdict]]) -> Applied | HostedError:
    """Step `apply`: the hosted spans over the cleaned text, checked so that nothing the gate says can undo local work.
    The pieces, in order, must be `local.output`; each needs an output, which under an allow is its piece with an empty
    map. A hosted placeholder must be placeholder-shaped, stand in its output, not be a token of its piece (gate-core
    skips numbers in use) and stand for a non-empty piece of the text it was sent. One that stands for exactly a local
    placeholder (gate-core judging it again) is folded back: the local key returns to the output and the entry is
    dropped, so the category stays local; no new key may be a local key another folds back to. One whose original
    holds a local placeholder and more is invalid: it would carry the user's value under another category, past
    `restore.categories` and taint. Each output must be its piece censored within the verdict's spans (`_censoring`), each local placeholder in it a whole, in-place copy of the same
    one of its piece, and no span may start or end strictly inside a local placeholder of its piece (a cut `SECRET_12`
    could become `SECRET_1`). An output whose placeholders would expand past a `CENSOR_MARKER` for each character of
    its piece, longer than any censoring of it, is refused before anything is expanded. The new placeholders are then
    renumbered: each past the local keys, the earlier pieces' keys and every token of the text sent, in order of first
    appearance, at most 2^64 - 1, and the same original keeps one key (gate-core numbers each piece on its own). A local placeholder
    may appear in the result no more often than in the text sent. Anything else is `HostedError.INVALID`. Not for a
    rejected verdict (nothing is sent).

    Every step is linear in the text (or `S log S` in the spans): the local keys are placeholders (the engine's), so
    every scan for a placeholder is a lookup per run of word characters, and the next number of each category is kept, not
    recomputed. One step is not: each original that is no word of its piece is looked for in it with `in`, a search of
    up to the piece each, the originals' total length at most ten times the piece's (the expansion bound); the cost
    tests keep it within budget (TypeScript, where a short needle's search reads each false start, indexes the piece
    once)."""
    invalid = HostedError.INVALID
    sent = "".join(piece for piece, _ in judged)
    if sent != local.output or not judged or not all(_placeholder_parts(k) for k in local.map):
        return invalid
    local_keys = set(local.map)
    # The text's placeholder-shaped tokens: a fresh key skips them.
    sent_placeholders = words(sent, PLACEHOLDER_RE.fullmatch)
    output: list[str] = []
    mapping = dict(local.map)
    # Each key's members beyond its own (§4.5): the local ones, then the hosted gate's for its keys.
    member_of: dict[str, tuple[str, ...]] = dict(local.members)
    assigned: dict[str, str] = {}  # original -> its key in `mapping`, across pieces
    high: dict[str, int] = {}  # category -> the highest number in `mapping`, so a fresh key is never in it
    for key in local.map:
        category, n = _placeholder_parts(key) or ("", 0)
        high[category] = max(high.get(category, 0), n)
    for piece, verdict in judged:
        spans = _checked_spans(piece, verdict)
        out = verdict.output_prompt
        if spans is None or not isinstance(out, str):
            return invalid
        if verdict.action is Action.ALLOW and (out != piece or verdict.map):
            return invalid
        # No span end strictly inside a local placeholder of the piece.
        locals_ = _local_runs(piece, local_keys)
        if _span_end_inside(locals_, spans):
            return invalid
        piece_words, out_words = words(piece), words(out)
        folded: dict[str, str] = {}
        new: dict[str, str] = {}
        for key, original in verdict.map.items():
            if (_placeholder_parts(key) is None or key in piece_words or key not in out_words
                    or not isinstance(original, str) or not original):
                return invalid
            if original in local.map:
                folded[key] = original
            else:
                new[key] = original
        # A new key equal to a folded local key: gate-core never sends one (a folded original is a token of the piece,
        # a new key never is), and folding first would build more than the expansion counts.
        if any(local_key in new for local_key in folded.values()):
            return invalid
        # No censoring of the piece is longer than a marker for each of its characters: an answer whose expansion
        # would be is refused before anything is expanded, or looked for in the piece.
        if _expanded_length(out, folded, new) > len(CENSOR_MARKER) * len(piece):
            return invalid
        if not all(o in piece_words or o in piece for o in {*folded.values(), *new.values()}):
            return invalid
        out = _replace_tokens(out, folded)
        if not _censoring(piece, out, new, spans, locals_, local_keys):
            return invalid
        # A new original holding a local placeholder and more would relabel it.
        if local_keys and any(_local_runs(o, local_keys) for o in new.values()):
            return invalid
        # The hosted gate's members of its new keys: its sensitive signals on the piece, its terms unknown.
        hosted_members = members(piece, verdict.signals, new, (), hosted=True)
        rename: dict[str, str] = {}
        for _, key in words_among(out, new):
            if key in rename:
                continue
            original = new[key]
            if original not in assigned:
                category = key.rsplit("_", 1)[0]  # _placeholder_parts(key) checked it above
                n = high.get(category, 0) + 1
                while f"{category}_{n}" in sent_placeholders:
                    n += 1
                if n >= 2**64:  # a key's number is at most 2^64 - 1, as aam-core reads it
                    return invalid
                high[category] = n
                assigned[original] = mapping_key = f"{category}_{n}"
                mapping[mapping_key] = original
            if key in hosted_members:
                fresher = assigned[original]
                member_of[fresher] = tuple(sorted({*member_of.get(fresher, ()), *hosted_members[key]}))
            rename[key] = assigned[original]
        output.append(_replace_tokens(out, rename))
    text = "".join(output)
    if local_keys:
        before = Counter(word for _, word in words_among(sent, local_keys))
        after = Counter(word for _, word in words_among(text, local_keys))
        if any(n > before[key] for key, n in after.items()):
            return invalid
    return Applied(text, mapping, member_of)


def _names_nothing(verdict: HostedVerdict) -> bool:
    """Whether this is the gate's answer for a text that its own engine failed on (it panicked): a reject that names no
    signal."""
    return verdict.action is Action.REJECT and not verdict.signals


def _probe_flags(probe: Probe, verdict: HostedVerdict) -> bool:
    """Whether a probe's verdict (`boundary_probes`) rejects: only for a flagged span across its cut. A pattern,
    structural or classifier signal has a span `a..b` (UTF-8 bytes) with `a < cut < b`, and the verdict rejects,
    censors or redacts, or obfuscates and changes more than its sensitive spans (`_probe_censors`). Sensitive and
    statistical spans across the cut are each piece's own business: sensitive ones are obfuscated, never censored, and
    statistics are relative to the judged text, which a probe's window isn't (an entropy spike over a base64 image just
    past a cut, which the piece holding it allows). A span on one side of the cut is its piece's business, and a signal
    without a span never counts. A reject that names no signal is the gate's engine failing on the window, so what the
    cut splits wasn't checked: it rejects too. A user turn is then rejected and a document withheld; a probe's output is
    never sent."""
    if _names_nothing(verdict):
        return True
    crossing = any(s.span is not None and s.span[0] < probe.cut < s.span[1]
                   and not s.name.startswith(("sensitive.", "statistical.")) for s in verdict.signals)
    if not crossing or verdict.action is Action.ALLOW:
        return False
    return verdict.action is not Action.OBFUSCATE or _probe_censors(probe.text, verdict)


def _probe_censors(text: str, verdict: HostedVerdict) -> bool:
    """Whether an obfuscating verdict on a probe changed more than its sensitive spans: unless its output, each
    placeholder of its map read as its original, is the probe's text censored within its sensitive spans only
    (`_censoring`, with no local placeholder: a sensitive run stays as it is, through its placeholder, or is a marker
    when it holds no letter or digit), it censored its other spans too. The hybrid policies give every span but a
    sensitive one the same action, the verdict's threshold, which under an obfuscating verdict is allow or censor: so
    this is whether a span across the cut was censored, read from the alignment of the whole window and not from
    counting markers, which literal markers fool (a run of k censored to one marker hides k - 1 new ones). An answer
    that can't be read counts as censoring: no output, a key that is no placeholder, or an output longer, expanded, than
    any censoring of the text (a marker for each character). So does a `FLAGGED_n` key, gate-core's placeholder for a
    non-sensitive span obfuscated: read through the map it stands for its text, so the alignment would read the span as
    left in place while the window's one action enforced it. No hybrid policy obfuscates a non-sensitive signal, so this
    only fails closed. The search is bounded as a piece's is."""
    output, mapping = verdict.output_prompt, verdict.map
    if not isinstance(output, str) or not all(_placeholder_parts(k) and isinstance(o, str) for k, o in mapping.items()):
        return True
    if any(k.rsplit("_", 1)[0] == FLAGGED for k in mapping):  # _placeholder_parts(k) checked each above
        return True
    if _expanded_length(output, {}, mapping) > len(CENSOR_MARKER) * len(text):
        return True
    char_offset = _char_offsets(text)
    sensitive: list[tuple[int, int]] = []
    for s in verdict.signals:
        if s.span is not None and s.name.startswith("sensitive."):
            a, b = char_offset(s.span[0]), char_offset(s.span[1])
            if a is None or b is None:  # merge refuses such a span first
                return True
            sensitive.append((a, b))
    return not _censoring(text, output, mapping, sensitive, (), set())


def merge(local: Judgment, judged: Sequence[tuple[str, HostedVerdict]],
          probes: Sequence[tuple[Probe, HostedVerdict]] = ()) -> Judgment | HostedError:
    """The hosted verdicts on the pieces of `local.output` (in order, each with the piece it judged) and on its boundary
    probes merged into one judgment: every verdict's signals checked (`hosted_signal_ok`, the caps, spans inside their
    text), then `merge_verdicts` and, unless that or a probe rejects, `apply`. A reject sends nothing (an empty output,
    the local map)."""
    if "".join(piece for piece, _ in judged) != local.output or not judged:
        return HostedError.INVALID
    verdict = _decided(local, judged, probes)
    if isinstance(verdict, HostedError):
        return verdict
    if verdict.action is Action.REJECT:
        return _rejected(local, verdict.signals)
    applied = apply(local, judged)
    if isinstance(applied, HostedError):
        return applied
    return Judgment(verdict.action, verdict.signals, applied.output, applied.map, applied.members)


def _rejected(local: Judgment, signals: tuple[str, ...]) -> Judgment:
    """A judgment that rejects `local`'s text: nothing is sent, the local map is kept."""
    return Judgment(Action.REJECT, signals, "", dict(local.map), dict(local.members))


def _decided(local: Judgment, judged: Sequence[tuple[str, HostedVerdict]],
             probes: Sequence[tuple[Probe, HostedVerdict]]) -> MergedVerdict | HostedError:
    """What the verdicts on a text's parts decide: every verdict's signals checked, the pieces' strictest action, and a
    reject where a probe rejects (`_probe_flags`); a probe adds its signals and can only reject. A reject that no part
    names a signal for says `engine.error`: it is the gate's engine that failed (`_names_nothing`)."""
    if any(_checked_spans(text, v) is None for text, v in [*judged, *((p.text, v) for p, v in probes)]):
        return HostedError.INVALID
    signals = merge_verdicts(local, [v for _, v in [*judged, *probes]]).signals
    by_probes = [v for p, v in probes if _probe_flags(p, v)]
    rejecting = [*(v for _, v in judged if v.action is Action.REJECT), *by_probes]
    if rejecting and all(map(_names_nothing, rejecting)):
        signals = (*signals, ENGINE_ERROR)
    return MergedVerdict(Action.REJECT if by_probes else merge_verdicts(local, [v for _, v in judged]).action, signals)


def _allowing(piece: str) -> HostedVerdict:
    """A verdict that allows `piece` as it is."""
    return HostedVerdict(Action.ALLOW, (), piece, {}, "", "")


def merge_parts(local: Judgment, verdicts: RemoteVerdicts) -> Judgment | PartlyJudged:
    """`merge` for a text whose parts may have got different answers: the verdicts of some, `failed` for the others.
    Nothing may be lost behind a failure that `fail_mode: open` passes: a reject of any part rejects the text; else a
    failure that open refuses stands, an answer `merge` could not use among them; else the first failure
    (`deciding_failure`), and open sends what `merge` makes of the answers with an allow for each missing piece: a cut
    or a name in one part holds, whatever became of the others (`PartlyJudged.open`)."""
    pieces, probes, failed = list(verdicts.pieces), verdicts.probes, verdicts.failed
    if failed is None:
        merged = merge(local, pieces, probes)
        return PartlyJudged(merged) if isinstance(merged, HostedError) else merged
    passes = failed.open_passes
    if not pieces and not probes:
        return PartlyJudged(failed, local if passes else None)
    for at, piece in verdicts.missing:  # each at its place: the places grow
        pieces.insert(at, (piece, _allowing(piece)))
    merged = merge(local, pieces, probes)
    if isinstance(merged, HostedError):
        return PartlyJudged(merged if passes else failed)
    if merged.action is Action.REJECT:
        return merged
    return PartlyJudged(failed, merged if passes else None)


def synced_terms_ok(synced: Sequence[tuple[str, str]]) -> bool:
    """Whether a synced term list is one the hosted API could have sent: at most `MAX_SYNCED_TERMS` terms; each value
    at most `MAX_TERM_BYTES` bytes without NUL; each category a placeholder category (`[A-Z][A-Z0-9_]*`) of at most as
    many bytes."""
    return len(synced) <= MAX_SYNCED_TERMS and all(
        isinstance(value, str) and isinstance(category, str)
        and len(value.encode("utf-8", "surrogatepass")) <= MAX_TERM_BYTES and "\0" not in value
        and len(category) <= MAX_TERM_BYTES and _CATEGORY.fullmatch(category) is not None
        for value, category in synced)


def merge_terms(file_terms: Sequence[tuple[str, str]], synced: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """Policy sync: the terms in force are the file's, then each synced term whose value is new (the file wins on a
    duplicate value; the first of two synced duplicates wins); an empty synced value is skipped. (value, category)."""
    out = [tuple(t) for t in file_terms]
    values = {value for value, _ in out}
    for value, category in synced:
        if value and value not in values:
            out.append((value, category))
            values.add(value)
    return tuple((v, c) for v, c in out)


# ---------------------------------------------------------------------------------------------- the transport


class _Failed(Exception):
    """A call's failure: its kind, whether to ask again, and a refusal's Retry-After (ms)."""

    def __init__(self, kind: HostedError, transient: bool = False, retry_after: int | None = None) -> None:
        super().__init__(kind.value)
        self.kind = kind
        self.transient = transient
        self.retry_after = retry_after


def classify_status(code: int, sync: bool) -> HostedError:
    """A request-level failure by status. `sync`: a 403 on a sync endpoint means a key without the `sync` scope. A 500
    on judging is the gate's own failure on what it was sent, not a gate that is away."""
    if code == 403 and sync:
        return HostedError.SYNC_FORBIDDEN
    if code in (401, 403):
        return HostedError.UNAUTHORIZED
    if code == 402:
        return HostedError.PAUSED
    if code in (408, 504):
        return HostedError.TIMEOUT
    if code == 413:
        return HostedError.TOO_LARGE
    if code == 429:
        return HostedError.RATE_LIMITED
    if 300 <= code <= 399:
        return HostedError.REFUSED
    if code == 500 and not sync:
        return HostedError.INVALID
    if 500 <= code <= 599:
        return HostedError.UNAVAILABLE
    return HostedError.REFUSED


# The most of a refused call's body read to classify it (`classify_response`); the gate's are well under 1 KiB.
MAX_ERROR_BODY_BYTES = 16 * 1024


def error_body_code(body: str | None) -> str | None:
    """The `code` of the gate's own error body: a JSON object whose `code` is a string. Anything else (an
    HTML page from a proxy or an edge, an empty or cut-short body, another JSON value) is None."""
    if body is None:
        return None
    try:
        value = json.loads(body)
    except ValueError:
        return None
    code = value.get("code") if isinstance(value, dict) else None
    return code if isinstance(code, str) else None


def classify_response(code: int, sync: bool, body: str | None) -> HostedError:
    """A refused call by its status and its body (hybrid.json `classify_cases`): a 402 whose code is
    `plan_required` is `NO_PLAN`, any other 402 `PAUSED`; a 403 the gate did not write (no JSON error code) is
    `BLOCKED`; the rest is `classify_status`."""
    error_code = error_body_code(body)
    if code == 402 and error_code == "plan_required":
        return HostedError.NO_PLAN
    if code == 403 and error_code is None:
        return HostedError.BLOCKED
    return classify_status(code, sync)


_CODES = {
    "hosted_paused": HostedError.PAUSED,
    "plan_required": HostedError.NO_PLAN,
    "timeout": HostedError.TIMEOUT,
    "prompt_too_long": HostedError.TOO_LARGE,
    "body_too_large": HostedError.TOO_LARGE,
    "rate_limited": HostedError.RATE_LIMITED,
    "unauthorized": HostedError.UNAUTHORIZED,
    "scope_missing": HostedError.UNAUTHORIZED,
    "account_deleted": HostedError.UNAUTHORIZED,
    "internal": HostedError.INVALID,
    "upstream_unavailable": HostedError.UNAVAILABLE,
    "not_ready": HostedError.UNAVAILABLE,
}


def error_for_code(code: Any) -> HostedError:
    """The kind for one of the contract's stable error codes (`ErrorCode`); another is `REFUSED`."""
    return _CODES.get(code, HostedError.REFUSED) if isinstance(code, str) else HostedError.REFUSED


def item_error(data: str) -> HostedError:
    """A stream item's `error` event (`{"message": …, "code": …}`), by its stable `code`, never by the message's words.
    A missing or unknown code is `REFUSED`."""
    return _item_failed(data).error


def _item_failed(data: str) -> Failed:
    """`item_error`, and whether to ask again (`rate_limited`, `not_ready`)."""
    try:
        value = json.loads(data)
    except ValueError:
        return Failed(HostedError.REFUSED)
    code = value.get("code") if isinstance(value, dict) else None
    return Failed(error_for_code(code), transient_code(code))


_ACTIONS = {a.value: a for a in Action}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def parse_result(text: str | bytes) -> HostedVerdict | HostedError:
    """A `ProcessResult` (`/v1/process`), leniently: unknown fields are ignored, but `action`, `output_prompt`
    (possibly null), the policy and each signal's name are required."""
    try:
        wire = json.loads(text)
    except ValueError:
        return HostedError.INVALID
    if not isinstance(wire, dict):
        return HostedError.INVALID
    action_name = wire.get("action")
    action = _ACTIONS.get(action_name) if isinstance(action_name, str) else None
    output = wire.get("output_prompt", 0)
    policy_id, policy_version = wire.get("policy_id"), wire.get("policy_version")
    signals_raw = wire.get("signals", [])
    mapping = wire.get("obfuscation_map")
    terms_version = wire.get("terms_version", 0)
    pack = wire.get("rule_pack")
    if (action is None or not (output is None or isinstance(output, str)) or not isinstance(policy_id, str)
            or not isinstance(policy_version, str) or not isinstance(signals_raw, list) or not _is_int(terms_version)):
        return HostedError.INVALID
    signals = []
    for s in signals_raw:
        if not isinstance(s, dict) or not isinstance(s.get("name"), str):
            return HostedError.INVALID
        span = s.get("span")
        if span is not None and not (isinstance(span, list) and len(span) == 2 and all(_is_int(x) for x in span)):
            return HostedError.INVALID
        signals.append(HostedSignal(s["name"], (span[0], span[1]) if span is not None else None))
    if mapping is not None and not (isinstance(mapping, dict)
                                    and all(isinstance(k, str) and isinstance(v, str) for k, v in mapping.items())):
        return HostedError.INVALID
    rule_pack = None
    if pack is not None:
        if not isinstance(pack, dict) or not isinstance(pack.get("id"), str) or not isinstance(pack.get("version"), str):
            return HostedError.INVALID
        rule_pack = (pack["id"], pack["version"])
    return HostedVerdict(action, tuple(signals), output, dict(mapping or {}), policy_id, policy_version,
                         terms_version, rule_pack, judging_version_of(wire.get("judging_version")))


def parse_judging_version(text: str | bytes) -> str | HostedError:
    """A `JudgingVersion` (`GET /v1/judging-version`): its value, which must be of the contract's form (the endpoint's
    only point); the fields beside it are ignored."""
    try:
        wire = json.loads(text)
    except ValueError:
        return HostedError.INVALID
    version = judging_version_of(wire.get("judging_version")) if isinstance(wire, dict) else None
    return HostedError.INVALID if version is None else version


def parse_terms(text: str | bytes) -> tuple[int, tuple[tuple[str, str], ...]] | HostedError:
    """A `TermList` (`GET /v1/terms`): its version and the terms as (value, category); ids and times are ignored."""
    try:
        wire = json.loads(text)
    except ValueError:
        return HostedError.INVALID
    if not isinstance(wire, dict) or not _is_int(wire.get("terms_version")) or not isinstance(wire.get("terms"), list):
        return HostedError.INVALID
    terms = []
    for t in wire["terms"]:
        if not isinstance(t, dict) or not isinstance(t.get("value"), str) or not isinstance(t.get("category"), str):
            return HostedError.INVALID
        terms.append((t["value"], t["category"]))
    return wire["terms_version"], tuple(terms)


@dataclass(frozen=True)
class PolicySummary:
    """One of the account's policies, as `GET /v1/policies` lists it (status and logs only: synced policies are never
    applied to local judging)."""

    policy_id: str
    latest_version: int
    published_version: int | None = None


def parse_policies(text: str | bytes) -> list[PolicySummary] | HostedError:
    """A `PolicySummary` list (`GET /v1/policies`)."""
    try:
        wire = json.loads(text)
    except ValueError:
        return HostedError.INVALID
    if not isinstance(wire, list):
        return HostedError.INVALID
    out = []
    for p in wire:
        if (not isinstance(p, dict) or not isinstance(p.get("policy_id"), str) or not _is_int(p.get("latest_version"))
                or not (p.get("published_version") is None or _is_int(p.get("published_version")))):
            return HostedError.INVALID
        out.append(PolicySummary(p["policy_id"], p["latest_version"], p.get("published_version")))
    return out


def _upload_bytes(batch: Sequence[HostedItem]) -> int:
    """What a batch's first attempt uploads (one JSON line per item), for the size allowance."""
    return sum(len(json.dumps(item.body(), ensure_ascii=False).encode("utf-8", "surrogatepass")) + 1 for item in batch)


def batches(items: Sequence[HostedItem]) -> list[Sequence[HostedItem]]:
    """Consecutive runs of at most `BATCH_ITEMS` items and (unless one item alone is larger) `BATCH_BYTES` bytes of
    prompts."""
    out: list[Sequence[HostedItem]] = []
    start, size = 0, 0
    for i, item in enumerate(items):
        n = i - start
        length = len(item.prompt.encode("utf-8", "surrogatepass"))
        if n > 0 and (n >= BATCH_ITEMS or size + length > BATCH_BYTES):
            out.append(items[start:i])
            start, size = i, 0
        size += length
    if start < len(items):
        out.append(items[start:])
    return out


@dataclass(frozen=True)
class TermsFetch:
    """`GET /v1/terms`: `not_modified` (a 304 to an `If-None-Match`: the copy in memory is current), or the account's
    terms with their version and the ETag to send next time."""

    not_modified: bool = False
    terms_version: int = 0
    terms: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    etag: str | None = None


@dataclass(frozen=True)
class JudgingVersionFetch:
    """`GET /v1/judging-version`: `not_modified` (a 304 to an `If-None-Match`: the version sent still holds), or the
    judging version and the ETag to send next time."""

    not_modified: bool = False
    judging_version: str | None = None
    etag: str | None = None


def _events(read: Callable[[], bytes]) -> Any:
    """Server-sent events from a byte source: (event name, data) pairs."""
    buffer = b""
    name, data = "message", list[str]()
    while True:
        chunk = read()
        if not chunk:
            break
        buffer += chunk
        while True:
            end = buffer.find(b"\n")
            if end < 0:
                break
            line, buffer = buffer[:end].rstrip(b"\r").decode("utf-8", "replace"), buffer[end + 1 :]
            if not line:
                if data:
                    yield name, "\n".join(data)
                name, data = "message", []
            elif line.startswith(":"):
                continue
            else:
                key, _, value = line.partition(":")
                value = value.removeprefix(" ")
                if key == "event":
                    name = value
                elif key == "data":
                    data.append(value)
    if data:
        yield name, "\n".join(data)


class HostedClient:
    """The hosted gate at `base`, with an API key, on `http.client`. `timeout` (seconds) bounds each call as a whole:
    connect, send and the whole answer. Redirects are never followed (`http.client` follows none; a 3xx is refused), so
    the key goes only to the URL the user configured, and no ambient proxy variable is read. Errors carry a kind only
    (`HostedError`): never a URL, a body, a header or the key. No `repr` of the key."""

    def __init__(self, base: str, api_key: str, timeout: float, *, slots: Slots | None = None) -> None:
        """`timeout` (seconds) bounds each call, its retries included; `slots` defaults to `Slots.process()`."""
        parts = urlsplit(base)
        self._tls = parts.scheme.lower() == "https"
        self._host = parts.hostname or ""
        self._port = parts.port
        self._prefix = parts.path.rstrip("/")
        self._authorization = f"Bearer {api_key}"
        self.timeout = timeout
        self._slots = slots if slots is not None else Slots.process()
        self._context = ssl.create_default_context() if self._tls else None

    def __repr__(self) -> str:
        return "HostedClient(<configured url>)"

    # -- one call, bounded as a whole

    def _call(self, method: str, path: str, headers: dict[str, str], body: bytes | None,
              on_response: Callable[[http.client.HTTPResponse, Callable[[], bytes]], Any],
              deadline: float | None = None) -> Any:
        """One HTTP attempt by `deadline` (`time.monotonic()`; `timeout` from now by default). A connection reset or
        closed before any answer is a transient `UNREACHABLE`; a refused one, DNS or TLS is not."""
        deadline = time.monotonic() + self.timeout if deadline is None else deadline
        expired = threading.Event()

        def remaining() -> float:
            left = deadline - time.monotonic()
            if left <= 0 or expired.is_set():
                raise _Failed(HostedError.TIMEOUT)
            return left

        conn: http.client.HTTPConnection
        if self._tls:
            conn = http.client.HTTPSConnection(self._host, self._port, timeout=remaining(), context=self._context)
        else:
            conn = http.client.HTTPConnection(self._host, self._port, timeout=remaining())

        def expire() -> None:
            # The whole-call deadline: a socket timeout bounds each read, but a gate that trickles its headers (or a
            # TLS handshake, or a body) could hold the call far longer. Shutting the socket down ends whatever blocks.
            expired.set()
            sock = conn.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        watchdog = threading.Timer(max(0.0, deadline - time.monotonic()), expire)
        watchdog.daemon = True
        watchdog.start()
        try:
            all_headers = {"Authorization": self._authorization, "User-Agent": "archangel-aam (hybrid)", **headers}
            try:
                conn.request(method, f"{self._prefix}{path}", body=body, headers=all_headers)
                if conn.sock is not None:
                    conn.sock.settimeout(remaining())
                response = conn.getresponse()
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                # Reset or closed before any answer (http.client's RemoteDisconnected is a ConnectionResetError).
                if expired.is_set():
                    raise _Failed(HostedError.TIMEOUT) from None
                raise _Failed(HostedError.UNREACHABLE, transient=True) from None
            read_total = 0

            def read() -> bytes:
                nonlocal read_total
                if conn.sock is not None:
                    conn.sock.settimeout(remaining())
                chunk = response.read1(64 * 1024) if read_total < MAX_ANSWER_BYTES else b""
                if expired.is_set():  # a body cut short by the deadline is no answer
                    raise _Failed(HostedError.TIMEOUT)
                read_total += len(chunk)
                return chunk

            return on_response(response, read)
        except _Failed:
            raise
        except TimeoutError:
            raise _Failed(HostedError.TIMEOUT) from None
        except (OSError, http.client.HTTPException, ValueError):
            raise _Failed(HostedError.TIMEOUT if expired.is_set() else HostedError.UNREACHABLE) from None
        finally:
            watchdog.cancel()
            conn.close()

    @staticmethod
    def _read_all(read: Callable[[], bytes]) -> bytes:
        out = bytearray()
        while chunk := read():
            out += chunk
        return bytes(out)

    @staticmethod
    def _error_body(read: Callable[[], bytes]) -> str | None:
        """A refused call's body, at most MAX_ERROR_BODY_BYTES (read under the call's deadline); None if not UTF-8."""
        out = bytearray()
        while len(out) < MAX_ERROR_BODY_BYTES and (chunk := read()):
            out += chunk
        try:
            return bytes(out[:MAX_ERROR_BODY_BYTES]).decode("utf-8")
        except UnicodeDecodeError:
            return None

    def _status(self, response: http.client.HTTPResponse, read: Callable[[], bytes], sync: bool) -> None:
        """Statuses ureq treats as errors (4xx, 5xx) by kind (429 and 503 transient, with their Retry-After); anything
        else but 200 (304 is the caller's) is invalid. A 402 or a 403 is classified by its body too
        (`plan_required`; a page the gate did not write)."""
        if 400 <= response.status <= 599:
            body = self._error_body(read) if response.status in (402, 403) else None
            raise _Failed(classify_response(response.status, sync, body), transient_status(response.status),
                          retry_after_ms(response.getheader("Retry-After")))
        if response.status != 200:
            raise _Failed(HostedError.INVALID)

    # -- one call with its retries

    def _retrying(self, batches: Sequence[BatchSpec], attempt: Callable[[int, list[int], float, float], Attempt[T]]
                  ) -> tuple[list[list[T | HostedError]], int]:
        """One request of several calls (`batches`) with its retries (`retry_request`): each batch's deadline is
        `timeout` from its first attempt plus the allowance for what it uploads, which each attempt is given (a
        `time.monotonic()` time) with the room it must leave (seconds)."""
        clock = _Clock()
        timeout_ms = self.timeout * 1000

        def one(b: int, pending: list[int], deadline_ms: float) -> Attempt[T]:
            room = attempt_room_ms(timeout_ms + size_allowance_ms(batches[b].bytes)) / 1000
            return attempt(b, pending, clock.started + deadline_ms / 1000, room)

        return retry_request(batches, timeout_ms, None, clock, one)

    def _once(self, call: Callable[[float], T | HostedError]) -> T | HostedError:
        """One answer with its retries: the value, or the failure."""

        def attempt(_b: int, _pending: list[int], deadline: float, _room: float) -> Attempt[T]:
            try:
                got = call(deadline)
            except _Failed as e:
                return Attempt([Failed(e.kind, e.transient)], e.retry_after)
            return Attempt([Failed(got) if isinstance(got, HostedError) else got])

        return self._retrying([BatchSpec(1)], attempt)[0][0][0]

    def _process_once(self, item: HostedItem, deadline: float) -> Attempt[HostedVerdict]:
        """One text: `POST /v1/process`, once."""
        body = json.dumps(item.body(), ensure_ascii=False).encode("utf-8", "surrogatepass")

        def on_response(response: http.client.HTTPResponse, read: Callable[[], bytes]) -> HostedVerdict | HostedError:
            self._status(response, read, False)
            return parse_result(self._read_all(read))

        try:
            got = self._call("POST", "/v1/process", {"Content-Type": "application/json", "Accept": "application/json"},
                             body, on_response, deadline)
        except _Failed as e:
            return Attempt([Failed(e.kind, e.transient)], e.retry_after)
        return Attempt([Failed(got) if isinstance(got, HostedError) else got])

    def _stream_once(self, items: Sequence[HostedItem], deadline: float, room: float) -> Attempt[HostedVerdict]:
        """Several texts: `POST /v1/process/stream`, once, holding one of the `Slots`; one verdict (or error) per item,
        in order. Items without one are `HostedError.INVALID` — an item the stream never answered was never judged:
        never an allow. A stream that gets no slot by `room` (seconds) before the deadline is a timeout, never sent."""
        if not self._slots.acquire(deadline - room):
            return Attempt([Failed(HostedError.TIMEOUT)] * len(items))
        try:
            return self._stream_held(items, deadline)
        finally:
            self._slots.release()

    def _stream_held(self, items: Sequence[HostedItem], deadline: float) -> Attempt[HostedVerdict]:
        body = "".join(json.dumps(item.body(), ensure_ascii=False) + "\n" for item in items)
        results: list[HostedVerdict | Failed] = []

        def on_response(response: http.client.HTTPResponse, read: Callable[[], bytes]) -> None:
            self._status(response, read, False)
            # A stream broken after its answer began is not asked again: what arrived stands.
            try:
                for name, data in _events(read):
                    if name == "verdict":
                        parsed = parse_result(data)
                        results.append(Failed(parsed) if isinstance(parsed, HostedError) else parsed)
                    elif name == "error":
                        results.append(_item_failed(data))
                    elif name == "done":
                        break
                    # Signals arrive with the verdict too; unknown events are additive growth.
                    if len(results) >= len(items):
                        break
            except _Failed as e:
                results.extend([Failed(e.kind)] * (len(items) - len(results)))
            except TimeoutError:
                results.extend([Failed(HostedError.TIMEOUT)] * (len(items) - len(results)))
            except (OSError, http.client.HTTPException):
                # A stream cut by the whole-call deadline mid-body is a timeout, not a broken connection.
                failure = HostedError.TIMEOUT if time.monotonic() >= deadline else HostedError.UNREACHABLE
                results.extend([Failed(failure)] * (len(items) - len(results)))

        try:
            self._call("POST", "/v1/process/stream",
                       {"Content-Type": "application/x-ndjson", "Accept": "text/event-stream"},
                       body.encode("utf-8", "surrogatepass"), on_response, deadline)
        except _Failed as e:
            return Attempt([Failed(e.kind, e.transient)] * len(items), e.retry_after)
        results.extend([Failed(HostedError.INVALID)] * (len(items) - len(results)))
        return Attempt(results[: len(items)])

    def process(self, item: HostedItem) -> HostedVerdict | HostedError:
        """One text: `POST /v1/process`, with its retries."""
        return self.judge([item])[0]

    def stream(self, items: Sequence[HostedItem]) -> list[HostedVerdict | HostedError]:
        """Several texts in one `POST /v1/process/stream` call, with its retries (a lone item left to ask again goes to
        `/v1/process`)."""
        results, _ = self._judge_batches([items])
        return results[0]

    def _judge_batches(self, parts: Sequence[Sequence[HostedItem]]
                       ) -> tuple[list[list[HostedVerdict | HostedError]], int]:
        """A request's batches with one retry budget: a lone item (or a lone item left to ask again) goes to
        `/v1/process`, several to the stream."""

        def attempt(b: int, pending: list[int], deadline: float, room: float) -> Attempt[HostedVerdict]:
            if len(pending) == 1:
                return self._process_once(parts[b][pending[0]], deadline)
            return self._stream_once([parts[b][i] for i in pending], deadline, room)

        return self._retrying([BatchSpec(len(p), _upload_bytes(p)) for p in parts], attempt)

    def judge(self, items: Sequence[HostedItem]) -> list[HostedVerdict | HostedError]:
        """The `HostedGate` seam: one item by `/v1/process`, several by `/v1/process/stream` in batches."""
        return self.judge_counted(items)[0]

    def judge_counted(self, items: Sequence[HostedItem]) -> tuple[list[HostedVerdict | HostedError], int]:
        """`judge`, and the retries it made: one retry budget for the whole request, across its batches;
        once one batch runs out, no later batch is sent."""
        judged, retries = self._judge_batches(batches(items))
        return [r for batch in judged for r in batch], retries

    def fetch_terms(self, etag: str | None = None) -> TermsFetch | HostedError:
        """`GET /v1/terms`, with the last ETag, and its retries. A key without the `sync` scope gets 403:
        `SYNC_FORBIDDEN`, never retried."""
        headers = {"Accept": "application/json"}
        if etag is not None:
            headers["If-None-Match"] = etag

        def on_response(response: http.client.HTTPResponse, read: Callable[[], bytes]) -> TermsFetch | HostedError:
            if response.status == 304:
                return TermsFetch(not_modified=True)
            self._status(response, read, True)
            parsed = parse_terms(self._read_all(read))
            if isinstance(parsed, HostedError):
                return parsed
            return TermsFetch(False, parsed[0], parsed[1], response.getheader("ETag"))

        result: TermsFetch | HostedError = self._once(
            lambda deadline: self._call("GET", "/v1/terms", headers, None, on_response, deadline))
        return result

    def fetch_judging_version(self, policy_id: str, target_model: str | None = None,
                              etag: str | None = None) -> JudgingVersionFetch | HostedError:
        """`GET /v1/judging-version?policy_id=…&target_model=…`, with the last ETag, and its retries: the judging version
        the gate judges `policy_id`'s items for `target_model` under now. For judgment memory (a process asks once per
        policy and target model before it reuses a remembered hosted judgment); normal judging never calls it. A key
        without the `process` scope gets 403 (`UNAUTHORIZED`); a gate without the endpoint 404 (`REFUSED`), which a
        caller reads as a version it does not know."""
        headers = {"Accept": "application/json"}
        if etag is not None:
            headers["If-None-Match"] = etag
        query = {"policy_id": policy_id} if target_model is None else {"policy_id": policy_id, "target_model": target_model}
        path = "/v1/judging-version?" + urlencode(query)

        def on_response(response: http.client.HTTPResponse, read: Callable[[], bytes]) -> JudgingVersionFetch | HostedError:
            if response.status == 304:
                return JudgingVersionFetch(not_modified=True)
            self._status(response, read, False)
            parsed = parse_judging_version(self._read_all(read))
            if isinstance(parsed, HostedError):
                return parsed
            return JudgingVersionFetch(False, parsed, response.getheader("ETag"))

        result: JudgingVersionFetch | HostedError = self._once(
            lambda deadline: self._call("GET", path, headers, None, on_response, deadline))
        return result

    def fetch_policies(self) -> list[PolicySummary] | HostedError:
        """`GET /v1/policies`: summaries, for status and logs; with its retries."""

        def on_response(response: http.client.HTTPResponse, read: Callable[[], bytes]) -> Any:
            self._status(response, read, True)
            return parse_policies(self._read_all(read))

        result: list[PolicySummary] | HostedError = self._once(
            lambda deadline: self._call("GET", "/v1/policies", {"Accept": "application/json"}, None, on_response,
                                        deadline))
        return result
