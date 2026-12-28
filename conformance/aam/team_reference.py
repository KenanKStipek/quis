"""A team's guardrails on a person's computer, and the team's numbers: the rules both ends keep, and their cases.

`team.json` is what `reference.py` writes from this module (it imports it; run `reference.py`, not this file). The
gate writes the document and signs it, quis reads it: both must agree on every byte. Stdlib only.

Two parts of the names are worth knowing: a **document** is the guardrails as the gate signed them (exact bytes), and a
**copy** is what quis keeps of the answer that held it, in its folder `team/`.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re

# ---- The closed lists --------------------------------------------------------------------------------------

# The eight kinds of PII, in this order everywhere: how quis names each to a person, the engine's signals for it, and
# the categories quis counts it under (activity.json's `masked`).
PII: list[tuple[str, str, list[str], list[str]]] = [
    ("emails", "emails", ["sensitive.email"], ["EMAIL"]),
    ("phones", "phone numbers", ["sensitive.phone"], ["PHONE"]),
    ("cards", "card numbers", ["sensitive.card"], ["CARD"]),
    ("social_security", "Social Security numbers", ["sensitive.ssn"], ["SSN"]),
    ("birth_dates", "dates of birth", ["sensitive.date_of_birth"], ["DOB"]),
    ("passports_licenses", "passport and driver’s license numbers", ["sensitive.passport", "sensitive.driver_license"],
     ["PASSPORT", "LICENSE"]),
    ("medical_tax", "medical and tax numbers", ["sensitive.medical_record", "sensitive.tax_id", "sensitive.national_id"],
     ["RECORD", "TAXID", "NATIONALID"]),
    ("bank_accounts", "bank account numbers", ["sensitive.iban", "sensitive.bank_account", "sensitive.routing_number"],
     ["IBAN", "ACCOUNT", "ROUTING"]),
]
KINDS = [kind for kind, *_ in PII]
NAMES = {kind: name for kind, name, *_ in PII}
# What a report may name under `masked`, in this order: secrets, the eight, and names of people (counted where a person
# turned them on). Never an own word.
MASKED = ["secrets", *KINDS, "names"]
CATEGORY_TO_MASKED = {"SECRET": "secrets", "PERSON": "names", **{c: kind for kind, _, _, cs in PII for c in cs}}
STATES = ["on", "partly", "paused", "failing"]
REFUSALS = ["too_large", "unreadable", "unknown_key", "bad_signature", "newer_format", "broken", "foreign", "ahead", "older", "conflict"]
# bad_answer: guardrails came and were refused (but for one that a newer quis would take: update_quis). key_bad: this computer
# lost its key. The others are said where they come up below.
PROBLEMS = ["copy_missing", "copy_bad", "update_quis", "removed", "unknown_computer", "key_bad", "no_plan", "unreachable", "bad_answer"]

FORMAT = 1
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_WORDS, MAX_WORD_BYTES = 1000, 256
MAX_VERSION = 2**53 - 1
# How far a version may be ahead of the gate's clock: one near MAX_VERSION would leave a computer stuck on it for good.
AHEAD_SECONDS = 86_400
MAX_CHECKED, MAX_COUNT = 1_000_000, 100_000
REPORT_BYTES = 2048
KEPT_DAYS, OLDEST_DAY = 30, 30
SETTLE_SECONDS = 600
STATE_AFTER_SECONDS = 86_400
MIN_PEOPLE = 5
SYNC_SECONDS = 300
CODE_MINUTES = 10

DOMAIN = b"archangel.team.v1\n"
_CATEGORY = re.compile(r"[A-Z][A-Z0-9_]*")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

NUMBERS_SENTENCE = ("Your team sees how many texts quis checks here and how many things it catches, by kind, added up with "
                    "everyone's, never the text itself. To say no: quis team numbers off.")
REMOVED_SENTENCE = ("This computer was taken out of your team. quis deleted the team's guardrails and words here, and goes on with "
                    "your own settings.")
# Said once at the next start of a session: after a joining that no person typed a yes to, and after what quis kept of the team
# was suddenly gone.
JOINED_SENTENCE = 'This computer is in a team since 19 December, as "Jane\'s laptop". To take it out: quis team leave.'
GONE_SENTENCE = "This computer was in a team and isn't any more. If that wasn't you, tell your admin."

# ---- Ed25519 (RFC 8032), for the vectors only: slow, and not constant-time ----------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _add(a: tuple, b: tuple) -> tuple:
    p, q = (a[1] - a[0]) * (b[1] - b[0]) % _P, (a[1] + a[0]) * (b[1] + b[0]) % _P
    r, s = 2 * a[3] * b[3] * _D % _P, 2 * a[2] * b[2] % _P
    e, f, g, h = q - p, s - r, s + r, q + p
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _mul(n: int, point: tuple) -> tuple:
    out = (0, 1, 1, 0)
    while n:
        if n & 1:
            out = _add(out, point)
        point, n = _add(point, point), n >> 1
    return out


def _x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    square = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(square, (_P + 3) // 8, _P)
    if (x * x - square) % _P:
        x = x * _I % _P
    if (x * x - square) % _P or (x == 0 and sign):
        return None
    return _P - x if x & 1 != sign else x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _x(_BY, 0)
assert _BX is not None
_BASE = (_BX, _BY, 1, _BX * _BY % _P)


def _pack(a: tuple) -> bytes:
    inverse = pow(a[2], _P - 2, _P)
    return ((a[1] * inverse % _P) | ((a[0] * inverse % _P & 1) << 255)).to_bytes(32, "little")


def _unpack(data: bytes) -> tuple | None:
    y = int.from_bytes(data, "little")
    x = _x(y & (1 << 255) - 1, y >> 255)
    return None if x is None else (x, y & (1 << 255) - 1, 1, x * (y & (1 << 255) - 1) % _P)


def _hash(*parts: bytes) -> int:
    return int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def _expand(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    return int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254), h[32:]


def ed25519_public(seed: bytes) -> bytes:
    return _pack(_mul(_expand(seed)[0], _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _expand(seed)
    public = _pack(_mul(a, _BASE))
    r = _hash(prefix, message) % _L
    commitment = _pack(_mul(r, _BASE))
    return commitment + ((r + _hash(commitment, public, message) * a) % _L).to_bytes(32, "little")


def ed25519_ok(public: bytes, message: bytes, signature: bytes) -> bool:
    """Strict: the scalar is reduced, and neither the key nor the commitment is of small order."""
    key, commitment, s = _unpack(public), _unpack(signature[:32]), int.from_bytes(signature[32:], "little")
    if len(signature) != 64 or key is None or commitment is None or s >= _L:
        return False
    if any(_pack(_mul(8, point)) == _pack((0, 1, 1, 0)) for point in (key, commitment)):
        return False
    h = _hash(signature[:32], public, message) % _L
    return _pack(_mul(s, _BASE)) == _pack(_add(commitment, _mul(h, key)))


# ---- Down: the document, its signature, and what quis takes ---------------------------------------------------


def key_id(public: bytes) -> str:
    """As a rule pack's, with the channel `team`."""
    return "team-" + hashlib.sha256(public).hexdigest()[:16]


def compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def document(team: str, version: int, pii: list[str], hold: bool, numbers: bool, words: list[dict]) -> str:
    """The document's exact text, as the gate writes it: compact JSON in UTF-8, the keys in this order, the kinds in
    KINDS' order, the words as the account's list has them (oldest first)."""
    return compact({"v": FORMAT, "team": team, "version": version, "pii": [k for k in KINDS if k in pii], "hold_when_failing": hold,
                    "numbers": numbers, "words": [{"value": w["value"], "category": w["category"]} for w in words]})


def signed(seed: bytes, text: str) -> dict:
    """The answer that carries a document: its text as a string, so nothing on the way writes it anew."""
    signature = ed25519_sign(seed, DOMAIN + text.encode())
    return {"document": text, "key_id": key_id(ed25519_public(seed)), "signature": base64.b64encode(signature).decode()}


def next_version(before: int, now_ms: int) -> int:
    """The gate's next version: always higher, and never below the clock, so a restored backup leaves no computer with a
    version that the gate doesn't reach again."""
    return max(before + 1, now_ms)


def _no_twins(pairs: list[tuple[str, object]]) -> dict:
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("a key twice")
    return dict(pairs)


def _read(text: str) -> object:
    def none(_: str) -> object:
        raise ValueError("no JSON number")
    return json.loads(text, object_pairs_hook=_no_twins, parse_constant=none)


def _whole(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _word_ok(w: object) -> bool:
    if not isinstance(w, dict) or not isinstance(w.get("value"), str) or not isinstance(w.get("category"), str):
        return False
    value, category = w["value"], w["category"]
    return (0 < len(value.encode()) <= MAX_WORD_BYTES and "\0" not in value and len(category.encode()) <= MAX_WORD_BYTES
            and _CATEGORY.fullmatch(category) is not None)


def read_document(text: str) -> tuple[dict | None, str | None]:
    """A document whose signature holds: (what it says, None) or (None, why not). A format above FORMAT is
    newer_format before anything else in it is looked at. Unknown keys, and kinds this quis doesn't know, are left out
    and make `update` true: what is known holds, and quis says that it needs an update. A key twice, a missing one, a
    wrong type or a word the account's list could not hold is broken: nothing of it applies."""
    try:
        d = _read(text)
    except (ValueError, RecursionError):
        return None, "broken"
    if not isinstance(d, dict) or not _whole(d.get("v"), 1, MAX_VERSION):
        return None, "broken"
    if d["v"] > FORMAT:
        return None, "newer_format"
    pii, words = d.get("pii"), d.get("words")
    if not (isinstance(d.get("team"), str) and d["team"] and _whole(d.get("version"), 1, MAX_VERSION)
            and isinstance(pii, list) and all(isinstance(k, str) for k in pii) and len(set(pii)) == len(pii)
            and isinstance(d.get("hold_when_failing"), bool) and isinstance(d.get("numbers"), bool)
            and isinstance(words, list) and len(words) <= MAX_WORDS and all(_word_ok(w) for w in words)):
        return None, "broken"
    known = {"v", "team", "version", "pii", "hold_when_failing", "numbers", "words"}
    return {"team": d["team"], "version": d["version"], "pii": [k for k in KINDS if k in pii],
            "hold_when_failing": d["hold_when_failing"], "numbers": d["numbers"],
            "words": [{"value": w["value"], "category": w["category"]} for w in words],
            "update": bool(set(d) - known or set(pii) - set(KINDS))}, None


def open_signed(answer: object, keys: dict[str, bytes]) -> tuple[dict | None, str | None]:
    """The signature first, then the document. `keys`: the public keys quis carries, by their id."""
    if not isinstance(answer, dict) or not all(isinstance(answer.get(k), str) for k in ("document", "key_id", "signature")):
        return None, "unreadable"
    text = answer["document"].encode()
    if len(text) > MAX_DOCUMENT_BYTES:
        return None, "too_large"
    if answer["key_id"] not in keys:
        return None, "unknown_key"
    try:
        signature = base64.b64decode(answer["signature"], validate=True)
    except ValueError:
        return None, "bad_signature"
    if len(signature) != 64 or not ed25519_ok(keys[answer["key_id"]], DOMAIN + text, signature):
        return None, "bad_signature"
    return read_document(answer["document"])


def take(team: str, have: str | None, answer: object, keys: dict[str, bytes], gate_now_ms: int) -> dict:
    """What quis does with an answer from the gate, `have` being the document in force and `gate_now_ms` the answer's `Date`
    (without one, the computer's own clock). A refused one changes nothing: what is in force stays."""
    doc, why = open_signed(answer, keys)
    if doc is None:
        return {"take": "refused", "why": why}
    if doc["team"] != team:
        return {"take": "refused", "why": "foreign"}
    assert isinstance(answer, dict)
    if answer["document"] == have:
        return {"take": "same", "why": None}
    if doc["version"] > gate_now_ms + AHEAD_SECONDS * 1000:
        return {"take": "refused", "why": "ahead"}
    if have is not None:
        now, _ = read_document(have)
        assert now is not None
        if doc["version"] <= now["version"]:
            return {"take": "refused", "why": "conflict" if doc["version"] == now["version"] else "older"}
    return {"take": "applied", "why": None}


def start(joined: dict | None, copy: str | None, keys: dict[str, bytes]) -> dict:
    """What a program that checks prompts does at its start. `joined`: what quis noted when this computer joined (null:
    it is in no team); `copy`: the text of the file that holds the last answer. Without a copy that holds, prompts are
    refused, whatever fail_mode says, until a sync brings one or the person leaves the team."""
    if joined is None:
        return {"prompts": "checked", "version": None, "problem": None}
    if copy is None:
        return {"prompts": "refused", "version": None, "problem": "copy_missing"}
    try:
        answer = _read(copy)
    except (ValueError, RecursionError):
        answer = None
    doc, why = open_signed(answer, keys)
    if doc is None:
        return {"prompts": "refused", "version": None,
                "problem": "update_quis" if why in ("newer_format", "unknown_key") else "copy_bad"}
    if doc["team"] != joined["team"]:
        return {"prompts": "refused", "version": None, "problem": "copy_bad"}
    return {"prompts": "checked", "version": doc["version"], "problem": "update_quis" if doc["update"] else None}


def after_answer(status: int | None, code: str | None) -> dict:
    """What a sync's final answer means (`status` null: none came), for the guardrails and the numbers. Only the gate's own
    `computer_removed` takes a computer out of its team: a proxy's 401, or a gate that doesn't know the key after a
    restore, changes nothing."""
    keep = {"guardrails": "keep", "numbers": "wait"}
    if status == 200:
        return {"guardrails": "take", "numbers": "go_on", "problem": None}
    if status == 401 and code == "computer_removed":
        return {"guardrails": "leave", "numbers": "stop", "problem": "removed"}
    if status == 401 and code == "unauthorized":
        return {**keep, "problem": "unknown_computer"}
    if status == 402 and code in ("plan_required", "hosted_paused"):
        return {**keep, "problem": "no_plan"}
    return {**keep, "problem": "unreachable"}


# ---- Who wins ---------------------------------------------------------------------------------------------------

_JUDGE_TOOLS = ["none", "mcp", "all"]


def who_wins(team: dict | None, own: dict) -> dict:
    """The settings in force: the stricter of the team's and the person's own. `own`: the person's settings after flags,
    environment and file (`user`, `document`: the policies; `fail_mode`, `judge_tools`, `names`, `hybrid`: whether
    remote.url is set, `words`: custom_terms), and `off`: the kinds this person has said yes to turning off here, which
    exist in a team only."""
    if team is None:
        return {"user": own["user"], "document": own["document"], "fail_mode": own["fail_mode"], "judge_tools": own["judge_tools"],
                "names": own["names"], "signals_off": [], "words": own["words"], "off": []}
    off = [k for k in KINDS if k in own["off"] and k not in team["pii"]]
    words = [dict(w) for w in own["words"]]
    for w in team["words"]:
        if all(o["value"] != w["value"] for o in words):
            words.append(dict(w))
    return {
        # What they type: `aam.user` leaves an attack phrase standing. Whoever chose another policy had it removed.
        "user": "aam.user" if own["user"] == "aam.user" else "aam.document", "document": "aam.document",
        "fail_mode": "closed" if team["hold_when_failing"] else own["fail_mode"],
        "judge_tools": max(own["judge_tools"], "mcp", key=_JUDGE_TOOLS.index),
        "names": own["names"],
        # In hybrid mode all of it stays masked: nothing goes to our cloud that this computer kept back before.
        "signals_off": [] if own["hybrid"] else sorted(s for k, _, signals, _ in PII if k in off for s in signals),
        "words": words,
        # What the team asks for is forgotten as a choice: should the team let go of it again, it stays masked.
        "off": off,
    }


def _listed(kinds: list[str]) -> str:
    names = [NAMES[k] for k in kinds]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + (", and " if any(" and " in n for n in names) else " and ") + names[-1]


def _capital(text: str) -> str:
    return text[0].upper() + text[1:]


def _some(n: int) -> str:
    return "1 word was" if n == 1 else f"{n} words were"


def changed(old: dict, new: dict, off: list[str]) -> str | None:
    """The one line a person sees after a change (null: none), `off` being what they had turned off before it. Counts,
    never a word. That the numbers were turned on isn't in it: NUMBERS_SENTENCE says that, on its own."""
    says = []
    on = [k for k in KINDS if k in new["pii"] and k not in old["pii"]]
    free = [k for k in KINDS if k in old["pii"] and k not in new["pii"]]
    back = [k for k in on if k in off]
    if on:
        says.append(f"{_capital(_listed(on))} are on for everyone now.")
    if back:
        says.append(f"{_capital(_listed(back))} are masked here again.")
    if free:
        says.append(f"Each person decides about {_listed(free)} now: masked here until you turn that off.")
    if new["hold_when_failing"] != old["hold_when_failing"]:
        says.append("When a check fails, nothing is sent, for everyone." if new["hold_when_failing"]
                    else "Each person decides now what happens when a check fails.")
    was, now = {w["value"] for w in old["words"]}, {w["value"] for w in new["words"]}
    if now - was:
        says.append(f"{_some(len(now - was))} added to the team's list.")
    if was - now:
        says.append(f"{_some(len(was - now))} taken off the team's list.")
    if old["numbers"] and not new["numbers"]:
        says.append("Your team no longer sees numbers from here.")
    return "Your team changed the guardrails. " + " ".join(says) if says else None


# ---- Up: the state and the day's report --------------------------------------------------------------------------


def _time(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def _day(text: object) -> datetime.date | None:
    if not isinstance(text, str) or _DAY.fullmatch(text) is None:
        return None
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        return None


def state(now: str, failing_since: str | None, paused_since: str | None, folders_off: bool) -> str:
    """A pause, or that nothing can be checked, is told once it has lasted a day."""
    def long(since: str | None) -> bool:
        return since is not None and (_time(now) - _time(since)).total_seconds() >= STATE_AFTER_SECONDS
    return "failing" if long(failing_since) else "paused" if long(paused_since) else "partly" if folders_off else "on"


def report(day: str, sums: dict) -> dict | None:
    """A finished day's report from its sums (activity.json's sum_cases); null when nothing was checked. An own word is
    nowhere in it: not as a kind, and not as the reason of a block."""
    if not sums["judged"]:
        return None
    masked = dict.fromkeys(MASKED, 0)
    for category, n in sums["masked"].items():
        if category in CATEGORY_TO_MASKED:
            masked[CATEGORY_TO_MASKED[category]] += n
    blocked = sum(n for why, n in sums["blocked"].items() if why in ("attack", "sensitive"))
    return {"day": day, "checked": min(sums["judged"], MAX_CHECKED),
            "masked": {k: min(n, MAX_COUNT) for k, n in masked.items() if n},
            "removed": min(sum(sums["cut"].values()), MAX_COUNT), "blocked": min(blocked, MAX_COUNT)}


def sync_body(have: int, quis: str, now_state: str, counts: dict | None) -> str:
    body = {"have": have, "quis": quis, "state": now_state}
    return compact(body if counts is None else {**body, "counts": counts})


def due(now: str, team_numbers: bool, own_numbers: bool, told_on: str | None, counted_through: str | None,
        checked: dict[str, int]) -> str | None:
    """The day whose report goes with the next sync: the oldest finished day, in UTC, after the day this computer showed
    NUMBERS_SENTENCE (told_on, forgotten when the team turns the numbers off) and after the last one counted. A day is
    finished SETTLE_SECONDS after midnight: a running tool writes its last minute late."""
    if not (team_numbers and own_numbers and told_on):
        return None
    finished = (_time(now) - datetime.timedelta(seconds=SETTLE_SECONDS)).date()
    oldest = _time(now).date() - datetime.timedelta(days=KEPT_DAYS - 1)
    days = [d for d, n in sorted(checked.items()) if n > 0 and d > told_on and (counted_through is None or d > counted_through)
            and oldest <= datetime.date.fromisoformat(d) < finished]
    return days[0] if days else None


def gate_takes(today: str, joined_on: str, numbers_since: str | None, counted_through: str | None, counts: object) -> dict:
    """What the gate does with a report; the rest of the sync is answered whatever becomes of it. numbers_since: the day
    the numbers were turned on, null while they are off. A name it doesn't know, a number past its limit, or a day out
    of bounds refuses the whole report."""
    def answer(what: str, through: str | None = counted_through) -> dict:
        return {"counts": what, "counted_through": through}
    if numbers_since is None:
        return answer("off")
    if not isinstance(counts, dict) or set(counts) != {"day", "checked", "masked", "removed", "blocked"}:
        return answer("refused")
    day, now, masked = _day(counts["day"]), _day(today), counts["masked"]
    assert now is not None
    if (day is None or not isinstance(masked, dict) or not set(masked) <= set(MASKED)
            or not _whole(counts["checked"], 1, MAX_CHECKED)
            or not all(_whole(n, 0, MAX_COUNT) for n in [*masked.values(), counts["removed"], counts["blocked"]])):
        return answer("refused")
    text = counts["day"]
    if not (now - datetime.timedelta(days=OLDEST_DAY) <= day < now) or text <= joined_on or text <= numbers_since:
        return answer("refused")
    if counted_through is not None and text <= counted_through:
        return answer("already")
    return answer("taken", text)


def close(evenings: list[dict]) -> list[dict]:
    """The team's open sum over some evenings. Each: the day, the reports taken since the last (`member`, whose computer
    it is, `computer`, `counts`), `off`: the numbers were turned off meanwhile. Once a day the sum is closed when reports
    of MIN_PEOPLE different people's computers are in it, and gets that evening's day; else it stays open, and nobody
    sees it. People, not computers: with four computers of one's own, the rest of a sum of five would be one person's."""
    out: list[dict] = []
    who: set[str] = set()
    total = {"checked": 0, "masked": {}, "removed": 0, "blocked": 0}
    for evening in evenings:
        if evening.get("off"):
            who, total = set(), {"checked": 0, "masked": {}, "removed": 0, "blocked": 0}
        for r in evening["reports"]:
            who.add(r["member"])
            for name in ("checked", "removed", "blocked"):
                total[name] += r["counts"][name]
            for kind, n in r["counts"]["masked"].items():
                total["masked"][kind] = total["masked"].get(kind, 0) + n
        if len(who) >= MIN_PEOPLE:
            out.append({"day": evening["day"], **total, "masked": {k: total["masked"][k] for k in MASKED if total["masked"].get(k)}})
            who, total = set(), {"checked": 0, "masked": {}, "removed": 0, "blocked": 0}
    return out


def seen(today: str, seen_on: str) -> str:
    """How the console tells a computer's last day: used in this calendar week or in the one before it, or longer ago.
    Weeks begin on Monday, in UTC. The gate asks this of its last day before this week (in the week it joins, of the
    day it joined), so the answer changes on Mondays only, and never says on which day somebody was there."""
    now = datetime.date.fromisoformat(today)
    monday = now - datetime.timedelta(days=now.weekday())
    return "lately" if datetime.date.fromisoformat(seen_on) >= monday - datetime.timedelta(days=7) else "longer"


_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def typed_code(text: str) -> str | None:
    """A code as a person types it: ten of Crockford's 32 letters and digits, shown as XXXXX-XXXXX. Spaces and hyphens
    don't count, nor small or capital, and O is 0, I and L are 1. Null: it can't be one."""
    code = "".join(c for c in text.upper() if c not in " -\t\r\n").translate(str.maketrans("OIL", "011"))
    return code if len(code) == 10 and all(c in _ALPHABET for c in code) else None


# ---- The cases ----------------------------------------------------------------------------------------------------

# Two keys anyone can know: a quis or a gate that is released must trust neither.
TEST_SEED, SECOND_SEED, STRANGE_SEED = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
KEYS = {key_id(ed25519_public(s)): ed25519_public(s) for s in (TEST_SEED, SECOND_SEED)}
TEAM, OTHER_TEAM = "0f8b3c1e-5a52-4c57-9d5e-2b1f6f0c7a11", "7d1c2a90-1b7e-4f0a-8a53-c5c1f2e4b922"
V1, V2, V3 = 1798146000000, 1798146060000, 1798232460000
FALCON, ACME = {"value": "Project Falcon", "category": "CODENAME"}, {"value": "Acme Corp", "category": "ORG"}

DOCUMENTS = [
    ("a_new_team", (TEAM, V1, KINDS, True, False, [])),
    ("nothing_asked_for", (TEAM, V1, [], False, False, [])),
    ("two_kinds_the_numbers_and_words", (TEAM, V2, ["phones", "emails"], True, True, [FALCON, ACME])),
    ("words_in_any_script_and_with_signs", (TEAM, V2, ["cards"], False, True, [
        {"value": "Société Générale", "category": "ORG"}, {"value": "東京支店", "category": "SITE"},
        {"value": 'The "Blue\\Harbor" offer/2', "category": "DEAL"}, {"value": "a\tb\u0001c\u007f", "category": "ODD_1"},
        {"value": "🦅 <eagle> & 'co'", "category": "CODENAME"}])),
]
WRITTEN = {name: document(*args) for name, args in DOCUMENTS}
BASE = WRITTEN["two_kinds_the_numbers_and_words"]


def _as(**changes: object) -> str:
    d = json.loads(BASE)
    d.update(changes)
    return compact({k: v for k, v in d.items() if v is not ...})


def _answer(text: str, seed: bytes = TEST_SEED, **changes: str) -> dict:
    return {**signed(seed, text), **changes}


def _malleable(answer: dict) -> dict:
    """The same signature with the scalar plus the group's order: one that a lax check would take."""
    raw = base64.b64decode(answer["signature"])
    s = int.from_bytes(raw[32:], "little") + _L
    return {**answer, "signature": base64.b64encode(raw[:32] + s.to_bytes(32, "little")).decode()}


_LAST = _answer(BASE)
_TAKES: list[tuple[str, str | None, object, str, str | None]] = [
    ("the_first", None, _LAST, "applied", None),
    ("a_higher_version", BASE, _answer(_as(version=V3, pii=[])), "applied", None),
    ("the_same_again", BASE, _LAST, "same", None),
    ("signed_with_the_second_key", BASE, _answer(_as(version=V3), SECOND_SEED), "applied", None),
    ("a_kind_and_a_key_from_later", BASE, _answer(_as(version=V3, pii=["emails", "addresses"], colour="blue")), "applied", None),
    ("kinds_in_another_order", BASE, _answer(_as(version=V3, pii=["phones", "emails"])), "applied", None),
    ("spaces_in_the_text_are_signed_too", BASE, _answer(json.dumps(json.loads(_as(version=V3)))), "applied", None),
    ("a_lower_version", BASE, _answer(_as(version=V1)), "refused", "older"),
    ("the_same_version_with_other_words", BASE, _answer(_as(words=[])), "refused", "conflict"),
    ("another_teams", BASE, _answer(_as(version=V3, team=OTHER_TEAM)), "refused", "foreign"),
    ("another_teams_at_the_start", None, _answer(_as(team=OTHER_TEAM)), "refused", "foreign"),
    ("a_byte_changed_after_signing", BASE, _answer(BASE, document=BASE.replace('"numbers":true', '"numbers":false')), "refused", "bad_signature"),
    ("signed_without_the_domain", BASE,
     _answer(BASE, signature=base64.b64encode(ed25519_sign(TEST_SEED, BASE.encode())).decode()), "refused", "bad_signature"),
    ("a_strange_key_under_a_known_name", BASE, _answer(BASE, STRANGE_SEED, key_id=_LAST["key_id"]), "refused", "bad_signature"),
    ("the_second_keys_name_on_the_firsts_signature", BASE, {**_LAST, "key_id": key_id(ed25519_public(SECOND_SEED))}, "refused", "bad_signature"),
    ("a_signature_with_a_scalar_too_large", BASE, _malleable(_LAST), "refused", "bad_signature"),
    ("a_signature_cut_short", BASE, {**_LAST, "signature": _LAST["signature"][:40]}, "refused", "bad_signature"),
    ("no_signature", BASE, {**_LAST, "signature": ""}, "refused", "bad_signature"),
    ("a_strange_key", BASE, _answer(BASE, STRANGE_SEED), "refused", "unknown_key"),
    ("an_answer_without_a_document", BASE, {k: v for k, v in _LAST.items() if k != "document"}, "refused", "unreadable"),
    ("a_document_that_is_no_string", BASE, {**_LAST, "document": json.loads(BASE)}, "refused", "unreadable"),
    ("an_answer_that_is_a_list", BASE, [], "refused", "unreadable"),
    ("a_newer_format", BASE, _answer('{"v":2,"rules":{}}'), "refused", "newer_format"),
    ("no_json", BASE, _answer("{"), "refused", "broken"),
    ("a_key_twice", BASE, _answer(_as(version=V3)[:-1] + ',"numbers":false}'), "refused", "broken"),
    *((f"{name}", BASE, _answer(_as(**{"version": V3, **change})), "refused", "broken") for name, change in [
        ("no_pii", {"pii": ...}), ("no_words", {"words": ...}), ("no_format", {"v": ...}), ("no_team", {"team": ...}),
        ("a_format_that_is_text", {"v": "1"}), ("a_version_that_is_a_fraction", {"version": V3 + 0.5}), ("version_zero", {"version": 0}),
        ("a_version_too_large", {"version": 2**53}), ("a_kind_twice", {"pii": ["emails", "emails"]}), ("numbers_as_text", {"numbers": "yes"}),
        ("hold_as_a_number", {"hold_when_failing": 1}), ("an_empty_word", {"words": [{"value": "", "category": "ORG"}]}),
        ("a_word_with_a_nul", {"words": [{"value": "a\0b", "category": "ORG"}]}),
        ("a_word_too_long_in_bytes", {"words": [{"value": "é" * 128 + "x", "category": "ORG"}]}),
        ("a_words_category_in_small_letters", {"words": [{"value": "Acme", "category": "org"}]}),
    ]),
]
_AHEAD: list[tuple[str, str | None, object, int, str, str | None]] = [
    ("a_version_a_day_ahead_of_the_gates_clock", BASE, _answer(_as(version=V3 + AHEAD_SECONDS * 1000)), V3, "applied", None),
    ("a_version_further_ahead", BASE, _answer(_as(version=V3 + AHEAD_SECONDS * 1000 + 1)), V3, "refused", "ahead"),
    ("the_highest_version_at_the_start", None, _answer(_as(version=MAX_VERSION)), V3, "refused", "ahead"),
    ("the_same_again_while_the_gates_clock_is_a_month_behind", BASE, _LAST, V2 - 30 * AHEAD_SECONDS * 1000, "same", None),
]
TAKE_CASES = [{"name": name, "have": have, "answer": answer, "gate_now_ms": now, "take": what, "why": why} for name, have, answer, now, what, why in
              [*((name, have, answer, V3, what, why) for name, have, answer, what, why in _TAKES), *_AHEAD]]

DOCUMENT_CASES = [{"name": name, "team": a[0], "version": a[1], "pii": a[2], "hold_when_failing": a[3], "numbers": a[4], "words": a[5],
                   "document": WRITTEN[name], "answer": _answer(WRITTEN[name])} for name, a in DOCUMENTS]

_JOINED = {"team": TEAM}
_FILE = compact(_LAST)
START_CASES = [{"name": name, "joined": joined, "copy": copy, "expected": {"prompts": prompts, "version": version, "problem": problem}}
               for name, joined, copy, prompts, version, problem in [
    ("in_no_team", None, None, "checked", None, None),
    ("a_copy_left_behind_is_nobodys", None, _FILE, "checked", None, None),
    ("a_good_copy", _JOINED, _FILE, "checked", V2, None),
    ("a_copy_with_a_kind_from_later", _JOINED, compact(_answer(_as(pii=["emails", "addresses"]))), "checked", V2, "update_quis"),
    ("no_copy", _JOINED, None, "refused", None, "copy_missing"),
    ("an_empty_copy", _JOINED, "", "refused", None, "copy_bad"),
    ("a_copy_cut_short", _JOINED, _FILE[:200], "refused", None, "copy_bad"),
    ("a_copy_somebody_changed", _JOINED, _FILE.replace("phones", "emails"), "refused", None, "copy_bad"),
    ("another_teams_copy", _JOINED, compact(_answer(_as(team=OTHER_TEAM))), "refused", None, "copy_bad"),
    ("a_copy_in_a_newer_format", _JOINED, compact(_answer('{"v":2,"rules":{}}')), "refused", None, "update_quis"),
    ("a_copy_under_a_key_from_later", _JOINED, compact(_answer(BASE, STRANGE_SEED)), "refused", None, "update_quis"),
]]

ANSWER_CASES = [{"status": status, "code": code, "expected": after_answer(status, code)} for status, code in [
    (200, None), (401, "computer_removed"), (401, "unauthorized"), (401, None), (402, "plan_required"), (402, "hosted_paused"),
    (403, None), (403, "account_deleted"), (404, "not_found"), (404, None), (429, "rate_limited"), (500, "internal"), (502, None),
    (503, "not_ready"), (None, None)]]

VERSION_CASES = [{"before": b, "now_ms": n, "next": next_version(b, n)} for b, n in [
    (0, V1), (V1, V2), (V1, V1), (V2, V1), (V1 + 5, V1 + 5)]]

_OWN = {"user": "aam.user", "document": "aam.document", "fail_mode": "closed", "judge_tools": "mcp", "names": False, "hybrid": False,
        "words": [], "off": []}
_TEAM_ALL = {"pii": KINDS, "hold_when_failing": True, "words": []}
_TEAM_FREE = {"pii": [], "hold_when_failing": False, "words": []}
WINS: list[tuple[str, dict | None, dict, dict]] = [
    ("no_team_changes_nothing", None, {"user": "default", "fail_mode": "open", "judge_tools": "none", "words": [FALCON]},
     {"user": "default", "document": "aam.document", "fail_mode": "open", "judge_tools": "none", "words": [FALCON]}),
    ("everything_is_on_by_itself", _TEAM_FREE, {}, {}),
    ("a_kind_the_team_leaves_to_each_person", _TEAM_FREE, {"off": ["phones"]}, {"off": ["phones"], "signals_off": ["sensitive.phone"]}),
    ("a_kind_with_several_signals", _TEAM_FREE, {"off": ["bank_accounts"]},
     {"off": ["bank_accounts"], "signals_off": ["sensitive.bank_account", "sensitive.iban", "sensitive.routing_number"]}),
    ("the_team_wins_and_the_choice_is_forgotten", _TEAM_ALL, {"off": ["phones", "emails"]}, {}),
    ("each_kind_on_its_own", {**_TEAM_ALL, "pii": ["emails"]}, {"off": ["phones", "emails"]}, {"off": ["phones"], "signals_off": ["sensitive.phone"]}),
    ("in_hybrid_mode_all_stays_masked", _TEAM_FREE, {"off": ["phones"], "hybrid": True}, {"off": ["phones"]}),
    ("a_policy_that_only_reports_counts_no_more", _TEAM_FREE, {"user": "default", "document": "default"}, {"user": "aam.document"}),
    ("attack_phrases_a_person_has_removed_stay_removed", _TEAM_FREE, {"user": "aam.document"}, {"user": "aam.document"}),
    ("those_of_what_they_type_only_if_they_chose_so", _TEAM_ALL, {"document": "aam.user"}, {}),
    ("the_same_in_hybrid_mode", _TEAM_FREE, {"user": "aam.document", "document": "aam.user", "hybrid": True}, {"user": "aam.document"}),
    ("the_team_holds_what_fails", _TEAM_ALL, {"fail_mode": "open"}, {}),
    ("the_team_leaves_what_fails_to_each_person", _TEAM_FREE, {"fail_mode": "open"}, {"fail_mode": "open"}),
    ("tools_descriptions_are_checked", _TEAM_FREE, {"judge_tools": "none"}, {}),
    ("more_of_them_is_the_persons_own", _TEAM_FREE, {"judge_tools": "all"}, {"judge_tools": "all"}),
    ("names_are_the_persons_own", _TEAM_ALL, {"names": True}, {"names": True}),
    ("the_teams_words_join_the_persons", {**_TEAM_FREE, "words": [FALCON, ACME]}, {"words": [{"value": "Ward 7", "category": "SITE"}]},
     {"words": [{"value": "Ward 7", "category": "SITE"}, FALCON, ACME]}),
    ("the_person_named_a_word_first", {**_TEAM_FREE, "words": [FALCON]}, {"words": [{"value": "Project Falcon", "category": "SECRET_PLAN"}]},
     {"words": [{"value": "Project Falcon", "category": "SECRET_PLAN"}]}),
    ("a_word_the_team_deleted_is_gone", _TEAM_ALL, {}, {"words": []}),
    ("a_word_the_team_deleted_stays_when_it_is_the_persons_too", _TEAM_ALL, {"words": [FALCON]}, {"words": [FALCON]}),
]
_IN_FORCE = {"user": "aam.user", "document": "aam.document", "fail_mode": "closed", "judge_tools": "mcp", "names": False, "signals_off": [],
             "words": [], "off": []}
WIN_CASES = [{"name": n, "team": t, "own": {**_OWN, **o}, "expected": {**_IN_FORCE, **e}} for n, t, o, e in WINS]


def _g(pii: list[str], hold: bool = True, numbers: bool = False, words: list[dict] = ()) -> dict:  # type: ignore[assignment]
    return {"pii": pii, "hold_when_failing": hold, "numbers": numbers, "words": list(words)}


_PRE = "Your team changed the guardrails. "
CHANGE_CASES = [{"name": n, "before": b, "after": a, "off": off, "says": says} for n, b, a, off, says in [
    ("nothing_a_person_sees", _g(["emails"]), _g(["emails"]), [], None),
    ("a_kind_goes_on", _g([]), _g(["phones"]), [], _PRE + "Phone numbers are on for everyone now."),
    ("a_kind_somebody_had_off", _g([]), _g(["emails", "phones"]), ["phones"],
     _PRE + "Emails and phone numbers are on for everyone now. Phone numbers are masked here again."),
    ("names_with_an_and_of_their_own", _g([]), _g(["emails", "passports_licenses", "medical_tax"]), [],
     _PRE + "Emails, passport and driver’s license numbers, and medical and tax numbers are on for everyone now."),
    ("a_kind_is_left_to_each_person", _g(["emails", "phones"]), _g(["emails"]), [],
     _PRE + "Each person decides about phone numbers now: masked here until you turn that off."),
    ("what_happens_on_a_failure", _g([], hold=False), _g([]), [], _PRE + "When a check fails, nothing is sent, for everyone."),
    ("that_is_left_to_each_person", _g([]), _g([], hold=False), [], _PRE + "Each person decides now what happens when a check fails."),
    ("words_come_and_go", _g([], words=[FALCON]), _g([], words=[ACME, {"value": "Blue Harbor", "category": "DEAL"}]), [],
     _PRE + "2 words were added to the team's list. 1 word was taken off the team's list."),
    ("the_numbers_go_on", _g([]), _g([], numbers=True), [], None),
    ("the_numbers_go_off", _g([], numbers=True), _g([]), [], _PRE + "Your team no longer sees numbers from here."),
]]

STATE_CASES = [{"now": "2026-12-24T12:00:00Z", "failing_since": f, "paused_since": p, "folders_off": o, "state": s} for f, p, o, s in [
    (None, None, False, "on"), (None, None, True, "partly"), (None, "2026-12-24T11:50:00Z", False, "on"),
    (None, "2026-12-23T12:00:01Z", True, "partly"), (None, "2026-12-23T12:00:00Z", True, "paused"),
    ("2026-12-24T03:00:00Z", None, False, "on"), ("2026-12-22T09:00:00Z", "2026-12-20T09:00:00Z", True, "failing")]]

_SUMS = {"judged": 412, "judged_hosted": 0, "masked": {"SECRET": 3, "EMAIL": 21}, "cut": {"pattern": 1}, "blocked": {"attack": 2}, "stopped": {}}
_NONE = {"judged": 0, "judged_hosted": 0, "masked": {}, "cut": {}, "blocked": {}, "stopped": {}}
REPORT_CASES = [{"name": n, "day": "2026-12-23", "sums": s, "counts": None if c is None else compact(c)} for n, s, c in [
    ("a_day", _SUMS, {"day": "2026-12-23", "checked": 412, "masked": {"secrets": 3, "emails": 21}, "removed": 1, "blocked": 2}),
    ("nothing_checked", _NONE, None),
    ("checked_and_nothing_found", {**_NONE, "judged": 7}, {"day": "2026-12-23", "checked": 7, "masked": {}, "removed": 0, "blocked": 0}),
    ("every_kind", {**_NONE, "judged": 1, "masked": {c: i + 1 for i, c in enumerate(sorted(CATEGORY_TO_MASKED))}},
     {"day": "2026-12-23", "checked": 1, "masked": {
         "secrets": 13, "emails": 4, "phones": 10, "cards": 2, "social_security": 14, "birth_dates": 3, "passports_licenses": 14,
         "medical_tax": 33, "bank_accounts": 18, "names": 9}, "removed": 0, "blocked": 0}),
    ("an_own_word_is_nowhere", {**_NONE, "judged": 9, "masked": {"CUSTOM": 40}, "blocked": {"own_word": 3}},
     {"day": "2026-12-23", "checked": 9, "masked": {}, "removed": 0, "blocked": 0}),
    ("only_what_was_caught_is_a_block", {**_NONE, "judged": 9, "blocked": {"attack": 1, "sensitive": 2, "not_judged": 50, "later": 1},
                                        "stopped": {"kept_back": 8}},
     {"day": "2026-12-23", "checked": 9, "masked": {}, "removed": 0, "blocked": 3}),
    ("a_kind_from_later_is_left_out", {**_NONE, "judged": 9, "masked": {"ADDRESS": 5, "CARD": 1}},
     {"day": "2026-12-23", "checked": 9, "masked": {"cards": 1}, "removed": 0, "blocked": 0}),
    ("texts_that_were_cut_by_any_rule", {**_NONE, "judged": 9, "cut": {"pattern": 2, "structural": 1, "statistical": 1}},
     {"day": "2026-12-23", "checked": 9, "masked": {}, "removed": 4, "blocked": 0}),
    ("a_day_past_the_limits", {**_NONE, "judged": 2**40, "masked": {"SECRET": 2**40}, "cut": {"pattern": 2**40}, "blocked": {"attack": 2**40}},
     {"day": "2026-12-23", "checked": MAX_CHECKED, "masked": {"secrets": MAX_COUNT}, "removed": MAX_COUNT, "blocked": MAX_COUNT}),
]]
_COUNTS = json.loads(REPORT_CASES[0]["counts"])  # type: ignore[arg-type]
SYNC_CASES = [{"name": n, "have": h, "quis": q, "state": s, "counts": c, "body": sync_body(h, q, s, c)} for n, h, q, s, c in [
    ("nothing_new", V2, "1.4.0", "on", None), ("a_days_report", V2, "1.4.0", "partly", _COUNTS)]]

_DAYS = {"2026-12-20": 5, "2026-12-21": 0, "2026-12-22": 7, "2026-12-23": 9, "2026-12-24": 2}
DUE_CASES = [{"name": n, "now": now, "team_numbers": t, "own_numbers": o, "told_on": told, "counted_through": thr, "checked": days, "day": day}
             for n, now, t, o, told, thr, days, day in [
    ("the_oldest_first", "2026-12-24T08:00:00Z", True, True, "2026-12-19", None, _DAYS, "2026-12-20"),
    ("then_the_next_that_checked_something", "2026-12-24T08:00:00Z", True, True, "2026-12-19", "2026-12-20", _DAYS, "2026-12-22"),
    ("never_the_day_that_is_running", "2026-12-24T23:59:59Z", True, True, "2026-12-19", "2026-12-23", _DAYS, None),
    ("a_day_settles_for_ten_minutes", "2026-12-25T00:09:59Z", True, True, "2026-12-19", "2026-12-23", _DAYS, None),
    ("and_then_it_is_finished", "2026-12-25T00:10:00Z", True, True, "2026-12-19", "2026-12-23", _DAYS, "2026-12-24"),
    ("not_the_day_the_sentence_was_shown", "2026-12-24T08:00:00Z", True, True, "2026-12-22", None, _DAYS, "2026-12-23"),
    ("nothing_before_the_sentence_was_shown", "2026-12-24T08:00:00Z", True, True, None, None, _DAYS, None),
    ("nothing_while_the_team_has_them_off", "2026-12-24T08:00:00Z", False, True, "2026-12-19", None, _DAYS, None),
    ("nothing_when_the_person_said_no", "2026-12-24T08:00:00Z", True, False, "2026-12-19", None, _DAYS, None),
    ("thirty_days_and_no_more", "2026-12-24T08:00:00Z", True, True, "2026-11-01", None, {"2026-11-24": 1, "2026-11-25": 1}, "2026-11-25"),
]]


def _c(**changes: object) -> dict:
    return {k: v for k, v in {**_COUNTS, **changes}.items() if v is not ...}


_G = ("2026-12-24", "2026-12-01", "2026-12-10", "2026-12-22")
GATE_CASES = [{"name": n, "today": a[0], "joined_on": a[1], "numbers_since": a[2], "counted_through": a[3], "report": r, "expected":
               {"counts": what, "counted_through": r["day"] if what == "taken" else a[3]}} for n, a, r, what in [  # type: ignore[index]
    ("yesterday", _G, _c(), "taken"),
    ("the_first_ever", (*_G[:3], None), _c(day="2026-12-11"), "taken"),
    ("a_day_twice", (*_G[:3], "2026-12-23"), _c(), "already"),
    ("a_day_before_the_last_counted", _G, _c(day="2026-12-20"), "already"),
    ("the_numbers_are_off", (_G[0], _G[1], None, _G[3]), _c(), "off"),
    ("today", _G, _c(day="2026-12-24"), "refused"),
    ("tomorrow", _G, _c(day="2026-12-25"), "refused"),
    ("the_day_it_joined", ("2026-12-24", "2026-12-23", "2026-12-10", None), _c(), "refused"),
    ("the_day_they_were_turned_on", ("2026-12-24", "2026-12-01", "2026-12-23", None), _c(), "refused"),
    ("thirty_days_ago", ("2026-12-24", "2026-10-01", "2026-10-02", None), _c(day="2026-11-24"), "taken"),
    ("longer_ago", ("2026-12-24", "2026-10-01", "2026-10-02", None), _c(day="2026-11-23"), "refused"),
    ("no_day_of_the_calendar", _G, _c(day="2026-02-30"), "refused"),
    ("a_time_of_day", _G, _c(day="2026-12-23T22:10:00Z"), "refused"),
    ("a_kind_that_isnt_on_the_list", _G, _c(masked={"own_words": 1}), "refused"),
    ("an_own_word_as_a_kind", _G, _c(masked={"Project Falcon": 1}), "refused"),
    ("a_field_that_isnt_on_the_list", _G, _c(tool="codex"), "refused"),
    ("a_field_missing", _G, _c(removed=...), "refused"),
    ("nothing_checked", _G, _c(checked=0), "refused"),
    ("the_most_it_takes", _G, _c(checked=MAX_CHECKED, masked=dict.fromkeys(MASKED, MAX_COUNT), removed=MAX_COUNT, blocked=MAX_COUNT), "taken"),
    ("more_texts_than_that", _G, _c(checked=MAX_CHECKED + 1), "refused"),
    ("more_of_a_kind_than_that", _G, _c(masked={"emails": MAX_COUNT + 1}), "refused"),
    ("below_zero", _G, _c(blocked=-1), "refused"),
    ("a_fraction", _G, _c(removed=1.5), "refused"),
    ("a_number_as_text", _G, _c(removed="1"), "refused"),
]]


def _reports(computers: str, whose: str | None = None, **counts: object) -> list[dict]:
    """One of each computer (a letter), which belongs to the person of the same letter, or to `whose` at its place."""
    one = {"checked": 10, "masked": {"emails": 2}, "removed": 0, "blocked": 0, **counts}
    return [{"member": m, "computer": c, "counts": one} for c, m in zip(computers, whose or computers, strict=True)]


CLOSE_CASES = [{"name": n, "evenings": e, "closed": c} for n, e, c in [
    ("five_people", [{"day": "2026-12-24", "reports": _reports("abcde")}],
     [{"day": "2026-12-24", "checked": 50, "masked": {"emails": 10}, "removed": 0, "blocked": 0}]),
    ("five_computers_of_one_person_are_one", [{"day": "2026-12-24", "reports": _reports("abcde", "aaaaa")}], []),
    ("four_of_ones_own_and_a_colleagues_quiet_saturday",
     [{"day": "2026-12-27", "reports": [*_reports("abcd", "mmmm", checked=1), *_reports("p", checked=4177)]}], []),
    ("who_has_two_computers_counts_once",
     [{"day": "2026-12-24", "reports": _reports("abcdx", "abcda")}, {"day": "2026-12-25", "reports": _reports("e")}],
     [{"day": "2026-12-25", "checked": 60, "masked": {"emails": 12}, "removed": 0, "blocked": 0}]),
    ("four_people_are_never_seen", [{"day": f"2026-12-{d}", "reports": _reports("abcd")} for d in (24, 25, 26)], []),
    ("one_computer_five_times_is_one", [{"day": "2026-12-24", "reports": _reports("aaaaa")}], []),
    ("a_weekend_waits_for_monday", [{"day": "2026-12-26", "reports": _reports("ab")}, {"day": "2026-12-27", "reports": []},
                                    {"day": "2026-12-28", "reports": _reports("acde", masked={"secrets": 1, "names": 1}, blocked=1)}],
     [{"day": "2026-12-28", "checked": 60, "masked": {"secrets": 4, "emails": 4, "names": 4}, "removed": 0, "blocked": 4}]),
    ("after_a_close_it_starts_anew", [{"day": "2026-12-24", "reports": _reports("abcde")}, {"day": "2026-12-25", "reports": _reports("f")}],
     [{"day": "2026-12-24", "checked": 50, "masked": {"emails": 10}, "removed": 0, "blocked": 0}]),
    ("turned_off_the_open_sum_is_dropped", [{"day": "2026-12-24", "reports": _reports("abcd")},
                                            {"day": "2026-12-25", "off": True, "reports": _reports("e")}], []),
]]

# 2026-12-21 is a Monday.
SEEN_CASES = [{"today": t, "seen_on": d, "seen": s} for t, d, s in [
    ("2026-12-24", "2026-12-24", "lately"), ("2026-12-24", "2026-12-14", "lately"), ("2026-12-24", "2026-12-13", "longer"),
    ("2026-12-21", "2026-12-14", "lately"), ("2026-12-21", "2026-12-13", "longer"),
    ("2026-12-20", "2026-12-07", "lately"), ("2026-12-20", "2026-12-06", "longer"),
    ("2027-01-01", "2026-12-21", "lately"), ("2027-01-01", "2026-12-20", "longer"),
    ("2026-12-24", "2026-12-25", "lately"), ("2026-12-24", "2025-12-24", "longer")]]

CODE_CASES = [{"typed": t, "code": c} for t, c in [
    ("7K3QX-9MZ2T", "7K3QX9MZ2T"), ("7k3qx9mz2t", "7K3QX9MZ2T"), ("  7k3q x-9mz2 t\n", "7K3QX9MZ2T"), ("OIL00-11111", "0110011111"),
    ("7K3QX-9MZ2", None), ("7K3QX-9MZ2TT", None), ("7K3QX-9MZ2U", None), ("7K3QX_9MZ2T", None), ("", None)]]

# What `quis team …` prints with --json: the app reads the first four, aam-pi the last.
_ROW_YOU = [{"kind": k, "on": k != "phones", "by": "team" if k == "emails" else "you" if k == "phones" else "quis"} for k in KINDS]
COMMANDS: dict = {
    "status": {"v": 1, "joined": True, "name": "Jane's laptop", "version": V2, "heard_at": "2026-12-24T07:58:12Z", "problem": None,
               "always": ["secrets", "attacks"], "pii": _ROW_YOU, "hold_when_failing": {"on": True, "by": "team"}, "team_words": 2,
               "numbers": {"team": True, "here": True, "told_on": "2026-12-20", "last": _COUNTS}, "state": "on",
               "say": [{"id": f"changed-{V2}", "text": CHANGE_CASES[1]["says"]}]},
    "status_in_no_team": {"v": 1, "joined": False},
    # `say` is there only while there is something to say: that the gate took this computer out.
    "status_after_a_removal": {"v": 1, "joined": False, "say": [{"id": "removed", "text": REMOVED_SENTENCE}]},
    "status_with_a_problem": {"v": 1, "joined": True, "name": "Jane's laptop", "version": None, "heard_at": None, "problem": "copy_bad",
                              "always": ["secrets", "attacks"], "pii": [], "hold_when_failing": None, "team_words": None,
                              "numbers": {"team": False, "here": True, "told_on": None, "last": None}, "state": "on", "say": []},
    # `cloud`: null for ours; else the address that was asked, which the person has to see before they say yes.
    "plan": {"v": 1, "ok": True, "pii": ["emails"], "hold_when_failing": True, "words": 2, "numbers": True, "say": NUMBERS_SENTENCE, "cloud": None},
    "plan_from_elsewhere": {"v": 1, "ok": True, "pii": [], "hold_when_failing": False, "words": 0, "numbers": False, "say": None,
                            "cloud": "https://gate.example.com"},
    # `say` once more, by itself: what quis kept of the team is gone, and nobody left it here.
    "status_after_a_loss": {"v": 1, "joined": False, "say": [{"id": "gone", "text": GONE_SENTENCE}]},
    "done": {"v": 1, "ok": True, "changed": True},
    # `note` is there only after `leave`, when the person has more to know: show it.
    "done_with_a_note": {"v": 1, "ok": True, "changed": True,
                         "note": "Our cloud didn't answer, so your admin still sees this computer until they remove it."},
    "refused": {"v": 1, "ok": False, "code": "yours_no_more", "reason": "Your team has phone numbers on for everyone."},
    # cant_join: this quis can't join a team (it carries no key), the team's guardrails need a newer one, or how it was started
    # would leave the person shut out or half in it (sudo, XDG_CONFIG_HOME): `reason` says it.
    "refused_codes": ["not_joined", "already_joined", "cant_join", "invalid_code", "too_many_computers", "no_plan", "unreachable", "agent", "yours_no_more",
                      "hybrid", "not_written"],
    "say_ids": ["joined", "numbers", "changed-<version>", "removed", "gone"],
    # After `join --yes` (joined_on 2026-12-19, in that year).
    "say_joined": {"id": "joined", "text": JOINED_SENTENCE},
    "by": ["team", "you", "quis"],
    "engine_protocol": "aam-team/1",
    "engine": {"v": 1, "joined": True, "version": V2, "problem": None, "prompts": "checked", "signals_off": ["sensitive.phone"], "fail_mode": "closed",
               "judge_tools": "mcp", "words": [FALCON, ACME], "say": [{"id": "numbers", "text": NUMBERS_SENTENCE}]},
    # `reason` is there only with `prompts: refused`: the sentence that every send is refused with.
    "engine_refused": {"v": 1, "joined": True, "version": None, "problem": "copy_bad", "prompts": "refused", "signals_off": [], "fail_mode": "closed",
                       "judge_tools": "mcp", "words": [], "say": [],
                       "reason": "Nothing is sent until you run quis team: this computer's copy of your team's guardrails is damaged."},
    "engine_in_no_team": {"v": 1, "joined": False},
}

FILES = {
    "folder": "team", "folder_mode": "0700", "file_mode": "0600",
    "joined": "joined.json", "key": "key", "copy": "guardrails.json", "state": "state.json",
    "joined_example": compact({"v": 1, "computer_id": "c5b0a1de-93f4-4d7f-8f0e-6a2d1c9b7e33", "team": TEAM, "name": "Jane's laptop",
                               "url": "https://api.archangelmichael.app", "joined_on": "2026-12-19", "off": ["phones"], "numbers": True}) + "\n",
    "state_example": compact({"v": 1, "heard_at": "2026-12-24T07:58:12Z", "told_on": "2026-12-20", "counted_through": "2026-12-23",
                              "last": _COUNTS, "said": [f"changed-{V1}"], "changed": None}) + "\n",
}

DESCRIPTION = (
    "A team's guardrails on a person's computer, and the team's numbers (docs/aam-plugin.md). "
    "The gate writes and signs a document, quis takes it, the stricter of the team's and the person's own settings holds, and once a "
    "day quis sends counts that the gate adds up. Who runs what: the gate document_cases, version_cases, gate_cases, close_cases, "
    "seen_cases, code_cases; quis take_cases, start_cases, answer_cases, win_cases, change_cases, state_cases, report_cases, sync_cases, "
    "due_cases, code_cases, files, commands; aam-pi and the app commands (they never read quis's folder themselves). "
    "keys: test keys, which no release may trust; a signature is Ed25519 over signature_domain and the document's bytes, checked strictly. "
    "document_cases: the exact text the gate writes and the answer that carries it (Ed25519 is deterministic: the signature is that one). "
    "take_cases: what quis does with an answer, `have` being the document in force (null: none yet) and `team` the team it joined; refused "
    "changes nothing, and `gate_now_ms` is the gate's clock, by the answer's `Date`. start_cases: what a program that checks prompts does at "
    "its start, `copy` being the text of files.copy. answer_cases: "
    "what a sync's final answer means, after its retries (status null: none came). win_cases: the settings in force; signals_off is what the engine "
    "finds and leaves alone. change_cases: the one line after a change. report_cases: a finished day's report from its sums, byte for byte. sync_cases: "
    "a sync's body, byte for byte. due_cases: which day's report goes with the next sync. gate_cases: what the gate does with a report. "
    "close_cases: when the team's sum is closed. commands: what quis team prints with --json."
)


def vectors() -> dict:
    return {
        "description": DESCRIPTION,
        "limits": {"format": FORMAT, "document_bytes": MAX_DOCUMENT_BYTES, "words": MAX_WORDS, "word_bytes": MAX_WORD_BYTES,
                   "max_version": MAX_VERSION, "checked": MAX_CHECKED, "count": MAX_COUNT, "report_bytes": REPORT_BYTES,
                   "oldest_day": OLDEST_DAY, "version_ahead_seconds": AHEAD_SECONDS, "settle_seconds": SETTLE_SECONDS, "state_after_seconds": STATE_AFTER_SECONDS,
                   "min_people": MIN_PEOPLE, "sync_seconds": SYNC_SECONDS, "code_minutes": CODE_MINUTES},
        "vocabulary": {"pii": [{"kind": k, "name": n, "signals": s, "categories": c} for k, n, s, c in PII], "always": ["secrets", "attacks"],
                       "masked": MASKED, "states": STATES, "refusals": REFUSALS, "problems": PROBLEMS},
        "numbers_sentence": NUMBERS_SENTENCE,
        "signature_domain": DOMAIN.decode(),
        "keys": [{"seed_hex": s.hex(), "public_hex": ed25519_public(s).hex(), "id": key_id(ed25519_public(s))} for s in (TEST_SEED, SECOND_SEED)],
        "team": TEAM,
        "document_cases": DOCUMENT_CASES, "take_cases": TAKE_CASES, "start_cases": START_CASES, "answer_cases": ANSWER_CASES,
        "version_cases": VERSION_CASES, "win_cases": WIN_CASES, "change_cases": CHANGE_CASES, "state_cases": STATE_CASES,
        "report_cases": REPORT_CASES, "sync_cases": SYNC_CASES, "due_cases": DUE_CASES, "gate_cases": GATE_CASES, "close_cases": CLOSE_CASES,
        "seen_cases": SEEN_CASES, "code_cases": CODE_CASES, "files": FILES, "commands": COMMANDS,
    }


def verify(recorded: list[str]) -> None:
    """Every case against the rules above. `recorded`: the categories quis counts (activity.json's `masked`)."""
    # RFC 8032 §7.1, test 2.
    seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    assert ed25519_public(seed).hex() == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    assert ed25519_sign(seed, b"\x72").hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    # Everything quis counts has its place in a report, but for an own word.
    assert set(recorded) - set(CATEGORY_TO_MASKED) == {"CUSTOM"} and set(CATEGORY_TO_MASKED) <= set(recorded)
    for c in DOCUMENT_CASES:
        doc, why = open_signed(c["answer"], KEYS)
        assert doc is not None and why is None and not doc["update"], c["name"]
        assert document(doc["team"], doc["version"], doc["pii"], doc["hold_when_failing"], doc["numbers"], doc["words"]) == c["document"], c["name"]
    for c in TAKE_CASES:
        got = take(TEAM, c["have"], c["answer"], KEYS, c["gate_now_ms"])
        assert got == {"take": c["take"], "why": c["why"]}, (c["name"], got)
    assert {c["why"] for c in TAKE_CASES} == {None, *REFUSALS} - {"too_large"}
    huge = _answer(_as(words=[{"value": "x", "category": "ORG", "note": "y" * MAX_DOCUMENT_BYTES}]))
    assert take(TEAM, BASE, huge, KEYS, V3) == {"take": "refused", "why": "too_large"}
    # The largest document the gate can write fits: every byte of every word escaped to six.
    most = document(TEAM, MAX_VERSION, KINDS, True, True, [{"value": "\u0001" * MAX_WORD_BYTES, "category": "C" * MAX_WORD_BYTES}] * MAX_WORDS)
    assert len(most.encode()) <= MAX_DOCUMENT_BYTES
    for c in START_CASES:
        assert start(c["joined"], c["copy"], KEYS) == c["expected"], (c["name"], start(c["joined"], c["copy"], KEYS))
    for c in WIN_CASES:
        assert who_wins(c["team"], c["own"]) == c["expected"], (c["name"], who_wins(c["team"], c["own"]))
        if c["team"] is not None:
            floor = who_wins(c["team"], {**c["own"], "off": []})
            assert floor["signals_off"] == [] and set(c["team"]["pii"]).isdisjoint(c["expected"]["off"]), c["name"]
    for c in CHANGE_CASES:
        assert changed(c["before"], c["after"], c["off"]) == c["says"], (c["name"], changed(c["before"], c["after"], c["off"]))
    for c in STATE_CASES:
        assert state(c["now"], c["failing_since"], c["paused_since"], c["folders_off"]) == c["state"], c
    for c in REPORT_CASES:
        got = report(c["day"], c["sums"])
        assert (None if got is None else compact(got)) == c["counts"], (c["name"], got)
        assert c["counts"] is None or gate_takes("2026-12-24", "2026-12-01", "2026-12-01", None, json.loads(c["counts"]))["counts"] == "taken", c["name"]
    fullest = {"day": "2026-12-23", "checked": MAX_CHECKED, "masked": dict.fromkeys(MASKED, MAX_COUNT), "removed": MAX_COUNT, "blocked": MAX_COUNT}
    assert len(sync_body(MAX_VERSION, "9" * 32, "failing", fullest)) <= REPORT_BYTES
    for c in DUE_CASES:
        got = due(c["now"], c["team_numbers"], c["own_numbers"], c["told_on"], c["counted_through"], c["checked"])
        assert got == c["day"], (c["name"], got)
    for c in GATE_CASES:
        got = gate_takes(c["today"], c["joined_on"], c["numbers_since"], c["counted_through"], c["report"])
        assert got == c["expected"], (c["name"], got)
    for c in CLOSE_CASES:
        assert close(c["evenings"]) == c["closed"], (c["name"], close(c["evenings"]))
    for c in SEEN_CASES:
        assert seen(c["today"], c["seen_on"]) == c["seen"], c
    for c in CODE_CASES:
        assert typed_code(c["typed"]) == c["code"], (c, typed_code(c["typed"]))
