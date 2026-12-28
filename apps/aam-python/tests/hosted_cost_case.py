"""One cost case of `test_hosted_cost.py`, in a process of its own so the test can stop it at its budget: builds the
case, prints `ready`, runs `merge`, then prints `{"s", "keys", "output"}`. With `scale <small> <large>`: builds both,
prints `ready`, merges each once to warm up, then five times each, interleaved, timed by the process's CPU clock
(what the merge costs, whatever else the machine runs), then prints `{"small": [s...], "large": [s...]}`.

    python hosted_cost_case.py <case> [honest-case.json]
    python hosted_cost_case.py scale <case> <case>

A case: `coverage:<bytes>`, `renumbering:<pieces>:<words>`, `members:<words>`, `alignments:<pieces>:<bytes>`,
`work:<pieces>:<bytes>`, `prefixes:<pieces>:<bytes>`, `originals:<bytes>`, `originals-false-starts:<chars>`,
`originals-accepted:<pieces>:<bytes>`, `markers:<n>`, `probes:<count>`, `probes-astral:<count>` or `honest`.
"""

from __future__ import annotations

import gc
import json
import math
import sys
import time

from archangel_aam import Action
from archangel_aam.hosted import (
    CENSOR_MARKER,
    HOSTED_CHUNK_CHARS,
    HOSTED_PROBE_CHARS,
    HostedError,
    HostedSignal,
    HostedVerdict,
    Judgment,
    Probe,
    merge,
    parse_result,
)


def _lcg(seed: int):
    """A seeded LCG, as aam-core's `hosted_cost.rs` (the same texts are not needed, only the same shape)."""
    state = [seed]

    def next_(n: int) -> int:
        state[0] = (state[0] * 6364136223846793005 + 1442695040888963407) % 2**64
        return (state[0] >> 33) % n

    return next_


def coverage(size: int):
    """Coverage: `size` unit spans on a piece of `size` bytes (every other byte, each reported twice), the output the piece."""
    nxt = _lcg(7)
    piece = "".join(chr(97 + nxt(26)) for _ in range(size))
    signals = tuple(HostedSignal(name, (2 * i, 2 * i + 1))
                    for i in range(len(piece) // 2) for name in ("pattern.ward.r1", "pattern.ward.r2"))
    verdict = HostedVerdict(Action.CENSOR, signals, piece, {}, "aam.document", "1")
    return Judgment(Action.ALLOW, (), piece, {}), [(piece, verdict)], []


def renumbering(count: int, size: int):
    """Renumbering: `count` pieces of `size` distinct words, each obfuscated as `PERSON_1`, ... under one span over its piece."""
    nxt = _lcg(11)
    seen: set[str] = set()
    pieces = []
    for _ in range(count):
        words: list[str] = []
        while len(words) < size:
            word = chr(65 + nxt(26)) + "".join(chr(97 + nxt(26)) for _ in range(4))
            if word not in seen:
                seen.add(word)
                words.append(word)
        piece = "".join(f"{w} " for w in words)
        output = "".join(f"PERSON_{n} " for n in range(1, len(words) + 1))
        mapping = {f"PERSON_{n}": w for n, w in enumerate(words, 1)}
        verdict = HostedVerdict(Action.OBFUSCATE, (HostedSignal("sensitive.person", (0, len(piece))),), output, mapping,
                                "aam.document", "1")
        pieces.append((piece, verdict))
    return Judgment(Action.ALLOW, (), "".join(p for p, _ in pieces), {}), pieces, []


def members(size: int):
    """Members: one piece of `size` distinct words, each obfuscated as `PERSON_1`, ... with one `sensitive.person` signal
    on its own word: the hosted keys' member categories are derived in time linear in the keys and the signals, never by
    comparing every key with every signal."""
    nxt = _lcg(13)
    seen: set[str] = set()
    words: list[str] = []
    while len(words) < size:
        word = chr(65 + nxt(26)) + "".join(chr(97 + nxt(26)) for _ in range(4))
        if word not in seen:
            seen.add(word)
            words.append(word)
    piece = "".join(f"{w} " for w in words)
    output = "".join(f"PERSON_{n} " for n in range(1, len(words) + 1))
    mapping = {f"PERSON_{n}": w for n, w in enumerate(words, 1)}
    signals = tuple(HostedSignal("sensitive.person", (6 * i, 6 * i + 5)) for i in range(len(words)))
    verdict = HostedVerdict(Action.OBFUSCATE, signals, output, mapping, "aam.document", "1")
    return Judgment(Action.ALLOW, (), piece, {}), [(piece, verdict)], []


def alignments(count: int, size: int):
    """Alignments: `count` pieces of one repeated character, `size` bytes each, a unit span on every byte and an output
    of 7 of the character: the shape that held every alignment the censoring check's old bound allowed (8) open for
    every part."""
    piece = "a" * size
    signals = tuple(HostedSignal("pattern.ward.r1", (i, i + 1)) for i in range(size))
    verdict = HostedVerdict(Action.CENSOR, signals, "a" * 7, {}, "aam.document", "1")
    return Judgment(Action.ALLOW, (), piece * count, {}), [(piece, verdict)] * count, []


def work(count: int, size: int):
    """The censoring search at its work bound: `count` pieces of nested parts (`a`, `aa`, `aaa`, ... up to `size`
    bytes, one censor span over the piece, cut between parts), each with the longest output of `a`s that stays within
    the bound (found by bisection), so the check runs to the end reading the output at every position as deep as the
    longest part."""
    piece, cuts, k = "", [], 1
    while len(piece) + k <= size:
        piece += "a" * k
        cuts.append(len(piece))
        k += 1
    cuts.pop()
    signals = (HostedSignal("pattern.ward.r1", (0, len(piece))),
               *(HostedSignal("pattern.ward.r2", (c, c)) for c in cuts))

    def ok(n: int) -> bool:
        verdict = HostedVerdict(Action.CENSOR, signals, "a" * n, {}, "aam.document", "1")
        return not isinstance(merge(Judgment(Action.ALLOW, (), piece, {}), [(piece, verdict)]), HostedError)

    lo, hi = 0, len(piece)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if ok(mid) else (lo, mid - 1)
    assert lo > 0 and not ok(lo + 1), "no output at the bound"
    verdict = HostedVerdict(Action.CENSOR, signals, "a" * lo, {}, "aam.document", "1")
    return Judgment(Action.ALLOW, (), piece * count, {}), [(piece, verdict)] * count, []


def prefixes(count: int, size: int):
    """The censoring search reading every output marker deep: `count` pieces of `size` bytes, one censor span over the
    piece, cut at every character of a run of `x`s and then between every prefix (of length 1 to `longest`) of a stream
    of markers (`[`, `[R`, ...), each part censored to a marker. Each output marker's position is read as deep as the
    longest prefix; `longest` is the largest the work bound accepts (found by bisection, up to where longer prefixes
    leave fewer markers to read), so the check runs to the end."""
    def one(longest: int) -> tuple[str, HostedVerdict]:
        stream = CENSOR_MARKER * -(-longest // len(CENSOR_MARKER))
        xs = size - longest * (longest + 1) // 2
        piece, cuts = "x" * xs, list(range(1, xs + 1))
        for k in range(1, longest + 1):
            piece += stream[:k]
            cuts.append(len(piece))
        cuts.pop()
        signals = (HostedSignal("pattern.ward.r1", (0, len(piece))), *(HostedSignal("pattern.ward.r2", (c, c)) for c in cuts))
        return piece, HostedVerdict(Action.CENSOR, signals, CENSOR_MARKER * (xs + longest), {}, "aam.document", "1")

    def ok(longest: int) -> bool:
        piece, verdict = one(longest)
        return not isinstance(merge(Judgment(Action.ALLOW, (), piece, {}), [(piece, verdict)]), HostedError)

    lo, hi = 0, math.isqrt(2 * size // 3)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if ok(mid) else (lo, mid - 1)
    assert lo > 0 and not ok(lo + 1), "no answer at the bound"
    print(f"prefixes: the longest prefix within the bound is {lo}", file=sys.stderr)
    piece, verdict = one(lo)
    return Judgment(Action.ALLOW, (), piece * count, {}), [(piece, verdict)] * count, []


def originals(size: int):
    """Originals looked for in the piece: one piece of `size` random letters and digits, obfuscated under one span with
    a key for each 10-character stretch of its second half (`A_1 A_2 ...`, as many as a censoring's length allows), so
    each original is text of the piece only far into it. Refused (the output is no censoring), after every original is
    looked for."""
    nxt = _lcg(17)
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    piece = "".join(alphabet[nxt(len(alphabet))] for _ in range(size))
    stretches = list(dict.fromkeys(piece[at:at + 10] for at in range(size // 2, size - 10)))
    mapping = {f"A_{n}": original for n, original in enumerate(stretches, 1)}
    verdict = HostedVerdict(Action.OBFUSCATE, (HostedSignal("sensitive.person", (0, size)),), " ".join(mapping),
                            mapping, "aam.document", "1")
    return Judgment(Action.ALLOW, (), piece, {}), [(piece, verdict)], []


SYMBOLS = "!\"#$%&'()*+,-./:;<=>?@[\\]^`{|}~"  # ASCII punctuation but `_`: no word characters, none an `a`
ARROWS = "".join(chr(0x2190 + i) for i in range(31))  # U+2190 to U+21AE: no word characters
ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def originals_false_starts(size: int):
    """Originals that start where the piece's first half does, but only stand in its second: one piece of `size`
    characters, its first half `a`s, its second `a`s and arrows at random, obfuscated under one span with a key for each
    distinct stretch of two to six characters of the second half that starts with an `a` (21,550). Looking for each in
    the piece reads every `a` of the first half as a false start. Refused (the output is no censoring), after every
    original is looked for."""
    nxt = _lcg(19)
    piece = "a" * (size // 2) + "".join("a" if nxt(2) == 0 else ARROWS[nxt(len(ARROWS))] for _ in range(size // 2))
    stretches = list(dict.fromkeys(piece[at:at + n] for at in range(size // 2, size - 5) if piece[at] == "a"
                                   for n in range(2, 7)))
    mapping = {f"A_{n}": original for n, original in enumerate(stretches, 1)}
    verdict = HostedVerdict(Action.OBFUSCATE, (HostedSignal("sensitive.person", (0, len(piece.encode()))),),
                            " ".join(mapping), mapping, "aam.document", "1")
    return Judgment(Action.ALLOW, (), piece, {}), [(piece, verdict)], []


def originals_accepted(count: int, size: int):
    """The same false starts under an honest answer: `count` pieces of `size` characters, the first half `a`s (then a
    space), the second `size // 10` distinct four-character originals (an `a`, a symbol, two letters or digits), each
    followed by a space and obfuscated under a span of its own, so each is text of the piece, no word of it, only past
    the `a`s. Merged."""
    piece = output = "a" * (size // 2 - 1) + " "
    mapping: dict[str, str] = {}
    signals = []
    for i in range(size // 10):
        original = ("a" + SYMBOLS[i % len(SYMBOLS)] + ALNUM[i // len(SYMBOLS) % len(ALNUM)]
                    + ALNUM[i // (len(SYMBOLS) * len(ALNUM)) % len(ALNUM)])
        signals.append(HostedSignal("sensitive.person", (len(piece), len(piece) + 4)))
        piece += original + " "
        output += f"A_{i + 1} "
        mapping[f"A_{i + 1}"] = original
    verdict = HostedVerdict(Action.OBFUSCATE, tuple(signals), output, mapping, "aam.document", "1")
    return Judgment(Action.ALLOW, (), piece * count, {}), [(piece, verdict)] * count, []


def probes(count: int, astral: bool = False):
    """Probes read to the end: `count` probes of nested parts (`a`, `aa`, ... up to the probe's 4,000 characters), each
    with a pattern span across its cut and a name over all of it, cut between parts by empty sensitive spans, under an
    obfuscating verdict whose output is the longest run of `a`s the search over the sensitive spans takes within its
    work bound (found by bisection): every probe is read by a search at its bound, and none flags. Its `count + 1`
    pieces of 50,000 bytes are allowed. `astral`: the parts are of `𝒜` (four UTF-8 bytes), and the verdict carries as
    many sensitive spans as a verdict on the probe may carry signals (one per byte, 15,664), the cuts' repeated."""
    part = "𝒜" if astral else "a"
    width = len(part.encode())
    chars, cuts, k = 0, [], 1
    while chars + k <= 2 * HOSTED_PROBE_CHARS:
        chars += k
        cuts.append(chars * width)
        k += 1
    cuts.pop()
    text = part * chars
    size = chars * width
    spans = [("pattern.ward.r1", (0, size)), ("sensitive.person", (0, size))]
    empty = size - len(spans) if astral else len(cuts)
    spans += [("sensitive.person", (cuts[i % len(cuts)],) * 2) for i in range(empty)]
    signals = tuple(HostedSignal(name, span) for name, span in spans)
    piece = "x" * HOSTED_CHUNK_CHARS
    allowed = HostedVerdict(Action.ALLOW, (), piece, {}, "aam.document", "1")
    cut = chars // 2 * width

    def one(n: int, k: int):
        verdict = HostedVerdict(Action.OBFUSCATE, signals, part * n, {}, "aam.document", "1")
        return (Judgment(Action.ALLOW, (), piece * (k + 1), {}), [(piece, allowed)] * (k + 1),
                [(Probe(text, cut), verdict)] * k)

    def ok(n: int) -> bool:
        merged = merge(*one(n, 1))
        return isinstance(merged, Judgment) and merged.action is not Action.REJECT

    lo, hi = 0, chars
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if ok(mid) else (lo, mid - 1)
    assert lo > 0 and not ok(lo + 1), "no output at the bound"
    return one(lo, count)


def markers(n: int):
    """A run of `n` literal markers already in the text, a local placeholder, a name or a comma after each, under
    gate-core's honest answer: an entropy spike's censor over the run, the names in it obfuscated (so the output is a
    marker, then each name's placeholder and a marker)."""
    def name(i: int) -> str:
        return "Nm" + "".join(chr(97 + (i // 26 ** k) % 26) for k in range(4))

    piece = "header: "
    local_map: dict[str, str] = {}
    mapping: dict[str, str] = {}
    signals: list[HostedSignal] = []
    output = piece + CENSOR_MARKER
    start = len(piece)
    for i in range(n):
        piece += CENSOR_MARKER
        if i % 3 == 0:
            key = f"EMAIL_{len(local_map) + 1}"
            piece += key
            local_map[key] = f"ana{i}@example.com"
        elif i % 3 == 1:
            word, key = name(i), f"PERSON_{len(mapping) + 1}"
            piece += " "
            signals.append(HostedSignal("sensitive.person", (len(piece), len(piece) + len(word))))
            piece += f"{word} "
            output += key + CENSOR_MARKER
            mapping[key] = word
        else:
            piece += ", "
    signals.append(HostedSignal("statistical.entropy_spike", (start, len(piece))))
    piece += " tail\n"
    output += " tail\n"
    verdict = HostedVerdict(Action.OBFUSCATE, tuple(signals), output, mapping, "aam.document", "1")
    return Judgment(Action.OBFUSCATE, (), piece, local_map), [(piece, verdict)], []


def _verdict(wire: str) -> HostedVerdict:
    v = parse_result(wire)
    assert isinstance(v, HostedVerdict)
    return v


def honest(path: str):
    """An honest names document: gate-core's answers, as aam-core's cost test wrote them."""
    with open(path, encoding="utf-8") as f:
        c = json.load(f)
    local = c["local"]
    return (Judgment(Action(local["action"]), tuple(local["signals"]), local["output"], dict(local["map"])),
            [(p["text"], _verdict(p["wire"])) for p in c["pieces"]],
            [(Probe(p["text"], p["cut"]), _verdict(p["wire"])) for p in c["probes"]])


def build(spec: str, honest_case: str):
    """A case by name (see the top)."""
    kind, *n = spec.split(":")
    if kind == "coverage":
        return coverage(int(n[0]))
    if kind == "renumbering":
        return renumbering(int(n[0]), int(n[1]))
    if kind == "members":
        return members(int(n[0]))
    if kind == "alignments":
        return alignments(int(n[0]), int(n[1]))
    if kind == "work":
        return work(int(n[0]), int(n[1]))
    if kind == "prefixes":
        return prefixes(int(n[0]), int(n[1]))
    if kind == "originals":
        return originals(int(n[0]))
    if kind == "originals-false-starts":
        return originals_false_starts(int(n[0]))
    if kind == "originals-accepted":
        return originals_accepted(int(n[0]), int(n[1]))
    if kind == "markers":
        return markers(int(n[0]))
    if kind == "probes":
        return probes(int(n[0]))
    if kind == "probes-astral":
        return probes(int(n[0]), astral=True)
    if kind == "honest":
        return honest(honest_case)
    raise SystemExit(f"no cost case {spec}")


def timed(case) -> dict:
    """How long `case` takes to merge (s), and what it gives. The garbage collector waits, so the time is the merge's."""
    local, pieces, probes = case
    gc.collect()
    gc.disable()
    try:
        started = time.perf_counter()
        merged = merge(local, pieces, probes)
        took = time.perf_counter() - started
    finally:
        gc.enable()
    if isinstance(merged, HostedError):
        return {"s": took, "keys": -1, "output": "invalid"}
    return {"s": took, "keys": len(merged.map), "output": merged.action.value}


def cpu_timed(case) -> float:
    """The process's CPU time (s) `case` takes to merge, the garbage collector waiting."""
    local, pieces, probes = case
    gc.collect()
    gc.disable()
    try:
        started = time.process_time()
        merge(local, pieces, probes)
        return time.process_time() - started
    finally:
        gc.enable()


def main() -> None:
    if sys.argv[1] == "scale":
        small, large = build(sys.argv[2], ""), build(sys.argv[3], "")
        print("ready", flush=True)
        cpu_timed(small)
        cpu_timed(large)
        times: dict[str, list[float]] = {"small": [], "large": []}
        for _ in range(5):
            times["small"].append(cpu_timed(small))
            times["large"].append(cpu_timed(large))
        print(json.dumps(times), flush=True)
    else:
        case = build(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")
        print("ready", flush=True)
        print(json.dumps(timed(case)), flush=True)


if __name__ == "__main__":
    main()
