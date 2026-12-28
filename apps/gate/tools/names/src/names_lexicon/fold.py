"""Key folding, the same as `gate-core/src/names/lexicon.rs::fold`.

NFD, combining marks dropped, Unicode lowercase, `ß` → `ss`, `’` → `'`. "José" and "Jose", or
"Müller" and "Muller", fold to one key. The Rust side has a test with the same cases
(tests/test_fold.py mirrors it), so the two cannot drift silently.
"""

import unicodedata

APOSTROPHES = {"\u2019": "'", "\u02bc": "'"}


def fold(text: str) -> str:
    out = []
    for ch in unicodedata.normalize("NFD", text):
        if unicodedata.category(ch).startswith("M"):
            continue
        ch = APOSTROPHES.get(ch, ch)
        out.append(ch.lower())
    return "".join(out).replace("ß", "ss")


def is_latin_letter(ch: str) -> bool:
    return ch.isalpha() and "LATIN" in unicodedata.name(ch, "")


def name_parts(label: str) -> list[str]:
    """The single-token keys a source label contributes: the label split at spaces and hyphens,
    lowercase particles dropped, each part folded. A part must be Latin letters with at most an
    inner apostrophe (O'Brien), at least two letters. Nothing else is a key."""
    parts = []
    for word in label.replace("-", " ").split():
        if word in PARTICLES:
            continue
        key = fold(word)
        letters = key.replace("'", "")
        if len(letters) < 2 or not all(is_latin_letter(c) for c in letters):
            continue
        if key.startswith("'") or key.endswith("'") or "''" in key:
            continue
        parts.append(key)
    return parts


# Lowercase particles: never keys on their own.
PARTICLES = frozenset("van von der den de del della di da du des la le y e bin ibn al el dos das zu ten ter".split())
