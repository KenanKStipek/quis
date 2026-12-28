"""The one-pass scan (`Keys.matches`, an automaton over every key) finds exactly what trying
`match_at` at every position finds, on random dictionaries with long periodic keys, their prefixes and overlaps."""

from __future__ import annotations

from archangel_aam.scan import Keys, find_matches, match_at, ordered_keys, scan_replace

LONG_KEY = 64  # the length (scalar values) the random long periodic keys run past


def _lcg(seed: int):
    state = [seed]

    def next_(n: int) -> int:
        state[0] = (state[0] * 6364136223846793005 + 1442695040888963407) % 2**64
        return (state[0] >> 33) % n

    return next_


def _by_positions(keys: list[str], text: str) -> list[tuple[int, str]]:
    """The scan as `match_at` at every position, left to right."""
    found: list[tuple[int, str]] = []
    pos = 0
    while pos < len(text):
        key = match_at(text, pos, keys)
        if key is None:
            pos += 1
        else:
            found.append((pos, key))
            pos += len(key)
    return found


def test_the_one_pass_scan_matches_trying_every_position():
    nxt = _lcg(7)
    alphabet = ["a", "b", " ", "@", "é", "_", "-", "東", "😀", "\\", "n"]

    def word(n: int) -> str:
        return "".join(alphabet[nxt(len(alphabet))] for _ in range(n))

    for _ in range(1_000):
        keys: list[str] = []
        for _ in range(1 + nxt(6)):
            # A short word, or a long periodic one (a unit repeated past LONG_KEY, maybe with a tail), and maybe a
            # longer key at the same start or one that ends with it.
            if nxt(2) == 0:
                keys.append(word(1 + nxt(4)))
                continue
            long = (word(1 + nxt(3)) * LONG_KEY)[: LONG_KEY + nxt(8)] + word(nxt(2))
            keys.append(long)
            pick = nxt(3)
            if pick == 1:
                keys.append(long + word(1 + nxt(3)))
            if pick == 2:
                keys.append(word(1 + nxt(3)) + long)
        # Text made of keys, their prefixes and noise, so long keys occur, overlap and nearly occur.
        text = ""
        for _ in range(nxt(8)):
            key = keys[nxt(len(keys))]
            pick = nxt(3)
            text += key if pick == 0 else key[: nxt(len(key) + 1)] if pick == 1 else word(nxt(4))
        dictionary = {k: f"K_{i + 1}" for i, k in enumerate(keys)}
        found = Keys(dictionary).matches(text)
        assert found == _by_positions(ordered_keys(dictionary), text), (keys, text)
        assert find_matches(text, dictionary) == [k for _, k in found]
        expected = "".join(
            [text[(found[i - 1][0] + len(found[i - 1][1])) if i else 0 : p] + dictionary[k] for i, (p, k) in enumerate(found)]
        ) + text[(found[-1][0] + len(found[-1][1])) if found else 0 :]
        assert scan_replace(text, dictionary) == expected
