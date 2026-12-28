"""A map entry's member categories (docs/aam-plugin.md §4.5), derived in time linear in the text, the originals and the
terms: every member that comparing every entry with every signal and every term finds, and only more where one
category's spans partly overlap or the span texts pass their budget (as aam-core's `members.rs` tests)."""

from __future__ import annotations

from dataclasses import dataclass

from archangel_aam.members import UNKNOWN_TERM, in_term_form, members, signal_category, term_category


@dataclass(frozen=True)
class _Signal:
    name: str
    span: tuple[int, int] | None


def _by_comparison(text, signals, mapping, terms, hosted):
    """The members by comparing every entry with every signal and every term."""
    data = text.encode("utf-8", "surrogatepass")
    spans = []
    for s in signals:
        if not s.name.startswith("sensitive.") or s.span is None:
            continue
        category = UNKNOWN_TERM if s.name == "sensitive.custom_term" else signal_category(s.name)
        a, b = s.span
        if category is not None and 0 <= a < b <= len(data):
            spans.append((category, data[a:b].decode("utf-8", "surrogatepass")))
    out = {}
    for placeholder, original in mapping.items():
        found = {category for category, under in spans if original in under or under in original}
        named = {term_category(category) for value, category in terms if value and value in original}
        found |= named
        if named and not hosted and in_term_form(original):
            found.discard(UNKNOWN_TERM)
        found.discard(placeholder.rsplit("_", 1)[0])
        if found:
            out[placeholder] = tuple(sorted(found))
    return out


def _lcg(seed):
    state = [seed]

    def next_(n):
        state[0] = (state[0] * 6364136223846793005 + 1442695040888963407) % 2**64
        return (state[0] >> 33) % n

    return next_


_NAMES = ("sensitive.email", "sensitive.phone", "sensitive.person", "sensitive.secret.openai_key", "sensitive.custom_term",
          "sensitive.card", "pattern.ward.r1", "sensitive.iban", "sensitive.ssn", "sensitive.national_id")


def _case(nxt, disjoint):
    """A random case on a small alphabet (é and an emoji included); spans of one category disjoint or identical when
    `disjoint`."""
    alphabet = "ab é😀c"
    chars = [alphabet[nxt(len(alphabet))] for _ in range(1 + nxt(40))]
    text = "".join(chars)
    bounds = [0]
    for c in chars:
        bounds.append(bounds[-1] + len(c.encode()))

    def span():
        a, b = bounds[nxt(len(bounds))], bounds[nxt(len(bounds))]
        return min(a, b), max(a, b)

    def piece(a, b):
        return "".join(chars[bounds.index(a):bounds.index(b)])

    signals = []
    taken: dict[str, list[tuple[int, int]]] = {}
    for _ in range(nxt(8)):
        name = _NAMES[nxt(len(_NAMES))]
        a, b = span()
        mine = taken.setdefault(signal_category(name) or name, [])
        if disjoint and any((x, y) != (a, b) and a < y and x < b for x, y in mine):
            continue
        mine.append((a, b))
        signals.append(_Signal(name, None if nxt(10) == 0 else (a, b)))
    mapping = {}
    for k in range(1, nxt(6) + 1):
        a, b = span()
        original = "bé a" if nxt(4) == 0 else piece(a, b)
        mapping[f"{('EMAIL', 'PERSON', 'CODENAME', 'SECRET')[nxt(4)]}_{k}"] = original
    terms = [(piece(*span()), ("codename", "Project")[nxt(2)]) for _ in range(nxt(3))]
    return text, signals, mapping, terms


def test_the_linear_members_are_those_found_by_comparison_or_more():
    nxt = _lcg(5)
    equal = more = 0
    for round_ in range(10_000):
        disjoint = round_ % 2 == 0
        text, signals, mapping, terms = _case(nxt, disjoint)
        hosted = nxt(3) == 0
        fast = members(text, signals, mapping, terms, hosted)
        slow = _by_comparison(text, signals, mapping, terms, hosted)
        what = (text, signals, mapping, terms, hosted)
        if disjoint:
            assert fast == slow, what
        for placeholder, categories in slow.items():
            assert set(fast.get(placeholder, ())) >= set(categories), what
        if fast == slow:
            equal += 1
        else:
            more += 1
    assert more > 0 and equal > 5_000, (equal, more)


def test_past_the_span_texts_budget_every_category_of_a_span_no_longer_than_the_original_is_a_member():
    # A span of up to 3,000 bytes at every byte of a 6,000-byte text: about 15 MB of span texts.
    text = "".join(" " if i % 7 == 0 else "a" for i in range(6_000))
    signals = [_Signal("sensitive.person", (i, min(i + 3_000, len(text)))) for i in range(len(text))]
    signals += [_Signal("sensitive.email", (10, 15)), _Signal("sensitive.card", (20, 26)),
                _Signal("sensitive.phone", (0, 5_000))]
    mapping = {"ORG_1": "b" * 3_000, "ORG_2": "b" * 5}
    # The phone's 5,000 bytes are longer than either original, the card's 6 than ORG_2's 5.
    assert members(text, signals, mapping, (), True) == {"ORG_1": ("CARD", "EMAIL", "PERSON"),
                                                         "ORG_2": ("EMAIL", "PERSON")}
    # Within the budget, none of them lies in a run of b.
    assert members(text, signals[5_990:], mapping, (), True) == {}


def test_a_term_member_is_told_by_its_value_only_in_text_already_in_the_engines_term_form():
    assert in_term_form("project acme corp") and in_term_form("Zoë Möwe")
    assert not in_term_form("project acme \uff43orp") and not in_term_form("Zoe\u0308")
    # gate-core's removed characters, at each end of every range (as aam-core's test pins them).
    ranges = [(0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
              (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
              (0xFFA0, 0xFFA0), (0xFFF0, 0xFFFB), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
              (0xE0000, 0xE0FFF)]
    for first, last in ranges:
        for c in (first, last):
            assert not in_term_form(f"a{chr(c)}b"), hex(c)
    for c in (0x00AC, 0x00AE, 0x2010, 0x2028, 0xFFFC, 0xE1000):
        assert in_term_form(f"a{chr(c)}b"), hex(c)


def test_a_local_judgment_keeps_the_members_the_engine_reports() -> None:
    """The engine reports every member's category for each placeholder (its own included); a judgment keeps them beyond
    its own, sorted, and only where there are any. A term matched in another spelling beside one typed is exact."""
    from archangel_aam.engine import judge
    from archangel_aam.hosted import Judgment
    from archangel_aam.members import beyond_own

    assert beyond_own({"SECRET_1": ("PHRASE", "SECRET"), "EMAIL_1": ("EMAIL",), "ORG_1": ("ORG", "LAB", "LAB")}) == {
        "SECRET_1": ("PHRASE",), "ORG_1": ("LAB",)}
    terms = [("project acme", "PROJECT"), ("acme corp", "CODENAME")]
    for text in ("see project acme \uff43\uff4f\uff52\uff50 today", "see project acme co\u200brp today"):
        verdict = judge(text, "aam.user", terms)
        assert verdict.members == {"PROJECT_1": ("CODENAME", "PROJECT")}
        assert Judgment.of(verdict, text, terms).members == {"PROJECT_1": ("CODENAME",)}
    # Members are kept like the map: never in the verdict's repr.
    assert "CODENAME" not in repr(judge(terms[0][0] + " corp", "aam.user", terms))
