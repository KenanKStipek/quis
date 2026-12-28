"""Key folding. gate-core's `names::lexicon` tests use the same cases (FOLD_CASES there), so the
build tool and the detector cannot fold differently without one of the two suites failing."""

from names_lexicon.build import literal
from names_lexicon.fold import fold, name_parts

FOLD_CASES = [
    ("José", "jose"),
    ("Jose", "jose"),
    ("Müller", "muller"),
    ("MÜLLER", "muller"),
    ("Strauß", "strauss"),
    ("O’Brien", "o'brien"),
    ("O'Brien", "o'brien"),
    ("Ñúñez", "nunez"),
    ("Zoë", "zoe"),
    ("Łukasz", "łukasz"),
    ("İlker", "ilker"),
]


def test_fold() -> None:
    for text, key in FOLD_CASES:
        assert fold(text) == key, text


def test_name_parts() -> None:
    assert name_parts("JEAN-PIERRE") == ["jean", "pierre"]
    assert name_parts("van Beethoven") == ["beethoven"]
    assert name_parts("García López") == ["garcia", "lopez"]
    assert name_parts("Владимир") == []
    assert name_parts("李明") == []
    assert name_parts("J") == []
    assert name_parts("O'Brien") == ["o'brien"]
    assert name_parts("'t Hooft") == ["hooft"]


def test_qlever_literals() -> None:
    assert literal('"Müller"') == "Müller"
    assert literal('"a\\"b"') == 'a"b'
    assert literal('"x\\\\"') == "x\\"
