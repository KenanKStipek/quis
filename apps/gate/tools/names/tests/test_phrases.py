"""The entity phrase list (second look): label shape, the name and alias rules, and row parsing.
Synthetic rows only; no query runs."""

from pathlib import Path

from names_lexicon import phrases

TOOL = Path(__file__).resolve().parents[1]


def test_words_read_a_label_as_the_detector_reads_text() -> None:
    assert phrases.words("Harry Potter") == ["harry", "potter"]
    assert phrases.words("Valentine's Day") == ["valentine", "day"]
    assert phrases.words("Myers–Briggs Type Indicator") == ["myers-briggs", "type", "indicator"]
    assert phrases.words("Mrs. Harris Goes to Paris") == ["mrs", "harris", "goes", "to", "paris"]
    assert phrases.words("Ben & Jerry's") == ["ben", "jerry"]
    assert phrases.words("Nueva York") == ["nueva", "york"]
    assert phrases.words("Gerónimo Stilton") == ["geronimo", "stilton"]
    # A subtitle is cut; a hyphenated word alone counts; a single word does not.
    assert phrases.words("Star Wars: Episode IV") == ["star", "wars"]
    assert phrases.words("Mercedes-Benz") == ["mercedes-benz"]
    assert phrases.words("Linux") is None
    # Digits, other punctuation and more than eight words are not read.
    assert phrases.words("Apollo 13") is None
    assert phrases.words("Hunter × Hunter") is None
    assert phrases.words("a b c d e f g h i") is None


def test_name_and_person_shape_rules() -> None:
    given = frozenset({"ian", "harry", "homer"})
    names = given | frozenset({"curtis", "potter", "simpson", "mellon", "carnegie", "floyd"})
    honorifics = frozenset({"doctor", "don"})
    assert phrases.name_word(["pink", "floyd"], names, honorifics)
    assert phrases.name_word(["doctor", "who"], names, honorifics)
    assert phrases.name_word(["mercedes-floyd"], names, honorifics)
    assert not phrases.name_word(["star", "wars"], names, honorifics)
    assert phrases.person_shaped(["ian", "curtis"], given, names)
    assert phrases.person_shaped(["homer", "j", "simpson"], given, names)
    assert not phrases.person_shaped(["carnegie", "mellon"], given, names)
    assert not phrases.person_shaped(["harry", "potter", "and", "the", "stone"], given, names)


def test_rows_carry_label_or_alias(tmp_path: Path) -> None:
    path = tmp_path / "work_en.tsv"
    path.write_text(
        "?item\t?sl\t?l\t?t\n"
        '<http://www.wikidata.org/entity/Q1>\t90\t"Harry Potter"@en\t"label"\n'
        '<http://www.wikidata.org/entity/Q2>\t"12"^^<http://www.w3.org/2001/XMLSchema#int>\t"Ian Curtis"@en\t"alias"\n'
        "not a row\n",
        encoding="utf-8",
    )
    rows = list(phrases.read_slice(path, "work"))
    assert [(r.item, r.sitelinks, r.text, r.alias) for r in rows] == [
        ("Q1", 90, "Harry Potter", False),
        ("Q2", 12, "Ian Curtis", True),
    ]


def test_honorifics_come_from_the_detector_lists() -> None:
    honorifics = phrases.honorifics_of(TOOL.parents[1] / "gate-core" / "src" / "names" / "lists.rs")
    assert {"mr", "mrs", "doctor", "herr", "don"} <= honorifics
    assert "jennifer" not in honorifics


def test_query_templates_fill_their_slots() -> None:
    text = (TOOL / "queries" / "entity_phrases.rq").read_text()
    q = phrases.query_text(text, "de", ("Q1", "Q2"))
    assert "VALUES ?class { wd:Q1 wd:Q2 }" in q and "@de@rdfs:label" in q and "{" + "LANG}" not in q
    assert f">= {phrases.MIN_SITELINKS})" in q


def fake_detector(tmp: Path) -> Path:
    """A stand-in for names_eval --emit-spans: every carrier sentence gets one span over its whole text."""
    script = tmp / "detector.py"
    script.write_text(
        "import json, sys\n"
        "out, items = sys.argv[2], sys.argv[3]\n"
        "with open(out, 'w', encoding='utf-8') as f:\n"
        "    for line in open(items, encoding='utf-8'):\n"
        "        r = json.loads(line)\n"
        "        f.write(json.dumps({'id': r['id'], 'spans': [[0, len(r['text'].encode())]]}) + '\\n')\n",
        encoding="utf-8",
    )
    wrapper = tmp / "detector"
    wrapper.write_text(f'#!/bin/sh\nexec python3 {script} "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)
    return wrapper


def slice_rows(rows: list[tuple[str, int, str, str, str]]) -> str:
    """(item, sitelinks, text, lang, label|alias) rows as a cached QLever slice."""
    body = "".join(
        f'<http://www.wikidata.org/entity/{i}>\t{sl}\t"{t}"@{lang}\t"{kind}"\n' for i, sl, t, lang, kind in rows
    )
    return "?item\t?sl\t?l\t?t\n" + body


def test_an_item_that_is_a_human_or_a_wikimedia_page_is_never_a_phrase(tmp_path: Path) -> None:
    """Humans named after someone carry P138 and came back as "eponyms"; their aliases
    ("George Bush Sr", "J. Q. Adams") passed the main-label and person-shape tests and hid real people."""
    out = tmp_path / "wikidata_phrases"
    out.mkdir()
    for kind in (*phrases.CATEGORIES, "eponym", "human"):
        for lang in phrases.LANGS:
            (out / f"{kind}_{lang}.tsv").write_text(slice_rows([]), encoding="utf-8")
    (out / "eponym_en.tsv").write_text(
        slice_rows(
            [
                ("Q207", 200, "George Bush Sr", "en", "alias"),  # a human (Q207 is in the human slice)
                ("Q11806", 150, "J. Q. Adams", "en", "alias"),  # a human, an alias that is not person-shaped
                ("Q9999", 120, "Kalman Filter Theory", "en", "label"),  # an eponym that is no human: kept
                ("Q9998", 110, "E. Rutherford Prize", "en", "label"),  # no human item; its key is a human's alias
            ]
        ),
        encoding="utf-8",
    )
    (out / "work_en.tsv").write_text(
        slice_rows(
            [
                ("Q46751", 90, "Harry Potter", "en", "label"),
                (phrases.INTERNAL_ITEMS[0][0], 193, "Munro Kalman Lopez", "en", "label"),  # a Wikimedia-internal page
            ]
        ),
        encoding="utf-8",
    )
    (out / "human_en.tsv").write_text(
        slice_rows(
            [
                ("Q207", 300, "George W. Bush", "en", "label"),
                ("Q11806", 150, "John Quincy Adams", "en", "label"),
                # A human's alias counts too ("President Bush", "E. Rutherford").
                ("Q9123", 174, "E. Rutherford Prize", "en", "alias"),
            ]
        ),
        encoding="utf-8",
    )
    given = frozenset({"george", "harry", "john", "munro"})
    names = given | frozenset({"bush", "adams", "potter", "kalman", "lopez", "rutherford"})
    kept, counts = phrases.build(tmp_path, given, names, frozenset({"mr"}), fake_detector(tmp_path), 1)
    keys = [k for k, _, _, _ in kept]
    assert keys == ["kalman filter theory", "harry potter"]  # by sitelinks
    assert counts["not_a_human_or_internal_item"] == 3
    assert {"Q207", "Q11806"} <= phrases.human_items(tmp_path / "wikidata_phrases")


def test_the_queries_exclude_humans_and_wikimedia_pages() -> None:
    for name in ("entity_phrases", "eponym_phrases"):
        text = (TOOL / "queries" / f"{name}.rq").read_text()
        assert "FILTER NOT EXISTS { ?item wdt:P31 wd:Q5 }" in text, name
        for page_class, _ in phrases.INTERNAL_CLASSES:
            assert f"wd:{page_class}" in text, (name, page_class)
