"""Flag derivation from Ngram counts and Wikidata Lexemes (build.py), on tiny synthetic inputs."""

from pathlib import Path

from names_lexicon.build import ngram_flags, sentence_start_flags

TOTALS = {"en": 1_000_000_000, "de": 1_000_000_000, "es": 1_000_000_000, "fr": 1_000_000_000}
EN, DE, FR, NOUN, ADJ, PROPN = "Q1860", "Q188", "Q150", "Q1084", "Q34698", "Q147276"


def counts(tmp: Path, rows: list[tuple[str, str, int, int]]) -> Path:
    path = tmp / "ngram_counts.tsv"
    path.write_text(
        "lang\tkey\tlower\ttitle\tcaps\n" + "".join(f"{lg}\t{k}\t{lo}\t{ti}\t0\n" for lg, k, lo, ti in rows)
    )
    return path


def lexemes(tmp: Path, rows: list[tuple[str, str, str]]) -> Path:
    path = tmp / "wikidata_lexemes.tsv"
    wd = "<http://www.wikidata.org/entity/{}>"
    path.write_text(
        "?lang\t?category\t?lemma\n" + "".join(f'{wd.format(lg)}\t{wd.format(c)}\t"{lemma}"\n' for lg, c, lemma in rows)
    )
    return path


def test_sentence_start_flags_need_a_word_sense_and_lowercase_use(tmp_path: Path) -> None:
    ngram = counts(
        tmp_path,
        [
            ("en", "frank", 870, 9130),  # 8.7% lowercase, 0.87 per million: under W_en's 10%
            ("fr", "marguerite", 380, 19620),  # 1.9%
            ("en", "john", 600, 99400),  # 0.6%: lowercase use is noise
            ("en", "jennifer", 400, 19600),  # 2%, but no English lexeme
            ("en", "tiny", 10, 90),  # 10% but 0.01 per million: too rare
            ("en", "mark", 4000, 6000),  # W_en already
        ],
    )
    lex = lexemes(
        tmp_path,
        [
            (EN, ADJ, "frank"),
            (FR, NOUN, "marguerite"),
            (EN, NOUN, "john"),
            (EN, PROPN, "jennifer"),
            (EN, NOUN, "tiny"),
            (EN, NOUN, "mark"),
            (EN, NOUN, "Marguerite"),  # a capitalised English lemma is no everyday word
        ],
    )
    keys = {"frank", "marguerite", "john", "jennifer", "tiny", "mark"}
    w = ngram_flags(ngram, TOTALS, keys)
    s = sentence_start_flags(lex, ngram, TOTALS, keys, w)
    assert s == {"frank": {"S_en"}, "marguerite": {"S_fr"}}
    assert w == {"mark": {"W_en"}}


def test_sentence_start_flags_read_german_nouns_and_every_language(tmp_path: Path) -> None:
    ngram = counts(tmp_path, [("de", "frank", 300, 9700), ("en", "frank", 870, 9130)])
    lex = lexemes(tmp_path, [(DE, ADJ, "frank"), (EN, ADJ, "frank")])
    assert sentence_start_flags(lex, ngram, TOTALS, {"frank"}, {}) == {"frank": {"S_en", "S_de"}}


def test_first_level_divisions_count_only_in_large_countries(tmp_path: Path) -> None:
    """PLACE from GeoNames: an admin1 unit is a region in a large country, but a parish or
    municipality in a small one (Isle of Man "Michael", Cabo Verde "Paul")."""
    import zipfile

    from names_lexicon.build import place_keys

    cities = tmp_path / "cities.zip"
    with zipfile.ZipFile(cities, "w") as z:
        row = ["1", "Bigtown", "Bigtown"] + [""] * 4 + ["PPL"] + [""] * 6 + ["2000000"]
        z.writestr("cities15000.txt", "\t".join(row) + "\n")
    countries = tmp_path / "countryInfo.txt"
    header = "#ISO\tISO3\tISO-Numeric\tfips\tCountry\tCapital\tArea\tPopulation\n"
    countries.write_text(
        header
        + "US\tUSA\t840\tUS\tUnited States\tWashington\t1\t327167434\n"
        + "IM\tIMN\t833\tIM\tIsle of Man\tDouglas\t1\t84077\n"
    )
    admin1 = tmp_path / "admin1.txt"
    admin1.write_text("US.VA\tVirginia\tVirginia\t6254928\nIM.9782185\tMichael\tMichael\t9782185\n")
    places = place_keys(cities, countries, admin1, set())
    assert {"bigtown", "washington", "douglas", "virginia"} <= places
    assert "michael" not in places
