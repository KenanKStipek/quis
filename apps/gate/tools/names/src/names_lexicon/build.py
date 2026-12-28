"""Parse the pinned sources, assign frequency bands, derive the ambiguity and place flags, and
write the committed TSVs:

    given.tsv     key  band  sources   (S = SSA, I = INSEE, A = Statistik Austria, W = Wikidata)
    surnames.tsv  key  band  sources   (C = Census 2010, W = Wikidata)
    flags.tsv     key  flags          (comma-separated: W_en W_de W_es W_fr PLACE W_en_common
                                   S_en S_de S_es S_fr)

Keys are folded single tokens (fold.py). Only band 1 and 2 ship; rarer names are simply unknown
to the detector. A salted sample of Wikidata-only names is held out of the
lists for the template set's out-of-vocabulary pool, written to `heldout.tsv`.
"""

import csv
import hashlib
import io
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .fold import fold, name_parts

# Band thresholds. The best band across sources wins.
CUTOFFS: dict[str, object] = {
    "ssa_births": {"1": 100_000, "2": 5_000},
    "insee_births": {"1": 50_000, "2": 1_000},
    "statat_births": {"2": 300},
    # The name-detection design started at 30,000; cut to 10,000 for the wasm size budget (the
    # 30,000 / ≥ 20 lexicon compiled to a 381 KB FST, over the 320 KiB cap on its own).
    "census_rank": {"1": 5_000, "2": 10_000},
    "wikidata_given_humans": {"2": 50},
    # Design: ≥ 20; raised to ≥ 100 humans for the size budget (same lever, Wikidata first).
    "wikidata_family_humans": {"2": 100},
    # W_l (Ngram): the lowercase form is at least this share of lowercase + title-case uses...
    "ngram_lower_share": 0.10,
    # ...and at least this frequent (per million tokens, 1950-2019).
    "ngram_lower_per_million": 0.3,
    # W_en_common (ambiguous in every language): W_en and at least this frequent in English, or
    # at least half lowercase and at least the second rate ("hack", "boot"; not "ana", 0.41).
    "ngram_en_common_per_million": 5.0,
    "ngram_en_common_share": 0.5,
    "ngram_en_common_share_per_million": 1.0,
    # S_l (tightening round, 2026-10-05): a word of language l (a Wikidata Lexeme lemma that is no
    # proper noun) whose lowercase form is at least this share of its uses and at least
    # `ngram_lower_per_million` frequent. Ambiguous only where its capital is positional (a
    # sentence start): "Frank feedback" (8.7%), "Marguerite est une fleur" (fr 1.9%).
    "ngram_start_share": 0.01,
    # PLACE: cities of at least this population, plus every country, capital and first-level
    # division of a large country (below); cities from the second threshold up too, unless the
    # key is a band-1 given name.
    # City sections (GeoNames PPLX, e.g. a Bogota locality called Kennedy) never count.
    "place_min_population": 1_000_000,
    "place_min_population_non_given": 500_000,
    # First-level divisions count only in countries of at least this population (cue round,
    # 2026-10-05): GeoNames gives admin1 units no population, and in small countries and
    # territories they are parishes or municipalities ("Michael", Isle of Man; "Paul", Cabo
    # Verde; "Mary", Turkmenistan), not regions a text names on its own.
    "admin1_min_country_population": 10_000_000,
    # Held-out pool: Wikidata-only band-2 keys with sha256(salt + key) % 1000 < permille.
    "heldout_salt": "names-v1-heldout",
    "heldout_permille": 80,
}

SOURCE_CODES = {"ssa": "S", "census": "C", "insee": "I", "statat": "A", "wikidata": "W"}
GERMAN = "http://www.wikidata.org/entity/Q188"
NOUN = "http://www.wikidata.org/entity/Q1084"
LANGS = ("en", "de", "es", "fr")


@dataclass
class Counts:
    given: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))
    surname: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))

    def add(self, table: dict[str, dict[str, int]], key: str, source: str, value: int, best: str = "sum") -> None:
        row = table[key]
        if source not in row:
            row[source] = value
        elif best == "sum":
            row[source] += value
        elif best == "max":
            row[source] = max(row[source], value)
        else:  # min (ranks)
            row[source] = min(row[source], value)


def parse_ssa(path: Path, c: Counts) -> None:
    """SSA national data as CRAN's babynames package carries it (sources.py): one row per year,
    sex and name with the number of births."""
    import tarfile
    import tempfile
    import warnings

    import rdata

    with tarfile.open(path) as tar, tempfile.TemporaryDirectory() as tmp:
        member = tar.getmember("babynames/data/babynames.rda")
        tar.extract(member, tmp, filter="data")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # tibble classes read as data.frame
            frame = rdata.read_rda(str(Path(tmp) / member.name))["babynames"]
    for name, n in zip(frame["name"], frame["n"], strict=True):
        for key in name_parts(str(name)):
            c.add(c.given, key, "ssa", int(n))


def parse_census(path: Path, c: Counts) -> None:
    with zipfile.ZipFile(path) as z:
        rows = csv.DictReader(io.StringIO(z.read("Names_2010Census.csv").decode("ascii")))
        for row in rows:
            if row["name"] == "ALL OTHER NAMES":
                continue
            for key in name_parts(row["name"]):
                c.add(c.surname, key, "census", int(row["rank"]), best="min")


def parse_insee(path: Path, c: Counts) -> None:
    with zipfile.ZipFile(path) as z:
        (member,) = [n for n in z.namelist() if n.endswith(".csv")]
        rows = csv.DictReader(io.StringIO(z.read(member).decode("utf-8")), delimiter=";")
        for row in rows:
            if row["prenom"].startswith("_"):
                continue
            for key in name_parts(row["prenom"]):
                c.add(c.given, key, "insee", int(row["valeur"]))


def parse_statat(path: Path, c: Counts) -> None:
    with path.open(encoding="utf-8") as f:
        for row in csv.DictReader(f, delimiter=";"):
            for key in name_parts(row["F-VORNAME_NORMALISIERT"]):
                c.add(c.given, key, "statat", int(row["F-ANZAHL_LGEB"]))


def parse_wikidata(path: Path, c: Counts, table: str) -> None:
    target = c.given if table == "given" else c.surname
    with path.open(encoding="utf-8") as f:
        next(f)
        for line in f:
            _item, humans, label = line.rstrip("\n").split("\t")
            for key in name_parts(literal(label)):
                c.add(target, key, "wikidata", int(humans), best="max")


def literal(cell: str) -> str:
    """A QLever TSV string literal: quoted, with `\\` and `\"` escaped."""
    return cell[1:-1].replace('\\"', '"').replace("\\\\", "\\") if cell.startswith('"') else cell


def band(row: dict[str, int], kind: str) -> int:
    best = 3
    rules: tuple[tuple[str, str], ...]
    if kind == "given":
        rules = (
            ("ssa", "ssa_births"),
            ("insee", "insee_births"),
            ("statat", "statat_births"),
            ("wikidata", "wikidata_given_humans"),
        )
    else:
        rules = (("wikidata", "wikidata_family_humans"),)
    for source, cut in rules:
        if source in row:
            for b, threshold in sorted(CUTOFFS[cut].items()):  # type: ignore[attr-defined]
                if row[source] >= threshold:
                    best = min(best, int(b))
    if kind == "surname" and "census" in row:
        for b, limit in sorted(CUTOFFS["census_rank"].items()):  # type: ignore[attr-defined]
            if row["census"] <= limit:
                best = min(best, int(b))
    return best


def heldout(key: str) -> bool:
    digest = hashlib.sha256(f"{CUTOFFS['heldout_salt']}:{key}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % 1000 < CUTOFFS["heldout_permille"]  # type: ignore[operator]


def banded(c: Counts) -> tuple[dict[str, tuple[int, str]], dict[str, tuple[int, str]], list[tuple[str, str]]]:
    """(given, surnames, held out): key -> (band, sources) for band <= 2."""
    out: list[dict[str, tuple[int, str]]] = [{}, {}]
    held: list[tuple[str, str]] = []
    for i, (kind, table) in enumerate((("given", c.given), ("surname", c.surname))):
        for key, row in table.items():
            b = band(row, kind)
            if b > 2:
                continue
            if set(row) == {"wikidata"} and heldout(key):
                held.append((kind, key))
                continue
            out[i][key] = (b, "".join(sorted(SOURCE_CODES[s] for s in row)))
    # A held-out key is out of both lists.
    held_keys = {k for _, k in held}
    for table_out in out:
        for k in held_keys:
            table_out.pop(k, None)
    return out[0], out[1], sorted(held)


def german_nouns(path: Path) -> set[str]:
    nouns = set()
    with path.open(encoding="utf-8") as f:
        next(f)
        for line in f:
            lang, category, lemma = line.rstrip("\n").split("\t")
            if lang.strip("<>") == GERMAN and category.strip("<>") == NOUN:
                text = literal(lemma)
                if text[:1].isupper() and " " not in text:
                    nouns.add(fold(text))
    return nouns


def german_noun_forms(path: Path) -> set[str]:
    """Capitalised single-word forms of German common nouns (`german_noun_forms.rq`)."""
    forms = set()
    with path.open(encoding="utf-8") as f:
        next(f)
        for line in f:
            text = literal(line.rstrip("\n"))
            if text[:1].isupper() and " " not in text:
                forms.add(fold(text))
    return forms


def ngram_flags(path: Path, totals: dict[str, int], keys: set[str]) -> dict[str, set[str]]:
    share = float(CUTOFFS["ngram_lower_share"])  # type: ignore[arg-type]
    per_million = float(CUTOFFS["ngram_lower_per_million"])  # type: ignore[arg-type]
    common = float(CUTOFFS["ngram_en_common_per_million"])  # type: ignore[arg-type]
    common_share = float(CUTOFFS["ngram_en_common_share"])  # type: ignore[arg-type]
    common_share_rate = float(CUTOFFS["ngram_en_common_share_per_million"])  # type: ignore[arg-type]
    flags: dict[str, set[str]] = defaultdict(set)
    with path.open(encoding="utf-8") as f:
        next(f)
        for line in f:
            lang, key, lower, title, _caps = line.rstrip("\n").split("\t")
            if key not in keys:
                continue
            lo, ti = int(lower), int(title)
            if lo + ti and lo / (lo + ti) >= share and lo * 1e6 / totals[lang] >= per_million:
                flags[key].add(f"W_{lang}")
                rate = lo * 1e6 / totals[lang]
                if lang == "en" and (rate >= common or (lo / (lo + ti) >= common_share and rate >= common_share_rate)):
                    flags[key].add("W_en_common")
    return flags


LEXEME_LANGS = {"Q1860": "en", "Q188": "de", "Q1321": "es", "Q150": "fr"}
PROPER_NOUN = "Q147276"


def lexeme_words(path: Path) -> dict[str, set[str]]:
    """Folded one-word lemmas of common-word lexemes (every lexical category but proper noun),
    by language. In English, Spanish and French a capitalised lemma is a name-like entry, not an
    everyday word."""
    words: dict[str, set[str]] = defaultdict(set)
    with path.open(encoding="utf-8") as f:
        next(f)
        for line in f:
            lang_iri, category_iri, lemma = line.rstrip("\n").split("\t")
            lang = LEXEME_LANGS.get(lang_iri.strip("<>").rsplit("/", 1)[-1])
            if lang is None or category_iri.strip("<>").rsplit("/", 1)[-1] == PROPER_NOUN:
                continue
            text = literal(lemma)
            if not text or " " in text or (lang != "de" and text[:1].isupper()):
                continue
            words[lang].add(fold(text))
    return words


def sentence_start_flags(
    lexemes: Path, ngram: Path, totals: dict[str, int], keys: set[str], w_flags: dict[str, set[str]]
) -> dict[str, set[str]]:
    """S_l: the key is an everyday word of language l (a Lexeme lemma, used lowercase at least
    `ngram_start_share` of the time and `ngram_lower_per_million` often) without being W_l.
    W_l makes a name ambiguous everywhere in l's text; S_l only where its capital says nothing,
    at a sentence start. The lowercase-share threshold of W_l measures mid-sentence evidence:
    a word used lowercase 8.7% of the time ("frank") is still a name when capitalised
    mid-sentence, but not when the sentence starts with it."""
    share = float(CUTOFFS["ngram_start_share"])  # type: ignore[arg-type]
    per_million = float(CUTOFFS["ngram_lower_per_million"])  # type: ignore[arg-type]
    words = lexeme_words(lexemes)
    flags: dict[str, set[str]] = defaultdict(set)
    with ngram.open(encoding="utf-8") as f:
        next(f)
        for line in f:
            lang, key, lower, title, _caps = line.rstrip("\n").split("\t")
            if key not in keys or key not in words[lang] or f"W_{lang}" in w_flags.get(key, set()):
                continue
            lo, ti = int(lower), int(title)
            if lo + ti and lo / (lo + ti) >= share and lo * 1e6 / totals[lang] >= per_million:
                flags[key].add(f"S_{lang}")
    return dict(flags)


def place_keys(cities: Path, countries: Path, admin1: Path, given_band1: set[str]) -> set[str]:
    minimum = int(CUTOFFS["place_min_population"])  # type: ignore[call-overload]
    minimum_non_given = int(CUTOFFS["place_min_population_non_given"])  # type: ignore[call-overload]
    places: set[str] = set()

    def single(text: str, skip: set[str] | None = None) -> None:
        if " " not in text.strip() and "-" not in text:
            places.update(k for k in name_parts(text) if skip is None or k not in skip)

    with zipfile.ZipFile(cities) as z:
        for line in z.read("cities15000.txt").decode("utf-8").splitlines():
            cols = line.split("\t")
            population, feature = int(cols[14] or 0), cols[7]
            if feature == "PPLX":
                continue
            if population >= minimum:
                single(cols[1])
                single(cols[2])
            elif population >= minimum_non_given:
                single(cols[1], given_band1)
                single(cols[2], given_band1)
    large: set[str] = set()
    for line in countries.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            continue
        cols = line.split("\t")
        single(cols[4])
        single(cols[5])
        if int(cols[7] or 0) >= int(CUTOFFS["admin1_min_country_population"]):  # type: ignore[call-overload]
            large.add(cols[0])
    for line in admin1.read_text(encoding="utf-8").splitlines():
        cols = line.split("\t")
        if cols[0].split(".")[0] in large:
            single(cols[1])
            single(cols[2])
    return places


def wikidata_place_keys(path: Path, given_band1: set[str]) -> set[str]:
    """PLACE keys from Wikidata labels (`place_labels.rq`): every country name; city names of
    cities from the first population threshold up, and from the second unless the key is a
    band-1 given name (the GeoNames rules)."""
    minimum = int(CUTOFFS["place_min_population"])  # type: ignore[call-overload]
    minimum_non_given = int(CUTOFFS["place_min_population_non_given"])  # type: ignore[call-overload]
    best: dict[str, tuple[str, int]] = {}
    with path.open(encoding="utf-8") as f:
        next(f)
        for line in f:
            label, kind, pop = line.rstrip("\n").split("\t")
            text, kind = literal(label), literal(kind)
            if " " in text.strip() or "-" in text:
                continue
            population = int(float(literal(pop).split("^^")[0].strip('"') or 0)) if pop else 0
            for key in name_parts(text):
                old = best.get(key)
                if kind == "country" or old is None or (old[0] != "country" and population > old[1]):
                    best[key] = (kind, population if kind == "city" else 0)
    out = set()
    for key, (kind, population) in best.items():
        if kind == "country" or population >= minimum or (population >= minimum_non_given and key not in given_band1):
            out.add(key)
    return out


def write_tsv(path: Path, header: str, rows: list[str]) -> str:
    data = header + "\n" + "".join(r + "\n" for r in rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()
