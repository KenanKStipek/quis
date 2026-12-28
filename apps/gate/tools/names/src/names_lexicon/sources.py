"""The pinned sources. Each licence was read on the source's own page on the
retrieval date recorded in gate-core/data/names/manifest.json; `licence_quote` is what that page
says. Nothing from the excluded list (§4.3) is here, and nothing may be added without the same
check recorded in SOURCES.md.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    id: str
    file: str  # name in the cache directory
    url: str
    licence: str
    licence_url: str
    licence_quote: str
    use: str


SOURCES: tuple[Source, ...] = (
    Source(
        id="ssa",
        file="cran_babynames_1.0.1.tar.gz",
        # The SSA's own file (https://www.ssa.gov/oact/babynames/names.zip) answered 403 to every
        # request from the build machine on 2026-10-05 (Akamai edge), and the Wayback Machine
        # answered 429. This is the same SSA national data, 1880-2017, as redistributed on CRAN
        # under CC0 by Hadley Wickham (package babynames 1.0.1, data/babynames.rda).
        url="https://cran.r-project.org/src/contrib/babynames_1.0.1.tar.gz",
        licence="CC0 1.0",
        licence_url="https://catalog.data.gov/dataset/baby-names-from-social-security-card-applications-national-data",
        licence_quote="data.gov: 'license: https://creativecommons.org/publicdomain/zero/1.0/' (publisher Social "
        "Security Administration); CRAN https://cran.r-project.org/web/packages/babynames/index.html: "
        "'License: CC0', 'US baby names provided by the SSA'",
        use="given names with total births 1880-2017 (G keys, band)",
    ),
    Source(
        id="census",
        file="census_2010_surnames.zip",
        url="https://www2.census.gov/topics/genealogy/2010surnames/names.zip",
        licence="US Government work, public domain (17 U.S.C. §105)",
        licence_url="https://www.census.gov/about/policies/citation.html",
        licence_quote="Public-Use Statement: data users 'should cite the Census Bureau as the source of the "
        "original data'; the surnames page: 'the data do not in any way identify any specific individuals'",
        use="surnames with rank (S keys, band)",
    ),
    Source(
        id="insee",
        file="insee_prenoms_2025_nat.zip",
        url="https://www.insee.fr/fr/statistiques/fichier/8595130/prenoms-2025-nat_csv.zip",
        licence="Licence Ouverte / Open Licence 2.0 (Etalab)",
        licence_url="https://www.data.gouv.fr/datasets/fichier-des-prenoms-depuis-1900",
        licence_quote="Licence: Licence Ouverte / Open Licence version 2.0",
        use="French given names with births 1900-2025 (G keys, band)",
    ),
    Source(
        id="statat",
        file="statat_vornamen.csv",
        url="https://data.statistik.gv.at/data/OGDEXT_VORNAMEN_1.csv",
        licence="CC BY 4.0",
        licence_url="https://data.statistik.gv.at/web/meta.jsp?dataset=OGDEXT_VORNAMEN_1",
        licence_quote="License: Creative Commons Namensnennung 4.0 International",
        use="Austrian first names of newborns since 1984 (G keys, band)",
    ),
    Source(
        id="geonames_cities15000",
        file="geonames_cities15000.zip",
        url="https://download.geonames.org/export/dump/cities15000.zip",
        licence="CC BY 4.0",
        licence_url="https://download.geonames.org/export/dump/readme.txt",
        licence_quote="This work is licensed under a Creative Commons Attribution 4.0 License",
        use="PLACE flag on existing name keys only (city name and ASCII name)",
    ),
    Source(
        id="geonames_countryinfo",
        file="geonames_countryInfo.txt",
        url="https://download.geonames.org/export/dump/countryInfo.txt",
        licence="CC BY 4.0",
        licence_url="https://download.geonames.org/export/dump/readme.txt",
        licence_quote="This work is licensed under a Creative Commons Attribution 4.0 License",
        use="PLACE flag on existing name keys only (country and capital names)",
    ),
    Source(
        id="geonames_admin1",
        file="geonames_admin1CodesASCII.txt",
        url="https://download.geonames.org/export/dump/admin1CodesASCII.txt",
        licence="CC BY 4.0",
        licence_url="https://download.geonames.org/export/dump/readme.txt",
        licence_quote="This work is licensed under a Creative Commons Attribution 4.0 License",
        use="PLACE flag on existing name keys only (first-level divisions)",
    ),
)

WIKIDATA_ENDPOINT = "https://qlever.dev/api/wikidata"
WIKIDATA_LICENCE = "CC0 1.0"
WIKIDATA_LICENCE_URL = "https://www.wikidata.org/wiki/Wikidata:Licensing"
WIKIDATA_LICENCE_QUOTE = (
    "All structured data (i.e. the main, Property, Lexeme, and EntitySchema namespaces) is released into the "
    "public domain under Creative Commons Zero"
)

NGRAM_LICENCE = "CC BY 3.0"
NGRAM_LICENCE_URL = "https://storage.googleapis.com/books/ngrams/books/datasetsv3.html"
NGRAM_LICENCE_QUOTE = "This compilation is licensed under a Creative Commons Attribution 3.0 Unported License"
# Version 3 (20200217) 1-gram exports: language code -> number of files.
NGRAM_CORPORA = {"en": ("eng", 24), "de": ("ger", 8), "es": ("spa", 3), "fr": ("fre", 6)}
NGRAM_URL = "http://storage.googleapis.com/books/ngrams/books/20200217/{corpus}/1-{i:05d}-of-{n:05d}.gz"

USER_AGENT = "archangel-michael-names-lexicon/0.1 (gate-core build tool; polite, rate-limited)"
RATE_LIMIT = "8M"


def by_id(source_id: str) -> Source:
    for s in SOURCES:
        if s.id == source_id:
            return s
    raise KeyError(source_id)
