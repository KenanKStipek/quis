# Personal-name lexicon: sources

Written from `manifest.json`, which is the machine-readable pin. The lexicon is built by
`apps/gate/tools/names` (`uv run names-lexicon fetch`, `wikidata`, `ngram`, `build`, `pin-fst`) and
compiled by `gate-core/build.rs` into one `fst::Map`; the entity phrases (second look, below) by
`phrases-fetch` and `phrases` into one `fst::Set`. Every licence below was read on the source's own
page on the retrieval date. Nothing from the excluded list (`name-dataset`,
Swiss BFS, WikiNEuRal, CoNLL, ai4privacy, wordfreq/OpenSubtitles/Wiktionary, Behind the Name,
Forebears, scraped lists) is used.

## Files whose derived keys or flags ship

| Source | File | Licence (page) | Retrieved | sha256 | Bytes | Use |
|---|---|---|---|---|---|---|
| `census` | [census_2010_surnames.zip](https://www2.census.gov/topics/genealogy/2010surnames/names.zip) | US Government work, public domain (17 U.S.C. §105) ([page](https://www.census.gov/about/policies/citation.html)) | 2026-10-05 | `117c41cb4668727b7627b2845b6df3f83eb2a22a1813f42c0ff4bdcab86de135` | 12874389 | surnames with rank (S keys, band) |
| `geonames_admin1` | [geonames_admin1CodesASCII.txt](https://download.geonames.org/export/dump/admin1CodesASCII.txt) | CC BY 4.0 ([page](https://download.geonames.org/export/dump/readme.txt)) | 2026-10-05 | `1da92a6323a5fec3176f3f743bf4cf4040fd56a876da55e46fbca23c863aa60a` | 151583 | PLACE flag on existing name keys only (first-level divisions) |
| `geonames_cities15000` | [geonames_cities15000.zip](https://download.geonames.org/export/dump/cities15000.zip) | CC BY 4.0 ([page](https://download.geonames.org/export/dump/readme.txt)) | 2026-10-05 | `2d82a15a729ab0031895405e4e7436ddc7486d330c266a85f1d4b50967102ea6` | 3360343 | PLACE flag on existing name keys only (city name and ASCII name) |
| `geonames_countryinfo` | [geonames_countryInfo.txt](https://download.geonames.org/export/dump/countryInfo.txt) | CC BY 4.0 ([page](https://download.geonames.org/export/dump/readme.txt)) | 2026-10-05 | `93bafc525813f22e4711ff9ed6d626343094ce48c26388dc7c49189b3d7d5512` | 31678 | PLACE flag on existing name keys only (country and capital names) |
| `insee` | [insee_prenoms_2025_nat.zip](https://www.insee.fr/fr/statistiques/fichier/8595130/prenoms-2025-nat_csv.zip) | Licence Ouverte / Open Licence 2.0 (Etalab) ([page](https://www.data.gouv.fr/datasets/fichier-des-prenoms-depuis-1900)) | 2026-10-05 | `4c3662bbc75a021a2203b9bed0beff7e85c7928779b88602814ed407cfee512e` | 4348158 | French given names with births 1900-2025 (G keys, band) |
| `ssa` | [cran_babynames_1.0.1.tar.gz](https://cran.r-project.org/src/contrib/babynames_1.0.1.tar.gz) | CC0 1.0 ([page](https://catalog.data.gov/dataset/baby-names-from-social-security-card-applications-national-data)) | 2026-10-05 | `70d8841a8dcd6e05ca9bd4935404352661c418342aa3f40bf8926366a96997bd` | 5508752 | given names with total births 1880-2017 (G keys, band) |
| `statat` | [statat_vornamen.csv](https://data.statistik.gv.at/data/OGDEXT_VORNAMEN_1.csv) | CC BY 4.0 ([page](https://data.statistik.gv.at/web/meta.jsp?dataset=OGDEXT_VORNAMEN_1)) | 2026-10-05 | `49c277575ff669e5a7b670d759ec17d033e9c079aa802e3a096a0640b6756a6c` | 28222406 | Austrian first names of newborns since 1984 (G keys, band) |

Licence statements as read:

- `census`: Public-Use Statement: data users 'should cite the Census Bureau as the source of the original data'; the surnames page: 'the data do not in any way identify any specific individuals'
- `geonames_admin1`: This work is licensed under a Creative Commons Attribution 4.0 License
- `geonames_cities15000`: This work is licensed under a Creative Commons Attribution 4.0 License
- `geonames_countryinfo`: This work is licensed under a Creative Commons Attribution 4.0 License
- `insee`: Licence: Licence Ouverte / Open Licence version 2.0
- `ssa`: data.gov: 'license: https://creativecommons.org/publicdomain/zero/1.0/' (publisher Social Security Administration); CRAN https://cran.r-project.org/web/packages/babynames/index.html: 'License: CC0', 'US baby names provided by the SSA'
- `statat`: License: Creative Commons Namensnennung 4.0 International

**SSA substitution.** The SSA's own file (`https://www.ssa.gov/oact/babynames/names.zip`) answered HTTP 403 to
every request from the build machine on 2026-10-05 (Akamai edge, any user agent), and the Wayback Machine answered
429. The pinned file is the same SSA national data as redistributed under CC0 on CRAN (`babynames` 1.0.1, 1880–2017,
names given to at least 5 children). Births after 2017 are therefore not counted; a later rebuild may switch to the
SSA file when it is reachable (a data change: new FST hash, review).

## Wikidata (CC0)

Licence: CC0 1.0 — "All structured data (i.e. the main, Property, Lexeme, and EntitySchema namespaces) is released into the public domain under Creative Commons Zero" ([Wikidata:Licensing](https://www.wikidata.org/wiki/Wikidata:Licensing)). Queries run on
QLever, paginated (100,000 rows per page, 5 s between pages). Wikidata is live data: the result hashes, not the
queries, pin what was used.

| Query | Use | Query sha256 | Result sha256 | Rows | Retrieved |
|---|---|---|---|---|---|
| `apps/gate/tools/names/queries/family_names.rq` | S keys (humans per name) | `382ba2ca5e35df493d14fe04045628c1489adbd39293e02f434031f2c5d9f52f` | `4dd98c51d2bf364df0502839f2115fec206ef801f4ed12890f6619c72ef49cc0` | 174973 | 2026-10-05 |
| `apps/gate/tools/names/queries/german_noun_forms.rq` | W_de from every form of a German common noun | `fa5bbce106960f73a979313498e7ff8a92b8453ca4db1c49c18d762f2d3a4c51` | `8d620091c7c8e3b5008ca5fccea90b738d83bf5aa8d63f69e8f6d88f02f51f33` | 501238 | 2026-10-05 |
| `apps/gate/tools/names/queries/given_names.rq` | G keys (humans per name) | `8ef0ad246109261c570a0ed83324a13d50f302a327af30a3af8841f33b51156e` | `7034879c520734efef1b905accf246f005826f6752eb5df0bfdf27abf0997b6d` | 54312 | 2026-10-05 |
| `apps/gate/tools/names/queries/lexemes.rq` | W_de from German common-noun lemmas; S_l from common-word lemmas (en, de, es, fr) | `4be7ab7c8ec2d22ee2bd431aa9598b0c1680d6dcb324e458dcf104a707efd050` | `5cd9e94161c289724473ad7fb1de77545f896a32f6e6508904e1c23ab1893dfc` | 440749 | 2026-10-05 |
| `apps/gate/tools/names/queries/place_labels.rq` | PLACE from country and big-city labels (exonyms) | `cd92ea0de7bb22ae64b177fd5c8f104c3cb124168f453f8b6adae93634cec3b5` | `64d9a7fa4c36a760e0add631dcda489f0f4a1e74a0a167293e6d8801fb9eba02` | 2884 | 2026-10-05 |

## Entity phrases (Wikidata, CC0; second look, decided 2026-10-06)

`phrases.tsv` (key, kind, sitelinks, item; sha256 `aca5bb0d6878141f6cf3a06a7ed458b93407e2e0cc08e58b2a7c7b95aecdc68f`) lists
**2,550** folded, space-joined phrases: multi-word names of well-known works and franchises, organisations
(companies, institutions, universities, bands, and countries, which Wikidata classes as organisations), brands
and software, methods, laws, theorems, tests and algorithms, holidays and recurring events, places, and anything
named after a human. The detector reports no name inside one (N0; `src/names/mod.rs`, `mark_phrases`). Compiled to
`phrases.fst`: **38,748 bytes**, sha256 `5250209dacd66cca304919ee9afaa58394db07d4c7e58171a6b5e955b469e77d` (pinned in
`src/names/lexicon.rs`, `PHRASES_FST_SHA256`). No item of the list is a human or a Wikimedia-internal page (second look;
checked on 2026-10-06 by the direct P31 of all 1,298 items on QLever: none is Q5 or one of
`INTERNAL_CLASSES`; two, the Sachertorte and the Caesar cipher, have no P31).

**Queries** (QLever, `https://qlever.dev/api/wikidata`, retrieved 2026-10-06): one query per category and language
(en, de, es, fr), each run once with 5 s between queries, 36 in all, 6,255,383 rows; every result's sha256 is in
`manifest.json` (`wikidata.entity_phrases.slices`). The query hashes below are those of the queries as run. Since the
second look `entity_phrases.rq` and `eponym_phrases.rq` also exclude items that are humans (P31 Q5) or
Wikimedia-internal pages (`INTERNAL_CLASSES` in `phrases.py`) for any later fetch (sha256 `112e6066…` and `7fd5d233…`,
`manifest.json` `queries_amended`); on the cached results the build applies the same exclusions offline (rule 0).

| Query | Query sha256 | Use |
|---|---|---|
| `apps/gate/tools/names/queries/entity_phrases.rq` | `6a54833b9d7e4e3e172e0867451b58751a508545e9786034c4c5f9c76ad0b189` | labels and aliases of instances of a subclass of the category's classes, ≥ 25 sitelinks |
| `apps/gate/tools/names/queries/eponym_phrases.rq` | `cef0519801d0bf30278cfed5e25c0a3cc3b3b73595f862995cdd06e18c97e6e7` | labels and aliases of items named after a human (P138), ≥ 25 sitelinks |
| `apps/gate/tools/names/queries/human_labels.rq` | `d8013f4d497f5f53a755edfaa9a3411d46c0ab1c9a6881f6b7c5a925ce81c15d` | labels and aliases of humans with ≥ 10 sitelinks (the check that no real person's name is hidden) |

Categories (Wikidata classes): work Q17537576 (creative work); franchise Q196600, Q559618 (media franchise, fictional
universe); organisation Q43229, Q215380 (organization, musical group); brand Q431289, Q7397, Q17558136 (brand,
software, YouTube channel); method Q65943, Q8366, Q408891, Q214070, Q1799072, Q27318, Q873512, Q147027, Q483372
(theorem, algorithm, scientific law, physical law, method, test, psychological test, thought experiment, paradox);
holiday Q1445650, Q16675435, Q15275719 (holiday, observance, recurring event); place Q486972, Q56061, Q82794, Q5107
(human settlement, administrative territorial entity, region, continent).

**Rules** (`apps/gate/tools/names/src/names_lexicon/phrases.py`), in order, with the labels or keys left after each:
4,112,605 labels; 4,109,777 of items that are neither a human (any item of the cached human slices: 308,256 humans
with ≥ 10 sitelinks) nor a Wikimedia-internal page (`INTERNAL_ITEMS`: two disambiguation pages and one template whose
English label had been vandalised); 1,660,379 read as the detector reads text (letters, spaces,
hyphens, apostrophes, `&` and `.`, cut at a subtitle, no digit, 2–8 words or one hyphenated word, possessives dropped,
dashes between letters read as hyphens); 1,060,285 hold a name key of the lexicon or start with a honorific; 1,042,051
hide no real person's name (a human's label or alias, also without initials, at least as well known for a work or
franchise, with ≥ 10 sitelinks for anything else); 191,658 keys after dropping person-shaped aliases and eponyms (a
given-name key first, a name key last); 14,792 in which the detector of `67f8742` (fixes 1–4, empty list; `names_eval`
sha256 `f2daece13d23c400fee05bd314da51dccba36f8a542230ff4f883efa978d1ca6`) reports a name in a carrier sentence of the
label's language, at a sentence start or mid-sentence; **2,550** of items with **≥ 54 sitelinks**. The floor was set
by the wasm budget when the list was first built (the largest list within 315 KiB of growth); the second look's
fixes kept it (a lower floor bought nothing on dev). By kind: work 836, organisation 960, eponym 220, place 465, holiday
45, method 22, brand 2.

A title that is a character's name hides the character ("Harry Potter", "Sherlock Holmes", "Jane Eyre"): the accepted
precision-first trade (decided 2026-10-06). Only the folded label keys ship (labels lowercased, accents and possessives dropped); no item or count is in the
engine.

## Google Books Ngram (CC BY 3.0), build time only

"This compilation is licensed under a Creative Commons Attribution 3.0 Unported License" ([datasets page](https://storage.googleapis.com/books/ngrams/books/datasetsv3.html)). Version 3 (20200217) 1-gram exports, streamed
through a filter at 8 MB/s and never stored: only rows whose token folds to one of
350,867 candidate name keys were counted (years 1950–2019). The filtered
counts (`ngram_counts.tsv`, sha256 `79979d0931f4efc027d445715e33a6e448189fb0ed420d383b39275f5ae62980`) stay in the git-ignored cache.

- de: `http://storage.googleapis.com/books/ngrams/books/20200217/ger/1-*-of-00008.gz` (total tokens 160,869,735,705)
- en: `http://storage.googleapis.com/books/ngrams/books/20200217/eng/1-*-of-00024.gz` (total tokens 1,357,956,705,343)
- es: `http://storage.googleapis.com/books/ngrams/books/20200217/spa/1-*-of-00003.gz` (total tokens 111,483,423,950)
- fr: `http://storage.googleapis.com/books/ngrams/books/20200217/fre/1-*-of-00006.gz` (total tokens 136,073,624,458)

Wikidata Lexemes and the Ngram counts are used only to derive flags; no text of either ships.

## Cut-offs

| Cut-off | Value |
|---|---|
| `admin1_min_country_population` | `10000000` |
| `census_rank` | `{"1": 5000, "2": 10000}` |
| `heldout_permille` | `80` |
| `heldout_salt` | `"names-v1-heldout"` |
| `insee_births` | `{"1": 50000, "2": 1000}` |
| `ngram_en_common_per_million` | `5.0` |
| `ngram_en_common_share` | `0.5` |
| `ngram_en_common_share_per_million` | `1.0` |
| `ngram_lower_per_million` | `0.3` |
| `ngram_lower_share` | `0.1` |
| `ngram_start_share` | `0.01` |
| `place_min_population` | `1000000` |
| `place_min_population_non_given` | `500000` |
| `ssa_births` | `{"1": 100000, "2": 5000}` |
| `statat_births` | `{"2": 300}` |
| `wikidata_family_humans` | `{"2": 100}` |
| `wikidata_given_humans` | `{"2": 50}` |

Changes from the design's starting points (§4.6), for the wasm size budget (§5.2 lever 1, Wikidata first, then
Census): Census band 2 at rank ≤ 10,000 (design 30,000) and Wikidata family names at ≥ 100 humans (design ≥ 20).
The design's lexicon compiled to a 381 KB FST, over the 320 KiB cap before any code. Bands are only a shipping cut:
the rules do not distinguish band 1 from band 2.

Flags: `W_l` when the lowercase form is at least 10% of lowercase plus title-case uses in language *l* and at least
0.3 per million tokens; `W_en_common` (ambiguous in every language) when also at least 5 per million in English, or
at least half lowercase and 1 per million; `W_de` also for every German common-noun lemma and form (German
capitalises nouns, so case cannot tell); `S_l` (tightening round, 2026-10-05) when the key is a lemma of a
Wikidata Lexeme of language *l* in any lexical category but proper noun (in en, es and fr a lowercase lemma), its
lowercase form is at least 1% of its uses and 0.3 per million tokens, and it is not `W_l`: the detector reads `S_l` only
for a lone token opening a sentence without a strong context, where its capital says nothing ("Frank feedback…",
"Marguerite est le nom d'une fleur…"); `PLACE` for cities of at least 1,000,000 inhabitants, every country,
capital and first-level division of a country of at least 10,000,000 inhabitants (GeoNames gives divisions no
population; in smaller countries and territories they are parishes or municipalities: cue round, 2026-10-05) (GeoNames
and Wikidata labels), and cities of at least 500,000 unless the key is a
band-1 given name (city sections never). `ORG`, `TECH`, `OTHER` and the `-W_de` corrections only from
`ambiguity_overrides.tsv` (hand-reviewed; 143 entries, including `geneva +PLACE`, `asia +PLACE` and `noel +W_fr` of the
second look, and 25 `-S_l` for word senses that are rare, learned,
regional or bound to a phrase, from a review of the 200 most frequent given names per language and every S-flagged
given name).

## Counts

| Class | Keys |
|---|---|
| both_given_and_surname | 1866 |
| distinct_keys | 23160 |
| flagged `PLACE` | 183 |
| flagged `S_de` | 6 |
| flagged `S_en` | 40 |
| flagged `S_es` | 27 |
| flagged `S_fr` | 12 |
| flagged `W_de` | 2117 |
| flagged `W_en` | 1634 |
| flagged `W_en_common` | 1018 |
| flagged `W_es` | 1289 |
| flagged `W_fr` | 1175 |
| given_band1 | 888 |
| given_keys | 11783 |
| heldout_keys | 172 |
| surname_band1 | 5000 |
| surname_keys | 13243 |

Compiled FST: **150,625 bytes**, sha256 `81cdb7bcc27ab105de5d6031ccd241d3b3e1d111e70d359618c9e4d852113ea4` (pinned in `src/names/lexicon.rs`).

Source codes in `given.tsv` / `surnames.tsv`: `S` SSA, `I` INSEE, `A` Statistik Austria, `C` Census 2010, `W` Wikidata.

## Not used

- INE (Spain) and UK ONS baby names (optional): not added. Their reuse terms were not checked in
  this run, and Wikidata plus the US lists already cover common Spanish and English names.
- The held-out pool (`apps/gate/tools/names-eval/pools/heldout.tsv`): Wikidata-only band-2 names removed from the
  shipped lists by a salted hash, for the template set's out-of-vocabulary recall.
