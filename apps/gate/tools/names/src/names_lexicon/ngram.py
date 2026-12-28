"""Google Books Ngram (v3, 2020) 1-grams, streamed and filtered.

The exports are ~30 GB compressed for the four languages. Each file is streamed through curl
(rate-limited) and gzip, and only rows whose token folds to a candidate name key are counted;
nothing else is kept. The output is one small TSV of counts per (language, key, shape):

    lang  key  lower  title  caps

`lower` counts tokens starting with a lowercase letter ("will"), `title` tokens starting with an
uppercase letter and containing a lowercase one ("Will"), `caps` all-uppercase tokens ("WILL").
Counts are summed over the years FIRST_YEAR..LAST_YEAR. POS-tagged rows (`Will_VERB`) are
skipped: the plain row already aggregates them.
"""

import json
import time
import zlib
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from .fold import fold
from .net import stream
from .sources import NGRAM_CORPORA, NGRAM_URL

FIRST_YEAR = 1950
LAST_YEAR = 2019
TOTALS_URL = "http://storage.googleapis.com/books/ngrams/books/20200217/{corpus}/totalcounts-1"


def lines_of(chunks: Iterable[bytes]) -> Iterable[bytes]:
    inflate = zlib.decompressobj(zlib.MAX_WBITS | 16)
    rest = b""
    for chunk in chunks:
        data = rest + inflate.decompress(chunk)
        parts = data.split(b"\n")
        rest = parts.pop()
        yield from parts
    data = rest + inflate.flush()
    if data:
        yield from data.split(b"\n")


def shape(token: str) -> int | None:
    first = token[0]
    if first.islower():
        return 0
    if first.isupper():
        return 1 if any(c.islower() for c in token) else (2 if len(token) > 1 else None)
    return None


def year_sum(fields: list[bytes]) -> int:
    total = 0
    for field in fields:
        year, count, _ = field.split(b",", 2)
        if FIRST_YEAR <= int(year) <= LAST_YEAR:
            total += int(count)
    return total


def filter_file(url: str, keys: frozenset[str], counts: dict[tuple[str, int], int]) -> int:
    rows = 0
    for line in lines_of(stream(url)):
        tab = line.find(b"\t")
        if tab <= 0:
            continue
        raw = line[:tab]
        if b"_" in raw:
            continue
        try:
            token = raw.decode()
        except UnicodeDecodeError:
            continue
        key = token.lower() if token.isascii() else fold(token)
        if key not in keys:
            continue
        s = shape(token)
        if s is None:
            continue
        n = year_sum(line[tab + 1 :].split(b"\t"))
        if n:
            counts[(key, s)] += n
            rows += 1
    return rows


def totals(corpus: str) -> int:
    body = b"".join(stream(TOTALS_URL.format(corpus=corpus)))
    total = 0
    for field in body.split():
        year, count, _ = field.split(b",", 2)
        if FIRST_YEAR <= int(year) <= LAST_YEAR:
            total += int(count)
    return total


def run(cache: Path, keys: frozenset[str], langs: Iterable[str]) -> None:
    """Filter every file of each language; resumable per file (cache/ngram/<corpus>-<i>.jsonl,
    one JSON document each; not `.json`, which Prettier would check)."""
    part_dir = cache / "ngram"
    part_dir.mkdir(exist_ok=True)
    for lang in langs:
        corpus, n = NGRAM_CORPORA[lang]
        for i in range(n):
            part = part_dir / f"{corpus}-{i:05d}.jsonl"
            if part.exists():
                continue
            url = NGRAM_URL.format(corpus=corpus, i=i, n=n)
            started = time.time()
            counts: dict[tuple[str, int], int] = defaultdict(int)
            rows = filter_file(url, keys, counts)
            out = [[k, s, c] for (k, s), c in sorted(counts.items())]
            part.write_text(json.dumps({"url": url, "rows": rows, "counts": out}))
            print(f"{corpus} {i + 1}/{n}: {rows} rows kept, {time.time() - started:.0f}s", flush=True)
        total_file = part_dir / f"{corpus}-totals.jsonl"
        if not total_file.exists():
            total_file.write_text(json.dumps({"total": totals(corpus)}))


def merge(cache: Path, out: Path) -> dict[str, int]:
    """Merge the per-file parts into `out` (lang key lower title caps); returns totals per lang."""
    part_dir = cache / "ngram"
    table: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0, 0])
    corpus_totals: dict[str, int] = {}
    for lang, (corpus, n) in NGRAM_CORPORA.items():
        for i in range(n):
            part = json.loads((part_dir / f"{corpus}-{i:05d}.jsonl").read_text())
            for key, s, c in part["counts"]:
                table[(lang, key)][s] += c
        corpus_totals[lang] = json.loads((part_dir / f"{corpus}-totals.jsonl").read_text())["total"]
    with out.open("w", newline="\n") as f:
        f.write("lang\tkey\tlower\ttitle\tcaps\n")
        for (lang, key), (lower, title, caps) in sorted(table.items()):
            f.write(f"{lang}\t{key}\t{lower}\t{title}\t{caps}\n")
    return corpus_totals
