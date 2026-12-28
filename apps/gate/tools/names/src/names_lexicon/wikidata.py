"""The pinned Wikidata queries (queries/*.rq), run on QLever and paginated politely: one page of
PAGE rows at a time with a pause between pages. The result file's sha256 is recorded in the
manifest; Wikidata is live data, so the committed TSVs, not the query, are what pins the lexicon.
"""

import hashlib
import time
from pathlib import Path

from .net import post_query
from .sources import WIKIDATA_ENDPOINT

QUERIES = ("given_names", "family_names", "lexemes", "german_noun_forms", "place_labels")
PAGE = 100_000
PAUSE_SECONDS = 5


def run(query_dir: Path, cache: Path, query_id: str) -> dict[str, object]:
    text = (query_dir / f"{query_id}.rq").read_text()
    out = cache / f"wikidata_{query_id}.tsv"
    rows = 0
    with out.open("wb") as f:
        offset = 0
        while True:
            page = post_query(WIKIDATA_ENDPOINT, f"{text}LIMIT {PAGE} OFFSET {offset}\n")
            lines = page.splitlines(keepends=True)
            if not lines:
                raise RuntimeError(f"{query_id}: empty response at offset {offset}")
            header, body = lines[0], lines[1:]
            if offset == 0:
                f.write(header)
            f.write(b"".join(body))
            rows += len(body)
            print(f"{query_id}: offset {offset}: {len(body)} rows", flush=True)
            if len(body) < PAGE:
                break
            offset += PAGE
            time.sleep(PAUSE_SECONDS)
    return {
        "endpoint": WIKIDATA_ENDPOINT,
        "query": f"apps/gate/tools/names/queries/{query_id}.rq",
        "query_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "result_file": out.name,
        "result_sha256": hashlib.sha256(out.read_bytes()).hexdigest(),
        "rows": rows,
        "retrieved": time.strftime("%Y-%m-%d", time.gmtime()),
    }
