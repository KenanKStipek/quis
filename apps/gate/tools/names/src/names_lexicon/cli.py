"""names-lexicon: fetch the pinned sources, run the Wikidata queries, filter the Ngram exports
and write gate-core/data/names/*.tsv and manifest.json.

    uv run names-lexicon fetch [--pin]   # download into cache/, verify (or record) sha256
    uv run names-lexicon wikidata        # run queries/*.rq on QLever, record result hashes
    uv run names-lexicon ngram           # stream + filter the Ngram 1-grams (hours; resumable)
    uv run names-lexicon build           # write the TSVs and the manifest
    uv run names-lexicon pin-fst FILE    # record the compiled FST's sha256 and size (OUT_DIR/names.fst)
    uv run names-lexicon phrases-fetch   # second look: the entity phrase queries on QLever (once each)
    uv run names-lexicon phrases --detector <names_eval> --min-sitelinks N   # write data/names/phrases.tsv

No network at engine build time: gate-core's build.rs reads only the committed TSVs.
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from . import build, ngram, phrases, wikidata
from .net import download, sha256_file
from .sources import (
    NGRAM_CORPORA,
    NGRAM_LICENCE,
    NGRAM_LICENCE_QUOTE,
    NGRAM_LICENCE_URL,
    NGRAM_URL,
    SOURCES,
    WIKIDATA_LICENCE,
    WIKIDATA_LICENCE_QUOTE,
    WIKIDATA_LICENCE_URL,
)

TOOL = Path(__file__).resolve().parents[2]
CACHE = TOOL / "cache"
QUERIES = TOOL / "queries"
DATA = TOOL.parents[1] / "gate-core" / "data" / "names"
MANIFEST = DATA / "manifest.json"


def load_manifest() -> dict[str, object]:
    if MANIFEST.exists():
        return json.loads(MANIFEST.read_text())  # type: ignore[no-any-return]
    return {"schema": 1}


def save_manifest(manifest: dict[str, object]) -> None:
    MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    # The monorepo's format check runs Prettier over every committed .json.
    result = subprocess.run(["pnpm", "exec", "prettier", "--write", str(MANIFEST)], capture_output=True, check=False)
    if result.returncode != 0:
        print("warning: could not run prettier on manifest.json (pnpm verify will say so)", file=sys.stderr)


def cmd_fetch(pin: bool) -> int:
    CACHE.mkdir(exist_ok=True)
    manifest = load_manifest()
    pinned: dict[str, dict[str, str]] = manifest.setdefault("sources", {})  # type: ignore[assignment]
    failed = 0
    for s in SOURCES:
        path = CACHE / s.file
        if not path.exists() and not download(s.url, path):
            print(f"{s.id}: download failed ({s.url})", file=sys.stderr)
            failed += 1
            continue
        digest = sha256_file(path)
        entry = pinned.get(s.id)
        if entry and entry["sha256"] != digest:
            print(f"{s.id}: sha256 {digest} does not match the pin {entry['sha256']}", file=sys.stderr)
            failed += 1
            continue
        if not entry:
            if not pin:
                print(f"{s.id}: not pinned (run with --pin to record {digest})", file=sys.stderr)
                failed += 1
                continue
            pinned[s.id] = {
                "file": s.file,
                "url": s.url,
                "sha256": digest,
                "bytes": str(path.stat().st_size),
                "retrieved": time.strftime("%Y-%m-%d", time.gmtime()),
                "licence": s.licence,
                "licence_url": s.licence_url,
                "licence_quote": s.licence_quote,
                "use": s.use,
            }
        print(f"{s.id}: ok {digest}")
    save_manifest(manifest)
    return 1 if failed else 0


def cmd_wikidata(only: list[str] | None) -> int:
    """Run the pinned queries (all, or the `--query` ones; the others keep their recorded runs)."""
    CACHE.mkdir(exist_ok=True)
    manifest = load_manifest()
    previous = manifest.get("wikidata", {})
    runs: dict[str, object] = dict(previous.get("queries", {})) if isinstance(previous, dict) else {}
    for q in wikidata.QUERIES:
        if only is None or q in only:
            runs[q] = wikidata.run(QUERIES, CACHE, q)
    manifest["wikidata"] = {
        "licence": WIKIDATA_LICENCE,
        "licence_url": WIKIDATA_LICENCE_URL,
        "licence_quote": WIKIDATA_LICENCE_QUOTE,
        "queries": runs,
    }
    save_manifest(manifest)
    return 0


def parse_all() -> build.Counts:
    c = build.Counts()
    build.parse_ssa(CACHE / "cran_babynames_1.0.1.tar.gz", c)
    build.parse_census(CACHE / "census_2010_surnames.zip", c)
    build.parse_insee(CACHE / "insee_prenoms_2025_nat.zip", c)
    build.parse_statat(CACHE / "statat_vornamen.csv", c)
    build.parse_wikidata(CACHE / "wikidata_given_names.tsv", c, "given")
    build.parse_wikidata(CACHE / "wikidata_family_names.tsv", c, "surname")
    return c


def verify_cache(manifest: dict[str, object]) -> None:
    for s in SOURCES:
        expected = manifest["sources"][s.id]["sha256"]  # type: ignore[index]
        if sha256_file(CACHE / s.file) != expected:
            raise SystemExit(f"{s.id}: cached file does not match its pin; run fetch")
    for q, run in manifest["wikidata"]["queries"].items():  # type: ignore[index]
        if sha256_file(CACHE / run["result_file"]) != run["result_sha256"]:
            raise SystemExit(f"wikidata {q}: cached result does not match its pin")


def cmd_ngram(langs: list[str]) -> int:
    manifest = load_manifest()
    verify_cache(manifest)
    c = parse_all()
    keys = frozenset(c.given) | frozenset(c.surname)
    print(f"filtering for {len(keys)} candidate keys", flush=True)
    ngram.run(CACHE, keys, langs)
    if all((CACHE / "ngram" / f"{corpus}-totals.jsonl").exists() for corpus, _ in NGRAM_CORPORA.values()):
        out = CACHE / "ngram_counts.tsv"
        totals = ngram.merge(CACHE, out)
        manifest["ngram"] = {
            "licence": NGRAM_LICENCE,
            "licence_url": NGRAM_LICENCE_URL,
            "licence_quote": NGRAM_LICENCE_QUOTE,
            "files": {
                lang: NGRAM_URL.format(corpus=corpus, i=0, n=n).replace("00000-of", "*-of")
                for lang, (corpus, n) in NGRAM_CORPORA.items()
            },
            "years": [ngram.FIRST_YEAR, ngram.LAST_YEAR],
            "candidate_keys": len(keys),
            "totals": totals,
            "filtered_counts_file": out.name,
            "filtered_counts_sha256": sha256_file(out),
            "retrieved": time.strftime("%Y-%m-%d", time.gmtime()),
        }
        save_manifest(manifest)
    return 0


def cmd_build(no_ngram: bool) -> int:
    manifest = load_manifest()
    verify_cache(manifest)
    c = parse_all()
    given, surnames, held = build.banded(c)
    keys = set(given) | set(surnames)
    if no_ngram:
        # Bootstrap only (developing the engine before the Ngram pass has finished): no W_l flags
        # from Ngram. Never commit TSVs built this way; the manifest says so.
        print("WARNING: --no-ngram: provisional TSVs without Ngram flags", file=sys.stderr)
        flags: dict[str, set[str]] = {}
        manifest["ngram"] = {"provisional": "built with --no-ngram; do not commit"}
    else:
        ngram_meta: dict[str, object] = manifest["ngram"]  # type: ignore[assignment]
        counts_file = CACHE / str(ngram_meta["filtered_counts_file"])
        if sha256_file(counts_file) != ngram_meta["filtered_counts_sha256"]:
            raise SystemExit("ngram counts do not match their pin; rerun ngram")
        flags = build.ngram_flags(counts_file, ngram_meta["totals"], keys)  # type: ignore[arg-type]
    german = build.german_nouns(CACHE / "wikidata_lexemes.tsv") | build.german_noun_forms(
        CACHE / "wikidata_german_noun_forms.tsv"
    )
    for key in german & keys:
        flags.setdefault(key, set()).add("W_de")
    if not no_ngram:
        totals: dict[str, int] = ngram_meta["totals"]  # type: ignore[assignment]
        start = build.sentence_start_flags(CACHE / "wikidata_lexemes.tsv", counts_file, totals, keys, flags)
        for key, s in start.items():
            flags.setdefault(key, set()).update(s)
    given_band1 = {k for k, (b, _) in given.items() if b == 1}
    places = build.place_keys(
        CACHE / "geonames_cities15000.zip",
        CACHE / "geonames_countryInfo.txt",
        CACHE / "geonames_admin1CodesASCII.txt",
        given_band1,
    )
    places |= build.wikidata_place_keys(CACHE / "wikidata_place_labels.tsv", given_band1)
    for key in places & keys:
        flags.setdefault(key, set()).add("PLACE")
    order = ["W_en", "W_de", "W_es", "W_fr", "PLACE", "W_en_common", "S_en", "S_de", "S_es", "S_fr"]
    sha = {
        "given.tsv": build.write_tsv(
            DATA / "given.tsv", "key\tband\tsources", [f"{k}\t{b}\t{s}" for k, (b, s) in sorted(given.items())]
        ),
        "surnames.tsv": build.write_tsv(
            DATA / "surnames.tsv", "key\tband\tsources", [f"{k}\t{b}\t{s}" for k, (b, s) in sorted(surnames.items())]
        ),
        "flags.tsv": build.write_tsv(
            DATA / "flags.tsv",
            "key\tflags",
            [f"{k}\t{','.join(f for f in order if f in v)}" for k, v in sorted(flags.items()) if v],
        ),
    }
    heldout_path = TOOL.parent / "names-eval" / "pools" / "heldout.tsv"
    heldout_path.parent.mkdir(parents=True, exist_ok=True)
    sha["../../../tools/names-eval/pools/heldout.tsv"] = build.write_tsv(
        heldout_path, "kind\tkey", [f"{kind}\t{key}" for kind, key in held]
    )
    per_flag = {f: sum(1 for v in flags.values() if f in v) for f in order}
    manifest["cutoffs"] = build.CUTOFFS
    manifest["counts"] = {
        "given_keys": len(given),
        "given_band1": sum(1 for b, _ in given.values() if b == 1),
        "surname_keys": len(surnames),
        "surname_band1": sum(1 for b, _ in surnames.values() if b == 1),
        "distinct_keys": len(keys),
        "both_given_and_surname": len(set(given) & set(surnames)),
        "flagged_keys": per_flag,
        "heldout_keys": len(held),
    }
    manifest["tsv_sha256"] = sha
    save_manifest(manifest)
    print(json.dumps(manifest["counts"], indent=2))
    return 0


def cmd_phrases_fetch() -> int:
    """Second look: run the entity phrase queries (each slice once) and record them."""
    manifest = load_manifest()
    wd: dict[str, object] = manifest.setdefault("wikidata", {})  # type: ignore[assignment]
    wd["entity_phrases"] = phrases.fetch(QUERIES, CACHE)
    save_manifest(manifest)
    return 0


def cmd_phrases(detector: Path, floor: int) -> int:
    """Second look: write data/names/phrases.tsv (key, kind, sitelinks, item) and its counts."""

    def keys(f: str) -> frozenset[str]:
        return frozenset(line.split("\t", 1)[0] for line in (DATA / f).read_text(encoding="utf-8").splitlines()[1:])

    given = keys("given.tsv")
    honorifics = phrases.honorifics_of(DATA.parents[1] / "src" / "names" / "lists.rs")
    kept, counts = phrases.build(CACHE, given, given | keys("surnames.tsv"), honorifics, detector, floor)
    sha = build.write_tsv(
        DATA / "phrases.tsv", "key\tkind\tsitelinks\titem", [f"{k}\t{kind}\t{sl}\t{item}" for k, kind, sl, item in kept]
    )
    manifest = load_manifest()
    manifest.setdefault("tsv_sha256", {})["phrases.tsv"] = sha  # type: ignore[index]
    by_kind: dict[str, int] = {}
    for _, kind, _, _ in kept:
        by_kind[kind] = by_kind.get(kind, 0) + 1
    manifest["phrases"] = {
        "counts": counts,
        "by_kind": dict(sorted(by_kind.items())),
        "min_sitelinks": floor,
    }
    save_manifest(manifest)
    print(json.dumps(manifest["phrases"], indent=2))
    return 0


def cmd_pin_fst(fst: Path) -> int:
    """Pin the FST build.rs compiled (the `names::lexicon` test names the new hash): the
    manifest's fst_sha256/fst_bytes and gate-core's FST_SHA256 must all agree."""
    manifest = load_manifest()
    digest = sha256_file(fst)
    # OUT_DIR/phrases.fst (second look) is pinned like the names FST, under its own keys.
    prefix, const = ("phrases_", "PHRASES_FST_SHA256") if fst.name == "phrases.fst" else ("", "FST_SHA256")
    manifest[f"{prefix}fst_sha256"] = digest
    manifest[f"{prefix}fst_bytes"] = fst.stat().st_size
    save_manifest(manifest)
    src = TOOL.parents[1] / "gate-core" / "src" / "names" / "lexicon.rs"
    text = src.read_text()
    start = text.index(f'pub(crate) const {const}: &str = "') + len(f'pub(crate) const {const}: &str = "')
    src.write_text(text[:start] + digest + text[start + 64 :])
    print(f"fst_sha256 {digest}, {fst.stat().st_size} bytes")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="names-lexicon")
    sub = parser.add_subparsers(dest="command", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--pin", action="store_true", help="record the sha256 of files not pinned yet")
    wq = sub.add_parser("wikidata")
    wq.add_argument("--query", action="append", choices=wikidata.QUERIES, help="default: all")
    n = sub.add_parser("ngram")
    n.add_argument("--lang", action="append", choices=sorted(NGRAM_CORPORA), help="default: all four")
    b = sub.add_parser("build")
    b.add_argument("--no-ngram", action="store_true", help="provisional TSVs without Ngram flags (never commit)")
    pf = sub.add_parser("pin-fst")
    pf.add_argument("fst", type=Path)
    sub.add_parser("phrases-fetch")
    ph = sub.add_parser("phrases")
    ph.add_argument("--detector", type=Path, required=True, help="names_eval built without the phrase list")
    ph.add_argument("--min-sitelinks", type=int, required=True, help="the sitelinks floor (set by the wasm budget)")
    args = parser.parse_args()
    if args.command == "fetch":
        return cmd_fetch(args.pin)
    if args.command == "wikidata":
        return cmd_wikidata(args.query)
    if args.command == "ngram":
        return cmd_ngram(args.lang or list(NGRAM_CORPORA))
    if args.command == "pin-fst":
        return cmd_pin_fst(args.fst)
    if args.command == "phrases-fetch":
        return cmd_phrases_fetch()
    if args.command == "phrases":
        return cmd_phrases(args.detector, args.min_sitelinks)
    return cmd_build(args.no_ngram)


if __name__ == "__main__":
    sys.exit(main())
