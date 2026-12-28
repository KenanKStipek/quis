"""The entity phrase list (second look, names v1; decided 2026-10-06): multi-word names of
well-known works, franchises, organisations, brands, methods, holidays, events and places that
hold a personal name ("Harry Potter", "Aston Martin", "Carnegie Mellon", "Valentine's Day"). The
detector reports no name inside one (`gate-core/src/names`, N0).

Source: Wikidata (CC0), queried on QLever one category and language at a time
(`queries/entity_phrases.rq`, `eponym_phrases.rq`, `human_labels.rq`), each once, with a pause
between queries. The committed `data/names/phrases.tsv`, not the live queries, pins the list.

The build keeps a label when, in this order:
0. its item is neither a human (any item of the cached human slices: humans named after someone carry
   P138 and come back as "eponyms", and their aliases name them) nor a
   Wikimedia-internal page (`INTERNAL_ITEMS`; the queries also exclude `INTERNAL_CLASSES` and humans
   for any later fetch);
1. it reads as the detector reads text: letters, spaces, hyphens, apostrophes, `&` and `.` only,
   cut at a subtitle (`:`, ` (`, ` - `, ` – `, ` — `, `,`); no digit; 2–8 words, or one hyphenated
   word; possessives dropped ("Valentine's Day" → `valentine day`);
2. one of its words (or of a hyphenated word's pieces) is a name key of the lexicon, or its first
   word is a honorific ("Doctor Who");
3. it hides no real person's name. A human's (Q5) label or alias in the four languages counts,
   also without its initials ("George W. Bush" → `george bush`; aliases since the second
   look: "President Bush", "E. Rutherford"). A work or franchise is dropped when such a human is
   at least as well known (sitelinks: "Steve Jobs" the film), so a title that is a character's
   name hides the character ("Harry Potter", "Jane Eyre": the accepted precision-first trade);
   anything else when such a human has at least HUMAN_MIN_SITELINKS ("Robert Bosch" the
   company). Shaped like a person's name (a given-name key first, a name key last, two to four
   words), an alias is dropped (aliases name members, characters and pseudonyms: "Ian Curtis"),
   and so is an eponym (named after a person, and called like one: "Homer Simpson");
4. the detector, as built without the list, reports a name inside it in a carrier sentence of
   the label's language (at a sentence start or mid-sentence): a phrase it already rejects ("San
   José") costs no bytes.

The kept keys are ranked by sitelinks (the item's; the best item per key), and those of items
with at least `--min-sitelinks` go into `phrases.tsv` (the floor is set by the wasm size budget).
"""

import hashlib
import json
import re
import subprocess
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .fold import fold
from .net import post_query
from .sources import WIKIDATA_ENDPOINT

LANGS = ("en", "de", "es", "fr")
MIN_SITELINKS = 25
HUMAN_MIN_SITELINKS = 10
PAUSE_SECONDS = 5
MAX_WORDS = 8

# The categories decided on: Wikidata classes whose instances (of any subclass) count.
CATEGORIES: dict[str, tuple[str, ...]] = {
    "work": ("Q17537576",),  # creative work
    "franchise": ("Q196600", "Q559618"),  # media franchise, fictional universe
    "organisation": ("Q43229", "Q215380"),  # organization (companies, institutions, universities), musical group
    "brand": ("Q431289", "Q7397", "Q17558136"),  # brand, software, YouTube channel
    "method": (
        "Q65943",  # theorem
        "Q8366",  # algorithm
        "Q408891",  # scientific law
        "Q214070",  # physical law
        "Q1799072",  # method
        "Q27318",  # test
        "Q873512",  # psychological test
        "Q147027",  # thought experiment
        "Q483372",  # paradox
    ),
    "holiday": ("Q1445650", "Q16675435", "Q15275719"),  # holiday, observance, recurring event
    "place": ("Q486972", "Q56061", "Q82794", "Q5107"),  # human settlement, admin. entity, region, continent
}


# Wikimedia-internal classes: an item of one is a page of the wiki, not an entity.
INTERNAL_CLASSES = (
    ("Q4167410", "Wikimedia disambiguation page"),
    ("Q11266439", "Wikimedia template"),
    ("Q4167836", "Wikimedia category"),
    ("Q13406463", "Wikimedia list article"),
    ("Q17442446", "Wikimedia internal item"),
)

# Wikimedia-internal items in the slices fetched on 2026-10-06, before the queries excluded them
# (checked by their P31). One template's English label had been vandalised to a
# private person's name.
INTERNAL_ITEMS = (
    ("Q5828539", "Wikimedia template (MONTHNAME); its English label was vandalised"),
    ("Q179404", "Wikimedia disambiguation page"),
    ("Q193415", "Wikimedia disambiguation page"),
)


@dataclass(frozen=True)
class Label:
    item: str
    sitelinks: int
    text: str
    lang: str
    kind: str
    alias: bool


def query_text(template: str, lang: str, classes: Iterable[str] = (), minimum: int = MIN_SITELINKS) -> str:
    return (
        template.replace("{CLASSES}", " ".join(f"wd:{c}" for c in classes))
        .replace("{LANG}", lang)
        .replace("{MIN_SITELINKS}", str(minimum))
    )


def fetch(query_dir: Path, cache: Path) -> dict[str, object]:
    """Run every slice once into cache/wikidata_phrases/; returns the manifest record."""
    out_dir = cache / "wikidata_phrases"
    out_dir.mkdir(parents=True, exist_ok=True)
    templates = {
        name: (query_dir / f"{name}.rq").read_text() for name in ("entity_phrases", "eponym_phrases", "human_labels")
    }
    slices: list[tuple[str, str, str]] = []
    for kind, classes in CATEGORIES.items():
        for lang in LANGS:
            slices.append((f"{kind}_{lang}", lang, query_text(templates["entity_phrases"], lang, classes)))
    for lang in LANGS:
        slices.append((f"eponym_{lang}", lang, query_text(templates["eponym_phrases"], lang)))
        slices.append((f"human_{lang}", lang, query_text(templates["human_labels"], lang, minimum=HUMAN_MIN_SITELINKS)))
    results: dict[str, dict[str, object]] = {}
    for n, (name, _, text) in enumerate(slices):
        path = out_dir / f"{name}.tsv"
        if not path.exists():
            if n:
                time.sleep(PAUSE_SECONDS)
            body = post_query(WIKIDATA_ENDPOINT, text)
            if not body.startswith(b"?item"):
                raise RuntimeError(f"{name}: {body[:300]!r}")
            path.write_bytes(body)
        data = path.read_bytes()
        results[name] = {"rows": data.count(b"\n") - 1, "result_sha256": hashlib.sha256(data).hexdigest()}
        print(f"{name}: {results[name]['rows']} rows", flush=True)
    return {
        "endpoint": WIKIDATA_ENDPOINT,
        "queries": {
            f"apps/gate/tools/names/queries/{name}.rq": hashlib.sha256(t.encode()).hexdigest()
            for name, t in templates.items()
        },
        "min_sitelinks": MIN_SITELINKS,
        "human_min_sitelinks": HUMAN_MIN_SITELINKS,
        "categories": {k: list(v) for k, v in CATEGORIES.items()},
        "slices": results,
        "retrieved": time.strftime("%Y-%m-%d", time.gmtime()),
    }


ROW = re.compile(
    r'^<http://www\.wikidata\.org/entity/(Q\d+)>\t"?(\d+)"?(?:\^\^<[^>]*>)?\t"(.*)"@([a-z-]+)\t"(label|alias)"$'
)


def read_slice(path: Path, kind: str) -> Iterable[Label]:
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        m = ROW.match(line)
        if m is None:
            continue
        text = m.group(3).replace('\\"', '"').replace("\\\\", "\\")
        yield Label(m.group(1), int(m.group(2)), text, m.group(4), kind, m.group(5) == "alias")


SUBTITLE = re.compile(r":| \(|,| - | – | — ")
DASH = re.compile(r"(?<=[^\W\d_])[–—‐‑](?=[^\W\d_])")
ALLOWED = re.compile(r"^[^\W\d_]+(?:[ '’&.\-]+[^\W\d_]*)*[.']?$")
WORD = re.compile(r"[^\W\d_]+(?:['’\-][^\W\d_]+)*(?:['’]s?)?")


def words(label: str) -> list[str] | None:
    """The folded words of a label as the detector reads it, or None when it does not qualify
    (rule 1 of the module docstring)."""
    # A dash between letters joins words like a hyphen ("Myers–Briggs").
    main = DASH.sub("-", SUBTITLE.split(label, maxsplit=1)[0].strip())
    if not main or any(c.isdigit() for c in main) or not ALLOWED.match(main):
        return None
    out = []
    for w in WORD.findall(main):
        for suffix in ("'s", "’s"):
            if w.endswith(suffix) and len(w) > len(suffix) + 1:
                w = w[: -len(suffix)]
        w = w.rstrip("'’")
        out.append(fold(w))
    if not out or len(out) > MAX_WORDS:
        return None
    if len(out) == 1 and "-" not in out[0]:
        return None
    return out


def person_shaped(ws: list[str], given: frozenset[str], names: frozenset[str]) -> bool:
    """A given-name key first and a name key last, two to four words ("Ian Curtis")."""
    return 2 <= len(ws) <= 4 and ws[0] in given and ws[-1] in names


def name_word(ws: list[str], names: frozenset[str], honorifics: frozenset[str]) -> bool:
    """Rule 2: a word or a hyphen piece is a name key, or the first word is a honorific."""
    if ws[0] in honorifics:
        return True
    return any(w in names or any(p in names for p in w.split("-")) for w in ws)


def honorifics_of(lists_rs: Path) -> frozenset[str]:
    """The detector's honorifics (`HONORIFICS` in gate-core/src/names/lists.rs)."""
    text = lists_rs.read_text(encoding="utf-8")
    block = text[text.index("pub(crate) const HONORIFICS") :]
    block = block[: block.index("];")]
    return frozenset(re.findall(r'\("([a-z]+)",', block))


CARRIERS = {
    "en": ("{} is what we talked about.", "Yesterday we talked about {} for an hour."),
    "de": ("{} ist das Thema von heute.", "Gestern haben wir lange über {} gesprochen."),
    "es": ("{} es el tema de hoy.", "Ayer hablamos mucho de {} con ellos."),
    "fr": ("{} est le sujet du jour.", "Hier, nous avons longtemps parlé de {} avec eux."),
}


def detected(detector: Path, labels: list[tuple[str, str]]) -> set[int]:
    """Rule 4: the indices of the labels (text, language) the detector reports a name inside, in
    either carrier sentence (`names_eval --emit-spans`)."""
    with tempfile.TemporaryDirectory() as tmp:
        items, spans = Path(tmp) / "items.jsonl", Path(tmp) / "spans.jsonl"
        with items.open("w", encoding="utf-8") as f:
            for n, (text, lang) in enumerate(labels):
                for k, carrier in enumerate(CARRIERS[lang]):
                    item = {
                        "id": f"{n}-{k}",
                        "set": "phrases",
                        "lang": lang,
                        "text": carrier.format(text),
                        "gold": None,
                    }
                    f.write(json.dumps(item, ensure_ascii=False) + "\n")
        subprocess.run([str(detector), "--emit-spans", str(spans), str(items)], check=True, stdout=subprocess.DEVNULL)
        hits: set[int] = set()
        for line in spans.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            n, k = (int(x) for x in row["id"].split("-"))
            text = labels[n][0]
            at = len(CARRIERS[labels[n][1]][k].split("{}")[0].encode())
            end = at + len(text.encode())
            if any(s < end and at < e for s, e in row["spans"]):
                hits.add(n)
    return hits


def human_items(out_dir: Path) -> set[str]:
    """The item ids of the cached human slices (humans with at least HUMAN_MIN_SITELINKS)."""
    items: set[str] = set()
    for lang in LANGS:
        items.update(lab.item for lab in read_slice(out_dir / f"human_{lang}.tsv", "human"))
    return items


def build(
    cache: Path, given: frozenset[str], names: frozenset[str], honorifics: frozenset[str], detector: Path, floor: int
) -> tuple[list[tuple[str, str, int, str]], dict[str, int]]:
    """The ranked list: (key, kind, sitelinks, item) of the keys with at least `floor` sitelinks, and
    counts per step."""
    out_dir = cache / "wikidata_phrases"
    humans: dict[str, int] = {}
    for lang in LANGS:
        for lab in read_slice(out_dir / f"human_{lang}.tsv", "human"):
            ws = words(lab.text)
            if ws is not None:
                for key in {" ".join(ws), " ".join(w for w in ws if len(w) > 1)}:
                    humans[key] = max(humans.get(key, 0), lab.sitelinks)
    excluded = human_items(out_dir) | {item for item, _ in INTERNAL_ITEMS}
    counts = {"labels": 0, "not_a_human_or_internal_item": 0, "shape": 0, "name": 0, "not_a_human": 0}
    counts["keys_main_or_not_person_shaped"] = 0
    counts.update({"detected": 0, "keys": 0})
    best: dict[str, tuple[int, str, str, str, str]] = {}  # key -> (sitelinks, kind, item, text, lang)
    main_label: set[str] = set()
    for name in [f"{k}_{lang}" for k in (*CATEGORIES, "eponym") for lang in LANGS]:
        kind = name.rsplit("_", 1)[0]
        for lab in read_slice(out_dir / f"{name}.tsv", kind):
            counts["labels"] += 1
            if lab.item in excluded:
                continue
            counts["not_a_human_or_internal_item"] += 1
            ws = words(lab.text)
            if ws is None:
                continue
            counts["shape"] += 1
            if not name_word(ws, names, honorifics):
                continue
            counts["name"] += 1
            key = " ".join(ws)
            human = humans.get(key, 0)
            if human >= (lab.sitelinks if kind in ("work", "franchise") else HUMAN_MIN_SITELINKS):
                continue
            if kind == "eponym" and person_shaped(ws, given, names):
                continue
            counts["not_a_human"] += 1
            if not lab.alias:
                main_label.add(key)
            main = DASH.sub("-", SUBTITLE.split(lab.text, maxsplit=1)[0].strip())
            old = best.get(key)
            if old is None or (lab.sitelinks, lab.item) > (old[0], old[2]):
                best[key] = (lab.sitelinks, kind, lab.item, main, lab.lang)
    keys = sorted(k for k in best if k in main_label or not person_shaped(k.split(" "), given, names))
    counts["keys_main_or_not_person_shaped"] = len(keys)
    hits = detected(detector, [(best[k][3], best[k][4]) for k in keys])
    counts["detected"] = len(hits)
    kept = [(k, best[k][1], best[k][0], best[k][2]) for n, k in enumerate(keys) if n in hits]
    kept.sort(key=lambda r: (-r[2], r[0]))
    kept = [r for r in kept if r[2] >= floor]
    counts["keys"] = len(kept)
    return kept, counts
