"""Writes the third-party notices of every distributed artefact, and checks that the committed ones are
current. Stdlib only, offline: it reads the crate graphs with `cargo metadata` and `cargo tree --offline`
(run `cargo fetch` first where the registry cache is cold), the licence files from the crates' sources in
cargo's cache, and those of bundled npm packages from node_modules (the pnpm store).

    python3 packaging/notices/notices.py --check [--public] [--only OUT]...
    python3 packaging/notices/notices.py --write [--public] [--only OUT]...
    python3 packaging/notices/notices.py --report [--public]

artefacts.json (next to this file) lists the artefacts: for each, the file it writes (`out`), the Rust
package and the release targets whose binaries carry it, any npm packages bundled into it, and the
extra components linked in that no lockfile names (the Rust standard library, musl libc). Every target
of an artefact must link the same crates. A crate is in the notice when a normal (not build, not dev)
dependency path reaches it from the package for that target with the release features; proc-macro crates
run in the compiler and are not linked, so they are left out.

The notice lists every component with its declared licence and, where the declaration offers a choice,
the alternative taken: Apache-2.0 first, then MIT, the BSD licences and the other permissive ones, and a
copyleft alternative never while a permissive one exists; among those, the first whose text the component
ships. The texts follow, each once, with the components it covers. A component that ships no licence
file gets the SPDX standard text of the licence taken (texts/spdx/), marked as such, with the authors its
manifest names. The output is sorted and byte for byte the same on every machine: no paths, no dates.

--report prints, as Markdown, every component under a copyleft licence (GPL, LGPL, AGPL, MPL, EPL, CDDL…),
including where it is one alternative, or under a licence outside the usual permissive set.

Exit 0: written, current or reported; 1: a notice is stale (--check) or a component cannot be noticed;
2: usage.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import textwrap
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG = HERE / "artefacts.json"
TEXTS = HERE / "texts"
WIDTH = 100

# The order alternatives are taken in (lower first). Anything else permissive comes after these, and a
# copyleft licence last.
PREFERENCE = [
    "Apache-2.0", "MIT", "BSD-3-Clause", "BSD-2-Clause", "ISC", "Zlib", "BSL-1.0", "Unicode-3.0",
    "Unicode-DFS-2016", "MIT-0", "0BSD", "CC0-1.0", "Unlicense",
]
# The usual permissive licences: anything outside them (and their exceptions) is reported.
STANDARD = set(PREFERENCE)
STANDARD_EXCEPTIONS = {"LLVM-exception"}
COPYLEFT = re.compile(r"^(?:A?GPL|LGPL|MPL|EPL|CDDL|EUPL|CC-BY-SA|OSL|CPL|MS-RL|SSPL|CECILL)", re.I)
# Licences whose terms ask for no notice in a binary: no text is needed when the component ships none.
NO_NOTICE = {"MIT-0", "0BSD", "CC0-1.0", "Unlicense"}
FAMILY = {"BSD-1-Clause": "BSD", "BSD-2-Clause": "BSD", "BSD-3-Clause": "BSD",
          "Unicode-3.0": "Unicode", "Unicode-DFS-2016": "Unicode"}

LICENCE_FILE = re.compile(
    r"^(?:(?:licen[cs]e|copying|copyright|notice|unlicense|third[-_]party[-_]notices?)(?:[-._].*)?"
    r"|(?:mit|apache|bsd|zlib|isc)[-_]licen[cs]e(?:\..*)?)$", re.I)
NOTICE_FILE = re.compile(r"^(?:notice|copyright|third[-_]party[-_]notices?)(?:[-._].*)?$", re.I)
CODE = {".rs", ".py", ".c", ".h", ".cc", ".cpp", ".js", ".mjs", ".ts", ".json", ".toml", ".yml", ".yaml",
        ".sh", ".in", ".go", ".java", ".html", ".css", ".s", ".S"}
SKIP_DIRS = {"tests", "test", "benches", "bench", "examples", "example", "fuzz", "docs", "doc", "target",
             "node_modules", "testdata", "fixtures", ".git", ".github"}
MAX_DEPTH = 3


class Refused(Exception):
    pass


@dataclass(frozen=True)
class Text:
    label: str  # where it came from: a file name relative to the component, or the SPDX id
    text: str
    substituted: bool  # the SPDX standard text, because the component ships none
    note: str = ""


@dataclass
class Component:
    name: str
    version: str
    declared: str
    taken: tuple[str, ...]
    source: str
    texts: list[Text] = field(default_factory=list)

    @property
    def key(self) -> tuple:
        return (self.name.lower(), self.name, _version_key(self.version), self.source)

    @property
    def title(self) -> str:
        return f"{self.name} {self.version}".strip()


def _version_key(v: str) -> tuple:
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"[.+-]", v))


# --- SPDX expressions -------------------------------------------------------------------------------

_LEXEME = re.compile(r"\s*(\(|\)|/|[A-Za-z0-9.+:-]+)")


def _tokens(expr: str) -> list[str]:
    out, pos = [], 0
    expr = expr.strip()
    while pos < len(expr):
        m = _LEXEME.match(expr, pos)
        if not m:
            raise Refused(f"cannot read the licence expression {expr!r}")
        out.append(m.group(1))
        pos = m.end()
        while pos < len(expr) and expr[pos].isspace():
            pos += 1
    return out


def alternatives(expr: str) -> list[tuple[str, ...]]:
    """The licence expression as its alternatives: each a sorted tuple of the licences it combines
    (`A WITH exception` stays one). The legacy `/` reads as OR."""
    toks = _tokens(expr)
    if not toks:
        raise Refused("an empty licence expression")
    pos = 0

    def peek() -> str | None:
        return toks[pos] if pos < len(toks) else None

    def keyword(t: str | None, word: str) -> bool:
        return t is not None and t.upper() == word

    def or_expr() -> list[frozenset]:
        nonlocal pos
        alts = and_expr()
        while keyword(peek(), "OR") or peek() == "/":
            pos += 1
            alts = alts + [a for a in and_expr() if a not in alts]
        return alts

    def and_expr() -> list[frozenset]:
        nonlocal pos
        alts = atom()
        while keyword(peek(), "AND"):
            pos += 1
            right = atom()
            combined: list[frozenset] = []
            for a in alts:
                for b in right:
                    if a | b not in combined:
                        combined.append(a | b)
            alts = combined
        return alts

    def atom() -> list[frozenset]:
        nonlocal pos
        t = peek()
        if t == "(":
            pos += 1
            alts = or_expr()
            if peek() != ")":
                raise Refused(f"unbalanced parentheses in {expr!r}")
            pos += 1
            return alts
        if t is None or t in (")", "/") or keyword(t, "AND") or keyword(t, "OR") or keyword(t, "WITH"):
            raise Refused(f"cannot read the licence expression {expr!r}")
        pos += 1
        if keyword(peek(), "WITH"):
            pos += 1
            exc = peek()
            if exc is None or exc in ("(", ")", "/") or keyword(exc, "AND") or keyword(exc, "OR"):
                raise Refused(f"WITH needs an exception in {expr!r}")
            pos += 1
            return [frozenset([f"{t} WITH {exc}"])]
        return [frozenset([t])]

    alts = or_expr()
    if pos != len(toks):
        raise Refused(f"cannot read the licence expression {expr!r}")
    return [tuple(sorted(a)) for a in alts]


def _base(lic: str) -> str:
    return lic.split(" WITH ", 1)[0]


def _family(lic: str) -> str:
    return FAMILY.get(_base(lic), _base(lic))


def _is_copyleft(lic: str) -> bool:
    return bool(COPYLEFT.match(_base(lic)))


def _rank(lic: str) -> float:
    base = _base(lic)
    if _is_copyleft(lic):
        return 1000
    rank = PREFERENCE.index(base) if base in PREFERENCE else 100
    return rank + (0.5 if " WITH " in lic else 0)


def choose(expr: str, shipped: set[str]) -> tuple[str, ...]:
    """The alternative taken: never a copyleft one while a permissive one exists; by PREFERENCE; and
    the first whose texts the component ships (`shipped`: the licences of its licence files)."""
    alts = alternatives(expr)
    permissive = [a for a in alts if not any(_is_copyleft(lic) for lic in a)]
    candidates = sorted(permissive or alts, key=lambda a: (sorted((_rank(lic) for lic in a), reverse=True), len(a)))
    families = {_family(s) for s in shipped}
    for alt in candidates:
        if all(_family(lic) in families or _base(lic) in NO_NOTICE for lic in alt):
            return alt
    return candidates[0]


def flag(expr: str) -> str | None:
    """Why a declared licence is reported to the owner (copyleft, a copyleft alternative, or unusual),
    or None."""
    alts = alternatives(expr)
    with_copyleft = [a for a in alts if any(_is_copyleft(lic) for lic in a)]
    if with_copyleft and len(with_copyleft) == len(alts):
        return "copyleft"
    if with_copyleft:
        return "copyleft alternative"
    for alt in alts:
        for lic in alt:
            base, _, exc = lic.partition(" WITH ")
            if base not in STANDARD or (exc and exc not in STANDARD_EXCEPTIONS):
                return "unusual"
    return None


# --- Licence files ----------------------------------------------------------------------------------

_PHRASES = [
    ("Apache-2.0", ["apache license", "version 2.0"]),
    ("MIT", ["permission is hereby granted, free of charge", "the above copyright notice and this permission notice shall be included"]),
    ("BSD-3-Clause", ["redistribution and use in source and binary forms", "endorse or promote"]),
    ("ISC", ["permission to use, copy, modify, and/or distribute this software for any purpose", "provided that the above copyright notice"]),
    ("Zlib", ["this software is provided 'as-is'", "must not be misrepresented"]),
    ("Unlicense", ["this is free and unencumbered software released into the public domain"]),
    ("BSL-1.0", ["boost software license"]),
    ("Unicode-3.0", ["unicode license v3"]),
    ("Unicode-DFS-2016", ["unicode, inc. license agreement"]),
    ("MPL-2.0", ["mozilla public license version 2.0"]),
    ("CDLA-Permissive-2.0", ["community data license agreement", "permissive", "version 2.0"]),
    ("CC0-1.0", ["cc0 1.0 universal"]),
    ("LGPL", ["gnu lesser general public license"]),
    ("OFL-1.1", ["sil open font license", "version 1.1"]),
]
_NAMES = [
    ("UNLICENSE", "Unlicense"), ("APACHE", "Apache-2.0"), ("MIT", "MIT"), ("ZLIB", "Zlib"), ("ISC", "ISC"),
    ("BOOST", "BSL-1.0"), ("BSL", "BSL-1.0"), ("UNICODE", "Unicode"), ("MPL", "MPL-2.0"), ("CC0", "CC0-1.0"),
    ("CDLA", "CDLA-Permissive-2.0"), ("BSD", "BSD"),
]


_COMMENT = re.compile(r"^[ \t]*(?://+|#+|/\*+|\*+/?)(?=\s|$)", re.M)


def _squash(text: str) -> str:
    """A text's words, lowercased, without comment markers: for comparing and recognising texts."""
    return " ".join(_COMMENT.sub(" ", text.replace("\u2019", "'")).split()).lower()


def classify(name: str, text: str) -> set[str]:
    """The licences a licence file holds: by its name (LICENSE-MIT), else by its text."""
    stem = re.split(r"[.]", name.upper(), maxsplit=1)[0]
    words = set(re.split(r"[^A-Z0-9]+", stem))
    for token, lic in _NAMES:
        if token in words:
            if lic == "BSD":
                found = {x for x in classify("LICENSE", text) if _family(x) == "BSD"}
                return found or {"BSD-3-Clause"}
            if lic == "Unicode":
                found = {x for x in classify("LICENSE", text) if _family(x) == "Unicode"}
                return found or {"Unicode-3.0"}
            return {lic}
    squashed = _squash(text)
    found = {lic for lic, phrases in _PHRASES if all(p in squashed for p in phrases)}
    if "redistribution and use in source and binary forms" in squashed and "BSD-3-Clause" not in found:
        found.add("BSD-2-Clause")
    if not found and "permission is hereby granted, free of charge" in squashed:
        found.add("MIT-0")
    return found


def _read(path: Path) -> str:
    data = path.read_bytes()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    return text.lstrip("\ufeff")


def _tidy(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def _licence_files(top: Path) -> list[tuple[str, Path]]:
    """Licence and notice files in a source tree: at its root, and in subfolders up to MAX_DEPTH (the
    bundled C code of a -sys crate), never in tests, examples or docs. Sorted by relative path."""
    found = []
    for dirpath, dirnames, filenames in os.walk(top):
        rel = Path(dirpath).relative_to(top)
        depth = len(rel.parts)
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in SKIP_DIRS and depth < MAX_DEPTH)
        for name in sorted(filenames):
            if LICENCE_FILE.match(name) and Path(name).suffix not in CODE:
                found.append(((rel / name).as_posix(), Path(dirpath) / name))
    return sorted(found)


def _component_texts(name: str, version: str, declared: str, top: Path, source: str, authors: list[str],
                     extra_files: list[tuple[str, Path]] = ()) -> Component:
    files = _licence_files(top)
    for label, path in extra_files:
        if label not in {f for f, _ in files}:
            files.append((label, path))
    files.sort()
    root_files = [(label, _read(path)) for label, path in files if "/" not in label and not NOTICE_FILE.match(label)]
    sub_or_notice = [(label, _read(path)) for label, path in files if "/" in label or NOTICE_FILE.match(label)]
    shipped: set[str] = set()
    kinds = {}
    for label, text in root_files:
        kinds[label] = classify(label, text)
        shipped |= kinds[label]
    taken = choose(declared, shipped)
    taken_families = {_family(lic) for lic in taken}
    texts = [Text(label, text, False) for label, text in root_files if {_family(k) for k in kinds[label]} & taken_families]
    covered = {_family(k) for t in texts for k in kinds[t.label]}
    missing = [lic for lic in taken if _family(lic) not in covered and _base(lic) not in NO_NOTICE]
    unclassified = [(label, text) for label, text in root_files if not kinds[label]]
    if missing and unclassified:
        texts += [Text(label, text, False) for label, text in unclassified]
        missing = []
    for lic in missing:
        spdx = TEXTS / "spdx" / f"{_base(lic)}.txt"
        if not spdx.is_file():
            raise Refused(f"{name} {version}: ships no text for {lic} ({declared}), and "
                          f"texts/spdx/{_base(lic)}.txt does not exist: add the SPDX standard text")
        who = "; ".join(authors) if authors else "none named"
        texts.append(Text(f"{_base(lic)} (SPDX standard text)", _read(spdx), True,
                          f"{name} {version} ships no licence file; its manifest names as authors: {who}"))
    texts += [Text(label, text, False) for label, text in sub_or_notice]
    return Component(name, version, declared, taken, source, texts)


def crate_component(name: str, version: str, declared: str | None, top: Path, source: str, authors: list[str],
                    license_file: str | None = None) -> Component:
    """A crate's component: its licence files from its source folder. A git crate whose folder has
    none takes those of the nearest parent up to the checkout's root (a workspace's licence)."""
    if not declared:
        if not license_file:
            raise Refused(f"{name} {version} declares no licence")
        declared = f"LicenseRef-{name}"
    extra = [(Path(license_file).name, top / license_file)] if license_file and (top / license_file).is_file() else []
    if source.startswith("git") and not _licence_files_at_root(top) and not extra:
        here = top
        while not _licence_files_at_root(here) and here != here.parent \
                and not (here / ".cargo-ok").exists() and not (here / ".git").exists():
            here = here.parent
        if here != top and _licence_files_at_root(here):
            extra = [(label, path) for label, path in _licence_files(here) if "/" not in label]
    if declared.startswith("LicenseRef-") and not extra and not _licence_files(top):
        raise Refused(f"{name} {version}: {declared} has no licence file to quote")
    return _component_texts(name, version, declared, top, source, authors, extra)


def _licence_files_at_root(top: Path) -> bool:
    return top.is_dir() and any(LICENCE_FILE.match(p.name) and p.suffix not in CODE for p in top.iterdir() if p.is_file())


def npm_component(name: str, start: Path, root: Path) -> Component:
    """A bundled npm package: resolved as Node would from `start` (node_modules, walking up to the
    repository root), its licence from package.json and its licence files from the package folder."""
    here = start.resolve()
    root = root.resolve()
    while True:
        candidate = here / "node_modules" / name / "package.json"
        if candidate.is_file():
            break
        if here == root or here == here.parent:
            raise Refused(f"the npm package {name} is not installed under {start} (pnpm install first)")
        here = here.parent
    pkg_dir = candidate.parent.resolve()
    manifest = json.loads(candidate.read_text())
    declared = manifest.get("license")
    if isinstance(declared, dict):
        declared = declared.get("type")
    if not isinstance(declared, str) or not declared:
        raise Refused(f"the npm package {name} declares no licence")
    authors = []
    author = manifest.get("author")
    if isinstance(author, dict):
        author = author.get("name")
    if isinstance(author, str) and author:
        authors.append(author)
    comp = _component_texts(manifest.get("name", name), str(manifest.get("version", "")), declared, pkg_dir,
                            "npm", authors)
    return comp


# --- Cargo ------------------------------------------------------------------------------------------

def _cargo(args: list[str], root: Path) -> str:
    try:
        result = subprocess.run(["cargo", *args], cwd=root, capture_output=True, text=True,
                                env={**os.environ, "CARGO_TERM_COLOR": "never"})
    except FileNotFoundError:
        raise Refused("cargo is not installed") from None
    if result.returncode != 0:
        raise Refused(f"cargo {' '.join(args)} failed:\n{result.stderr.strip()}")
    return result.stdout


_TREE_LINE = re.compile(r"^(\S+) v(\S+)(?: \((.+?)\))?(?: \(\*\))?$")


def _source_label(source: str) -> str:
    if source.startswith("registry+https://github.com/rust-lang/crates.io-index") or source == "registry+https://index.crates.io/" \
            or source.startswith("sparse+https://index.crates.io/"):
        return "crates.io"
    if source.startswith("git+"):
        url, _, rev = source[4:].partition("#")
        return f"git {url.split('?', 1)[0]} @ {rev[:7]}"
    if source.startswith(("registry+", "sparse+")):
        return source.split("+", 1)[1]
    raise Refused(f"unknown package source {source!r}")


def cargo_components(root: Path, cfg: dict) -> list[Component]:
    manifest = root / cfg["manifest"]
    meta = json.loads(_cargo(["metadata", "--format-version", "1", "--locked", "--offline",
                              "--manifest-path", str(manifest)], root))
    by_name: dict[tuple[str, str], list[dict]] = {}
    for pkg in meta["packages"]:
        by_name.setdefault((pkg["name"], pkg["version"]), []).append(pkg)
    sets = {}
    for target in cfg["targets"]:
        args = ["tree", "--offline", "--locked", "--manifest-path", str(manifest), "-p", cfg["package"],
                "-e", "normal,no-proc-macro", "--target", target, "--prefix", "none", "-f", "{p}"]
        if cfg.get("features"):
            args += ["--features", ",".join(cfg["features"])]
        ids = set()
        for line in _cargo(args, root).splitlines():
            line = line.strip()
            if not line:
                continue
            m = _TREE_LINE.match(line)
            if not m:
                raise Refused(f"cannot read cargo tree's line {line!r}")
            candidates = by_name.get((m.group(1), m.group(2)), [])
            if len(candidates) > 1 and m.group(3):
                candidates = [p for p in candidates if p["source"] and m.group(3) in p["source"]] or \
                    [p for p in candidates if p["source"] is None]
            if len(candidates) != 1:
                raise Refused(f"cannot tell which package {line!r} is")
            ids.add(candidates[0]["id"])
        sets[target] = ids
    first = cfg["targets"][0]
    for target, ids in sets.items():
        if ids != sets[first]:
            pkgs = {p["id"]: p for p in meta["packages"]}
            diff = sorted(f"{pkgs[i]['name']} {pkgs[i]['version']}" for i in ids ^ sets[first])
            raise Refused(f"{cfg['package']}: {target} and {first} link different crates ({', '.join(diff)}); "
                          "give them separate notices")
    comps = []
    root_resolved = root.resolve()
    for pkg in meta["packages"]:
        if pkg["id"] not in sets[first]:
            continue
        top = Path(pkg["manifest_path"]).parent
        if pkg["source"] is None:
            # A path dependency: ours, inside the repository (anything else is refused).
            if root_resolved not in top.resolve().parents and top.resolve() != root_resolved:
                raise Refused(f"{pkg['name']} is a path dependency outside the repository")
            continue
        comps.append(crate_component(pkg["name"], pkg["version"], pkg.get("license"), top,
                                     _source_label(pkg["source"]), list(pkg.get("authors") or []),
                                     pkg.get("license_file")))
    return comps


# --- Extras -----------------------------------------------------------------------------------------

def extra_component(cfg: dict) -> Component:
    texts = []
    for t in cfg["texts"]:
        texts.append(Text(t["label"], _read(TEXTS / t["file"]), False, t.get("note", "")))
    return Component(cfg["name"], cfg.get("version", ""), cfg["license"], tuple(cfg["taken"]), cfg["source"], texts)


# --- Rendering --------------------------------------------------------------------------------------

def _wrap(text: str, indent: str = "") -> list[str]:
    return textwrap.wrap(text, WIDTH, initial_indent=indent, subsequent_indent=indent,
                         break_long_words=False, break_on_hyphens=False) or [indent.rstrip()]


def render(art: dict, components: list[Component]) -> str:
    comps = sorted(components, key=lambda c: c.key)
    title = f"Third-party notices: {art['title']}"
    out = [title, "=" * len(title), ""]
    for para in art.get("intro", []):
        out += _wrap(para) + [""]
    out += _wrap("Generated by packaging/notices/notices.py from the lockfiles and the components' own "
                 "licence files; do not edit by hand. Each licence text appears once, after the list of the "
                 "components it covers. Where a component offers a choice of licences, the one taken is named.")
    out.append("")
    heading = f"Components ({len(comps)})"
    out += [heading, "-" * len(heading), ""]
    if not comps:
        out.append("None.")
    for c in comps:
        declared = " ".join(c.declared.split())
        taken = " AND ".join(c.taken)
        lic = declared if taken == declared else f"{declared}; taken: {taken}"
        out += _wrap(f"{c.title}: {lic} ({c.source})", "")
    out.append("")
    # Each distinct text once; the representative is the first component's copy, in component order.
    groups: dict[tuple[str, str], dict] = {}
    for c in comps:
        for t in c.texts:
            key = (_squash(_tidy(t.text)), t.note)
            g = groups.setdefault(key, {"text": t, "covers": []})
            if c.title not in g["covers"]:
                g["covers"].append(c.title)
    if groups:
        heading = "Licence texts"
        out += [heading, "-" * len(heading)]
    for n, g in enumerate(groups.values(), 1):
        t: Text = g["text"]
        lics = sorted(classify(t.label.split("/")[-1], t.text))
        what = " AND ".join(lics) if lics else ("notice" if NOTICE_FILE.match(t.label.split("/")[-1]) else "licence file")
        what = t.label if t.substituted else f"{what} ({t.label})"
        out += ["", "~" * 79, f"[{n}] {what}"]
        out += _wrap("Covers: " + ", ".join(g["covers"]))
        if t.note:
            out += _wrap(t.note)
        out += ["~" * 79, "", _tidy(t.text)]
    return "\n".join(out).rstrip("\n") + "\n"


# --- The artefacts ----------------------------------------------------------------------------------

def load_config(also: str | None = None) -> dict:
    config = json.loads(CONFIG.read_text())
    if also:
        config["artefacts"] += json.loads(Path(also).read_text())["artefacts"]
    return config


def build(root: Path, art: dict, config: dict) -> tuple[str, list[Component]]:
    comps: list[Component] = []
    if "cargo" in art:
        comps += cargo_components(root, art["cargo"])
    npm = art.get("npm")
    if npm:
        comps += [npm_component(name, root / npm["from"], root) for name in npm.get("bundled", [])]
    for name in art.get("extras", []):
        comps.append(extra_component(config["extras"][name]))
    seen = set()
    for c in comps:
        if (c.name, c.version, c.source) in seen:
            raise Refused(f"{c.title} is listed twice")
        seen.add((c.name, c.version, c.source))
    return render(art, comps), comps


def report(rows: list[tuple[str, Component, str]]) -> str:
    out = ["| Component | Declared licence | Why | Taken | Artefacts |", "|---|---|---|---|---|"]
    merged: dict[tuple, dict] = {}
    for out_path, comp, why in rows:
        m = merged.setdefault((comp.key, comp.declared), {"comp": comp, "why": why, "arts": []})
        m["arts"].append(out_path)
    for (_, _), m in sorted(merged.items(), key=lambda kv: kv[0][0]):
        c = m["comp"]
        out.append(f"| {c.title} ({c.source}) | `{' '.join(c.declared.split())}` | {m['why']} | "
                   f"`{' AND '.join(c.taken)}` | {', '.join(f'`{a}`' for a in sorted(set(m['arts'])))} |")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Third-party notices for every distributed artefact.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="fail unless every notice is current")
    mode.add_argument("--write", action="store_true", help="write every notice")
    mode.add_argument("--report", action="store_true", help="print the copyleft and unusual licences")
    ap.add_argument("--root", default=".", help="the repository root (default: the current folder)")
    ap.add_argument("--public", action="store_true", help="only the artefacts the public repository builds")
    ap.add_argument("--also", metavar="FILE", help="a second list of artefacts, for ones that another repository builds")
    ap.add_argument("--only", action="append", default=[], help="only this artefact's out path (repeatable)")
    ap.add_argument("--compare-dir", help="--check against the files under this folder instead of --root")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    config = load_config(args.also)
    arts = [a for a in config["artefacts"] if (a["public"] or not args.public) and (not args.only or a["out"] in args.only)]
    unknown = set(args.only) - {a["out"] for a in config["artefacts"]}
    if unknown:
        print(f"notices: no artefact writes {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    stale = []
    rows = []
    try:
        for art in arts:
            text, comps = build(root, art, config)
            if args.report:
                rows += [(art["out"], c, why) for c in comps if (why := flag(c.declared))]
                continue
            target = (Path(args.compare_dir) if args.compare_dir else root) / art["out"]
            if args.write:
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.is_file() or target.read_text() != text:
                    target.write_text(text)
                    print(f"notices: wrote {art['out']} ({len(comps)} components)")
                else:
                    print(f"notices: {art['out']} is current ({len(comps)} components)")
            elif not target.is_file() or target.read_text() != text:
                stale.append(art["out"])
            else:
                print(f"notices: {art['out']} is current ({len(comps)} components)")
    except Refused as e:
        print(f"notices: {e}", file=sys.stderr)
        return 1
    if args.report:
        sys.stdout.write(report(rows))
        return 0
    if stale:
        script = Path(__file__).resolve()
        script_name = script.relative_to(root).as_posix() if script.is_relative_to(root) else str(script)
        for out in stale:
            print(f"notices: {out} is stale: a dependency changed; run "
                  f"`python3 {script_name} --write` and commit the result", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
