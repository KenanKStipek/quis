#!/usr/bin/env python3
"""Lay the pieces of one build of quis into a folder that `quis setup` and `quis update --from` take.

    python3 -I -B apps/aam/scripts/build-folder.py --quis target/release/quis --packs <dir> --yaml <dir> \\
        --app <…/Quis.app> --commit <sha> --out <new folder>

`--packs` holds the two npm tarballs that `packages/aam/scripts/npm-pack.mjs` writes (archangelmichael-aam-*.tgz and
archangelmichael-aam-pi-*.tgz), built from the same commit as quis; `--yaml` is the unpacked `yaml` package they depend on
(`packages/aam/node_modules/yaml`). Without `--packs` the build has no extension for pi. `--app` is the desktop app as
Tauri bundles it (macOS), which `quis setup` puts into the person's Applications folder; a build may leave it out. quis and
the app are signed before this: `build.json` names each file's SHA-256, and quis uses nothing that isn't what it names.
`--beside` puts files for a person to read (the licence, the notices) next to it, which `build.json` doesn't name. `--tar`
also writes the folder as one archive, the same bytes for the same files: owned by root, so that whoever unpacks it, root
included, gets files that are their own.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
import time
from pathlib import Path, PurePosixPath

NAMES = {"aam": "archangelmichael-aam", "aam-pi": "archangelmichael-aam-pi"}


def unpack(tarball: Path, to: Path) -> None:
    """The files of an npm tarball, all below `package/`: plain files only."""
    with tarfile.open(tarball) as tar:
        for member in tar:
            parts = PurePosixPath(member.name).parts
            if member.isdir():
                continue
            if not member.isfile() or parts[:1] != ("package",) or ".." in parts:
                raise SystemExit(f"{tarball}: {member.name} is not a file of the package")
            target = to.joinpath(*parts[1:])
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            assert source is not None
            target.write_bytes(source.read())


def one(packs: Path, stem: str) -> Path:
    found = [p for p in packs.glob(f"{stem}-*.tgz") if re.fullmatch(rf"{stem}-\d+\.\d+\.\d+[^/]*\.tgz", p.name)]
    if len(found) != 1:
        raise SystemExit(f"{packs} holds {len(found)} tarballs of {stem}; it needs one")
    return found[0]


def time_of(commit: str) -> int:
    """The commit's time, by which one build is later than another of the same version; now for one git doesn't know."""
    if re.fullmatch(r"[0-9a-f]{7,64}", commit):
        show = ["git", "-C", str(Path(__file__).parent), "show", "-s", "--format=%ct", f"{commit}^{{commit}}"]
        found = subprocess.run(show, capture_output=True, text=True, check=False).stdout.strip()
        if found.isdigit():
            return int(found)
    return int(time.time())


def pack(folder: Path, made: int, to: Path) -> None:
    """The folder as a .tar.gz: names in order, one time, rights 755 or 644, root's."""
    with to.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped, tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in [folder, *sorted(folder.rglob("*"))]:
            entry = tarfile.TarInfo(path.relative_to(folder.parent).as_posix())
            entry.mtime = made
            if path.is_dir():
                entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(entry)
            else:
                data = path.read_bytes()
                entry.size, entry.mode = len(data), 0o755 if path.stat().st_mode & 0o100 else 0o644
                tar.addfile(entry, io.BytesIO(data))


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--quis", type=Path, required=True)
    parser.add_argument("--packs", type=Path)
    parser.add_argument("--yaml", type=Path)
    parser.add_argument("--app", type=Path)
    parser.add_argument("--beside", type=Path, action="append", default=[], metavar="FILE[=NAME]")
    parser.add_argument("--tar", type=Path)
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out: Path = args.out
    out.mkdir(parents=True)  # a new folder: nothing of another build can be in it
    shutil.copyfile(args.quis, out / "quis")
    (out / "quis").chmod(0o755)
    if args.packs:
        if not args.yaml:
            parser.error("--packs needs --yaml")
        modules = out / "aam-pi/node_modules"
        for name, stem in NAMES.items():
            unpack(one(args.packs, stem), modules / "@archangelmichael" / name)
        shutil.copytree(args.yaml, modules / "yaml", symlinks=False)
    if args.app:
        # Its signature names every file, so all of them come along; a bundle of ours has no links.
        links = [p for p in args.app.rglob("*") if p.is_symlink()]
        if links or not (args.app / "Contents/MacOS/quis-desktop").is_file():
            raise SystemExit(f"{args.app} is not the app this knows: {links[:1] or 'no Contents/MacOS/quis-desktop'}")
        shutil.copytree(args.app, out / "app")
    files = {p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.rglob("*")) if p.is_file()}
    manifest = {"v": 1, "version": args.version, "commit": args.commit, "made": time_of(args.commit), "files": files}
    (out / "build.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    for file in args.beside:
        source, _, name = str(file).partition("=")
        name = name or Path(source).name
        if name in ("", ".", "..") or "/" in name or (out / name).exists():
            raise SystemExit(f"--beside {file}: {name!r} can't stand beside the build's own files")
        shutil.copyfile(source, out / name)
    if args.tar:
        pack(out, manifest["made"], args.tar)
    print(f"{out}: {len(files)} files")


if __name__ == "__main__":
    main()
