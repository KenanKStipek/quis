"""Writes a release's quis-release.json, install.sh, SHA256SUMS and release notes from the archives the release
workflow built. Stdlib only; run by .github/workflows/release.yml.

    python3 packaging/release/quis_release.py files --dist dist --version 0.1.0 --repository <owner>/quis

dist/ holds, per platform, quis-v<version>-<target>.tar.gz, its .sha256 file and size-<target>.txt (the stripped quis
binary's size in bytes). Every archive is hashed again and must match its .sha256 file; exactly the four platforms,
nothing else. SHA256SUMS lists the archives, install.sh and quis-release.json. install.sh (packaging/install/install.sh.in
with this release's digests in it) is what the one line gets: GitHub leads releases/latest/download/install.sh to the
newest release's. quis-release.json is what the Claude Code plugin pins, so its shape is fixed: version, repository, and
per platform the archive's name and its SHA-256 (validate_release).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-musl",
)
VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?")
OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
REPOSITORY_RE = re.compile(rf"{OWNER}/[A-Za-z0-9._-]{{1,100}}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
INSTALL_TEMPLATE = Path(__file__).resolve().parents[1] / "install/install.sh.in"


class Refused(Exception):
    pass


def validate_release(doc: object) -> dict:
    """quis-release.json's shape, field by field, as the plugin's pin takes it."""
    if not isinstance(doc, dict) or set(doc) != {"version", "repository", "platforms"}:
        raise Refused("quis-release.json must have exactly version, repository and platforms")
    version, repo, platforms = doc["version"], doc["repository"], doc["platforms"]
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise Refused(f"version {version!r} is not MAJOR.MINOR.PATCH[-PRERELEASE]")
    if (
        not isinstance(repo, str)
        or not REPOSITORY_RE.fullmatch(repo)
        or repo.split("/")[1] in (".", "..")
        or repo.endswith(".git")
    ):
        raise Refused(f"repository {repo!r} is not a GitHub owner/name slug")
    if not isinstance(platforms, dict) or set(platforms) != set(TARGETS):
        raise Refused(f"platforms must be exactly {', '.join(TARGETS)}")
    seen = set()
    for target in TARGETS:
        entry = platforms[target]
        if not isinstance(entry, dict) or set(entry) != {"archive", "sha256"}:
            raise Refused(f"platforms.{target} must have exactly archive and sha256")
        if entry["archive"] != f"quis-v{version}-{target}.tar.gz":
            raise Refused(f"platforms.{target}.archive is not quis-v{version}-{target}.tar.gz")
        if not isinstance(entry["sha256"], str) or not DIGEST_RE.fullmatch(entry["sha256"]):
            raise Refused(f"platforms.{target}.sha256 is not 64 lower-case hex digits")
        if entry["sha256"] in seen:
            raise Refused(f"platforms.{target}.sha256 repeats another platform's")
        seen.add(entry["sha256"])
    return doc


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def collect(dist: Path, version: str) -> dict[str, dict]:
    archives = {p.name for p in dist.glob("*.tar.gz")}
    expected = {f"quis-v{version}-{t}.tar.gz": t for t in TARGETS}
    if archives != set(expected):
        raise Refused(f"expected exactly {sorted(expected)}, found {sorted(archives)}")
    platforms = {}
    for name, target in expected.items():
        digest = sha256(dist / name)
        recorded = (dist / f"{name}.sha256").read_text().split()
        if recorded != [digest, name]:
            raise Refused(f"{name}: its .sha256 file does not match the archive")
        size_text = (dist / f"size-{target}.txt").read_text().strip()
        if not size_text.isdigit():
            raise Refused(f"size-{target}.txt is not a byte count")
        platforms[target] = {
            "archive": name,
            "sha256": digest,
            "binary_bytes": int(size_text),
            "archive_bytes": (dist / name).stat().st_size,
        }
    return platforms


# Which file is whose, in the words a person looks for on their own computer.
COMPUTERS = {
    "aarch64-apple-darwin": "Mac with an Apple chip (M1 or later)",
    "x86_64-apple-darwin": "Mac with an Intel processor",
    "x86_64-unknown-linux-musl": "Linux, Intel or AMD (`uname -m` says `x86_64`)",
    "aarch64-unknown-linux-musl": "Linux, ARM (`uname -m` says `aarch64`)",
}


def the_line(repository: str) -> str:
    """The one line that gets quis: GitHub leads it to the newest release's install.sh."""
    return f"curl -fsSL https://github.com/{repository}/releases/latest/download/install.sh | sh"


def megabytes(n: int) -> str:
    return f"{n / 1_000_000:.1f} MB"


def notes(version: str, repository: str, platforms: dict[str, dict]) -> str:
    """The release's text. GitHub shows each line break of it as one, so a paragraph is one line."""
    rows = "\n".join(
        f"| {computer} | `{platforms[t]['archive']}` | {megabytes(platforms[t]['archive_bytes'])} | {megabytes(platforms[t]['binary_bytes'])} |"
        for t, computer in COMPUTERS.items()
    )
    at_the_tag = f"https://github.com/{repository}/blob/v{version}"
    paragraphs = (
        "AI guardrails on your own computer. API keys, passwords and personal data are replaced by placeholders before a text "
        f"reaches an AI, and put back in its answer. What changed: [CHANGELOG.md]({at_the_tag}/CHANGELOG.md).",
        "## Get it, or update it",
        f"```sh\n{the_line(repository)}\n```",
        "It downloads the archive for your computer, checks it, and starts `quis setup`, which shows what it would change and "
        "waits for your yes. A quis that is there already is updated.",
        "## Or download it yourself",
        f"| Your computer | File | Download | The program in it |\n|---|---|---|---|\n{rows}",
        "Unpack it and run `./quis setup` in its folder, or `./quis update` if you have an older quis. On a Mac, macOS stops what a "
        "browser downloaded: the "
        f"[README]({at_the_tag}/README.md#or-download-it-yourself) has the one step before that.",
        "## Check it",
        "```sh\nshasum -a 256 --ignore-missing -c SHA256SUMS\n"
        f"gh attestation verify quis-v{version}-<target>.tar.gz --repo {repository} \\\n"
        f"  --signer-workflow {repository}/.github/workflows/release.yml --source-ref refs/tags/v{version}\n```",
        f"[VERIFY.md]({at_the_tag}/VERIFY.md) says more. `install.sh` is the script behind the line above, and `quis-release.json` "
        "lists every archive with its SHA-256: quis's plugin for Claude Code pins it.",
    )
    return "\n\n".join(paragraphs) + "\n"


PLACEHOLDERS = {
    "@SHA256_AARCH64_APPLE_DARWIN@": "aarch64-apple-darwin",
    "@SHA256_X86_64_APPLE_DARWIN@": "x86_64-apple-darwin",
    "@SHA256_AARCH64_LINUX_MUSL@": "aarch64-unknown-linux-musl",
    "@SHA256_X86_64_LINUX_MUSL@": "x86_64-unknown-linux-musl",
}


def render(template: Path, release: dict) -> str:
    """A template with this release's version, repository and four digests in it."""
    text = template.read_text().replace("@VERSION@", release["version"]).replace("@REPO@", release["repository"])
    for placeholder, target in PLACEHOLDERS.items():
        if text.count(placeholder) != 1:
            raise Refused(f"{target}: the template must name {placeholder} once")
        text = text.replace(placeholder, release["platforms"][target]["sha256"])
    left = re.findall(r"@[A-Z0-9_]+@", text)
    if left:
        raise Refused(f"placeholders left in {template.name}: {left}")
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    files = sub.add_parser("files", help="quis-release.json, install.sh, SHA256SUMS and release-notes.md in --dist")
    files.add_argument("--dist", type=Path, required=True)
    files.add_argument("--version", required=True)
    files.add_argument("--repository", required=True)
    args = parser.parse_args(argv)
    try:
        if not VERSION_RE.fullmatch(args.version):
            raise Refused(f"version {args.version!r} is not MAJOR.MINOR.PATCH[-PRERELEASE]")
        repo = args.repository
        platforms = collect(args.dist, args.version)
        release = validate_release(
            {
                "version": args.version,
                "repository": repo,
                "platforms": {t: {"archive": p["archive"], "sha256": p["sha256"]} for t, p in platforms.items()},
            }
        )
        install = render(INSTALL_TEMPLATE, release)
    except (Refused, OSError, ValueError) as e:
        print(f"quis_release.py: refused: {e}", file=sys.stderr)
        return 1

    release_text = json.dumps(release, indent=2) + "\n"
    (args.dist / "quis-release.json").write_text(release_text)
    (args.dist / "install.sh").write_text(install)
    sums = [f"{p['sha256']}  {p['archive']}" for p in platforms.values()]
    sums.append(f"{hashlib.sha256(install.encode()).hexdigest()}  install.sh")
    sums.append(f"{hashlib.sha256(release_text.encode()).hexdigest()}  quis-release.json")
    (args.dist / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    (args.dist / "release-notes.md").write_text(notes(args.version, repo, platforms))
    print((args.dist / "release-notes.md").read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
