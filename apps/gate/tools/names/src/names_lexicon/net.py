"""Downloads: curl with a rate limit (other traffic comes first), a descriptive user agent and
no retries hammering a server. Large files are streamed, never kept (ngram.py)."""

import hashlib
import subprocess
from collections.abc import Iterator
from pathlib import Path

from .sources import RATE_LIMIT, USER_AGENT


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download(url: str, dest: Path) -> bool:
    """Download `url` to `dest` (via a temporary file). False on any HTTP error."""
    tmp = dest.with_suffix(dest.suffix + ".part")
    result = subprocess.run(
        [
            "curl",
            "-sSfL",
            "--limit-rate",
            RATE_LIMIT,
            "-A",
            USER_AGENT,
            "--retry",
            "2",
            "--retry-delay",
            "30",
            "-o",
            str(tmp),
            url,
        ],
        check=False,
    )
    if result.returncode != 0:
        tmp.unlink(missing_ok=True)
        return False
    tmp.replace(dest)
    return True


def stream(url: str) -> Iterator[bytes]:
    """The body of `url` in chunks, rate-limited; raises if the transfer fails."""
    proc = subprocess.Popen(
        ["curl", "-sSfL", "--limit-rate", RATE_LIMIT, "-A", USER_AGENT, url], stdout=subprocess.PIPE
    )
    assert proc.stdout is not None
    try:
        yield from iter(lambda: proc.stdout.read(1 << 20), b"")  # type: ignore[union-attr]
    finally:
        proc.stdout.close()
        code = proc.wait()
    if code != 0:
        raise RuntimeError(f"download failed ({code}): {url}")


def post_query(endpoint: str, query: str, accept: str = "text/tab-separated-values") -> bytes:
    result = subprocess.run(
        [
            "curl",
            "-sSf",
            "--limit-rate",
            RATE_LIMIT,
            "-A",
            USER_AGENT,
            "-H",
            f"Accept: {accept}",
            "--data-urlencode",
            "query@-",
            endpoint,
        ],
        input=query.encode(),
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"query failed ({result.returncode}): {result.stderr.decode(errors='replace')[:500]}")
    return result.stdout
