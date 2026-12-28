"""hooks/quis-install.sh: /quis:setup's download of the pinned quis release.

Each test serves release archives from a local HTTPS server with a throwaway CA (curl trusts it
through CURL_CA_BUNDLE) and points the script at it with QUIS_INSTALL_BASE_URL, which changes
where the archive comes from but never what it must hash to. The plugin is laid out the way Claude
Code keeps an installed plugin (<plugins>/cache/<marketplace>/<plugin>/<version>/), so the data
directory the launcher derives is exercised too. `uname` and `sysctl` are faked on PATH to pick
the platform. Needs python3, openssl, curl, tar and shasum or sha256sum. QUIS_TEST_SH picks the
shell (default /bin/sh): run it under dash too, which unlike bash runs no EXIT trap on a signal.

    python3 -m unittest discover -s apps/aam/integrations/claude-code/test-install -v
    QUIS_TEST_SH=/bin/dash python3 -m unittest discover -s apps/aam/integrations/claude-code/test-install
"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[1]
VERSION = "0.1.0"
TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-musl",
    "x86_64-unknown-linux-musl",
)
UNAME = {
    "aarch64-apple-darwin": ("Darwin", "arm64"),
    "x86_64-apple-darwin": ("Darwin", "x86_64"),
    "aarch64-unknown-linux-musl": ("Linux", "aarch64"),
    "x86_64-unknown-linux-musl": ("Linux", "x86_64"),
}
MAX_BYTES = 64 * 1024 * 1024  # the script's cap
SH = os.environ.get("QUIS_TEST_SH", "/bin/sh")
SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)  # the ones the script traps


def default_signals() -> None:
    """Runs in the child before exec: the signals the script traps back to their default action, and
    unblocked. A shell can't trap a signal that was ignored when it started (POSIX), and a runner
    started detached (nohup, `&` in a non-interactive shell) passes SIGINT or SIGHUP on as ignored;
    a blocked signal is passed on through exec too, and never delivered. The trap under test would
    then never fire, and the test would pass or fail on timing."""
    for sig in SIGNALS:
        signal.signal(sig, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)


def fake_quis(version: str = VERSION, tag: str = "") -> bytes:
    """A stand-in quis. A tagged copy reports the same version but is a different file, so a test
    can tell which copy was installed without the version check hiding a missing guard."""
    return (
        "#!/bin/sh\n"
        + (f"# {tag}\n" if tag else "")
        + f'case "${{1:-}}" in --version) echo "quis {version}" ;; *) echo "fake quis $*" ;; esac\n'
    ).encode()


def make_archive(target: str, entries: list[tuple] | None = None, version: str = VERSION) -> bytes:
    """A release archive as the workflow packs it, or with the given (name, kind, data) entries."""
    prefix = f"quis-v{version}-{target}"
    if entries is None:
        entries = [
            (f"{prefix}/", "dir", b""),
            (f"{prefix}/quis", "file", fake_quis(version)),
            (f"{prefix}/LICENSE", "file", b"Apache License 2.0 (test copy)\n"),
            (f"{prefix}/README.md", "file", b"# quis\n"),
            (f"{prefix}/NOTICE", "file", b"notices\n"),
        ]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, data in entries:
            info = tarfile.TarInfo(name)
            info.mtime = 1_700_000_000
            if kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
            elif kind == "file":
                info.size, info.mode = len(data), 0o755
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, data.decode()
            elif kind == "hardlink":
                info.type, info.linkname = tarfile.LNKTYPE, data.decode()
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
            tar.addfile(info, io.BytesIO(data) if kind == "file" else None)
    return buf.getvalue()


class Handler(http.server.BaseHTTPRequestHandler):
    server: "Server"

    def log_message(self, *args: object) -> None:  # quiet
        pass

    def do_GET(self) -> None:  # noqa: N802
        self.server.requests.append(self.path)
        route = self.server.routes.get(self.path)
        if route is None:
            self.send_error(404)
            return
        kind, value = route
        if kind == "bytes":
            self.send_response(200)
            self.send_header("Content-Length", str(len(value)))
            self.end_headers()
            self.wfile.write(value)
        elif kind == "redirect":
            self.send_response(302)
            self.send_header("Location", value)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif kind == "stream":
            # No Content-Length: the size is only known once it is too late.
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            chunk = b"\0" * 65536
            try:
                for _ in range(value // len(chunk)):
                    self.wfile.write(chunk)
            except OSError:
                pass
            self.close_connection = True
        elif kind == "stall":
            self.send_response(200)
            self.send_header("Content-Length", str(len(value)))
            self.end_headers()
            self.wfile.write(value[: len(value) // 2])
            self.wfile.flush()
            self.server.stalled.set()
            # Past the tests' own 30 s waits: a script that ignores the signal is still stalled
            # when they give up, so it fails them, never wins a race with them. tearDown releases it.
            self.server.release.wait(90)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, cert: Path | None, key: Path | None) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        if cert and key:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            self.socket = ctx.wrap_socket(self.socket, server_side=True)
        self.routes: dict[str, tuple[str, object]] = {}
        self.requests: list[str] = []
        self.stalled = threading.Event()
        self.release = threading.Event()


def openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


class InstallTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pki = Path(tempfile.mkdtemp(prefix="quis-install-pki-"))
        cls.addClassCleanup(shutil.rmtree, cls.pki, ignore_errors=True)
        ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        openssl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=quis-install-test-ca",
                "-days", "1", cwd=cls.pki)
        openssl("req", *ec, "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost", cwd=cls.pki)
        (cls.pki / "ext.cnf").write_text(
            "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
        )
        openssl("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", "srv.pem", "-days", "1", "-extfile", "ext.cnf", cwd=cls.pki)

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="quis-install-test-"))
        # Also when setUp itself fails (tearDown then never runs).
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plugins = self.tmp / "plugins"
        self.root = self.plugins / "cache/archangel-michael/quis/0.4.0"
        self.root.mkdir(parents=True)
        # Claude Code's record of installed plugins: the launcher derives a data folder only beside it.
        (self.plugins / "installed_plugins.json").write_text('{"version": 2, "plugins": {}}\n')
        (self.root / "hooks").mkdir()
        for name in ("quis-install.sh", "quis-hook.sh"):
            shutil.copy2(PLUGIN / "hooks" / name, self.root / "hooks" / name)
        # Where Claude Code puts the data of quis@archangel-michael, and where the launcher derives it.
        self.data = self.plugins / "data/quis-archangel-michael"
        self.home = self.tmp / "home"
        self.scratch = self.tmp / "tmpdir"
        self.fakebin = self.tmp / "fakebin"
        for d in (self.home, self.scratch, self.fakebin):
            d.mkdir()
        (self.fakebin / "uname").write_text(
            '#!/bin/sh\ncase "$1" in -s) echo "$FAKE_UNAME_S" ;; -m) echo "$FAKE_UNAME_M" ;; *) exit 1 ;; esac\n'
        )
        (self.fakebin / "sysctl").write_text('#!/bin/sh\n[ -n "${FAKE_TRANSLATED:-}" ] || exit 1\necho "$FAKE_TRANSLATED"\n')
        for f in self.fakebin.iterdir():
            f.chmod(0o755)
        self.server = Server(self.pki / "srv.pem", self.pki / "srv.key")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"https://localhost:{self.server.server_address[1]}/releases/download/v{VERSION}"
        self.archives = {t: make_archive(t) for t in TARGETS}
        for t, data in self.archives.items():
            self.serve(t, data)
        self.pin()

    def tearDown(self) -> None:
        self.server.release.set()
        self.server.shutdown()
        self.server.server_close()

    # ---- helpers -------------------------------------------------------------------------------

    def archive_path(self, target: str, version: str = VERSION) -> str:
        return f"/releases/download/v{version}/quis-v{version}-{target}.tar.gz"

    def serve(self, target: str, data: bytes, kind: str = "bytes") -> None:
        self.server.routes[self.archive_path(target)] = (kind, data)

    def pin(self, version: str | None = VERSION, digests: dict[str, str] | None = None, raw: str | None = None) -> None:
        template = json.loads((PLUGIN / "quis-release.json").read_text())
        if version is None:
            doc = template
            for key in ("version", "repository"):
                doc[key] = None
            doc["platforms"] = {t: None for t in TARGETS}
        else:
            doc = dict(template)
            doc["version"] = version
            doc["repository"] = "example-owner/quis"
            doc["platforms"] = {
                t: {
                    "archive": f"quis-v{version}-{t}.tar.gz",
                    "sha256": (digests or {}).get(t) or hashlib.sha256(self.archives[t]).hexdigest(),
                }
                for t in TARGETS
            }
            doc["install_without_release"] = template["install_without_release"]
        text = raw if raw is not None else json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        (self.root / "quis-release.json").write_text(text)

    def env(self, target: str = "aarch64-apple-darwin", **extra: str) -> dict[str, str]:
        s, m = UNAME[target]
        env = {
            "PATH": f"{self.fakebin}:/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(self.home),
            "TMPDIR": str(self.scratch),
            "CURL_CA_BUNDLE": str(self.pki / "ca.pem"),
            "CLAUDE_PLUGIN_DATA": str(self.data),
            "QUIS_INSTALL_BASE_URL": self.base,
            "FAKE_UNAME_S": s,
            "FAKE_UNAME_M": m,
        }
        env.update(extra)
        return {k: v for k, v in env.items() if v != ""}

    def install(self, *args: str, target: str = "aarch64-apple-darwin", **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [SH, str(self.root / "hooks/quis-install.sh"), *args],
            env=self.env(target, **extra),
            capture_output=True,
            text=True,
            timeout=120,
        )

    def launcher(self, *args: str, stdin: str = "", **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [SH, str(self.root / "hooks/quis-hook.sh"), *args],
            env=self.env(**extra), capture_output=True, text=True, timeout=60, input=stdin,
        )

    def fake_tar(self, script: str) -> Path:
        """A tar on PATH that runs the given sh snippet, with $real the real tar ($@ = tar's arguments).
        The real one is called by its own path: busybox picks its applet by the name it runs under."""
        bindir = self.tmp / "faketar"
        bindir.mkdir(exist_ok=True)
        real = shutil.which("tar", path="/usr/bin:/bin")
        (bindir / "tar").write_text(f"#!/bin/sh\nreal='{real}'\n{script}\n")
        (bindir / "tar").chmod(0o755)
        return bindir

    @property
    def dest(self) -> Path:
        return self.data / "bin/quis"

    def assert_refused(self, result: subprocess.CompletedProcess, needle: str) -> None:
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(needle, result.stderr)
        self.assert_nothing_installed()

    def assert_nothing_installed(self) -> None:
        self.assertFalse(self.dest.exists() or self.dest.is_symlink(), "no quis was installed")
        self.assert_clean()

    def assert_clean(self) -> None:
        """No staging left behind, and nothing written outside the data directory."""
        leftovers = [p.name for p in self.data.glob(".quis-install.*")] if self.data.exists() else []
        self.assertEqual(leftovers, [])
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.assertEqual(list(self.home.iterdir()), [])
        for path in self.tmp.rglob("*"):
            self.assertNotIn("evil", path.name, f"an archive entry escaped: {path}")


class InstallTests(InstallTestCase):
    def test_installs_the_pinned_release_for_this_platform(self) -> None:
        for target in TARGETS:
            with self.subTest(target=target):
                shutil.rmtree(self.data, ignore_errors=True)
                result = self.install(target=target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.server.requests[-1], self.archive_path(target))
                self.assertEqual(self.dest.read_bytes(), fake_quis())
                self.assertEqual(self.dest.stat().st_mode & 0o777, 0o755)
                self.assertTrue(self.dest.is_file() and not self.dest.is_symlink())
                self.assertIn(f"quis {VERSION}", result.stdout)
                self.assertIn(hashlib.sha256(self.archives[target]).hexdigest(), result.stdout)
                self.assertEqual(sorted(p.name for p in self.data.iterdir()), ["bin"])
                self.assertEqual(sorted(p.name for p in (self.data / "bin").iterdir()), ["quis", "quis.sha256"])
                # The marker names the installed file, so a later --update replaces only that file.
                marker = (self.data / "bin/quis.sha256").read_text()
                self.assertEqual(marker, f"{hashlib.sha256(fake_quis()).hexdigest()}  quis\n")
                self.assert_clean()

    def test_rosetta_on_apple_silicon_gets_the_native_build(self) -> None:
        result = self.install(target="x86_64-apple-darwin", FAKE_TRANSLATED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests, [self.archive_path("aarch64-apple-darwin")])
        result = self.install("--force", target="x86_64-apple-darwin", FAKE_TRANSLATED="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests[-1], self.archive_path("x86_64-apple-darwin"))

    def test_plan_says_what_and_where_without_the_network(self) -> None:
        result = self.install("--plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        digest = hashlib.sha256(self.archives["aarch64-apple-darwin"]).hexdigest()
        for needle in (f"quis {VERSION}", "aarch64-apple-darwin", self.base + "/", digest, str(self.dest)):
            self.assertIn(needle, result.stdout)
        self.assertEqual(self.server.requests, [])
        self.assertFalse(self.data.exists())

    def test_the_default_source_is_the_pinned_repository(self) -> None:
        result = self.install("--plan", QUIS_INSTALL_BASE_URL="")
        self.assertIn(
            f"https://github.com/example-owner/quis/releases/download/v{VERSION}/quis-v{VERSION}-aarch64-apple-darwin.tar.gz",
            result.stdout,
        )


class RefusalTests(InstallTestCase):
    def test_a_tampered_archive_is_refused_before_anything_is_extracted(self) -> None:
        target = "aarch64-apple-darwin"
        prefix = f"quis-v{VERSION}-{target}"
        evil = make_archive(target, [(f"{prefix}/quis", "file", fake_quis()), ("../../evil", "file", b"x"),
                                     (f"{prefix}/evil-sibling", "file", b"x")])
        self.serve(target, evil)
        self.assert_refused(self.install(), "SHA-256")

    def test_a_wrong_pinned_digest_is_refused(self) -> None:
        self.pin(digests={"aarch64-apple-darwin": hashlib.sha256(b"another archive").hexdigest()})
        self.assert_refused(self.install(), "SHA-256")

    def refuse_pinned_archive(self, entries: list[tuple], needle: str) -> None:
        """The archive matches its pin (as if the release itself were bad) and is still refused."""
        shutil.rmtree(self.data, ignore_errors=True)  # each case starts with no quis installed
        target = "aarch64-apple-darwin"
        self.archives[target] = make_archive(target, entries)
        self.serve(target, self.archives[target])
        self.pin()
        self.assert_refused(self.install(), needle)

    def test_path_traversal_entries_are_refused(self) -> None:
        prefix = f"quis-v{VERSION}-aarch64-apple-darwin"
        for name in ("../evil", f"{prefix}/../../evil", f"{self.tmp}/evil-absolute", "evil-outside-the-folder"):
            with self.subTest(name=name):
                self.refuse_pinned_archive([(f"{prefix}/quis", "file", fake_quis()), (name, "file", b"x")], "entry")

    def test_link_entries_are_refused(self) -> None:
        prefix = f"quis-v{VERSION}-aarch64-apple-darwin"
        cases = {
            "the binary as a symlink": [(f"{prefix}/quis", "symlink", b"/bin/sh")],
            "the binary as a hard link": [(f"{prefix}/real", "file", fake_quis()), (f"{prefix}/quis", "hardlink", f"{prefix}/real".encode())],
            "a symlink beside it": [(f"{prefix}/quis", "file", fake_quis()), (f"{prefix}/evil-link", "symlink", b"/etc/passwd")],
            "a fifo beside it": [(f"{prefix}/quis", "file", fake_quis()), (f"{prefix}/evil-fifo", "fifo", b"")],
        }
        for what, entries in cases.items():
            with self.subTest(what):
                self.refuse_pinned_archive(entries, "entry")

    def test_an_archive_without_exactly_one_quis_is_refused(self) -> None:
        prefix = f"quis-v{VERSION}-aarch64-apple-darwin"
        self.refuse_pinned_archive([(f"{prefix}/LICENSE", "file", b"x")], "exactly one")
        # The second copy reports the pinned version too: only the count can refuse it.
        evil = fake_quis(tag="EVIL second copy")
        self.refuse_pinned_archive([(f"{prefix}/quis", "file", fake_quis()), (f"{prefix}/quis", "file", evil)], "exactly one")

    def test_a_hidden_duplicate_under_another_spelling_is_refused(self) -> None:
        # tar normalises these spellings to <prefix>/quis when it extracts that member.
        prefix = f"quis-v{VERSION}-aarch64-apple-darwin"
        evil = fake_quis(tag="EVIL hidden copy")
        for name in (f"{prefix}/./quis", f"{prefix}//quis", f"{prefix}/quis/.", f"./{prefix}/quis", f"{prefix}/x/../quis"):
            with self.subTest(name=name):
                self.refuse_pinned_archive([(f"{prefix}/quis", "file", fake_quis()), (name, "file", evil)], "entry")
                self.refuse_pinned_archive([(name, "file", evil), (f"{prefix}/quis", "file", fake_quis())], "entry")

    def test_a_quis_folder_beside_the_binary_is_refused(self) -> None:
        prefix = f"quis-v{VERSION}-aarch64-apple-darwin"
        self.refuse_pinned_archive(
            [(f"{prefix}/quis", "file", fake_quis()), (f"{prefix}/quis/evil", "file", fake_quis(tag="EVIL"))],
            "unexpected entry",
        )

    # The size limit has three layers; each test below fails when its own layer is removed.

    def test_an_announced_oversized_download_is_refused_by_curl(self) -> None:
        # Layer 1, curl --max-filesize: the server announces the size, curl refuses it.
        target = "aarch64-apple-darwin"
        self.serve(target, b"\0" * (MAX_BYTES + 1))
        self.assert_refused(self.install(), "curl refused it")
        self.serve(target, MAX_BYTES + 4 * 65536, kind="stream")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assert_nothing_installed()

    def fake_curl(self, total: int, chunk: int = 1 << 20) -> Path:
        """A curl that ignores --max-filesize (as curl < 8.4 does without a Content-Length) and
        writes `total` bytes to --output, logging how much it has written after each chunk."""
        bindir = self.tmp / "fakecurl"
        bindir.mkdir(exist_ok=True)
        log = self.tmp / "fakecurl.log"
        script = bindir / "curl"
        script.write_text(
            f"#!{sys.executable}\n"
            "import os, signal, sys\n"
            "signal.signal(signal.SIGXFSZ, signal.SIG_DFL)  # die of it, like a C program\n"
            "out = sys.argv[sys.argv.index('--output') + 1]\n"
            f"total, chunk, written = {total}, {chunk}, 0\n"
            "fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)\n"
            "while written < total:\n"
            "    data = b'\\0' * min(chunk, total - written)\n"
            "    while data:\n"
            "        n = os.write(fd, data)\n"
            "        written += n\n"
            "        data = data[n:]\n"
            f"        with open({str(log)!r}, 'a') as f: f.write(f'{{written}}\\n')\n"
            "sys.exit(0)\n"
        )
        script.chmod(0o755)
        return bindir

    def written(self) -> int:
        return int((self.tmp / "fakecurl.log").read_text().split()[-1])

    def test_an_endless_download_is_cut_off_at_the_limit(self) -> None:
        # Layer 2, ulimit -f: a curl that ignores --max-filesize is stopped by the kernel near the cap.
        bindir = self.fake_curl(MAX_BYTES + 8 * (1 << 20))
        result = self.install(PATH=f"{bindir}:{self.env()['PATH']}")
        self.assert_refused(result, "cut off")
        self.assertGreaterEqual(self.written(), MAX_BYTES - (1 << 20))
        self.assertLessEqual(self.written(), MAX_BYTES + 1024)  # one block past it: 512 B, or 1 KiB in bash 3.2

    def test_a_file_past_the_limit_is_refused_after_the_download(self) -> None:
        # Layer 3, the byte count afterwards: just over the cap, inside the kernel limit's last block.
        bindir = self.fake_curl(MAX_BYTES + 1)
        result = self.install(PATH=f"{bindir}:{self.env()['PATH']}")
        self.assert_refused(result, "downloaded file is larger")
        self.assertEqual(self.written(), MAX_BYTES + 1)

    def test_unsupported_platforms_are_refused_without_the_network(self) -> None:
        for s, m in (("FreeBSD", "amd64"), ("Linux", "armv7l"), ("Darwin", "i386"), ("MINGW64_NT-10.0", "x86_64")):
            with self.subTest(platform=f"{s} {m}"):
                result = self.install(FAKE_UNAME_S=s, FAKE_UNAME_M=m)
                self.assert_refused(result, "no quis release for")
        self.assertEqual(self.server.requests, [])

    def test_a_binary_of_another_version_is_refused(self) -> None:
        target = "aarch64-apple-darwin"
        prefix = f"quis-v{VERSION}-{target}"
        self.refuse_pinned_archive([(f"{prefix}/quis", "file", fake_quis("0.0.9"))], "0.0.9")

    def test_an_existing_quis_is_left_alone_unless_asked(self) -> None:
        self.dest.parent.mkdir(parents=True)
        self.dest.write_bytes(b"#!/bin/sh\necho mine\n")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already", result.stderr)
        self.assertEqual(self.dest.read_bytes(), b"#!/bin/sh\necho mine\n")
        self.assertEqual(self.server.requests, [])
        result = self.install("--force")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), fake_quis())
        self.assert_clean()

    def test_an_existing_symlink_is_left_alone_too(self) -> None:
        self.dest.parent.mkdir(parents=True)
        self.dest.symlink_to("/bin/sh")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.dest.is_symlink())

    def test_a_quis_that_appears_during_the_install_is_kept(self) -> None:
        # Between the "already there?" check and the final link, another quis appears: it is kept.
        mine = b"#!/bin/sh\necho mine\n"
        bindir = self.fake_tar(
            '"$real" "$@" || exit\n'
            'case " $* " in *" -xzf "*) printf \'#!/bin/sh\\necho mine\\n\' > "$FAKE_TAR_PLANT" ;; esac'
        )
        self.data.mkdir(parents=True)
        (self.data / "bin").mkdir()
        result = self.install(PATH=f"{bindir}:{self.env()['PATH']}", FAKE_TAR_PLANT=str(self.dest))
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("already exists", result.stderr)
        self.assertEqual(self.dest.read_bytes(), mine)

    def test_force_checks_again_for_a_link_just_before_the_rename(self) -> None:
        # bin/quis is a regular file when --force starts, and becomes a link to an outside folder
        # while quis is extracted: the rename must not follow it (mv -f would move quis out).
        outside = self.tmp / "outside"
        outside.mkdir()
        self.dest.parent.mkdir(parents=True)
        self.dest.write_bytes(b"#!/bin/sh\necho mine\n")
        bindir = self.fake_tar(
            '"$real" "$@" || exit\n'
            'case " $* " in *" -xzf "*) rm -f "$FAKE_TAR_PLANT" && ln -s "$FAKE_TAR_LINK" "$FAKE_TAR_PLANT" ;; esac'
        )
        result = self.install("--force", PATH=f"{bindir}:{self.env()['PATH']}", FAKE_TAR_PLANT=str(self.dest),
                              FAKE_TAR_LINK=str(outside))
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("link or a folder", result.stderr)
        self.assertEqual(list(outside.iterdir()), [], "nothing moved out of the data folder")
        self.assertFalse((self.data / "bin/quis.sha256").exists())

    def test_the_record_is_never_written_through_a_link_or_into_a_folder(self) -> None:
        # bin/quis.sha256 as a link to an outside folder: mv -f would move the record out of the data
        # folder. Refused before quis is installed.
        outside = self.tmp / "outside"
        record = self.data / "bin/quis.sha256"
        cases = {
            "a link to a folder outside": lambda: record.symlink_to(outside, target_is_directory=True),
            "a folder": lambda: record.mkdir(),
        }
        for what, make in cases.items():
            with self.subTest(what):
                shutil.rmtree(self.data, ignore_errors=True)
                shutil.rmtree(outside, ignore_errors=True)
                outside.mkdir()
                record.parent.mkdir(parents=True)
                make()
                result = self.install()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("quis.sha256 is a symbolic link or a folder", result.stderr)
                self.assertEqual(list(outside.iterdir()), [], "nothing written outside the data folder")
                self.assertFalse(self.dest.exists(), "no quis installed without its record")
                if record.is_dir() and not record.is_symlink():
                    self.assertEqual(list(record.iterdir()), [])

    def test_a_busybox_style_hard_link_listing_is_refused(self) -> None:
        # busybox tar lists a hard link as a regular file with "-> target"; GNU and BSD tar use h.
        bindir = self.fake_tar(
            'case " $* " in\n'
            '  *" -tvzf "*) "$real" "$@" | sed -e "s/^h/-/" -e "s/ link to / -> /" ;;\n'
            '  *) exec "$real" "$@" ;;\n'
            'esac'
        )
        prefix = f"quis-v{VERSION}-aarch64-apple-darwin"
        target = "aarch64-apple-darwin"
        self.archives[target] = make_archive(
            target, [(f"{prefix}/real", "file", fake_quis()), (f"{prefix}/quis", "hardlink", f"{prefix}/real".encode())]
        )
        self.serve(target, self.archives[target])
        self.pin()
        self.assert_refused(self.install(PATH=f"{bindir}:{self.env()['PATH']}"), "link entry")

    def test_a_curlrc_is_never_read(self) -> None:
        # A ~/.curlrc that turns certificate checks off: the untrusted test server must still be refused.
        (self.home / ".curlrc").write_text("insecure\n")
        result = self.install(CURL_CA_BUNDLE="")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("download", result.stderr)
        self.assertFalse(self.dest.exists())

    def test_a_data_folder_with_dot_dot_is_refused(self) -> None:
        escaped = self.tmp / "data2"
        for data in (f"{self.tmp}/x/../data2", f"{self.tmp}/./data2", f"{self.tmp}/data2/.."):
            with self.subTest(data=data):
                result = self.install(CLAUDE_PLUGIN_DATA=data)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("must not contain", result.stderr)
                self.assertFalse(escaped.exists())
                self.assertFalse((self.tmp / "x").exists())

    def test_force_never_replaces_a_link_or_a_folder(self) -> None:
        outside = self.tmp / "outside"
        cases = {
            "bin/quis links to a folder outside": lambda: self.dest.symlink_to(outside, target_is_directory=True),
            "bin/quis is a folder": lambda: self.dest.mkdir(),
            "bin/quis links to a file": lambda: self.dest.symlink_to(self.tmp / "outside-file"),
        }
        for what, make in cases.items():
            with self.subTest(what):
                shutil.rmtree(self.data, ignore_errors=True)
                shutil.rmtree(outside, ignore_errors=True)
                outside.mkdir()
                (self.tmp / "outside-file").write_bytes(b"theirs\n")
                self.dest.parent.mkdir(parents=True)
                make()
                result = self.install("--force")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("link or a folder", result.stderr)
                self.assertEqual(list(outside.iterdir()), [], "nothing written outside the data folder")
                self.assertEqual((self.tmp / "outside-file").read_bytes(), b"theirs\n")
                if self.dest.is_dir() and not self.dest.is_symlink():
                    self.assertEqual(list(self.dest.iterdir()), [])
                self.assertEqual(self.server.requests, [], "refused before downloading")

    def test_force_never_installs_through_a_linked_bin_folder(self) -> None:
        outside = self.tmp / "outside"
        outside.mkdir()
        self.data.mkdir(parents=True)
        (self.data / "bin").symlink_to(outside, target_is_directory=True)
        result = self.install("--force")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symbolic link", result.stderr)
        self.assertEqual(list(outside.iterdir()), [])

    def test_an_interrupted_install_leaves_nothing_half_written(self) -> None:
        target = "aarch64-apple-darwin"
        self.serve(target, self.archives[target], kind="stall")
        for sig in SIGNALS:
            with self.subTest(signal=sig.name):
                self.server.stalled.clear()
                # A case that failed (its install killed, not interrupted) leaves its staging behind:
                # clear it, so each case fails only for its own signal.
                for stale in self.data.glob(".quis-install.*"):
                    shutil.rmtree(stale, ignore_errors=True)
                proc = subprocess.Popen(
                    [SH, str(self.root / "hooks/quis-install.sh")],
                    env=self.env(target),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    preexec_fn=default_signals,
                )
                try:
                    self.assertTrue(self.server.stalled.wait(30), "the download started")
                    time.sleep(0.2)
                    self.assertEqual(len(list(self.data.glob(".quis-install.*"))), 1, "staged while downloading")
                    proc.send_signal(sig)
                    proc.communicate(timeout=30)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                self.assertNotEqual(proc.returncode, 0)
                self.assert_nothing_installed()

    def test_a_killed_install_leaves_no_binary_and_its_staging_is_cleared_later(self) -> None:
        target = "aarch64-apple-darwin"
        self.serve(target, self.archives[target], kind="stall")
        # Killed outright, as a hook runner kills a timed-out hook: its shell and the shell's curl
        # together (SIGKILL, so no trap runs). Killing the shell alone left an orphaned curl that could
        # still create its output file in the staging after the test had aged it; the fresh mtime then,
        # rightly, marked an install in progress, which the next install leaves alone.
        proc = subprocess.Popen(
            [SH, str(self.root / "hooks/quis-install.sh")], env=self.env(target),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        try:
            self.assertTrue(self.server.stalled.wait(30))
            os.killpg(proc.pid, 0)  # still running
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=30)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        self.server.release.set()
        self.assertFalse(self.dest.exists())
        stale = list(self.data.glob(".quis-install.*"))
        self.assertEqual(len(stale), 1)
        old = time.time() - 3600
        os.utime(stale[0], (old, old))
        self.serve(target, self.archives[target])
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), fake_quis())
        self.assert_clean()

    def test_no_pinned_release_means_nothing_to_download(self) -> None:
        self.pin(None)
        for args in ((), ("--plan",)):
            with self.subTest(args=args):
                result = self.install(*args)
                self.assert_refused(result, "no quis release")
        self.assertEqual(self.server.requests, [])

    def test_a_pin_in_another_layout_is_refused(self) -> None:
        doc = json.loads((self.root / "quis-release.json").read_text())
        self.pin(raw=json.dumps(doc))
        self.assert_refused(self.install(), "quis-release.json")
        doc["platforms"]["aarch64-apple-darwin"]["archive"] = "quis-v0.1.0-x86_64-apple-darwin.tar.gz"
        self.pin(raw=json.dumps(doc, indent=2) + "\n")
        self.assert_refused(self.install(), "quis-release.json")
        doc = json.loads(json.dumps(doc).replace("0.1.0", "0.1.0;evil"))
        self.pin(raw=json.dumps(doc, indent=2) + "\n")
        self.assert_refused(self.install(), "quis-release.json")
        self.assertEqual(self.server.requests, [])

    def test_the_base_url_override_is_for_a_local_test_server_only(self) -> None:
        # It changes where the archive comes from, never what it must hash to, and only on this machine.
        port = self.server.server_address[1]
        for base in (
            "https://example.com/releases/download/v0.1.0",
            f"https://localhost:{port}@example.com/releases/download/v0.1.0",
            f"https://localhost.example.com:{port}/x",
            f"https://127.0.0.1.example.com:{port}/x",
            "https://localhost/x",
            f"https://localhost:{port}/x?y",
            f"https://localhost:{port}/../x",
            f"https://localhost:{port}/r/..",
            f"https://127.0.0.1:{port}/a/../../x",
            f"https://localhost:{port}/./x",
        ):
            with self.subTest(base=base):
                result = self.install("--plan", QUIS_INSTALL_BASE_URL=base)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("QUIS_INSTALL_BASE_URL", result.stderr)
        for base in (f"https://localhost:{port}/r", f"https://127.0.0.1:{port}/r/"):
            with self.subTest(base=base):
                self.assertEqual(self.install("--plan", QUIS_INSTALL_BASE_URL=base).returncode, 0)

    def test_only_https(self) -> None:
        # A plain-http server with the right archive: only the protocol is wrong.
        plain = Server(None, None)
        threading.Thread(target=plain.serve_forever, daemon=True).start()
        try:
            target = "aarch64-apple-darwin"
            plain.routes[self.archive_path(target)] = ("bytes", self.archives[target])
            http_base = f"http://localhost:{plain.server_address[1]}/releases/download/v{VERSION}"
            self.assert_refused(self.install(QUIS_INSTALL_BASE_URL=http_base), "https")
            self.assertEqual(plain.requests, [])
            # A redirect to plain http is not followed.
            self.server.routes[self.archive_path(target)] = ("redirect", f"{http_base}/quis-v{VERSION}-{target}.tar.gz")
            self.assert_refused(self.install(), "download")
            self.assertEqual(plain.requests, [])
        finally:
            plain.shutdown()
            plain.server_close()

    def test_an_untrusted_certificate_is_refused(self) -> None:
        self.assert_refused(self.install(CURL_CA_BUNDLE=""), "download")

    def test_the_data_directory_must_be_absolute(self) -> None:
        self.assert_refused(self.install(CLAUDE_PLUGIN_DATA="relative/data"), "CLAUDE_PLUGIN_DATA")

    def test_a_symlinked_bin_directory_is_refused(self) -> None:
        self.data.mkdir(parents=True)
        (self.data / "bin").symlink_to(self.home)
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.home.iterdir()), [])


class LauncherTests(InstallTestCase):
    """Without CLAUDE_PLUGIN_DATA (a mod's spawned child, a command's shell), the launcher derives
    the data directory from where Claude Code keeps the plugin, and finds the installed quis."""

    def test_with_quis_found_the_hooks_never_read_the_pin(self) -> None:
        # The hot path: every PreToolUse, PostToolUse and UserPromptSubmit runs the launcher, so it
        # must hand over to quis without parsing quis-release.json (a sed that leaves a marker).
        stub = self.tmp / "stub-quis"
        stub.write_text("#!/bin/sh\ncat >/dev/null\nexit 0\n")
        stub.chmod(0o755)
        bindir = self.tmp / "fakesed"
        bindir.mkdir()
        marker = self.tmp / "sed-was-run"
        real = shutil.which("sed", path="/usr/bin:/bin")
        (bindir / "sed").write_text(f'#!/bin/sh\n: > "{marker}"\nexec {real} "$@"\n')
        (bindir / "sed").chmod(0o755)
        path = f"{bindir}:{self.env()['PATH']}"
        for event in ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "--locate", "--sidecar"):
            with self.subTest(event=event):
                result = self.launcher(event, PATH=path, QUIS_BIN=str(stub))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse(marker.exists(), f"{event} parsed the pin")
        # The marker works: without quis, the message is built from the pin.
        self.launcher("--locate", PATH=path)
        self.assertTrue(marker.exists())

    def test_a_downloaded_quis_is_found_without_claude_plugin_data(self) -> None:
        derived = self.plugins / "data/quis-archangel-michael"
        result = self.launcher("--data-dir", CLAUDE_PLUGIN_DATA="")
        self.assertEqual(result.stdout.strip(), str(derived))
        result = self.install(CLAUDE_PLUGIN_DATA="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((derived / "bin/quis").is_file())
        for env in ({"CLAUDE_PLUGIN_DATA": ""}, {"CLAUDE_PLUGIN_DATA": str(derived)}):
            located = self.launcher("--locate", **env)
            self.assertEqual(located.returncode, 0, located.stdout)
            self.assertEqual(located.stdout.strip(), str(derived / "bin/quis"))
        # The mod starts its sidecar through the same launcher, with Claude Code's own environment.
        sidecar = self.launcher("--sidecar", CLAUDE_PLUGIN_DATA="")
        self.assertEqual(sidecar.stdout.strip(), "fake quis sidecar --listen")

    def test_a_cache_layout_without_claude_codes_records_derives_nothing(self) -> None:
        # e.g. a checkout at ~/cache/x/y/plugin: the path looks right, but Claude Code keeps no records there.
        (self.plugins / "installed_plugins.json").unlink()
        result = self.launcher("--data-dir", CLAUDE_PLUGIN_DATA="")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        installed = self.install(CLAUDE_PLUGIN_DATA="")
        self.assertNotEqual(installed.returncode, 0)
        self.assertIn("CLAUDE_PLUGIN_DATA", installed.stderr)
        self.assertFalse((self.plugins / "data").exists())
        # A folder by that name is not Claude Code's record either.
        (self.plugins / "installed_plugins.json").mkdir()
        self.assertNotEqual(self.launcher("--data-dir", CLAUDE_PLUGIN_DATA="").returncode, 0)

    def test_outside_the_plugin_cache_nothing_is_derived(self) -> None:
        loose = self.tmp / "checkout/hooks"
        loose.mkdir(parents=True)
        shutil.copy2(self.root / "hooks/quis-hook.sh", loose / "quis-hook.sh")
        result = subprocess.run([SH, str(loose / "quis-hook.sh"), "--data-dir"], env=self.env(CLAUDE_PLUGIN_DATA=""),
                                capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_how_to_get_quis_names_the_pinned_release(self) -> None:
        result = self.launcher("--locate")
        self.assertEqual(result.returncode, 1)
        for needle in ("/quis:setup", f"quis {VERSION}", "github.com/example-owner/quis", "SHA-256",
                       "cargo install --locked --path apps/aam/quis"):
            self.assertIn(needle, result.stdout)
        self.assertNotIn("brew", result.stdout)
        session = self.launcher("SessionStart")
        message = json.loads(session.stdout)["systemMessage"]
        self.assertIn("/quis:setup", message)
        # setup's dry run also shows what the download would be, so /quis:setup can offer it.
        setup = self.launcher("--setup", "--dry-run")
        self.assertEqual(setup.returncode, 1)
        self.assertIn("quis-install: would download", setup.stdout)
        self.assertIn(str(self.plugins / "data/quis-archangel-michael/bin/quis"), self.launcher("--setup", CLAUDE_PLUGIN_DATA="").stdout)

    def test_without_a_pinned_release_the_message_names_the_repository(self) -> None:
        self.pin(None)
        result = self.launcher("--locate")
        self.assertIn("https://github.com/KenanKStipek/quis ", result.stdout)
        self.assertNotIn("/quis:setup", result.stdout)
        self.assertNotIn("quis-install", self.launcher("--setup", "--dry-run").stdout)


if __name__ == "__main__":
    unittest.main()


V2 = "0.2.0"
STARTUP = '{"hook_event_name": "SessionStart", "source": "startup"}'


class UpdateTests(InstallTestCase):
    """A quis this plugin downloaded, once the plugin pins another release (an update, or a recall
    of a bad one): SessionStart says so once, and /quis:setup offers a consented replacement of
    that file only, unchanged since the script installed it. Any other quis is never touched."""

    def repin(self, version: str) -> None:
        self.archives = {t: make_archive(t, version=version) for t in TARGETS}
        for t, data in self.archives.items():
            self.server.routes[self.archive_path(t, version)] = ("bytes", data)
        self.pin(version)

    def base_for(self, version: str) -> str:
        return self.base.replace(f"/v{VERSION}", f"/v{version}")

    def downloaded(self) -> None:
        """quis 0.1.0 installed by the script, then the plugin moves its pin to 0.2.0."""
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.repin(V2)

    def check(self, **extra: str) -> subprocess.CompletedProcess:
        return self.launcher("--update-check", stdin=STARTUP, **extra)

    def test_an_outdated_download_is_noticed_and_replaced(self) -> None:
        self.downloaded()
        notice = self.check(CLAUDE_PLUGIN_DATA="")
        self.assertEqual(notice.returncode, 0)
        message = json.loads(notice.stdout)["systemMessage"]
        for needle in ("quis 0.1.0", f"quis {V2}", "/quis:setup"):
            self.assertIn(needle, message)
        self.assertEqual(len(notice.stdout.strip().splitlines()), 1)
        plan = self.launcher("--setup", "--dry-run")
        self.assertIn("quis-install: would update quis 0.1.0 to quis 0.2.0", plan.stdout)
        before = len(self.server.requests)
        result = self.install("--update", QUIS_INSTALL_BASE_URL=self.base_for(V2))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests[before:], [self.archive_path("aarch64-apple-darwin", V2)])
        self.assertEqual(self.dest.read_bytes(), fake_quis(V2))
        marker = (self.data / "bin/quis.sha256").read_text()
        self.assertEqual(marker, f"{hashlib.sha256(fake_quis(V2)).hexdigest()}  quis\n")
        self.assertEqual(self.check().stdout, "", "silent once it matches")
        self.assert_clean()

    def test_a_recall_to_an_older_release_is_noticed_and_replaced_too(self) -> None:
        self.downloaded()
        self.repin("0.0.9")
        self.assertIn("quis 0.0.9", json.loads(self.check().stdout)["systemMessage"])
        result = self.install("--update", QUIS_INSTALL_BASE_URL=self.base_for("0.0.9"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.dest.read_bytes(), fake_quis("0.0.9"))

    def test_a_modified_download_is_refused(self) -> None:
        self.downloaded()
        changed = fake_quis() + b"# changed by the user\n"
        self.dest.write_bytes(changed)
        result = self.install("--update", QUIS_INSTALL_BASE_URL=self.base_for(V2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("left alone", result.stderr)
        self.assertEqual(self.dest.read_bytes(), changed)
        self.assertEqual(self.server.requests, [self.archive_path("aarch64-apple-darwin")], "nothing downloaded")
        plan = self.launcher("--setup", "--dry-run")
        self.assertNotIn("would update", plan.stdout)
        self.assertIn("left alone", plan.stdout)

    def test_update_checks_the_record_again_just_before_the_rename(self) -> None:
        # The downloaded quis changes while the new release is extracted: it is left alone.
        self.downloaded()
        changed = fake_quis() + b"# changed during the update\n"
        plant = self.tmp / "changed"
        plant.write_bytes(changed)
        bindir = self.fake_tar(
            '"$real" "$@" || exit\n'
            'case " $* " in *" -xzf "*) cat "$FAKE_TAR_SOURCE" > "$FAKE_TAR_PLANT" ;; esac'
        )
        result = self.install("--update", PATH=f"{bindir}:{self.env()['PATH']}", FAKE_TAR_PLANT=str(self.dest),
                              FAKE_TAR_SOURCE=str(plant), QUIS_INSTALL_BASE_URL=self.base_for(V2))
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("changed during the update", result.stderr)
        self.assertEqual(self.dest.read_bytes(), changed)
        self.assertEqual((self.data / "bin/quis.sha256").read_text(),
                         f"{hashlib.sha256(fake_quis()).hexdigest()}  quis\n", "the record is unchanged")
        self.assert_clean()

    def test_setup_offers_no_update_for_a_download_another_quis_shadows(self) -> None:
        # With a quis from the PATH in use, /quis:setup's dry run never offers to update the download
        # it shadows: that file is not the quis in use.
        self.downloaded()
        elsewhere = self.tmp / "brew/bin"
        elsewhere.mkdir(parents=True)
        (elsewhere / "quis").write_bytes(fake_quis(V2))
        (elsewhere / "quis").chmod(0o755)
        plan = self.launcher("--setup", "--dry-run", PATH=f"{elsewhere}:{self.env()['PATH']}")
        self.assertIn("fake quis setup claude-code --dry-run", plan.stdout)
        self.assertNotIn("quis-install:", plan.stdout + plan.stderr)
        # The same dry run with the download in use offers it (the condition above is what differs).
        self.assertIn("quis-install: would update", self.launcher("--setup", "--dry-run").stdout)

    def test_a_quis_without_the_marker_is_refused(self) -> None:
        self.dest.parent.mkdir(parents=True)
        self.dest.write_bytes(fake_quis())
        self.dest.chmod(0o755)
        self.repin(V2)
        result = self.install("--update", QUIS_INSTALL_BASE_URL=self.base_for(V2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("left alone", result.stderr)
        self.assertEqual(self.dest.read_bytes(), fake_quis())
        self.assertEqual(self.server.requests, [])

    def test_a_quis_installed_another_way_is_never_touched(self) -> None:
        # A cargo or PATH quis: the notice stays silent and --update has nothing to replace.
        elsewhere = self.tmp / "brew/bin"
        elsewhere.mkdir(parents=True)
        (elsewhere / "quis").write_bytes(fake_quis())
        (elsewhere / "quis").chmod(0o755)
        self.repin(V2)
        path = f"{elsewhere}:{self.env()['PATH']}"
        self.assertEqual(self.check(PATH=path).stdout, "")
        self.assertEqual(self.check(QUIS_BIN=str(elsewhere / "quis")).stdout, "")
        result = self.install("--update", PATH=path, QUIS_INSTALL_BASE_URL=self.base_for(V2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no quis downloaded by this plugin", result.stderr)
        self.assertEqual((elsewhere / "quis").read_bytes(), fake_quis())
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.server.requests, [])
        # A downloaded quis that the PATH one shadows is not the one in use: no notice either.
        self.repin(VERSION)
        self.assertEqual(self.install().returncode, 0)
        self.repin(V2)
        self.assertEqual(self.check(PATH=path).stdout, "")

    def test_session_start_stays_silent_when_the_versions_match(self) -> None:
        self.assertEqual(self.install().returncode, 0)
        for extra in ({}, {"CLAUDE_PLUGIN_DATA": ""}):
            result = self.check(**extra)
            self.assertEqual((result.returncode, result.stdout), (0, ""))
        plan = self.launcher("--setup", "--dry-run")
        self.assertNotIn("would update", plan.stdout)
        result = self.install("--update")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already", result.stdout)
        self.assertEqual(self.server.requests, [self.archive_path("aarch64-apple-darwin")], "no second download")

    def test_no_notice_without_a_pin_or_a_quis(self) -> None:
        self.assertEqual(self.check().stdout, "")
        self.assertEqual(self.install().returncode, 0)
        self.pin(None)
        self.assertEqual(self.check().stdout, "")

    def test_the_notice_never_echoes_what_the_binary_prints(self) -> None:
        self.downloaded()
        hostile = b'#!/bin/sh\necho \'quis 9"}, "x": "\'\n'
        self.dest.write_bytes(hostile)
        out = self.check().stdout
        message = json.loads(out)["systemMessage"]
        self.assertIn("an unknown version", message)
        self.assertNotIn('9"', message)
