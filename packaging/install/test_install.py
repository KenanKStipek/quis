"""install.sh, the one line that gets quis: rendered as a release renders it, with a made-up archive, a `curl` that
hands it over instead of asking the network, and a quis that writes down how it was called. Nothing is installed.
LineTests runs the whole line with the real curl, against a stand-in for GitHub on this computer that leads it on as
GitHub does. It needs openssl. QUIS_TEST_SH picks the shell (default /bin/sh).

    python3 -m unittest discover -s packaging/install -v
"""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import os
import pty
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SH = os.environ.get("QUIS_TEST_SH", "/bin/sh")
SYSTEMS = {
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Linux", "aarch64"): "aarch64-unknown-linux-musl",
    ("Linux", "arm64"): "aarch64-unknown-linux-musl",
    ("Linux", "x86_64"): "x86_64-unknown-linux-musl",
}


def generator():
    spec = importlib.util.spec_from_file_location("quis_release", HERE.parent / "release/quis_release.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# What a real quis says to `update --plan --json`, shortened: $SAYS picks one.
QUIS = """#!/bin/sh
echo "$*" >> "$CALLS"
case "$*" in
  --version) echo "quis ${REPORTS:-0.1.0}" ;;
  "update --from "*" --plan --json")
    case $SAYS in
      none) echo '{"code":"not_installed","command":"quis update","event":"refused","text":"x","v":1}'; exit 11 ;;
      same) echo '{"act":"nothing","v":1}' ;;
      managed) echo '{"code":"managed","command":"quis update","event":"refused","text":"x","v":1}'; exit 11 ;;
      older) echo '{"act":"update","v":1}' ;;
    esac ;;
  *) [ -t 0 ] && echo "a terminal asks" >> "$CALLS"; [ -f "$(dirname "$0")/build.json" ] && echo "whole" >> "$CALLS"; exit "${ENDS:-0}" ;;
esac
"""
CURL = """#!/bin/sh
echo "$*" >> "$ASKED"
[ -z "${NO_NETWORK:-}" ] || exit 6
while [ $# -gt 0 ]; do case $1 in -o) to=$2; shift ;; https://*) from=$1 ;; esac; shift; done
cp "$SERVED/${from##*/}" "$to"
"""


class Bed(unittest.TestCase):
    """A made-up computer, a made-up release, and the script as that release has it."""

    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="quis-install-test-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for name in ("bin", "served", "tmp", "home"):
            (self.dir / name).mkdir()
        for name, text in {"curl": CURL, "uname": '#!/bin/sh\n[ "$1" = -m ] && echo "$CHIP" || echo "$SYSTEM"\n',
                           "sysctl": '#!/bin/sh\necho "${ROSETTA:-0}"\n'}.items():
            (self.dir / "bin" / name).write_text(text)
            (self.dir / "bin" / name).chmod(0o755)
        release = {"version": "0.1.0", "repository": "example-owner/quis", "platforms": {}}
        for system in set(SYSTEMS.values()):
            name = f"quis-v0.1.0-{system}"
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w:gz") as tar:
                for path, text, mode in ((f"{name}/quis", QUIS + f"# {system}\n", 0o755), (f"{name}/build.json", "{}", 0o644)):
                    entry = tarfile.TarInfo(path)
                    entry.size, entry.mode = len(text), mode
                    tar.addfile(entry, io.BytesIO(text.encode()))
            (self.dir / "served" / f"{name}.tar.gz").write_bytes(data.getvalue())
            release["platforms"][system] = {"archive": f"{name}.tar.gz", "sha256": hashlib.sha256(data.getvalue()).hexdigest()}
        self.script = generator().render(HERE / "install.sh.in", release)

    def run_it(self, *args: str, script: str | None = None, line: str | None = None, terminal: bool = False, system=("Darwin", "arm64"), **env: str) -> tuple[int, str]:
        """As `curl … | sh` does: the script comes on stdin. With `terminal`, the process has one of its own. With `line`,
        that is run as somebody types it."""
        (self.dir / "calls").write_text("")
        (self.dir / "asked").write_text("")
        all_env = {"PATH": f"{self.dir / 'bin'}:/usr/bin:/bin:/usr/sbin", "HOME": str(self.dir / "home"), "TMPDIR": str(self.dir / "tmp"),
                   "SERVED": str(self.dir / "served"), "CALLS": str(self.dir / "calls"), "ASKED": str(self.dir / "asked"),
                   "SYSTEM": system[0], "CHIP": system[1], "SAYS": "none", **env}
        command = [SH, "-c", line] if line else [SH, *(["-s", "--", *args] if args else [])]
        # A session of its own has no terminal; the one that script(1) would make comes from pty.
        main, side = pty.openpty() if terminal else (None, None)

        def own_terminal() -> None:
            if side is not None:
                import fcntl
                import termios

                fcntl.ioctl(side, termios.TIOCSCTTY, 0)

        done = subprocess.run(command, input=(script or self.script).encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=all_env,
                              timeout=120, start_new_session=True, preexec_fn=own_terminal, pass_fds=[side] if side is not None else [])
        for fd in (main, side):
            if fd is not None:
                os.close(fd)
        self.assertEqual(list((self.dir / "tmp").iterdir()), [], "the temporary folder is gone")
        self.assertEqual(list((self.dir / "home").iterdir()), [], "the script itself puts nothing into the home folder")
        return done.returncode, done.stdout.decode()

    def calls(self) -> list[str]:
        return (self.dir / "calls").read_text().splitlines()


class InstallTests(Bed):
    def test_it_checks_the_archive_and_starts_setup_at_the_terminal(self) -> None:
        code, said = self.run_it(terminal=True)
        self.assertEqual(code, 0, said)
        self.assertEqual(self.calls()[0], "--version")
        self.assertEqual(self.calls()[-3:], ["setup", "a terminal asks", "whole"])
        self.assertIn("Its SHA-256 is the one this script names.", said)

    def test_every_system_gets_its_own_archive_over_https(self) -> None:
        for system, target in SYSTEMS.items():
            self.run_it("--yes", system=system)
            asked = (self.dir / "asked").read_text()
            self.assertIn(f"https://github.com/example-owner/quis/releases/download/v0.1.0/quis-v0.1.0-{target}.tar.gz", asked)
            self.assertIn("--proto =https", asked)
            self.assertEqual(asked.count("\n"), 1, "one download, and nothing else")
        self.run_it("--yes", system=("Darwin", "x86_64"), ROSETTA="1")
        self.assertIn("aarch64-apple-darwin", (self.dir / "asked").read_text())
        for system in (("FreeBSD", "amd64"), ("Linux", "riscv64")):
            code, said = self.run_it("--yes", system=system)
            self.assertEqual((code, self.calls()), (1, []), said)
            self.assertIn("there is no quis for", said)

    def test_another_file_than_the_named_one_is_never_opened(self) -> None:
        for archive in (self.dir / "served").iterdir():
            archive.write_bytes(archive.read_bytes() + b"x")
        code, said = self.run_it("--yes")
        self.assertEqual((code, self.calls()), (1, []), said)
        self.assertIn("isn't the file this script names. Nothing was installed.", said)

    def test_a_failed_download_and_a_quis_that_does_not_run(self) -> None:
        code, said = self.run_it("--yes", NO_NETWORK="1")
        self.assertEqual((code, self.calls()), (1, []), said)
        self.assertIn("the download failed. Nothing was installed.", said)
        code, said = self.run_it("--yes", REPORTS="9.9.9")
        self.assertEqual((code, self.calls()), (1, ["--version"]), said)
        self.assertIn("Nothing was installed.", said)

    def test_without_a_terminal_it_asks_for_the_yes_before_it_downloads(self) -> None:
        code, said = self.run_it()
        self.assertEqual((code, self.calls(), (self.dir / "asked").read_text()), (1, [], ""), said)
        self.assertIn("| sh -s -- --yes", said)
        self.assertEqual(self.run_it("--yes")[0], 0)
        self.assertEqual(self.calls()[-2:], ["setup --yes", "whole"])

    def test_an_older_quis_is_updated_and_the_same_one_set_up(self) -> None:
        for says, begins in (("older", "update --from "), ("managed", "update --from "), ("same", "setup"), ("none", "setup")):
            code, said = self.run_it("--yes", SAYS=says)
            self.assertEqual(code, 0, said)
            self.assertTrue(self.calls()[-2].startswith(begins) and self.calls()[-2].endswith(" --yes"), f"{says}: {self.calls()}")

    def test_it_ends_as_quis_ends(self) -> None:
        self.assertEqual(self.run_it("--yes", ENDS="17")[0], 17)

    def test_a_script_that_arrives_in_part_does_nothing(self) -> None:
        lines = self.script.splitlines(keepends=True)
        for end in range(len(lines)):
            script = "".join(lines[:end])
            subprocess.run([SH], input=script.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
                           env={"PATH": f"{self.dir / 'bin'}:/usr/bin:/bin", "ASKED": str(self.dir / "never"), "CALLS": str(self.dir / "never"),
                                "SYSTEM": "Linux", "CHIP": "x86_64", "SERVED": str(self.dir / "served"), "TMPDIR": str(self.dir / "tmp")})
            self.assertFalse((self.dir / "never").exists(), f"line {end}")
        self.assertEqual(list((self.dir / "tmp").iterdir()), [])

    def test_it_is_short_and_plain(self) -> None:
        self.assertLess(self.script.count("\n"), 80)
        self.assertLess(max(map(len, self.script.splitlines())), 161)
        self.assertNotIn("sudo", self.script)
        self.assertNotRegex(self.script, r"@[A-Z0-9_]+@")


class GitHub(http.server.BaseHTTPRequestHandler):
    """github.com and where it keeps a release's files, as far as the line asks them: releases/latest/download/NAME leads to
    the newest release's NAME, and that to a signed address of another host."""

    owner = "/example-owner/quis/releases/"

    def log_message(self, *args: object) -> None:  # quiet
        pass

    def do_GET(self) -> None:  # noqa: N802
        host, name = self.headers["Host"], self.path.rsplit("/", 1)[1].partition("?")[0]
        self.server.asked.append(f"{host}{self.path}")
        if host == "github.com" and self.path == f"{self.owner}latest/download/{name}":
            return self.lead_to(f"https://github.com{self.owner}download/v0.1.0/{name}")
        file = self.server.files / name
        if host == "github.com" and self.path == f"{self.owner}download/v0.1.0/{name}" and file.is_file():
            return self.lead_to(f"{self.server.keeps}/github-production-release-asset/{name}?sig=made-up")
        if host == "release-assets.githubusercontent.com" and self.path.endswith("?sig=made-up") and file.is_file():
            self.send_response(200)
            self.send_header("Content-Length", str(file.stat().st_size))
            self.end_headers()
            self.wfile.write(file.read_bytes())
            return None
        return self.send_error(404)

    def lead_to(self, address: str) -> None:
        self.send_response(302)
        self.send_header("Location", address)
        self.send_header("Content-Length", "0")
        self.end_headers()


@unittest.skipUnless(shutil.which("openssl") and shutil.which("curl"), "needs openssl and curl")
class LineTests(Bed):
    """The line itself. The real curl asks github.com, which is a server of this test, with a certificate of its own."""

    HOSTS = ("github.com", "release-assets.githubusercontent.com")

    def setUp(self) -> None:
        super().setUp()
        pki = self.dir / "pki"
        pki.mkdir()
        (pki / "names").write_text("basicConstraints=CA:FALSE\nsubjectAltName=" + ",".join(f"DNS:{h}" for h in self.HOSTS) + "\n")
        key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
        for args in (("req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=quis-install-test-ca", "-days", "1"),
                     ("req", *key, "-keyout", "github.key", "-out", "github.csr", "-subj", "/CN=github.com"),
                     ("x509", "-req", "-in", "github.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "github.pem", "-days", "1",
                      "-extfile", "names")):
            subprocess.run(["openssl", *args], cwd=pki, check=True, capture_output=True)
        self.github = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
        self.github.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki / "github.pem", pki / "github.key")
        self.github.socket = context.wrap_socket(self.github.socket, server_side=True)
        self.github.files, self.github.asked, self.github.keeps = self.dir / "served", [], "https://release-assets.githubusercontent.com"
        threading.Thread(target=self.github.serve_forever, daemon=True).start()
        self.addCleanup(self.github.server_close)
        self.addCleanup(self.github.shutdown)
        (self.dir / "served/install.sh").write_text(self.script)
        # The real curl, which takes this server for every host, and its certificate for a good one.
        curl = shutil.which("curl", path="/usr/bin:/bin:/usr/local/bin")
        (self.dir / "bin/curl").write_text(
            f'#!/bin/sh\necho "$*" >> "$ASKED"\nexec {curl} --connect-to "::127.0.0.1:{self.github.server_address[1]}" --cacert "{pki / "ca.pem"}" "$@"\n')
        self.line = next(text[1:].strip() for text in self.script.splitlines() if text.startswith("#   curl"))

    def test_the_whole_line_gets_the_newest_release(self) -> None:
        self.assertEqual(self.line, "curl -fsSL https://github.com/example-owner/quis/releases/latest/download/install.sh | sh")
        code, said = self.run_it(line=self.line, terminal=True)
        self.assertEqual(code, 0, said)
        self.assertEqual(self.calls()[-3:], ["setup", "a terminal asks", "whole"], said)
        name = "quis-v0.1.0-aarch64-apple-darwin.tar.gz"
        self.assertEqual(self.github.asked, [
            "github.com/example-owner/quis/releases/latest/download/install.sh",
            "github.com/example-owner/quis/releases/download/v0.1.0/install.sh",
            "release-assets.githubusercontent.com/github-production-release-asset/install.sh?sig=made-up",
            f"github.com/example-owner/quis/releases/download/v0.1.0/{name}",
            f"release-assets.githubusercontent.com/github-production-release-asset/{name}?sig=made-up",
        ], "the script first, then the archive of the script's own release")

    def test_without_a_terminal_the_line_takes_a_yes_beforehand(self) -> None:
        code, said = self.run_it(line=self.line)
        self.assertEqual((code, self.calls(), len(self.github.asked)), (1, [], 3), said)
        code, said = self.run_it(line=f"{self.line} -s -- --yes")
        self.assertEqual((code, self.calls()[-2:]), (0, ["setup --yes", "whole"]), said)

    def test_a_release_that_is_not_there_starts_nothing(self) -> None:
        (self.dir / "served/install.sh").unlink()
        _, said = self.run_it(line=self.line, terminal=True)
        self.assertEqual(self.calls(), [], said)
        self.assertIn("404", said)

    def test_an_address_without_tls_is_not_followed(self) -> None:
        # The archive's own download follows https alone, wherever it is led.
        self.github.keeps = "http://release-assets.githubusercontent.com"
        code, said = self.run_it("--yes")
        self.assertEqual((code, self.calls()), (1, []), said)
        self.assertIn("the download failed. Nothing was installed.", said)

    def test_another_file_in_the_releases_place_is_never_opened(self) -> None:
        for archive in (self.dir / "served").glob("*.tar.gz"):
            archive.write_bytes(archive.read_bytes() + b"x")
        code, said = self.run_it(line=self.line, terminal=True)
        self.assertEqual((code, self.calls()), (1, []), said)
        self.assertIn("isn't the file this script names. Nothing was installed.", said)


if __name__ == "__main__":
    unittest.main()
