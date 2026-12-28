"""The quis plugin in a real Claude Code, against a local stand-in for the Messages API.

Each test makes a scratch HOME, installs the plugin there with `quis setup claude-code-plugin --yes`
through that Claude Code's own `claude plugin` CLI, and runs `claude -p` with ANTHROPIC_BASE_URL
pointing at a mock on 127.0.0.1 and an obviously fake API key. The mock records every request
body, so a test can tell whether the model saw the fake key (the plugin stood aside) or only its
placeholder `SECRET_1` (the plugin judged). On macOS every quis and every Claude Code is sandboxed
(`sandbox-exec`: no network but this machine, and no `launchctl`, whose jobs have the same names in
every HOME), with a dead HTTPS proxy, telemetry and nonessential traffic off: nothing reaches Anthropic.

    QUIS_TEST_CLAUDE=<claude binary> QUIS_BIN=<quis built from this tree> \\
        python3 -I -m unittest discover -s apps/aam/integrations/claude-code/test-claude -v

Skipped without QUIS_TEST_CLAUDE and QUIS_BIN. Never run it with your real HOME: it makes its own.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

CLAUDE = os.environ.get("QUIS_TEST_CLAUDE", "")
QUIS = os.environ.get("QUIS_BIN", "")
# The Agent SDK (its sdk.mjs) for the SDK-host tests, and the node that runs it; skipped without them.
SDK = os.environ.get("QUIS_TEST_SDK", "")
NODE = shutil.which("node") or shutil.which("node", path="/opt/homebrew/bin:/usr/local/bin") or ""
SDK_HOST = Path(__file__).resolve().parent / "sdk_host.mjs"
SECRET = "sk-test-CANARY-5e6f7a8b9c0d1e2f3a4b5c6d"
SECRET2 = "sk-test-CANARY-9f8e7d6c5b4a39281706f5e4"
FAKE_KEY = "sk-ant-api03-CANARY-fake-key-for-a-local-mock-00000000000000000000000000000000-AAAAAAAA"
RUN_TIMEOUT = 120
SANDBOX = """(version 1)
(allow default)
(deny network-outbound)
(allow network-outbound (remote ip "localhost:*"))
(allow network-outbound (remote unix-socket))
(allow network-outbound (literal "/private/var/run/mDNSResponder"))
(deny process-exec (literal "/bin/launchctl"))
(allow process-exec (with no-sandbox) (literal "/bin/ps"))
"""


KEYCHAIN_SWITCH = "QUIS_JUDGMENT_MEMORY_KEYCHAIN"


def refuse_quis_without_the_switch(quis: str) -> None:
    """Refuse a quis binary whose bytes don't name QUIS_JUDGMENT_MEMORY_KEYCHAIN (one built before it,
    such as an older installed quis): it would ignore the switch and, under the scratch HOME, make
    macOS show "Keychain Not Found" (2026-11-17). Nothing is executed."""
    with open(quis, "rb") as f:
        if KEYCHAIN_SWITCH.encode() not in f.read():
            raise RuntimeError(f"refused: {quis} predates {KEYCHAIN_SWITCH}; build quis from this tree")


class Mock:
    """A Messages API that answers every request with a short streamed (or plain) reply."""

    def __init__(self) -> None:
        self.bodies: list[str] = []
        self.lock = threading.Lock()
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:  # quiet
                pass

            def _reply(self, status: int, body: bytes, kind: str) -> None:
                self.send_response(status)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._reply(200, b'{"data": []}', "application/json")

            def do_HEAD(self) -> None:  # noqa: N802
                self._reply(200, b"", "application/json")

            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
                with mock.lock:
                    mock.bodies.append(raw)
                if "count_tokens" in self.path:
                    self._reply(200, b'{"input_tokens": 10}', "application/json")
                    return
                try:
                    request = json.loads(raw)
                except ValueError:
                    request = {}
                model = request.get("model", "claude-test")
                message = {"id": "msg_test", "type": "message", "role": "assistant", "model": model,
                           "content": [], "stop_reason": None, "stop_sequence": None,
                           "usage": {"input_tokens": 10, "output_tokens": 1}}
                if not request.get("stream"):
                    done = dict(message, content=[{"type": "text", "text": "ok"}], stop_reason="end_turn")
                    self._reply(200, json.dumps(done).encode(), "application/json")
                    return
                events = [
                    ("message_start", {"type": "message_start", "message": message}),
                    ("content_block_start", {"type": "content_block_start", "index": 0,
                                             "content_block": {"type": "text", "text": ""}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                             "delta": {"type": "text_delta", "text": "ok"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn",
                                       "stop_sequence": None}, "usage": {"output_tokens": 1}}),
                    ("message_stop", {"type": "message_stop"}),
                ]
                body = "".join(f"event: {e}\ndata: {json.dumps(d)}\n\n" for e, d in events).encode()
                self._reply(200, body, "text/event-stream")

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def seen(self) -> str:
        with self.lock:
            return "\n".join(self.bodies)

    def model_calls(self) -> list[str]:
        """Request bodies that carry the conversation (not a title or a probe)."""
        with self.lock:
            return [b for b in self.bodies if '"messages"' in b]

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@unittest.skipUnless(CLAUDE and QUIS, "set QUIS_TEST_CLAUDE (a claude binary) and QUIS_BIN (quis built from this tree)")
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        refuse_quis_without_the_switch(QUIS)

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="qcl-")).resolve()
        self.home = self.root / "home"
        (self.home / "tmp").mkdir(parents=True)
        (self.home / ".config/quis").mkdir(parents=True)
        self.project = self.root / "src/project"
        (self.project / "apps").mkdir(parents=True)
        self.elsewhere = self.root / "src/elsewhere"
        self.elsewhere.mkdir(parents=True)
        self.profile = self.root / "sandbox.sb"
        self.profile.write_text(SANDBOX)
        self.mock = Mock()
        self.addCleanup(self.mock.stop)
        self.addCleanup(shutil.rmtree, self.root, True)
        self.install()

    # ---- running things in the scratch HOME ----

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {
            "HOME": str(self.home),
            "PATH": f"{Path(QUIS).parent}:/usr/bin:/bin:/usr/sbin:/sbin",
            "TMPDIR": str(self.home / "tmp"),
            "USER": os.environ.get("USER", "test"),
            "TERM": "dumb",
            "QUIS_BIN": QUIS,
            # The judgment-memory key stays in the scratch HOME's file: quis never runs /usr/bin/security,
            # so macOS never shows a keychain dialog (2026-11-17).
            "QUIS_JUDGMENT_MEMORY_KEYCHAIN": "0",
            "DISABLE_TELEMETRY": "1",
            "DISABLE_ERROR_REPORTING": "1",
            "DISABLE_AUTOUPDATER": "1",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "HTTP_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "127.0.0.1,localhost",
            "ANTHROPIC_BASE_URL": self.mock.url,
            "ANTHROPIC_API_KEY": FAKE_KEY,
        }
        env.update(extra or {})
        # Never overridden: the judgment-memory key stays in the scratch HOME's file.
        env["QUIS_JUDGMENT_MEMORY_KEYCHAIN"] = "0"
        return env

    def fenced(self, argv: list[str]) -> list[str]:
        if sys.platform == "darwin" and shutil.which("sandbox-exec"):
            return ["sandbox-exec", "-f", str(self.profile), *argv]
        return argv

    def claude_argv(self, args: list[str]) -> list[str]:
        return self.fenced([CLAUDE, *args])

    def claude_wrapper(self) -> Path:
        """A `claude` for quis setup to run, in the scratch HOME: quis is sandboxed, so this is too, and no
        sandbox can be put into another."""
        wrapper = self.root / "bin/claude"
        wrapper.parent.mkdir(exist_ok=True)
        wrapper.write_text(f"#!/bin/sh\nexec '{CLAUDE}' \"$@\"\n")
        wrapper.chmod(0o755)
        return wrapper

    def quis(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(self.fenced([QUIS, *args]), env=self.env(), capture_output=True, text=True, timeout=600,
                              stdin=subprocess.DEVNULL)

    def install(self) -> None:
        r = self.quis("setup", "claude-code-plugin", "--yes", "--claude", str(self.claude_wrapper()))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def ask(self, prompt: str, cwd: Path, extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        argv = self.claude_argv(["-p", prompt, "--output-format", "json", "--max-turns", "1"])
        return subprocess.run(argv, cwd=cwd, env=self.env(extra), capture_output=True, text=True,
                              timeout=RUN_TIMEOUT, stdin=subprocess.DEVNULL)

    def trace(self, run: subprocess.CompletedProcess[str]) -> None:
        if os.environ.get("QUIS_TEST_DUMP"):
            Path(os.environ["QUIS_TEST_DUMP"]).write_text(json.dumps(self.mock.bodies))
        if os.environ.get("QUIS_TEST_VERBOSE"):
            print(f"\n--- exit {run.returncode}\n{run.stdout[-3000:]}\n{run.stderr[-3000:]}\n--- {len(self.mock.bodies)} "
                  f"requests: {[b[-1500:] for b in self.mock.bodies]}", file=sys.stderr)

    def assert_judged(self, run: subprocess.CompletedProcess[str]) -> None:
        self.trace(run)
        seen = self.mock.seen()
        self.assertFalse(SECRET in seen, "the model saw the fake key: the plugin did not judge")
        self.assertNotIn(SECRET, run.stdout, run.stdout)
        # The mod replaced it with a placeholder; or (a Claude Code without mods) the hooks blocked the prompt.
        if "deploy with SECRET_1" in seen:
            return
        self.assertNotIn("deploy with", seen, "the prompt reached the model without its placeholder")
        self.assertIn("quis: ", run.stdout + run.stderr, "the prompt never reached the model, and nothing said why")

    def assert_aside(self, run: subprocess.CompletedProcess[str]) -> None:
        self.trace(run)
        self.assertTrue(SECRET in self.mock.seen(), f"the plugin judged; claude said: {run.stdout[-1500:]} {run.stderr[-1500:]}")

    def prompt(self) -> str:
        return f"deploy with {SECRET} please"

    # ---- the tests ----

    # ---- Agent SDK hosts: AAM for pi's marker, bound to the process and its call ----

    def sdk(self, mode: str, prompts: list[str], extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        if not (SDK and NODE):
            self.skipTest("set QUIS_TEST_SDK (the Agent SDK's sdk.mjs) and have node on PATH")
        env = self.env(extra)
        env["PATH"] = f"{env['PATH']}:{Path(NODE).parent}"
        argv = self.fenced([NODE, str(SDK_HOST), SDK, str(self.claude_wrapper()), str(self.elsewhere), mode, *prompts])
        run = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=RUN_TIMEOUT * len(prompts),
                             stdin=subprocess.DEVNULL)
        self.trace(run)
        return run

    def assert_sdk_judged(self, run: subprocess.CompletedProcess[str], secret: str, index: int = 0) -> None:
        seen = self.mock.seen()
        self.assertFalse(secret in seen, "the model saw the fake key: the plugin stood aside")
        self.assertIn(f"result {index} ", run.stdout, "the SDK host's query did not finish")
        # Judged: the mod's placeholder reached the model, or (hooks only) the hook blocked the prompt.
        self.assertTrue("deploy with SECRET_1" in seen or f"system {index} UserPromptSubmit operation blocked" in run.stdout,
                        run.stdout[-1500:])

    def test_sdk_the_protecting_hosts_own_call_stands_aside(self) -> None:
        # pi's Claude connection: its Claude Code is the child of the process that set the marker, for this call.
        run = self.sdk("main", [f"deploy with {SECRET} please"])
        self.assertIn("result 0 ", run.stdout)
        self.assertTrue(SECRET in self.mock.seen(), "the protecting host's own call was judged twice")

    def test_sdk_a_script_inheriting_the_marker_is_judged(self) -> None:
        # The reproduction: an SDK program (or a background subagent's runner) that pi started
        # inherits pi's marker; its Claude Code's parent is that program, not pi.
        run = self.sdk("inherit", [f"deploy with {SECRET} please"], {"AAM_PROTECTED_BY": f"aam-pi:{os.getpid()}"})
        self.assert_sdk_judged(run, SECRET)

    def test_sdk_the_unbound_or_a_stale_marker_is_judged(self) -> None:
        dead = subprocess.Popen(["/usr/bin/true"])
        dead.wait()
        for marker in ["aam-pi", f"aam-pi:{dead.pid}"]:
            run = self.sdk("inherit", [f"deploy with {SECRET} please"], {"AAM_PROTECTED_BY": marker})
            self.assert_sdk_judged(run, SECRET)

    def test_sdk_a_call_outside_the_window_is_judged(self) -> None:
        # The host's own call stands aside; its next one, made after the window closed (a foreground
        # subagent's call in pi's process), is judged.
        run = self.sdk("window", [f"deploy with {SECRET} please", f"deploy with {SECRET2} please"])
        self.assertTrue(SECRET in self.mock.seen(), "the call inside the window was judged")
        self.assert_sdk_judged(run, SECRET2, 1)

    def test_setup_installed_it_and_undo_removes_it(self) -> None:
        settings = json.loads((self.home / ".claude/settings.json").read_text())
        self.assertIs(settings["enabledPlugins"]["quis@archangel-michael"], True)
        listed = subprocess.run(self.claude_argv(["plugin", "list", "--json"]), env=self.env(), capture_output=True,
                                text=True, timeout=RUN_TIMEOUT)
        entry = next(p for p in json.loads(listed.stdout) if p["id"] == "quis@archangel-michael")
        self.assertEqual((entry["scope"], entry["enabled"]), ("user", True))
        self.assertIn("-local.", entry["version"])
        r = self.quis("setup", "claude-code-plugin", "--undo", "--claude", str(self.claude_wrapper()))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # There were no settings before setup: there are none after.
        self.assertFalse((self.home / ".claude/settings.json").exists(), r.stdout)
        self.assertFalse((self.home / ".local/share/quis/claude-code-plugin").exists())
        # Gone: a prompt reaches the model as typed.
        self.assert_aside(self.ask(self.prompt(), self.elsewhere))

    def test_undo_puts_the_settings_back_byte_for_byte(self) -> None:
        wrapper = str(self.claude_wrapper())
        self.assertEqual(self.quis("setup", "claude-code-plugin", "--undo", "--claude", wrapper).returncode, 0)
        self.assertFalse((self.home / ".claude/settings.json").exists(), "setUp's install left settings behind")
        settings = self.home / ".claude/settings.json"
        original = '{\n    "theme": "dark",\n    "env": { "EDITOR": "vi" }\n}\n'
        settings.write_text(original)
        settings.chmod(0o600)
        self.install()
        r = subprocess.run(self.claude_argv(["plugin", "configure", "quis@archangel-michael", "--values-stdin"]),
                           env=self.env(), input='{"mod": "off"}', capture_output=True, text=True, timeout=RUN_TIMEOUT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.quis("setup", "claude-code-plugin", "--undo", "--claude", wrapper)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(settings.read_text(), original, r.stdout)
        self.assertEqual(settings.stat().st_mode & 0o777, 0o600)
        self.assertFalse((self.home / ".claude/plugins/cache/archangel-michael").exists())
        self.assertFalse((self.home / ".local/share/quis").exists())

    def test_a_normal_session_is_judged(self) -> None:
        self.assert_judged(self.ask(self.prompt(), self.elsewhere))

    def test_the_desktop_apps_entrypoint_is_judged(self) -> None:
        self.assert_judged(self.ask(self.prompt(), self.elsewhere, {"CLAUDE_CODE_ENTRYPOINT": "claude-desktop"}))

    def test_an_excluded_folder_stands_aside(self) -> None:
        (self.home / ".config/quis/config.yaml").write_text(f'claude_code:\n  exclude_dirs: ["{self.project}"]\n')
        self.assert_aside(self.ask(self.prompt(), self.project / "apps"))

    def test_a_folder_outside_the_list_is_judged(self) -> None:
        (self.home / ".config/quis/config.yaml").write_text(f'claude_code:\n  exclude_dirs: ["{self.project}"]\n')
        self.assert_judged(self.ask(self.prompt(), self.elsewhere))

    def test_the_aam_pi_marker_naming_claude_codes_parent_under_the_agent_sdk_stands_aside(self) -> None:
        # This test process starts Claude Code: as pi's Claude connection does, it names itself.
        self.assert_aside(self.ask(self.prompt(), self.elsewhere,
                                   {"AAM_PROTECTED_BY": f"aam-pi:{os.getpid()}", "CLAUDE_CODE_ENTRYPOINT": "sdk-ts"}))

    def test_the_unbound_aam_pi_marker_is_judged(self) -> None:
        self.assert_judged(self.ask(self.prompt(), self.elsewhere,
                                    {"AAM_PROTECTED_BY": "aam-pi", "CLAUDE_CODE_ENTRYPOINT": "sdk-ts"}))

    def test_the_marker_in_a_claude_typed_into_pis_shell_is_judged(self) -> None:
        self.assert_judged(self.ask(self.prompt(), self.elsewhere, {"AAM_PROTECTED_BY": f"aam-pi:{os.getpid()}"}))

    def test_paused_at_the_start_stands_aside(self) -> None:
        (self.home / ".config/quis/paused").write_text("2026-11-16T10:00:00Z\n")
        self.assert_aside(self.ask(self.prompt(), self.elsewhere))

    def test_an_error_in_the_check_protects(self) -> None:
        # A pause marker that is not a plain file: the check fails, and the session is judged.
        (self.home / ".config/quis/paused").mkdir()
        self.assert_judged(self.ask(self.prompt(), self.elsewhere))

    def test_a_session_started_before_the_pause_stays_judged(self) -> None:
        argv = self.claude_argv(["-p", "--input-format", "stream-json", "--output-format", "stream-json",
                                 "--verbose", "--max-turns", "1"])
        proc = subprocess.Popen(argv, cwd=self.elsewhere, env=self.env(), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        self.addCleanup(lambda: proc.stdout is not None and proc.stdout.close())

        def turn(text: str) -> None:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
            proc.stdin.flush()
            deadline = time.monotonic() + RUN_TIMEOUT
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    self.fail("claude ended before its turn did")
                if json.loads(line).get("type") == "result":
                    return
            self.fail("no result in time")

        turn("hello")
        (self.home / ".config/quis/paused").write_text("2026-11-16T10:00:00Z\n")
        turn(self.prompt())
        assert proc.stdin is not None
        proc.stdin.close()
        proc.wait(timeout=RUN_TIMEOUT)
        self.assertNotIn(SECRET, self.mock.seen(), "a session started before the pause stood aside")
        self.assert_second_turn_judged()

    def assert_second_turn_judged(self) -> None:
        # Not always SECRET_1: Claude Code has listed quis's skill by then, whose text names that one, and a
        # placeholder that already stands in the conversation is never given to a value.
        self.assertRegex(self.mock.seen(), r"deploy with SECRET_\d+ please", "the second turn was not judged by the mod")



class HooksOnly(Live):
    """The same sessions with the plugin's mod turned off (its `mod` option): the hooks alone judge,
    so a prompt with a secret is blocked rather than obfuscated, and standing aside lets it through."""

    def install(self) -> None:
        super().install()
        r = subprocess.run(self.claude_argv(["plugin", "configure", "quis@archangel-michael", "--values-stdin"]),
                           env=self.env(), input='{"mod": "off"}', capture_output=True, text=True, timeout=RUN_TIMEOUT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def assert_judged(self, run: subprocess.CompletedProcess[str]) -> None:
        self.trace(run)
        seen = self.mock.seen()
        self.assertNotIn(SECRET, seen, "the model saw the fake key: the hooks did not judge")
        self.assertNotIn("deploy with", seen, "the hooks let the prompt through")
        self.assertIn("quis: ", run.stdout + run.stderr, run.stdout[-1500:])

    def assert_second_turn_judged(self) -> None:
        self.assertNotIn("deploy with", self.mock.seen(), "the hooks let the second turn through")


if __name__ == "__main__":
    unittest.main()
