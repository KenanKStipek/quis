"""test_live.py's guard, runnable without Claude Code (the mod's vitest runs it): a quis binary
that predates QUIS_JUDGMENT_MEMORY_KEYCHAIN is refused before anything runs it, and the scratch
environment always carries the switch."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import test_live


class Guard(unittest.TestCase):
    def test_a_quis_without_the_switch_is_refused_unrun(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            old = Path(d) / "quis"
            old.write_text(f"#!/bin/sh\ntouch '{d}/ran'\n")
            old.chmod(0o700)
            with self.assertRaisesRegex(RuntimeError, "predates QUIS_JUDGMENT_MEMORY_KEYCHAIN"):
                test_live.refuse_quis_without_the_switch(str(old))
            self.assertFalse(os.path.exists(f"{d}/ran"))
            new = Path(d) / "new-quis"
            new.write_bytes(b"\x7fELF ... QUIS_JUDGMENT_MEMORY_KEYCHAIN ...")
            test_live.refuse_quis_without_the_switch(str(new))

    def test_the_scratch_environment_always_turns_the_keychain_off(self) -> None:
        live = test_live.Live.__new__(test_live.Live)
        live.home = Path("/tmp/scratch-home")

        class Mock:
            url = "http://127.0.0.1:9"

        live.mock = Mock()
        env = live.env({"QUIS_JUDGMENT_MEMORY_KEYCHAIN": "1", "X": "y"})
        self.assertEqual(env["QUIS_JUDGMENT_MEMORY_KEYCHAIN"], "0")
        self.assertEqual(env["HOME"], "/tmp/scratch-home")
        self.assertEqual(env["X"], "y")

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("sandbox-exec"), "launchd is macOS's")
    def test_neither_quis_nor_claude_code_can_reach_launchd(self) -> None:
        """launchd knows a job by its name, which is the same in every HOME: a scratch one keeps nobody out."""
        self.assertIn('(deny process-exec (literal "/bin/launchctl"))', test_live.SANDBOX)
        live = test_live.Live.__new__(test_live.Live)
        live.root, live.home, live.mock = Path("/tmp/x"), Path("/tmp/x/home"), mock.Mock(url="http://127.0.0.1:9")
        live.profile = live.root / "sandbox.sb"
        with mock.patch.object(test_live.subprocess, "run") as run, mock.patch.object(test_live, "CLAUDE", "/x/claude"):
            live.quis("status")
            live.ask("hello", live.root)
        for call in run.call_args_list:
            self.assertEqual(call.args[0][:3], ["sandbox-exec", "-f", "/tmp/x/sandbox.sb"])
        self.assertEqual(len(run.call_args_list), 2)


if __name__ == "__main__":
    unittest.main()
