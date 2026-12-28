"""`conformance/aam/reference.py --check`, as CI runs it: the reference agrees with its cases, and the committed vector
files are exactly the ones it writes, so a case dropped from a file (which no implementation would notice) fails it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

CONFORMANCE = Path(__file__).resolve().parents[3] / "conformance" / "aam"


def _copy(tmp_path: Path) -> Path:
    copy = tmp_path / "aam"
    shutil.copytree(CONFORMANCE, copy, ignore=shutil.ignore_patterns("__pycache__"))
    return copy


def _check(copy: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-I", str(copy / "reference.py"), "--check"], capture_output=True,
                          text=True, env=env, timeout=600, check=False)


def test_a_vector_file_missing_a_case_fails_the_check(tmp_path):
    copy = _copy(tmp_path)
    body = json.loads((copy / "hybrid.json").read_text(encoding="utf-8"))
    cases = body["merge_cases"]
    body["merge_cases"] = [c for c in cases if c["name"] != "literal_markers_censored_one_by_one_are_fine"]
    assert len(body["merge_cases"]) == len(cases) - 1
    (copy / "hybrid.json").write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    checked = _check(copy)
    assert checked.returncode != 0, checked.stdout
    assert "hybrid.json" in checked.stderr, checked.stderr


def test_a_vector_file_with_crlf_line_ends_fails_the_check(tmp_path):
    """The comparison is of bytes: the same JSON with CRLF line ends is another file."""
    copy = _copy(tmp_path)
    path = copy / "hybrid_generated.json"
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    checked = _check(copy)
    assert checked.returncode != 0, checked.stdout
    assert "hybrid_generated.json" in checked.stderr, checked.stderr


def test_the_committed_vector_files_pass_the_check(tmp_path):
    checked = _check(_copy(tmp_path))
    assert checked.returncode == 0, checked.stderr


def _reference():
    """reference.py imported in process (no bytecode written)."""
    import importlib.util

    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("aam_reference_under_test", CONFORMANCE / "reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_an_overlaps_row_with_an_original_in_clear_fails_its_check():
    """An `overlaps.json` row whose output holds a marker is still read whole: the row's text with each placeholder
    standing for its original and each marker for some text, and no original standing as a token in it."""
    import pytest

    ref = _reference()
    row = next(c for c in ref.OVERLAPS_CASES if c["name"] == "a_repeats_rest_is_looked_for_in_another_round")
    assert ref.CENSOR_MARKER in row["output_prompt"]
    ref.verify_overlaps_case(row)
    # Text the row doesn't have.
    with pytest.raises(AssertionError):
        ref.verify_overlaps_case({**row, "output_prompt": row["output_prompt"] + " and more"})
    # The row's own text, with an original left in clear.
    with pytest.raises(AssertionError):
        ref.verify_overlaps_case({**row, "raw": row["raw"] + " bB2Cc", "output_prompt": row["output_prompt"] + " bB2Cc"})
