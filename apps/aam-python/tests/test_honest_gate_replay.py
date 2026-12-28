"""The honest-gate corpus replayed: every case aam-core's `honest_gate_corpus` wrote
(`AAM_HONEST_REPLAY_OUT`) — real gate-core verdicts as `/v1/process` returns them, on locally cleaned text — through
`parse_result` and `merge`, with exactly Rust's result. Runs only when `AAM_HONEST_REPLAY` names that file
(`apps/aam/scripts/honest-gate-corpus.sh`)."""

from __future__ import annotations

import json
import os

import pytest

from archangel_aam import Action
from archangel_aam.hosted import HostedError, HostedVerdict, Judgment, Probe, merge, parse_result

REPLAY = os.environ.get("AAM_HONEST_REPLAY")


def _verdict(wire: str) -> HostedVerdict:
    v = parse_result(wire)
    assert isinstance(v, HostedVerdict)
    return v


@pytest.mark.skipif(not REPLAY, reason="set AAM_HONEST_REPLAY to the corpus file honest_gate_corpus wrote")
def test_the_honest_gate_corpus_gives_rusts_result():
    cases, mismatches = 0, []
    with open(REPLAY or "", encoding="utf-8") as lines:
        for line in lines:
            if not line.strip():
                continue
            c = json.loads(line)
            cases += 1
            local = c["local"]
            members = {k: tuple(v) for k, v in local.get("members", {}).items()}
            got = merge(Judgment(Action(local["action"]), tuple(local["signals"]), local["output"], dict(local["map"]),
                                 members),
                        [(p["text"], _verdict(p["wire"])) for p in c["pieces"]],
                        [(Probe(p["text"], p["cut"]), _verdict(p["wire"])) for p in c["probes"]])
            want = c["expected"]
            if want == "invalid":
                same = got is HostedError.INVALID
            else:
                same = isinstance(got, Judgment) and (
                    got.action.value, got.output, dict(got.map), list(got.signals),
                    {k: list(v) for k, v in got.members.items()},
                ) == (want["action"], want["output"], want["map"], want["signals"], want.get("members", {}))
            if not same:
                mismatches.append(f"{c['scenario']} {c['policy']} ({len(c['pieces'])} pieces)")
    print(f"honest-gate replay (Python): {cases} cases, {len(mismatches)} mismatches")
    assert mismatches[:20] == []
    assert cases > 1000
