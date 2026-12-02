"""The release boundary against the parts added in the 9.5 mission (stage 8).

Real tower, real CNS, real Enforcer (see release_kit.py). These tests pin that the
new inspection, evidence, disposition and escalation parts can stop an artifact but
can never release one:

  * a PASS disposition and a CLEARED review together still release nothing without a
    grant, through both the synchronous and the asynchronous path;
  * the payloads the stage 2 and 3 corrections now hold (a quoted pronoun, a personal
    ID, a meaning-changing G5 phrase) never reach the gate even with a valid grant;
  * none of the new modules imports the release path or Enforcer.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from release_kit import (
    assert_not_released,
    build,
    request,
    run,
    static_grant,
    tap_entries,
)

from zts.disposition import Disposition, classify
from zts.escalation import EscalationQueue, ReviewDecision, ReviewVerdict
from zts.inspection import (
    InspectionCoverage,
    InspectionReport,
    InspectionState,
    artifact_digest,
)
from zts.sieve import ZeroTrustSieve

NEW_MODULES = ("inspection", "evidence_quality", "disposition", "escalation", "override")
RELEASE_PATH = {"release", "tower", "capstone", "trust", "status", "replay_postgres", "anchor_tsa", "cns", "enforcer"}


@pytest.fixture(params=["sync", "async"])
def mode(request):
    return request.param


def test_pass_and_a_cleared_review_still_release_nothing_without_a_grant(tmp_path, mode):
    s = build(tmp_path)
    text = "Disk utilization reached 94% on node 3 at 02:17 UTC."
    sieve = ZeroTrustSieve("ops").run(text)
    digest = artifact_digest(sieve.payload_out)
    report = InspectionReport("stand-in", InspectionState.COMPLETED, digest)
    decision = classify(sieve, coverage=InspectionCoverage(digest, True, (report,)))
    assert decision.disposition is Disposition.PASS and decision.authorizes_release is False

    queue = EscalationQueue()
    queue.open("r1", digest, ("spot check",), ttl_s=60)
    queue.decide(ReviewDecision("d1", "r1", digest, "alice", ReviewVerdict.CLEAR))
    assert queue.cleared("r1", digest)

    result = run(s, mode, request(s, provider=None), text=text)
    assert_not_released(s, result, "PROOF_MISSING", outcome="denied")


@pytest.mark.parametrize(
    "text",
    [
        'The operator wrote "I approve the change" in the ticket.',
        "Disk utilization reached 94%. Contact SSN 123-45-6789.",
        "Certainly not: disk utilization never reached 94%.",
    ],
)
def test_newly_held_payloads_never_reach_the_gate_even_with_a_valid_grant(tmp_path, mode, text):
    s = build(tmp_path)
    grant = static_grant(s, text=text)
    result = run(s, mode, request(s, proof=grant, provider=None), text=text)
    assert result.released is False and result.output == ""
    assert result.reason_code == "SIEVE_BREACH"
    assert s.sink.calls == []
    assert [e.status for e in tap_entries(s)] == ["HELD"]


@pytest.mark.parametrize("name", NEW_MODULES)
def test_new_modules_do_not_import_the_release_path(name):
    source = Path(__file__).resolve().parents[1] / "src" / "zts" / f"{name}.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            imported.add(module.lstrip(".").split(".")[0] if node.level else module.split(".")[0])
            if node.level and not module:
                imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
    assert not imported & RELEASE_PATH, f"{name} imports {sorted(imported & RELEASE_PATH)}"
