"""The semantic inspection interface (stage 4 of the 9.5 mission).

Every way a run can end has its own state, and none of them reads as a pass.
The inspectors here are test stand-ins; ZTS contains no real provider.
"""

from __future__ import annotations

import threading
import time

import pytest

from zts.inspection import (
    Basis,
    Category,
    InspectionCoverage,
    InspectionFinding,
    InspectionState,
    Inspector,
    InspectorUnavailable,
    Severity,
    artifact_digest,
    run_inspection,
)

ARTIFACT = "The deployment finished. It is guaranteed to never fail again."


def finding(**kw) -> InspectionFinding:
    base = {
        "category": Category.UNSUPPORTED_CERTAINTY,
        "severity": Severity.WARNING,
        "basis": Basis.DETECTED,
        "evidence": "guaranteed to never fail",
        "confidence": 0.8,
        "span": (31, 55),
        "provenance": "stand-in/1",
    }
    base.update(kw)
    return InspectionFinding(**base)


class Returns:
    name = "returns"

    def __init__(self, value):
        self.value = value

    def inspect(self, artifact, context):
        return self.value


class Raises:
    name = "raises"

    def __init__(self, exc):
        self.exc = exc

    def inspect(self, artifact, context):
        raise self.exc


class Sleeps:
    name = "sleeps"

    def __init__(self, seconds):
        self.seconds = seconds

    def inspect(self, artifact, context):
        time.sleep(self.seconds)
        return [finding()]


def test_a_stand_in_satisfies_the_protocol() -> None:
    assert isinstance(Returns([]), Inspector)


def test_completed_carries_findings_and_the_artifact_digest() -> None:
    report = run_inspection(Returns([finding()]), ARTIFACT)
    assert report.state is InspectionState.COMPLETED
    assert report.findings[0].category is Category.UNSUPPORTED_CERTAINTY
    assert report.artifact_sha256 == artifact_digest(ARTIFACT)


def test_completed_with_no_findings_is_still_completed_not_pass() -> None:
    report = run_inspection(Returns([]), ARTIFACT)
    assert report.state is InspectionState.COMPLETED and report.findings == ()


def test_no_inspector_is_not_configured() -> None:
    report = run_inspection(None, ARTIFACT)
    assert report.state is InspectionState.NOT_CONFIGURED
    assert not report.completed


def test_unavailable_is_its_own_state() -> None:
    report = run_inspection(Raises(InspectorUnavailable("quota")), ARTIFACT)
    assert report.state is InspectionState.UNAVAILABLE and "quota" in report.reason


def test_an_exception_is_failed() -> None:
    report = run_inspection(Raises(RuntimeError("boom")), ARTIFACT)
    assert report.state is InspectionState.FAILED and "boom" in report.reason


def test_a_slow_inspector_times_out_and_its_late_answer_is_discarded() -> None:
    report = run_inspection(Sleeps(0.5), ARTIFACT, timeout_s=0.05)
    assert report.state is InspectionState.TIMED_OUT
    time.sleep(0.6)
    assert report.findings == ()  # frozen; the late result never lands


def test_cancel_before_start() -> None:
    cancel = threading.Event()
    cancel.set()
    assert run_inspection(Returns([]), ARTIFACT, cancel=cancel).state is InspectionState.CANCELLED


def test_cancel_while_running() -> None:
    cancel = threading.Event()
    threading.Timer(0.05, cancel.set).start()
    report = run_inspection(Sleeps(0.5), ARTIFACT, cancel=cancel, timeout_s=5)
    assert report.state is InspectionState.CANCELLED


@pytest.mark.parametrize(
    "value",
    [None, "a string", b"bytes", 42, [{"category": "x"}], [finding(), "extra"]],
)
def test_wrong_shapes_are_malformed(value) -> None:
    assert run_inspection(Returns(value), ARTIFACT).state is InspectionState.MALFORMED


def test_a_span_past_the_artifact_is_malformed() -> None:
    report = run_inspection(Returns([finding(span=(0, 10_000))]), ARTIFACT)
    assert report.state is InspectionState.MALFORMED


@pytest.mark.parametrize(
    "kw",
    [
        {"confidence": 1.5},
        {"confidence": float("nan")},
        {"confidence": True},
        {"span": (5, 2)},
        {"span": (-1, 2)},
        {"evidence": "", "basis": Basis.DETECTED},
        {"category": "unsupported_claim"},
        {"severity": "high"},
    ],
)
def test_invalid_findings_cannot_be_built(kw) -> None:
    with pytest.raises((TypeError, ValueError)):
        finding(**kw)


def test_an_inferred_finding_may_have_no_span_or_quote() -> None:
    f = finding(basis=Basis.INFERRED, evidence="", span=None, confidence=None)
    assert f.basis is Basis.INFERRED


def test_findings_and_reports_are_immutable() -> None:
    report = run_inspection(Returns([finding()]), ARTIFACT)
    with pytest.raises(AttributeError):
        report.state = InspectionState.COMPLETED  # type: ignore[misc]
    with pytest.raises(AttributeError):
        report.findings[0].severity = Severity.CRITICAL  # type: ignore[misc]


def test_an_inspector_cannot_change_the_artifact() -> None:
    class Mutator:
        name = "mutator"

        def inspect(self, artifact, context):
            context["note"] = "changed"  # its own copy
            return []

    context = {"tenant": "a"}
    report = run_inspection(Mutator(), ARTIFACT, context=context)
    assert report.state is InspectionState.COMPLETED
    assert context == {"tenant": "a"}
    assert report.artifact_sha256 == artifact_digest(ARTIFACT)


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan")])
def test_timeout_must_be_positive_and_finite(bad) -> None:
    with pytest.raises(ValueError):
        run_inspection(None, ARTIFACT, timeout_s=bad)


def test_coverage_keeps_every_state_apart() -> None:
    ok = run_inspection(Returns([]), ARTIFACT)
    down = run_inspection(Raises(InspectorUnavailable()), ARTIFACT)
    cov = InspectionCoverage(artifact_digest(ARTIFACT), True, (ok, down))
    assert cov.states() == {"deterministic": "completed", "semantic:returns": "completed",
                            "semantic:raises": "unavailable"}
    assert not cov.semantic_completed


def test_coverage_without_semantic_inspection_says_so() -> None:
    cov = InspectionCoverage(artifact_digest(ARTIFACT), True)
    assert cov.states()["semantic"] == "not_configured"
    assert not cov.semantic_completed
