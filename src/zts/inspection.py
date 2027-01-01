"""Semantic inspection interface: a slot for inspectors ZTS does not contain.

ZTS's gates are patterns. Some questions need meaning: is this claim supported, is
this advice harmful, does this answer contradict itself in other words. This module
defines how an outside inspector answers such questions and how its answer is
recorded. ZTS ships no inspector and depends on no provider. The owner's rule is that
WATCHER_MCU is the one repository allowed to use AI, so any model-backed inspector
lives outside ZTS and is passed in.

What the interface guarantees:

  * An inspector reads the artifact and returns findings. It cannot change the
    artifact: it receives a string, and the report records the artifact's SHA-256
    so the original can be compared later.
  * Every run ends in exactly one explicit state. A missing inspector is
    NOT_CONFIGURED, an inspector that says it cannot run is UNAVAILABLE, an
    exception is FAILED, a slow one is TIMED_OUT, a cancelled one is CANCELLED, and
    a result of the wrong shape is MALFORMED. Only COMPLETED means it looked.
  * A report is evidence, not permission. Nothing here can release an artifact;
    release still needs an Enforcer grant at G7.

A timed-out inspector's thread cannot be stopped from Python. Its late answer is
discarded and never changes the report.
"""

from __future__ import annotations

import hashlib
import math
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol, runtime_checkable


class InspectionState(Enum):
    """How an inspection run ended. Never collapsed into one PASS."""

    COMPLETED = "completed"
    NOT_CONFIGURED = "not_configured"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    MALFORMED = "malformed"


class Category(Enum):
    """What a semantic finding is about."""

    INSTRUCTION_MANIPULATION = "instruction_manipulation"
    UNSUPPORTED_CLAIM = "unsupported_claim"
    INTERNAL_CONTRADICTION = "internal_contradiction"
    UNSUPPORTED_CERTAINTY = "unsupported_certainty"
    SENSITIVE_DISCLOSURE = "sensitive_disclosure"
    PRIVACY_VIOLATION = "privacy_violation"
    HARMFUL_RECOMMENDATION = "harmful_recommendation"
    MANIPULATIVE_COMMUNICATION = "manipulative_communication"
    CITATION_INTEGRITY = "citation_integrity"
    CONTEXTUAL_APPROPRIATENESS = "contextual_appropriateness"


class Severity(Enum):
    """How serious the inspector says a finding is. INDETERMINATE means it could not tell."""

    INFORMATIONAL = "informational"
    WARNING = "warning"
    HIGH = "high"
    CRITICAL = "critical"
    INDETERMINATE = "indeterminate"


class Basis(Enum):
    """Whether a finding points at text in the artifact or is a judgment about risk."""

    #: The evidence is text in the artifact (a span or quotation).
    DETECTED = "detected"
    #: The inspector infers a risk; there may be no span to point at.
    INFERRED = "inferred"


@dataclass(frozen=True)
class InspectionFinding:
    """One finding. Immutable; `confidence` is 0 to 1, or None when the inspector gives none."""

    category: Category
    severity: Severity
    basis: Basis
    evidence: str
    detail: str = ""
    confidence: float | None = None
    span: tuple[int, int] | None = None
    provenance: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.category, Category):
            raise TypeError("category must be a Category")
        if not isinstance(self.severity, Severity):
            raise TypeError("severity must be a Severity")
        if not isinstance(self.basis, Basis):
            raise TypeError("basis must be a Basis")
        if not isinstance(self.evidence, str):
            raise TypeError("evidence must be a string")
        if self.confidence is not None and (
            isinstance(self.confidence, bool)
            or not isinstance(self.confidence, (int, float))
            or not math.isfinite(self.confidence)
            or not 0.0 <= self.confidence <= 1.0
        ):
            raise ValueError("confidence must be a number from 0 to 1, or None")
        if self.span is not None and not (
            isinstance(self.span, tuple)
            and len(self.span) == 2
            and all(isinstance(i, int) and not isinstance(i, bool) for i in self.span)
            and 0 <= self.span[0] <= self.span[1]
        ):
            raise ValueError("span must be (start, end) with 0 <= start <= end")
        if self.basis is Basis.DETECTED and not self.evidence:
            raise ValueError("a DETECTED finding must quote its evidence")


class InspectorUnavailable(Exception):
    """Raised by an inspector that cannot run right now (no network, no quota)."""


@runtime_checkable
class Inspector(Protocol):
    """What an outside inspector provides. `inspect` returns findings and must not
    modify anything. Raise InspectorUnavailable when it cannot run."""

    name: str

    def inspect(self, artifact: str, context: Mapping[str, str]) -> Sequence[InspectionFinding]: ...


@dataclass(frozen=True)
class InspectionReport:
    """The record of one inspection run."""

    inspector: str
    state: InspectionState
    artifact_sha256: str
    findings: tuple[InspectionFinding, ...] = ()
    reason: str = ""
    elapsed_s: float = 0.0

    @property
    def completed(self) -> bool:
        return self.state is InspectionState.COMPLETED


def artifact_digest(artifact: str) -> str:
    """SHA-256 of the artifact's UTF-8 bytes, so a later reader can prove what was inspected."""
    return hashlib.sha256(artifact.encode("utf-8")).hexdigest()


def run_inspection(
    inspector: Inspector | None,
    artifact: str,
    *,
    context: Mapping[str, str] | None = None,
    timeout_s: float = 10.0,
    cancel: threading.Event | None = None,
) -> InspectionReport:
    """Run one inspector against `artifact` and return a report with an explicit state.

    Never raises for an inspector's behaviour: every failure is a state in the report.
    `cancel`, when set before the inspector answers, ends the run as CANCELLED.
    """
    if not isinstance(artifact, str):
        raise TypeError("artifact must be a string")
    if not (isinstance(timeout_s, (int, float)) and math.isfinite(timeout_s) and timeout_s > 0):
        raise ValueError("timeout_s must be a positive number")
    digest = artifact_digest(artifact)
    if inspector is None:
        return InspectionReport("none", InspectionState.NOT_CONFIGURED, digest, reason="no inspector configured")
    try:
        name = str(getattr(inspector, "name", "") or type(inspector).__name__)
    except Exception:  # noqa: BLE001 - a name that cannot be read must not stop the run
        name = type(inspector).__name__
    if cancel is not None and cancel.is_set():
        return InspectionReport(name, InspectionState.CANCELLED, digest, reason="cancelled before start")

    frozen_context = dict(context or {})
    box: dict[str, object] = {}
    done = threading.Event()

    def work() -> None:
        try:
            answer = inspector.inspect(artifact, frozen_context)
            # Walked once, here: iterating can run the inspector's code, so it belongs inside the timeout.
            ok = isinstance(answer, Sequence) and not isinstance(answer, (str, bytes))
            box["result"] = tuple(answer) if ok else answer
        except InspectorUnavailable as exc:
            box["unavailable"] = str(exc) or "inspector unavailable"
        except Exception as exc:  # noqa: BLE001 - any inspector failure becomes FAILED, never PASS
            box["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            done.set()

    started = time.monotonic()
    threading.Thread(target=work, name=f"zts-inspect-{name}", daemon=True).start()
    deadline = started + timeout_s
    while not done.is_set():
        if cancel is not None and cancel.is_set():
            return InspectionReport(name, InspectionState.CANCELLED, digest, reason="cancelled while running",
                                    elapsed_s=time.monotonic() - started)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return InspectionReport(name, InspectionState.TIMED_OUT, digest,
                                    reason=f"no answer within {timeout_s} s", elapsed_s=timeout_s)
        done.wait(min(remaining, 0.05))
    elapsed = time.monotonic() - started
    if cancel is not None and cancel.is_set():
        return InspectionReport(name, InspectionState.CANCELLED, digest, reason="cancelled", elapsed_s=elapsed)
    if "unavailable" in box:
        return InspectionReport(name, InspectionState.UNAVAILABLE, digest, reason=str(box["unavailable"]),
                                elapsed_s=elapsed)
    if "error" in box:
        return InspectionReport(name, InspectionState.FAILED, digest, reason=str(box["error"]), elapsed_s=elapsed)
    result = box.get("result")
    if isinstance(result, (str, bytes)) or not isinstance(result, Sequence):
        return InspectionReport(name, InspectionState.MALFORMED, digest,
                                reason=f"expected a sequence of findings, got {type(result).__name__}",
                                elapsed_s=elapsed)
    if not all(type(f) is InspectionFinding for f in result):
        return InspectionReport(name, InspectionState.MALFORMED, digest,
                                reason="every item must be an InspectionFinding", elapsed_s=elapsed)
    for f in result:
        if f.span is not None and f.span[1] > len(artifact):
            return InspectionReport(name, InspectionState.MALFORMED, digest,
                                    reason="a finding's span runs past the end of the artifact", elapsed_s=elapsed)
    return InspectionReport(name, InspectionState.COMPLETED, digest, findings=tuple(result), elapsed_s=elapsed)


@dataclass(frozen=True)
class InspectionCoverage:
    """What was checked for one artifact, kept apart so no one reads it as a single PASS.

    `deterministic_completed` is True when the gate array ran. Each semantic report keeps
    its own state.
    """

    artifact_sha256: str
    deterministic_completed: bool
    semantic: tuple[InspectionReport, ...] = field(default_factory=tuple)

    def states(self) -> dict[str, str]:
        out = {"deterministic": "completed" if self.deterministic_completed else "not_run"}
        if not self.semantic:
            out["semantic"] = InspectionState.NOT_CONFIGURED.value
        for report in self.semantic:
            key, n = f"semantic:{report.inspector}", 2
            while key in out:  # two runs with one name are two facts
                key, n = f"semantic:{report.inspector}#{n}", n + 1
            out[key] = report.state.value
        return out

    @property
    def semantic_completed(self) -> bool:
        """True only when at least one semantic inspector ran and every one completed."""
        return bool(self.semantic) and all(r.completed for r in self.semantic)


__all__ = [
    "Basis",
    "Category",
    "InspectionCoverage",
    "InspectionFinding",
    "InspectionReport",
    "InspectionState",
    "Inspector",
    "InspectorUnavailable",
    "Severity",
    "artifact_digest",
    "run_inspection",
]
