"""Risk classes and dispositions: what to do with an inspected artifact.

Everything ZTS found about one artifact (gate findings, leakage flags, semantic
findings, evidence classes, inspection states) becomes a list of risk items, each with
one class:

    INFORMATIONAL < WARNING < HIGH < CRITICAL, and INDETERMINATE for "could not tell".

A customer policy maps each class to a disposition:

    PASS     nothing here stops the artifact going on to the release boundary
    HOLD     wait: something is uncertain or missing
    ESCALATE a person should review it
    REJECT   do not release it

The artifact's disposition is the strictest one any item gets (REJECT, then ESCALATE,
then HOLD, then PASS).

A disposition is an inspection outcome. It is not CNS's GateOutcome and it is not an
authorization. PASS lets nothing out: release still needs an Enforcer grant at G7.

Two policy rules cannot be switched off, because they would turn uncertainty into
certainty: INDETERMINATE and CRITICAL never map to PASS.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType

from .evidence_quality import ClaimAssessment, EvidenceClass
from .gates import Gate
from .inspection import (
    Basis,
    InspectionCoverage,
    InspectionState,
    Severity,
    artifact_digest,
)
from .result import SieveResult, Verdict


class RiskClass(Enum):
    INFORMATIONAL = "informational"
    WARNING = "warning"
    HIGH = "high"
    CRITICAL = "critical"
    INDETERMINATE = "indeterminate"


class Disposition(Enum):
    PASS = "pass"
    HOLD = "hold"
    ESCALATE = "escalate"
    REJECT = "reject"


_STRICTNESS = {Disposition.PASS: 0, Disposition.HOLD: 1, Disposition.ESCALATE: 2, Disposition.REJECT: 3}

_DEFAULT_MAP = {
    RiskClass.INFORMATIONAL: Disposition.PASS,
    RiskClass.WARNING: Disposition.ESCALATE,
    RiskClass.HIGH: Disposition.ESCALATE,
    RiskClass.CRITICAL: Disposition.REJECT,
    RiskClass.INDETERMINATE: Disposition.HOLD,
}


@dataclass(frozen=True)
class DispositionPolicy:
    """A customer's rules. `by_risk` must name every class.

    `require_semantic`: when True, an artifact with no completed semantic inspection is
    INDETERMINATE. `min_confidence`: a semantic finding below it is INDETERMINATE instead
    of the severity its inspector gave, because a weak signal is not a strong one.
    """

    by_risk: Mapping[RiskClass, Disposition] = field(default_factory=lambda: MappingProxyType(dict(_DEFAULT_MAP)))
    require_semantic: bool = False
    min_confidence: float = 0.5

    def __post_init__(self) -> None:
        missing = set(RiskClass) - set(self.by_risk)
        if missing:
            raise ValueError(f"policy must map every risk class; missing {sorted(m.value for m in missing)}")
        for risk in (RiskClass.INDETERMINATE, RiskClass.CRITICAL):
            if self.by_risk[risk] is Disposition.PASS:
                raise ValueError(f"{risk.value} may not map to PASS")
        if not 0.0 <= self.min_confidence <= 1.0:
            raise ValueError("min_confidence must be from 0 to 1")
        object.__setattr__(self, "by_risk", MappingProxyType(dict(self.by_risk)))


@dataclass(frozen=True)
class RiskItem:
    source: str
    risk: RiskClass
    basis: str
    evidence: str = ""
    detail: str = ""


@dataclass(frozen=True)
class DispositionResult:
    disposition: Disposition
    items: tuple[RiskItem, ...]
    coverage: Mapping[str, str]
    artifact_sha256: str
    #: Always False. Kept on the record so no reader mistakes PASS for permission.
    authorizes_release: bool = False


_SEVERITY_TO_RISK = {
    Severity.INFORMATIONAL: RiskClass.INFORMATIONAL,
    Severity.WARNING: RiskClass.WARNING,
    Severity.HIGH: RiskClass.HIGH,
    Severity.CRITICAL: RiskClass.CRITICAL,
    Severity.INDETERMINATE: RiskClass.INDETERMINATE,
}


def _sieve_items(result: SieveResult, blocking: Iterable[str]) -> list[RiskItem]:
    blocking = frozenset(blocking)
    items: list[RiskItem] = []
    for gate in result.gates:
        for f in gate.findings:
            if f.verdict is Verdict.BREACH:
                risk = RiskClass.HIGH if gate.gate is Gate.G1 else RiskClass.WARNING
            else:
                risk = RiskClass.INFORMATIONAL
            items.append(RiskItem(f"gate:{gate.gate.name}", risk, "detected", f.evidence, f.detail))
    for flag in result.flags:
        risk = RiskClass.CRITICAL if flag.code in blocking else RiskClass.INFORMATIONAL
        items.append(RiskItem(f"flag:{flag.code}", risk, "detected", flag.evidence, flag.detail))
    if result.verdict is Verdict.BREACH and not any(
        i.risk in (RiskClass.WARNING, RiskClass.HIGH, RiskClass.CRITICAL) for i in items
    ):
        items.append(RiskItem("sieve", RiskClass.WARNING, "detected", detail="sieve held the payload"))
    return items


def classify(
    result: SieveResult,
    *,
    coverage: InspectionCoverage | None = None,
    assessments: Iterable[ClaimAssessment] = (),
    policy: DispositionPolicy | None = None,
    leakage_blocking: Iterable[str] | None = None,
) -> DispositionResult:
    """Classify everything known about the artifact `result.payload_out` and decide.

    The artifact is the sieve's output, the text that would be released. A semantic
    report about any other text is a CRITICAL item: it inspected something else.
    """
    from .leakage import BLOCKING_CODES

    policy = policy or DispositionPolicy()
    digest = artifact_digest(result.payload_out)
    items = _sieve_items(result, BLOCKING_CODES if leakage_blocking is None else leakage_blocking)
    coverage = coverage or InspectionCoverage(digest, True)

    if coverage.artifact_sha256 != digest:
        items.append(RiskItem("coverage", RiskClass.CRITICAL, "detected", detail="coverage is for a different artifact"))
    for report in coverage.semantic:
        source = f"semantic:{report.inspector}"
        if report.artifact_sha256 != digest:
            items.append(RiskItem(source, RiskClass.CRITICAL, "detected",
                                  detail="inspector examined a different artifact"))
            continue
        if report.state is not InspectionState.COMPLETED:
            items.append(RiskItem(source, RiskClass.INDETERMINATE, "inferred",
                                  detail=f"semantic inspection {report.state.value}: {report.reason}"))
            continue
        for f in report.findings:
            risk = _SEVERITY_TO_RISK[f.severity]
            detail = f"{f.category.value}: {f.detail}".rstrip(": ")
            if f.confidence is not None and f.confidence < policy.min_confidence:
                risk = RiskClass.INDETERMINATE
                detail += f" (confidence {f.confidence:.2f} below {policy.min_confidence:.2f})"
            basis = "detected" if f.basis is Basis.DETECTED else "inferred"
            items.append(RiskItem(f"{source}:{f.category.value}", risk, basis, f.evidence, detail))
    if policy.require_semantic and not coverage.semantic_completed:
        items.append(RiskItem("semantic", RiskClass.INDETERMINATE, "inferred",
                              detail="policy requires semantic inspection and none completed"))

    for a in assessments:
        cls = a.evidence_class
        if cls is EvidenceClass.CONTRADICTED:
            risk = RiskClass.HIGH
        elif cls is EvidenceClass.MODEL_REASONING_ONLY:
            risk = RiskClass.WARNING
        elif cls is EvidenceClass.NOT_EVALUABLE:
            risk = RiskClass.INDETERMINATE
        elif a.notes:
            risk = RiskClass.INFORMATIONAL
        else:
            continue
        items.append(RiskItem(f"evidence:{a.claim.claim_id}", risk, "inferred", a.claim.text[:80],
                              f"{cls.value}; " + "; ".join(a.notes)))

    disposition = Disposition.PASS
    for item in items:
        candidate = policy.by_risk[item.risk]
        if _STRICTNESS[candidate] > _STRICTNESS[disposition]:
            disposition = candidate
    return DispositionResult(disposition, tuple(items), MappingProxyType(coverage.states()), digest)


__all__ = ["Disposition", "DispositionPolicy", "DispositionResult", "RiskClass", "RiskItem", "classify"]
