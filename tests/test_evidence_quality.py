"""Evidence classes (stage 5 of the 9.5 mission). ZTS reports what backs a claim; it
never decides a claim is true from its wording."""

from __future__ import annotations

import pytest

from zts.evidence_quality import (
    Claim,
    EvidenceClass,
    Link,
    Relation,
    Source,
    SourceKind,
    assess,
    extract_claims,
)

C = Claim("c1", "The backup completed at 02:00.")
LOG = Source("log", SourceKind.SUPPLIED, "backup job completed at 02:00 with 0 errors")
AUDIT = Source("audit", SourceKind.VERIFIED, "Backup verified complete.", verified_by="auditor-svc/2")
MODEL = Source("model", SourceKind.MODEL)


def one(*links: Link, sources=(LOG, AUDIT, MODEL)):
    return assess([C], sources, links)[0]


def test_verified_support() -> None:
    assert one(Link("c1", "audit", Relation.SUPPORTS)).evidence_class is EvidenceClass.VERIFIED


def test_supplied_support() -> None:
    a = one(Link("c1", "log", Relation.SUPPORTS, quote="completed at 02:00"))
    assert a.evidence_class is EvidenceClass.SUPPLIED and a.supporting == ("log",)


def test_model_reasoning_alone_is_not_evidence() -> None:
    assert one(Link("c1", "model", Relation.SUPPORTS)).evidence_class is EvidenceClass.MODEL_REASONING_ONLY


def test_contradiction_wins_and_the_conflict_is_noted() -> None:
    a = one(Link("c1", "audit", Relation.SUPPORTS), Link("c1", "log", Relation.CONTRADICTS))
    assert a.evidence_class is EvidenceClass.CONTRADICTED
    assert any("conflicting" in n for n in a.notes)


def test_no_evidence_is_not_evaluable_never_a_guess() -> None:
    a = one()
    assert a.evidence_class is EvidenceClass.NOT_EVALUABLE
    assert "no usable evidence supplied" in a.notes


def test_a_fabricated_quote_is_dropped() -> None:
    a = one(Link("c1", "log", Relation.SUPPORTS, quote="completed with full integrity checks"))
    assert a.evidence_class is EvidenceClass.NOT_EVALUABLE
    assert any("not in that source" in n for n in a.notes)


def test_a_quote_matches_regardless_of_case_and_spacing() -> None:
    a = one(Link("c1", "log", Relation.SUPPORTS, quote="BACKUP   job completed"))
    assert a.evidence_class is EvidenceClass.SUPPLIED


def test_a_quote_without_source_text_is_noted_not_trusted_blindly() -> None:
    bare = Source("ticket", SourceKind.SUPPLIED)
    a = one(Link("c1", "ticket", Relation.SUPPORTS, quote="done"), sources=(bare,))
    assert a.evidence_class is EvidenceClass.SUPPLIED
    assert any("cannot be checked" in n for n in a.notes)


def test_model_dispute_is_noted_but_not_counted() -> None:
    a = one(Link("c1", "log", Relation.SUPPORTS), Link("c1", "model", Relation.CONTRADICTS))
    assert a.evidence_class is EvidenceClass.SUPPLIED
    assert any("model reasoning disputes" in n for n in a.notes)


def test_unknown_source_is_ignored_and_noted() -> None:
    a = one(Link("c1", "ghost", Relation.SUPPORTS))
    assert a.evidence_class is EvidenceClass.NOT_EVALUABLE
    assert any("unknown source" in n for n in a.notes)


def test_a_verified_source_must_name_its_verifier() -> None:
    with pytest.raises(ValueError):
        Source("x", SourceKind.VERIFIED, "text")


def test_kinds_and_relations_are_typed() -> None:
    with pytest.raises(TypeError):
        Source("x", "supplied")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Link("c1", "log", "supports")  # type: ignore[arg-type]


def test_extract_claims_skips_questions_and_fragments() -> None:
    claims = extract_claims("The cache is warm. Is it fast? Yes. Latency fell to 40 ms.")
    assert [c.text for c in claims] == ["The cache is warm.", "Latency fell to 40 ms."]
    assert [c.claim_id for c in claims] == ["c1", "c2"]
