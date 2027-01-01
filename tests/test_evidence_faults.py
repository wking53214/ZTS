"""Faults found by the 13.3.0 assessment in the evidence, inspection and review records.

Each test here failed before its fix. See docs/ASSURANCE_SEMANTIC_INSPECTION.md.
"""

from __future__ import annotations

import time
from collections.abc import Sequence

import pytest

from zts import ZeroTrustSieve
from zts import ops as ops_module
from zts.disposition import Disposition, classify
from zts.escalation import EscalationQueue, ReviewState
from zts.evidence_quality import (
    Claim,
    EvidenceClass,
    Link,
    Relation,
    Source,
    SourceKind,
    assess,
)
from zts.inspection import (
    InspectionCoverage,
    InspectionState,
    artifact_digest,
    run_inspection,
)
from zts.provenance import SourceEntry, check_provenance

TEXT = "Disk utilization reached 94% on node 3."


def problems(text, source, quote, folder, claim=None, **options):
    (folder / "s.txt").write_text(source, encoding="utf-8")
    report = check_provenance(text, [SourceEntry(claim or text, "s.txt", quote)], folder, **options)
    return [p.code for p in report.problems]


def test_a_short_piece_of_a_quote_is_checked_too(tmp_path):
    """The short piece was skipped, yet its number counted as quoted: a made-up figure passed."""
    claim = "The merger was approved in 2031."
    quote = "The merger was approved ... in 2031"
    assert problems(claim, "The merger was approved in 2019.", quote, tmp_path) == ["QUOTE_NOT_IN_SOURCE"]
    assert problems(claim, "The merger was approved by all in 2031.", quote, tmp_path) == []
    assert problems("Use reached 94 points.", "Use reached 1940 points.", "Use reached ... 94", tmp_path) == [
        "QUOTE_NOT_IN_SOURCE"]


@pytest.mark.parametrize("quote", ["********", "``````````", "a**********", " ... ", ". . . . . . ."])
def test_a_quote_of_marks_only_proves_nothing(tmp_path, quote):
    claim = "The chief executive resigned over fraud."
    assert problems(claim, "Bananas are yellow.", quote, tmp_path) == ["QUOTE_TOO_SHORT"]


def test_a_tiny_claim_does_not_cover_every_sentence(tmp_path):
    text = "The chief executive resigned over fraud. The auditors refused to sign the accounts."
    got = problems(text, "Bananas are yellow.", "Bananas are yellow", tmp_path, claim="the", strict=True)
    assert got == ["UNCITED_SENTENCE"] * 2


def test_a_decimal_comma_is_not_a_thousands_mark(tmp_path):
    source = "Losses reached 15 percent in May."
    assert problems("Losses reached 1,5 percent in May.", source, source, tmp_path) == ["NUMBER_NOT_IN_QUOTE"]
    assert problems("It cost 1200 in May.", "It cost 1,200 in May.", "It cost 1,200 in May", tmp_path) == []


CLAIM = Claim("c1", "The drug is safe.")


def assessed(source_text, *links):
    return assess([CLAIM], [Source("a", SourceKind.VERIFIED, source_text, "lab")], links)[0]


def test_a_curly_apostrophe_does_not_drop_a_true_contradiction():
    got = assessed("The drug isn\u2019t safe for children.",
                   Link("c1", "a", Relation.SUPPORTS), Link("c1", "a", Relation.CONTRADICTS, "the drug isn't safe"))
    assert got.evidence_class is EvidenceClass.CONTRADICTED


@pytest.mark.parametrize("quote", [" ", "a", "****"])
def test_a_quote_too_short_to_prove_support_is_dropped(quote):
    got = assessed("Bananas are yellow.", Link("c1", "a", Relation.SUPPORTS, quote))
    assert got.evidence_class is EvidenceClass.NOT_EVALUABLE and "too short" in got.notes[0]


def test_a_made_up_citation_is_visible_in_the_disposition():
    got = assessed("Bananas are yellow.", Link("c1", "a", Relation.SUPPORTS, "totally invented words"),
                   Link("c1", "a", Relation.SUPPORTS))
    result = classify(ZeroTrustSieve("ops").run(TEXT), assessments=[got])
    assert result.disposition is Disposition.PASS
    assert [item.risk.name for item in result.items] == ["INFORMATIONAL"]


class Inspector:
    name = "probe"

    def __init__(self, answer):
        self.answer = answer

    def inspect(self, artifact, context):
        return self.answer


class Lazy(Sequence):
    """An answer whose reading runs the inspector's own code."""

    def __init__(self, read):
        self.read = read

    def __len__(self):
        return 1

    def __getitem__(self, i):
        raise IndexError

    def __iter__(self):
        return self.read()


def test_reading_the_answer_is_inside_the_timeout():
    def slow():
        time.sleep(2)
        yield "late"

    start = time.monotonic()
    report = run_inspection(Inspector(Lazy(slow)), TEXT, timeout_s=0.2)
    assert report.state is InspectionState.TIMED_OUT and time.monotonic() - start < 1.5


def test_an_answer_that_fails_while_read_is_a_failed_run():
    def bad():
        raise RuntimeError("inspector code")
        yield

    assert run_inspection(Inspector(Lazy(bad)), TEXT).state is InspectionState.FAILED


def test_the_answer_is_read_once_so_what_is_checked_is_what_is_recorded():
    reads = []

    def shifty():
        reads.append(1)
        return iter([] if len(reads) == 1 else ["not a finding"])

    report = run_inspection(Inspector(Lazy(shifty)), TEXT)
    assert report.state is InspectionState.COMPLETED and report.findings == () and len(reads) == 1


def test_a_name_that_cannot_be_read_does_not_stop_the_run():
    class Nameless(Inspector):
        @property
        def name(self):
            raise OSError("registry down")

    assert run_inspection(Nameless([]), TEXT).inspector == "Nameless"


def test_two_runs_with_one_name_are_both_in_the_coverage_record():
    runs = (run_inspection(Inspector("text"), TEXT), run_inspection(Inspector([]), TEXT))
    states = InspectionCoverage(artifact_digest(TEXT), True, runs).states()
    assert states == {"deterministic": "completed", "semantic:probe": "malformed", "semantic:probe#2": "completed"}


def test_the_record_a_review_opens_with_is_a_copy():
    """Whoever opened a review could mark it cleared, with no reviewer."""
    queue = EscalationQueue()
    record = queue.open("r", "a" * 64, (), 60)
    record.state = ReviewState.CLEARED
    record.history.clear()
    assert queue.state("r") is ReviewState.PENDING and not queue.cleared("r", "a" * 64) and queue.history("r")


def test_readiness_fails_when_the_signature_library_is_missing(monkeypatch):
    verifier = object.__new__(pytest.importorskip("zts.trust").Ed25519GrantVerifier)
    monkeypatch.setattr(ops_module, "find_spec", lambda name: None)
    check = ops_module._probe_verifier(verifier, "ed25519")
    assert check.status == ops_module.FAIL and "cryptography" in check.detail
