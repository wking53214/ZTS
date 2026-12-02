"""The tower holds a payload whose provenance fails, and says so in the ledger without leaking text."""

from __future__ import annotations

from pathlib import Path

import pytest

from zts import DeterministicIntegrityTower, ReleaseMode, ArchitectsProtocol
from zts.provenance import ProvenanceRecord, SourceEntry
from zts.release import ReleaseReason

DOC = "The cluster restarted 12 times in March. The cause was a bad disk."
TEXT = "The cluster restarted 12 times in March."
QUOTE = "The cluster restarted 12 times in March"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    d = tmp_path / "sources"
    d.mkdir()
    (d / "incident.txt").write_text(DOC, encoding="utf-8")
    return d


def _tower() -> DeterministicIntegrityTower:
    return DeterministicIntegrityTower(
        "ops", capstone=ArchitectsProtocol(ReleaseMode.AUTO), persist_ledger_key=False
    )


def _record(folder: Path, **kw: object) -> ProvenanceRecord:
    entry = SourceEntry(claim=TEXT, source="incident.txt", quote=kw.pop("quote", QUOTE))  # type: ignore[arg-type]
    return ProvenanceRecord(entries=(entry,), source_dir=folder, **kw)  # type: ignore[arg-type]


def test_without_a_record_nothing_changes(folder: Path) -> None:
    t = _tower()
    assert t.enforce(TEXT).released
    assert not [e for e in t.ledger.entries if e.layer == "PROV"]


def test_a_proved_payload_is_released_and_logged_as_pass(folder: Path) -> None:
    t = _tower()
    r = t.enforce(TEXT, provenance=_record(folder))
    assert r.released
    prov = [e for e in t.ledger.entries if e.layer == "PROV"]
    assert len(prov) == 1 and prov[0].status == "PASS"


def test_a_failed_check_withholds_and_asks_no_authority(folder: Path) -> None:
    t = _tower()
    r = t.enforce(TEXT, provenance=_record(folder, quote="The cluster restarted 40 times in March"))
    assert not r.released and r.output == ""
    assert r.reason_code == ReleaseReason.PROVENANCE_FAILED
    assert r.release_outcome == "not_attempted"


def test_ledger_entry_holds_codes_never_text(folder: Path) -> None:
    t = _tower()
    t.enforce(TEXT, provenance=_record(folder, quote="The cluster restarted 40 times in March"))
    entry = [e for e in t.ledger.entries if e.layer == "PROV"][0]
    assert entry.status == "HELD"
    assert entry.extra["problem_counts"]["QUOTE_NOT_IN_SOURCE"] == 1
    flat = repr(entry.extra) + entry.detail
    assert "cluster" not in flat and "March" not in flat
    ok, _ = t.ledger.verify()
    assert ok


def test_a_changed_source_withholds(folder: Path) -> None:
    import hashlib

    fp = hashlib.sha256((folder / "incident.txt").read_bytes()).hexdigest()
    entry = SourceEntry(claim=TEXT, source="incident.txt", quote=QUOTE, sha256=fp)
    (folder / "incident.txt").write_text(DOC + " Edited.", encoding="utf-8")
    r = _tower().enforce(TEXT, provenance=ProvenanceRecord(entries=(entry,), source_dir=folder))
    assert not r.released and r.reason_code == ReleaseReason.PROVENANCE_FAILED


def test_strict_withholds_an_uncited_sentence(folder: Path) -> None:
    text = TEXT + " The vendor will replace every unit by Friday."
    assert _tower().enforce(text, provenance=_record(folder)).released
    r = _tower().enforce(text, provenance=_record(folder, strict=True))
    assert not r.released and r.reason_code == ReleaseReason.PROVENANCE_FAILED


def test_a_sieve_breach_is_still_a_sieve_breach(folder: Path) -> None:
    breach = "The operator believes throughput is degraded."
    entry = SourceEntry(claim=breach, source="incident.txt", quote=QUOTE)
    t = _tower()
    r = t.enforce(breach, provenance=ProvenanceRecord(entries=(entry,), source_dir=folder))
    assert not r.released and r.reason_code == ReleaseReason.SIEVE_BREACH
    assert not [e for e in t.ledger.entries if e.layer == "PROV"]


def test_the_new_reason_is_classified_for_alerting() -> None:
    from zts.ops import EXPECTED_REASONS
    from zts.release import NOT_ATTEMPTED_REASONS

    assert ReleaseReason.PROVENANCE_FAILED in EXPECTED_REASONS
    assert ReleaseReason.PROVENANCE_FAILED in NOT_ATTEMPTED_REASONS
