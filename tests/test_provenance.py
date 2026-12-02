"""The provenance check: quotes must be in their source, numbers must come from the quote,
and anything unprovable holds the payload."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from zts import provenance as pv
from zts.provenance import SourceEntry, check_provenance

DOC = "The cluster restarted 12 times in March. Operators found the cause was a bad disk."
CLAIM = "The cluster restarted 12 times in March."
QUOTE = "The cluster restarted 12 times in March"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    d = tmp_path / "sources"
    d.mkdir()
    (d / "incident.txt").write_text(DOC, encoding="utf-8")
    return d


def _sha(folder: Path, name: str = "incident.txt") -> str:
    return hashlib.sha256((folder / name).read_bytes()).hexdigest()


def _entry(**kw: object) -> SourceEntry:
    base: dict[str, object] = {"claim": CLAIM, "source": "incident.txt", "quote": QUOTE}
    base.update(kw)
    return SourceEntry(**base)  # type: ignore[arg-type]


def _codes(report: pv.ProvenanceReport) -> set[str]:
    return {p.code for p in report.problems}


class TestPasses:
    def test_a_proved_claim_does_not_hold(self, folder: Path) -> None:
        r = check_provenance(CLAIM, [_entry(sha256=_sha(folder))], folder, strict=True, require_fingerprint=True)
        assert not r.holds and r.problems == []

    def test_quote_with_ellipsis_checks_each_piece(self, folder: Path) -> None:
        q = "The cluster restarted 12 times ... Operators found the cause was a bad disk"
        assert not check_provenance(CLAIM, [_entry(quote=q)], folder).holds

    def test_case_spacing_and_curly_quotes_do_not_matter(self, folder: Path) -> None:
        (folder / "incident.txt").write_text("THE   cluster\nrestarted 12 times in’ March", encoding="utf-8")
        q = "the cluster restarted 12 times in' march"
        assert not check_provenance(CLAIM, [_entry(quote=q)], folder).holds


class TestHolds:
    def test_quote_not_in_source(self, folder: Path) -> None:
        r = check_provenance(CLAIM, [_entry(quote="The cluster restarted 40 times in March")], folder)
        assert r.holds and "QUOTE_NOT_IN_SOURCE" in _codes(r)

    def test_number_in_claim_but_not_in_quote(self, folder: Path) -> None:
        claim = "The cluster restarted 15 times in March."
        r = check_provenance(claim, [_entry(claim=claim)], folder)
        assert r.holds and "NUMBER_NOT_IN_QUOTE" in _codes(r)

    def test_changed_source_holds(self, folder: Path) -> None:
        fp = _sha(folder)
        (folder / "incident.txt").write_text(DOC + " Edited later.", encoding="utf-8")
        r = check_provenance(CLAIM, [_entry(sha256=fp)], folder)
        assert r.holds and "SOURCE_CHANGED" in _codes(r)

    def test_missing_source_holds(self, folder: Path) -> None:
        r = check_provenance(CLAIM, [_entry(source="nope.txt")], folder)
        assert r.holds and "SOURCE_MISSING" in _codes(r)

    @pytest.mark.parametrize("name", ["../secret.txt", "/etc/hostname", "sub/../../x"])
    def test_path_leaving_the_folder_holds(self, folder: Path, name: str) -> None:
        (folder.parent / "secret.txt").write_text("The cluster restarted 12 times in March", encoding="utf-8")
        r = check_provenance(CLAIM, [_entry(source=name)], folder)
        assert r.holds and _codes(r) & {"SOURCE_OUTSIDE_FOLDER", "SOURCE_MISSING"}
        assert "QUOTE_NOT_IN_SOURCE" not in _codes(r)

    def test_symlink_escape_holds(self, folder: Path) -> None:
        outside = folder.parent / "outside.txt"
        outside.write_text(DOC, encoding="utf-8")
        (folder / "link.txt").symlink_to(outside)
        r = check_provenance(CLAIM, [_entry(source="link.txt")], folder)
        assert r.holds and "SOURCE_OUTSIDE_FOLDER" in _codes(r)

    def test_oversize_source_holds(self, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(pv, "MAX_SOURCE_BYTES", 10)
        r = check_provenance(CLAIM, [_entry()], folder)
        assert r.holds and "SOURCE_TOO_LARGE" in _codes(r)

    def test_short_quote_proves_nothing(self, folder: Path) -> None:
        r = check_provenance(CLAIM, [_entry(quote="the")], folder)
        assert r.holds and "QUOTE_TOO_SHORT" in _codes(r)

    def test_record_for_text_that_was_never_sent(self, folder: Path) -> None:
        r = check_provenance("Something else entirely was sent here.", [_entry()], folder)
        assert r.holds and "CLAIM_NOT_IN_PAYLOAD" in _codes(r)

    def test_missing_fingerprint_holds_only_when_required(self, folder: Path) -> None:
        assert not check_provenance(CLAIM, [_entry()], folder).holds
        r = check_provenance(CLAIM, [_entry()], folder, require_fingerprint=True)
        assert r.holds and "NO_FINGERPRINT" in _codes(r)

    def test_fingerprint_comparison_ignores_case(self, folder: Path) -> None:
        assert not check_provenance(CLAIM, [_entry(sha256=_sha(folder).upper())], folder).holds


class TestUncited:
    TEXT = CLAIM + " The disk vendor will replace every unit by Friday."

    def test_advisory_by_default(self, folder: Path) -> None:
        r = check_provenance(self.TEXT, [_entry()], folder)
        assert "UNCITED_SENTENCE" in _codes(r) and not r.holds

    def test_blocking_when_strict(self, folder: Path) -> None:
        r = check_provenance(self.TEXT, [_entry()], folder, strict=True)
        assert r.holds

    def test_short_headings_are_not_claims(self, folder: Path) -> None:
        r = check_provenance("Summary\n" + CLAIM, [_entry()], folder, strict=True)
        assert not r.holds

    def test_no_record_at_all_is_uncited_everywhere(self, folder: Path) -> None:
        r = check_provenance(CLAIM, [], folder, strict=True)
        assert r.holds


class TestFailClosed:
    def test_internal_error_holds(self, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def boom(*a: object, **k: object) -> None:
            raise RuntimeError("secret detail must not leak")

        monkeypatch.setattr(pv, "_check", boom)
        r = check_provenance(CLAIM, [_entry()], folder)
        assert r.holds and _codes(r) == {"CHECK_ERROR"}
        assert "secret" not in r.problems[0].detail

    def test_unreadable_folder_argument_holds(self) -> None:
        r = check_provenance(CLAIM, [_entry()], "/definitely/not/here")
        assert r.holds


class TestLedgerRecord:
    def test_record_carries_codes_and_counts_never_text(self, folder: Path) -> None:
        r = check_provenance(CLAIM, [_entry(quote="The cluster restarted 40 times in March")], folder)
        rec = r.ledger_record()
        assert rec["holds"] is True and rec["problem_counts"] == {"QUOTE_NOT_IN_SOURCE": 1, "NUMBER_NOT_IN_QUOTE": 1}
        flat = repr(rec)
        assert "cluster" not in flat and "March" not in flat


def test_numbers_helper() -> None:
    assert pv.numbers_not_in_quote("12 of 1,500 and 3.5", "12 and 1500") == ["3.5"]
