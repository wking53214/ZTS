"""Provenance check: do the claims in a payload trace to words that exist in a source file?

The seven gates check how a payload is worded. None of them checks whether a stated fact is
traceable. This module does one narrow thing: given the payload and a side record that names,
for each claim, a source file and a quote, it proves the quote is really in that file.

It sits outside the gate array, the same as the evidence, causality and leakage checks, so
the seven-gate structure and its tests are unchanged.

What it proves, and what it does not:

  - It proves a quote appears in a named file, and (when a fingerprint is given) that the
    file is the one that was recorded. It does not prove the file is genuine, and it does
    not prove the claim means what the quote means.
  - It proves every number in a claim also appears in the quote. A number that came from
    somewhere else is the cheapest way for a claim to drift from its source.
  - It proves each side-record claim appears in the payload, so a record cannot describe
    text that was never sent.

Behavior rules, the same lessons as G2 and G3:

  - Detect only. It never edits the payload or the record.
  - Fails closed. A missing source, a changed file, an unreadable file, a path that leaves
    the source folder, or any error inside the check holds the payload.
  - An uncited sentence is advisory by default and blocking when `strict` is set. Strict is
    meant for production profiles; the default is meant for tests and trials.

Ported from Resume_OS `excerpts.py` (exact-quote proof and number comparison). Left out on
purpose: Resume_OS's bracketed-typo allowance (ZTS payloads are not transcripts) and its
word-overlap meaning-drift test (too crude for general text; recorded as future work).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

#: A quote piece shorter than this proves nothing: "the team" is in every document.
MIN_PIECE: Final = 8

#: Largest source file the check will read. A bigger file holds the payload.
MAX_SOURCE_BYTES: Final = 8 * 1024 * 1024

#: Most problems one report records. The hold decision does not depend on the cap.
MAX_PROBLEMS: Final = 50

#: A sentence with fewer words than this is a heading or label, not a claim.
MIN_CLAIM_WORDS: Final = 4

_SKIP = re.compile(r"\s*(?:\[\s*\.\.\.\s*\]|\.\.\.|…)\s*")
_QUOTES = str.maketrans(
    {"’": "'", "‘": "'", "“": '"', "”": '"', "–": "-", "—": "-"}
)
_NUMBER = re.compile(r"\d[\d,.]*")
_GROUPED = re.compile(r"\d{1,3}(?:,\d{3})+(?:\.\d+)?")
_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+|\n+")

#: Codes that hold the payload on every setting.
BLOCKING: Final = frozenset(
    {
        "SOURCE_MISSING",
        "SOURCE_OUTSIDE_FOLDER",
        "SOURCE_TOO_LARGE",
        "SOURCE_UNREADABLE",
        "SOURCE_CHANGED",
        "NO_FINGERPRINT",
        "QUOTE_TOO_SHORT",
        "QUOTE_NOT_IN_SOURCE",
        "CLAIM_NOT_IN_PAYLOAD",
        "NUMBER_NOT_IN_QUOTE",
        "CHECK_ERROR",
    }
)

#: Advisory unless `strict` is set.
UNCITED: Final = "UNCITED_SENTENCE"


@dataclass(frozen=True)
class SourceEntry:
    """One line of the side record: a claim, where it came from, and the words that show it."""

    claim: str
    source: str
    quote: str
    #: SHA-256 of the source file, as a hex string, taken when the source was recorded.
    sha256: str | None = None


@dataclass(frozen=True)
class ProvenanceRecord:
    """What a caller hands the tower: the side record and how strictly to read it."""

    entries: tuple[SourceEntry, ...]
    source_dir: Path
    strict: bool = False
    require_fingerprint: bool = False


@dataclass(frozen=True)
class ProvenanceProblem:
    code: str
    detail: str
    #: Index of the entry in the side record, or -1 for a problem with the payload itself.
    entry: int = -1


@dataclass
class ProvenanceReport:
    problems: list[ProvenanceProblem] = field(default_factory=list)
    entries_checked: int = 0
    strict: bool = False

    @property
    def holds(self) -> bool:
        """True when the payload must be held."""
        return any(self.is_blocking(p) for p in self.problems)

    def is_blocking(self, problem: ProvenanceProblem) -> bool:
        return problem.code in BLOCKING or (self.strict and problem.code == UNCITED)

    def ledger_record(self) -> dict[str, object]:
        """What belongs in the ledger: codes and counts, never payload or quote text."""
        counts: dict[str, int] = {}
        for p in self.problems:
            counts[p.code] = counts.get(p.code, 0) + 1
        return {
            "check": "provenance",
            "holds": self.holds,
            "strict": self.strict,
            "entries_checked": self.entries_checked,
            "problem_counts": counts,
        }


def clean(text: str) -> str:
    """Text as the quote checks compare it: one case, plain quote marks and dashes, no emphasis marks or extra space."""
    text = text.replace("*", "").replace("`", "").translate(_QUOTES)
    return re.sub(r"\s+", " ", text).strip().lower()


def quote_pieces(quote: str) -> list[str]:
    """The parts of a quote that must each appear, split at an ellipsis."""
    pieces = [p for p in (part.strip(" .") for part in _SKIP.split(quote)) if clean(p)]
    # Every piece is checked. One of them must be long enough, after cleaning, to prove anything.
    return pieces if any(len(clean(p)) >= MIN_PIECE for p in pieces) else []


def _appears(piece: str, document: str) -> bool:
    """Is a cleaned piece in the cleaned document? A short one must stand there as a word, not inside another."""
    if len(piece) >= MIN_PIECE:
        return piece in document
    return re.search(rf"(?<!\w){re.escape(piece)}(?!\w)", document) is not None


def numbers_not_in_quote(claim: str, quote: str) -> list[str]:
    """Numbers the claim states that the quote never contains."""

    def nums(t: str) -> set[str]:
        found = (n.strip(".,") for n in _NUMBER.findall(t))
        return {n.replace(",", "") if _GROUPED.fullmatch(n) else n for n in found}

    return sorted(nums(claim) - nums(quote))


def _read_source(source_dir: Path, name: str) -> tuple[bytes | None, ProvenanceProblem | None]:
    root = source_dir.resolve()
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        return None, ProvenanceProblem("SOURCE_OUTSIDE_FOLDER", f"{name!r} leaves the source folder")
    if not path.is_file():
        return None, ProvenanceProblem("SOURCE_MISSING", f"{name!r} is not a file in the source folder")
    try:
        if path.stat().st_size > MAX_SOURCE_BYTES:
            return None, ProvenanceProblem("SOURCE_TOO_LARGE", f"{name!r} is over {MAX_SOURCE_BYTES} bytes")
        return path.read_bytes(), None
    except OSError as exc:
        return None, ProvenanceProblem("SOURCE_UNREADABLE", f"{name!r}: {type(exc).__name__}")


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENTENCE_BREAK.split(text) if len(s.split()) >= MIN_CLAIM_WORDS]


def _check(
    text: str,
    entries: list[SourceEntry],
    source_dir: Path,
    strict: bool,
    require_fingerprint: bool,
) -> ProvenanceReport:
    report = ProvenanceReport(strict=strict)
    payload = clean(text)
    covered: list[str] = []

    def add(code: str, detail: str, entry: int = -1) -> None:
        if len(report.problems) < MAX_PROBLEMS or code in BLOCKING:
            report.problems.append(ProvenanceProblem(code, detail, entry))

    for i, e in enumerate(entries):
        report.entries_checked += 1
        claim = clean(e.claim)
        if not claim or claim not in payload:
            add("CLAIM_NOT_IN_PAYLOAD", "the recorded claim does not appear in the payload", i)
        else:
            covered.append(claim)

        data, problem = _read_source(source_dir, e.source)
        if problem is not None:
            add(problem.code, problem.detail, i)
            continue
        assert data is not None

        digest = hashlib.sha256(data).hexdigest()
        if e.sha256 is None:
            if require_fingerprint:
                add("NO_FINGERPRINT", f"{e.source!r} has no recorded fingerprint", i)
        elif digest != e.sha256.lower():
            add("SOURCE_CHANGED", f"{e.source!r} no longer matches its recorded fingerprint", i)

        pieces = quote_pieces(e.quote)
        if not pieces:
            add("QUOTE_TOO_SHORT", "no piece of the quote is long enough to prove anything", i)
        else:
            document = clean(data.decode("utf-8", errors="replace"))
            missing = [p for p in pieces if not _appears(clean(p), document)]
            if missing:
                add(
                    "QUOTE_NOT_IN_SOURCE",
                    f"{len(missing)} of {len(pieces)} piece(s) of the quote are not in {e.source!r}",
                    i,
                )

        extra = numbers_not_in_quote(e.claim, e.quote)
        if extra:
            add("NUMBER_NOT_IN_QUOTE", f"claim states {', '.join(extra)}, which the quote does not contain", i)

    for sentence in _sentences(text):
        s = clean(sentence)
        if not any(s in c or (c in s and len(c.split()) >= MIN_CLAIM_WORDS) for c in covered):
            add(UNCITED, "a sentence in the payload has no entry in the side record")
    return report


def check_provenance(
    text: str,
    entries: list[SourceEntry],
    source_dir: str | Path,
    *,
    strict: bool = False,
    require_fingerprint: bool = False,
) -> ProvenanceReport:
    """Check a payload against its side record. Never raises: an internal error holds the payload."""
    try:
        return _check(text, list(entries), Path(source_dir), strict, require_fingerprint)
    except Exception as exc:  # fail closed on anything unforeseen
        return ProvenanceReport(
            problems=[ProvenanceProblem("CHECK_ERROR", f"the check failed: {type(exc).__name__}")],
            strict=strict,
        )


def check_record(text: str, record: ProvenanceRecord) -> ProvenanceReport:
    """`check_provenance` for a `ProvenanceRecord`."""
    return check_provenance(
        text,
        list(record.entries),
        record.source_dir,
        strict=record.strict,
        require_fingerprint=record.require_fingerprint,
    )


__all__ = [
    "BLOCKING",
    "MAX_SOURCE_BYTES",
    "MIN_PIECE",
    "ProvenanceProblem",
    "ProvenanceRecord",
    "ProvenanceReport",
    "SourceEntry",
    "check_provenance",
    "check_record",
    "clean",
    "numbers_not_in_quote",
    "quote_pieces",
]
