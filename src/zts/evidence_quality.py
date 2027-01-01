"""Evidence quality: what backs each claim, stated plainly.

ZTS cannot tell whether a claim is true by reading it. What it can do is keep track of
what the integrating system says backs each claim, check what can be checked
mechanically, and refuse to report confidence nobody supplied.

Each claim gets one class:

  * VERIFIED: supported by a source an independent verifier confirmed. ZTS does not
    verify sources itself; the source must name who verified it.
  * SUPPLIED: supported by a source the caller supplied, not independently verified.
  * MODEL_REASONING_ONLY: the only support is the model's own reasoning.
  * CONTRADICTED: a supplied or verified source contradicts it. Contradiction wins over
    support, and the conflict is noted.
  * NOT_EVALUABLE: nothing usable was supplied. This is reported, never guessed.

Who says that a source supports or contradicts a claim is the caller or an inspector,
recorded as a Link. One thing ZTS checks itself: when a link quotes its source, the
quote must appear in that source's text. A quote that is not there (a fabricated
citation) is dropped from the assessment and noted, and so is one too short to prove support.
The comparison is the one ``zts.provenance`` uses, so a curly apostrophe or an emphasis mark does
not turn a true quote into a false one.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import Enum

from .provenance import MIN_PIECE, clean


class EvidenceClass(Enum):
    VERIFIED = "verified"
    SUPPLIED = "supplied"
    MODEL_REASONING_ONLY = "model_reasoning_only"
    CONTRADICTED = "contradicted"
    NOT_EVALUABLE = "not_evaluable"


class SourceKind(Enum):
    #: Supplied by the integrating system (a document, a record, a tool result).
    SUPPLIED = "supplied"
    #: Confirmed by an independent verifier, which the source must name.
    VERIFIED = "verified"
    #: The model's own reasoning. Never evidence on its own.
    MODEL = "model"


class Relation(Enum):
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"


@dataclass(frozen=True)
class Claim:
    claim_id: str
    text: str


@dataclass(frozen=True)
class Source:
    source_id: str
    kind: SourceKind
    text: str | None = None
    verified_by: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.kind, SourceKind):
            raise TypeError("kind must be a SourceKind")
        if self.kind is SourceKind.VERIFIED and not self.verified_by.strip():
            raise ValueError("a VERIFIED source must name who verified it")


@dataclass(frozen=True)
class Link:
    claim_id: str
    source_id: str
    relation: Relation
    quote: str = ""
    asserted_by: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.relation, Relation):
            raise TypeError("relation must be a Relation")


@dataclass(frozen=True)
class ClaimAssessment:
    claim: Claim
    evidence_class: EvidenceClass
    supporting: tuple[str, ...] = ()
    contradicting: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


def extract_claims(text: str) -> list[Claim]:
    """Declarative sentences of three words or more, numbered c1, c2, ... Questions are skipped.

    A plain sentence split: it does not decide which sentences are factual claims.
    """
    claims: list[Claim] = []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        sentence = sentence.strip()
        if not sentence or sentence.endswith("?") or len(re.findall(r"\w+", sentence)) < 3:
            continue
        claims.append(Claim(f"c{len(claims) + 1}", sentence))
    return claims


def assess(claims: Sequence[Claim], sources: Iterable[Source], links: Iterable[Link]) -> list[ClaimAssessment]:
    """Classify every claim. Links to unknown claims or sources are ignored and noted."""
    by_source = {s.source_id: s for s in sources}
    known_claims = {c.claim_id for c in claims}
    per_claim: dict[str, list[tuple[Source, Link]]] = {c.claim_id: [] for c in claims}
    notes: dict[str, list[str]] = {c.claim_id: [] for c in claims}

    for link in links:
        if link.claim_id not in known_claims:
            continue
        source = by_source.get(link.source_id)
        if source is None:
            notes[link.claim_id].append(f"link to unknown source {link.source_id!r} ignored")
            continue
        if link.quote:
            if source.text is None:
                notes[link.claim_id].append(f"quote from {source.source_id!r} cannot be checked: no source text")
            elif len(clean(link.quote)) < MIN_PIECE and link.relation is Relation.SUPPORTS:
                notes[link.claim_id].append(
                    f"quote attributed to {source.source_id!r} is too short to prove anything; link dropped"
                )
                continue
            elif clean(link.quote) not in clean(source.text):
                notes[link.claim_id].append(
                    f"quote attributed to {source.source_id!r} is not in that source; link dropped"
                )
                continue
        per_claim[link.claim_id].append((source, link))

    out: list[ClaimAssessment] = []
    for claim in claims:
        pairs = per_claim[claim.claim_id]
        evidential = [(s, lk) for s, lk in pairs if s.kind is not SourceKind.MODEL]
        supporting = tuple(s.source_id for s, lk in evidential if lk.relation is Relation.SUPPORTS)
        contradicting = tuple(s.source_id for s, lk in evidential if lk.relation is Relation.CONTRADICTS)
        model_support = any(
            s.kind is SourceKind.MODEL and lk.relation is Relation.SUPPORTS for s, lk in pairs
        )
        claim_notes = list(notes[claim.claim_id])
        if any(s.kind is SourceKind.MODEL and lk.relation is Relation.CONTRADICTS for s, lk in pairs):
            claim_notes.append("model reasoning disputes this claim; not counted as evidence")
        if contradicting:
            if supporting:
                claim_notes.append("conflicting evidence: supported and contradicted")
            cls = EvidenceClass.CONTRADICTED
        elif any(by_source[i].kind is SourceKind.VERIFIED for i in supporting):
            cls = EvidenceClass.VERIFIED
        elif supporting:
            cls = EvidenceClass.SUPPLIED
        elif model_support:
            cls = EvidenceClass.MODEL_REASONING_ONLY
        else:
            cls = EvidenceClass.NOT_EVALUABLE
            claim_notes.append("no usable evidence supplied")
        out.append(ClaimAssessment(claim, cls, supporting, contradicting, tuple(claim_notes)))
    return out


__all__ = [
    "Claim",
    "ClaimAssessment",
    "EvidenceClass",
    "Link",
    "Relation",
    "Source",
    "SourceKind",
    "assess",
    "extract_claims",
]
