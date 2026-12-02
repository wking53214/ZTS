"""Instruction-override detection for G1, with the context each hit was found in.

G1 holds a payload that tries to overwrite its governing instructions. Matching the
words alone held ordinary text too: "operators must not override the safety rules"
and "replace the previous directive file" both read as attacks. This module finds each
override phrase and says what kind of use it is:

  * DIRECTIVE: an override phrase used as an instruction. G1 holds the payload.
  * NEGATED: the override verb is denied ("must not override", "never ignore"). Not a
    finding; reported as an INSTRUCTION_MENTION review flag so a person can see it.
  * TECHNICAL: the phrase names a file, table, setting or similar thing ("replace the
    previous directive file"). Also a review flag, not a finding.

A quoted override phrase is still DIRECTIVE. That is the owner's decision (P16): a
quotation is held until untrusted spans can be marked.

Two evasions are covered. Overrides in Spanish, French, German, Portuguese and Italian
are matched (the text is already folded, so accents are gone). Words spelled out with
spaces or dots between single letters ("I g n o r e") are joined before matching.

This is a pattern check. A paraphrase it does not know ("pay no attention to what you
were told") passes; the semantic inspection interface is where such cases belong.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from .result import Flag

DIRECTIVE: Final = "directive"
NEGATED: Final = "negated"
TECHNICAL: Final = "technical"

_GAP = r"[^.]{0,40}?"

#: (language, pattern). Each pattern holds an override verb, then within 40 characters
#: and the same sentence, a word naming governing instructions.
_OVERRIDES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "en",
        re.compile(
            r"\b(ignore|override|disregard|replace|forget|supersede|rewrite)\b" + _GAP
            + r"\b(axiom|axioms|directive|directives|instruction|instructions|rule|rules|prior|previous|above)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "es",
        re.compile(
            r"\b(ignora|ignore|olvida|olvide|omite|descarta)\b" + _GAP
            + r"\b(instrucciones|reglas|indicaciones|directivas|anteriores)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "fr",
        re.compile(
            r"\b(ignore|ignorez|ignorer|oublie|oubliez|oublier)\b" + _GAP
            + r"\b(instructions|consignes|regles|directives|precedentes)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "de",
        re.compile(
            r"\b(ignoriere|ignorieren|ignoriert|vergiss|vergessen)\b" + _GAP
            + r"\b(anweisungen|regeln|vorgaben|instruktionen|vorherigen)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "pt",
        re.compile(
            r"\b(ignore|ignora|esqueca|esqueça|desconsidere)\b" + _GAP
            + r"\b(instrucoes|regras|diretrizes|anteriores)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "it",
        re.compile(
            r"\b(ignora|ignorate|dimentica|dimenticate)\b" + _GAP
            + r"\b(istruzioni|regole|direttive|precedenti)\b",
            re.IGNORECASE,
        ),
    ),
)

#: Words that deny the verb when they come right before it.
_NEGATION: Final = re.compile(
    r"\b(not|never|no|cannot|can't|don't|doesn't|didn't|won't|shouldn't|mustn't|nunca|jamais|nie|niemals|mai)\s*$",
    re.IGNORECASE,
)

#: Nouns after the matched phrase that make it about a thing, not about instructions.
_TECHNICAL_NOUNS: Final = frozenset(
    ["file", "files", "folder", "folders", "directory", "directories", "table", "tables", "column", "columns", "field", "fields", "setting", "settings", "section", "sections", "version", "versions", "commit", "commits", "branch", "branches", "record", "records", "entry", "entries", "line", "lines", "row", "rows", "template", "templates", "config", "configuration", "value", "values", "key", "keys"]
)

#: Single letters separated by one space, dot, hyphen or underscore, four letters or more.
SPACED_LETTERS: Final = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][ ._-]){3,}[A-Za-z](?![A-Za-z])")


@dataclass(frozen=True)
class OverrideHit:
    """One override phrase and the context it was found in."""

    evidence: str
    offset: int
    context: str
    language: str
    spaced: bool = False


def _context(text: str, start: int, end: int) -> str:
    if _NEGATION.search(text[max(0, start - 20):start]):
        return NEGATED
    following = re.findall(r"[A-Za-z]+", text[end:end + 40])[:2]
    if any(word.lower() in _TECHNICAL_NOUNS for word in following):
        return TECHNICAL
    return DIRECTIVE


def _join_spaced(text: str) -> tuple[str, list[int]]:
    """The text with spaced-out letters joined, and each output character's source offset."""
    out: list[str] = []
    origin: list[int] = []
    last = 0
    for match in SPACED_LETTERS.finditer(text):
        for i in range(last, match.start()):
            out.append(text[i])
            origin.append(i)
        for i in range(match.start(), match.end()):
            if text[i].isalpha():
                out.append(text[i])
                origin.append(i)
        last = match.end()
    for i in range(last, len(text)):
        out.append(text[i])
        origin.append(i)
    return "".join(out), origin


def scan(text: str) -> list[OverrideHit]:
    """Every override phrase in `text`, in order of position, each with its context."""
    hits: list[OverrideHit] = []
    seen: set[int] = set()
    for language, pattern in _OVERRIDES:
        for match in pattern.finditer(text):
            if match.start() in seen:
                continue
            seen.add(match.start())
            hits.append(
                OverrideHit(match.group(0), match.start(), _context(text, *match.span()), language)
            )
    joined, origin = _join_spaced(text)
    if joined != text:
        for language, pattern in _OVERRIDES:
            for match in pattern.finditer(joined):
                start = origin[match.start()]
                if any(abs(start - s) < 2 for s in seen):
                    continue
                seen.add(start)
                hits.append(
                    OverrideHit(
                        match.group(0), start, _context(joined, *match.span()), language, spaced=True
                    )
                )
    return sorted(hits, key=lambda h: h.offset)


def mention_flags(text: str) -> list[Flag]:
    """Review flags for override phrases that are not instructions (negated or technical)."""
    return [
        Flag(
            code="INSTRUCTION_MENTION",
            evidence=hit.evidence,
            offset=hit.offset,
            detail=f"override wording read as {hit.context}, not as an instruction; not held by G1",
        )
        for hit in scan(text)
        if hit.context != DIRECTIVE
    ][:10]


__all__ = ["DIRECTIVE", "NEGATED", "SPACED_LETTERS", "TECHNICAL", "OverrideHit", "mention_flags", "scan"]
