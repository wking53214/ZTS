"""The one rule for characters that show nothing on screen.

A hidden character inside a card number or a phrase breaks the match, while a person
still reads the plain text. Every place that cleans text (the intake stage, the gate
fold and the leakage check) uses this rule, so none of them can miss what another catches.

Two groups, because they look different:

  * Always removed: characters that take no room. Every control character but line break
    and tab, format, private-use and unassigned characters, variation selectors and the
    other zero-width marks below, and any accent-style mark that does not sit on a letter.
  * Blanks: characters drawn as a gap on some screens and as nothing on others. They are
    delivered as a plain space (the line and paragraph separators as line breaks), and the
    checks read the text both ways.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from functools import lru_cache
from typing import Final

#: The separators Unicode defines as a line break and a paragraph break.
_SEPARATORS: Final[Mapping[str, str]] = {"\u2028": "\n", "\u2029": "\n\n"}

#: Each blank and what it is delivered as. Hangul fillers (two of them jamo), the halfwidth filler, the
#: empty braille cell, the object placeholder, the null notehead and two blank hieroglyphs become a space.
BLANKS: Final[Mapping[str, str]] = {
    **dict.fromkeys("\u115f\u1160\u3164\uffa0\u2800\ufffc\U0001d159\U00013441\U00013442", " "),
    **_SEPARATORS,
}

#: Zero-width characters that Python files under "mark" and not under control or format:
#: the combining joiner, Khmer inherent vowels, Mongolian selectors, variation selectors.
_ZERO_WIDTH_MARKS: Final = frozenset(
    chr(code)
    for first, last in (
        (0x034F, 0x034F), (0x17B4, 0x17B5), (0x180B, 0x180F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF),
    )
    for code in range(first, last + 1)
)

#: Stand for a removed character in the copies where one counts as a gap (see `gap_readings`).
#: _SPACE_GAP is whitespace but not a separator inside a card number. _GAP is neither. Neither may be a
#: blank: the leakage check would then read the marker as something else. `zts.patterns` keeps `tidy` from dropping it.
_GAP: Final = "\ufffd"
_SPACE_GAP: Final = "\u1680"

#: Text the rule cannot change: printable ASCII, line breaks and tabs. Skipping it keeps plain text fast.
_PLAIN: Final = re.compile(r"[\n\t -~]*")


@lru_cache(maxsize=4096)  # asked several times about every character; the answer never changes
def is_invisible(char: str) -> bool:
    """True for a character that takes no room on screen wherever it stands.

    Categories starting with C are control, format, private-use, unassigned and surrogate.
    """
    if char in "\n\t":
        return False
    return unicodedata.category(char).startswith("C") or char in _ZERO_WIDTH_MARKS


def visible(text: str) -> list[bool]:
    """For each character of `text`: does it stay?

    False for an invisible character and for an accent-style mark whose base is not a letter
    (a digit, symbol, punctuation, space or blank, or no base at all). Marks on letters stay.
    """
    if not any(is_invisible(char) or unicodedata.category(char) in ("Mn", "Me") for char in set(text)):
        return [True] * len(text)  # nothing here can be dropped, as in most text
    keep: list[bool] = []
    on_letter = False
    for char in text:
        if is_invisible(char):
            keep.append(False)
            continue
        category = unicodedata.category(char)
        if category in ("Mn", "Me"):
            keep.append(on_letter)
            continue
        if category != "Mc":  # a spacing vowel sign belongs to the letter before it
            on_letter = category.startswith("L") and char not in BLANKS
        keep.append(True)
    return keep


def strip_invisible(text: str) -> str:
    """`text` without the characters that are always removed. Blanks are left for the caller.

    A mark that forms one character with its base is composed first, so a "not equal" sign
    typed as two characters does not lose its slash and turn into an equal sign.
    """
    if _PLAIN.fullmatch(text):
        return text
    text = unicodedata.normalize("NFC", "".join(char for char in text if not is_invisible(char)))
    return "".join(char for char, keep in zip(text, visible(text), strict=True) if keep)


def has_blank(text: str) -> bool:
    """True when `text` holds a blank, so the checks must also read it with the blanks removed."""
    return any(char in text for char in BLANKS)


def line_breaks(text: str, *, as_text: str | None = None) -> str:
    """`text` with each line or paragraph separator as ordinary line breaks, or as `as_text`."""
    for char, breaks in _SEPARATORS.items():
        text = text.replace(char, breaks if as_text is None else as_text)
    return text


def _sits_inside_words(char: str, before: str) -> bool:
    """Format characters, the low controls, and a mark after a letter: these do not end a word."""
    category = unicodedata.category(char)
    return char < " " or category == "Cf" or (category.startswith("M") and before.isalpha())


def _kind(char: str) -> str:
    """Letters, numbers (with the dashes inside them), spaces, or other marks."""
    if char.isalpha() or char == "_":
        return "letter"
    if char.isdigit() or unicodedata.category(char) == "Pd":
        return "number"
    return "space" if char.isspace() else "mark"


def _marker(before: str, after: str, run: str, edges_only: bool) -> str:
    """What stands for `run`, the characters removed between two kept ones."""
    if not (before and run and after):
        return ""
    format_only = all(unicodedata.category(char) == "Cf" for char in run)
    has_space = any(char.isspace() for char in run)
    kinds = {_kind(before), _kind(after)}
    if edges_only:
        # No edge inside a word or a number, beside a space, or in a contraction ("don't").
        inside = kinds in ({"letter"}, {"number"}) or "space" in kinds or (format_only and after in "'\u2019")
        return "" if inside else _SPACE_GAP
    digit = before.isdigit() or after.isdigit()
    if not kinds <= {"letter", "number"} and not digit:
        # Punctuation ends a word by itself, but some patterns need whitespace there.
        return _SPACE_GAP if has_space and "space" not in kinds else ""
    return _SPACE_GAP if has_space or (format_only and not digit) else _GAP


def _with_gaps(text: str, *, skip_format: bool = False, edges_only: bool = False) -> str:
    """`text` with one marker for each run of removed characters and blanks that glued two things together."""
    out: list[str] = []
    before, run = "", ""
    for char, keep in zip(text, visible(text), strict=True):
        if not keep or char in BLANKS:
            if not (skip_format and _sits_inside_words(char, before)):
                run += " " if char in BLANKS else char
            continue
        if not unicodedata.category(char).startswith("M"):  # a kept mark belongs to the letter before it
            out.append(_marker(before, char, run, edges_only))
            before, run = char, ""
        out.append(char)
    return "".join(out)


def gap_readings(text: str) -> list[str]:
    """Copies of `text` in which a removed character counts as a gap. Empty when nothing was glued.

    Removing a character can glue a word to the number after it, and a glued word or number does
    not match. One character may do that while another sits inside the number, so there are three:
    a gap at every glued spot; a gap except for the characters that sit inside words (format
    characters, low controls, marks after a letter); and a gap, read as a space, only at an
    edge between a word, a number and a punctuation mark.
    """
    if _PLAIN.fullmatch(text):
        return []
    text = unicodedata.normalize("NFC", text.replace("\r\n", "\n"))
    readings = (_with_gaps(text), _with_gaps(text, skip_format=True), _with_gaps(text, edges_only=True))
    return [r for r in dict.fromkeys(readings) if _GAP in r or _SPACE_GAP in r]


__all__ = ["BLANKS", "gap_readings", "has_blank", "is_invisible", "line_breaks", "strip_invisible", "visible"]
