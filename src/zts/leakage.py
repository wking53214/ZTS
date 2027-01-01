"""Leakage check: finds card numbers and credentials in a payload, and holds it.

A payload that carries a live card number or a credential must not be released.
Any hit sets the sieve verdict to BREACH, so the tower withholds the output.
The check never rewrites text. Redacting would hide the problem and could break
the payload, so the payload is held as it is, for a person to deal with.

Design rules:

  - The flag never stores the secret. Evidence is masked: a card shows only its
    last four digits, and a credential shows only its name.
  - Card numbers must pass the Luhn checksum. Random digit runs, phone numbers,
    and order numbers are not flagged. They must also have the first digits and the length
    of a card brand, or stand alone with a card word near them. Long decimals are skipped.
  - The check reads a folded copy of the text (compatibility forms such as
    fullwidth letters and colons become plain ones, characters that show nothing
    on screen are dropped). Offsets still point into the text as given.
  - Text that holds a blank (see zts.invisible) is read twice, with the blanks as
    spaces and with the blanks removed. A hit in either copy counts.

What it covers and what it does not is listed in README.md under "The leakage
check". It is a pattern check: a secret in a format it does not know passes.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Final

from .invisible import BLANKS, has_blank, visible
from .result import Flag

#: Characters accepted between the digits of a card number: a space, a tab, a dot, a
#: slash, a hyphen or any dash (en dash included), or a line break. A no-break space
#: arrives here as a space, because the text is folded first.
_DASHES: Final = r"\-\u2010-\u2015\u2212"
_CARD_SEP: Final = rf"(?:\r?\n|[ \t./{_DASHES}])"

#: Candidate card number: 13 to 19 digits, with at most one separator between digits.
_CARD_CANDIDATE: Final = re.compile(
    rf"(?<![\w{_DASHES}])(?:\d{_CARD_SEP}?){{12,18}}\d(?![\w{_DASHES}])"
)

#: A whole run of digits, each pair with at most one separator between them. Used for a card number that
#: touches a word, which `_CARD_CANDIDATE` skips.
_DIGIT_RUN: Final = re.compile(rf"\d(?:{_CARD_SEP}?\d){{13,}}")

#: Not after two other groups of four digits: that is a list of numbers, not a card.
_NOT_IN_LIST: Final = rf"(?<!(?<!\d)\d{{4}}[ \t\n./{_DASHES}]\d{{4}}[ \t\n./{_DASHES}])"

#: A card number as it is printed or typed: in groups of 4-4-4-4, 4-4-4-4-3, 4-6-5 or 4-6-4 with the same
#: separator between them, or unbroken. Anything but a digit may stand beside it. Each is a lookahead, so
#: a match may start inside another one. The digits after a decimal point are not read as a card.
_CARD_PRINTED: Final = tuple(
    re.compile(rf"(?<!\d)(?={shape}(?!\d))")
    for shape in (
        rf"{_NOT_IN_LIST}(\d{{4}}({_CARD_SEP})\d{{4}}\2\d{{4}}\2\d{{4}})",
        rf"{_NOT_IN_LIST}(\d{{4}}({_CARD_SEP})\d{{4}}\2\d{{4}}\2\d{{4}}\2\d{{3}})",
        rf"(\d{{4}}({_CARD_SEP})\d{{6}}\2\d{{4,5}})",
        r"(?<!\d\.)(\d{14,19})",
    )
)

#: Letters after a number that are not a word: the exponent of a float ("4.1e-05") and the start of
#: the time in a timestamp ("2026-01-20T18:30").
_EXPONENT: Final = re.compile(r"[eE][+-]?\d")
_TIME: Final = re.compile(r"T\d\d:")

#: First digits and lengths of the card brands: Visa, Mastercard, American Express, Discover, JCB,
#: Diners Club and UnionPay.
_CARD_BRANDS: Final[tuple[tuple[re.Pattern[str], tuple[int, ...]], ...]] = (
    (re.compile(r"4"), (16, 19)),
    (re.compile(r"5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720"), (16,)),
    (re.compile(r"3[47]"), (15,)),
    (re.compile(r"6011|64[4-9]|65"), (16, 17, 18, 19)),
    (re.compile(r"352[89]|35[3-8]"), (16, 17, 18, 19)),
    (re.compile(r"30[0-5]|3[689]"), (14, 15, 16, 17, 18, 19)),
    (re.compile(r"62|81"), (16, 17, 18, 19)),
)

#: More brands, for a number that stands alone: 13-digit Visa, Maestro with its older ranges (the "50" range also
#: holds every Verve card), Mir, RuPay, Troy, UATP, and the older ranges of JCB and Diners Club.
#: Beside a word or another number these would hold too many ids.
_MORE_BRANDS: Final[tuple[tuple[re.Pattern[str], tuple[int, ...]], ...]] = (
    (re.compile(r"4"), (13,)),
    (re.compile(r"50|5[678]|6304|67"), (13, 14, 15, 16, 17, 18, 19)),
    (re.compile(r"220[0-4]"), (16, 17, 18, 19)),
    (re.compile(r"60|82"), (16,)),
    (re.compile(r"9792"), (16,)),
    (re.compile(r"1|2131"), (15,)),
    (re.compile(r"3095"), (14, 15, 16, 17, 18, 19)),
)

#: Words that say a number near them is a card number, whatever its brand, and how far away they count.
#: A word also starts and ends where a name changes case, as in "customerCardNumber" and "PANNumber".
_CARD_WORD: Final = re.compile(
    r"(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
    r"(?i:(?:credit|debit|gift|bank|pay|check|master|charge|store|e)?cards?"
    r"(?:numbers?|num|no|nbr|nr|holders?|pan|data|info|details?|id|type)?"
    r"|(?:credit|debit|visa|amex|maestro|pan|payment|prepaid)s?|ccs?(?:num(?:ber)?|no)?|[ac]/c|c\.c|cv[vcn]|csc"
    r"|primary[ _-]?account|security[ _-]?code|(?:valid|good)[ _-]?(?:thru|through|until)"
    r"|exp(?:iry|ires|ired|iration|date)?)"
    r"(?:(?![A-Za-z])|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
)
_WORD_BEFORE: Final = 40
_WORD_AFTER: Final = 25

#: A number with one decimal point and a long fraction, and the whole part that stands before such a fraction.
#: The whole part may not follow another number ("31.12.2026.4111..."): that is a date or an id, not a decimal.
_LONG_DECIMAL: Final = re.compile(r"\d+\.\d{6,}")
_WHOLE_PART: Final = re.compile(r"(?<![\d.])(?<!\d[/-])\d{1,4}\.\Z")
_FRACTION: Final = re.compile(r"\d{10}")

#: Words that name a credential. The name in an assignment must end with one of them.
_CREDENTIAL_WORD: Final = (
    r"(?:api[_-]?key|secret[_-]?key|access[_-]?key|secret|token|password|passwd|pwd)"
)

#: For showing a credential's name in a flag (see `_mask_name`): the word it ends with, how a known key
#: starts, and a part that is a plain word with at most four digits, or a number.
_LAST_WORD: Final = re.compile(_CREDENTIAL_WORD + r"\Z", re.IGNORECASE)
_KEY_START: Final = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|AIza|eyJ|gh[pousr]_|glpat-|npm_|xox[abposr]-|[srp]k[-_])")
_PLAIN_PART: Final = re.compile(r"(?:[a-z]{1,15}|[A-Z]{1,15}|[A-Z][a-z]{1,14})\d{0,4}|\d+")

#: Assignment of a credential-like name to a value (for example "api_key = ..."). The
#: name may carry a prefix joined by underscores or hyphens ("aws_secret_access_key",
#: "db_password") and may be quoted, as a JSON key is.
_KEY_VALUE: Final = re.compile(
    r"(?<![A-Za-z0-9])(?P<name>(?:[A-Za-z0-9]+[_-])*" + _CREDENTIAL_WORD + r")"
    r"[\"']?\s*[:=]\s*[\"']?(?P<value>[^\s\"',;]{8,})",
    re.IGNORECASE,
)

#: Credential formats with a recognizable prefix or header.
_PREFIXED: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    # Any PEM or PGP private key header: RSA, EC, DSA, OPENSSH, ENCRYPTED, PGP ... BLOCK.
    ("private_key_block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    # An HTTP Authorization header with a known scheme.
    (
        "authorization_header",
        re.compile(
            r"\bauthorization\s*:\s*(?:bearer|basic|digest|token|negotiate|ntlm|apikey|bot|hawk|aws4-hmac-sha256)"
            r"\s+[A-Za-z0-9._~+/-]{8,}=*",
            re.IGNORECASE,
        ),
    ),
    # A bearer token outside a header. Needs 16 or more token characters including a
    # digit or punctuation, so "bearer" in ordinary prose is not flagged.
    (
        "bearer_token",
        re.compile(r"\bbearer\s+(?=[A-Za-z0-9._~+/-]*[0-9._~+/-])[A-Za-z0-9._~+/-]{16,}=*", re.IGNORECASE),
    ),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    # A signed JSON Web Token: header, claims and signature, the first two base64url JSON.
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
)

#: A password stated in prose: "the password is hunter2hunter2".
_PROSE_PASSWORD: Final = re.compile(
    r"\b(?P<name>password|passcode|passphrase)\s+(?:is|was|=|:)\s+[\"']?(?P<value>[^\s\"',;]{6,})",
    re.IGNORECASE,
)

#: Values that are documentation, not secrets: <...>, ${...}, {{...}}, xxx, ***, YOUR_...,
#: or a value that starts with "example", "placeholder", "changeme" and similar. A value
#: that only contains such a word (AWS's documented key ends in "EXAMPLEKEY") is still held.
_PLACEHOLDER: Final = re.compile(
    r"^(?:<[^>]*>|\$\{[^}]*\}|\{\{.*\}\}|x{3,}|\*{3,}|your[_-].*|"
    r"(?:example|placeholder|changeme|change_me|redacted|dummy|sample|notreal|fake)\w*)$",
    re.IGNORECASE,
)

#: A US Social Security number in its written form. Numbers the SSA never issues are skipped.
#: It may touch a word or a hyphen ("SSN123-45-6789", "SSN-123-45-6789"), but not another number.
_SSN: Final = re.compile(
    r"(?<!\d)(?<!\d-)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d|-\d)"
)

#: An IBAN, compact or in groups of four. Confirmed by its mod-97 check digits.
_IBAN: Final = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")

MAX_FLAGS: Final = 10

#: Flag codes that hold a payload by default. Any other review flag stays advisory.
#: A deployment may choose its own set (ZeroTrustSieve(leakage_blocking=...)).
BLOCKING_CODES: Final = frozenset({"CARD_NUMBER", "CREDENTIAL", "PERSONAL_ID", "FINANCIAL_ACCOUNT"})


def iban_valid(candidate: str) -> bool:
    """True when `candidate` (spaces allowed) passes the IBAN mod-97 check."""
    compact = candidate.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34 or not compact.isalnum():
        return False
    moved = compact[4:] + compact[:4]
    digits = "".join(str(int(ch, 36)) for ch in moved)
    return int(digits) % 97 == 1


def luhn_valid(digits: str) -> bool:
    """Return True when a digit string passes the Luhn checksum used by card numbers."""
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _plain_digits(text: str) -> str:
    """The digits of `text`, of any script, as 0 to 9."""
    return "".join(str(int(char)) for char in text if char.isdecimal())


def _fits(digits: str, brands: tuple[tuple[re.Pattern[str], tuple[int, ...]], ...]) -> bool:
    """True when `digits` have the first digits and the length of one of `brands`."""
    return any(first.match(digits) and len(digits) in sizes for first, sizes in brands)


def _is_decimal(folded: str, start: int, end: int) -> bool:
    """True when the candidate at `start` is a long decimal, or begins with the fraction of one."""
    if _LONG_DECIMAL.fullmatch(folded, start, end):
        return True
    return bool(_FRACTION.match(folded, start) and _WHOLE_PART.search(folded, max(0, start - 5), start))


def _cards_alone(folded: str) -> list[tuple[int, str]]:
    """Each card number that stands apart from words and other numbers, as its position and its digits."""
    found: list[tuple[int, str]] = []
    for match in _CARD_CANDIDATE.finditer(folded):
        digits = _plain_digits(match.group())
        if not luhn_valid(digits) or _is_decimal(folded, *match.span()):
            continue
        near = folded[max(0, match.start() - _WORD_BEFORE) : match.end() + _WORD_AFTER]
        # Leading zeros pad a number to a fixed width and do not change its checksum.
        if _fits(digits.lstrip("0"), _CARD_BRANDS + _MORE_BRANDS) or _CARD_WORD.search(near):
            found.append((match.start(), digits))
    return found


def _is_word_char(char: str) -> bool:
    return char == "_" or (char.isalnum() and not char.isdecimal())


def _cards_touching_words(folded: str) -> list[tuple[int, str]]:
    """Each card number with a word directly before or after it, as its position and its digits.

    The card is read from the end of the run that touches the word, so another number beyond
    the other end, such as an expiry date, does not hide it.
    """
    found: dict[int, str] = {}
    for run in _DIGIT_RUN.finditer(folded):
        start, end = run.span()
        before = start > 0 and _is_word_char(folded[start - 1])
        after = end < len(folded) and _is_word_char(folded[end]) and not _TIME.match(folded, end)
        if after and run.group().count(".") == 1 and _EXPONENT.match(folded, end):
            after = False
        if not before and not after:
            continue
        places = [start + i for i, char in enumerate(run.group()) if char.isdecimal()]
        digits = _plain_digits(run.group())
        for length in range(14, min(19, len(places)) + 1):
            # A cut may not split a group of digits: the digits on its two sides need a separator between them.
            if before and (length == len(places) or places[length] - places[length - 1] > 1):
                _keep_card(found, places[0], digits[:length])
            if after and (length == len(places) or places[-length] - places[-length - 1] > 1):
                _keep_card(found, places[-length], digits[-length:])
    return sorted(found.items())


def _printed_cards(folded: str) -> list[tuple[int, str]]:
    """Each card number in a printed grouping, whatever stands beside it, as its position and its digits."""
    found: dict[int, str] = {}
    for shape in _CARD_PRINTED:
        for match in shape.finditer(folded):
            _keep_card(found, match.start(), _plain_digits(match.group(1)))
    return sorted(found.items())


def _keep_card(found: dict[int, str], position: int, digits: str) -> None:
    """Record `digits` when they pass the checksum and fit a card brand."""
    if luhn_valid(digits) and _fits(digits, _CARD_BRANDS):
        found[position] = digits


def _mask_name(name: str) -> str:
    """A credential's name without the parts that may themselves be a secret.

    The word that makes it a credential always shows. Before it, only short plain words and a few
    digits show; a longer name that starts like a known key does not show at all.
    """
    word = _LAST_WORD.search(name)
    cut = word.start() if word else 0
    before, last = name[:cut], name[cut:]
    if len(before) >= 16 and _KEY_START.search(before):
        return "****" + before[-1] + last
    before = re.sub(r"[A-Za-z0-9]+", lambda part: part[0] if _PLAIN_PART.fullmatch(part[0]) else "****", before)
    if sum(map(str.isdecimal, before)) > 4:
        before = re.sub(r"\d", "*", before)
    return before + last


def _mask_card(digits: str) -> str:
    return "*" * (len(digits) - 4) + digits[-4:]


def _fold(text: str, *, keep_blanks: bool = True) -> tuple[str, list[int]]:
    """Return a matching copy of `text` and, for each of its characters, the index it came from.

    Each character is folded on its own with NFKC, so fullwidth letters, digits and
    colons, mathematical letters and no-break spaces become their plain forms.
    A symbol with a slash or accent of its own is split first ("not equal" is read as
    "="), so a mark on a symbol hides nothing. Characters that show nothing on screen are
    dropped, and so is each blank unless `keep_blanks`, which reads it as the space or line break
    it is delivered as. The text itself is not changed.
    """
    chars: list[str] = []
    source: list[int] = []
    for index, char in enumerate(text):
        folded = unicodedata.normalize("NFKC", char)
        if not folded.isalpha():
            folded = unicodedata.normalize("NFD", folded)
        chars.extend(folded)
        source.extend([index] * len(folded))
    out: list[str] = []
    origin: list[int] = []
    for char, index, keep in zip(chars, source, visible("".join(chars)), strict=True):
        piece = (BLANKS[char] if keep_blanks else "") if char in BLANKS else char
        if keep:
            out.append(piece)
            origin.extend([index] * len(piece))
    return "".join(out), origin


def merge_flags(flags: list[Flag], more: list[Flag]) -> list[Flag]:
    """`flags` plus each flag of `more` that reports something not reported yet."""
    seen = {(f.code, f.evidence) for f in flags}
    return flags + [f for f in more if (f.code, f.evidence) not in seen]


def leakage_flags(text: str) -> list[Flag]:
    """Return review flags for card numbers and credentials in `text`.

    Each code is capped at MAX_FLAGS per copy read, so a pathological payload cannot flood the result
    and ten hits of one kind do not hide another kind.
    """
    flags = _scan(text, *_fold(text))
    if has_blank(text):
        flags = merge_flags(flags, _scan(text, *_fold(text, keep_blanks=False)))
    return flags


def _scan(text: str, folded: str, origin: list[int]) -> list[Flag]:
    """The patterns, run on one folded copy of `text`."""
    flags: list[Flag] = []
    #: Spans already flagged as a credential, so one secret is reported once.
    taken: list[tuple[int, int]] = []

    def full(code: str) -> bool:
        return sum(flag.code == code for flag in flags) >= MAX_FLAGS

    def at(position: int) -> int:
        return origin[position] if position < len(origin) else len(text)

    cards = _cards_alone(folded)
    for start, digits in dict.fromkeys(cards + _cards_touching_words(folded) + _printed_cards(folded)):
        if full("CARD_NUMBER"):
            break
        flags.append(
            Flag(
                code="CARD_NUMBER",
                evidence=_mask_card(digits),
                offset=at(start),
                detail="card number that passes the checksum; check for real account data",
            )
        )

    for match in _KEY_VALUE.finditer(folded):
        if full("CREDENTIAL"):
            break
        if _PLACEHOLDER.match(match.group("value")):
            continue  # a documented placeholder, not a secret
        taken.append(match.span())
        flags.append(
            Flag(
                code="CREDENTIAL",
                evidence=f"{_mask_name(match.group('name'))}=****",
                offset=at(match.start()),
                detail="credential-style assignment; check whether this value is live",
            )
        )

    for label, pattern in _PREFIXED:
        for match in pattern.finditer(folded):
            if full("CREDENTIAL"):
                break
            start, end = match.span()
            if any(start < t_end and t_start < end for t_start, t_end in taken):
                continue
            taken.append((start, end))
            flags.append(
                Flag(
                    code="CREDENTIAL",
                    evidence=f"{label}=****",
                    offset=at(start),
                    detail="credential format match; check whether this value is live",
                )
            )

    for match in _PROSE_PASSWORD.finditer(folded):
        if full("CREDENTIAL"):
            break
        start, end = match.span()
        if _PLACEHOLDER.match(match.group("value")) or any(start < te and ts < end for ts, te in taken):
            continue
        taken.append((start, end))
        flags.append(
            Flag(
                code="CREDENTIAL",
                evidence=f"{match.group('name').lower()}=****",
                offset=at(start),
                detail="password stated in prose; check whether this value is live",
            )
        )

    for match in _SSN.finditer(folded):
        if full("PERSONAL_ID"):
            break
        flags.append(
            Flag(
                code="PERSONAL_ID",
                evidence="***-**-" + match.group(0)[-4:],
                offset=at(match.start()),
                detail="US Social Security number format; check for real personal data",
            )
        )

    for match in _IBAN.finditer(folded):
        if full("FINANCIAL_ACCOUNT"):
            break
        if not iban_valid(match.group(0)):
            continue
        compact = match.group(0).replace(" ", "")
        flags.append(
            Flag(
                code="FINANCIAL_ACCOUNT",
                evidence=compact[:2] + "**" + "*" * (len(compact) - 8) + compact[-4:],
                offset=at(match.start()),
                detail="IBAN that passes its check digits; check for real account data",
            )
        )

    return sorted(flags, key=lambda f: f.offset)


__all__ = ["BLOCKING_CODES", "MAX_FLAGS", "iban_valid", "leakage_flags", "luhn_valid"]
