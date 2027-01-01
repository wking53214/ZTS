"""A card or Social Security number typed directly against a word is held.

Every number here is a public test number or made up.
"""

from __future__ import annotations

import pytest

from zts import ZeroTrustSieve
from zts.leakage import MAX_FLAGS, leakage_flags
from zts.result import Verdict

#: One public test number per card brand and length.
CARDS = {
    "visa": "4111111111111111",
    "visa-19": "4111111111111111110",
    "mastercard": "5555555555554444",
    "mastercard-2": "2223003122003222",
    "amex": "378282246310005",
    "discover": "6011111111111117",
    "discover-65": "6500000000000002",
    "discover-644": "6440000000000005",
    "diners": "30569309025904",
    "diners-38": "38520000023237",
    "jcb": "3530111333300000",
    "discover-19": "6011000000000000001",
    "diners-16": "3056000000000007",
    "jcb-19": "3530000000000000003",
    "unionpay-81": "8171000000000006",
    "unionpay-81-19": "8171000000000000001",
    "unionpay": "6200000000000005",
    "unionpay-19": "6200000000000000000",
}
CARD = "4111 1111 1111 1111"
SSN = "123-45-6789"


def codes(text: str) -> list[str]:
    return [flag.code for flag in leakage_flags(text)]


@pytest.mark.parametrize("digits", CARDS.values(), ids=CARDS.keys())
@pytest.mark.parametrize("text", ["Card{}", "{}on file", "card_{}", "card_{}_old", "Card{}exp", "\u5361\u53f7{}\u3002"])
def test_each_brand_touching_a_word_is_flagged(digits, text):
    (flag,) = leakage_flags(text.format(digits))
    assert flag.code == "CARD_NUMBER"
    assert flag.evidence == "*" * (len(digits) - 4) + digits[-4:]


@pytest.mark.parametrize(
    "text",
    [
        "Card{} on file",
        "Card {}on file",
        "Card{}exp 12/27",
        "Card{}exp12/27",
        "Card {}E12/27",
        "Card{} 12/27",  # the expiry date after it does not hide it
        "Card{} 12/27 123",
        "Card{}-exp",
        "Item 2 {}on file",  # nor does a number before it
        "Cards{}and{}",
        "qty2x{}",
    ],
)
@pytest.mark.parametrize("separator", ["", " ", "-", ".", "\n"])
def test_card_touching_a_word_is_flagged(text, separator):
    card = CARD.replace(" ", separator)
    flags = leakage_flags(text.format(card, card))
    assert {(f.code, f.evidence) for f in flags} == {("CARD_NUMBER", "************1111")}


@pytest.mark.parametrize("text", ["SSN{}", "{}on file", "ssn_{}", "ssn_{}_old", "SSN{}is hers", "\u53f7\u7801{}"])
def test_ssn_touching_a_word_is_flagged(text):
    (flag,) = leakage_flags(text.format(SSN))
    assert (flag.code, flag.evidence) == ("PERSONAL_ID", "***-**-6789")
    assert text.format(SSN)[flag.offset :].startswith(SSN)


@pytest.mark.parametrize("zero", ["\u0660", "\u0966", "\uff10"], ids=["arabic", "devanagari", "fullwidth"])
def test_card_in_other_digits_touching_a_word_is_flagged(zero):
    card = "".join(chr(ord(zero) + int(d)) for d in CARDS["visa"])
    assert codes(f"Card{card}") == codes(f"{card}on") == ["CARD_NUMBER"]


@pytest.mark.parametrize("many", ["refx4111111111111111", "x123-45-6789", "AKIAIOSFODNN7EXAMPLE"])
@pytest.mark.parametrize(
    ("code", "secret"),
    [
        ("CARD_NUMBER", f"card {CARD}"),
        ("CREDENTIAL", "password=hunter2hunter2"),
        ("PERSONAL_ID", f"her SSN {SSN}"),
        ("FINANCIAL_ACCOUNT", "IBAN DE89370400440532013000"),
    ],
)
def test_many_hits_of_one_kind_do_not_hide_another(many, code, secret):
    """A deployment may hold on one code only, so each code has its own cap."""
    text = "Log: " + f"{many} " * 30 + secret
    assert code in codes(text)
    assert ZeroTrustSieve("default", leakage_blocking={code}).run(text).verdict is Verdict.BREACH
    assert all(codes(text).count(c) <= MAX_FLAGS for c in codes(text))


def test_offset_is_the_first_digit_of_the_card():
    text = "\u200bItem 2 " + CARD + "on file, Card" + CARD
    assert [f.offset for f in leakage_flags(text)] == [text.index("4111"), text.rindex("Card") + 4]


@pytest.mark.parametrize("profile", ["default", "ops", "exec", "legal"])
@pytest.mark.parametrize("text", [f"Card{CARD} on file.", f"Use {CARD}please.", f"SSN{SSN} on file.", f"Her id {SSN}is on file."])
def test_held_on_every_profile(profile, text):
    assert ZeroTrustSieve(profile).run(text).verdict is Verdict.BREACH


@pytest.mark.parametrize(
    "text",
    [
        "Order4111111111111112 shipped.",  # fails the checksum
        "Order1234567890123452 shipped.",  # passes it, but no card brand starts this way
        "Ref41111111111111110 closed.",  # no brand has this length
        "Ref5555555555554444000 closed.",
        "Ref 95555555555554444on closed.",  # a brand number is not cut out of a longer one
        "rate 0.4111111111111111e-05",  # the exponent of a float is not a word
        "rate 0.4111111111111111E+05",
        "rate 1.4111111111111111e-05",
        "40.23.11.11 2026-01-20T18:30:23Z GET",  # nor is the start of a time
        "SSN000-45-6789 SSN666-45-6789 SSN912-45-6789 SSN123-00-6789 SSN123-45-0000",
        "part123-45-67890",
        "part9123-45-6789",
        "part 9-123-45-6789",
        "123-45-6789-9",
        "commit 9f41d8e4a75f0c2b7be61a3f4c5d6e7f8091a2b3",
        "id 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
    ],
)
def test_near_misses_are_not_flagged(text):
    assert codes(text) == []


def test_a_number_not_touching_a_word_can_be_told_by_a_card_word():
    """Touching a word, only a brand counts. Apart from words, a card word near it counts too."""
    assert codes("Card 1234567890123452 shipped.") == ["CARD_NUMBER"]
    assert codes("Card1234567890123452 shipped.") == []


def test_a_card_is_reported_once():
    assert codes(f"Card {CARD} and Card{CARD}") == ["CARD_NUMBER", "CARD_NUMBER"]
    assert codes(f"Card {CARD}") == ["CARD_NUMBER"]
