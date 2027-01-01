"""What stands beside a card or Social Security number does not hide it, and a flag never shows one.

Every number here is a public test number or made up.
"""

from __future__ import annotations

import time

import pytest

from zts import ZeroTrustSieve
from zts.leakage import leakage_flags
from zts.result import Verdict

CARD = "4111 1111 1111 1111"
SSN = "123-45-6789"
#: Cards in the groups they are printed in, and unbroken.
PRINTED = {
    "visa": CARD,
    "visa-solid": "4111111111111111",
    "visa-dashes": "4111-1111-1111-1111",
    "visa-dots": "4111.1111.1111.1111",
    "visa-lines": "4111\n1111\n1111\n1111",
    "visa-19": "4111 1111 1111 1111 110",
    "mastercard": "5555 5555 5555 4444",
    "amex": "3782 822463 10005",
    "amex-solid": "378282246310005",
    "diners": "3056 930902 5904",
    "diners-solid": "30569309025904",
    "unionpay-19-solid": "8171999900000000021",
}
BESIDE = [
    "Card {} 12/27",
    "Card {} 12/27 123",
    "Card {} 12-27",
    "Card {} 1227",
    "Card {} 123",
    "Card {} 2 items",
    "Card {}\n12/27",
    "Item 1 {}",
    "Item 2 {} 12/27 123",
    "Card-{}",
    "Card\u2014{}",
    "Card number\u2013{} on file",
    "{}-exp",
    "{}\u2014expires 12/27",
    "-{}-",
    "In 2026 {} was used",
    "Exp 12/2027 {}",
    "100234\t2026\t{}",  # an order number and a year are not a list of four-digit numbers
    "Receipt 00123456 1227 {} 123",
]


def codes(text: str) -> list[str]:
    return [flag.code for flag in leakage_flags(text)]


@pytest.mark.parametrize("card", PRINTED.values(), ids=PRINTED.keys())
@pytest.mark.parametrize("text", BESIDE)
def test_a_neighbour_does_not_hide_a_card(text, card):
    digits = "".join(c for c in card if c.isdigit())
    text = text.format(card)
    flag = next(f for f in leakage_flags(text) if f.evidence == "*" * (len(digits) - 4) + digits[-4:])
    assert flag.code == "CARD_NUMBER"
    assert text[flag.offset :].startswith(card)


#: Cards in groups nobody prints. Only a word beside them tells them from a list of numbers.
ODD_GROUPS = {
    "pairs": "41 11 11 11 11 11 11 11",
    "fives": "41111 11111 11111 1",
    "mixed": "4111-1111 1111/1111",
    "diners-14": "30569 30902 5904",
    "unionpay-19": "81719 99900 00000 0021",
    "arabic": "\u0664\u0661 \u0661\u0661\u0661\u0661\u0661\u0661 \u0661\u0661\u0661\u0661\u0661\u0661\u0661\u0661",
}


@pytest.mark.parametrize("card", ODD_GROUPS.values(), ids=ODD_GROUPS.keys())
@pytest.mark.parametrize("text", ["Card{} 12/27", "Item 2 {}on file", "card_{} 12/27", "Item 2 {}_old", "Item 2 {}E12/27"])
def test_a_card_in_odd_groups_touching_a_word_is_flagged(text, card):
    digits = "".join(str(int(c)) for c in card if c.isdecimal())
    assert "*" * (len(digits) - 4) + digits[-4:] in [f.evidence for f in leakage_flags(text.format(card))]


def test_a_printed_card_in_other_digits_beside_a_date_is_flagged():
    card = "".join(chr(0x0660 + int(c)) if c.isdigit() else c for c in CARD)
    assert codes(f"- {card} 12/27") == ["CARD_NUMBER"]


@pytest.mark.parametrize("text", ["SSN-{}", "{}-x", "id-{}-old", "SSN -{}", "{}-", "SSN\u2010{}"])
def test_a_hyphen_does_not_hide_an_ssn(text):
    (flag,) = leakage_flags(text.format(SSN))
    assert (flag.code, flag.evidence) == ("PERSONAL_ID", "***-**-6789")


@pytest.mark.parametrize("profile", ["default", "ops", "exec", "legal"])
@pytest.mark.parametrize("text", [f"Card {CARD} 12/27 on file.", f"Use card-{CARD} today.", f"Her SSN-{SSN} is on file."])
def test_held_on_every_profile(profile, text):
    assert ZeroTrustSieve(profile).run(text).verdict is Verdict.BREACH


@pytest.mark.parametrize(
    "text",
    [
        "Order 4111 1111 1111 1112 12/27",  # fails the checksum
        "Order 1234 5678 9012 3452 12/27",  # passes it, but no card brand starts this way
        "Order 41 1111 1111 1111 11 12/27",  # not a grouping cards are printed in
        "Order 4111-1111 1111.1111 12/27",
        "Order 4111 1111 1111 11110 12/27",  # a longer number that starts like a card
        "Order 41111111111111110 12/27",
        "1002 1003 4111 1111 1111 1111 1007",  # a list of four-digit numbers
        "1002\n1003\n4111\n1111\n1111\n1111\n1007",
        "rate 1.5555555555554444",  # the digits after a decimal point
        "rate 10.4111111111111111e-05",
        "part 9-123-45-6789",  # part of a longer number
        "part 123-45-6789-9",
        "part 0123-45-6789",
        "part 123-45-67890",
        "id 3f2504e0-4f89-41d3-9a0c-0305e82c3301",
        "call +1-555-123-4567 or 555-123-4567",
    ],
)
def test_near_misses_are_not_flagged(text):
    assert codes(text) == []


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("4111111111111111_password", "****************_password"),
        ("4111-1111-1111-1111-password", "****-****-****-****-password"),
        ("123-45-6789_token", "***-**-****_token"),
        ("AKIAIOSFODNN7EXAMPLE_secret", "****_secret"),
        ("hunter2hunter2hunter2_password", "****_password"),
        ("AKIAIOSFODNN7EXAMPLE-api_key", "****-api_key"),
        ("glpat-AbCdEfGh_jKlMnOpQrSt_token", "****_token"),
        ("sk-abcdefghijkl-mnopqrstuvwx_secret", "****_secret"),
        ("my-sk-abcdefghijkl-mnopqrstuvwx_secret", "****_secret"),
        ("xoxb-12345-AbCdEfGhIjKl_token", "****_token"),
        ("AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY_token", "****_token"),
        ("prod_xK9aQ2mZ_token", "prod_****_token"),
        ("npm_token", "npm_token"),
        ("sk_live_api_key", "sk_live_api_key"),
        ("Prod_apiKey", "Prod_apiKey"),
        ("DB2_PASSWORD", "DB2_PASSWORD"),
        ("aws_secret_access_key", "aws_secret_access_key"),
        ("prod_2026_api_key", "prod_2026_api_key"),
    ],
)
def test_a_credential_name_does_not_show_a_secret(name, shown):
    flags = [f for f in leakage_flags(f"{name}=madeupvalue") if f.code == "CREDENTIAL"]
    assert [f.evidence for f in flags] == [f"{shown}=****"]


def test_a_very_long_name_is_masked_quickly():
    """The time grows with the length, not with its square: this took minutes in a draft."""
    start = time.perf_counter()
    (flag,) = [f for f in leakage_flags("1" * 200_000 + "_password=madeupvalue") if f.code == "CREDENTIAL"]
    assert time.perf_counter() - start < 10
    assert "1" not in flag.evidence


def test_a_card_in_a_credential_name_never_reaches_a_flag():
    for card in PRINTED.values():
        for flag in leakage_flags(f"{card}_password=madeupvalue"):
            assert card not in flag.evidence + flag.detail


def test_one_card_is_reported_once():
    assert codes("".join(chr(0x0660 + int(c)) if c.isdigit() else c for c in CARD)) == ["CARD_NUMBER"]
    for text in (CARD, f"Card{CARD}on", f"Card {CARD} 12/27", f"Card-{CARD}-"):
        assert codes(text) == ["CARD_NUMBER"]
