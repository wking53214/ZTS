"""A number that stands alone is held when it fits a card brand or a card word is near it.

Every number here is a public test number or made up.
"""

from __future__ import annotations

import pytest

from zts import ZeroTrustSieve
from zts.leakage import leakage_flags, luhn_valid
from zts.result import Verdict


def made_up(start: str, length: int) -> str:
    """A made-up number with these first digits that passes the checksum."""
    stem = start.ljust(length - 1, "0")
    return next(stem + str(d) for d in range(10) if luhn_valid(stem + str(d)))


#: First digits and lengths of each brand, at the edges of its ranges.
LISTED = {
    "visa": [("4", 13), ("4", 16), ("4", 19)],
    "mastercard": [("51", 16), ("55", 16), ("2221", 16), ("2720", 16)],
    "amex": [("34", 15), ("37", 15)],
    "discover": [("6011", 16), ("644", 19), ("65", 16)],
    "jcb": [("3528", 16), ("3589", 19), ("2131", 15)],
    "diners": [("300", 14), ("305", 16), ("36", 14), ("39", 19), ("3095", 14), ("3095", 16)],
    "unionpay": [("62", 16), ("81", 19)],
    "maestro": [
        *((start, 16) for start in ("5018", "5020", "5038", "5893", "6304", "6759", "6761", "6762", "6763")),
        *((start, 16) for start in ("5000", "56", "57", "6767", "6799")),
        ("5018", 13),
        ("6763", 19),
    ],
    "mir": [("2200", 16), ("2204", 19)],
    "rupay": [("60", 16), ("82", 16), ("508", 16)],
    "troy": [("9792", 16)],
    "verve": [("506099", 16), ("506198", 18), ("507865", 19), ("507964", 16)],
    "uatp": [("1", 15)],
}
NUMBERS = [(name, made_up(*spec)) for name, specs in LISTED.items() for spec in specs]
UNLISTED = made_up("7", 16)


def codes(text: str) -> list[str]:
    return [flag.code for flag in leakage_flags(text)]


@pytest.mark.parametrize(("name", "digits"), NUMBERS)
def test_a_listed_brand_needs_no_card_word(name, digits):
    grouped = " ".join(digits[i : i + 4] for i in range(0, len(digits), 4))
    assert codes(f"Use {digits}, thanks.") == codes(f"Use {grouped}, thanks.") == ["CARD_NUMBER"]


@pytest.mark.parametrize(
    "text",
    [
        "Card {}",
        "card number: {}",
        '"card_number": "{}"',
        '"cardNumber": "{}"',
        "CARD NO. {}",
        "creditcard {}",
        "gift card balance, number {}",
        "the cards are {}",
        "debit {}",
        "credit: {}",
        "payment method {}",
        "{}, exp 12/27",
        "{} expires 12/27",
        "{} CVV 123",
        "cc {}",
        "PAN={}",
        "Visa {}",
        "the card ending in, well, all of it is: {}",
    ],
)
def test_an_unlisted_number_with_a_card_word_near_it_is_held(text):
    assert codes(text.format(UNLISTED)) == ["CARD_NUMBER"]
    assert ZeroTrustSieve("default").run(text.format(UNLISTED)).verdict is Verdict.BREACH


@pytest.mark.parametrize(
    "name",
    [
        *("cardNumbers cardNbr cardPAN cardData cardDetails cardId CardNumber cardnumbers CARDHOLDER".split()),
        *("paymentCard customerCardNumber maskedCardNumber savedCard eCard Paycard Mastercards cardHolderName".split()),
        *("ccNumber ccnum CCNumber ccNo panNumber PANNumber PANs CCs primaryAccountNumber primary_account".split()),
        *("paymentMethod paymentDetails Payments Debits Credits Prepaid expiryDate expdate cvvCode CVN CSC".split()),
        *("a/c", "C/C", "C.C.", "valid thru 12/27", "good thru 12/27", "security code 123", "XMLCard", "storeCard"),
    ],
)
def test_a_card_word_inside_a_longer_name_counts(name):
    assert codes(f'{{"{name}": "{UNLISTED}"}}') == ["CARD_NUMBER"]
    assert codes(f"{UNLISTED} {name}") == ["CARD_NUMBER"]


@pytest.mark.parametrize("name", "discard Discarded cardinal Cardiff wildcard Ricardo company span expert".split())
def test_a_card_word_that_is_only_letters_of_another_word_does_not_count(name):
    assert codes(f"{name}: {UNLISTED}") == []


@pytest.mark.parametrize(
    ("digits", "width"), [("378282246310005", 16), ("30569309025904", 16), ("4111111111111111", 19)]
)
def test_a_card_padded_with_zeros_is_held(digits, width):
    assert codes(f"Order {digits.zfill(width)} shipped.") == ["CARD_NUMBER"]


@pytest.mark.parametrize(
    "text",
    ["31.12.2026.{}", "log.31.12.2026.{}.txt", "20261231.{}.json", "Paid 2026-12-31.{} was used.", "Order 12345.{}"],
)
def test_a_card_after_a_date_or_an_id_and_a_dot_is_held(text):
    assert codes(text.format("4111111111111111")) == ["CARD_NUMBER"]


@pytest.mark.parametrize("separator", [" ", "\n", "\t", ", "])
def test_a_fraction_and_the_next_number_are_not_read_as_one_card(separator):
    """The fraction of the first and the "0" of the second pass the checksum together."""
    first = next(n for n in range(4 * 10**15, 5 * 10**15) if luhn_valid(f"{n}0"))
    assert codes(f"0.{first}{separator}0.25") == []


@pytest.mark.parametrize(
    "text",
    [
        "Order 1234567890123452 shipped.",
        f"Order {UNLISTED} shipped.",
        f"The discarded expert cardinal company {UNLISTED} accredited.",  # card words inside other words
        "Card of the month. " + "The order was sent on Monday from the depot. " + UNLISTED,  # too far away
        "Sent at 1767225600004.",  # milliseconds since 1970
        "ISBN 9780306406157.",
        "Years 1990 1991 1992 1999 in order.",
        f"Please discard {UNLISTED} today.",
        *(f"Ref {made_up(start, 16)}." for start in ("2205", "2721", "5900", "6305", "9791", "9793", "3094")),
        *(f"Ref {made_up(*spec)}." for spec in (("4", 14), ("37", 16), ("1", 14), ("1", 16), ("2200", 15))),
    ],
)
def test_an_unlisted_number_alone_is_not_held(text):
    assert codes(text) == []


@pytest.mark.parametrize("number", ["0.4111111111111111", "4.111111111111111", "-0.5555555555554444", "37.8282246310005"])
@pytest.mark.parametrize("text", ["rate {}", "{}, {}", "card score {}", "[{}]"])
def test_a_long_decimal_is_not_a_card(text, number):
    assert codes(text.format(number, number)) == []


@pytest.mark.parametrize("number", ["4111.1111.1111.1111", "411111111111.1111", "4111.11111111.1111", "3782.822463.10005"])
def test_dots_between_groups_are_not_a_decimal_point(number):
    assert codes(f"Use {number}, thanks.") == ["CARD_NUMBER"]


@pytest.mark.parametrize("start", ["6759", "2200", "60", "9792", "506099"])
def test_the_smaller_brands_do_not_count_beside_a_word_or_a_number(start):
    """Ids there often have these digits, and holding them would add false holds."""
    digits = made_up(start, 16)
    assert codes(f"Order{digits} and order-{digits} and {digits} 12/27") == []


def test_checksum_still_decides():
    for _, digits in NUMBERS:
        wrong = digits[:-1] + str((int(digits[-1]) + 1) % 10)
        assert codes(f"Card {wrong}") == []
