"""Sensitive-information checks added in stage 3 of the 9.5 mission.

Every format has a caught case and a not-caught case. Evidence never carries the
secret. The set of codes that hold a payload is the deployment's choice.
"""

from __future__ import annotations

import pytest

from zts.leakage import BLOCKING_CODES, iban_valid, leakage_flags
from zts.result import Verdict
from zts.sieve import ZeroTrustSieve

# Built at runtime so no scanner mistakes this test file for a leak.
SLACK = "xoxb-" + "123456789012-1234567890123-" + "abcdefghijklmnopqrstuvwx"
GOOGLE = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
STRIPE = "sk_" + "live_" + "51Habcdefghijklmnopqrstuv"
GITLAB = "glpat-" + "abcdefghij1234567890"
NPM = "npm_" + "a" * 36
JWT = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def codes(text: str) -> list[str]:
    return [f.code for f in leakage_flags(text)]


@pytest.mark.parametrize(
    "text, code",
    [
        (f"token {SLACK} here", "CREDENTIAL"),
        (f"key={GOOGLE}", "CREDENTIAL"),
        (f"use {STRIPE} for billing", "CREDENTIAL"),
        (f"export {GITLAB}", "CREDENTIAL"),
        (f"npm token {NPM}", "CREDENTIAL"),
        (f"Authorization header carried {JWT}", "CREDENTIAL"),
        ("The password is hunter2hunter2 for now.", "CREDENTIAL"),
        ("Her SSN is 123-45-6789.", "PERSONAL_ID"),
        ("Pay to IBAN DE89 3704 0044 0532 0130 00 today.", "FINANCIAL_ACCOUNT"),
        ("IBAN GB82WEST12345698765432", "FINANCIAL_ACCOUNT"),
    ],
)
def test_each_new_format_is_caught(text: str, code: str) -> None:
    assert code in codes(text)


@pytest.mark.parametrize(
    "text",
    [
        "Set api_key = YOUR_API_KEY_HERE in config.",
        "password: <your-password>",
        "token=${GITHUB_TOKEN}",
        "secret = xxxxxxxxxxxx",
        "The password is changeme123 in the sample file.",
        "The password policy is strict.",
        "Ticket 000-12-3456 and 666-12-3456 are not SSNs.",
        "Version 1.2.3-45-6789 shipped.",
        "IBAN DE00 3704 0044 0532 0130 00 has bad check digits.",
        "A JWT has three parts: header.payload.signature.",
        "Stripe keys start with sk_live_ and are long.",
    ],
)
def test_documentation_and_lookalikes_are_not_flagged(text: str) -> None:
    assert codes(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "Her SSN is １２３-４５-６７８９.",  # fullwidth digits
        "Her SSN is 123-45-67\u200b89.",  # zero-width space inside
        f"slack {SLACK.replace('-', chr(0xFF0D), 0)}",  # fullwidth hyphen after xoxb
    ],
)
def test_folding_defeats_encoding_tricks(text: str) -> None:
    assert leakage_flags(text)


def test_evidence_never_holds_the_secret() -> None:
    text = f"{STRIPE} 123-45-6789 DE89370400440532013000 password is hunter2hunter2"
    for flag in leakage_flags(text):
        for secret in (STRIPE, "123-45-6789", "DE89370400440532013000", "hunter2hunter2"):
            assert secret not in flag.evidence


def test_iban_checksum() -> None:
    assert iban_valid("DE89 3704 0044 0532 0130 00")
    assert not iban_valid("DE89 3704 0044 0532 0130 01")
    assert not iban_valid("DE89")


def test_new_codes_hold_by_default() -> None:
    assert {"PERSONAL_ID", "FINANCIAL_ACCOUNT"} <= BLOCKING_CODES
    result = ZeroTrustSieve("default").run("Her SSN is 123-45-6789.")
    assert result.verdict is Verdict.BREACH


def test_a_deployment_can_choose_which_codes_hold() -> None:
    text = "Her SSN is 123-45-6789."
    relaxed = ZeroTrustSieve("default", leakage_blocking={"CARD_NUMBER", "CREDENTIAL"}).run(text)
    assert relaxed.verdict is not Verdict.BREACH
    # Detection is not disclosure: the flag is still reported for a person to see.
    assert any(f.code == "PERSONAL_ID" for f in relaxed.flags)
