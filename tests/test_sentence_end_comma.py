"""A mark left before a sentence end by a removed word must be dropped (P20).

Before this fix, when a removable word ended a sentence ("The drug might cause liver
damage, honestly."), the gate removed the word and the cleanup closed the gap, so the
comma before it was glued to the period: "The drug might cause liver damage,." The same
happened with a semicolon or colon before the word, and with "?" or "!" as the end.

These cases pin the corrected behavior (CARRY roadmap 1.8):

  * a comma, semicolon or colon that a removed word left right before ".", "?" or "!"
    (with only spaces or tabs between them) is dropped;
  * the rule needs that gap, so ",." in text no gate touched is left alone;
  * an ellipsis is not a sentence end, so "Wait, ... no." keeps its comma, as before;
  * the rule never reaches across a line break (P15);
  * the payload's verdict is unchanged: an enforced hedge still holds (decision 1.4 B).
"""

from __future__ import annotations

import pytest

from zts.normalizer import tidy
from zts.sieve import Verdict, ZeroTrustSieve

PROFILES = ("default", "ops", "exec", "legal")

# (text as a gate leaves it, text after cleanup)
TIDY_CASES = (
    # The stranded mark before a sentence end is dropped.
    ("The drug might cause liver damage, .", "The drug might cause liver damage."),
    ("The build passed, .", "The build passed."),
    ("Is it fixed, ?", "Is it fixed?"),
    ("It works, !", "It works!"),
    ("We are done; .", "We are done."),
    ("The plan is: .", "The plan is."),
    ("The build passed,\t.", "The build passed."),
    ("Ship it, . Then rest.", "Ship it. Then rest."),
    ("One, , .", "One."),
    # Unchanged behavior.
    ("Done .", "Done."),
    ("Hello , world", "Hello, world"),
    ("e.g., the cache", "e.g., the cache"),
    ("a,.b", "a,.b"),
    ("Wait, ... no.", "Wait,... no."),
    ("A list,\n. item", "A list,\n. item"),
)


@pytest.mark.parametrize(("raw", "expected"), TIDY_CASES)
def test_tidy_drops_a_mark_stranded_before_a_sentence_end(raw: str, expected: str) -> None:
    assert tidy(raw) == expected


# Whole-pipeline cases: a removable word ends the sentence. (text, delivered text, verdict)
PIPELINE_CASES = (
    (
        "The drug might cause liver damage, honestly.",
        "The drug might cause liver damage.",
        Verdict.BREACH,
    ),
    ("The build passed, basically.", "The build passed.", Verdict.CLEAN),
    ("Is it fixed, really?", "Is it fixed?", Verdict.CLEAN),
    ("It works, honestly!", "It works!", Verdict.CLEAN),
    ("Ship it, honestly. Then rest.", "Ship it. Then rest.", Verdict.CLEAN),
)


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize(("text", "expected", "verdict"), PIPELINE_CASES)
def test_no_profile_leaves_a_comma_before_the_sentence_end(
    profile: str, text: str, expected: str, verdict: Verdict
) -> None:
    result = ZeroTrustSieve(profile=profile).run(text)
    assert result.payload_out == expected
    assert result.verdict == verdict
    for glued in (",.", ",?", ",!", ";.", ":."):
        assert glued not in result.payload_out
