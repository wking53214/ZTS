"""Human escalation interface (stage 7 of the 9.5 mission)."""

from __future__ import annotations

import threading

import pytest

from zts.escalation import (
    EscalationError,
    EscalationQueue,
    ReviewDecision,
    ReviewState,
    ReviewVerdict,
)
from zts.inspection import artifact_digest

DIGEST = artifact_digest("the artifact")
OTHER = artifact_digest("other bytes")


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def queue(clock) -> EscalationQueue:
    q = EscalationQueue(clock)
    q.open("r1", DIGEST, ("high risk",), ttl_s=60)
    return q


def decision(did="d1", rid="r1", digest=DIGEST, reviewer="alice", verdict=ReviewVerdict.CLEAR):
    return ReviewDecision(did, rid, digest, reviewer, verdict, provenance="review-portal/7")


def test_a_new_request_is_pending_and_not_cleared(queue) -> None:
    assert queue.state("r1") is ReviewState.PENDING
    assert not queue.cleared("r1", DIGEST)


def test_silence_never_clears_it_expires(queue, clock) -> None:
    clock.now += 61
    assert queue.state("r1") is ReviewState.EXPIRED
    assert not queue.cleared("r1", DIGEST)


def test_a_decision_after_the_deadline_is_refused(queue, clock) -> None:
    clock.now += 61
    with pytest.raises(EscalationError, match="expired"):
        queue.decide(decision())
    assert queue.state("r1") is ReviewState.EXPIRED


def test_clear_with_a_named_reviewer(queue) -> None:
    assert queue.decide(decision()) is ReviewState.CLEARED
    assert queue.cleared("r1", DIGEST)
    assert any("cleared by alice" in entry for _, entry in queue.history("r1"))


def test_cleared_is_bound_to_the_exact_bytes(queue) -> None:
    queue.decide(decision())
    assert not queue.cleared("r1", OTHER)


def test_reject(queue) -> None:
    assert queue.decide(decision(verdict=ReviewVerdict.REJECT)) is ReviewState.REJECTED
    assert not queue.cleared("r1", DIGEST)


def test_a_decision_for_other_bytes_is_refused(queue) -> None:
    with pytest.raises(EscalationError, match="different artifact"):
        queue.decide(decision(digest=OTHER))
    assert queue.state("r1") is ReviewState.PENDING


def test_a_decision_without_a_reviewer_is_refused(queue) -> None:
    with pytest.raises(EscalationError, match="reviewer"):
        queue.decide(decision(reviewer="  "))


def test_a_replayed_decision_id_is_refused_everywhere(queue) -> None:
    queue.open("r2", DIGEST, (), ttl_s=60)
    queue.decide(decision(verdict=ReviewVerdict.REJECT))
    with pytest.raises(EscalationError, match="already used"):
        queue.decide(decision(rid="r2"))
    assert queue.state("r2") is ReviewState.PENDING


def test_a_settled_request_never_changes(queue) -> None:
    queue.decide(decision(verdict=ReviewVerdict.REJECT))
    with pytest.raises(EscalationError, match="rejected"):
        queue.decide(decision(did="d2"))
    assert queue.cancel("r1") is ReviewState.REJECTED


def test_cancel_wins_over_a_later_decision(queue) -> None:
    assert queue.cancel("r1", "withdrawn") is ReviewState.CANCELLED
    with pytest.raises(EscalationError, match="cancelled"):
        queue.decide(decision())
    assert not queue.cleared("r1", DIGEST)


def test_a_reused_request_id_or_bad_input_is_refused(queue) -> None:
    with pytest.raises(EscalationError):
        queue.open("r1", DIGEST, (), ttl_s=60)
    with pytest.raises(EscalationError):
        queue.open("r3", "not-a-digest", (), ttl_s=60)
    with pytest.raises(EscalationError):
        queue.open("r4", DIGEST, (), ttl_s=0)
    with pytest.raises(EscalationError):
        queue.open("", DIGEST, (), ttl_s=10)


def test_unknown_request(queue) -> None:
    assert not queue.cleared("nope", DIGEST)
    with pytest.raises(EscalationError):
        queue.state("nope")


def test_a_cancel_and_clear_race_has_one_winner() -> None:
    for _ in range(50):
        q = EscalationQueue()
        q.open("r", DIGEST, (), ttl_s=60)
        results: list[object] = []

        def clear(q: EscalationQueue = q, results: list[object] = results) -> None:
            try:
                results.append(q.decide(decision(rid="r")))
            except EscalationError as exc:
                results.append(exc)

        def cancel(q: EscalationQueue = q, results: list[object] = results) -> None:
            results.append(q.cancel("r"))

        t1 = threading.Thread(target=clear)
        t2 = threading.Thread(target=cancel)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        final = q.state("r")
        assert final in (ReviewState.CLEARED, ReviewState.CANCELLED)
        assert q.cleared("r", DIGEST) == (final is ReviewState.CLEARED)
