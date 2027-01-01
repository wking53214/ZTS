"""Human escalation: hand an uncertain or risky artifact to people outside ZTS.

ZTS does not own the review organization or its workflow. It keeps the state of each
review request and checks each decision the integrating system reports:

  * No implicit approval. A request starts PENDING and becomes CLEARED only when a
    decision naming a reviewer arrives. Silence, expiry and cancellation never clear.
  * The caller must hold the artifact while a request is pending: the tower does not
    read this queue. CLEARED is not a release either: it only means the review hold is lifted. Release still needs an Enforcer
    grant at G7.
  * Each decision is bound to the exact artifact (its SHA-256). A decision for other
    bytes is refused.
  * Each decision carries a one-time decision ID. A replayed ID is refused, on this
    request or any other.
  * A request expires at its deadline. Once settled (cleared, rejected, expired or
    cancelled) it never changes again.
  * Every change is kept in the request's history for audit.

The reviewer's identity and the decision's provenance are supplied by the integrating
system. ZTS records them; it does not authenticate the reviewer.

The queue is in memory and for one process. A deployment that needs reviews to survive
a restart, or to be shared, keeps this state in its own store.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import Enum


class ReviewState(Enum):
    PENDING = "pending"
    CLEARED = "cleared"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class ReviewVerdict(Enum):
    CLEAR = "clear"
    REJECT = "reject"


class EscalationError(Exception):
    """A request or decision the queue refuses. The message says why."""


@dataclass(frozen=True)
class ReviewDecision:
    decision_id: str
    request_id: str
    artifact_sha256: str
    reviewer_id: str
    verdict: ReviewVerdict
    provenance: str = ""


@dataclass
class ReviewRequest:
    request_id: str
    artifact_sha256: str
    reasons: tuple[str, ...]
    created_at: float
    expires_at: float
    state: ReviewState = ReviewState.PENDING
    decision: ReviewDecision | None = None
    history: list[tuple[float, str]] = field(default_factory=list)


_SETTLED = frozenset({ReviewState.CLEARED, ReviewState.REJECTED, ReviewState.EXPIRED, ReviewState.CANCELLED})


def _hex64(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


class EscalationQueue:
    """Review requests and their decisions, with every rule above enforced."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._requests: dict[str, ReviewRequest] = {}
        self._used_decisions: set[str] = set()

    def open(self, request_id: str, artifact_sha256: str, reasons: tuple[str, ...], ttl_s: float) -> ReviewRequest:
        """Open a PENDING request. Refuses a reused request ID, a bad digest or a bad lifetime."""
        if not request_id:
            raise EscalationError("request_id is empty")
        if not _hex64(artifact_sha256):
            raise EscalationError("artifact_sha256 must be 64 lowercase hex characters")
        if not (isinstance(ttl_s, (int, float)) and 0 < ttl_s < float("inf")):
            raise EscalationError("ttl_s must be a positive number")
        with self._lock:
            if request_id in self._requests:
                raise EscalationError(f"request {request_id!r} already exists")
            now = self._clock()
            req = ReviewRequest(request_id, artifact_sha256, tuple(reasons), now, now + ttl_s)
            req.history.append((now, "opened"))
            self._requests[request_id] = req
            return replace(req, history=list(req.history))

    def _expire(self, req: ReviewRequest, now: float) -> None:
        if req.state is ReviewState.PENDING and now >= req.expires_at:
            req.state = ReviewState.EXPIRED
            req.history.append((now, "expired"))

    def state(self, request_id: str) -> ReviewState:
        with self._lock:
            req = self._get(request_id)
            self._expire(req, self._clock())
            return req.state

    def _get(self, request_id: str) -> ReviewRequest:
        req = self._requests.get(request_id)
        if req is None:
            raise EscalationError(f"unknown request {request_id!r}")
        return req

    def decide(self, decision: ReviewDecision) -> ReviewState:
        """Apply a reviewer's decision. Every refusal raises EscalationError and changes nothing,
        except that a decision arriving after the deadline leaves the request EXPIRED."""
        if not isinstance(decision.verdict, ReviewVerdict):
            raise EscalationError("verdict must be a ReviewVerdict")
        if not decision.decision_id:
            raise EscalationError("decision_id is empty")
        if not decision.reviewer_id.strip():
            raise EscalationError("a decision must name its reviewer")
        with self._lock:
            req = self._get(decision.request_id)
            now = self._clock()
            self._expire(req, now)
            if decision.decision_id in self._used_decisions:
                req.history.append((now, f"refused replayed decision {decision.decision_id!r}"))
                raise EscalationError(f"decision {decision.decision_id!r} was already used")
            if req.state in _SETTLED:
                req.history.append((now, f"refused decision on a {req.state.value} request"))
                raise EscalationError(f"request {req.request_id!r} is {req.state.value}")
            if decision.artifact_sha256 != req.artifact_sha256:
                req.history.append((now, "refused decision for a different artifact"))
                raise EscalationError("decision is for a different artifact")
            self._used_decisions.add(decision.decision_id)
            req.decision = decision
            req.state = ReviewState.CLEARED if decision.verdict is ReviewVerdict.CLEAR else ReviewState.REJECTED
            req.history.append((now, f"{req.state.value} by {decision.reviewer_id}"))
            return req.state

    def cancel(self, request_id: str, reason: str = "") -> ReviewState:
        """Cancel a pending request. A settled request is left as it is."""
        with self._lock:
            req = self._get(request_id)
            now = self._clock()
            self._expire(req, now)
            if req.state is ReviewState.PENDING:
                req.state = ReviewState.CANCELLED
                req.history.append((now, f"cancelled: {reason}".rstrip(": ")))
            return req.state

    def cleared(self, request_id: str, artifact_sha256: str) -> bool:
        """True only for a CLEARED request about exactly these bytes. Not a release authorization."""
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                return False
            self._expire(req, self._clock())
            return req.state is ReviewState.CLEARED and req.artifact_sha256 == artifact_sha256

    def history(self, request_id: str) -> tuple[tuple[float, str], ...]:
        with self._lock:
            return tuple(self._get(request_id).history)


__all__ = [
    "EscalationError",
    "EscalationQueue",
    "ReviewDecision",
    "ReviewRequest",
    "ReviewState",
    "ReviewVerdict",
]
