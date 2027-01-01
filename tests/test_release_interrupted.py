"""A release whose waiting thread is interrupted, and adapters that raise more than an Exception.

The rule under test: once the caller has been told "not delivered", nothing may deliver, and every
attempt leaves a final record. Real tower, real Enforcer, real CNS, real durable ledger.
"""

from __future__ import annotations

import asyncio
import contextlib
import signal
import threading
import time

import pytest
from release_kit import TEXT, Sink, build, request, static_grant, tap_entries

from zts import EnforcerReleaseGate, ReleaseState
from zts.dashboard import TelemetryDashboard
from zts.ops import FAIL, PASS, check_configuration


class TimeLimit(Exception):
    """What a job runner's soft time limit is: an Exception raised by a signal handler in the main thread."""


@contextlib.contextmanager
def alarm(stack, exc):
    """Raise `exc` in this thread once the status source is being asked, and hold its answer until the caller is back."""
    back, asked = threading.Event(), []

    def on_call():
        asked.append(1)
        if len(asked) == 1:
            signal.pthread_kill(threading.main_thread().ident, signal.SIGALRM)
            back.wait(10)

    def handler(*_):
        raise exc("stop waiting")

    stack.status.on_call = on_call
    old = signal.signal(signal.SIGALRM, handler)
    try:
        yield back
    finally:
        back.set()
        signal.signal(signal.SIGALRM, old)


def settle(stack, entries=0):
    """Wait for the worker thread left behind to finish."""
    deadline = time.monotonic() + 5
    while any("runner" in t.name for t in threading.enumerate()) and time.monotonic() < deadline:
        time.sleep(0.01)


def statuses(stack):
    return [e.status for e in tap_entries(stack)]


@pytest.mark.parametrize("exc", [TimeLimit, KeyboardInterrupt, SystemExit])
def test_an_interrupted_wait_never_delivers_later(tmp_path, exc):
    s = build(tmp_path, gate_timeout=10.0)
    result = None
    with alarm(s, exc) as back:
        try:
            result = s.tower.enforce(TEXT, release=request(s))
        except (KeyboardInterrupt, SystemExit) as raised:
            assert type(raised) is exc
        back.set()
        settle(s)
    assert s.sink.calls == []
    assert statuses(s) == ["ATTEMPT", "HELD"]
    last = tap_entries(s)[-1].extra
    assert last["reason_code"] == "RELEASE_INTERRUPTED" and last["grant_state"] == "unknown"
    assert s.tower.metrics.snapshot()["total"] == 1
    assert s.tower.metrics.snapshot()["unclassified_denials"] == 0
    if exc is TimeLimit:
        assert result.release_outcome == ReleaseState.DENIED and result.output == ""
    else:
        assert result is None


def test_a_retry_after_an_interrupted_wait_delivers_once(tmp_path):
    s = build(tmp_path, gate_timeout=10.0)
    with alarm(s, TimeLimit) as back:
        assert s.tower.enforce(TEXT, release=request(s, "rel-1")).released is False
        back.set()
        assert s.tower.enforce(TEXT, release=request(s, "rel-2")).released is True
        settle(s)
    assert len(s.sink.calls) == 1


@pytest.mark.parametrize("timeout", [float("inf"), float("nan"), 1e10, 0, -1])
def test_a_gate_timeout_that_no_wait_can_take_is_refused(tmp_path, timeout):
    """Event.wait raises on these, so every release was denied and then delivered."""
    with pytest.raises(ValueError, match="timeout"):
        build(tmp_path, gate_timeout=timeout)


@pytest.mark.parametrize("gate_timeout", [None, 5.0])
@pytest.mark.parametrize("exc", [asyncio.CancelledError, GeneratorExit, KeyboardInterrupt, SystemExit])
def test_whatever_the_sink_raises_the_outcome_is_recorded(tmp_path, exc, gate_timeout):
    got = []

    def sink(output, signature):
        got.append(output)
        raise exc("x")

    s = build(tmp_path, sink=sink, gate_timeout=gate_timeout)
    stops = gate_timeout is None and exc in (KeyboardInterrupt, SystemExit)
    if stops:  # raised in the caller's own thread: the program is being told to stop
        with pytest.raises(exc):
            s.tower.enforce(TEXT, release=request(s))
    else:
        r = s.tower.enforce(TEXT, release=request(s))
        assert r.release_outcome == ReleaseState.DELIVERY_UNKNOWN and r.output == "" and r.audit_durable is True
    assert got == [TEXT]
    assert statuses(s) == ["ATTEMPT", "RELEASING", "UNCONFIRMED"]
    assert tap_entries(s)[-1].extra["grant_state"] == "spent"
    assert s.tower.metrics.snapshot()["delivery_unknown"] == 1


@pytest.mark.parametrize("gate_timeout", [None, 5.0])
@pytest.mark.parametrize("where", ["provider", "verifier", "status", "store", "confirmer"])
def test_a_cancelled_error_from_an_adapter_is_that_adapter_failing(tmp_path, where, gate_timeout):
    """An adapter that uses asyncio inside can raise it although nobody cancelled the release."""

    def boom(*args, **kwargs):
        raise asyncio.CancelledError

    s = build(tmp_path, gate_timeout=gate_timeout, **({"confirmer": boom} if where == "confirmer" else {}))
    req = request(s, provider=boom) if where == "provider" else request(s)
    if where == "verifier":
        s.verifier.verify_and_decode = boom
    elif where == "status":
        s.status.on_call = boom
    elif where == "store":
        s.store.consume = boom
    r = s.tower.enforce(TEXT, release=req)
    assert r.released is False and r.output == ""
    assert statuses(s)[-1] == ("UNCONFIRMED" if where == "confirmer" else "HELD")
    assert len(s.sink.calls) == (1 if where == "confirmer" else 0)
    assert s.tower.metrics.snapshot()["total"] == 1


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit])
def test_a_stop_while_confirming_is_recorded_and_passed_on(tmp_path, exc):
    def confirmer(release_id, digest):
        raise exc

    s = build(tmp_path, confirmer=confirmer, confirm_timeout=None)
    with pytest.raises(exc):
        s.tower.enforce(TEXT, release=request(s))
    assert statuses(s) == ["ATTEMPT", "RELEASING", "UNCONFIRMED"] and len(s.sink.calls) == 1
    assert s.tower.metrics.snapshot()["delivery_unknown"] == 1


# ------------------------------------------------------------------ what the record says


def test_a_replayed_grant_is_reported_spent(tmp_path):
    s = build(tmp_path)
    grant = static_grant(s)
    assert s.tower.enforce(TEXT, release=request(s, proof=grant)).released
    again = s.tower.enforce(TEXT, release=request(s, proof=grant))
    assert again.reason_code == "GRANT_REPLAYED" and again.authorization["grant_state"] == "spent"


def test_the_record_names_what_was_authorized_not_what_the_request_says_later(tmp_path):
    s = build(tmp_path)
    req = request(s)
    scope, release_id = req.scope, req.release_id

    def confirmer(rid, digest):
        object.__setattr__(req, "scope", "somewhere-else")
        object.__setattr__(req, "release_id", "another-id")
        return True

    class Changing(Sink):
        def __call__(self, output, signature):
            confirmer("", "")
            super().__call__(output, signature)

    s2 = build(tmp_path / "b", sink=Changing()) if (tmp_path / "b").mkdir() is None else None
    req = request(s2)
    r = s2.tower.enforce(TEXT, release=req)
    assert req.scope == "somewhere-else"
    assert r.released and (r.release_id, r.authorization["scope"]) == (release_id, scope)
    assert (tap_entries(s2)[-1].extra["release_id"], tap_entries(s2)[-1].extra["scope"]) == (release_id, scope)


def test_a_lost_final_entry_is_counted_and_never_called_durable(tmp_path):
    def sink(output, signature):
        raise OSError("receiver down")

    s = build(tmp_path, sink=sink)
    log = s.tower.ledger.log

    def failing(layer, status, *args, **kwargs):
        if status == "UNCONFIRMED":
            raise OSError("disk full")
        return log(layer, status, *args, **kwargs)

    s.tower.ledger.log = failing
    r = s.tower.enforce(TEXT, release=request(s))
    assert r.release_outcome == ReleaseState.DELIVERY_UNKNOWN
    assert r.audit_durable is False and r.authorization["ledger_durable"] is False
    assert s.tower.metrics.snapshot()["audit_write_failures"] == 1


def test_a_failing_dashboard_does_not_hide_a_delivery(tmp_path):
    class Broken(TelemetryDashboard):
        def record(self, outcome):
            raise RuntimeError("display gone")

    s = build(tmp_path, dashboard=Broken())
    r = s.tower.enforce(TEXT, release=request(s))
    assert r.release_outcome == ReleaseState.DELIVERED
    assert s.tower.metrics.snapshot()["observer_errors"] == 1 and s.tower.metrics.snapshot()["total"] == 1


# ------------------------------------------------------------------ readiness and seals


def gate_check(tower):
    return next(c for c in check_configuration(tower) if c.name == "enforcer_gate")


def test_readiness_passes_only_the_real_gate_around_the_real_enforcer(tmp_path):
    s = build(tmp_path)
    assert gate_check(s.tower).status == PASS

    class SaysYes:
        """Has an execute(), so the gate accepts it. Asks nobody."""

        def execute(self, envelope, proof, action):
            return action()

    class DuckGate:
        policy_version, timeout, enforcer = "p", 1.0, s.enforcer

    for gate in (EnforcerReleaseGate(SaysYes(), policy_version="p"), DuckGate()):
        object.__setattr__(s.tower, "release_gate", gate)
        assert gate_check(s.tower).status == FAIL


@pytest.mark.parametrize("name", ["timeout", "identity_verifier", "_reask", "_sealed"])
def test_a_built_gate_refuses_to_lose_a_check(tmp_path, name):
    s = build(tmp_path, reask_status=True)
    with pytest.raises(AttributeError, match="fixed after construction"):
        setattr(s.tower.release_gate, name, None)
