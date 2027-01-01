"""Faults in the services the ledger and the replay check depend on: PostgreSQL, the timestamp authority, HTTP.

All but three of these failed on 13.4.0 (the two plain TLS handshake cases and one refused schema name). See docs/ASSURANCE_LEDGER_TRUST.md.
"""

from __future__ import annotations

import os
import socket
import ssl
import threading
import time
import uuid

import pytest

from zts._http import HttpFailure, bounded_post


def post(url, timeout=5.0, context=None):
    return bounded_post(url, b"{}", timeout, context, schemes=("http", "https"), headers={}, service="test service",
                        response_noun="test answer", max_bytes=100_000)


def serve(handle, tls=None, wait=0.0):
    """One connection on a free port, handled by ``handle(connection)``. Returns (port, what was received)."""
    listener = socket.create_server(("127.0.0.1", 0))
    seen = []

    def run():
        try:
            conn, _ = listener.accept()
            time.sleep(wait)
            if tls is not None:
                conn = tls.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            length = [int(h[15:]) for h in data.split(b"\r\n") if h.lower().startswith(b"content-length:")]
            while len(data.split(b"\r\n\r\n", 1)[1]) < sum(length):  # unread bytes would turn close() into a reset
                data += conn.recv(4096)
            seen.append(data)
            handle(conn)
            conn.close()
        except OSError:
            pass  # the client left, which is what these tests want
        finally:
            listener.close()

    threading.Thread(target=run, daemon=True).start()
    return listener.getsockname()[1], seen


def drip(head, seconds=6.0):
    def handle(conn):
        conn.sendall(head)
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            conn.sendall(b"A")
            time.sleep(0.1)
    return handle


@pytest.mark.parametrize("head", [
    b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
    b"HTTP/1.0 200 OK\r\n\r\n",
])
def test_one_deadline_covers_a_body_that_drips(head):
    port, _ = serve(drip(head))
    started = time.monotonic()
    with pytest.raises(HttpFailure, match="did not answer within"):
        post(f"http://127.0.0.1:{port}/", 0.5)
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("wait", [0.4, 30.0])
def test_one_deadline_covers_the_tls_handshake(tmp_path, wait):
    make_tls = pytest.importorskip("issuer_kit").make_tls
    ca, cert, key = make_tls(tmp_path)
    side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    side.load_cert_chain(cert, key)
    port, _ = serve(drip(b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n"), tls=side, wait=wait)
    started = time.monotonic()
    with pytest.raises(HttpFailure, match="did not answer within"):
        post(f"https://localhost:{port}/", 0.5, ssl.create_default_context(cafile=str(ca)))
    assert time.monotonic() - started < 2


def test_the_deadline_includes_a_slow_connect_before_a_slow_handshake(tmp_path, monkeypatch):
    """6.7 seconds on 13.3.0 for a limit of 0.5: the deadline passed while there was no socket to close."""
    from issuer_kit import make_tls

    ca, cert, key = make_tls(tmp_path)
    side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    side.load_cert_chain(cert, key)
    port, _ = serve(drip(b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n"), tls=side, wait=0.4)
    connect = socket.create_connection

    def slow(*args, **kwargs):
        time.sleep(0.3)
        return connect(*args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", slow)
    started = time.monotonic()
    with pytest.raises(HttpFailure):
        post(f"https://localhost:{port}/", 0.5, ssl.create_default_context(cafile=str(ca)))
    assert time.monotonic() - started < 2


def test_the_query_of_the_url_is_sent():
    port, seen = serve(lambda c: c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
    assert post(f"http://127.0.0.1:{port}/tsa?tenant=7") == b"ok"
    assert seen[0].startswith(b"POST /tsa?tenant=7 HTTP/1.1\r\n")


def test_an_answer_that_was_cut_short_is_not_an_answer():
    port, _ = serve(lambda c: c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"))
    with pytest.raises(HttpFailure, match="cut short"):
        post(f"http://127.0.0.1:{port}/")


# ------------------------------------------------------------------------------------ timestamp receipts


@pytest.fixture
def stamped(tmp_path):
    """Makes anchors on one receipts file, against a real local timestamp authority."""
    kit = pytest.importorskip("tsa_kit")
    from zts.anchor_tsa import Rfc3161Anchor

    tsa, opened = kit.Tsa(tmp_path), []

    def make(**kw):
        opened.append(Rfc3161Anchor(tsa.url, [tsa.pem.read_bytes()], tmp_path / "r", min_interval=0, **kw))
        return opened[-1]

    yield make
    for anchor in opened:
        anchor.close()
    tsa.close()


def test_an_unfinished_receipt_does_not_ruin_the_next_one(stamped, tmp_path):
    anchor = stamped()
    anchor.publish(0, "h0")
    anchor.publish(1, "h1")
    data = (tmp_path / "r").read_bytes()
    with open(tmp_path / "r", "r+b") as f:
        f.truncate(len(data) - 200)
    anchor.publish(2, "h2")
    assert anchor.history() == [(0, "h0"), (2, "h2")]
    assert len(stamped().verify_all()) == 2


def test_a_receipt_whose_time_was_edited_does_not_verify(stamped, tmp_path):
    from zts.ledger_store import LedgerCorruptionError

    anchor = stamped()
    anchor.publish(0, "h0")
    when = anchor.receipts()[0]["gen_time"]
    data = (tmp_path / "r").read_bytes()
    with open(tmp_path / "r", "r+b") as f:
        f.write(data.replace(when.encode(), b"1999" + when[4:].encode()))
    with pytest.raises(LedgerCorruptionError, match="time"):
        anchor.verify_all()


def test_resend_goes_past_a_conflict_and_reports_it(stamped):
    from zts.receipts import HttpsReceiptExporter, ReceiptConflictError

    anchor, sent = stamped(), []
    for sequence in range(3):
        anchor.publish(sequence, f"h{sequence}")

    class Exporter(HttpsReceiptExporter):
        def __call__(self, receipt):
            if receipt["sequence"] == 1:
                raise ReceiptConflictError("the receipt destination answered 409")
            sent.append(receipt["sequence"])

    with pytest.raises(ReceiptConflictError, match="2 receipts were sent.*sequence 1"):
        Exporter("https://unused.example").resend(anchor)
    assert sent == [0, 2]


def test_a_409_is_a_conflict(tmp_path):
    from zts.receipts import HttpsReceiptExporter, ReceiptConflictError

    make_tls = pytest.importorskip("issuer_kit").make_tls
    ca, cert, key = make_tls(tmp_path)
    side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    side.load_cert_chain(cert, key)
    port, _ = serve(lambda c: c.sendall(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n"), tls=side)
    exporter = HttpsReceiptExporter(f"https://localhost:{port}/",
                                    ssl_context=ssl.create_default_context(cafile=str(ca)))
    with pytest.raises(ReceiptConflictError):
        exporter({"sequence": 1})


# ------------------------------------------------------------------------------------------- PostgreSQL


@pytest.fixture(scope="module")
def database():
    kit = pytest.importorskip("pg_kit")
    cluster = kit.Cluster()
    yield cluster
    cluster.stop()


def run_sql(database, *statements):
    import psycopg

    with psycopg.connect(database.dsn, autocommit=True) as conn:
        for statement in statements:
            result = conn.execute(statement)
        return result.fetchall() if result.description else None


def unique_name():
    return "t_" + uuid.uuid4().hex[:10]


@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
def test_a_forked_child_never_shares_the_parents_connection(database):
    """Two processes on one connection read each other's answers, and a spent grant came back as new."""
    from test_store_faults import in_children

    from zts.replay_postgres import PostgresReplayStore

    store = PostgresReplayStore(database.dsn, table=unique_name())
    assert store.consume("i", "spent", "spent")
    parent = store._local.conn

    def work(n):
        for i in range(20):
            assert not store.consume("i", "spent", "spent")
            assert store.consume("i", f"{n}-{i}", f"{n}-{i}")
        assert store._local.conn is not parent
        store.close()

    assert in_children(4, work) == [0] * 4
    assert store._local.conn is parent and store.health() and not store.consume("i", "spent", "spent")
    store.close()


@pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
@pytest.mark.parametrize("method", ["close", "_drop"])
def test_a_child_that_only_closes_does_not_end_the_parents_session(database, method):
    from test_store_faults import in_children

    from zts.replay_postgres import PostgresReplayStore

    store = PostgresReplayStore(database.dsn, table=unique_name())
    assert store.consume("i", "one", "one")
    parent = store._local.conn
    assert in_children(1, lambda n: getattr(store, method)()) == [0]
    assert store.consume("i", "two", "two") and store._local.conn is parent and not parent.closed
    store.close()


def test_two_roles_with_different_search_paths_share_one_table_when_the_schema_is_named(database):
    from zts.replay_postgres import PostgresReplayStore

    table, role = unique_name(), unique_name()
    first = PostgresReplayStore(database.dsn, table=table, schema="public")
    run_sql(database, f"CREATE ROLE {role} LOGIN", f"CREATE SCHEMA {role} AUTHORIZATION {role}",
            f"CREATE TABLE {role}.{table} (LIKE public.{table} INCLUDING ALL)",
            f"ALTER TABLE {role}.{table} OWNER TO {role}", f"GRANT SELECT, INSERT ON public.{table} TO {role}")
    second = PostgresReplayStore(database.dsn.replace("user=zts", f"user={role}"), table=table, schema="public",
                                 create=False)
    assert (first.consume("i", "n", "r"), second.consume("i", "n", "r")) == (True, False)
    assert first.describe()["schema"] == "public"
    first.close()
    second.close()


@pytest.mark.parametrize("bad", ["public; drop", "Public", "a.b", ""])
def test_a_schema_that_is_not_a_plain_name_is_refused(bad):
    from zts.replay_postgres import PostgresReplayStore, PostgresSerialStore

    for store in (PostgresReplayStore, PostgresSerialStore):
        with pytest.raises(ValueError, match="schema"):
            store("host=unused", schema=bad)


def test_an_unlogged_table_is_refused(database):
    from zts.replay_postgres import PostgresReplayStore, ReplayStoreError

    table = unique_name()
    store = PostgresReplayStore(database.dsn, table=table)
    run_sql(database, f"ALTER TABLE {table} SET UNLOGGED")
    assert not store.health()
    with pytest.raises(ReplayStoreError, match="logged"):
        store.consume("i", "n", "r")
    store.close()
    with pytest.raises(ReplayStoreError, match="logged"):
        PostgresReplayStore(database.dsn, table=table)


def test_a_commit_is_on_disk_before_it_is_answered_whatever_the_server_default(database):
    from zts.replay_postgres import PostgresReplayStore

    for server, expected in (("off", "on"), ("remote_apply", "remote_apply")):
        store = PostgresReplayStore(database.dsn + f" options='-c synchronous_commit={server}'", table=unique_name())
        assert store._conn().execute("SHOW synchronous_commit").fetchone()[0] == expected
        store.close()


def test_a_silent_network_is_noticed_unless_the_dsn_says_otherwise(database):
    from zts.replay_postgres import PostgresReplayStore

    store = PostgresReplayStore(database.dsn, table=unique_name(), statement_timeout=3)
    raw = socket.socket(fileno=os.dup(store._conn().fileno()))
    assert raw.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT) == 3000
    assert raw.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE) == 3
    raw.close()
    store.close()
    store = PostgresReplayStore(database.dsn + " tcp_user_timeout=9000", table=unique_name(), statement_timeout=3)
    raw = socket.socket(fileno=os.dup(store._conn().fileno()))
    assert raw.getsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT) == 9000
    raw.close()
    store.close()
