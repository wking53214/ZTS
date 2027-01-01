"""A shared, durable replay store on PostgreSQL, for Enforcer's ``ReplayStore`` seam.

Enforcer's own SQLite store is atomic on one host. When several hosts can release, they
must consume grants from one place. This store uses a single table with two uniqueness
constraints, ``(issuer_id, nonce)`` and ``request_id``, and one statement::

    INSERT ... ON CONFLICT DO NOTHING

The database serializes concurrent inserts of the same key, so exactly one caller sees
``rowcount == 1``. That caller is the one allowed to release. Every other caller gets
False, whichever constraint they collided on.

Failure semantics. Any database error closes the connection and is re-raised, so Enforcer
denies the release (``REPLAY_STORE_ERROR``). There is deliberately no retry: if an INSERT
committed and its answer was lost, a retry would see a conflict and answer False, which
denies a release that may be legitimate, and that is the safe direction. The next call
opens a fresh connection.

What this does not provide, so nothing downstream claims more:

  * Durability beyond the database's own. A commit that is acknowledged by a primary and
    lost in a failover to an asynchronous replica forgets a spent grant. Use synchronous
    replication (or no failover) if that matters; this module cannot see your topology.
  * Protection of the database. Anyone who can delete rows can re-open grants. Give the
    release hosts INSERT and SELECT (and DELETE only for the pruning role).
  * Transport security. Put ``sslmode=verify-full`` in the DSN. ``describe()`` reports it.

Name the schema. Without ``schema=`` the table name is looked up through each connection's ``search_path``,
so two hosts whose roles have different paths can end up with two tables, and a grant could be used once
in each. Give every release host the same ``schema=`` (``describe()`` reports it), and do not let the
release role create schemas or tables.

Constraints are checked where they are used. The two uniqueness constraints are the whole safety
argument, so ``consume`` confirms on every call that the table it is about to write to still has
them, and refuses (a denial, ``REPLAY_STORE_ERROR``) if not. A table that already exists without them is
refused when the store is built. The check and the insert are two statements, so someone who drops a
constraint in the microseconds between them still wins one race; that needs database DDL rights, which
is the same power as deleting the rows. Give release hosts no such rights.

Retention. ``prune()`` deletes only rows whose recorded grant expiry is older than a grace
period, judged by the DATABASE's clock, so a pruning host with a fast clock cannot delete a live
grant. The grace period has a floor (``MIN_GRACE``). It must still exceed the clock difference between
the database and every release host, so keep clocks within seconds. Rows with no recorded expiry
are never pruned. Enforcer passes the expiry only from the release that adds it; older Enforcer
releases leave it empty.

Needs ``pip install 'zts[replay-postgres] @ git+https://github.com/wking53214/ZTS.git@main'``.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

# The table name is interpolated into SQL (identifiers cannot be bound). It is accepted only if it matches
# this strict pattern, checked once in the constructor, so no caller-supplied text reaches a query.
_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
#: The shortest grace period ``prune`` accepts: well above Enforcer's clock-skew allowance (5 s by default).
MIN_GRACE = timedelta(seconds=30)


class ReplayStoreError(RuntimeError):
    """The replay store could not be reached or did not answer. Enforcer treats it as a denial."""


def _close_quietly(conn: Any) -> None:
    try:
        conn.close()
    except Exception:  # nosec B110  # noqa: BLE001
        pass  # closing a dead connection may fail; nothing depends on it


#: Connections a forked child inherited. Kept, never used and never closed here: closing one would end the
#: parent's session, and letting it be collected could do the same.
_INHERITED: list[Any] = []


def _psycopg() -> Any:
    try:
        import psycopg
    except ImportError as exc:
        raise ReplayStoreError("psycopg is required for the PostgreSQL replay store") from exc
    return psycopg


def _qualified(schema: str | None, table: str) -> str:
    """``table``, or ``schema.table``, accepted only as plain lowercase identifiers: it goes into SQL."""
    if not _IDENT.fullmatch(table):
        raise ValueError("table must be a lowercase SQL identifier")
    if schema is None:
        return table
    if not _IDENT.fullmatch(schema):
        raise ValueError("schema must be a lowercase SQL identifier")
    return f"{schema}.{table}"


class PostgresReplayStore:
    """Enforcer ``ReplayStore`` over PostgreSQL. One connection per thread, autocommit.

    ``close()`` closes every connection the store opened, on every thread. A connection whose thread has
    ended is closed the next time the store opens a connection, so short-lived threads do not pile up
    open connections. A forked child never uses a connection its parent opened (two processes on one
    connection read each other's answers); it opens its own. Call ``close()`` only once releases have finished (the tower's own close waits for
    them): a release still using a connection it closes fails, and a failure is a denial.
    """

    durable = True
    shared = True

    def __init__(
        self,
        dsn: str | None = None,
        *,
        connect: Callable[[], Any] | None = None,
        table: str = "zts_consumed_grants",
        schema: str | None = None,
        statement_timeout: float = 5.0,
        create: bool = True,
    ) -> None:
        if (dsn is None) == (connect is None):
            raise ValueError("give exactly one of dsn or connect")
        table = _qualified(schema, table)
        if not isinstance(statement_timeout, (int, float)) or statement_timeout <= 0:
            raise ValueError("statement_timeout must be a positive number of seconds")
        self._dsn, self._connect_fn, self._table = dsn, connect, table
        self._schema = schema
        self._timeout_ms = int(statement_timeout * 1000)
        self._pid = os.getpid()
        self._local = threading.local()
        self._open_lock = threading.Lock()
        self._open: list[tuple[threading.Thread, Any]] = []  # every connection still open, and its thread
        if create:
            try:
                self.ensure_schema()
            except BaseException:
                self.close()  # a store that refuses to be built must not keep the connection it opened
                raise

    # ------------------------------------------------------------------ connections

    def _leave_the_parents_connections(self) -> None:
        if self._pid != os.getpid():
            _INHERITED.append((self._local, self._open))
            self._local, self._open, self._open_lock = threading.local(), [], threading.Lock()
            self._pid = os.getpid()

    def _dsn_options(self, psycopg: Any) -> dict[str, Any]:
        """Limits for a network that goes silent, which ``statement_timeout`` (kept by the server) cannot see.

        A setting the DSN already has is left alone.
        """
        given = psycopg.conninfo.conninfo_to_dict(self._dsn)
        seconds = max(1, self._timeout_ms // 1000)
        wanted = {"connect_timeout": seconds, "tcp_user_timeout": self._timeout_ms, "keepalives_idle": seconds,
                  "keepalives_interval": seconds, "keepalives_count": 2}
        return {name: value for name, value in wanted.items() if name not in given}

    def _conn(self) -> Any:
        self._leave_the_parents_connections()
        conn = getattr(self._local, "conn", None)
        if conn is not None and not conn.closed:
            return conn
        psycopg = _psycopg()
        conn = None
        try:
            conn = self._connect_fn() if self._connect_fn else psycopg.connect(
                self._dsn, autocommit=True, **self._dsn_options(psycopg))
            conn.autocommit = True
            conn.execute(f"SET statement_timeout = {self._timeout_ms}")
            # With it off, a commit is answered before it is on disk, and a server crash forgets a spent grant.
            conn.execute("SELECT set_config('synchronous_commit', 'on', false) "
                         "WHERE current_setting('synchronous_commit') = 'off'")
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            if conn is not None:
                _close_quietly(conn)  # connected, but could not be set up: do not leave it open
            raise ReplayStoreError(f"cannot connect to the replay database: {type(exc).__name__}") from None
        self._local.conn = conn
        with self._open_lock:
            ended = [c for t, c in self._open if not t.is_alive()]
            self._open = [(t, c) for t, c in self._open if t.is_alive()]
            self._open.append((threading.current_thread(), conn))
        for old in ended:
            _close_quietly(old)  # its thread is gone, so nothing can be using it
        return conn

    def _drop(self) -> None:
        """Close this thread's connection."""
        self._leave_the_parents_connections()
        conn = getattr(self._local, "conn", None)
        self._local.conn = None
        if conn is not None:
            with self._open_lock:
                self._open = [(t, c) for t, c in self._open if c is not conn]
            _close_quietly(conn)

    def close(self) -> None:
        """Close every connection this store opened, on every thread. A later call opens a fresh one."""
        self._leave_the_parents_connections()
        self._local.conn = None
        with self._open_lock:
            conns, self._open = [c for _, c in self._open], []
        for conn in conns:
            _close_quietly(conn)

    # ---------------------------------------------------------------------- schema

    def ensure_schema(self) -> None:
        t = self._table
        try:
            conn = self._conn()
            with conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"zts-replay:{t}",))
                conn.execute(
                    f"CREATE TABLE IF NOT EXISTS {t} ("
                    "issuer_id text NOT NULL, nonce text NOT NULL, request_id text NOT NULL, "
                    "consumed_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz, "
                    "PRIMARY KEY (issuer_id, nonce), UNIQUE (request_id))")
                if not self._constraints_present(conn):
                    # CREATE ... IF NOT EXISTS keeps whatever was already there, constraints or not.
                    raise ReplayStoreError(f"table {t} exists without its uniqueness constraints, or is not "
                                           "an ordinary logged table; refusing to use it")
        except ReplayStoreError:
            raise
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            self._drop()
            raise ReplayStoreError(f"cannot create the replay table: {type(exc).__name__}") from None

    # ----------------------------------------------------------------------- the seam

    def consume(self, issuer_id: str, nonce: str, request_id: str, expires_at: datetime | None = None) -> bool:
        """True exactly once per key; False if the nonce or the request id was already consumed."""
        if expires_at is not None and (expires_at.tzinfo is None or expires_at.utcoffset() is None):
            raise ReplayStoreError("expires_at must be timezone-aware")
        try:
            conn = self._conn()
            if not self._constraints_present(conn):
                raise ReplayStoreError("the replay table is missing a uniqueness constraint or is not an "
                                       "ordinary logged table; every release is denied")
            cur = conn.execute(
                f"INSERT INTO {self._table} (issuer_id, nonce, request_id, expires_at) "  # nosec B608
                "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (issuer_id, nonce, request_id, expires_at))
            return cur.rowcount == 1
        except ReplayStoreError:
            raise
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            self._drop()
            raise ReplayStoreError(f"the replay database did not answer: {type(exc).__name__}") from None

    # ---------------------------------------------------------- retention and health

    def prune(self, grace: timedelta = timedelta(minutes=1), *, now: datetime | None = None) -> int:
        """Delete rows whose grant expired more than ``grace`` ago. Never touches rows without an expiry.

        "Ago" is by the database's clock unless ``now`` is given. ``now`` is for tests and for a pruning job
        that deliberately runs against a restored copy; a host clock is not trusted by default, because a
        fast one would delete grants that are still valid and let them be used again.
        """
        if grace < MIN_GRACE:
            raise ValueError(f"grace cannot be shorter than {MIN_GRACE.total_seconds():.0f} seconds")
        if now is not None and (now.tzinfo is None or now.utcoffset() is None):
            raise ValueError("now must be timezone-aware")
        try:
            if now is None:
                cur = self._conn().execute(
                    f"DELETE FROM {self._table} WHERE expires_at IS NOT NULL AND expires_at < now() - %s",  # nosec B608
                    (grace,))
            else:
                cur = self._conn().execute(
                    f"DELETE FROM {self._table} WHERE expires_at IS NOT NULL AND expires_at < %s",  # nosec B608
                    (now - grace,))
            return cur.rowcount
        except ReplayStoreError:
            raise
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            self._drop()
            raise ReplayStoreError(f"prune failed: {type(exc).__name__}") from None

    def _constraints_present(self, conn: Any) -> bool:
        """Are the two uniqueness constraints on the table this connection resolves the name to, and is it logged?

        An UNLOGGED table is emptied when the server restarts after a crash, which would forget every spent grant.
        """
        rows = conn.execute(
            "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c "
            "JOIN pg_class t ON t.oid = c.conrelid "
            "WHERE c.conrelid = to_regclass(%s) AND c.contype IN ('p', 'u') AND t.relpersistence = 'p'",
            (self._table,)).fetchall()
        defs = {row[0].replace('"', "") for row in rows}
        return "PRIMARY KEY (issuer_id, nonce)" in defs and "UNIQUE (request_id)" in defs

    def health(self) -> bool:
        """Reachable, and the two uniqueness constraints this store depends on are really there."""
        try:
            return self._constraints_present(self._conn())
        except Exception:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            self._drop()
            return False

    def describe(self) -> dict[str, Any]:
        info: dict[str, Any] = {"kind": "postgresql", "durable": True, "shared": True, "table": self._table,
                                "schema": self._schema or "(search_path)", "constraints_checked_each_consume": True}
        if self._dsn:
            try:
                parsed = _psycopg().conninfo.conninfo_to_dict(self._dsn)
            except Exception:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
                parsed = {}
            info["host"] = parsed.get("host") or parsed.get("hostaddr") or "(default)"
            info["sslmode"] = parsed.get("sslmode", "prefer")
        return info


class PostgresSerialStore:
    """The highest trust-root serial any host has accepted, kept in the same PostgreSQL as the replay table.

    Implements ``zts.trust.SerialStore``. One row per ``name``. A new serial is stored; the same serial with
    the same digest is accepted again; a lower serial, or the same serial with different content, is refused,
    and so is any failure to reach the database (everything is denied while it is down, like the replay store).

    A host can only be as strong as this table: whoever can UPDATE or DELETE the row can lower the mark.
    Keep the trust-root file's writers out of this database, and give the release hosts only what they need.
    """

    def __init__(
        self,
        dsn: str | None = None,
        *,
        connect: Callable[[], Any] | None = None,
        name: str = "default",
        table: str = "zts_trust_serial",
        schema: str | None = None,
        statement_timeout: float = 5.0,
        create: bool = True,
    ) -> None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name is required")
        self._name, self._table = name, _qualified(schema, table)
        # Reuses the replay store's connection handling; its own table is never touched (create=False).
        self._pg = PostgresReplayStore(dsn, connect=connect, statement_timeout=statement_timeout, create=False)
        if create:
            try:
                self.ensure_schema()
            except BaseException:
                self.close()  # a store that refuses to be built must not keep the connection it opened
                raise

    def ensure_schema(self) -> None:
        from .trust import TrustRootError

        try:
            conn = self._pg._conn()
            with conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"zts-serial:{self._table}",))
                conn.execute(
                    f"CREATE TABLE IF NOT EXISTS {self._table} (name text PRIMARY KEY, "
                    "serial bigint NOT NULL CHECK (serial > 0), digest text NOT NULL, "
                    "updated_at timestamptz NOT NULL DEFAULT now())")
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            self._pg._drop()
            raise TrustRootError(f"cannot create the trust-root serial table: {type(exc).__name__}") from None

    def record(self, serial: int, digest: str) -> None:
        from .trust import TrustRootError

        t = self._table
        try:
            conn = self._pg._conn()
            with conn.transaction():
                conn.execute(
                    f"INSERT INTO {t} (name, serial, digest) VALUES (%s, %s, %s) "  # nosec B608
                    f"ON CONFLICT (name) DO UPDATE SET serial = EXCLUDED.serial, digest = EXCLUDED.digest, "
                    f"updated_at = now() WHERE {t}.serial < EXCLUDED.serial",
                    (self._name, serial, digest))
                row = conn.execute(f"SELECT serial, digest FROM {t} WHERE name = %s", (self._name,)).fetchone()  # nosec B608
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            self._pg._drop()
            raise TrustRootError(f"the trust-root serial store did not answer: {type(exc).__name__}") from None
        if row is None or (row[0], row[1]) != (serial, digest):
            seen = "unknown" if row is None else str(row[0])
            raise TrustRootError(
                f"trust root serial {serial} is not accepted: the highest recorded is {seen}"
                + ("; two different trust roots claim that serial" if row is not None and row[0] == serial else ""))

    def close(self) -> None:
        self._pg.close()


__all__ = ["PostgresReplayStore", "PostgresSerialStore", "ReplayStoreError"]
