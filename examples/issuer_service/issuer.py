"""A small grant issuer and status service for ZTS. An EXAMPLE you run yourself; it is not part of the zts package.

ZTS releases nothing without two services it does not contain: something that ISSUES a grant (a signed, single-use permission for
one exact release) and something that answers whether a grant has since been CANCELLED. These are those two.

    python issuer.py keygen grant  /etc/issuer/grant.key     # once; prints the trust-root entry to add through your review
    python issuer.py keygen status /etc/issuer/status.key
    python issuer.py grants config.json                      # HTTPS: applications ask for a grant
    python issuer.py status config.json                      # HTTPS: ZTS asks whether a grant is still good
    python issuer.py list   config.json                      # recent grants
    python issuer.py revoke config.json --release-id rel-42  # or --subject TENANT SUBJECT, --scope S, --all
    python issuer.py lift   config.json --subject TENANT SUBJECT   # allow new grants again; old ones stay cancelled

Who gets a grant. Nothing is issued unless ALL of these hold: the request carries a token of a listed requester; that requester may
ask for this tenant, subject and scope; the identity is signed by an identity key in the trust root for this audience; neither the
subject, the scope nor everything has been revoked; and no grant was issued for this release id before. A grant covers one exact
text (by its SHA-256, the text is never sent here), one identity, one scope, one release id, for a few minutes.

What is not here: a person approving each release (rules decide), and any protection for the keys beyond file permissions. Whoever
can read the grant key can issue grants. Run this on a different account, preferably a different machine, from the application.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import ssl
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from zts.cns import CNSDock
from zts.identity import Ed25519IdentityVerifier
from zts.release import (
    ENVELOPE_SCHEMA_VERSION,
    RELEASE_OPERATION,
    TARGET_TYPE,
    release_parameters_bytes,
)
from zts.trust import (
    ROLE_GRANT,
    ROLE_STATUS,
    FileTrustRoot,
    Rejected,
    b64u_encode,
    key_id,
    lookup_key,
    strict_json,
)

GRANT_TYPE, STATUS_TYPE = "zts-grant-1", "zts-status-1"
MAX_BODY = 16 * 1024
MAX_LIFETIME = 300  # Enforcer's default cap; a longer grant would be refused there
ANSWER_SECONDS = 20  # how long one status answer is good for; Enforcer allows at most 30 by default
REQUEST_FIELDS = frozenset({"release_id", "scope", "text_sha256", "identity"})
IDENTITY_FIELDS = frozenset({"tenant_id", "subject_id", "roles", "trust_level", "authentication_method", "verified", "signature"})
STATUS_FIELDS = frozenset({"challenge", "envelope_sha256", "policy_version", "issuer_id", "nonce"})
CONFIG_KEYS = frozenset({"issuer_id", "trust_root", "state", "policy_version", "audience", "profile", "lifetime_seconds",
                         "grant", "status", "requesters"})


class Refused(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


# ------------------------------------------------------------------------------------ configuration and keys


def load_config(path: str) -> dict[str, Any]:
    if os.stat(path).st_mode & 0o022:
        raise ValueError(f"{path} is writable by group or others")
    try:
        config = strict_json(Path(path).read_bytes())
    except Rejected:
        raise ValueError(f"{path} is not strict JSON") from None
    unknown, missing = set(config) - CONFIG_KEYS, CONFIG_KEYS - {"profile", "lifetime_seconds", "grant", "status"} - set(config)
    if unknown or missing:
        raise ValueError(f"config keys: unknown {sorted(unknown)}, missing {sorted(missing)}")
    lifetime = config.get("lifetime_seconds", 120)
    if type(lifetime) is not int or not 0 < lifetime <= MAX_LIFETIME:
        raise ValueError(f"lifetime_seconds must be a whole number from 1 to {MAX_LIFETIME}")
    requesters = config["requesters"]
    if not isinstance(requesters, dict) or not requesters:
        raise ValueError("requesters must name at least one")
    for name, rule in requesters.items():
        if not isinstance(rule, dict) or set(rule) != {"token_sha256", "tenants", "subjects", "scopes"}:
            raise ValueError(f"requester {name!r} needs exactly token_sha256, tenants, subjects, scopes")
        if type(rule["token_sha256"]) is not str or len(rule["token_sha256"]) != 64:
            raise ValueError(f"requester {name!r}: token_sha256 is the 64 hex characters of SHA-256 over the token")
        for key in ("tenants", "subjects", "scopes"):
            if not isinstance(rule[key], list) or not rule[key] or not all(type(v) is str and v for v in rule[key]):
                raise ValueError(f'requester {name!r}: {key} must be a non-empty list (["*"] allows any, deliberately)')
    return config


def load_key(path: str) -> Ed25519PrivateKey:
    info = os.stat(path)
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f"{path} must be owned by this account and mode 600")
    raw = Path(path).read_bytes()
    if len(raw) != 32:
        raise ValueError(f"{path} must hold exactly 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def keygen(role: str, path: str, issuer_id: str = "issuer-a", days: int = 90) -> dict[str, Any]:
    """Create a private key file (never overwriting one) and return the trust-root entry for its public half."""
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    public = public_bytes(key)
    now = datetime.now(UTC).replace(microsecond=0)
    return {"kid": key_id(public), "issuer_id": issuer_id, "role": role, "public_key": b64u_encode(public),
            "not_before": now.isoformat(), "not_after": (now + timedelta(days=days)).isoformat(), "status": "active"}


# ------------------------------------------------------------------------------------------------- state


class State:
    """Grants issued and revocations made, in one SQLite file shared by the two services and the operator."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = threading.Lock()
        if not os.path.exists(path):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))  # private before anything is in it
        self._run("CREATE TABLE IF NOT EXISTS grants (nonce TEXT PRIMARY KEY, release_id TEXT UNIQUE NOT NULL, "
                  "requester TEXT NOT NULL, tenant TEXT NOT NULL, subject TEXT NOT NULL, scope TEXT NOT NULL, "
                  "envelope_sha256 TEXT NOT NULL, policy_version TEXT NOT NULL, issued_at REAL NOT NULL, "
                  "expires_at REAL NOT NULL, revoked_at REAL)")
        self._run("CREATE TABLE IF NOT EXISTS revocations (kind TEXT NOT NULL, value TEXT NOT NULL, at REAL NOT NULL, "
                  "lifted_at REAL)")

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, timeout=5.0)
        db.row_factory = sqlite3.Row
        return db

    def _run(self, sql: str, args: tuple = (), *, changed: bool = False):
        """One statement in one transaction, connection closed afterwards. Returns the rows, or with ``changed`` a count."""
        with self._lock:
            db = self._open()
            try:
                with db:
                    cursor = db.execute(sql, args)
                    return cursor.rowcount if changed else cursor.fetchall()
            finally:
                db.close()

    def add_grant(self, **row: Any) -> bool:
        """False if this release id already has a grant."""
        columns = ", ".join(row)
        try:
            self._run(f"INSERT INTO grants ({columns}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
        except sqlite3.IntegrityError:
            return False
        return True

    def grant(self, nonce: str) -> sqlite3.Row | None:
        rows = self._run("SELECT * FROM grants WHERE nonce = ?", (nonce,))
        return rows[0] if rows else None

    def recent(self, limit: int = 20) -> list[sqlite3.Row]:
        return self._run("SELECT * FROM grants ORDER BY issued_at DESC LIMIT ?", (limit,))

    def blocked(self, tenant: str, subject: str, scope: str, *, issued_at: float | None = None) -> bool:
        """Whether a revocation covers this. For a new grant only revocations in force count; for one already issued at
        ``issued_at``, any revocation made after it counts, lifted since or not: a cancelled grant stays cancelled."""
        rows = self._run("SELECT at, lifted_at FROM revocations WHERE (kind = 'subject' AND value = ?) OR "
                         "(kind = 'scope' AND value = ?) OR kind = 'all'", (json.dumps([tenant, subject]), scope))
        if issued_at is None:
            return any(r["lifted_at"] is None for r in rows)
        return any(r["at"] >= issued_at or r["lifted_at"] is None for r in rows)

    def revoke(self, kind: str, value: str, now: float) -> int:
        if kind == "release-id":
            return self._run("UPDATE grants SET revoked_at = ? WHERE release_id = ? AND revoked_at IS NULL", (now, value),
                             changed=True)
        self._run("INSERT INTO revocations (kind, value, at) VALUES (?, ?, ?)", (kind, value, now))
        return 1

    def lift(self, kind: str, value: str, now: float) -> int:
        return self._run("UPDATE revocations SET lifted_at = ? WHERE kind = ? AND value = ? AND lifted_at IS NULL",
                         (now, kind, value), changed=True)


# ------------------------------------------------------------------------------------------- the two services


def signed(typ: str, key: Ed25519PrivateKey, body: dict[str, Any]) -> bytes:
    header = {"alg": "Ed25519", "kid": key_id(public_bytes(key)), "typ": typ}
    h = b64u_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    b = b64u_encode(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    signature = key.sign(f"{typ}\x00{h}.{b}".encode("ascii"))
    return f"{typ}.{h}.{b}.{b64u_encode(signature)}".encode("ascii")


class Service:
    def __init__(self, config: dict[str, Any], key: Ed25519PrivateKey, role: str, *, clock=None) -> None:
        self.config, self.key, self.role = config, key, role
        self.clock = clock or (lambda: datetime.now(UTC))
        self.trust = FileTrustRoot(config["trust_root"])
        self.state = State(config["state"])
        self.issuer_id = config["issuer_id"]
        self._check_key(self.clock(), lifetime=0)  # fail at start, not on the first request

    def _check_key(self, now: datetime, *, lifetime: int) -> None:
        """The trust root must list this key, in this role, for this issuer, for as long as what it signs."""
        kid = key_id(public_bytes(self.key))
        try:
            listed = lookup_key(self.trust.current(), kid, self.role, now)
        except Rejected as exc:
            raise Refused(500, f"SIGNING_KEY_{exc.reason.upper()}") from None
        if listed.issuer_id != self.issuer_id or now + timedelta(seconds=lifetime) > listed.not_after:
            raise Refused(500, "SIGNING_KEY_NOT_VALID")


class GrantService(Service):
    def __init__(self, config: dict[str, Any], key: Ed25519PrivateKey, *, clock=None) -> None:
        super().__init__(config, key, ROLE_GRANT, clock=clock)
        self.verify_identity = Ed25519IdentityVerifier(self.trust, audience=config["audience"], clock=clock)
        self.dock = CNSDock()
        self.dock.connect()

    def requester(self, authorization: str) -> str:
        token = authorization[7:] if authorization.startswith("Bearer ") else ""
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        found = [name for name, rule in self.config["requesters"].items()
                 if hmac.compare_digest(digest, rule["token_sha256"].lower())]
        if not token or len(found) != 1:
            raise Refused(401, "UNKNOWN_REQUESTER")
        return found[0]

    def issue(self, authorization: str, raw: bytes) -> bytes:
        """One grant, or Refused."""
        import enforcer
        from cns.governance import IdentityContext, TrustLevel

        name = self.requester(authorization)
        try:
            body = strict_json(raw)
        except Rejected:
            raise Refused(400, "BAD_REQUEST") from None
        identity = body.get("identity")
        if set(body) != REQUEST_FIELDS or not isinstance(identity, dict) or set(identity) != IDENTITY_FIELDS:
            raise Refused(400, "BAD_REQUEST")
        release_id, scope, text_sha = body["release_id"], body["scope"], body["text_sha256"]
        strings = [release_id, scope, text_sha] + [identity[k] for k in IDENTITY_FIELDS - {"roles", "verified"}]
        roles = identity["roles"]
        if (not all(type(v) is str and v.strip() for v in strings) or type(identity["verified"]) is not bool
                or not isinstance(roles, list) or not all(type(r) is str and r for r in roles)
                or len(text_sha) != 64 or any(c not in "0123456789abcdef" for c in text_sha)):
            raise Refused(400, "BAD_REQUEST")

        rule = self.config["requesters"][name]
        tenant, subject = identity["tenant_id"], identity["subject_id"]
        for allowed, value in ((rule["tenants"], tenant), (rule["subjects"], subject), (rule["scopes"], scope)):
            if "*" not in allowed and value not in allowed:
                raise Refused(403, "NOT_ALLOWED")
        try:
            who = IdentityContext(
                tenant_id=tenant, subject_id=subject, roles=tuple(roles), trust_level=TrustLevel(identity["trust_level"]),
                authentication_method=identity["authentication_method"], verified=identity["verified"],
                signature=identity["signature"])
            artifact = self.dock.to_zts_artifact(who)
        except Exception:  # noqa: BLE001 - any identity CNS will not take is a refusal
            raise Refused(403, "IDENTITY_INVALID") from None
        if self.verify_identity(who) is not True:
            raise Refused(403, "IDENTITY_NOT_AUTHENTICATED")
        if self.state.blocked(tenant, subject, scope):
            raise Refused(403, "REVOKED")

        now = self.clock().replace(microsecond=0)
        lifetime = self.config.get("lifetime_seconds", 120)
        self._check_key(now, lifetime=lifetime)
        envelope = enforcer.ActionEnvelope(
            subject_id=artifact.subject_digest, action=RELEASE_OPERATION, target_type=TARGET_TYPE, target_id=scope,
            request_id=release_id,
            parameters_sha256=hashlib.sha256(release_parameters_bytes(
                canonical_representation=artifact.canonical_representation,
                profile=self.config.get("profile", "ops"))).hexdigest(),
            policy_version=self.config["policy_version"], evidence_sha256=text_sha,
            schema_version=ENVELOPE_SCHEMA_VERSION)
        expires = now + timedelta(seconds=lifetime)
        nonce = secrets.token_hex(16)
        claims = {**json.loads(envelope.canonical_bytes()), "issuer_id": self.issuer_id, "nonce": nonce,
                  "issued_at": now.isoformat(), "expires_at": expires.isoformat()}
        grant = signed(GRANT_TYPE, self.key, claims)
        if not self.state.add_grant(
                nonce=nonce, release_id=release_id, requester=name, tenant=tenant, subject=subject, scope=scope,
                envelope_sha256=envelope.envelope_sha256, policy_version=self.config["policy_version"],
                issued_at=now.timestamp(), expires_at=expires.timestamp()):
            raise Refused(409, "RELEASE_ID_ALREADY_GRANTED")
        return grant


class StatusService(Service):
    def __init__(self, config: dict[str, Any], key: Ed25519PrivateKey, *, clock=None) -> None:
        super().__init__(config, key, ROLE_STATUS, clock=clock)

    def answer(self, raw: bytes) -> bytes:
        try:
            ask = strict_json(raw)
        except Rejected:
            raise Refused(400, "BAD_REQUEST") from None
        if set(ask) != STATUS_FIELDS or not all(type(v) is str and v for v in ask.values()):
            raise Refused(400, "BAD_REQUEST")
        now = self.clock()
        self._check_key(now, lifetime=ANSWER_SECONDS)
        row = self.state.grant(ask["nonce"])
        status = "UNKNOWN"  # never issued, or asked about with other details than it was issued with
        if (row is not None and ask["issuer_id"] == self.issuer_id and row["envelope_sha256"] == ask["envelope_sha256"]
                and row["policy_version"] == ask["policy_version"]):
            if row["revoked_at"] is not None or self.state.blocked(
                    row["tenant"], row["subject"], row["scope"], issued_at=row["issued_at"]):
                status = "REVOKED"
            elif now.timestamp() < row["expires_at"]:
                status = "CURRENT"
        return signed(STATUS_TYPE, self.key, {
            **ask, "status": status, "checked_at": now.isoformat(),
            "valid_until": (now + timedelta(seconds=ANSWER_SECONDS)).isoformat()})


# -------------------------------------------------------------------------------------------------- HTTPS


def serve(listen: str, cert: str, key: str, path: str, handle, *, max_concurrent: int = 32) -> ThreadingHTTPServer:
    """An HTTPS server answering POST ``path`` with ``handle(headers, body) -> (content_type, bytes)``."""
    host, _, port = listen.rpartition(":")
    slots = threading.BoundedSemaphore(max_concurrent)

    class Handler(BaseHTTPRequestHandler):
        timeout = 10  # a caller that stalls, the TLS handshake included, is dropped

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"{self.address_string()} {fmt % args}\n")

        def do_POST(self) -> None:
            length = self.headers.get("Content-Length", "")
            if self.path != path:
                return self.reply(404, "text/plain", b"NOT_FOUND")
            if not length.isdigit() or int(length) > MAX_BODY:
                return self.reply(413, "text/plain", b"TOO_LARGE")
            body = self.rfile.read(int(length))
            if not slots.acquire(blocking=False):
                return self.reply(503, "text/plain", b"BUSY")
            try:
                content_type, data = handle(self.headers, body)
                self.reply(200, content_type, data)
            except Refused as refused:
                self.log_message("refused: %s", refused.reason)
                self.reply(refused.status, "text/plain", refused.reason.encode())
            except Exception as exc:  # noqa: BLE001 - the caller learns nothing; the log names the kind
                self.log_message("error: %s", type(exc).__name__)
                self.reply(500, "text/plain", b"SERVICE_ERROR")
            finally:
                slots.release()

        def reply(self, status: int, content_type: str, data: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer((host or "127.0.0.1", int(port)), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    return server


def grant_server(service: GrantService) -> ThreadingHTTPServer:
    where = service.config["grant"]

    def handle(headers, body):
        grant = service.issue(headers.get("Authorization", ""), body)
        return "application/json", json.dumps({"grant": base64.b64encode(grant).decode("ascii")}).encode()

    return serve(where["listen"], where["tls_cert"], where["tls_key"], "/v1/grant", handle)


def status_server(service: StatusService) -> ThreadingHTTPServer:
    where = service.config["status"]
    return serve(where["listen"], where["tls_cert"], where["tls_key"], "/v1/status",
                 lambda headers, body: ("application/octet-stream", service.answer(body)))


# ---------------------------------------------------------------------------------------------- commands


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("keygen")
    gen.add_argument("role", choices=[ROLE_GRANT, ROLE_STATUS])
    gen.add_argument("out")
    gen.add_argument("--issuer-id", default="issuer-a")
    gen.add_argument("--days", type=int, default=90)
    for name in ("grants", "status", "list"):
        sub.add_parser(name).add_argument("config")
    for name in ("revoke", "lift"):
        p = sub.add_parser(name)
        p.add_argument("config")
        what = p.add_mutually_exclusive_group(required=True)
        if name == "revoke":
            what.add_argument("--release-id")
        what.add_argument("--subject", nargs=2, metavar=("TENANT", "SUBJECT"))
        what.add_argument("--scope")
        what.add_argument("--all", action="store_true")
    args = ap.parse_args(argv)

    if args.command == "keygen":
        print(json.dumps(keygen(args.role, args.out, args.issuer_id, args.days), indent=2))
        return 0
    config = load_config(args.config)
    if args.command in ("grants", "status"):
        section = config.get("grant" if args.command == "grants" else "status")
        if not section:
            raise SystemExit(f"the config has no section for {args.command}")
        key = load_key(section["key_file"])
        server = grant_server(GrantService(config, key)) if args.command == "grants" else status_server(StatusService(config, key))
        print(f"{args.command} listening on {section['listen']}", file=sys.stderr)
        server.serve_forever()
        return 0
    state = State(config["state"])
    if args.command == "list":
        for row in state.recent():
            flag = "revoked" if row["revoked_at"] or state.blocked(
                row["tenant"], row["subject"], row["scope"], issued_at=row["issued_at"]) else (
                "expired" if row["expires_at"] < time.time() else "live")
            print(f"{row['release_id']}  {row['requester']}  {row['tenant']}/{row['subject']}  {row['scope']}  {flag}")
        return 0
    if getattr(args, "release_id", None):
        kind, value = "release-id", args.release_id
    elif args.subject:
        kind, value = "subject", json.dumps(list(args.subject))
    elif args.scope:
        kind, value = "scope", args.scope
    else:
        kind, value = "all", ""
    if args.command == "revoke":
        if state.revoke(kind, value, time.time()) == 0:
            print("no live grant has that release id; nothing was changed", file=sys.stderr)
            return 1
        print(f"revoked ({kind})")
    else:
        if state.lift(kind, value, time.time()) == 0:
            print("no revocation in force matches that; nothing was changed", file=sys.stderr)
            return 1
        print(f"lifted ({kind}): new grants are allowed again; grants cancelled before stay cancelled")
    return 0


if __name__ == "__main__":
    sys.exit(main())
