"""A rehearsal of the release service as shipped: examples/release_service/assemble_example.py, run for real.

Real here: the example factory file, the service and its socket, the grant and identity verifiers, the HTTPS status client, a
PostgreSQL server for the replay and serial stores, the durable ledger, the RFC 3161 anchor against OpenSSL's authority, and the
HTTPS delivery. Stand-ins, and named as such: the issuer, the status service, the identity provider (the reference signer) and
the receiver. It shows the example starts and releases. It shows nothing about your deployment.

The service account in ../examples/isolation has no home folder and a unit that forbids writing to one, so the test runs with a
home that cannot be written to: a factory that reaches for it fails here as it would there.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import ssl
import sys
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from issuer_kit import IssuerKey, StatusService, make_tls, sign_grant, trust_doc
from pg_kit import cluster  # noqa: F401
from release_kit import SCOPE, TEXT, envelope_for
from tsa_kit import Tsa

from zts.cns import CNSDock

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "release_service"
TOKEN = "rehearsal-delivery-token-0123456789"


def now():
    return datetime.now(UTC)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Receiver:
    """The receiving side: keeps what it was sent and answers whether it holds a digest."""

    def __init__(self, directory):
        directory.mkdir()
        self.held: set[str] = set()
        self.lies = False
        ca, cert, key = make_tls(directory)
        self.ca = ca
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                    return self.answer(401, b"no")
                if self.path == "/release/confirm":
                    held = body["sha256"] in outer.held and not outer.lies
                    return self.answer(200, json.dumps({"held": held}).encode())
                outer.held.add(hashlib.sha256(body["output"].encode()).hexdigest())
                return self.answer(200, b"ok")

            def answer(self, status, data):
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://localhost:{self.server.server_port}/release"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()  # shutdown() only stops the loop; without this the listening socket is left open


def stand_in_status(directory, key, trust_path):
    """The test-only status service. Returns (url, ca_file, object the tests can steer, close)."""
    status = StatusService(directory, key, now)
    return status.url, str(status.ca), status, status.close


@pytest.fixture
def rehearsal(tmp_path, cluster, monkeypatch):
    yield from open_rehearsal(tmp_path, cluster, monkeypatch)


def open_rehearsal(tmp_path, cluster, monkeypatch, make_status=stand_in_status):
    """The service built from the example and listening. ``make_status`` supplies the status service it asks."""
    import psycopg

    from zts.replay_postgres import PostgresReplayStore, PostgresSerialStore

    monkeypatch.setenv("HOME", "/proc/no-home-here")
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.syspath_prepend(str(EXAMPLE))
    for name in ("service", "delivery", "assemble_example", "client"):
        sys.modules.pop(name, None)

    # The database an administrator prepares: the hosts open it with create=False.
    database = "rehearsal_" + uuid.uuid4().hex[:10]
    with psycopg.connect(cluster.dsn, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {database}")
    dsn = cluster.dsn.replace("dbname=postgres", f"dbname={database}")
    for store in (PostgresReplayStore(dsn), PostgresSerialStore(dsn)):
        store.close()

    grant_key, status_key = IssuerKey("issuer-a", "grant"), IssuerKey("issuer-a", "status")
    identity_key = IssuerKey("idp", "identity")
    etc, state = tmp_path / "etc", tmp_path / "state"
    for directory in (etc, state, tmp_path / "svc", tmp_path / "tsa"):
        directory.mkdir(mode=0o700)
    document = trust_doc(grant_key.entry(now), status_key.entry(now), identity_key.entry(now))
    document["serial"] = 1
    tsa = Tsa(tmp_path / "tsa")
    receiver = Receiver(tmp_path / "rcv")

    def put(name, data, mode=0o600):
        path = etc / name
        path.write_bytes(data)
        os.chmod(path, mode)
        return str(path)

    import assemble_example

    trust_root_file = put("trust-root.json", json.dumps(document).encode(), 0o644)
    status_url, status_ca, status, close_status = make_status(tmp_path / "svc", status_key, trust_root_file)
    settings = {
        "REPLAY_DSN_FILE": put("replay.dsn", dsn.encode()),
        "TRUST_ROOT_FILE": trust_root_file,
        "TSA_CERT_FILE": put("tsa-signing.pem", tsa.pem.read_bytes(), 0o644),
        "SIGNING_KEY_FILE": put("release-signing.key", os.urandom(32)),
        "DELIVERY_CRED_FILE": put("delivery.cred", TOKEN.encode()),
        "LEDGER_FILE": str(state / "ledger.jsonl"),
        "LEDGER_KEY_FILE": str(state / "ledger.key"),
        "RECEIPTS_FILE": str(state / "receipts.jsonl"),
        "STATUS_URL": status_url,
        "STATUS_CA_FILE": status_ca,
        "TSA_URL": tsa.url,
        "RECEIVER_URL": receiver.url,
        "RECEIVER_CA_FILE": str(receiver.ca),
    }
    for name, value in settings.items():
        assert hasattr(assemble_example, name), f"the example has no setting called {name}"
        monkeypatch.setattr(assemble_example, name, value)

    import client
    import service

    run_dir = Path(tempfile.mkdtemp(dir="/tmp", prefix="zts-rehearsal-"))
    os.chmod(run_dir, 0o755)
    sock = str(run_dir / "release.sock")
    running = service.build_service({
        "socket_path": sock, "tower_factory": "assemble_example:build_tower",
        "callers": {str(os.getuid()): {"tenants": ["tenant-1"], "subjects": ["alice"]}}})
    running.bind(sock)
    thread = threading.Thread(target=running.serve_forever, daemon=True)
    thread.start()

    signer = load(ROOT / "examples" / "identity_provider" / "sign_identity.py", "sign_identity")
    fields = {"tenant_id": "tenant-1", "subject_id": "alice", "roles": ["reader"], "trust_level": "verified",
              "authentication_method": "oidc"}
    identity = {**fields, "verified": True,
                "signature": signer.sign_identity(identity_key.private, audience=assemble_example.AUDIENCE, **fields)}

    def ask(release_id, *, who=None, grant=None):
        who = who or identity
        if grant is None:
            grant = grant_for(release_id)
        return client.release(sock, release_id=release_id, scope=SCOPE, text=TEXT, grant=grant, identity=who)

    def grant_for(release_id):
        from cns.governance import IdentityContext, TrustLevel

        docked = CNSDock().to_zts_artifact(IdentityContext(
            tenant_id=identity["tenant_id"], subject_id=identity["subject_id"], roles=tuple(identity["roles"]),
            trust_level=TrustLevel(identity["trust_level"]),
            authentication_method=identity["authentication_method"], verified=True, signature=identity["signature"]))
        envelope = envelope_for(TEXT, docked, release_id=release_id, policy=assemble_example.POLICY_VERSION)
        return sign_grant(envelope, now, grant_key, nonce=f"nonce-{release_id}")

    world = type("Rehearsal", (), {})()
    world.ask, world.grant_for, world.identity = ask, grant_for, identity
    world.tower, world.status, world.receiver, world.state = running._tower, status, receiver, state
    world.sock, world.client, world.trust_root_file = sock, client, trust_root_file
    world.grant_key, world.status_key, world.identity_key = grant_key, status_key, identity_key
    yield world

    running.stop()
    thread.join(3)
    running._tower.close(timeout=5)
    running._tower.release_gate.enforcer.replay_store.close()
    close_status()
    tsa.close()
    receiver.close()
    shutil.rmtree(run_dir, ignore_errors=True)


def test_the_example_builds_a_tower_that_passes_production_validation(rehearsal):
    states = {c.name: c.status for c in rehearsal.tower.readiness().checks}
    assert "FAIL" not in states.values(), states
    for name in ("enforcer_gate", "durable_ledger", "ledger_anchor", "delivery_confirmer", "proof_verifier",
                 "status_source", "trust_root_rollback", "identity_authentication", "status_recheck",
                 "release_signature_key"):
        assert states[name] == "PASS", (name, states[name])


def test_a_release_goes_from_the_application_to_the_receiver_and_is_confirmed(rehearsal):
    answer = rehearsal.ask("rel-1")
    assert answer == {"released": True, "outcome": "delivered", "reason_code": "VERIFIED_ACTION_BOUND_GRANT",
                      "authorized": True}
    assert rehearsal.receiver.held == {hashlib.sha256(TEXT.encode()).hexdigest()}
    assert (rehearsal.state / "ledger.jsonl").stat().st_size > 0 and (rehearsal.state / "receipts.jsonl").stat().st_size > 0
    assert rehearsal.tower.health()["status"] == "ok"


def test_the_same_grant_a_second_time_is_refused(rehearsal):
    grant = rehearsal.grant_for("rel-1")
    assert rehearsal.ask("rel-1", grant=grant)["released"] is True
    assert rehearsal.ask("rel-1", grant=grant)["reason_code"] == "GRANT_REPLAYED"


def test_an_identity_changed_after_signing_is_refused(rehearsal):
    changed = {**rehearsal.identity, "roles": ["reader", "admin"]}
    answer = rehearsal.ask("rel-1", who=changed)
    assert answer["released"] is False and answer["reason_code"] == "IDENTITY_NOT_AUTHENTICATED"
    assert rehearsal.receiver.held == set()


def test_a_revoked_grant_is_refused_and_nothing_is_delivered(rehearsal):
    rehearsal.status.mode = "revoked"
    answer = rehearsal.ask("rel-1")
    assert answer["released"] is False and answer["reason_code"] == "GRANT_REVOKED"
    assert rehearsal.receiver.held == set()


def test_a_receiver_that_does_not_confirm_is_never_reported_as_delivered(rehearsal):
    rehearsal.receiver.lies = True
    answer = rehearsal.ask("rel-1")
    assert answer["outcome"] == "delivery_unknown", answer
