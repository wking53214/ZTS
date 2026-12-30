"""examples/issuer_service: who gets a grant and what the status service says. tests/test_issuer_release.py runs both in a
real release."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import socket
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from issuer_kit import IssuerKey, make_tls, trust_doc
from release_kit import SCOPE, TEXT, enforcer

from zts.status import https_post
from zts.trust import Ed25519GrantVerifier, FileTrustRoot, TrustRoot

ROOT = Path(__file__).resolve().parents[1]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


issuer = load(ROOT / "examples" / "issuer_service" / "issuer.py", "issuer_service_example")
asker = load(ROOT / "examples" / "issuer_service" / "request_grant.py", "request_grant_example")
signer = load(ROOT / "examples" / "identity_provider" / "sign_identity.py", "sign_identity_for_issuer")

TOKEN = "application-token-0123456789abcdef"
AUDIENCE = "zts-release/prod"  # the example factory's
POLICY = "2026-11"


def now():
    return datetime.now(UTC)


def write(path, data, mode=0o600):
    path.write_bytes(data)
    os.chmod(path, mode)
    return str(path)


def raw_private(key):
    from cryptography.hazmat.primitives import serialization as s

    return key.private.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())


def make_config(directory, trust_root_file, **over):
    config = {
        "issuer_id": "issuer-a", "trust_root": trust_root_file, "state": str(directory / "state.db"),
        "policy_version": POLICY, "audience": AUDIENCE, "lifetime_seconds": 60,
        "requesters": {"app": {"token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(), "tenants": ["tenant-1"],
                               "subjects": ["alice"], "scopes": [SCOPE]}},
    }
    config.update(over)
    return config


class Bench:
    """The two services as objects, without sockets, over a trust root written to disk."""

    def __init__(self, tmp_path, **over):
        self.grant_key, self.status_key = IssuerKey("issuer-a", "grant"), IssuerKey("issuer-a", "status")
        self.identity_key = IssuerKey("idp", "identity")
        document = trust_doc(self.grant_key.entry(now), self.status_key.entry(now), self.identity_key.entry(now))
        self.trust_root_file = write(tmp_path / "trust-root.json", json.dumps(document).encode(), 0o644)
        self.config = make_config(tmp_path, self.trust_root_file, **over)
        self.clock_offset = timedelta(0)
        self.grants = issuer.GrantService(self.config, self.grant_key.private, clock=self.clock)
        self.status = issuer.StatusService(self.config, self.status_key.private, clock=self.clock)

    def clock(self):
        return now() + self.clock_offset

    def identity(self, **over):
        fields = {"tenant_id": "tenant-1", "subject_id": "alice", "roles": ["reader"], "trust_level": "verified",
                  "authentication_method": "oidc", **over}
        return {**fields, "verified": True,
                "signature": signer.sign_identity(self.identity_key.private, audience=AUDIENCE, **fields)}

    def body(self, release_id="rel-1", scope=SCOPE, identity=None, text=TEXT):
        return json.dumps({"release_id": release_id, "scope": scope, "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
                           "identity": identity or self.identity()}).encode()

    def issue(self, release_id="rel-1", token=TOKEN, **kw):
        return self.grants.issue(f"Bearer {token}", self.body(release_id, **kw))

    def claims(self, grant):
        part = grant.split(b".")[2]
        return json.loads(base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4)))

    def ask(self, grant, **over):
        claims = self.claims(grant)
        envelope = enforcer.ActionEnvelope(**{k: claims[k] for k in (
            "subject_id", "action", "target_type", "target_id", "evidence_sha256", "request_id", "parameters_sha256",
            "policy_version", "schema_version")})
        ask = {"challenge": "c" * 22, "envelope_sha256": envelope.envelope_sha256, "policy_version": POLICY,
               "issuer_id": "issuer-a", "nonce": claims["nonce"], **over}
        answer = self.status.answer(json.dumps(ask).encode())
        part = answer.split(b".")[2]
        return json.loads(base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4)))["status"]


def reason(call):
    with pytest.raises(issuer.Refused) as info:
        call()
    return info.value.status, info.value.reason


@pytest.fixture
def bench(tmp_path):
    return Bench(tmp_path)


# ------------------------------------------------------------------------------------------ who gets a grant


def test_a_grant_is_one_zts_accepts_and_is_short_lived(bench):
    grant = bench.issue()
    claims = Ed25519GrantVerifier(FileTrustRoot(bench.trust_root_file)).verify_and_decode(grant)
    assert claims.issuer_id == "issuer-a" and claims.request_id == "rel-1" and claims.target_id == SCOPE
    assert claims.evidence_sha256 == hashlib.sha256(TEXT.encode()).hexdigest()
    assert claims.expires_at - claims.issued_at == timedelta(seconds=60)


@pytest.mark.parametrize("token", ["wrong-token-0123456789abcdef", "", TOKEN + " "])
def test_without_a_listed_token_nothing_is_issued(bench, token):
    assert reason(lambda: bench.issue(token=token)) == (401, "UNKNOWN_REQUESTER")
    assert reason(lambda: bench.grants.issue(TOKEN, bench.body())) == (401, "UNKNOWN_REQUESTER")


@pytest.mark.parametrize("change", [
    {"identity": {"subject_id": "mallory"}}, {"identity": {"tenant_id": "tenant-2"}}, {"scope": "tenant-2/other"},
])
def test_a_requester_gets_nothing_outside_its_list(bench, change):
    kw = {"identity": bench.identity(**change["identity"])} if "identity" in change else change
    assert reason(lambda: bench.issue(**kw)) == (403, "NOT_ALLOWED")


def test_an_identity_changed_or_unsigned_gets_nothing(bench):
    changed = {**bench.identity(), "roles": ["reader", "admin"]}
    assert reason(lambda: bench.issue(identity=changed)) == (403, "IDENTITY_NOT_AUTHENTICATED")
    unsigned = {**bench.identity(), "signature": "nobody-signed-this"}
    assert reason(lambda: bench.issue(identity=unsigned)) == (403, "IDENTITY_NOT_AUTHENTICATED")
    assert reason(lambda: bench.issue(identity={**bench.identity(), "trust_level": "godlike"})) == (403, "IDENTITY_INVALID")


def test_one_release_id_gets_one_grant(bench):
    bench.issue("rel-1")
    assert reason(lambda: bench.issue("rel-1")) == (409, "RELEASE_ID_ALREADY_GRANTED")


@pytest.mark.parametrize("damage", [
    lambda b: b"{ nope", lambda b: b"[]", lambda b: b'{"release_id":"a","release_id":"b"}',
    lambda b: json.dumps({**json.loads(b), "extra": 1}).encode(),
    lambda b: json.dumps({k: v for k, v in json.loads(b).items() if k != "scope"}).encode(),
    lambda b: json.dumps({**json.loads(b), "text_sha256": "A" * 64}).encode(),
    lambda b: json.dumps({**json.loads(b), "release_id": " "}).encode(),
    lambda b: json.dumps({**json.loads(b), "identity": "alice"}).encode(),
])
def test_a_malformed_request_gets_nothing(bench, damage):
    assert reason(lambda: bench.grants.issue(f"Bearer {TOKEN}", damage(bench.body()))) == (400, "BAD_REQUEST")


def test_a_signing_key_the_trust_root_no_longer_allows_stops_issuing_and_answering(bench, tmp_path):
    grant = bench.issue()
    document = trust_doc(bench.grant_key.entry(now, status="revoked"), bench.status_key.entry(now, status="revoked"),
                         bench.identity_key.entry(now))
    write(tmp_path / "trust-root.json", json.dumps(document).encode(), 0o644)
    later = now().timestamp() + 5
    os.utime(tmp_path / "trust-root.json", (later, later))
    assert reason(lambda: bench.issue("rel-2"))[0] == 500
    assert reason(lambda: bench.ask(grant))[0] == 500


def test_a_key_not_in_the_trust_root_is_refused_at_start(bench):
    stranger = IssuerKey("issuer-a", "grant")
    assert reason(lambda: issuer.GrantService(bench.config, stranger.private))[1] == "SIGNING_KEY_UNKNOWN_KID"
    assert reason(lambda: issuer.GrantService(bench.config, bench.status_key.private))[1] == "SIGNING_KEY_WRONG_ROLE"


# ------------------------------------------------------------------------------- cancelling and the status answer


def test_a_live_grant_is_current_and_anything_else_is_not(bench):
    grant = bench.issue()
    assert bench.ask(grant) == "CURRENT"
    assert bench.ask(grant, nonce="0" * 32) == "UNKNOWN"
    assert bench.ask(grant, envelope_sha256="0" * 64) == "UNKNOWN"
    assert bench.ask(grant, issuer_id="someone-else") == "UNKNOWN"
    assert bench.ask(grant, policy_version="other") == "UNKNOWN"
    bench.clock_offset = timedelta(seconds=120)
    assert bench.ask(grant) == "UNKNOWN"


@pytest.mark.parametrize("kind,value", [
    ("release-id", "rel-1"), ("subject", json.dumps(["tenant-1", "alice"])), ("scope", SCOPE), ("all", ""),
])
def test_each_kind_of_revocation_cancels_the_grant(bench, kind, value):
    grant = bench.issue()
    bench.grants.state.revoke(kind, value, bench.clock().timestamp())
    assert bench.ask(grant) == "REVOKED"


@pytest.mark.parametrize("kind,value", [("subject", json.dumps(["tenant-1", "alice"])), ("scope", SCOPE), ("all", "")])
def test_a_revocation_stops_new_grants_until_lifted_and_old_ones_stay_cancelled(bench, kind, value):
    old = bench.issue("rel-1")
    bench.grants.state.revoke(kind, value, bench.clock().timestamp())
    assert reason(lambda: bench.issue("rel-2")) == (403, "REVOKED")
    bench.grants.state.lift(kind, value, bench.clock().timestamp())
    bench.clock_offset = timedelta(seconds=2)
    fresh = bench.issue("rel-3")
    assert bench.ask(old) == "REVOKED" and bench.ask(fresh) == "CURRENT"


def test_lifting_what_was_never_revoked_says_so(bench, tmp_path):
    config = write(tmp_path / "issuer.json", json.dumps(bench.config).encode(), 0o600)
    assert issuer.main(["lift", config, "--all"]) == 1
    assert issuer.main(["revoke", config, "--all"]) == 0 and issuer.main(["lift", config, "--all"]) == 0


def test_the_state_file_is_private(bench):
    assert os.stat(bench.config["state"]).st_mode & 0o777 == 0o600


def test_the_operator_commands_list_and_revoke(bench, tmp_path, capsys):
    bench.issue("rel-1")
    config = write(tmp_path / "issuer.json", json.dumps(bench.config).encode(), 0o600)
    assert issuer.main(["revoke", config, "--release-id", "rel-1"]) == 0
    assert issuer.main(["revoke", config, "--release-id", "no-such-release"]) == 1
    assert issuer.main(["list", config]) == 0
    assert "rel-1" in capsys.readouterr().out.split("revoked (release-id)")[1]


# ------------------------------------------------------------------------------------- keys and configuration


def test_keygen_makes_a_private_file_once_and_an_entry_the_trust_root_accepts(tmp_path):
    path = tmp_path / "grant.key"
    entry = issuer.keygen("grant", str(path))
    assert os.stat(path).st_mode & 0o777 == 0o600 and len(path.read_bytes()) == 32
    root = TrustRoot.from_dict({"version": 1, "keys": [entry]})
    assert list(root.keys) == [entry["kid"]] and issuer.load_key(str(path))
    with pytest.raises(FileExistsError):
        issuer.keygen("grant", str(path))
    os.chmod(path, 0o644)
    with pytest.raises(ValueError, match="mode 600"):
        issuer.load_key(str(path))


@pytest.mark.parametrize("over,message", [
    ({"lifetime_seconds": 301}, "lifetime"), ({"lifetime_seconds": 0}, "lifetime"), ({"surprise": 1}, "unknown"),
    ({"requesters": {}}, "at least one"),
    ({"requesters": {"a": {"token_sha256": "0" * 64, "tenants": [], "subjects": ["s"], "scopes": ["x"]}}}, "non-empty"),
    ({"requesters": {"a": {"token_sha256": "short", "tenants": ["t"], "subjects": ["s"], "scopes": ["x"]}}}, "64 hex"),
])
def test_an_unclear_config_is_refused(tmp_path, over, message):
    config = make_config(tmp_path, "/etc/issuer/trust-root.json", **over)
    path = write(tmp_path / "c.json", json.dumps(config).encode())
    with pytest.raises(ValueError, match=message):
        issuer.load_config(path)


def test_a_config_others_can_write_is_refused_and_the_example_config_loads(tmp_path):
    path = write(tmp_path / "c.json", json.dumps(make_config(tmp_path, "/x")).encode(), 0o666)
    with pytest.raises(ValueError, match="writable"):
        issuer.load_config(path)
    example = (ROOT / "examples" / "issuer_service" / "issuer.example.json").read_bytes()
    assert issuer.load_config(write(tmp_path / "e.json", example))["issuer_id"]


# ----------------------------------------------------------------------------------------------- over HTTPS


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"https://localhost:{server.server_port}"


def with_tls(directory, config, section, key_file="unused"):
    directory.mkdir(exist_ok=True)
    ca, cert, key = make_tls(directory)
    config[section] = {"listen": "127.0.0.1:0", "key_file": key_file, "tls_cert": str(cert), "tls_key": str(key)}
    return str(ca)


def test_the_application_helper_gets_a_grant_or_the_reason_over_https(tmp_path):
    bench = Bench(tmp_path)
    ca = with_tls(tmp_path / "tls", bench.config, "grant")
    server = issuer.grant_server(bench.grants)
    url = start(server)
    try:
        identity = bench.identity()
        grant = asker.request_grant(url, TOKEN, release_id="rel-1", scope=SCOPE, text=TEXT, identity=identity, cafile=ca)
        assert bench.claims(grant)["request_id"] == "rel-1"
        with pytest.raises(asker.GrantRefused, match="NOT_ALLOWED"):
            asker.request_grant(url, TOKEN, release_id="rel-2", scope="tenant-9/x", text=TEXT, identity=identity, cafile=ca)
        with pytest.raises(asker.GrantRefused, match="UNKNOWN_REQUESTER"):
            asker.request_grant(url, "bad", release_id="rel-3", scope=SCOPE, text=TEXT, identity=identity, cafile=ca)
        with pytest.raises(ValueError, match="https"):
            asker.request_grant("http://localhost/", TOKEN, release_id="r", scope=SCOPE, text=TEXT, identity=identity)
    finally:
        server.shutdown()
        server.server_close()


def test_a_caller_that_never_finishes_connecting_does_not_block_the_others(tmp_path):
    bench = Bench(tmp_path)
    ca = with_tls(tmp_path / "tls", bench.config, "status")
    server = issuer.status_server(bench.status)
    url = start(server)
    stalled = socket.create_connection(("127.0.0.1", server.server_port))  # no TLS handshake, ever
    try:
        import ssl

        answer = https_post(url + "/v1/status", json.dumps({
            "challenge": "c" * 22, "envelope_sha256": "0" * 64, "policy_version": POLICY, "issuer_id": "issuer-a",
            "nonce": "n"}).encode(), 3.0, ssl.create_default_context(cafile=ca))
        assert answer.startswith(b"zts-status-1.")
    finally:
        stalled.close()
        server.shutdown()
        server.server_close()
