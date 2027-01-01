"""An example tower factory: the guide's production assembly (docs/DEPLOYMENT.md section 6) with this service's paths.

It is the guide's snippet with the file locations of ../isolation/ filled in. Copy it, change the settings at the top, and point
`tower_factory` at your copy.

What has been run: tests/test_release_rehearsal.py builds the service from THIS file and releases through it, against a real
PostgreSQL, OpenSSL's timestamp authority, and test-only stand-ins for the status service, the issuer, the identity provider and
the receiver. It has not been run against yours.
"""

from __future__ import annotations

import ssl
from pathlib import Path

import enforcer
from delivery import HttpsReceiver

from zts import DeterministicIntegrityTower, EnforcerReleaseGate
from zts.anchor_tsa import Rfc3161Anchor
from zts.identity import Ed25519IdentityVerifier
from zts.ledger import ValLedger, load_or_create_ledger_key
from zts.ledger_store import FileLedgerStore
from zts.replay_postgres import PostgresReplayStore, PostgresSerialStore
from zts.status import HttpStatusRevalidator
from zts.trust import Ed25519GrantVerifier, FileTrustRoot

# ---- change these ---------------------------------------------------------------------------------------------------
REPLAY_DSN_FILE = "/etc/zts/secrets/replay.dsn"            # a PostgreSQL connection string, sslmode=verify-full
RECEIPT_EXPORT = None                                      # e.g. zts.receipts.HttpsReceiptExporter(...).__call__
STATUS_URL = "https://status.internal"
TSA_URL = "https://tsa.example/"
RECEIVER_URL = "https://receiver.internal/release"
POLICY_VERSION = "2026-11"
AUDIENCE = "zts-release/prod"
STATUS_CA_FILE = None                                      # a PEM file if the status service uses a private CA
RECEIVER_CA_FILE = None                                    # a PEM file if the receiver uses a private CA
TRUST_ROOT_FILE = "/etc/zts/trust-root.json"
TSA_CERT_FILE = "/etc/zts/tsa-signing.pem"
SIGNING_KEY_FILE = "/etc/zts/secrets/release-signing.key"  # 32 bytes
DELIVERY_CRED_FILE = "/etc/zts/secrets/delivery.cred"
LEDGER_FILE = "/var/lib/zts/ledger.jsonl"
LEDGER_KEY_FILE = "/var/lib/zts/ledger.key"
RECEIPTS_FILE = "/var/lib/zts/receipts.jsonl"
# ---------------------------------------------------------------------------------------------------------------------


def _tls(ca_file: str | None) -> ssl.SSLContext | None:
    return ssl.create_default_context(cafile=ca_file) if ca_file else None


def build_tower(config: dict) -> DeterministicIntegrityTower:
    dsn = Path(REPLAY_DSN_FILE).read_text(encoding="utf-8").strip()
    trust = FileTrustRoot(TRUST_ROOT_FILE, serial_store=PostgresSerialStore(dsn, schema="public", create=False))
    replay = PostgresReplayStore(dsn, schema="public", create=False)
    anchor = Rfc3161Anchor(TSA_URL, [Path(TSA_CERT_FILE).read_bytes()], RECEIPTS_FILE, timeout=10.0,
                           on_receipt=RECEIPT_EXPORT)
    ledger = ValLedger(key=load_or_create_ledger_key(LEDGER_KEY_FILE), store=FileLedgerStore(LEDGER_FILE), anchor=anchor)
    gate_enforcer = enforcer.Enforcer(
        verifier=Ed25519GrantVerifier(trust),
        revalidator=HttpStatusRevalidator(STATUS_URL, trust, timeout=2.0, ssl_context=_tls(STATUS_CA_FILE)),
        replay_store=replay)
    receiver = HttpsReceiver(RECEIVER_URL, DELIVERY_CRED_FILE, ssl_context=_tls(RECEIVER_CA_FILE))
    return DeterministicIntegrityTower(
        "ops",
        production=True,
        release_gate=EnforcerReleaseGate(
            gate_enforcer, policy_version=POLICY_VERSION, timeout=5.0, reask_status=True,
            identity_verifier=Ed25519IdentityVerifier(trust, audience=AUDIENCE)),
        release_sink=receiver.deliver,
        delivery_confirmer=receiver.confirm,
        hmac_key=Path(SIGNING_KEY_FILE).read_bytes(),
        ledger=ledger,
        persist_ledger_key=False)  # the ledger has its own key; without this the tower also writes one under $HOME
