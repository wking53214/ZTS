"""Operations: security metrics, structured audit events, startup validation and health.

None of this changes a release decision. It records them, and it refuses to start a
tower that claims to be production while configured as something else.

The rule for every check: PASS only for what this process verified; FAIL for what it
verified is wrong; UNKNOWN for what only the operator can know. A check never says
PASS because an interface exists. In particular ZTS cannot see inside a custom proof
verifier, status source or replay store, so those report UNKNOWN however they are
named, and a deployment must establish them by review and by exercise, not by this
report.
"""

from __future__ import annotations

import json
import logging
import threading
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC
from importlib.util import find_spec
from typing import Any

PASS = "PASS"  # nosec B105
FAIL = "FAIL"
UNKNOWN = "UNKNOWN"

LOGGER = logging.getLogger("zts.release")

#: Denials that mean someone may be attacking the boundary, not that a dependency is down.
SECURITY_REASONS = frozenset({
    "GRANT_REPLAYED", "PROOF_INVALID", "SCOPE_MISMATCH", "GRANT_REVOKED", "GRANT_EXPIRED",
    "CNS_VERIFICATION_FAILED", "CNS_IDENTITY_UNTRUSTED", "ARTIFACT_CHANGED", "POLICY_CHANGED",
    "GRANT_REVOKED_BEFORE_DELIVERY",
    "PRODUCTION_INVARIANT_VIOLATED", "AUTHORITY_CONTEXT_MISMATCH",
    # An unauthenticated subject, a grant that claims too long a life or is dated in the future, and a
    # verifier that returned something that is not claims are all things an attacker or a broken issuer does.
    "IDENTITY_NOT_AUTHENTICATED", "GRANT_LIFETIME_TOO_LONG", "GRANT_NOT_YET_VALID", "CLAIMS_INVALID",
})
#: Failures of a dependency or of the audit trail: the system is degraded, not necessarily attacked.
AVAILABILITY_REASONS = frozenset({
    "LEDGER_UNAVAILABLE", "ENFORCER_TIMEOUT", "PROOF_PROVIDER_TIMEOUT", "PROOF_PROVIDER_ERROR",
    "CNS_UNAVAILABLE", "ENFORCER_UNAVAILABLE", "REPLAY_STORE_ERROR", "VERIFIER_ERROR",
    "AUTHORITY_REVALIDATION_ERROR", "DELIVERY_UNCONFIRMED", "RELEASE_ACTION_FAILED",
    # The status source answered, but not with a usable current answer. Treated as the source failing.
    "AUTHORITY_STATUS_INVALID", "AUTHORITY_STATUS_STALE", "AUTHORITY_STATUS_UNKNOWN",
    "ENFORCER_ERROR", "RELEASE_INTERRUPTED", "ENFORCER_INCOMPATIBLE", "CNS_CONTRACT_INCOMPATIBLE", "ANCHOR_BEHIND",
    "STATUS_RECHECK_FAILED", "TRUST_ROOT_UNAVAILABLE",
})
#: Expected outcomes and caller-side mistakes. They are counted, never alerted on by default.
EXPECTED_REASONS = frozenset({
    "PROOF_MISSING", "ENVELOPE_INVALID", "RELEASE_ID_MISSING", "RELEASE_SCOPE_MISSING",
    "RELEASE_REQUEST_MISSING", "RELEASE_NOT_CONFIGURED", "RELEASE_CANCELLED", "SHUTTING_DOWN", "SIEVE_BREACH",
    "PROVENANCE_FAILED",
})


class ReleaseMetrics:
    """Thread-safe counters of release outcomes and the reasons behind them."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._outcomes: Counter[str] = Counter()
        self._reasons: Counter[str] = Counter()
        self._total = 0
        self._observer_errors = 0
        self._anchor_failures = 0
        self._audit_write_failures = 0

    def audit_write_failed(self) -> None:
        """The final entry of a release could not be written. The attempt itself is in the ledger."""
        with self._lock:
            self._audit_write_failures += 1

    def observer_failed(self) -> None:
        with self._lock:
            self._observer_errors += 1

    def anchor_failed(self) -> None:
        with self._lock:
            self._anchor_failures += 1

    def record(self, outcome: str, reason: str) -> None:
        with self._lock:
            self._total += 1
            self._outcomes[outcome] += 1
            if reason:
                self._reasons[reason] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            reasons = dict(self._reasons)
            return {
                "total": self._total,
                "outcomes": dict(self._outcomes),
                "reasons": reasons,
                # The numbers an alert rule would watch.
                "replays_detected": reasons.get("GRANT_REPLAYED", 0),
                "security_denials": sum(n for r, n in reasons.items() if r in SECURITY_REASONS),
                "availability_failures": sum(n for r, n in reasons.items() if r in AVAILABILITY_REASONS),
                "expected_denials": sum(n for r, n in reasons.items() if r in EXPECTED_REASONS),
                # A denial code that no bucket knows. Non-zero means a new code was added without deciding
                # whether it is an alert; it is never silently dropped.
                "unclassified_denials": sum(
                    n for r, n in reasons.items()
                    if r != "VERIFIED_ACTION_BOUND_GRANT" and r not in SECURITY_REASONS
                    and r not in AVAILABILITY_REASONS and r not in EXPECTED_REASONS),
                "delivery_unknown": self._outcomes.get("delivery_unknown", 0),
                "audit_incomplete": self._outcomes.get("delivered_audit_incomplete", 0),
                "observer_errors": self._observer_errors,
                "anchor_failures": self._anchor_failures,
                "audit_write_failures": self._audit_write_failures,
            }


def audit_event(result: Any, *, policy_version: str = "") -> dict[str, Any]:
    """A JSON-safe record of one release decision. Identifiers, digests, codes and times only.

    Never contains the artifact, the proof, or matched text.
    """
    auth = result.authorization or {}
    return {
        "event": "zts.release",
        "outcome": result.release_outcome,
        "reason_code": result.reason_code,
        "released": result.released,
        "release_id": result.release_id,
        "subject_digest": auth.get("subject_digest", ""),
        "operation": auth.get("operation", ""),
        "scope": auth.get("scope", ""),
        "policy_version": auth.get("policy_version", policy_version),
        "profile": auth.get("profile", result.sieve.profile),
        "authorized": auth.get("authorized", False),
        "grant_state": auth.get("grant_state", ""),
        "delivery_verified": result.delivery_verified,
        "audit_durable": result.audit_durable,
        "audit_anchored": result.audit_anchored,
        "attempts": result.attempts,
        "elapsed_ms": round(result.elapsed_ms, 3),
        "decided_at": auth.get("decided_at", ""),
    }


def log_event(event: dict[str, Any]) -> None:
    """Emit one structured line on the ``zts.release`` logger.

    INFO for a clean delivery, WARNING for a denial or anything not fully delivered and
    recorded, ERROR when an attack signature or an unknown delivery occurred. Nothing is
    printed unless the application attaches a handler to the logger.
    """
    reason = event["reason_code"]
    if event["outcome"] == "delivered":
        level = logging.INFO
    elif reason in SECURITY_REASONS or event["outcome"] == "delivery_unknown":
        level = logging.ERROR
    else:
        level = logging.WARNING
    LOGGER.log(level, json.dumps(event, sort_keys=True))


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class ReadinessReport:
    checks: list[Check] = field(default_factory=list)

    @property
    def failed(self) -> list[Check]:
        return [c for c in self.checks if c.status == FAIL]

    @property
    def unknown(self) -> list[Check]:
        return [c for c in self.checks if c.status == UNKNOWN]

    @property
    def ready(self) -> bool:
        """No check failed. Says nothing about UNKNOWN checks, which only the operator can settle."""
        return not self.failed

    @property
    def fully_verified(self) -> bool:
        return not self.failed and not self.unknown

    def as_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "fully_verified": self.fully_verified,
            "checks": [{"name": c.name, "status": c.status, "detail": c.detail} for c in self.checks],
        }


class ProductionConfigError(ValueError):
    """The tower was asked to be a production tower and is not configured as one."""


def _verdict(ok: bool, name: str, good: str, bad: str) -> Check:
    return Check(name, PASS if ok else FAIL, good if ok else bad)


def check_configuration(tower: Any) -> list[Check]:
    """Static checks: how the tower is configured. Safe to run at startup."""
    gate = tower.release_gate
    checks = [
        _probe_gate(gate),
        _verdict(tower.tap is None and bool(tower.require_enforcer), "no_legacy_release_path",
                 "no legacy capstone, and require_enforcer is on",
                 "a legacy capstone is present or require_enforcer is off"),
        _verdict(tower.ledger.durable, "durable_ledger", "the ledger is fsynced to a file store",
                 "the ledger is in memory: a release cannot be durably recorded"),
        _verdict(tower.ledger.anchored, "ledger_anchor", "a ledger anchor is configured",
                 "no ledger anchor: truncation of the ledger cannot be detected"),
        _verdict(tower.delivery_confirmer is not None, "delivery_confirmer",
                 "a delivery confirmer is configured",
                 "no delivery confirmer: success rests on the callback's own return"),
        _verdict(gate is not None and gate.timeout is not None, "enforcer_timeout",
                 "the Enforcer call and the grant provider are time-bounded",
                 "no timeout: a hung authority hangs the release path"),
        _verdict(tower.release_signature_key_supplied, "release_signature_key",
                 "the release signature key was supplied, not generated per process",
                 "the release signature key is random per process: signatures cannot be verified after a restart"),
    ]
    if gate is not None:
        checks += _probe_enforcer(gate)
    checks += _probe_anchor(tower.ledger)
    checks.append(Check("trust_root_governance", UNKNOWN,
                        "who owns the trust root, how it is stored, rotated and distributed is an operator "
                        "decision that no code can verify"))
    return checks


def _probe_gate(gate: Any) -> Check:
    """PASS only for ZTS's own gate around Enforcer's own class. Anything else decides by rules nobody checked."""
    name = "enforcer_gate"
    from .release import EnforcerReleaseGate, _load_enforcer

    if gate is None:
        return Check(name, FAIL, "no Enforcer gate: nothing can be released through the production path")
    if not isinstance(gate, EnforcerReleaseGate):
        return Check(name, FAIL, f"{type(gate).__name__} is not ZTS's EnforcerReleaseGate")
    try:
        real = isinstance(gate.enforcer, _load_enforcer().Enforcer)
    except Exception as exc:  # noqa: BLE001 - fails closed: it cannot be told apart, so it is not a pass
        return Check(name, FAIL, f"Enforcer cannot be checked: {exc}")
    return _verdict(real, name, "release goes through the Enforcer gate",
                    f"the gate calls {type(gate.enforcer).__name__}, which is not enforcer.Enforcer")


def _probe_anchor(ledger: Any) -> list[Check]:
    anchor = getattr(ledger, "anchor", None)
    if anchor is None:
        return []
    from .anchor_tsa import Rfc3161Anchor

    if isinstance(anchor, Rfc3161Anchor):
        info = anchor.describe()
        bounded = info["max_unanchored_entries"] is not None or info["max_unanchored_age"] is not None
        return [
            _verdict(bounded, "anchor_backlog_bound",
                     "new releases are refused once too many entries, or entries that are too old, have no timestamp",
                     "no bound: while the TSA is unreachable the unstamped tail grows without limit, and removing "
                     "it cannot be detected"),
            Check("receipt_export", UNKNOWN,
                  "a hook receives every receipt; whether its destination is out of the ledger writer's reach is a "
                  "deployment fact" if info["exports_receipts"] else
                  "no export hook: receipts exist only beside the ledger, so an attacker who rewrites both is not "
                  "detected"),
            Check("anchor_kind", PASS, f"RFC 3161 time-stamp anchor with {info['pinned_certificates']} pinned "
                                       "TSA certificate(s); tokens are re-verified on every read"),
            Check("anchor_independence", UNKNOWN,
                  "the TSA proves a head existed. It does not remember your ledger: keep the receipts file "
                  "where the ledger's writer cannot rewrite it, or rollback goes unnoticed"),
        ]
    return [Check("anchor_independence", UNKNOWN,
                  f"{type(anchor).__name__}: whether this anchor is out of the ledger writer's reach is a "
                  "deployment fact")]


#: What ZTS recommends for Enforcer's own limits. They are Enforcer's defaults, kept here on purpose: a
#: deployment that loosens one is making a choice about how long a stolen or revoked grant stays usable,
#: and readiness says so (UNKNOWN, never FAIL: the choice is the operator's).
RECOMMENDED_LIMITS = {
    "max_grant_lifetime_seconds": 300.0,
    "allowed_clock_skew_seconds": 5.0,
    "max_revalidation_age_seconds": 30.0,
}


def _describe(gate: Any) -> dict[str, Any] | None:
    """Enforcer's own account of how it is configured (``Enforcer.describe()``).

    Identifiers, limits and the replay store's description; never the adapter objects. None when this
    Enforcer cannot describe itself or the call fails: callers must treat that as UNKNOWN.
    """
    describe = getattr(getattr(gate, "enforcer", None), "describe", None)
    if not callable(describe):
        return None
    try:
        out = describe()
    except Exception:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
        return None
    return out if isinstance(out, dict) else None


def _adapters(gate: Any) -> tuple[Any, Any, Any]:
    """The verifier, status source and replay store Enforcer was built with, or None for each it will not show.

    ``Enforcer.describe()`` reports identifiers and facts, not the objects, which Enforcer returns through
    public read-only properties. A missing property gives None, and the checks then say UNKNOWN, never PASS.
    An identifier string is not enough to PASS on: a custom adapter can copy one.
    """
    enforcer = getattr(gate, "enforcer", None)
    return (getattr(enforcer, "verifier", None), getattr(enforcer, "revalidator", None),
            getattr(enforcer, "replay_store", None))


def _probe_enforcer(gate: Any) -> list[Check]:
    """Look at how Enforcer was configured.

    Identifiers, limits and the replay store come from Enforcer's public ``describe()``. ZTS's own
    adapters (the Ed25519 verifier, the HTTPS status client, the PostgreSQL replay store) are inspected
    as objects, so they can PASS for what this process verifies about them. Anything custom stays UNKNOWN
    however it is named: facts taken from ``describe()`` can only produce FAIL or UNKNOWN, never PASS.
    Nothing here can say whether a trust root is *legitimate*.
    """
    described = _describe(gate)
    verifier, revalidator, store = _adapters(gate)
    checks = [
        _probe_verifier(verifier, (described or {}).get("verifier_id")),
        _probe_rollback(verifier),
        _probe_status(revalidator, verifier, (described or {}).get("revalidator_id")),
    ]
    checks += _probe_replay_store(store, (described or {}).get("replay_store"))
    checks.append(_probe_policy(described))
    checks.append(_probe_reask(gate))
    checks.append(_probe_identity(getattr(gate, "identity_verifier", None)))
    return checks


def _probe_identity(hook: Any) -> Check:
    """ZTS's own identity verifier can PASS for what this process sees (a usable ``identity`` key). Anything else stays UNKNOWN."""
    name = "identity_authentication"
    from .identity import Ed25519IdentityVerifier
    from .trust import TrustRootError

    if hook is None:
        return Check(name, UNKNOWN, "no identity verifier: the grant issuer is the only authentication of the subject")
    if isinstance(hook, Ed25519IdentityVerifier):
        try:
            usable = _usable_keys(hook.trust, "identity")
        except TrustRootError as exc:
            return Check(name, FAIL, f"the trust root cannot be loaded: {exc}")
        if usable == 0:
            return Check(name, FAIL, "the trust root has no usable identity key: every identity will be refused")
        return Check(name, PASS, f"ZTS identity verifier for audience {hook.audience!r}, {usable} usable identity key(s). "
                                 "Whether the identity provider authenticates people properly is not something this can check")
    return Check(name, UNKNOWN, "an identity verifier is configured; ZTS cannot verify what it does")


def _probe_reask(gate: Any) -> Check:
    """Whether the status source is asked again just before delivery. A setting of this very process, so it can PASS."""
    name = "status_recheck"
    flag = getattr(gate, "reask_status", None)
    if flag is True:
        return Check(name, PASS, "the status source is asked again just before delivery (the revocation window is "
                                 "one round trip, not zero)")
    if flag is False:
        return Check(name, UNKNOWN, "the status source is asked once, before the grant is spent; a revocation that "
                                    "lands before delivery is not seen (reask_status=True asks again)")
    return Check(name, UNKNOWN, "this gate does not report whether it asks the status source a second time")


def _probe_policy(described: dict[str, Any] | None) -> Check:
    name = "enforcer_policy"
    policy = (described or {}).get("policy")
    if not isinstance(policy, dict):
        return Check(name, UNKNOWN, "this Enforcer cannot report its limits")
    looser = []
    for key, recommended in RECOMMENDED_LIMITS.items():
        value = policy.get(key)
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return Check(name, UNKNOWN, f"could not read {key}")
        if value > recommended:
            looser.append(f"{key.removesuffix('_seconds')} {value:g}s (recommended at most {recommended:g}s)")
    if looser:
        return Check(name, UNKNOWN, "looser than ZTS recommends: " + "; ".join(looser) + ". A longer limit "
                                    "widens how long a stolen or revoked grant stays usable; confirm it is intended")
    return Check(name, PASS, "Enforcer's grant lifetime, clock skew and status age are at or below the recommended limits")


def _generic_adapter(ident: Any, name: str) -> Check | None:
    if not isinstance(ident, str):
        return Check(name, UNKNOWN, "could not read the adapter's identifier")
    if ident.startswith("reject-all"):
        return Check(name, FAIL, f"{ident}: Enforcer's reject-everything default is still in place")
    if ident.startswith("tests/") or ident.startswith("test-"):
        return Check(name, FAIL, f"{ident}: this identifies itself as a test fixture")
    return None


def _usable_keys(trust: Any, role: str) -> int:
    from datetime import datetime

    root = trust.current() if hasattr(trust, "current") else trust
    now = datetime.now(UTC)
    return sum(1 for k in root.keys.values() if k.role == role and k.usable_at(now))


def _probe_verifier(verifier: Any, described_id: Any = None) -> Check:
    name = "proof_verifier"
    found = _generic_adapter(described_id if described_id is not None else getattr(verifier, "verifier_id", None), name)
    if found is not None:
        return found
    from .trust import Ed25519GrantVerifier, TrustRootError

    if isinstance(verifier, Ed25519GrantVerifier):
        if find_spec("cryptography") is None:
            return Check(name, FAIL, "the cryptography package is not installed: every proof will be refused")
        try:
            usable = _usable_keys(verifier.trust, "grant")
        except TrustRootError as exc:
            return Check(name, FAIL, f"the trust root cannot be loaded: {exc}")
        if usable == 0:
            return Check(name, FAIL, "the trust root has no usable grant key: every proof will be refused")
        return Check(name, PASS, f"ZTS Ed25519 verifier, one algorithm, {usable} usable grant key(s). "
                                 "Whether the trust root itself is legitimate is not something this can check")
    return Check(name, UNKNOWN, f"{getattr(verifier, 'verifier_id', '?')}: a custom verifier; ZTS cannot "
                                "verify what it does. Review and exercise it")


def _probe_rollback(verifier: Any) -> Check:
    """Can an older copy of the trust root bring a revoked key back? PASS only if something refuses that."""
    name = "trust_root_rollback"
    from .trust import Ed25519GrantVerifier, FileTrustRoot

    trust = getattr(verifier, "trust", None)
    if not isinstance(verifier, Ed25519GrantVerifier) or not isinstance(trust, FileTrustRoot):
        return Check(name, UNKNOWN, "not a file trust root managed by ZTS: how an older copy is kept out is the "
                                    "operator's to establish")
    kind = trust.describe()["rollback_protection"]
    if kind == "serial_store":
        return Check(name, PASS, "a serial store refuses any trust root older than one already accepted. It does "
                                 "not stop someone who can write the file from authoring a newer one")
    if kind == "pinned_digest":
        return Check(name, PASS, "the file is pinned to a digest, so no other content is accepted. Every rotation "
                                 "therefore needs a restart with the new digest")
    return Check(name, UNKNOWN, "nothing stops an older copy of the trust root from being put back, which would "
                                "un-revoke a key. Use a serial store or a pinned digest")


def _probe_status(revalidator: Any, verifier: Any, described_id: Any = None) -> Check:
    name = "status_source"
    found = _generic_adapter(
        described_id if described_id is not None else getattr(revalidator, "revalidator_id", None), name)
    if found is not None:
        return found
    from .status import HttpStatusRevalidator
    from .trust import TrustRootError

    if isinstance(revalidator, HttpStatusRevalidator):
        try:
            usable = _usable_keys(revalidator.trust, "status")
        except TrustRootError as exc:
            return Check(name, FAIL, f"the trust root cannot be loaded: {exc}")
        if usable == 0:
            return Check(name, FAIL, "the trust root has no usable status key: every status answer will be refused")
        tls = revalidator.describe()["tls"]
        if tls == "unverified":
            return Check(name, FAIL, f"{revalidator.revalidator_id}: the TLS context does not require a "
                                     "verified certificate and host name")
        if tls == "custom_transport":
            return Check(name, UNKNOWN, f"{revalidator.revalidator_id}: a caller-supplied transport carries the "
                                        "request; ZTS cannot see whether it verifies TLS. Answers are still "
                                        "signature-checked and challenge-bound")
        return Check(name, PASS, f"HTTPS signed status API ({revalidator.revalidator_id}), live per release, no "
                                 f"cache, challenge-bound, {usable} usable status key(s). Reachability is not tested here")
    return Check(name, UNKNOWN, f"{getattr(revalidator, 'revalidator_id', '?')}: a custom status source; ZTS "
                                "cannot verify what it does. Review and exercise it")


def _probe_replay_store(store: Any, described: Any = None) -> list[Check]:
    """``described`` is the replay store's own description from ``Enforcer.describe()``. From it only a
    FAIL or an UNKNOWN can come (a store can claim anything about itself); PASS needs the real object."""
    name = "replay_store"
    if store is None:
        return [Check(name, UNKNOWN, "could not read the replay store")]
    from .replay_postgres import PostgresReplayStore

    if isinstance(store, PostgresReplayStore):
        info = store.describe()
        healthy = store.health()
        checks = [Check(name, PASS if healthy else FAIL,
                        "shared PostgreSQL store: reachable, with the two uniqueness constraints in place. "
                        "Replication and failover durability are the operator's to confirm" if healthy
                        else "the PostgreSQL replay store is unreachable or lacks its uniqueness constraints")]
        mode = info.get("sslmode")
        host = str(info.get("host", ""))
        local = host.startswith("/") or host in ("localhost", "127.0.0.1", "::1")
        if mode == "verify-full":
            checks.append(Check("replay_store_tls", PASS, f"sslmode={mode}"))
        elif mode == "verify-ca":
            checks.append(Check("replay_store_tls", UNKNOWN, "sslmode=verify-ca checks the certificate chain but not "
                                                             "the host name: any server holding a certificate from "
                                                             "that CA is accepted. Use verify-full"))
        elif local:
            checks.append(Check("replay_store_tls", UNKNOWN, f"sslmode={mode} on a local connection"))
        else:
            checks.append(Check("replay_store_tls", FAIL, f"sslmode={mode} to {host}: the replay database "
                                                         "connection is not verified TLS"))
        return checks
    sqlite = _sqlite_durability(described)
    if sqlite is not None:
        if sqlite:
            return [Check(name, UNKNOWN, "file-backed SQLite: survives a restart on this host, but is not shared "
                                         "across hosts. Whether that matches the deployment is the operator's to confirm")]
        return [Check(name, FAIL, "in-memory SQLite: every spent grant is forgotten at restart")]
    return [Check(name, UNKNOWN, f"{type(store).__name__}: durability and cross-host consistency "
                                 "are the operator's to verify")]


def _sqlite_durability(described: Any) -> bool | None:
    """Is this Enforcer's own SQLite replay store file-backed, as ``describe()`` reports it? None if it is not
    that store, or cannot be told."""
    if isinstance(described, dict) and described.get("kind") == "sqlite":
        durable = described.get("durable")
        return durable if isinstance(durable, bool) else None
    return None


def _runtime_adapters(gate: Any) -> list[Check]:
    """Live state of ZTS's own adapters. A configuration check passes once; these run on every health call,
    so a trust root that was emptied, rolled back or made unreadable, or a replay table that lost a
    constraint, shows up as degraded instead of staying "ok" until the next release is refused."""
    verifier, revalidator, store = _adapters(gate)
    out: list[Check] = []
    from .identity import Ed25519IdentityVerifier
    from .replay_postgres import PostgresReplayStore
    from .status import HttpStatusRevalidator
    from .trust import Ed25519GrantVerifier, TrustRootError

    for adapter, cls, role, name in ((verifier, Ed25519GrantVerifier, "grant", "trust_root_grant_keys"),
                                     (revalidator, HttpStatusRevalidator, "status", "trust_root_status_keys")):
        if isinstance(adapter, cls):
            try:
                usable = _usable_keys(adapter.trust, role)
            except TrustRootError as exc:
                out.append(Check(name, FAIL, f"the trust root cannot be loaded: {exc}"))
                continue
            out.append(_verdict(usable > 0, name, f"{usable} usable {role} key(s)",
                                f"no usable {role} key: every proof or status answer will be refused"))
    hook = getattr(gate, "identity_verifier", None)
    if isinstance(hook, Ed25519IdentityVerifier):
        try:
            usable = _usable_keys(hook.trust, "identity")
        except TrustRootError as exc:
            out.append(Check("trust_root_identity_keys", FAIL, f"the trust root cannot be loaded: {exc}"))
        else:
            out.append(_verdict(usable > 0, "trust_root_identity_keys", f"{usable} usable identity key(s)",
                                "no usable identity key: every identity will be refused"))
    if isinstance(store, PostgresReplayStore):
        out.append(_verdict(store.health(), "replay_store_live",
                            "the replay database answers and both uniqueness constraints are in place",
                            "the replay database is unreachable or a uniqueness constraint is missing"))
    return out


def check_runtime(tower: Any) -> list[Check]:
    """Live checks: is the thing working right now."""
    checks: list[Check] = []
    ok, reason = tower.ledger.verify_stored()
    checks.append(_verdict(ok, "ledger_chain", "the hash chain verifies", f"the chain does not verify: {reason}"))
    if tower.ledger.anchored:
        ok, reason = tower.ledger.verify_anchored(walk=not ok)
        checks.append(_verdict(ok, "ledger_anchor_match", "the chain matches the anchor", f"anchor check failed: {reason}"))
    gate = tower.release_gate
    if gate is not None:
        checks += _runtime_adapters(gate)
        from .release import _load_enforcer  # lazy: Enforcer is optional

        try:
            _load_enforcer()
            checks.append(Check("enforcer_importable", PASS, "Enforcer imports and is a supported release"))
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            checks.append(Check("enforcer_importable", FAIL, str(exc)))
        try:
            gate.dock.connect()
            checks.append(Check("cns_importable", PASS, "CNS imports and is a supported release"))
        except Exception as exc:  # noqa: BLE001 - fails closed (reviewed 2026-12-01)
            checks.append(Check("cns_importable", FAIL, str(exc)))
    anchor = getattr(tower.ledger, "anchor", None)
    last_error = getattr(anchor, "last_error", None)
    if anchor is not None and hasattr(anchor, "last_error"):
        if last_error is None and getattr(anchor, "published", 1) == 0:
            checks.append(Check("anchor_service", UNKNOWN, "the timestamp authority has not been asked yet; "
                                                           "reachability is untested until the first release"))
        else:
            checks.append(_verdict(last_error is None, "anchor_service", "the last anchor publish succeeded",
                                   f"the last anchor publish failed: {last_error}"))
        why = tower.ledger.anchor_behind(catch_up=False)
        checks.append(_verdict(why is None, "anchor_backlog", "the anchor is within its bound",
                               f"the anchor is too far behind ({why}): new releases are refused until it catches up"))
        if getattr(anchor, "last_export_error", None) is not None:
            checks.append(Check("receipt_export_live", FAIL, "the last receipt could not be handed to the export "
                                                             f"hook ({anchor.last_export_error}); re-export with receipts()"))
        missing = getattr(anchor, "unexported", ())
        if missing:
            checks.append(Check("receipt_export_gap", FAIL, f"{len(missing)} receipt(s) never reached the export "
                                                            "destination, from entry "
                                                            f"{missing[0]}: send them with resend()"))
    checks.append(_verdict(not tower.closing, "accepting_work", "accepting releases", "the tower is closed or closing"))
    return checks


__all__ = [
    "AVAILABILITY_REASONS",
    "EXPECTED_REASONS",
    "FAIL",
    "LOGGER",
    "PASS",
    "SECURITY_REASONS",
    "UNKNOWN",
    "Check",
    "ProductionConfigError",
    "ReadinessReport",
    "ReleaseMetrics",
    "audit_event",
    "check_configuration",
    "check_runtime",
    "log_event",
]
