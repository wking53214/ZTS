from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from .artifacts import AuthorityProvenanceArtifact, EpistemicStatus
from .errors import CNSContractError, CNSUnavailableError, CNSVerificationError
from .translation import ADAPTER_VERSION, make_unavailable_artifact, translate_identity

# CNS_CONTRACT_VERSION is the CNS release this seam was first frozen and
# verified against (tag v2.3.0, commit 41592fb7b6735abe140f745353c09ba3eed8e7a2),
# and the oldest release the dock accepts. It is not the pin: pyproject.toml
# pins CNS v5.0.0 (see the major 5 note below). CNS adds a field only with a default in a minor
# release and removes or renames one only in a new major release (the
# VERSIONING note in cns/__init__.py), and validate_contract checks the
# IdentityContext fields themselves. So any release of an accepted major version
# at or above this one is accepted, and a new major version is refused until
# ZTS moves to it deliberately. Releases before this one are refused because
# nothing here was verified against them; the previous floor of 1.4.0 refused
# the very release the package pins.
#
# Major 3 was accepted after reading CNS 3.0.0's release note: its one breaking
# change is that subject_digest now refuses a str, int, float, dict, list or
# tuple SUBCLASS (a str Enum, for one). Plain values digest exactly as before.
# The dock hands CNS plain values, so an identity whose fields are plain
# behaves the same; an identity carrying a subclass is denied (fail closed),
# and test_cns_three.py holds both facts.
#
# Major 4 was accepted when ZTS moved its pin to v4.3.0. Its release note lists
# one breaking change: subject_digest refuses a Mapping that is not a dict and
# a non-text Sequence that is not a list or tuple. The dock hands CNS a dict
# whose roles are a list, so it is unaffected.
#
# Major 5 was accepted when ZTS moved its pin to v5.0.0. Every breaking change in
# its release note is in cns_composition, which ZTS does not import; the cns
# package is the same as in 4.5.1 but for its version string.
CNS_CONTRACT_VERSION = "2.3.0"
CNS_ACCEPTED_MAJORS = (2, 3, 4, 5)


def cns_version_supported(version: Any) -> bool:
    """Whether a CNS ``__version__`` is one this dock accepts.

    Only a plain ``X.Y.Z`` string is read; anything else is refused.
    """
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        return False
    found = tuple(int(part) for part in version.split("."))
    floor = tuple(int(part) for part in CNS_CONTRACT_VERSION.split("."))
    return found[0] in CNS_ACCEPTED_MAJORS and found >= floor


class CNSDock:
    """Narrow ZTS docking seam for the canonical CNS contract.

    The dock translates CNS contract data into ZTS's normalized artifact.
    It does not authorize, approve, or release anything.
    """

    def __init__(self) -> None:
        # Typed Any on purpose: they hold CNS's own types, imported lazily by connect(), and
        # stay None until then. Every method that reads them calls validate_contract() first,
        # which connects, so none of them is read while still None.
        self._cns: Any = None
        self._cns_digest: Any = None
        self._cns_version: str | None = None

    def connect(self) -> None:
        """Import the canonical CNS contract lazily."""
        try:
            import cns
            from cns.gate import subject_digest
            from cns.governance import IdentityContext
        except (ImportError, ModuleNotFoundError) as exc:
            raise CNSUnavailableError("canonical CNS is unavailable") from exc

        actual_version = getattr(cns, "__version__", None)
        if not cns_version_supported(actual_version):
            raise CNSContractError(
                f"incompatible CNS version: expected "
                f"{CNS_CONTRACT_VERSION} or a later release of major version "
                f"{' or '.join(str(m) for m in CNS_ACCEPTED_MAJORS)}, got {actual_version}"
            )

        self._cns = IdentityContext
        self._cns_digest = subject_digest
        self._cns_version = actual_version

    def validate_contract(self) -> bool:
        """Validate that the available CNS contract matches the frozen seam."""
        if self._cns is None:
            self.connect()

        identity_type = self._cns
        required = (
            "tenant_id",
            "subject_id",
            "roles",
            "trust_level",
            "authentication_method",
            "verified",
            "signature",
        )

        missing = tuple(
            name
            for name in required
            if not hasattr(identity_type, "__dataclass_fields__")
            or name not in identity_type.__dataclass_fields__
        )

        if missing:
            raise CNSContractError(
                f"incompatible CNS IdentityContext; missing fields: {missing}"
            )

        return True

    def canonicalize(self, identity: Any) -> str:
        """Return a deterministic representation of the identity fields."""
        self.validate_contract()

        fields = (
            identity.tenant_id,
            identity.subject_id,
            tuple(identity.roles),
            getattr(identity.trust_level, "value", identity.trust_level),
            identity.authentication_method,
            bool(identity.verified),
            identity.signature,
        )

        return repr(fields)

    def identity_content(self, identity: Any) -> dict:
        """Return the identity fields as plain data, the content a CNS verdict binds to."""
        self.validate_contract()

        return {
            "tenant_id": identity.tenant_id,
            "subject_id": identity.subject_id,
            "roles": list(identity.roles),
            "trust_level": getattr(identity.trust_level, "value", identity.trust_level),
            "authentication_method": identity.authentication_method,
            "verified": bool(identity.verified),
            "signature": identity.signature,
        }

    def subject_digest(self, identity: Any) -> str:
        """Return CNS's own digest (``cns.gate.subject_digest``) of the identity.

        This is the value a CNS ``GateResult.subject_digest`` is compared with,
        so it must be computed the way CNS computes it, not ZTS's own way.
        """
        return self._cns_digest(self.identity_content(identity))

    def to_zts_artifact(
        self,
        identity: Any,
        *,
        compatibility_status: str = "compatible",
    ) -> AuthorityProvenanceArtifact:
        """Translate a CNS identity into the normalized ZTS artifact."""
        self.validate_contract()

        if not isinstance(identity, self._cns):
            raise CNSContractError(
                "identity is not a canonical CNS IdentityContext"
            )

        artifact = translate_identity(
            identity,
            cns_contract_version=self._cns_version,
            compatibility_status=compatibility_status,
        )

        digest = self.subject_digest(identity)

        return replace(
            artifact,
            subject_digest=digest,
            canonical_representation=self.canonicalize(identity),
            integrity_status=EpistemicStatus.KNOWN,
        )

    def verify_docked_artifact(
        self,
        identity: Any,
        artifact: AuthorityProvenanceArtifact,
    ) -> bool:
        """Verify representation and subject digest without authorizing."""
        expected_digest = self.subject_digest(identity)
        expected_canonical = self.canonicalize(identity)

        if artifact.subject_digest != expected_digest:
            raise CNSVerificationError("subject digest mismatch")

        if artifact.canonical_representation != expected_canonical:
            raise CNSVerificationError("canonical representation mismatch")

        return True

    def unavailable(self) -> AuthorityProvenanceArtifact:
        """Return the fail-closed non-authorizing CNS-unavailable artifact."""
        return make_unavailable_artifact()


__all__ = [
    "ADAPTER_VERSION",
    "CNS_ACCEPTED_MAJORS",
    "CNS_CONTRACT_VERSION",
    "CNSDock",
    "cns_version_supported",
]
