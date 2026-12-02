from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class EpistemicStatus(str, Enum):
    KNOWN = "KNOWN"
    UNKNOWN = "UNKNOWN"
    INVALID = "INVALID"


@dataclass(frozen=True, slots=True)
class AuthorityProvenanceArtifact:
    # Identity
    tenant_id: str | None
    subject_id: str | None
    roles: tuple[str, ...]
    identity_status: EpistemicStatus

    # Trust / Authentication
    trust_level: str | None
    authentication_method: str | None
    verified: bool
    signature_present: bool
    trust_status: EpistemicStatus

    # Authority
    authority_source: str | None
    authority_id: str | None
    delegation_chain: tuple[str, ...]
    delegation_status: EpistemicStatus
    scope: tuple[str, ...]
    scope_status: EpistemicStatus
    claimed_action: str | None
    authority_status: EpistemicStatus

    # Provenance / Integrity
    provenance_ref: str | None
    subject_digest: str | None
    canonical_representation: str | None
    integrity_status: EpistemicStatus

    # Contract metadata
    cns_contract_version: str | None
    adapter_version: str
    compatibility_status: str
    translation_notes: tuple[str, ...]

    # Overall
    overall_status: EpistemicStatus
