"""Permission & approval contracts — immutable decisions, HMAC binding, and grant state."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Tuple

from jarvis_core.contracts.common import SCHEMA_VERSION, RiskClass, sha256_canonical


class KeyStatus(str, Enum):
    ACTIVE = "active"
    RETIRED = "retired"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class SigningKeyMaterial:
    """HMAC key material with status; secret is excluded from repr to prevent log leaks."""

    key_id: str
    secret: bytes = field(repr=False)
    status: KeyStatus = KeyStatus.ACTIVE
    created_at_utc: str = ""
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.key_id:
            raise ValueError("key_id must be non-empty")
        if len(self.secret) < 16:
            raise ValueError("signing_key secret must be at least 16 bytes")


class ApprovalOutcome(str, Enum):
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    REVOKED = "revoked"


class ApprovalMethod(str, Enum):
    POLICY_AUTO = "policy_auto"
    INTERACTIVE_USER = "interactive_user"
    OS_AUTH_PROMPT = "os_auth_prompt"


@dataclass(frozen=True, slots=True)
class ApprovalScope:
    task_id: str
    action_id: str
    operation: str
    target_digest: str
    arguments_digest: str
    expected_effects_digest: str
    plan_digest: str
    one_time: bool = True
    max_uses: int = 1
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.max_uses < 1:
            raise ValueError("max_uses must be >= 1")
        if self.one_time and self.max_uses != 1:
            raise ValueError("one_time approval must have max_uses == 1")


@dataclass(frozen=True, slots=True)
class PermissionRequest:
    permission_request_id: str
    task_id: str
    action_id: str
    trace_id: str
    risk_class: RiskClass
    scope: ApprovalScope
    reason: str
    requested_at_utc: str
    expires_at_utc: str
    untrusted_context_present: bool = False
    version: str = SCHEMA_VERSION


@dataclass(frozen=True, slots=True)
class PermissionDecision:
    """Immutable authorization artifact signed with HMAC-SHA256 over canonical fields."""

    permission_decision_id: str
    permission_request_id: str
    task_id: str
    action_id: str
    outcome: ApprovalOutcome
    bound_plan_digest: str
    approving_principal: str
    principal_authenticated: bool
    approval_method: ApprovalMethod
    decided_at_utc: str
    expires_at_utc: str
    one_time: bool = True
    max_uses: int = 1
    reauth_verified: bool = False
    key_id: str = "legacy-default"
    hmac_signature: str = ""
    version: str = SCHEMA_VERSION

    def signing_payload_digest(self) -> str:
        """Canonical digest of all decision fields covered by HMAC signature."""
        return sha256_canonical(
            {
                "version": self.version,
                "permission_decision_id": self.permission_decision_id,
                "permission_request_id": self.permission_request_id,
                "task_id": self.task_id,
                "action_id": self.action_id,
                "outcome": self.outcome.value,
                "bound_plan_digest": self.bound_plan_digest,
                "approving_principal": self.approving_principal,
                "principal_authenticated": self.principal_authenticated,
                "approval_method": self.approval_method.value,
                "decided_at_utc": self.decided_at_utc,
                "expires_at_utc": self.expires_at_utc,
                "one_time": self.one_time,
                "max_uses": self.max_uses,
                "reauth_verified": self.reauth_verified,
                "key_id": self.key_id,
            }
        )


@dataclass(frozen=True, slots=True)
class PermissionGrantState:
    """Separated mutable-lifecycle ledger entry for atomic consumption and revocation."""

    permission_decision_id: str
    uses_remaining: int
    consumed_attempt_ids: Tuple[str, ...] = ()
    revoked_at_utc: Optional[str] = None
    revocation_reason: Optional[str] = None
    version: str = SCHEMA_VERSION
