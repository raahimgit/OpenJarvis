"""Fail-closed authorization policy, HMAC signing/verification, and risk-specific limits."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Mapping, Optional

from jarvis_core.contracts.action import ActionRecord
from jarvis_core.contracts.common import (
    FailureCategory,
    FailureRecord,
    RiskClass,
    utc_now_iso,
)
from jarvis_core.contracts.permission import (
    ApprovalMethod,
    ApprovalOutcome,
    ApprovalScope,
    KeyStatus,
    PermissionDecision,
    PermissionRequest,
    SigningKeyMaterial,
)
from jarvis_core.ports.executor import SigningKeyProviderPort


@dataclass(frozen=True, slots=True)
class RiskApprovalLimits:
    """Per-RiskClass ceiling for approval TTL, uses, and one-time enforcement."""

    max_ttl_seconds: int
    max_uses: int
    require_one_time: bool


DEFAULT_RISK_LIMITS: Dict[RiskClass, RiskApprovalLimits] = {
    RiskClass.LOW: RiskApprovalLimits(max_ttl_seconds=900, max_uses=5, require_one_time=False),
    RiskClass.MEDIUM: RiskApprovalLimits(max_ttl_seconds=300, max_uses=1, require_one_time=True),
    RiskClass.HIGH: RiskApprovalLimits(max_ttl_seconds=120, max_uses=1, require_one_time=True),
    RiskClass.CRITICAL: RiskApprovalLimits(max_ttl_seconds=60, max_uses=1, require_one_time=True),
}


class _LegacySingleKeyProvider:
    """Backward-compatible wrapper for callers passing a raw signing_key."""

    def __init__(self, secret: bytes, key_id: str = "legacy-default") -> None:
        self._mat = SigningKeyMaterial(
            key_id=key_id,
            secret=secret,
            status=KeyStatus.ACTIVE,
            created_at_utc=utc_now_iso(),
        )

    def get_active_signing_key(self) -> SigningKeyMaterial:
        return self._mat

    def get_verification_key(self, key_id: str) -> Optional[SigningKeyMaterial]:
        return self._mat if key_id == self._mat.key_id else None


def compute_hmac_signature(decision: PermissionDecision, signing_key: bytes) -> str:
    """Compute HMAC-SHA256 signature over a PermissionDecision's canonical payload."""
    payload = decision.signing_payload_digest().encode("utf-8")
    mac = hmac.new(signing_key, payload, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{mac}"


def sign_decision(
    decision: PermissionDecision,
    signing_key: bytes,
    *,
    key_id: Optional[str] = None,
) -> PermissionDecision:
    """Return a copy of *decision* with a valid HMAC-SHA256 signature and key_id."""
    effective_key_id = key_id or decision.key_id
    with_key = PermissionDecision(
        permission_decision_id=decision.permission_decision_id,
        permission_request_id=decision.permission_request_id,
        task_id=decision.task_id,
        action_id=decision.action_id,
        outcome=decision.outcome,
        bound_plan_digest=decision.bound_plan_digest,
        approving_principal=decision.approving_principal,
        principal_authenticated=decision.principal_authenticated,
        approval_method=decision.approval_method,
        decided_at_utc=decision.decided_at_utc,
        expires_at_utc=decision.expires_at_utc,
        one_time=decision.one_time,
        max_uses=decision.max_uses,
        reauth_verified=decision.reauth_verified,
        key_id=effective_key_id,
        hmac_signature="",
        version=decision.version,
    )
    sig = compute_hmac_signature(with_key, signing_key)
    return PermissionDecision(
        permission_decision_id=with_key.permission_decision_id,
        permission_request_id=with_key.permission_request_id,
        task_id=with_key.task_id,
        action_id=with_key.action_id,
        outcome=with_key.outcome,
        bound_plan_digest=with_key.bound_plan_digest,
        approving_principal=with_key.approving_principal,
        principal_authenticated=with_key.principal_authenticated,
        approval_method=with_key.approval_method,
        decided_at_utc=with_key.decided_at_utc,
        expires_at_utc=with_key.expires_at_utc,
        one_time=with_key.one_time,
        max_uses=with_key.max_uses,
        reauth_verified=with_key.reauth_verified,
        key_id=effective_key_id,
        hmac_signature=sig,
        version=with_key.version,
    )


def _parse_utc(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class ApprovalPolicyEngine:
    """Enforces fail-closed risk limits, scope-binding, managed HMAC integrity, and expiry."""

    def __init__(
        self,
        signing_key: Optional[bytes] = None,
        *,
        key_provider: Optional[SigningKeyProviderPort] = None,
        risk_limits: Optional[Mapping[RiskClass, RiskApprovalLimits]] = None,
    ) -> None:
        if key_provider is not None:
            self._key_provider: SigningKeyProviderPort = key_provider
        elif signing_key is not None:
            if len(signing_key) < 16:
                raise ValueError("signing_key must be at least 16 bytes")
            self._key_provider = _LegacySingleKeyProvider(signing_key)
        else:
            raise ValueError("Either key_provider or signing_key must be provided")

        self._risk_limits: Dict[RiskClass, RiskApprovalLimits] = (
            dict(risk_limits) if risk_limits is not None else dict(DEFAULT_RISK_LIMITS)
        )

    def _get_limits(self, risk_class: RiskClass) -> Optional[RiskApprovalLimits]:
        if risk_class == RiskClass.UNKNOWN:
            return None
        return self._risk_limits.get(risk_class)

    def build_request(
        self,
        *,
        permission_request_id: str,
        action: ActionRecord,
        reason: str,
        expires_at_utc: str,
        untrusted_context_present: bool = False,
        requested_max_uses: int = 1,
    ) -> PermissionRequest:
        limits = self._get_limits(action.risk_class)
        if limits is not None:
            now_dt = datetime.now(timezone.utc)
            try:
                exp_dt = _parse_utc(expires_at_utc)
            except ValueError as exc:
                raise ValueError(f"Invalid expires_at_utc: {exc}") from exc
            ttl_seconds = (exp_dt - now_dt).total_seconds()
            if ttl_seconds > limits.max_ttl_seconds:
                raise ValueError(
                    f"Requested approval TTL ({ttl_seconds:.1f}s) exceeds "
                    f"{action.risk_class.value} limit ({limits.max_ttl_seconds}s)"
                )
            if requested_max_uses > limits.max_uses:
                raise ValueError(
                    f"Requested max_uses ({requested_max_uses}) exceeds "
                    f"{action.risk_class.value} limit ({limits.max_uses})"
                )
            one_time = True if limits.require_one_time else (requested_max_uses == 1)
        else:
            one_time = True

        scope = ApprovalScope(
            task_id=action.task_id,
            action_id=action.action_id,
            operation=action.operation,
            target_digest=action.target.canonical_digest(),
            arguments_digest=action.arguments_digest,
            expected_effects_digest=action.expected_effects_digest(),
            plan_digest=action.compute_plan_digest(),
            one_time=one_time,
            max_uses=requested_max_uses,
        )
        return PermissionRequest(
            permission_request_id=permission_request_id,
            task_id=action.task_id,
            action_id=action.action_id,
            trace_id=action.trace_id,
            risk_class=action.risk_class,
            scope=scope,
            reason=reason,
            requested_at_utc=utc_now_iso(),
            expires_at_utc=expires_at_utc,
            untrusted_context_present=untrusted_context_present,
        )

    def validate_decision(
        self,
        *,
        action: ActionRecord,
        decision: PermissionDecision,
        untrusted_context_present: bool = False,
        now_utc: Optional[str] = None,
    ) -> Optional[FailureRecord]:
        """Validate managed HMAC signature, risk limits, authentication, scope, and expiry."""
        # 1. Verify HMAC signature via managed key provider (fail closed; never leak key material)
        try:
            key_mat = self._key_provider.get_verification_key(decision.key_id)
        except Exception:
            return FailureRecord(
                category=FailureCategory.APPROVAL_INVALID_SIGNATURE,
                code="key_provider_unavailable",
                message="Signing key provider unavailable or returned an invalid response.",
                retryable=False,
                requires_reconciliation=False,
            )

        if not isinstance(key_mat, SigningKeyMaterial) or not isinstance(key_mat.secret, bytes):
            return FailureRecord(
                category=FailureCategory.APPROVAL_INVALID_SIGNATURE,
                code="missing_or_corrupted_verification_key",
                message="Verification key is missing or corrupted.",
                retryable=False,
                requires_reconciliation=False,
            )
        if key_mat.status == KeyStatus.REVOKED:
            return FailureRecord(
                category=FailureCategory.APPROVAL_REVOKED,
                code="signing_key_revoked",
                message="Signing key has been revoked.",
                retryable=False,
                requires_reconciliation=False,
            )

        expected_sig = compute_hmac_signature(decision, key_mat.secret)
        if not hmac.compare_digest(decision.hmac_signature, expected_sig):
            return FailureRecord(
                category=FailureCategory.APPROVAL_INVALID_SIGNATURE,
                code="invalid_hmac_signature",
                message="PermissionDecision HMAC signature verification failed.",
                retryable=False,
                requires_reconciliation=False,
            )

        # 2. Outcome & authenticated principal
        if decision.outcome != ApprovalOutcome.APPROVED:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code=f"approval_{decision.outcome.value}",
                message=f"Approval outcome was '{decision.outcome.value}'.",
                retryable=False,
                requires_reconciliation=False,
            )
        if not decision.principal_authenticated or not decision.approving_principal:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="unauthenticated_principal",
                message="Approving principal is not authenticated.",
                retryable=False,
                requires_reconciliation=False,
            )

        # 3. Risk-specific fail-closed checks & limits
        if action.risk_class == RiskClass.UNKNOWN:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="unknown_risk_fail_closed",
                message="Actions with RiskClass.UNKNOWN fail closed.",
                retryable=False,
                requires_reconciliation=False,
            )
        limits = self._get_limits(action.risk_class)
        if limits is None:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="missing_risk_configuration",
                message=f"No risk policy configured for '{action.risk_class.value}'; failing closed.",
                retryable=False,
                requires_reconciliation=False,
            )
        if decision.max_uses < 1 or decision.max_uses > limits.max_uses:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="max_uses_exceeds_risk_limit",
                message=f"Decision max_uses={decision.max_uses} exceeds limit {limits.max_uses}.",
                retryable=False,
                requires_reconciliation=False,
            )
        if limits.require_one_time and not decision.one_time:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="one_time_required_for_risk",
                message=f"RiskClass '{action.risk_class.value}' requires one_time approval.",
                retryable=False,
                requires_reconciliation=False,
            )
        if action.risk_class == RiskClass.CRITICAL and (
            decision.approval_method != ApprovalMethod.OS_AUTH_PROMPT
            or not decision.reauth_verified
        ):
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="critical_requires_os_reauth",
                message="CRITICAL risk actions require OS_AUTH_PROMPT with reauth_verified=True.",
                retryable=False,
                requires_reconciliation=False,
            )
        if untrusted_context_present and action.risk_class in {
            RiskClass.MEDIUM,
            RiskClass.HIGH,
            RiskClass.CRITICAL,
        } and decision.approval_method == ApprovalMethod.POLICY_AUTO:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="untrusted_context_blocks_auto_approval",
                message="Untrusted UI context forbids POLICY_AUTO approval.",
                retryable=False,
                requires_reconciliation=False,
            )

        # 4. Canonical plan-digest scope binding
        current_digest = action.compute_plan_digest()
        if decision.bound_plan_digest != current_digest:
            return FailureRecord(
                category=FailureCategory.SCOPE_MISMATCH,
                code="plan_digest_mismatch",
                message="Action plan changed after approval; new approval required.",
                retryable=False,
                requires_reconciliation=False,
            )

        # 5. Expiry & TTL ceiling check
        try:
            now_dt = _parse_utc(now_utc or utc_now_iso())
            decided_dt = _parse_utc(decision.decided_at_utc)
            exp_dt = _parse_utc(decision.expires_at_utc)
        except ValueError:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="invalid_expiry_timestamp",
                message="PermissionDecision contains an invalid timestamp.",
                retryable=False,
                requires_reconciliation=False,
            )

        if (exp_dt - decided_dt).total_seconds() > limits.max_ttl_seconds:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="ttl_exceeds_risk_limit",
                message=(
                    f"Decision TTL exceeds {action.risk_class.value} "
                    f"limit ({limits.max_ttl_seconds}s)."
                ),
                retryable=False,
                requires_reconciliation=False,
            )
        if now_dt >= exp_dt:
            return FailureRecord(
                category=FailureCategory.APPROVAL_EXPIRED,
                code="approval_expired",
                message="PermissionDecision expired before execution.",
                retryable=False,
                requires_reconciliation=False,
            )

        return None
