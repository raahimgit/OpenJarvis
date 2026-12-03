"""Fail-closed authorization policy, HMAC signing/verification, and scope checks."""

from __future__ import annotations

import hmac
import hashlib
from datetime import datetime, timezone
from typing import Optional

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
    PermissionDecision,
    PermissionRequest,
)


def compute_hmac_signature(decision: PermissionDecision, signing_key: bytes) -> str:
    """Compute HMAC-SHA256 signature over a PermissionDecision's canonical payload."""
    payload = decision.signing_payload_digest().encode("utf-8")
    mac = hmac.new(signing_key, payload, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{mac}"


def sign_decision(decision: PermissionDecision, signing_key: bytes) -> PermissionDecision:
    """Return a copy of *decision* with a valid HMAC-SHA256 signature."""
    sig = compute_hmac_signature(decision, signing_key)
    return PermissionDecision(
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
        hmac_signature=sig,
        version=decision.version,
    )


def _parse_utc(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class ApprovalPolicyEngine:
    """Enforces fail-closed risk, scope-binding, HMAC integrity, and expiry rules."""

    def __init__(self, signing_key: bytes) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self._signing_key = signing_key

    def build_request(
        self,
        *,
        permission_request_id: str,
        action: ActionRecord,
        reason: str,
        expires_at_utc: str,
        untrusted_context_present: bool = False,
    ) -> PermissionRequest:
        one_time = action.risk_class != RiskClass.LOW
        scope = ApprovalScope(
            task_id=action.task_id,
            action_id=action.action_id,
            operation=action.operation,
            target_digest=action.target.canonical_digest(),
            arguments_digest=action.arguments_digest,
            expected_effects_digest=action.expected_effects_digest(),
            plan_digest=action.compute_plan_digest(),
            one_time=one_time,
            max_uses=1,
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
        """Validate cryptographic signature, authentication, risk rules, scope, and expiry."""
        # 1. Verify HMAC signature (prevents tampered/forged decisions)
        expected_sig = compute_hmac_signature(decision, self._signing_key)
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

        # 3. Risk-specific fail-closed checks
        if action.risk_class == RiskClass.UNKNOWN:
            return FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="unknown_risk_fail_closed",
                message="Actions with RiskClass.UNKNOWN fail closed.",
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

        # 5. Expiry check
        now_dt = _parse_utc(now_utc or utc_now_iso())
        exp_dt = _parse_utc(decision.expires_at_utc)
        if now_dt >= exp_dt:
            return FailureRecord(
                category=FailureCategory.APPROVAL_EXPIRED,
                code="approval_expired",
                message="PermissionDecision expired before execution.",
                retryable=False,
                requires_reconciliation=False,
            )

        return None
