"""ApprovalProviderPort backed only by consumed native human-approval challenges."""

from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import datetime, timezone
from typing import Optional

from jarvis_core.contracts.common import utc_now_iso
from jarvis_core.contracts.permission import (
    ApprovalMethod,
    ApprovalOutcome,
    PermissionDecision,
    PermissionGrantState,
    PermissionRequest,
)
from jarvis_core.contracts.action import ActionState
from jarvis_core.contracts.task import TaskState
from jarvis_core.lifecycle.policy import sign_decision
from jarvis_core.ports.executor import SigningKeyProviderPort


class NativeChallengeApprovalProvider:
    """Create one-action coordinator grants from a matching consumed approval.

    There is no auto-approval mode. Each request must match the task's stored
    principal and plan digest, an action in that plan, and a durable challenge
    already consumed as an explicit native ``approve`` decision.
    """

    def __init__(self, *, state_store, key_provider: SigningKeyProviderPort) -> None:
        self._store = state_store
        self._key_provider = key_provider

    def request_approval(self, request: PermissionRequest) -> PermissionDecision:
        task = self._store.get_task(request.task_id)
        action = self._store.get_action(request.action_id)
        if task is None or action is None:
            raise PermissionError("Native approval references an unknown task action")
        if task.state not in {TaskState.PROPOSED, TaskState.AUTHORIZED}:
            raise PermissionError("Native approval task is not in an authorizable state")
        if (
            action.state != ActionState.PROPOSED
            or action.task_id != task.task_id
            or action.action_id not in task.action_ids
            or request.scope.task_id != task.task_id
            or request.scope.action_id != action.action_id
            or request.scope.plan_digest != action.compute_plan_digest()
            or request.scope.operation != action.operation
        ):
            raise PermissionError("Native approval does not match a proposed task action")

        challenge = self._store.get_approved_native_challenge(
            task_id=task.task_id,
            plan_digest=task.plan_digest,
            principal_id=task.initiated_by,
        )
        if (
            challenge is None
            or challenge.proposal_id != f"proposal:{task.task_id}"
            or challenge.expires_at_utc != request.expires_at_utc
        ):
            raise PermissionError("A matching explicit native approval is required")
        expiry = datetime.fromisoformat(challenge.expires_at_utc)
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry <= datetime.now(timezone.utc):
            raise PermissionError("Native approval challenge expired before authorization")

        key = self._key_provider.get_active_signing_key()
        decision = PermissionDecision(
            permission_decision_id=f"pdec-{uuid.uuid4().hex[:12]}",
            permission_request_id=request.permission_request_id,
            task_id=task.task_id,
            action_id=action.action_id,
            outcome=ApprovalOutcome.APPROVED,
            bound_plan_digest=request.scope.plan_digest,
            approving_principal=task.initiated_by,
            principal_authenticated=True,
            approval_method=ApprovalMethod.INTERACTIVE_USER,
            decided_at_utc=utc_now_iso(),
            expires_at_utc=request.expires_at_utc,
            one_time=request.scope.one_time,
            max_uses=request.scope.max_uses,
            reauth_verified=False,
            key_id=key.key_id,
        )
        signed = sign_decision(decision, key.secret, key_id=key.key_id)
        self._store.save_permission_decision(
            signed,
            PermissionGrantState(
                permission_decision_id=signed.permission_decision_id,
                uses_remaining=signed.max_uses,
            ),
        )
        return signed

    def get_grant_state(self, permission_decision_id: str) -> Optional[PermissionGrantState]:
        return self._store.get_grant_state(permission_decision_id)

    def consume_atomically(
        self,
        decision: PermissionDecision,
        *,
        attempt_id: str,
        now_utc: str,
    ) -> PermissionGrantState:
        with self._store.transaction():
            stored = self._store.get_permission_decision(decision.permission_decision_id)
            if stored is None or stored.hmac_signature != decision.hmac_signature:
                raise PermissionError("Coordinator permission decision is missing or changed")
            state = self._store.get_grant_state(decision.permission_decision_id)
            if state is None or state.revoked_at_utc is not None or state.uses_remaining <= 0:
                raise PermissionError("Coordinator permission grant is unavailable")
            now = datetime.fromisoformat(now_utc)
            expiry = datetime.fromisoformat(stored.expires_at_utc)
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if now >= expiry:
                raise PermissionError("Coordinator permission grant has expired")
            updated = PermissionGrantState(
                permission_decision_id=state.permission_decision_id,
                uses_remaining=state.uses_remaining - 1,
                consumed_attempt_ids=state.consumed_attempt_ids + (attempt_id,),
                revoked_at_utc=state.revoked_at_utc,
                revocation_reason=state.revocation_reason,
                version=state.version,
            )
            self._store.save_grant_state(updated)
            return updated

    def revoke(self, permission_decision_id: str, *, reason: str) -> PermissionGrantState:
        with self._store.transaction():
            state = self._store.get_grant_state(permission_decision_id)
            if state is None:
                raise KeyError(f"Unknown permission grant: {permission_decision_id}")
            if state.revoked_at_utc is not None:
                return state
            revoked = replace(
                state,
                revoked_at_utc=utc_now_iso(),
                revocation_reason=reason,
            )
            self._store.save_grant_state(revoked)
            return revoked
