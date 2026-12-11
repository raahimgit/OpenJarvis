"""Thin, fail-closed application service for the Jarvis Core coordinator.

This module deliberately imports only platform-independent Jarvis Core
contracts. A platform coordinator and trusted identity/confirmation providers
must be supplied by application composition; this service never creates an
approval identity from an API credential and never executes a proposal.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, Sequence

from jarvis_core.contracts.action import ActionRecord, ActionState
from jarvis_core.contracts.permission import ApprovalMethod, PermissionDecision
from jarvis_core.contracts.task import TaskRecord, TaskState


class PrincipalVerifier(Protocol):
    """Resolve an authenticated application principal from trusted context."""

    def principal_id(self, identity: object) -> str | None: ...


class ConfirmationVerifier(Protocol):
    """Verify explicit user confirmation bound to a task plan and intent."""

    def verify(
        self,
        *,
        identity: object,
        task_id: str,
        plan_digest: str,
        intent: str,
        confirmation: object,
    ) -> bool: ...


class ApprovalIdentityError(PermissionError):
    """Identity or confirmation was absent, invalid, or not bound to the plan."""


@dataclass(frozen=True, slots=True)
class TaskStatus:
    task: TaskRecord
    actions: tuple[ActionRecord, ...]
    attempts: tuple[Any, ...]


class JarvisTaskService:
    """Application boundary that delegates task lifecycle to Jarvis Core.

    ``coordinator`` and ``state_store`` are injected so OpenJarvis does not
    recreate planning, authorization, execution, observation, or persistence.
    Missing identity/confirmation verifiers make approval operations fail
    closed.
    """

    def __init__(
        self,
        *,
        coordinator: Any,
        state_store: Any,
        principal_verifier: PrincipalVerifier | None = None,
        confirmation_verifier: ConfirmationVerifier | None = None,
    ) -> None:
        if coordinator is None or state_store is None:
            raise ValueError("coordinator and state_store are required")
        self._coordinator = coordinator
        self._state_store = state_store
        self._principal_verifier = principal_verifier
        self._confirmation_verifier = confirmation_verifier

    def _principal_id(self, identity: object | None) -> str:
        verifier = self._principal_verifier
        principal_id = verifier.principal_id(identity) if verifier and identity is not None else None
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ApprovalIdentityError("An authenticated approval principal is required")
        return principal_id

    def _require_confirmation(
        self,
        *,
        identity: object,
        principal_id: str,
        task: TaskRecord,
        intent: str,
        confirmation: object | None,
    ) -> None:
        verifier = self._confirmation_verifier
        if (
            confirmation is None
            or verifier is None
            or not verifier.verify(
                identity=identity,
                task_id=task.task_id,
                plan_digest=task.plan_digest,
                intent=intent,
                confirmation=confirmation,
            )
        ):
            raise ApprovalIdentityError(
                f"Explicit {intent} confirmation for principal {principal_id!r} is required"
            )

    def propose(
        self,
        *,
        identity: object,
        task_id: str,
        correlation_id: str,
        trace_id: str,
        goal_summary: str,
        actions: Sequence[ActionRecord],
        expires_at_utc: str | None = None,
    ) -> TaskRecord:
        principal_id = self._principal_id(identity)
        # Proposals are persisted by the coordinator but can never authorize or
        # execute themselves.
        return self._coordinator.propose_task(
            task_id=task_id,
            correlation_id=correlation_id,
            trace_id=trace_id,
            goal_summary=goal_summary,
            initiated_by=principal_id,
            actions=actions,
            expires_at_utc=expires_at_utc,
        )

    def approve(
        self,
        *,
        identity: object,
        task_id: str,
        confirmation: object,
        reason: str,
        expires_at_utc: str,
    ) -> TaskStatus:
        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        if task.state != TaskState.PROPOSED:
            raise ValueError("Only a proposed task can be explicitly approved")
        self._require_confirmation(
            identity=identity,
            principal_id=principal_id,
            task=task,
            intent="approve",
            confirmation=confirmation,
        )
        authorized, decisions, failure = self._coordinator.authorize_task(
            task=task,
            reason=reason,
            expires_at_utc=expires_at_utc,
        )
        if failure is not None or authorized.state != TaskState.AUTHORIZED:
            return self.get_status(identity=identity, task_id=task_id)
        if not self._decisions_match_principal(
            decisions, task=authorized, principal_id=principal_id
        ):
            # Cancellation revokes any unconsumed per-action grant through the
            # coordinator and prevents execution under an unexpected identity.
            self._coordinator.cancel_task(authorized)
            raise ApprovalIdentityError(
                "Coordinator approval decisions are not bound to the authenticated principal"
            )
        completed, _, _ = self._coordinator.execute_task(
            task=authorized,
            decisions=decisions,
        )
        return self._status(completed)

    @staticmethod
    def _decisions_match_principal(
        decisions: dict[str, PermissionDecision],
        *,
        task: TaskRecord,
        principal_id: str,
    ) -> bool:
        return set(decisions) == set(task.action_ids) and all(
            decision.task_id == task.task_id
            and decision.outcome.value == "approved"
            and decision.approving_principal == principal_id
            and decision.principal_authenticated
            and decision.approval_method == ApprovalMethod.INTERACTIVE_USER
            and decision.bound_plan_digest == task.plan_digest
            for decision in decisions.values()
        )

    def deny(
        self,
        *,
        identity: object,
        task_id: str,
        confirmation: object,
    ) -> TaskStatus:
        return self._cancel_with_intent(identity, task_id, confirmation, "deny")

    def cancel(
        self,
        *,
        identity: object,
        task_id: str,
        confirmation: object,
    ) -> TaskStatus:
        return self._cancel_with_intent(identity, task_id, confirmation, "cancel")

    def _cancel_with_intent(
        self, identity: object, task_id: str, confirmation: object, intent: str
    ) -> TaskStatus:
        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        self._require_confirmation(
            identity=identity,
            principal_id=principal_id,
            task=task,
            intent=intent,
            confirmation=confirmation,
        )
        return self._status(self._coordinator.cancel_task(task))

    def get_status(self, *, identity: object, task_id: str) -> TaskStatus:
        principal_id = self._principal_id(identity)
        return self._status(self._get_owned_task(task_id, principal_id))

    def reconcile(self, *, identity: object, task_id: str) -> TaskStatus:
        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        for action in self._state_store.list_actions(task_id):
            if action.state != ActionState.RECONCILIATION_REQUIRED or not action.attempt_ids:
                continue
            attempt = self._state_store.get_attempt(action.attempt_ids[-1])
            if attempt is not None:
                self._coordinator.reconcile_attempt(
                    task=task, action=action, attempt=attempt
                )
        return self._status(self._get_task(task_id))

    def _get_task(self, task_id: str) -> TaskRecord:
        task = self._state_store.get_task(task_id)
        if task is None:
            raise KeyError(f"Unknown Jarvis Core task: {task_id}")
        return task

    def _get_owned_task(self, task_id: str, principal_id: str) -> TaskRecord:
        task = self._get_task(task_id)
        if task.initiated_by != principal_id:
            raise ApprovalIdentityError("Task is not owned by the authenticated principal")
        return task

    def _status(self, task: TaskRecord) -> TaskStatus:
        actions = tuple(self._state_store.list_actions(task.task_id))
        attempts = tuple(
            attempt
            for action in actions
            for attempt in self._state_store.list_attempts(action.action_id)
        )
        return TaskStatus(task=task, actions=actions, attempts=attempts)
