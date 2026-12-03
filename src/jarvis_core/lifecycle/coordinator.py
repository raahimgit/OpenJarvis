"""JarvisCoordinator — authoritative task/action/attempt lifecycle orchestrator."""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Dict, Optional, Sequence, Tuple

from jarvis_core.audit.events import JarvisLifecycleEvent
from jarvis_core.audit.outbox import AuditOutboxPort, AuditPersistenceError
from jarvis_core.contracts.action import ActionRecord, ActionState, IdempotencyClass
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import (
    FailureCategory,
    FailureRecord,
    utc_now_iso,
)
from jarvis_core.contracts.permission import PermissionDecision, PermissionRequest
from jarvis_core.contracts.task import TaskRecord, TaskState
from jarvis_core.contracts.verification import VerificationOutcome
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.lifecycle.predicates import TrustedPredicateRegistry
from jarvis_core.lifecycle.recovery import RecoveryCoordinator
from jarvis_core.lifecycle.state_machine import (
    validate_action_transition,
    validate_attempt_transition,
    validate_task_transition,
)
from jarvis_core.ports.executor import (
    ApprovalProviderPort,
    DesktopExecutorPort,
    DesktopObserverPort,
    EvidenceStorePort,
    TaskStateStorePort,
)


class TargetResolutionError(RuntimeError):
    """Raised when a target is stale, missing, or ambiguous."""

    def __init__(self, category: FailureCategory, message: str) -> None:
        super().__init__(message)
        self.category = category


class AdapterCrashOrTimeoutError(RuntimeError):
    """Raised when an adapter crashes or times out with uncertain outcome."""


class JarvisCoordinator:
    """Single authority for proposing, authorizing, executing, observing, and verifying tasks."""

    def __init__(
        self,
        *,
        executor: DesktopExecutorPort,
        observer: DesktopObserverPort,
        approval_provider: ApprovalProviderPort,
        evidence_store: EvidenceStorePort,
        state_store: TaskStateStorePort,
        audit_outbox: AuditOutboxPort,
        policy_engine: ApprovalPolicyEngine,
        predicates: Optional[TrustedPredicateRegistry] = None,
    ) -> None:
        self._executor = executor
        self._observer = observer
        self._approval_provider = approval_provider
        self._evidence_store = evidence_store
        self._state_store = state_store
        self._audit_outbox = audit_outbox
        self._policy = policy_engine
        self._predicates = predicates or TrustedPredicateRegistry()
        self._recovery = RecoveryCoordinator(
            observer=observer,
            predicates=self._predicates,
            evidence_store=evidence_store,
            state_store=state_store,
            adapter_id=executor.adapter_id,
        )

    def _emit_audit(
        self,
        *,
        event_type: str,
        task: TaskRecord,
        action_id: Optional[str] = None,
        attempt_id: Optional[str] = None,
        payload: Optional[Dict] = None,
    ) -> None:
        event = JarvisLifecycleEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            event_type=event_type,
            task_id=task.task_id,
            trace_id=task.trace_id,
            correlation_id=task.correlation_id,
            timestamp_utc=utc_now_iso(),
            action_id=action_id,
            attempt_id=attempt_id,
            payload=payload or {},
        )
        self._audit_outbox.append(event)

    def propose_task(
        self,
        *,
        task_id: str,
        correlation_id: str,
        trace_id: str,
        goal_summary: str,
        initiated_by: str,
        actions: Sequence[ActionRecord],
    ) -> TaskRecord:
        now = utc_now_iso()
        if not actions:
            task = TaskRecord(
                task_id=task_id,
                correlation_id=correlation_id,
                trace_id=trace_id,
                goal_summary=goal_summary,
                initiated_by=initiated_by,
                state=TaskState.FAILED,
                action_ids=(),
                created_at_utc=now,
                updated_at_utc=now,
                failure=FailureRecord(
                    category=FailureCategory.INVALID_TASK,
                    code="empty_task",
                    message="Task must contain at least one action.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
            )
            self._emit_audit(event_type="task_failed", task=task, payload={"reason": "empty_task"})
            self._state_store.save_task(task)
            return task

        task = TaskRecord(
            task_id=task_id,
            correlation_id=correlation_id,
            trace_id=trace_id,
            goal_summary=goal_summary,
            initiated_by=initiated_by,
            state=TaskState.PROPOSED,
            action_ids=tuple(a.action_id for a in actions),
            created_at_utc=now,
            updated_at_utc=now,
        )
        self._emit_audit(event_type="task_proposed", task=task, payload={"action_count": len(actions)})
        self._state_store.save_task(task)
        for action in actions:
            self._state_store.save_action(action)
        return task

    def authorize_action(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        reason: str,
        expires_at_utc: str,
        untrusted_context_present: bool = False,
    ) -> Tuple[ActionRecord, Optional[PermissionDecision], Optional[FailureRecord]]:
        # Dependency check before authorization
        dep_failure = self._check_dependencies(action)
        if dep_failure is not None:
            validate_action_transition(action.state, ActionState.FAILED)
            failed = replace(action, state=ActionState.FAILED)
            self._emit_audit(
                event_type="action_dependency_failed",
                task=task,
                action_id=action.action_id,
                payload={"code": dep_failure.code},
            )
            self._state_store.save_action(failed)
            return failed, None, dep_failure

        req: PermissionRequest = self._policy.build_request(
            permission_request_id=f"preq-{uuid.uuid4().hex[:12]}",
            action=action,
            reason=reason,
            expires_at_utc=expires_at_utc,
            untrusted_context_present=untrusted_context_present,
        )
        decision = self._approval_provider.request_approval(req)
        failure = self._policy.validate_decision(
            action=action,
            decision=decision,
            untrusted_context_present=untrusted_context_present,
        )
        if failure is not None:
            validate_action_transition(action.state, ActionState.FAILED)
            failed = replace(action, state=ActionState.FAILED)
            self._emit_audit(
                event_type="action_authorization_denied",
                task=task,
                action_id=action.action_id,
                payload={"category": failure.category.value, "code": failure.code},
            )
            self._state_store.save_action(failed)
            return failed, decision, failure

        validate_action_transition(action.state, ActionState.AUTHORIZED)
        authorized = replace(
            action,
            state=ActionState.AUTHORIZED,
            active_permission_decision_id=decision.permission_decision_id,
        )
        self._emit_audit(
            event_type="action_authorized",
            task=task,
            action_id=action.action_id,
            payload={"permission_decision_id": decision.permission_decision_id},
        )
        self._state_store.save_action(authorized)
        return authorized, decision, None

    def execute_action(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        decision: PermissionDecision,
        untrusted_context_present: bool = False,
    ) -> Tuple[ActionRecord, AttemptRecord]:
        # Re-validate decision at execution boundary (catches post-approval tampering/expiry)
        failure = self._policy.validate_decision(
            action=action,
            decision=decision,
            untrusted_context_present=untrusted_context_present,
        )
        if failure is not None:
            validate_action_transition(action.state, ActionState.FAILED)
            failed = replace(action, state=ActionState.FAILED)
            attempt = AttemptRecord(
                attempt_id=f"att-{uuid.uuid4().hex[:12]}",
                action_id=action.action_id,
                task_id=task.task_id,
                attempt_number=len(action.attempt_ids) + 1,
                permission_decision_id=decision.permission_decision_id,
                state=AttemptState.CANCELLED,
                failure=failure,
            )
            self._emit_audit(
                event_type="action_execution_blocked",
                task=task,
                action_id=action.action_id,
                attempt_id=attempt.attempt_id,
                payload={"category": failure.category.value},
            )
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(failed)
            return failed, attempt

        # Block retry of NON_IDEMPOTENT action if any previous attempt is unresolved
        if action.idempotency == IdempotencyClass.NON_IDEMPOTENT:
            for prev_id in action.attempt_ids:
                prev = self._state_store.get_attempt(prev_id)
                if prev and prev.state in {
                    AttemptState.OUTCOME_UNKNOWN,
                    AttemptState.RECONCILIATION_REQUIRED,
                }:
                    raise ValueError(
                        f"Cannot retry NON_IDEMPOTENT action {action.action_id} until "
                        f"attempt {prev_id} is reconciled."
                    )

        # Target freshness check before atomic approval consumption
        try:
            resolved_target = self._executor.resolve_target(action.target)
        except TargetResolutionError as exc:
            t_fail = FailureRecord(
                category=exc.category,
                code=exc.category.value,
                message=str(exc),
                retryable=False,
                requires_reconciliation=False,
            )
            validate_action_transition(action.state, ActionState.FAILED)
            failed = replace(action, state=ActionState.FAILED)
            attempt = AttemptRecord(
                attempt_id=f"att-{uuid.uuid4().hex[:12]}",
                action_id=action.action_id,
                task_id=task.task_id,
                attempt_number=len(action.attempt_ids) + 1,
                permission_decision_id=decision.permission_decision_id,
                state=AttemptState.CANCELLED,
                failure=t_fail,
            )
            self._emit_audit(
                event_type="target_resolution_failed",
                task=task,
                action_id=action.action_id,
                attempt_id=attempt.attempt_id,
                payload={"category": exc.category.value},
            )
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(failed)
            return failed, attempt

        action = replace(action, target=resolved_target)

        attempt_id = f"att-{uuid.uuid4().hex[:12]}"
        try:
            self._approval_provider.consume_atomically(
                decision, attempt_id=attempt_id, now_utc=utc_now_iso()
            )
        except Exception as exc:
            c_fail = FailureRecord(
                category=FailureCategory.APPROVAL_ALREADY_CONSUMED,
                code="approval_consume_failed",
                message=str(exc),
                retryable=False,
                requires_reconciliation=False,
            )
            validate_action_transition(action.state, ActionState.FAILED)
            failed = replace(action, state=ActionState.FAILED)
            attempt = AttemptRecord(
                attempt_id=attempt_id,
                action_id=action.action_id,
                task_id=task.task_id,
                attempt_number=len(action.attempt_ids) + 1,
                permission_decision_id=decision.permission_decision_id,
                state=AttemptState.CANCELLED,
                failure=c_fail,
            )
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(failed)
            return failed, attempt

        attempt = AttemptRecord(
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task.task_id,
            attempt_number=len(action.attempt_ids) + 1,
            permission_decision_id=decision.permission_decision_id,
            state=AttemptState.RUNNING,
            started_at_utc=utc_now_iso(),
            timeout_ms=action.timeout_ms,
        )
        validate_action_transition(action.state, ActionState.EXECUTING)
        action = replace(
            action,
            state=ActionState.EXECUTING,
            attempt_ids=action.attempt_ids + (attempt_id,),
        )
        self._emit_audit(
            event_type="attempt_started",
            task=task,
            action_id=action.action_id,
            attempt_id=attempt_id,
        )
        self._state_store.save_attempt(attempt)
        self._state_store.save_action(action)

        # Execute via platform adapter
        try:
            exec_result = self._executor.execute(action, attempt)
        except AdapterCrashOrTimeoutError as exc:
            # OUTCOME_UNKNOWN -> RECONCILIATION_REQUIRED (never immediately UNVERIFIED)
            validate_attempt_transition(attempt.state, AttemptState.OUTCOME_UNKNOWN)
            unknown_fail = FailureRecord(
                category=FailureCategory.OUTCOME_UNKNOWN,
                code="adapter_crash_or_timeout",
                message=str(exc),
                retryable=False,
                requires_reconciliation=True,
            )
            attempt = replace(
                attempt,
                state=AttemptState.OUTCOME_UNKNOWN,
                ended_at_utc=utc_now_iso(),
                failure=unknown_fail,
            )
            self._state_store.save_attempt(attempt)
            validate_attempt_transition(attempt.state, AttemptState.RECONCILIATION_REQUIRED)
            attempt = replace(attempt, state=AttemptState.RECONCILIATION_REQUIRED)
            self._state_store.save_attempt(attempt)

            validate_action_transition(action.state, ActionState.RECONCILIATION_REQUIRED)
            action = replace(action, state=ActionState.RECONCILIATION_REQUIRED)
            self._state_store.save_action(action)
            self._emit_audit(
                event_type="attempt_reconciliation_required",
                task=task,
                action_id=action.action_id,
                attempt_id=attempt_id,
            )
            return action, attempt

        self._state_store.save_execution_result(exec_result)
        next_att_state = (
            AttemptState.REPORTED_SUCCESS
            if exec_result.adapter_reported_success
            else AttemptState.REPORTED_FAILURE
        )
        validate_attempt_transition(attempt.state, next_att_state)
        attempt = replace(
            attempt,
            state=next_att_state,
            ended_at_utc=exec_result.ended_at_utc or utc_now_iso(),
            execution_result_id=exec_result.execution_result_id,
            failure=exec_result.failure,
        )
        self._state_store.save_attempt(attempt)

        # Independent observation & trusted predicate verification
        obs = self._observer.observe(
            task_id=task.task_id,
            action=action,
            attempt_id=attempt_id,
            trace_id=task.trace_id,
        )
        self._state_store.save_observation(obs)

        validate_action_transition(action.state, ActionState.OBSERVED)
        action = replace(action, state=ActionState.OBSERVED)
        self._state_store.save_action(action)

        verification = self._predicates.evaluate_effects(
            verification_id=f"ver-{uuid.uuid4().hex[:12]}",
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task.task_id,
            adapter_id=self._executor.adapter_id,
            expected_effects=action.expected_effects,
            observations=(obs,),
            evidence_store=self._evidence_store,
            trace_id=task.trace_id,
        )
        self._state_store.save_verification(verification)

        if verification.outcome == VerificationOutcome.VERIFIED:
            final_state = ActionState.VERIFIED
        elif verification.outcome == VerificationOutcome.FAILED:
            final_state = ActionState.FAILED
        else:
            final_state = ActionState.UNVERIFIED

        validate_action_transition(action.state, final_state)
        action = replace(action, state=final_state)
        attempt = replace(
            attempt,
            observation_ids=attempt.observation_ids + (obs.observation_id,),
            verification_id=verification.verification_id,
        )
        self._emit_audit(
            event_type=f"action_{final_state.value}",
            task=task,
            action_id=action.action_id,
            attempt_id=attempt_id,
            payload={"verification_id": verification.verification_id},
        )
        self._state_store.save_attempt(attempt)
        self._state_store.save_action(action)
        return action, attempt

    def reconcile_attempt(
        self, *, task: TaskRecord, action: ActionRecord, attempt: AttemptRecord
    ) -> Tuple[ActionRecord, AttemptRecord]:
        action, attempt, verification = self._recovery.reconcile_attempt(
            action=action, attempt=attempt
        )
        self._emit_audit(
            event_type=f"attempt_reconciled_{action.state.value}",
            task=task,
            action_id=action.action_id,
            attempt_id=attempt.attempt_id,
            payload={"verification_id": verification.verification_id},
        )
        return action, attempt

    def cancel_task(self, task: TaskRecord) -> TaskRecord:
        """Request task cancellation; running actions enter RECONCILIATION_REQUIRED if not cleanly stopped."""
        task = replace(task, cancellation_requested=True, updated_at_utc=utc_now_iso())
        actions = list(self._state_store.list_actions(task.task_id))
        needs_reconciliation = False

        for action in actions:
            if action.state in {ActionState.PROPOSED, ActionState.AUTHORIZED}:
                validate_action_transition(action.state, ActionState.CANCELLED)
                self._state_store.save_action(replace(action, state=ActionState.CANCELLED))
            elif action.state == ActionState.EXECUTING and action.attempt_ids:
                last_att = self._state_store.get_attempt(action.attempt_ids[-1])
                if last_att and last_att.state == AttemptState.RUNNING:
                    cancelled = self._executor.cancel(last_att.attempt_id)
                    if cancelled:
                        validate_attempt_transition(last_att.state, AttemptState.CANCELLED)
                        self._state_store.save_attempt(
                            replace(
                                last_att,
                                state=AttemptState.CANCELLED,
                                cancellation_requested_at_utc=utc_now_iso(),
                            )
                        )
                        validate_action_transition(action.state, ActionState.CANCELLED)
                        self._state_store.save_action(replace(action, state=ActionState.CANCELLED))
                    else:
                        needs_reconciliation = True
                        validate_attempt_transition(last_att.state, AttemptState.OUTCOME_UNKNOWN)
                        att_u = replace(
                            last_att,
                            state=AttemptState.OUTCOME_UNKNOWN,
                            cancellation_requested_at_utc=utc_now_iso(),
                        )
                        self._state_store.save_attempt(att_u)
                        validate_attempt_transition(att_u.state, AttemptState.RECONCILIATION_REQUIRED)
                        self._state_store.save_attempt(
                            replace(att_u, state=AttemptState.RECONCILIATION_REQUIRED)
                        )
                        validate_action_transition(action.state, ActionState.RECONCILIATION_REQUIRED)
                        self._state_store.save_action(
                            replace(action, state=ActionState.RECONCILIATION_REQUIRED)
                        )

        target_state = (
            TaskState.RECONCILIATION_REQUIRED if needs_reconciliation else TaskState.CANCELLED
        )
        if task.state != target_state and target_state in (
            {TaskState.CANCELLED, TaskState.RECONCILIATION_REQUIRED}
        ):
            if task.state in {
                TaskState.PROPOSED,
                TaskState.AUTHORIZED,
                TaskState.EXECUTING,
                TaskState.OBSERVING,
                TaskState.RECONCILIATION_REQUIRED,
            }:
                validate_task_transition(task.state, target_state)
                task = replace(task, state=target_state)
        self._emit_audit(event_type=f"task_{task.state.value}", task=task)
        self._state_store.save_task(task)
        return task

    def aggregate_task_state(self, task: TaskRecord) -> TaskRecord:
        """Aggregate action outcomes into TaskRecord with explicit edge-case handling."""
        actions = list(self._state_store.list_actions(task.task_id))
        if not actions:
            return replace(
                task,
                state=TaskState.FAILED,
                updated_at_utc=utc_now_iso(),
                failure=FailureRecord(
                    category=FailureCategory.INVALID_TASK,
                    code="empty_task",
                    message="Task has zero actions.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
            )

        if any(a.state == ActionState.RECONCILIATION_REQUIRED for a in actions):
            return replace(
                task,
                state=TaskState.RECONCILIATION_REQUIRED,
                updated_at_utc=utc_now_iso(),
            )

        required_actions = [a for a in actions if a.required]
        optional_actions = [a for a in actions if not a.required]

        opt_failures = tuple(a.action_id for a in optional_actions if a.state == ActionState.FAILED)
        opt_unverified = tuple(
            a.action_id for a in optional_actions if a.state == ActionState.UNVERIFIED
        )
        has_unverified_side_effects = any(
            a.externally_consequential and a.state == ActionState.UNVERIFIED
            for a in optional_actions
        )

        # Edge case: zero required actions (all optional)
        if not required_actions:
            if has_unverified_side_effects:
                new_state = TaskState.UNVERIFIED
            elif len(opt_failures) == len(optional_actions):
                new_state = TaskState.FAILED
            elif any(a.state in {ActionState.PROPOSED, ActionState.AUTHORIZED, ActionState.EXECUTING, ActionState.OBSERVED} for a in optional_actions):
                new_state = TaskState.EXECUTING
            else:
                new_state = TaskState.VERIFIED
        else:
            if any(a.state == ActionState.FAILED for a in required_actions):
                new_state = TaskState.FAILED
            elif any(a.state == ActionState.CANCELLED for a in required_actions):
                new_state = TaskState.CANCELLED
            elif any(a.state == ActionState.UNVERIFIED for a in required_actions) or has_unverified_side_effects:
                new_state = TaskState.UNVERIFIED
            elif all(a.state == ActionState.VERIFIED for a in required_actions):
                new_state = TaskState.VERIFIED
            else:
                new_state = TaskState.EXECUTING

        updated = replace(
            task,
            state=new_state,
            updated_at_utc=utc_now_iso(),
            has_unverified_side_effects=has_unverified_side_effects,
            optional_failures=opt_failures,
            optional_unverified=opt_unverified,
        )
        self._emit_audit(event_type=f"task_aggregated_{new_state.value}", task=updated)
        self._state_store.save_task(updated)
        return updated

    def _check_dependencies(self, action: ActionRecord) -> Optional[FailureRecord]:
        for dep_id in action.depends_on:
            dep = self._state_store.get_action(dep_id)
            if dep is None or dep.state in {
                ActionState.FAILED,
                ActionState.UNVERIFIED,
                ActionState.CANCELLED,
            }:
                return FailureRecord(
                    category=FailureCategory.DEPENDENCY_FAILED,
                    code="dependency_failed",
                    message=f"Required dependency '{dep_id}' did not verify.",
                    retryable=False,
                    requires_reconciliation=False,
                )
        return None
