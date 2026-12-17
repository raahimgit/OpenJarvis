"""JarvisCoordinator — authoritative task/action/attempt lifecycle orchestrator."""

from __future__ import annotations

import concurrent.futures
import threading
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Sequence, Tuple

from jarvis_core.audit.events import JarvisLifecycleEvent
from jarvis_core.audit.outbox import AuditOutboxPort
from jarvis_core.contracts.action import ActionRecord, ActionState, IdempotencyClass
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import (
    FailureCategory,
    FailureRecord,
    sha256_canonical,
    utc_now_iso,
)
from jarvis_core.contracts.jcs_v2 import (
    JCS_V2_SCHEME,
    V2DigestEnvelope,
    compute_v2_digest,
    validate_v2_task_payload,
)
from jarvis_core.contracts.jcs_v2_approval import (
    SqliteV2ApprovalStore,
    V2_CHALLENGE_VERSION,
    V2_HMAC_DECISION_VERSION,
    V2ApprovalChallenge,
    V2ApprovalDecisionPayload,
    V2ApprovalError,
    V2ApprovalLifetimePolicy,
    V2AttemptLifecycleRecord,
    V2ChallengeState,
    build_v2_approval_binding_from_target,
    generate_v2_challenge_nonce,
    sign_v2_decision,
    utc_rfc3339,
)
from jarvis_core.contracts.permission import PermissionDecision, PermissionRequest
from jarvis_core.contracts.target import TargetIdentity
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


def _submit_daemon_execution(
    fn, *args
) -> "concurrent.futures.Future":
    """Run *fn(*args)* in a daemon thread so a hung adapter cannot block exit."""
    fut: concurrent.futures.Future = concurrent.futures.Future()

    def _runner() -> None:
        if not fut.set_running_or_notify_cancel():
            return
        try:
            res = fn(*args)
        except BaseException as exc:
            fut.set_exception(exc)
        else:
            fut.set_result(res)

    t = threading.Thread(target=_runner, daemon=True, name="jarvis-exec")
    t.start()
    return fut


def _parse_utc(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _is_expired(expires_at_utc: Optional[str], now: Optional[datetime] = None) -> bool:
    if not expires_at_utc:
        return False
    now_dt = now or datetime.now(timezone.utc)
    return now_dt >= _parse_utc(expires_at_utc)


def _is_target_fresh(target: TargetIdentity, now: Optional[datetime] = None) -> bool:
    if not target.resolved_at_utc:
        return False
    now_dt = now or datetime.now(timezone.utc)
    resolved_dt = _parse_utc(target.resolved_at_utc)
    age_ms = (now_dt - resolved_dt).total_seconds() * 1000.0
    return age_ms <= target.freshness_ttl_ms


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
        v2_approval_store: Optional[SqliteV2ApprovalStore] = None,
        v2_signing_key_provider: Optional[object] = None,
        v2_approval_policy: Optional[V2ApprovalLifetimePolicy] = None,
    ) -> None:
        self._executor = executor
        self._observer = observer
        self._approval_provider = approval_provider
        self._evidence_store = evidence_store
        self._state_store = state_store
        self._audit_outbox = audit_outbox
        self._policy = policy_engine
        self._predicates = predicates or TrustedPredicateRegistry()
        self._v2_approval_store = v2_approval_store
        self._v2_signing_key_provider = v2_signing_key_provider
        self._v2_approval_policy = v2_approval_policy or V2ApprovalLifetimePolicy()
        self._recovery = RecoveryCoordinator(
            observer=observer,
            predicates=self._predicates,
            evidence_store=evidence_store,
            state_store=state_store,
            adapter_id=executor.adapter_id,
        )
        self._task_runs_lock = threading.Lock()
        self._active_task_runs: set[str] = set()

    @staticmethod
    def _ordered_actions(
        task_id: str,
        actions: Sequence[ActionRecord],
        *,
        require_proposed: bool = False,
    ) -> Tuple[ActionRecord, ...]:
        ordered = tuple(sorted(actions, key=lambda action: action.sequence_index))
        if not ordered:
            return ()
        action_ids = [action.action_id for action in ordered]
        if len(set(action_ids)) != len(action_ids):
            raise ValueError("Task plan contains duplicate action_id values")
        if any(action.task_id != task_id for action in ordered):
            raise ValueError("Every action in a task plan must have the task's task_id")
        if [action.sequence_index for action in ordered] != list(range(len(ordered))):
            raise ValueError("Task plan sequence_index values must be unique and contiguous from zero")
        if require_proposed and any(action.state != ActionState.PROPOSED for action in ordered):
            raise ValueError("A proposed task plan must contain PROPOSED actions")
        index_by_id = {action.action_id: action.sequence_index for action in ordered}
        for action in ordered:
            if len(set(action.depends_on)) != len(action.depends_on):
                raise ValueError(f"Action {action.action_id} contains duplicate dependencies")
            for dependency_id in action.depends_on:
                dependency_index = index_by_id.get(dependency_id)
                if dependency_index is None:
                    raise ValueError(
                        f"Action {action.action_id} depends on missing action {dependency_id}"
                    )
                if dependency_index >= action.sequence_index:
                    raise ValueError(
                        f"Dependency {dependency_id} must precede action {action.action_id}"
                    )
        return ordered

    @staticmethod
    def _compute_task_plan_digest(task_id: str, actions: Sequence[ActionRecord]) -> str:
        ordered = sorted(actions, key=lambda action: action.sequence_index)
        return sha256_canonical(
            {
                "task_id": task_id,
                "actions": [
                    {
                        "action_id": action.action_id,
                        "sequence_index": action.sequence_index,
                        "depends_on": list(action.depends_on),
                        "action_plan_digest": action.compute_action_plan_digest(),
                    }
                    for action in ordered
                ],
            }
        )

    def _compute_v2_task_envelope(
        self, task_id: str, ordered: Sequence[ActionRecord]
    ) -> V2DigestEnvelope:
        for action in ordered:
            if action.digest_scheme != JCS_V2_SCHEME or action.v2_action_digest is None:
                raise ValueError("V2 task requires all actions to have V2 digest envelopes")
            action._validate_and_bind_v2()
        payload = validate_v2_task_payload(
            {
                "task_id": task_id,
                "actions": [
                    {
                        "action_id": action.action_id,
                        "sequence_index": action.sequence_index,
                        "depends_on": list(action.depends_on),
                        "action_digest": action.v2_action_digest.to_dict(),  # type: ignore[union-attr]
                    }
                    for action in ordered
                ],
            }
        )
        return V2DigestEnvelope(JCS_V2_SCHEME, "task", compute_v2_digest("task", payload))

    def _validate_task_plan(self, task: TaskRecord, actions: Sequence[ActionRecord]) -> None:
        ordered = self._ordered_actions(task.task_id, actions)
        if tuple(action.action_id for action in ordered) != task.action_ids:
            raise ValueError("Persisted task action list differs from its proposed order")
        if not task.plan_digest:
            raise ValueError("Task is missing its immutable plan digest")
        if task.digest_scheme == JCS_V2_SCHEME:
            if task.v2_task_digest is None:
                raise ValueError("V2 task missing v2_task_digest envelope")
            recomputed = self._compute_v2_task_envelope(task.task_id, ordered)
            if recomputed != task.v2_task_digest or task.plan_digest != recomputed.digest:
                raise ValueError("V2 task plan changed or digest tampered after proposal")
            if any(action.task_plan_digest != recomputed.digest for action in ordered):
                raise ValueError("V2 action is bound to a different immutable task plan")
            return
        if any(action.digest_scheme is not None for action in ordered):
            raise ValueError("V1 task cannot contain V2 actions")
        if self._compute_task_plan_digest(task.task_id, ordered) != task.plan_digest:
            raise ValueError("Task plan changed after proposal")
        if any(
            action.task_plan_digest and action.task_plan_digest != task.plan_digest
            for action in ordered
        ):
            raise ValueError("Action is bound to a different immutable task plan")
        if len(ordered) > 1 and any(not action.task_plan_digest for action in ordered):
            raise ValueError("Multi-action approvals are not bound to the complete task plan")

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

    def _latest_task(self, task: TaskRecord) -> TaskRecord:
        return self._state_store.get_task(task.task_id) or task

    def _transition_task(
        self,
        task: TaskRecord,
        target_state: TaskState,
        **updates: object,
    ) -> TaskRecord:
        if task.state != target_state:
            validate_task_transition(task.state, target_state)
        updated = replace(
            task,
            state=target_state,
            updated_at_utc=utc_now_iso(),
            **updates,  # type: ignore[arg-type]
        )
        self._state_store.save_task(updated)
        return updated

    def propose_task(
        self,
        *,
        task_id: str,
        correlation_id: str,
        trace_id: str,
        goal_summary: str,
        initiated_by: str,
        actions: Sequence[ActionRecord],
        expires_at_utc: Optional[str] = None,
    ) -> TaskRecord:
        if self._state_store.get_task(task_id) is not None:
            raise ValueError(f"Task id {task_id!r} already exists")
        # Task IDs are assigned by this authority at proposal time.
        bound_actions = tuple(
            replace(action, task_id=task_id) if action.task_id != task_id else action
            for action in actions
        )
        schemes = {action.digest_scheme for action in bound_actions}
        if not schemes:
            task_scheme: Optional[str] = None
        elif schemes == {None}:
            task_scheme = None
        elif schemes == {JCS_V2_SCHEME}:
            task_scheme = JCS_V2_SCHEME
        else:
            raise ValueError(f"Mixed or unsupported digest_scheme in task actions: {schemes!r}")

        ordered_actions = self._ordered_actions(task_id, bound_actions, require_proposed=True)
        for action in ordered_actions:
            if self._state_store.get_action(action.action_id) is not None:
                raise ValueError(f"Action id {action.action_id!r} already exists")

        v2_task_env: Optional[V2DigestEnvelope] = None
        if task_scheme == JCS_V2_SCHEME:
            v2_task_env = self._compute_v2_task_envelope(task_id, ordered_actions)
            plan_digest = v2_task_env.digest
        else:
            plan_digest = self._compute_task_plan_digest(task_id, ordered_actions)
        # Bind every newly proposed action to the complete task plan. Older
        # persisted single-action plans may have an empty field; validation
        # retains that narrow compatibility while rejecting a conflicting digest.
        ordered_actions = tuple(
            replace(action, task_plan_digest=plan_digest) for action in ordered_actions
        )
        now = utc_now_iso()
        task = TaskRecord(
            task_id=task_id,
            correlation_id=correlation_id,
            trace_id=trace_id,
            goal_summary=goal_summary,
            initiated_by=initiated_by,
            state=TaskState.PROPOSED,
            action_ids=tuple(a.action_id for a in ordered_actions),
            plan_digest=plan_digest,
            created_at_utc=now,
            updated_at_utc=now,
            expires_at_utc=expires_at_utc,
            digest_scheme=task_scheme,
            v2_task_digest=v2_task_env,
        )
        if not ordered_actions:
            failure = FailureRecord(
                category=FailureCategory.INVALID_TASK,
                code="empty_task",
                message="Task must contain at least one action.",
                retryable=False,
                requires_reconciliation=False,
            )
            with self._state_store.transaction():
                self._state_store.save_task(task)
                task = self._transition_task(task, TaskState.FAILED, failure=failure)
                self._emit_audit(event_type="task_failed", task=task, payload={"reason": "empty_task"})
            return task

        with self._state_store.transaction():
            self._state_store.save_task(task)
            for action in ordered_actions:
                self._state_store.save_action(action)
            self._emit_audit(event_type="task_proposed", task=task, payload={"action_count": len(ordered_actions)})
        return task

    def get_task_plan(
        self, task_id: str
    ) -> Tuple[TaskRecord, Tuple[ActionRecord, ...]]:
        """Return the persisted immutable plan after coordinator validation."""
        task = self._state_store.get_task(task_id)
        if task is None:
            raise KeyError(f"Unknown Jarvis Core task: {task_id}")
        actions = tuple(self._state_store.list_actions(task_id))
        self._validate_task_plan(task, actions)
        return task, actions

    def authorize_action(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        reason: str,
        expires_at_utc: str,
        untrusted_context_present: bool = False,
    ) -> Tuple[ActionRecord, Optional[PermissionDecision], Optional[FailureRecord]]:
        return self._authorize_action(
            task=task,
            action=action,
            reason=reason,
            expires_at_utc=expires_at_utc,
            untrusted_context_present=untrusted_context_present,
            planned_action_ids=None,
        )

    def _authorize_action(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        reason: str,
        expires_at_utc: str,
        untrusted_context_present: bool = False,
        planned_action_ids: Optional[frozenset[str]] = None,
    ) -> Tuple[ActionRecord, Optional[PermissionDecision], Optional[FailureRecord]]:
        task = self._latest_task(task)

        persisted_action = self._state_store.get_action(action.action_id)
        if persisted_action is not None:
            if action.task_id != persisted_action.task_id:
                action = replace(action, task_id=persisted_action.task_id)
            if (
                not action.task_plan_digest
                and persisted_action.task_plan_digest
                and action.compute_action_plan_digest()
                == persisted_action.compute_action_plan_digest()
            ):
                action = replace(action, task_plan_digest=persisted_action.task_plan_digest)
            if (
                action.compute_action_plan_digest()
                != persisted_action.compute_action_plan_digest()
                or action.task_plan_digest != persisted_action.task_plan_digest
            ):
                failure = FailureRecord(
                    category=FailureCategory.SCOPE_MISMATCH,
                    code="proposed_action_changed",
                    message="Action differs from the immutable action stored in the proposed task plan.",
                    retryable=False,
                    requires_reconciliation=False,
                )
                return action, None, failure

        # Task cancellation check
        if task.cancellation_requested or task.state == TaskState.CANCELLED:
            validate_action_transition(action.state, ActionState.CANCELLED)
            cancelled = replace(action, state=ActionState.CANCELLED)
            fail = FailureRecord(
                category=FailureCategory.CANCELLED,
                code="task_cancelled",
                message="Task cancellation requested before authorization.",
                retryable=False,
                requires_reconciliation=False,
            )
            with self._state_store.transaction():
                self._state_store.save_action(cancelled)
                self._emit_audit(event_type="action_cancelled", task=task, action_id=action.action_id)
            return cancelled, None, fail

        # Task expiry check
        if _is_expired(task.expires_at_utc):
            validate_action_transition(action.state, ActionState.FAILED)
            failed = replace(action, state=ActionState.FAILED)
            fail = FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="task_expired",
                message="Task expired before authorization.",
                retryable=False,
                requires_reconciliation=False,
            )
            with self._state_store.transaction():
                self._state_store.save_action(failed)
                self._emit_audit(
                    event_type="action_task_expired",
                    task=task,
                    action_id=action.action_id,
                )
            return failed, None, fail

        # Dependency check: all dependencies must be VERIFIED
        dep_failure = self._check_dependencies(action)
        if dep_failure is not None and planned_action_ids is not None:
            planned_dependencies = all(
                dependency_id in planned_action_ids
                and (dependency := self._state_store.get_action(dependency_id)) is not None
                and dependency.task_id == task.task_id
                and dependency.sequence_index < action.sequence_index
                and dependency.state in {ActionState.PROPOSED, ActionState.AUTHORIZED}
                for dependency_id in action.depends_on
            )
            if planned_dependencies:
                dep_failure = None
        if dep_failure is not None:
            validate_action_transition(action.state, ActionState.FAILED)
            failed = replace(action, state=ActionState.FAILED)
            with self._state_store.transaction():
                self._state_store.save_action(failed)
                self._emit_audit(
                    event_type="action_dependency_failed",
                    task=task,
                    action_id=action.action_id,
                    payload={"code": dep_failure.code},
                )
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
            with self._state_store.transaction():
                self._state_store.save_action(failed)
                self._emit_audit(
                    event_type="action_authorization_denied",
                    task=task,
                    action_id=action.action_id,
                    payload={"category": failure.category.value, "code": failure.code},
                )
            return failed, decision, failure

        validate_action_transition(action.state, ActionState.AUTHORIZED)
        authorized = replace(
            action,
            state=ActionState.AUTHORIZED,
            active_permission_decision_id=decision.permission_decision_id,
        )
        with self._state_store.transaction():
            if task.state == TaskState.PROPOSED:
                task = self._transition_task(task, TaskState.AUTHORIZED)
            self._state_store.save_action(authorized)
            self._emit_audit(
                event_type="action_authorized",
                task=task,
                action_id=action.action_id,
                payload={"permission_decision_id": decision.permission_decision_id},
            )
        return authorized, decision, None

    def authorize_task(
        self,
        *,
        task: TaskRecord,
        reason: str,
        expires_at_utc: str,
        untrusted_context_present: bool = False,
    ) -> Tuple[TaskRecord, Dict[str, PermissionDecision], Optional[FailureRecord]]:
        """Authorize every action in the immutable plan before any task action executes."""
        task = self._latest_task(task)
        actions = tuple(self._state_store.list_actions(task.task_id))
        self._validate_task_plan(task, actions)
        if task.state != TaskState.PROPOSED or task.cancellation_requested:
            raise ValueError(f"Task {task.task_id} is not an unstarted proposed task")
        if _is_expired(task.expires_at_utc):
            raise ValueError(f"Task {task.task_id} expired before authorization")
        if any(action.state != ActionState.PROPOSED for action in actions):
            raise ValueError("Every action must be PROPOSED before task authorization")

        planned_action_ids = frozenset(task.action_ids)
        decisions: Dict[str, PermissionDecision] = {}
        for action in actions:
            try:
                authorized, decision, failure = self._authorize_action(
                    task=task,
                    action=action,
                    reason=reason,
                    expires_at_utc=expires_at_utc,
                    untrusted_context_present=untrusted_context_present,
                    planned_action_ids=planned_action_ids,
                )
            except Exception as exc:
                failure = FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="task_authorization_error",
                    message=f"Task authorization stopped: {type(exc).__name__}",
                    retryable=False,
                    requires_reconciliation=False,
                )
                authorized, decision = action, None
            if decision is not None and decision.outcome.value == "approved":
                decisions[action.action_id] = decision
            if failure is not None or decision is None or decision.outcome.value != "approved":
                if failure is None:
                    failure = FailureRecord(
                        category=FailureCategory.POLICY_DENIAL,
                        code="task_action_not_approved",
                        message=f"Action {action.action_id} was not approved; no task action will execute.",
                        retryable=False,
                        requires_reconciliation=False,
                    )
                task = self._abort_task_authorization(
                    task=task,
                    failure=failure,
                )
                return task, decisions, failure
            task = self._latest_task(task)

        task = self._latest_task(task)
        with self._state_store.transaction():
            self._emit_audit(
                event_type="task_authorized",
                task=task,
                payload={
                    "plan_digest": task.plan_digest,
                    "action_ids": list(task.action_ids),
                },
            )
        return task, decisions, None

    def _abort_task_authorization(
        self,
        *,
        task: TaskRecord,
        failure: FailureRecord,
    ) -> TaskRecord:
        task = self._latest_task(task)
        with self._state_store.transaction():
            for action in self._state_store.list_actions(task.task_id):
                if action.state in {ActionState.PROPOSED, ActionState.AUTHORIZED}:
                    if action.active_permission_decision_id:
                        self._revoke_if_supported(
                            action.active_permission_decision_id,
                            reason="task_authorization_incomplete",
                        )
                    validate_action_transition(action.state, ActionState.CANCELLED)
                    self._state_store.save_action(
                        replace(
                            action,
                            state=ActionState.CANCELLED,
                            active_permission_decision_id=None,
                        )
                    )
            task = self._latest_task(task)
            if task.state != TaskState.FAILED:
                task = self._transition_task(task, TaskState.FAILED, failure=failure)
            self._emit_audit(
                event_type="task_authorization_failed",
                task=task,
                payload={"code": failure.code},
            )
        return task

    def _revoke_if_supported(self, permission_decision_id: Optional[str], *, reason: str) -> None:
        if not permission_decision_id:
            return
        try:
            state = self._approval_provider.get_grant_state(permission_decision_id)
            if state is not None and state.revoked_at_utc is None:
                self._approval_provider.revoke(permission_decision_id, reason=reason)
        except Exception:
            # Provider may not hold a grant record (e.g., forged/unknown decision); fail-closed
            # identity & signature checks still block execution.
            pass

    def _fail_before_consume(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        decision: PermissionDecision,
        failure: FailureRecord,
        event_type: str,
        target_action_state: Optional[ActionState] = None,
        verification_id: Optional[str] = None,
    ) -> Tuple[ActionRecord, AttemptRecord]:
        if target_action_state is not None:
            resolved_action_state = target_action_state
        elif failure.category == FailureCategory.CANCELLED:
            resolved_action_state = ActionState.CANCELLED
        elif failure.retryable and len(action.attempt_ids) < action.max_attempts:
            resolved_action_state = ActionState.PROPOSED
        else:
            resolved_action_state = ActionState.FAILED

        if resolved_action_state != action.state:
            validate_action_transition(action.state, resolved_action_state)

        target_attempt_state = (
            AttemptState.CANCELLED
            if failure.category == FailureCategory.CANCELLED
            else AttemptState.REJECTED
        )
        attempt = AttemptRecord(
            attempt_id=f"att-{uuid.uuid4().hex[:12]}",
            action_id=action.action_id,
            task_id=task.task_id,
            attempt_number=len(action.attempt_ids) + 1,
            permission_decision_id=decision.permission_decision_id,
            state=AttemptState.PENDING,
            verification_id=verification_id,
            failure=failure,
        )
        validate_attempt_transition(attempt.state, target_attempt_state)
        attempt = replace(attempt, state=target_attempt_state)

        clear_active = resolved_action_state != ActionState.AUTHORIZED
        updated_action = replace(
            action,
            state=resolved_action_state,
            active_permission_decision_id=(
                None if clear_active else action.active_permission_decision_id
            ),
            rejected_attempt_ids=action.rejected_attempt_ids + (attempt.attempt_id,),
        )
        payload: Dict[str, object] = {
            "category": failure.category.value,
            "code": failure.code,
            "attempt_state": target_attempt_state.value,
            "permission_decision_id": decision.permission_decision_id,
        }
        if verification_id is not None:
            payload["verification_id"] = verification_id
        with self._state_store.transaction():
            if clear_active and action.active_permission_decision_id:
                self._revoke_if_supported(
                    action.active_permission_decision_id,
                    reason=f"action_{resolved_action_state.value}:{failure.code}",
                )
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(updated_action)
            self._emit_audit(
                event_type=event_type,
                task=task,
                action_id=action.action_id,
                attempt_id=attempt.attempt_id,
                payload=payload,
            )
        return updated_action, attempt

    def execute_action(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        decision: PermissionDecision,
        untrusted_context_present: bool = False,
    ) -> Tuple[ActionRecord, AttemptRecord]:
        if task.digest_scheme == JCS_V2_SCHEME or action.digest_scheme == JCS_V2_SCHEME:
            raise ValueError("JCS V2 actions must execute via execute_v2_action()")

        # 1. Load latest task state
        task = self._latest_task(task)

        # 2. Validate action state BEFORE consuming approval
        validate_action_transition(action.state, ActionState.EXECUTING)

        # 3. Task cancellation check BEFORE consuming approval
        if task.cancellation_requested or task.state == TaskState.CANCELLED:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.CANCELLED,
                    code="task_cancelled",
                    message="Task cancellation requested before execution.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.CANCELLED,
                event_type="action_execution_cancelled",
            )

        # 4. Task expiry check BEFORE consuming approval
        if _is_expired(task.expires_at_utc):
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="task_expired",
                    message="Task expired before execution.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="action_execution_blocked",
            )

        # 5. Maximum attempts check BEFORE consuming approval
        if len(action.attempt_ids) >= action.max_attempts:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="max_attempts_exceeded",
                    message=f"Action reached max_attempts={action.max_attempts}.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="action_execution_blocked",
            )

        # 6. Block retry while any prior attempt is in-flight or unresolved
        for prev_id in action.attempt_ids:
            prev = self._state_store.get_attempt(prev_id)
            if prev and prev.state in {
                AttemptState.RUNNING,
                AttemptState.OUTCOME_UNKNOWN,
                AttemptState.RECONCILIATION_REQUIRED,
            }:
                raise ValueError(
                    f"Cannot execute action {action.action_id} while attempt "
                    f"{prev_id} is '{prev.state.value}'."
                )

        # 7. Re-check dependencies immediately before execution (must all be VERIFIED)
        dep_failure = self._check_dependencies(action)
        if dep_failure is not None:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=dep_failure,
                target_action_state=ActionState.FAILED,
                event_type="action_dependency_failed",
            )

        # 8. Enforce active decision identity & re-validate PermissionDecision + grant state BEFORE target/preconditions/consume
        if (
            not action.active_permission_decision_id
            or decision.permission_decision_id != action.active_permission_decision_id
        ):
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="superseded_or_inactive_decision",
                    message=(
                        f"PermissionDecision '{decision.permission_decision_id}' is not the "
                        f"active decision '{action.active_permission_decision_id}'."
                    ),
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=action.state,
                event_type="action_execution_blocked",
            )

        decision_failure = self._policy.validate_decision(
            action=action,
            decision=decision,
            untrusted_context_present=untrusted_context_present,
        )
        if decision_failure is not None:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=decision_failure,
                target_action_state=ActionState.FAILED,
                event_type="action_execution_blocked",
            )

        try:
            grant_state = self._approval_provider.get_grant_state(decision.permission_decision_id)
        except Exception as exc:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="corrupted_grant_state",
                    message=f"Grant state failed integrity/deserialization check: {exc}",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="action_execution_blocked",
            )
        if grant_state is None:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="missing_grant_state",
                    message="Grant state could not be established for PermissionDecision.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="action_execution_blocked",
            )
        if grant_state.revoked_at_utc is not None:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.APPROVAL_REVOKED,
                    code="approval_revoked",
                    message="PermissionDecision has been revoked.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="action_execution_blocked",
            )
        if grant_state.uses_remaining <= 0:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.APPROVAL_ALREADY_CONSUMED,
                    code="approval_already_consumed",
                    message="PermissionDecision has already been consumed.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="action_execution_blocked",
            )

        if task.plan_digest and len(task.action_ids) > 1:
            for prior_action in self._state_store.list_actions(task.task_id):
                if prior_action.sequence_index >= action.sequence_index:
                    break
                if prior_action.state != ActionState.VERIFIED:
                    return self._fail_before_consume(
                        task=task,
                        action=action,
                        decision=decision,
                        failure=FailureRecord(
                            category=FailureCategory.DEPENDENCY_FAILED,
                            code="prior_action_not_verified",
                            message=(
                                f"Earlier planned action {prior_action.action_id} is "
                                f"'{prior_action.state.value}', expected 'verified'."
                            ),
                            retryable=False,
                            requires_reconciliation=False,
                        ),
                        target_action_state=ActionState.FAILED,
                        event_type="action_dependency_failed",
                    )

        # 9. Resolve target & check freshness BEFORE consuming approval
        try:
            resolved_target = self._executor.resolve_target(action.target)
        except TargetResolutionError as exc:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=exc.category,
                    code=exc.category.value,
                    message=str(exc),
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="target_resolution_failed",
            )

        if not _is_target_fresh(resolved_target):
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.TARGET_STALE,
                    code="target_freshness_expired",
                    message="Resolved target exceeded freshness_ttl_ms.",
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="target_resolution_failed",
            )

        action = replace(action, target=resolved_target)

        # 10. Evaluate declared preconditions against fresh observation BEFORE consuming approval
        if action.preconditions:
            preflight_check_id = f"pre-{uuid.uuid4().hex[:12]}"
            pre_obs = self._observer.observe(
                task_id=task.task_id,
                action=action,
                attempt_id=None,
                preflight_check_id=preflight_check_id,
                trace_id=task.trace_id,
            )
            pre_failure, pre_verification = self._predicates.evaluate_preconditions(
                adapter_id=self._executor.adapter_id,
                action_id=action.action_id,
                preflight_check_id=preflight_check_id,
                preconditions=action.preconditions,
                observation=pre_obs,
                evidence_store=self._evidence_store,
            )
            with self._state_store.transaction():
                self._state_store.save_observation(pre_obs)
                self._state_store.save_verification(pre_verification)
                if pre_failure is not None:
                    self._emit_audit(
                        event_type="precondition_failed",
                        task=task,
                        action_id=action.action_id,
                        payload={
                            "verification_id": pre_verification.verification_id,
                            "preflight_check_id": preflight_check_id,
                            "observation_id": pre_obs.observation_id,
                            "code": pre_failure.code,
                        },
                    )
                    return self._fail_before_consume(
                        task=task,
                        action=action,
                        decision=decision,
                        failure=pre_failure,
                        verification_id=pre_verification.verification_id,
                        event_type="action_pre_execution_rejected",
                    )
                self._emit_audit(
                    event_type="precondition_passed",
                    task=task,
                    action_id=action.action_id,
                    payload={
                        "verification_id": pre_verification.verification_id,
                        "preflight_check_id": preflight_check_id,
                        "observation_id": pre_obs.observation_id,
                    },
                )

        # 11 & 12. Atomically consume approval AND persist & audit RUNNING attempt
        # in one shared transaction before invoking the external adapter.
        attempt_id = f"att-{uuid.uuid4().hex[:12]}"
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
        executing_action = replace(
            action,
            state=ActionState.EXECUTING,
            attempt_ids=action.attempt_ids + (attempt_id,),
        )
        try:
            with self._state_store.transaction():
                self._approval_provider.consume_atomically(
                    decision, attempt_id=attempt_id, now_utc=utc_now_iso()
                )
                if task.state != TaskState.EXECUTING:
                    task = self._transition_task(task, TaskState.EXECUTING)
                self._state_store.save_attempt(attempt)
                self._state_store.save_action(executing_action)
                self._emit_audit(
                    event_type="attempt_started",
                    task=task,
                    action_id=action.action_id,
                    attempt_id=attempt_id,
                    payload={"permission_decision_id": decision.permission_decision_id},
                )
        except Exception as exc:
            return self._fail_before_consume(
                task=task,
                action=action,
                decision=decision,
                failure=FailureRecord(
                    category=FailureCategory.APPROVAL_ALREADY_CONSUMED,
                    code="approval_consume_failed",
                    message=str(exc),
                    retryable=False,
                    requires_reconciliation=False,
                ),
                target_action_state=ActionState.FAILED,
                event_type="approval_consume_failed",
            )
        action = executing_action

        # 13. Execute via platform adapter with wall-clock timeout & fail-safe exception handling
        if action.timeout_ms <= 0:
            raise ValueError("action.timeout_ms must be positive")
        future = _submit_daemon_execution(self._executor.execute, action, attempt)
        try:
            exec_result = future.result(timeout=action.timeout_ms / 1000.0)
        except concurrent.futures.TimeoutError:
            cancel_req_ts = utc_now_iso()
            cancellation_confirmed = False
            try:
                try:
                    cancellation_confirmed = bool(
                        self._executor.cancel(attempt_id, timed_out=True)
                    )
                except TypeError:
                    cancellation_confirmed = bool(self._executor.cancel(attempt_id))
            except Exception:
                cancellation_confirmed = False

            def _ignore_late_result(done_fut: "concurrent.futures.Future") -> None:
                try:
                    done_fut.exception()
                except Exception:
                    pass

            future.add_done_callback(_ignore_late_result)
            return self._record_uncertain_outcome(
                task=task,
                action=action,
                attempt=attempt,
                code="execution_timeout",
                message=(
                    f"Execution exceeded timeout_ms={action.timeout_ms}; "
                    "outcome uncertain until reconciled."
                ),
                cancellation_requested_at_utc=cancel_req_ts,
                details={
                    "timeout_ms": action.timeout_ms,
                    "cancellation_requested": True,
                    "cancellation_confirmed": cancellation_confirmed,
                },
                audit_payload={
                    "reason": "execution_timeout",
                    "cancellation_confirmed": cancellation_confirmed,
                },
            )
        except AdapterCrashOrTimeoutError as exc:
            return self._record_uncertain_outcome(
                task=task,
                action=action,
                attempt=attempt,
                code="adapter_crash_or_timeout",
                message=f"{type(exc).__name__}: {str(exc)[:200]}",
                audit_payload={"reason": "adapter_crash_or_timeout"},
            )
        except Exception as exc:
            return self._record_uncertain_outcome(
                task=task,
                action=action,
                attempt=attempt,
                code="unexpected_executor_exception",
                message=f"{type(exc).__name__}: {str(exc)[:200]}",
                details={"exception_type": type(exc).__name__},
                audit_payload={
                    "reason": "unexpected_executor_exception",
                    "exception_type": type(exc).__name__,
                },
            )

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

        # 14. Independent observation & trusted predicate verification
        obs = self._observer.observe(
            task_id=task.task_id,
            action=action,
            attempt_id=attempt_id,
            trace_id=task.trace_id,
        )
        validate_action_transition(action.state, ActionState.OBSERVED)
        observed_action = replace(action, state=ActionState.OBSERVED)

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

        if verification.outcome == VerificationOutcome.VERIFIED:
            final_state = ActionState.VERIFIED
        elif verification.outcome == VerificationOutcome.FAILED:
            final_state = ActionState.FAILED
        else:
            final_state = ActionState.UNVERIFIED

        validate_action_transition(observed_action.state, final_state)
        action = replace(observed_action, state=final_state)
        attempt = replace(
            attempt,
            observation_ids=attempt.observation_ids + (obs.observation_id,),
            verification_id=verification.verification_id,
        )
        with self._state_store.transaction():
            self._state_store.save_execution_result(exec_result)
            task = self._transition_task(task, TaskState.OBSERVING)
            self._state_store.save_observation(obs)
            self._state_store.save_verification(verification)
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(action)
            self._emit_audit(
                event_type=f"action_{final_state.value}",
                task=task,
                action_id=action.action_id,
                attempt_id=attempt_id,
                payload={"verification_id": verification.verification_id},
            )
        return action, attempt

    # ------------------------------------------------------------------
    # JCS V2 authorization, execution, and recovery
    # ------------------------------------------------------------------

    def _require_v2_dependencies(self) -> Tuple[SqliteV2ApprovalStore, object]:
        if self._v2_approval_store is None or self._v2_signing_key_provider is None:
            raise RuntimeError(
                "JarvisCoordinator requires v2_approval_store and v2_signing_key_provider for V2 execution"
            )
        return self._v2_approval_store, self._v2_signing_key_provider

    def get_v2_approval_challenge(self, challenge_id: str) -> Optional[V2ApprovalChallenge]:
        """Return a persisted V2 challenge for trusted application-layer verification."""
        v2_store, _ = self._require_v2_dependencies()
        return v2_store.get_challenge(challenge_id)

    def authorize_v2_action(
        self,
        *,
        task_id: str,
        action_id: str,
        challenge_id: str,
        key_id: str,
        expected_principal: str,
        allowed_auth_methods: Tuple[str, ...] = ("native_dialog",),
        policy: Optional[V2ApprovalLifetimePolicy] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[ActionRecord, V2ApprovalChallenge, V2DigestEnvelope]:
        """Resolve target, bind 5-field identity, and issue a V2 approval challenge."""
        v2_store, _ = self._require_v2_dependencies()
        task, actions = self.get_task_plan(task_id)
        if task.digest_scheme != JCS_V2_SCHEME or task.v2_task_digest is None:
            raise ValueError(f"Task {task_id!r} is not a valid JCS V2 task")
        matches = [a for a in actions if a.action_id == action_id]
        if not matches:
            raise KeyError(f"Unknown action {action_id!r} in task {task_id!r}")
        action = matches[0]
        if action.digest_scheme != JCS_V2_SCHEME or action.v2_action_digest is None:
            raise ValueError(f"Action {action_id!r} is not a valid JCS V2 action")

        resolved_target = self._executor.resolve_target(action.target)
        bound_action = replace(action, target=resolved_target)
        _, binding_digest = build_v2_approval_binding_from_target(
            task_id=task.task_id,
            action_id=bound_action.action_id,
            task_digest=task.v2_task_digest,
            action_digest=bound_action.v2_action_digest,
            native_handle_token=resolved_target.native_handle_token,
        )
        eff_policy = policy or self._v2_approval_policy
        base_dt = now_utc or datetime.now(timezone.utc)
        created_at = utc_rfc3339(base_dt)
        expires_at = utc_rfc3339(base_dt + timedelta(seconds=eff_policy.default_ttl_seconds))
        challenge = V2ApprovalChallenge(
            challenge_version=V2_CHALLENGE_VERSION,
            challenge_id=challenge_id,
            proposal_id=f"prop-{task.task_id}",
            task_id=task.task_id,
            action_id=bound_action.action_id,
            task_digest=task.v2_task_digest,
            action_digest=bound_action.v2_action_digest,
            approval_binding_digest=binding_digest,
            principal_id=expected_principal,
            nonce=generate_v2_challenge_nonce(),
            created_at_utc=created_at,
            expires_at_utc=expires_at,
            state=V2ChallengeState.PENDING,
        )
        v2_store.create_challenge(challenge, policy=eff_policy)
        with self._state_store.transaction():
            self._state_store.save_action(bound_action)
            self._emit_audit(
                event_type="v2_challenge_created",
                task=task,
                action_id=bound_action.action_id,
                payload={
                    "challenge_id": challenge.challenge_id,
                    "approval_binding_digest": binding_digest.digest,
                },
            )
        return bound_action, challenge, binding_digest

    def record_v2_decision(
        self,
        *,
        task_id: str,
        action_id: str,
        challenge_id: str,
        permission_decision_id: str,
        outcome: str,
        approved_by: str,
        auth_method: str,
        reason: str,
        policy: Optional[V2ApprovalLifetimePolicy] = None,
        now_utc: Optional[datetime] = None,
    ) -> ActionRecord:
        """Record a signed V2 approval or denial decision and transition task/action state."""
        v2_store, key_provider = self._require_v2_dependencies()
        task, actions = self.get_task_plan(task_id)
        action = next((a for a in actions if a.action_id == action_id), None)
        if action is None:
            raise KeyError(f"Unknown action {action_id!r} in task {task_id!r}")

        ch = v2_store.get_challenge(challenge_id)
        if ch is None:
            raise KeyError(f"Unknown V2 challenge: {challenge_id!r}")
        active_key = key_provider.get_active_signing_key()  # type: ignore[attr-defined]
        eff_policy = policy or self._v2_approval_policy
        dec_payload = V2ApprovalDecisionPayload(
            decision_version=V2_HMAC_DECISION_VERSION,
            permission_decision_id=permission_decision_id,
            permission_request_id=ch.proposal_id,
            challenge_id=ch.challenge_id,
            challenge_nonce=ch.nonce,
            task_id=ch.task_id,
            action_id=ch.action_id,
            outcome=outcome,
            approval_binding_digest=ch.approval_binding_digest.digest,
            approving_principal=approved_by,
            principal_authenticated=True,
            approval_method=auth_method,
            decided_at_utc=utc_rfc3339(now_utc),
            expires_at_utc=ch.expires_at_utc,
            one_time=True,
            max_uses=1,
            reauth_verified=True,
            key_id=active_key.key_id,
        )
        signed_payload, sig = sign_v2_decision(
            dec_payload,
            key_provider=key_provider,  # type: ignore[arg-type]
        )
        v2_store.record_decision(
            payload=signed_payload,
            signature=sig,
            key_provider=key_provider,  # type: ignore[arg-type]
            policy=eff_policy,
            now_utc=now_utc,
        )
        with self._state_store.transaction():
            if outcome == "approved":
                validate_action_transition(action.state, ActionState.AUTHORIZED)
                updated_action = replace(
                    action,
                    state=ActionState.AUTHORIZED,
                    active_permission_decision_id=permission_decision_id,
                )
                if task.state == TaskState.PROPOSED:
                    task = self._transition_task(task, TaskState.AUTHORIZED)
            else:
                validate_action_transition(action.state, ActionState.FAILED)
                updated_action = replace(action, state=ActionState.FAILED)
                deny_fail = FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="v2_approval_denied",
                    message=reason or "V2 approval explicitly denied",
                    retryable=False,
                    requires_reconciliation=False,
                )
                task = self._transition_task(task, TaskState.FAILED, failure=deny_fail)
            self._state_store.save_action(updated_action)
            self._emit_audit(
                event_type=f"v2_decision_{outcome}",
                task=task,
                action_id=updated_action.action_id,
                payload={
                    "challenge_id": challenge_id,
                    "permission_decision_id": permission_decision_id,
                    "approved_by": approved_by,
                },
            )
        return updated_action

    def execute_v2_action(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        challenge_id: str,
        expected_binding_digest: V2DigestEnvelope,
        policy: Optional[V2ApprovalLifetimePolicy] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[ActionRecord, AttemptRecord]:
        """Execute an authorized JCS V2 action through SqliteV2ApprovalStore + worker + observer."""
        if task.digest_scheme != JCS_V2_SCHEME or action.digest_scheme != JCS_V2_SCHEME:
            raise ValueError("execute_v2_action requires JCS_V2_SCHEME on both task and action")
        v2_store, key_provider = self._require_v2_dependencies()
        task, actions = self.get_task_plan(task.task_id)
        latest_action = next((a for a in actions if a.action_id == action.action_id), None)
        if latest_action is None:
            raise KeyError(f"Action {action.action_id!r} not found in task {task.task_id!r}")
        action = latest_action
        if task.v2_task_digest is None or action.v2_action_digest is None:
            raise ValueError("JCS V2 task/action missing digest envelope")
        _, recomputed_binding_digest = build_v2_approval_binding_from_target(
            task_id=task.task_id,
            action_id=action.action_id,
            task_digest=task.v2_task_digest,
            action_digest=action.v2_action_digest,
            native_handle_token=action.target.native_handle_token,
        )
        if recomputed_binding_digest != expected_binding_digest:
            raise ValueError("expected_binding_digest does not match action target native_handle_token")

        validate_action_transition(action.state, ActionState.EXECUTING)

        attempt_id = f"att-{uuid.uuid4().hex[:12]}"
        attempt_number = len(action.attempt_ids) + 1
        started_at = utc_now_iso()

        if task.cancellation_requested or task.state == TaskState.CANCELLED:
            fail = FailureRecord(
                category=FailureCategory.CANCELLED,
                code="task_cancelled",
                message="Task cancellation requested before V2 execution.",
                retryable=False,
                requires_reconciliation=False,
            )
            att = AttemptRecord(
                attempt_id=attempt_id,
                action_id=action.action_id,
                task_id=task.task_id,
                attempt_number=attempt_number,
                state=AttemptState.CANCELLED,
                permission_decision_id=action.active_permission_decision_id or challenge_id,
                started_at_utc=started_at,
                ended_at_utc=started_at,
                failure=fail,
            )
            validate_action_transition(action.state, ActionState.CANCELLED)
            cancelled_action = replace(action, state=ActionState.CANCELLED)
            with self._state_store.transaction():
                self._state_store.save_attempt(att)
                self._state_store.save_action(cancelled_action)
                self._emit_audit(
                    event_type="v2_action_cancelled",
                    task=task,
                    action_id=action.action_id,
                    attempt_id=attempt_id,
                )
            return cancelled_action, att

        for prev_id in action.attempt_ids:
            prev = self._state_store.get_attempt(prev_id)
            if prev and prev.state in {
                AttemptState.RUNNING,
                AttemptState.OUTCOME_UNKNOWN,
                AttemptState.RECONCILIATION_REQUIRED,
            }:
                raise ValueError(
                    f"Cannot execute V2 action {action.action_id} while attempt {prev_id} is '{prev.state.value}'."
                )

        # 1. Atomically consume one-time approval and persist AUTHORIZED_ATTEMPT_COMMITTED
        try:
            lifecycle_rec = v2_store.commit_authorized_attempt(
                attempt_id=attempt_id,
                challenge_id=challenge_id,
                max_attempts=action.max_attempts,
                expected_task_digest=task.v2_task_digest,
                expected_action_digest=action.v2_action_digest,
                expected_binding_digest=expected_binding_digest,
                key_provider=key_provider,  # type: ignore[arg-type]
                policy=policy or self._v2_approval_policy,
                now_utc=now_utc,
            )
        except V2ApprovalError as exc:
            fail = FailureRecord(
                category=FailureCategory.POLICY_DENIAL,
                code="v2_approval_consume_failed",
                message=str(exc),
                retryable=False,
                requires_reconciliation=False,
            )
            att = AttemptRecord(
                attempt_id=attempt_id,
                action_id=action.action_id,
                task_id=task.task_id,
                attempt_number=attempt_number,
                state=AttemptState.REJECTED,
                permission_decision_id=action.active_permission_decision_id or challenge_id,
                started_at_utc=started_at,
                ended_at_utc=utc_now_iso(),
                failure=fail,
            )
            validate_action_transition(action.state, ActionState.FAILED)
            failed_action = replace(action, state=ActionState.FAILED)
            with self._state_store.transaction():
                self._state_store.save_attempt(att)
                self._state_store.save_action(failed_action)
                self._emit_audit(
                    event_type="v2_approval_consume_failed",
                    task=task,
                    action_id=action.action_id,
                    attempt_id=attempt_id,
                    payload={"reason": str(exc)},
                )
            return failed_action, att

        attempt = AttemptRecord(
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task.task_id,
            attempt_number=attempt_number,
            state=AttemptState.RUNNING,
            permission_decision_id=lifecycle_rec.permission_decision_id,
            started_at_utc=started_at,
        )
        executing_action = replace(
            action,
            state=ActionState.EXECUTING,
            attempt_ids=action.attempt_ids + (attempt_id,),
        )
        with self._state_store.transaction():
            if task.state != TaskState.EXECUTING:
                task = self._transition_task(task, TaskState.EXECUTING)
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(executing_action)
            self._emit_audit(
                event_type="v2_attempt_committed",
                task=task,
                action_id=action.action_id,
                attempt_id=attempt_id,
                payload={"challenge_id": challenge_id},
            )
        action = executing_action

        # 2. Persist WORKER_DISPATCHED prior to spawning restricted worker
        v2_store.mark_worker_dispatched(attempt_id, now_utc=now_utc)

        # 3. Dispatch through SupervisedWorkerExecutor / executor port
        if action.timeout_ms <= 0:
            raise ValueError("action.timeout_ms must be positive")
        future = _submit_daemon_execution(self._executor.execute, action, attempt)
        try:
            exec_result = future.result(timeout=action.timeout_ms / 1000.0)
        except concurrent.futures.TimeoutError:
            try:
                self._executor.cancel(attempt_id, timed_out=True)
            except Exception:
                pass
            v2_store.mark_attempt_terminal(
                attempt_id,
                terminal_outcome="timeout",
                failure_reason=f"Execution exceeded timeout_ms={action.timeout_ms}",
                now_utc=now_utc,
            )
            return self._record_uncertain_outcome(
                task=task,
                action=action,
                attempt=attempt,
                code="execution_timeout",
                message=f"Execution exceeded timeout_ms={action.timeout_ms}; outcome uncertain.",
            )
        except AdapterCrashOrTimeoutError as exc:
            v2_store.mark_attempt_terminal(
                attempt_id,
                terminal_outcome="failure",
                failure_reason=f"{type(exc).__name__}: {str(exc)[:200]}",
                now_utc=now_utc,
            )
            return self._record_uncertain_outcome(
                task=task,
                action=action,
                attempt=attempt,
                code="adapter_crash_or_timeout",
                message=f"{type(exc).__name__}: {str(exc)[:200]}",
            )
        except Exception as exc:
            v2_store.mark_attempt_terminal(
                attempt_id,
                terminal_outcome="failure",
                failure_reason=f"{type(exc).__name__}: {str(exc)[:200]}",
                now_utc=now_utc,
            )
            return self._record_uncertain_outcome(
                task=task,
                action=action,
                attempt=attempt,
                code="unexpected_executor_exception",
                message=f"{type(exc).__name__}: {str(exc)[:200]}",
            )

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

        # 4. Independent observation (never trust worker telemetry alone)
        try:
            obs = self._observer.observe(
                task_id=task.task_id,
                action=action,
                attempt_id=attempt_id,
                trace_id=task.trace_id,
            )
        except Exception as exc:
            obs_fail = FailureRecord(
                category=FailureCategory.OBSERVATION_FAILURE,
                code="observer_exception",
                message=f"{type(exc).__name__}: {str(exc)[:200]}",
                retryable=False,
                requires_reconciliation=True,
            )
            v2_store.mark_attempt_terminal(
                attempt_id,
                terminal_outcome="failure",
                failure_reason=obs_fail.message,
                now_utc=now_utc,
            )
            validate_action_transition(action.state, ActionState.RECONCILIATION_REQUIRED)
            unverified = replace(action, state=ActionState.RECONCILIATION_REQUIRED)
            with self._state_store.transaction():
                self._state_store.save_execution_result(exec_result)
                self._state_store.save_attempt(attempt)
                self._state_store.save_action(unverified)
                self._emit_audit(
                    event_type="v2_observation_failed",
                    task=task,
                    action_id=action.action_id,
                    attempt_id=attempt_id,
                )
            return unverified, attempt

        validate_action_transition(action.state, ActionState.OBSERVED)
        observed_action = replace(action, state=ActionState.OBSERVED)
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

        if verification.outcome == VerificationOutcome.VERIFIED:
            final_state = ActionState.VERIFIED
            term_outcome = "success"
            term_reason = None
        elif verification.outcome == VerificationOutcome.FAILED:
            final_state = ActionState.FAILED
            term_outcome = "failure"
            term_reason = "Expected effect verification failed"
        else:
            final_state = ActionState.UNVERIFIED
            term_outcome = "failure"
            term_reason = "Expected effect verification inconclusive"

        validate_action_transition(observed_action.state, final_state)
        action = replace(observed_action, state=final_state)
        attempt = replace(
            attempt,
            observation_ids=attempt.observation_ids + (obs.observation_id,),
            verification_id=verification.verification_id,
        )
        v2_store.mark_attempt_terminal(
            attempt_id,
            terminal_outcome=term_outcome,
            failure_reason=term_reason,
            now_utc=now_utc,
        )
        with self._state_store.transaction():
            self._state_store.save_execution_result(exec_result)
            task = self._transition_task(task, TaskState.OBSERVING)
            self._state_store.save_observation(obs)
            self._state_store.save_verification(verification)
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(action)
            if len(task.action_ids) == 1:
                if final_state == ActionState.VERIFIED:
                    task = self._transition_task(task, TaskState.VERIFIED)
                else:
                    task = self._transition_task(task, TaskState.FAILED, failure=exec_result.failure)
            self._emit_audit(
                event_type=f"v2_action_{final_state.value}",
                task=task,
                action_id=action.action_id,
                attempt_id=attempt_id,
                payload={"verification_id": verification.verification_id},
            )
        return action, attempt

    def recover_v2_incomplete_attempts(
        self,
        *,
        now_utc: Optional[datetime] = None,
    ) -> list[V2AttemptLifecycleRecord]:
        """Recover incomplete V2 attempts conservatively without restoring consumed approval."""
        v2_store, _ = self._require_v2_dependencies()
        recovered = v2_store.recover_incomplete_attempts(now_utc=now_utc)
        for rec in recovered:
            att = self._state_store.get_attempt(rec.attempt_id)
            if att is not None and att.state == AttemptState.RUNNING:
                validate_attempt_transition(att.state, AttemptState.OUTCOME_UNKNOWN)
                att_unk = replace(
                    att,
                    state=AttemptState.OUTCOME_UNKNOWN,
                    ended_at_utc=rec.terminal_at_utc or utc_now_iso(),
                    failure=FailureRecord(
                        category=FailureCategory.OUTCOME_UNKNOWN,
                        code=rec.terminal_outcome or "indeterminate",
                        message=rec.failure_reason or "Incomplete V2 attempt recovered",
                        retryable=False,
                        requires_reconciliation=True,
                    ),
                )
                validate_attempt_transition(att_unk.state, AttemptState.RECONCILIATION_REQUIRED)
                att_rec = replace(att_unk, state=AttemptState.RECONCILIATION_REQUIRED)
                with self._state_store.transaction():
                    self._state_store.save_attempt(att_rec)
                    act = self._state_store.get_action(rec.action_id)
                    if act is not None and act.state == ActionState.EXECUTING:
                        validate_action_transition(act.state, ActionState.RECONCILIATION_REQUIRED)
                        self._state_store.save_action(
                            replace(act, state=ActionState.RECONCILIATION_REQUIRED)
                        )
        return recovered

    def execute_task(
        self,
        *,
        task: TaskRecord,
        decisions: Dict[str, PermissionDecision],
        untrusted_context_present: bool = False,
    ) -> Tuple[TaskRecord, Tuple[ActionRecord, ...], Tuple[AttemptRecord, ...]]:
        """Execute a fully approved task plan in sequence, stopping on any non-verified step."""
        with self._task_runs_lock:
            if task.task_id in self._active_task_runs:
                raise ValueError(f"Task {task.task_id} is already executing")
            self._active_task_runs.add(task.task_id)
        try:
            task = self._latest_task(task)
            actions = tuple(self._state_store.list_actions(task.task_id))
            self._validate_task_plan(task, actions)
            if task.state != TaskState.AUTHORIZED or task.cancellation_requested:
                raise ValueError(f"Task {task.task_id} is not authorized for first execution")
            if set(decisions) != set(task.action_ids):
                raise ValueError("Authorization decisions must cover every task action exactly")
            if any(action.state != ActionState.AUTHORIZED for action in actions):
                raise ValueError("Every task action must be authorized before execution")
            if _is_expired(task.expires_at_utc):
                failure = FailureRecord(
                    category=FailureCategory.POLICY_DENIAL,
                    code="task_expired",
                    message="Task expired before its first action could execute.",
                    retryable=False,
                    requires_reconciliation=False,
                )
                task = self._abort_task_authorization(task=task, failure=failure)
                return task, tuple(self._state_store.list_actions(task.task_id)), ()

            # Validate every one-time grant before the first effect, so an expired,
            # revoked, or missing later-step approval cannot cause partial execution.
            for action in actions:
                decision = decisions[action.action_id]
                if action.active_permission_decision_id != decision.permission_decision_id:
                    failure = FailureRecord(
                        category=FailureCategory.POLICY_DENIAL,
                        code="task_authorization_mismatch",
                        message=f"Approval does not match action {action.action_id}.",
                        retryable=False,
                        requires_reconciliation=False,
                    )
                else:
                    failure = self._policy.validate_decision(
                        action=action,
                        decision=decision,
                        untrusted_context_present=untrusted_context_present,
                    )
                if failure is None:
                    try:
                        grant = self._approval_provider.get_grant_state(
                            decision.permission_decision_id
                        )
                    except Exception:
                        grant = None
                    if grant is None:
                        failure = FailureRecord(
                            category=FailureCategory.POLICY_DENIAL,
                            code="missing_grant_state",
                            message=f"Approval grant for action {action.action_id} is unavailable.",
                            retryable=False,
                            requires_reconciliation=False,
                        )
                    elif grant.revoked_at_utc is not None or grant.uses_remaining <= 0:
                        failure = FailureRecord(
                            category=FailureCategory.APPROVAL_ALREADY_CONSUMED,
                            code="task_grant_unavailable",
                            message=f"Approval grant for action {action.action_id} is revoked or consumed.",
                            retryable=False,
                            requires_reconciliation=False,
                        )
                if failure is not None:
                    task = self._abort_task_authorization(task=task, failure=failure)
                    return task, tuple(self._state_store.list_actions(task.task_id)), ()

            attempts = []
            for index, action in enumerate(actions):
                action, attempt = self.execute_action(
                    task=task,
                    action=action,
                    decision=decisions[action.action_id],
                    untrusted_context_present=untrusted_context_present,
                )
                attempts.append(attempt)
                if action.state == ActionState.AUTHORIZED and attempt.failure is not None:
                    validate_action_transition(action.state, ActionState.FAILED)
                    action = replace(action, state=ActionState.FAILED)
                    with self._state_store.transaction():
                        self._state_store.save_action(action)
                if action.state != ActionState.VERIFIED:
                    self._cancel_unexecuted_actions(
                        task=task,
                        actions=actions[index + 1 :],
                        reason_action_id=action.action_id,
                    )
                    break
                task = self._latest_task(task)

            task = self.aggregate_task_state(self._latest_task(task))
            return (
                task,
                tuple(self._state_store.list_actions(task.task_id)),
                tuple(attempts),
            )
        finally:
            with self._task_runs_lock:
                self._active_task_runs.discard(task.task_id)

    def _cancel_unexecuted_actions(
        self,
        *,
        task: TaskRecord,
        actions: Sequence[ActionRecord],
        reason_action_id: str,
    ) -> None:
        task = self._latest_task(task)
        with self._state_store.transaction():
            for action in actions:
                current = self._state_store.get_action(action.action_id)
                if current is None or current.state not in {
                    ActionState.PROPOSED,
                    ActionState.AUTHORIZED,
                }:
                    continue
                if current.active_permission_decision_id:
                    self._revoke_if_supported(
                        current.active_permission_decision_id,
                        reason="earlier_task_action_not_verified",
                    )
                validate_action_transition(current.state, ActionState.CANCELLED)
                cancelled = replace(
                    current,
                    state=ActionState.CANCELLED,
                    active_permission_decision_id=None,
                )
                self._state_store.save_action(cancelled)
                self._emit_audit(
                    event_type="action_cancelled_after_task_failure",
                    task=task,
                    action_id=current.action_id,
                    payload={"blocking_action_id": reason_action_id},
                )

    def _record_uncertain_outcome(
        self,
        *,
        task: TaskRecord,
        action: ActionRecord,
        attempt: AttemptRecord,
        code: str,
        message: str,
        cancellation_requested_at_utc: Optional[str] = None,
        details: Optional[Dict[str, object]] = None,
        audit_payload: Optional[Dict[str, object]] = None,
    ) -> Tuple[ActionRecord, AttemptRecord]:
        validate_attempt_transition(attempt.state, AttemptState.OUTCOME_UNKNOWN)
        unknown_fail = FailureRecord(
            category=FailureCategory.OUTCOME_UNKNOWN,
            code=code,
            message=message,
            retryable=False,
            requires_reconciliation=True,
            details=details or {},
        )
        attempt_unknown = replace(
            attempt,
            state=AttemptState.OUTCOME_UNKNOWN,
            ended_at_utc=utc_now_iso(),
            cancellation_requested_at_utc=(
                cancellation_requested_at_utc or attempt.cancellation_requested_at_utc
            ),
            failure=unknown_fail,
        )
        validate_attempt_transition(
            attempt_unknown.state, AttemptState.RECONCILIATION_REQUIRED
        )
        attempt = replace(attempt_unknown, state=AttemptState.RECONCILIATION_REQUIRED)
        validate_action_transition(action.state, ActionState.RECONCILIATION_REQUIRED)
        action = replace(action, state=ActionState.RECONCILIATION_REQUIRED)
        with self._state_store.transaction():
            self._state_store.save_attempt(attempt)
            self._state_store.save_action(action)
            task = self._transition_task(task, TaskState.RECONCILIATION_REQUIRED)
            self._emit_audit(
                event_type="attempt_reconciliation_required",
                task=task,
                action_id=action.action_id,
                attempt_id=attempt.attempt_id,
                payload=audit_payload or {},
            )
        return action, attempt

    def reconcile_attempt(
        self, *, task: TaskRecord, action: ActionRecord, attempt: AttemptRecord
    ) -> Tuple[ActionRecord, AttemptRecord]:
        latest_task = self._latest_task(task)

        def _on_commit(
            updated_action: ActionRecord,
            updated_attempt: AttemptRecord,
            verification,
        ) -> None:
            self._emit_audit(
                event_type=f"attempt_reconciled_{updated_action.state.value}",
                task=latest_task,
                action_id=updated_action.action_id,
                attempt_id=updated_attempt.attempt_id,
                payload={"verification_id": verification.verification_id},
            )

        action, attempt, _ = self._recovery.reconcile_attempt(
            action=action,
            attempt=attempt,
            on_commit=_on_commit,
        )
        return action, attempt

    def cancel_task(self, task: TaskRecord) -> TaskRecord:
        """Request task cancellation; running actions enter RECONCILIATION_REQUIRED if not cleanly stopped."""
        task = self._latest_task(task)
        task = replace(task, cancellation_requested=True, updated_at_utc=utc_now_iso())
        actions = list(self._state_store.list_actions(task.task_id))
        needs_reconciliation = False

        # Invoke external executor.cancel() outside the SQLite write lock
        cancel_results: Dict[str, bool] = {}
        for action in actions:
            if action.state == ActionState.EXECUTING and action.attempt_ids:
                last_att = self._state_store.get_attempt(action.attempt_ids[-1])
                if last_att and last_att.state == AttemptState.RUNNING:
                    cancel_results[last_att.attempt_id] = self._executor.cancel(
                        last_att.attempt_id
                    )

        with self._state_store.transaction():
            for action in actions:
                if action.state in {ActionState.PROPOSED, ActionState.AUTHORIZED}:
                    if action.active_permission_decision_id:
                        self._revoke_if_supported(
                            action.active_permission_decision_id,
                            reason="task_cancelled",
                        )
                    validate_action_transition(action.state, ActionState.CANCELLED)
                    self._state_store.save_action(
                        replace(
                            action,
                            state=ActionState.CANCELLED,
                            active_permission_decision_id=None,
                        )
                    )
                elif action.state == ActionState.EXECUTING and action.attempt_ids:
                    last_att = self._state_store.get_attempt(action.attempt_ids[-1])
                    if last_att and last_att.state == AttemptState.RUNNING:
                        cancelled = cancel_results.get(last_att.attempt_id, False)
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
                elif action.state == ActionState.RECONCILIATION_REQUIRED:
                    needs_reconciliation = True

            target_state = (
                TaskState.RECONCILIATION_REQUIRED if needs_reconciliation else TaskState.CANCELLED
            )
            task = self._transition_task(task, target_state)
            self._emit_audit(event_type=f"task_{task.state.value}", task=task)
        return task

    def deny_task(
        self,
        *,
        task: TaskRecord,
        principal_id: str,
        proposal_id: str,
        plan_digest: str,
        challenge_id: str,
    ) -> TaskRecord:
        """Persist an explicit human denial as a distinct terminal outcome."""
        task = self._latest_task(task)
        if task.state != TaskState.PROPOSED:
            raise ValueError("Only a proposed task can be denied")
        if task.initiated_by != principal_id:
            raise PermissionError("Only the proposing principal can deny this task")
        if task.plan_digest != plan_digest:
            raise ValueError("Denial does not match the immutable task plan")
        self._validate_task_plan(task, self._state_store.list_actions(task.task_id))
        with self._state_store.transaction():
            denied = self._transition_task(task, TaskState.DENIED)
            self._emit_audit(
                event_type="task_denied",
                task=denied,
                payload={
                    "principal_id": principal_id,
                    "proposal_id": proposal_id,
                    "plan_digest": plan_digest,
                    "challenge_id": challenge_id,
                },
            )
        return denied

    def aggregate_task_state(self, task: TaskRecord) -> TaskRecord:
        """Aggregate action outcomes into TaskRecord, strictly enforcing TASK_TRANSITIONS."""
        task = self._latest_task(task)
        actions = list(self._state_store.list_actions(task.task_id))
        if not actions:
            failure = FailureRecord(
                category=FailureCategory.INVALID_TASK,
                code="empty_task",
                message="Task has zero actions.",
                retryable=False,
                requires_reconciliation=False,
            )
            return self._transition_task(task, TaskState.FAILED, failure=failure)

        if any(a.state == ActionState.RECONCILIATION_REQUIRED for a in actions):
            return self._transition_task(task, TaskState.RECONCILIATION_REQUIRED)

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

        if not required_actions:
            if has_unverified_side_effects:
                new_state = TaskState.UNVERIFIED
            elif len(opt_failures) == len(optional_actions):
                new_state = TaskState.FAILED
            elif any(
                a.state
                in {
                    ActionState.PROPOSED,
                    ActionState.AUTHORIZED,
                    ActionState.EXECUTING,
                    ActionState.OBSERVED,
                }
                for a in optional_actions
            ):
                new_state = task.state
            else:
                new_state = TaskState.VERIFIED
        else:
            if any(a.state == ActionState.FAILED for a in required_actions):
                new_state = TaskState.FAILED
            elif (
                any(a.state == ActionState.UNVERIFIED for a in required_actions)
                or has_unverified_side_effects
            ):
                new_state = TaskState.UNVERIFIED
            elif any(a.state == ActionState.CANCELLED for a in required_actions):
                new_state = TaskState.CANCELLED
            elif all(a.state == ActionState.VERIFIED for a in required_actions):
                new_state = TaskState.VERIFIED
            else:
                new_state = task.state

        with self._state_store.transaction():
            updated = self._transition_task(
                task,
                new_state,
                has_unverified_side_effects=has_unverified_side_effects,
                optional_failures=opt_failures,
                optional_unverified=opt_unverified,
            )
            self._emit_audit(event_type=f"task_aggregated_{new_state.value}", task=updated)
        return updated

    def _check_dependencies(self, action: ActionRecord) -> Optional[FailureRecord]:
        for dep_id in action.depends_on:
            dep = self._state_store.get_action(dep_id)
            if dep is None or dep.state != ActionState.VERIFIED:
                state_str = dep.state.value if dep is not None else "missing"
                return FailureRecord(
                    category=FailureCategory.DEPENDENCY_FAILED,
                    code="dependency_not_verified",
                    message=f"Required dependency '{dep_id}' is '{state_str}', expected 'verified'.",
                    retryable=False,
                    requires_reconciliation=False,
                )
        return None
