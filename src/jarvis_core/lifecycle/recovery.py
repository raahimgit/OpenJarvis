"""Recovery coordinator — reconciles OUTCOME_UNKNOWN attempts outside DB write locks."""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Callable, Optional, Tuple

from jarvis_core.contracts.action import ActionRecord, ActionState
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import FailureCategory, FailureRecord, utc_now_iso
from jarvis_core.contracts.verification import VerificationOutcome, VerificationRecord
from jarvis_core.lifecycle.predicates import TrustedPredicateRegistry
from jarvis_core.lifecycle.state_machine import (
    validate_action_transition,
    validate_attempt_transition,
)
from jarvis_core.ports.executor import (
    DesktopObserverPort,
    EvidenceStorePort,
    TaskStateStorePort,
)


class StaleReconciliationError(RuntimeError):
    """Raised when action/attempt state changed while external observation was running."""


class RecoveryCoordinator:
    """Reconciles uncertain execution outcomes via independent observation.

    External ``observer.observe()`` is always executed outside any SQLite write
    transaction; state + audit persistence re-enters a transaction and validates
    that the target state has not changed before committing.
    """

    def __init__(
        self,
        *,
        observer: DesktopObserverPort,
        predicates: TrustedPredicateRegistry,
        evidence_store: EvidenceStorePort,
        state_store: TaskStateStorePort,
        adapter_id: str,
    ) -> None:
        self._observer = observer
        self._predicates = predicates
        self._evidence_store = evidence_store
        self._state_store = state_store
        self._adapter_id = adapter_id

    def reconcile_attempt(
        self,
        *,
        action: ActionRecord,
        attempt: AttemptRecord,
        on_commit: Optional[
            Callable[[ActionRecord, AttemptRecord, VerificationRecord], None]
        ] = None,
    ) -> Tuple[ActionRecord, AttemptRecord, VerificationRecord]:
        """Move OUTCOME_UNKNOWN -> RECONCILIATION_REQUIRED -> VERIFIED | FAILED | UNVERIFIED."""
        # 1. Read & ensure RECONCILIATION_REQUIRED inside a short transaction, then release lock
        with self._state_store.transaction():
            curr_attempt = self._state_store.get_attempt(attempt.attempt_id) or attempt
            curr_action = self._state_store.get_action(action.action_id) or action

            if curr_attempt.state == AttemptState.OUTCOME_UNKNOWN:
                validate_attempt_transition(
                    curr_attempt.state, AttemptState.RECONCILIATION_REQUIRED
                )
                curr_attempt = replace(
                    curr_attempt, state=AttemptState.RECONCILIATION_REQUIRED
                )
                self._state_store.save_attempt(curr_attempt)

            if curr_attempt.state != AttemptState.RECONCILIATION_REQUIRED:
                raise ValueError(
                    f"Attempt {curr_attempt.attempt_id} is in state "
                    f"{curr_attempt.state.value}, not reconcilable"
                )

            if curr_action.state != ActionState.RECONCILIATION_REQUIRED:
                validate_action_transition(
                    curr_action.state, ActionState.RECONCILIATION_REQUIRED
                )
                curr_action = replace(
                    curr_action, state=ActionState.RECONCILIATION_REQUIRED
                )
                self._state_store.save_action(curr_action)

            expected_attempt_ids = curr_action.attempt_ids

        # 2. Perform external observation OUTSIDE any SQLite write lock
        obs = self._observer.observe(
            task_id=curr_action.task_id,
            action=curr_action,
            attempt_id=curr_attempt.attempt_id,
            trace_id=curr_action.trace_id,
        )
        verification = self._predicates.evaluate_effects(
            verification_id=f"ver-{uuid.uuid4().hex[:12]}",
            attempt_id=curr_attempt.attempt_id,
            action_id=curr_action.action_id,
            task_id=curr_action.task_id,
            adapter_id=self._adapter_id,
            expected_effects=curr_action.expected_effects,
            observations=(obs,),
            evidence_store=self._evidence_store,
            trace_id=curr_action.trace_id,
        )

        # 3. Re-enter transaction, verify state has not changed, and commit atomically
        now = utc_now_iso()
        with self._state_store.transaction():
            latest_attempt = self._state_store.get_attempt(curr_attempt.attempt_id)
            latest_action = self._state_store.get_action(curr_action.action_id)
            if (
                latest_attempt is None
                or latest_action is None
                or latest_attempt.state != AttemptState.RECONCILIATION_REQUIRED
                or latest_action.state != ActionState.RECONCILIATION_REQUIRED
                or latest_action.attempt_ids != expected_attempt_ids
            ):
                raise StaleReconciliationError(
                    f"State for action {curr_action.action_id} / attempt "
                    f"{curr_attempt.attempt_id} changed during external observation."
                )

            if verification.outcome == VerificationOutcome.VERIFIED:
                new_attempt_state = AttemptState.REPORTED_SUCCESS
                new_action_state = ActionState.VERIFIED
                failure = None
            elif verification.outcome == VerificationOutcome.FAILED:
                new_attempt_state = AttemptState.REPORTED_FAILURE
                new_action_state = ActionState.FAILED
                failure = verification.failure
            else:
                new_attempt_state = AttemptState.REPORTED_FAILURE
                new_action_state = ActionState.UNVERIFIED
                failure = verification.failure or FailureRecord(
                    category=FailureCategory.VERIFICATION_INCONCLUSIVE,
                    code="reconciliation_inconclusive",
                    message="Reconciliation could not establish whether the action succeeded.",
                    retryable=False,
                    requires_reconciliation=True,
                )

            validate_attempt_transition(latest_attempt.state, new_attempt_state)
            updated_attempt = replace(
                latest_attempt,
                state=new_attempt_state,
                ended_at_utc=latest_attempt.ended_at_utc or now,
                observation_ids=latest_attempt.observation_ids + (obs.observation_id,),
                verification_id=verification.verification_id,
                failure=failure,
            )
            validate_action_transition(latest_action.state, new_action_state)
            updated_action = replace(latest_action, state=new_action_state)

            self._state_store.save_observation(obs)
            self._state_store.save_verification(verification)
            self._state_store.save_attempt(updated_attempt)
            self._state_store.save_action(updated_action)
            if on_commit is not None:
                on_commit(updated_action, updated_attempt, verification)

        return updated_action, updated_attempt, verification
