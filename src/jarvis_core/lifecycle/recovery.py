"""Recovery coordinator — reconciles OUTCOME_UNKNOWN attempts before retries."""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Tuple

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


class RecoveryCoordinator:
    """Reconciles uncertain execution outcomes via independent observation."""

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
    ) -> Tuple[ActionRecord, AttemptRecord, VerificationRecord]:
        """Move OUTCOME_UNKNOWN -> RECONCILIATION_REQUIRED -> VERIFIED | FAILED | UNVERIFIED."""
        if attempt.state == AttemptState.OUTCOME_UNKNOWN:
            validate_attempt_transition(attempt.state, AttemptState.RECONCILIATION_REQUIRED)
            attempt = replace(attempt, state=AttemptState.RECONCILIATION_REQUIRED)
            self._state_store.save_attempt(attempt)

        if attempt.state != AttemptState.RECONCILIATION_REQUIRED:
            raise ValueError(
                f"Attempt {attempt.attempt_id} is in state {attempt.state.value}, not reconcilable"
            )

        if action.state != ActionState.RECONCILIATION_REQUIRED:
            validate_action_transition(action.state, ActionState.RECONCILIATION_REQUIRED)
            action = replace(action, state=ActionState.RECONCILIATION_REQUIRED)
            self._state_store.save_action(action)

        obs = self._observer.observe(
            task_id=action.task_id,
            action=action,
            attempt_id=attempt.attempt_id,
            trace_id=action.trace_id,
        )
        self._state_store.save_observation(obs)

        verification = self._predicates.evaluate_effects(
            verification_id=f"ver-{uuid.uuid4().hex[:12]}",
            attempt_id=attempt.attempt_id,
            action_id=action.action_id,
            task_id=action.task_id,
            adapter_id=self._adapter_id,
            expected_effects=action.expected_effects,
            observations=(obs,),
            evidence_store=self._evidence_store,
            trace_id=action.trace_id,
        )
        self._state_store.save_verification(verification)

        now = utc_now_iso()
        if verification.outcome == VerificationOutcome.VERIFIED:
            new_attempt_state = AttemptState.REPORTED_SUCCESS
            new_action_state = ActionState.VERIFIED
            failure = None
        elif verification.outcome == VerificationOutcome.FAILED:
            new_attempt_state = AttemptState.REPORTED_FAILURE
            new_action_state = ActionState.FAILED
            failure = verification.failure
        else:
            # Only classify as UNVERIFIED after reconciliation cannot establish the result
            new_attempt_state = AttemptState.REPORTED_FAILURE
            new_action_state = ActionState.UNVERIFIED
            failure = verification.failure or FailureRecord(
                category=FailureCategory.VERIFICATION_INCONCLUSIVE,
                code="reconciliation_inconclusive",
                message="Reconciliation could not establish whether the action succeeded.",
                retryable=False,
                requires_reconciliation=True,
            )

        validate_attempt_transition(attempt.state, new_attempt_state)
        attempt = replace(
            attempt,
            state=new_attempt_state,
            ended_at_utc=attempt.ended_at_utc or now,
            observation_ids=attempt.observation_ids + (obs.observation_id,),
            verification_id=verification.verification_id,
            failure=failure,
        )
        self._state_store.save_attempt(attempt)

        validate_action_transition(action.state, new_action_state)
        action = replace(action, state=new_action_state)
        self._state_store.save_action(action)

        return action, attempt, verification
