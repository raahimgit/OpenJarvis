"""Explicit state transition tables for Task, Action, and Attempt lifecycles."""

from __future__ import annotations

from jarvis_core.contracts.action import ActionState
from jarvis_core.contracts.attempt import AttemptState
from jarvis_core.contracts.task import TaskState


class InvalidTransitionError(ValueError):
    """Raised when an illegal lifecycle state transition is attempted."""


TASK_TRANSITIONS: dict[TaskState, frozenset[TaskState]] = {
    TaskState.PROPOSED: frozenset({
        TaskState.AUTHORIZED,
        TaskState.FAILED,
        TaskState.DENIED,
        TaskState.CANCELLED,
    }),
    TaskState.AUTHORIZED: frozenset({
        TaskState.EXECUTING,
        TaskState.FAILED,
        TaskState.CANCELLED,
    }),
    TaskState.EXECUTING: frozenset({
        TaskState.OBSERVING,
        TaskState.RECONCILIATION_REQUIRED,
        TaskState.FAILED,
        TaskState.CANCELLED,
    }),
    TaskState.RECONCILIATION_REQUIRED: frozenset({
        TaskState.EXECUTING,
        TaskState.OBSERVING,
        TaskState.VERIFIED,
        TaskState.UNVERIFIED,
        TaskState.FAILED,
        TaskState.CANCELLED,
    }),
    TaskState.OBSERVING: frozenset({
        TaskState.EXECUTING,
        TaskState.VERIFIED,
        TaskState.UNVERIFIED,
        TaskState.FAILED,
        TaskState.RECONCILIATION_REQUIRED,
        TaskState.CANCELLED,
    }),
    TaskState.VERIFIED: frozenset(),
    TaskState.UNVERIFIED: frozenset(),
    TaskState.FAILED: frozenset(),
    TaskState.DENIED: frozenset(),
    TaskState.CANCELLED: frozenset(),
}

ACTION_TRANSITIONS: dict[ActionState, frozenset[ActionState]] = {
    ActionState.PROPOSED: frozenset({
        ActionState.AUTHORIZED,
        ActionState.FAILED,
        ActionState.CANCELLED,
    }),
    ActionState.AUTHORIZED: frozenset({
        ActionState.PROPOSED,
        ActionState.EXECUTING,
        ActionState.FAILED,
        ActionState.CANCELLED,
    }),
    ActionState.EXECUTING: frozenset({
        ActionState.OBSERVED,
        ActionState.RECONCILIATION_REQUIRED,
        ActionState.CANCELLED,
        ActionState.FAILED,
    }),
    ActionState.RECONCILIATION_REQUIRED: frozenset({
        ActionState.OBSERVED,
        ActionState.VERIFIED,
        ActionState.UNVERIFIED,
        ActionState.FAILED,
        ActionState.CANCELLED,
    }),
    ActionState.OBSERVED: frozenset({
        ActionState.VERIFIED,
        ActionState.UNVERIFIED,
        ActionState.FAILED,
        ActionState.RECONCILIATION_REQUIRED,
    }),
    ActionState.VERIFIED: frozenset(),
    ActionState.UNVERIFIED: frozenset(),
    ActionState.FAILED: frozenset(),
    ActionState.CANCELLED: frozenset(),
}

ATTEMPT_TRANSITIONS: dict[AttemptState, frozenset[AttemptState]] = {
    AttemptState.PENDING: frozenset({
        AttemptState.RUNNING,
        AttemptState.REJECTED,
        AttemptState.CANCELLED,
    }),
    AttemptState.RUNNING: frozenset({
        AttemptState.REPORTED_SUCCESS,
        AttemptState.REPORTED_FAILURE,
        AttemptState.OUTCOME_UNKNOWN,
        AttemptState.CANCELLED,
    }),
    AttemptState.OUTCOME_UNKNOWN: frozenset({
        AttemptState.RECONCILIATION_REQUIRED,
    }),
    AttemptState.RECONCILIATION_REQUIRED: frozenset({
        AttemptState.REPORTED_SUCCESS,
        AttemptState.REPORTED_FAILURE,
        AttemptState.CANCELLED,
    }),
    AttemptState.REPORTED_SUCCESS: frozenset(),
    AttemptState.REPORTED_FAILURE: frozenset(),
    AttemptState.REJECTED: frozenset(),
    AttemptState.CANCELLED: frozenset(),
}


def validate_task_transition(current: TaskState, target: TaskState) -> TaskState:
    if target not in TASK_TRANSITIONS[current]:
        raise InvalidTransitionError(
            f"Illegal TaskState transition: {current.value} -> {target.value}"
        )
    return target


def validate_action_transition(current: ActionState, target: ActionState) -> ActionState:
    if target not in ACTION_TRANSITIONS[current]:
        raise InvalidTransitionError(
            f"Illegal ActionState transition: {current.value} -> {target.value}"
        )
    return target


def validate_attempt_transition(current: AttemptState, target: AttemptState) -> AttemptState:
    if target not in ATTEMPT_TRANSITIONS[current]:
        raise InvalidTransitionError(
            f"Illegal AttemptState transition: {current.value} -> {target.value}"
        )
    return target
