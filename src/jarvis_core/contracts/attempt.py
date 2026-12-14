"""Attempt contract — durable per-execution-attempt identity and state."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

from jarvis_core.contracts.common import SCHEMA_VERSION, FailureRecord


class AttemptState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    REPORTED_SUCCESS = "reported_success"
    REPORTED_FAILURE = "reported_failure"
    OUTCOME_UNKNOWN = "outcome_unknown"
    RECONCILIATION_REQUIRED = "reconciliation_required"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


class AttemptLifecycleStage(str, Enum):
    """Normative V2 three-state durable attempt lifecycle (JARVIS_JCS_V2.md §9)."""

    AUTHORIZED_ATTEMPT_COMMITTED = "AUTHORIZED_ATTEMPT_COMMITTED"
    WORKER_DISPATCHED = "WORKER_DISPATCHED"
    ATTEMPT_TERMINAL = "ATTEMPT_TERMINAL"


@dataclass(frozen=True, slots=True)
class AttemptRecord:
    attempt_id: str
    action_id: str
    task_id: str
    attempt_number: int
    permission_decision_id: str
    state: AttemptState = AttemptState.PENDING
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    timeout_ms: int = 10000
    cancellation_requested_at_utc: Optional[str] = None
    execution_result_id: Optional[str] = None
    observation_ids: Tuple[str, ...] = ()
    verification_id: Optional[str] = None
    failure: Optional[FailureRecord] = None
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.attempt_id or not self.action_id or not self.task_id:
            raise ValueError("attempt_id, action_id, and task_id must be non-empty")
        if self.attempt_number < 1:
            raise ValueError("attempt_number must be >= 1")
