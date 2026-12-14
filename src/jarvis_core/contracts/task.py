"""Task contract — top-level task record and aggregation policy."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

from jarvis_core.contracts.common import SCHEMA_VERSION, FailureRecord
from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME, V2DigestEnvelope


class TaskState(str, Enum):
    PROPOSED = "proposed"
    AUTHORIZED = "authorized"
    EXECUTING = "executing"
    RECONCILIATION_REQUIRED = "reconciliation_required"
    OBSERVING = "observing"
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FAILED = "failed"
    DENIED = "denied"
    CANCELLED = "cancelled"


class TaskAggregationPolicy(str, Enum):
    ALL_REQUIRED_VERIFIED = "all_required_verified"


@dataclass(frozen=True, slots=True)
class TaskRecord:
    task_id: str
    correlation_id: str
    trace_id: str
    goal_summary: str
    initiated_by: str
    state: TaskState = TaskState.PROPOSED
    aggregation_policy: TaskAggregationPolicy = TaskAggregationPolicy.ALL_REQUIRED_VERIFIED
    action_ids: Tuple[str, ...] = ()
    created_at_utc: str = ""
    updated_at_utc: str = ""
    expires_at_utc: Optional[str] = None
    cancellation_requested: bool = False
    has_unverified_side_effects: bool = False
    optional_failures: Tuple[str, ...] = ()
    optional_unverified: Tuple[str, ...] = ()
    failure: Optional[FailureRecord] = None
    version: str = SCHEMA_VERSION
    plan_digest: str = ""
    digest_scheme: Optional[str] = None
    v2_task_digest: Optional[V2DigestEnvelope] = None

    def __post_init__(self) -> None:
        if not self.task_id or not self.trace_id or not self.correlation_id:
            raise ValueError("task_id, trace_id, and correlation_id must be non-empty")
        if self.digest_scheme is None:
            if self.v2_task_digest is not None:
                raise ValueError("v2_task_digest requires digest_scheme='jarvis-jcs-sha256-v2'")
        else:
            if self.digest_scheme != JCS_V2_SCHEME:
                raise ValueError(f"Unsupported TaskRecord digest_scheme: {self.digest_scheme!r}")
            if self.v2_task_digest is not None and self.v2_task_digest.digest_domain != "task":
                raise ValueError("v2_task_digest must have digest_domain='task'")
