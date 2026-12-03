"""Observation contract — independent post-execution state observation."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    EvidenceRef,
    EvidenceSourceTrust,
    FailureRecord,
    JsonValue,
    freeze_json_mapping,
)


class ObservationMethod(str, Enum):
    DIRECT_STATE_QUERY = "direct_state_query"
    SCREENSHOT_CAPTURE = "screenshot_capture"
    PROCESS_INSPECT = "process_inspect"
    DERIVED = "derived"


class ObservationCompleteness(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ObservationRecord:
    observation_id: str
    attempt_id: Optional[str]
    action_id: str
    task_id: str
    target_id: str
    observer_id: str
    observer_trust: EvidenceSourceTrust
    method: ObservationMethod
    is_direct: bool
    completeness: ObservationCompleteness
    observed_at_utc: str
    freshness_ms: int
    structured_state: Mapping[str, JsonValue] = field(
        default_factory=lambda: MappingProxyType({})
    )
    evidence_refs: Tuple[EvidenceRef, ...] = ()
    failure: Optional[FailureRecord] = None
    preflight_check_id: Optional[str] = None
    trace_id: str = ""
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.freshness_ms < 0:
            raise ValueError("freshness_ms must be non-negative")
        object.__setattr__(
            self,
            "structured_state",
            freeze_json_mapping(self.structured_state, path="$.structured_state"),
        )
