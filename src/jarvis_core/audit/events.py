"""Immutable lifecycle audit event contract with correlation IDs."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping, Optional

from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    JsonValue,
    freeze_json_mapping,
)


@dataclass(frozen=True, slots=True)
class JarvisLifecycleEvent:
    event_id: str
    event_type: str
    task_id: str
    trace_id: str
    correlation_id: str
    timestamp_utc: str
    action_id: Optional[str] = None
    attempt_id: Optional[str] = None
    payload: Mapping[str, JsonValue] = field(
        default_factory=lambda: MappingProxyType({})
    )
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.event_id or not self.task_id or not self.trace_id:
            raise ValueError("event_id, task_id, and trace_id must be non-empty")
        object.__setattr__(
            self, "payload", freeze_json_mapping(self.payload, path="$.payload")
        )
