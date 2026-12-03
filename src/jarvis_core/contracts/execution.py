"""Execution result contract — adapter-reported outcome (never verification proof)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    EvidenceRef,
    EvidenceSourceTrust,
    FailureRecord,
)


@dataclass(frozen=True, slots=True)
class ReportedEffect:
    description: str
    claimed_success: bool
    raw_adapter_code: Optional[str] = None
    version: str = SCHEMA_VERSION


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    execution_result_id: str
    attempt_id: str
    action_id: str
    task_id: str
    adapter_id: str
    adapter_reported_success: bool
    reported_effects: Tuple[ReportedEffect, ...] = ()
    evidence_refs: Tuple[EvidenceRef, ...] = ()
    started_at_utc: str = ""
    ended_at_utc: str = ""
    duration_ms: int = 0
    failure: Optional[FailureRecord] = None
    trace_id: str = ""
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for ref in self.evidence_refs:
            if ref.source_trust == EvidenceSourceTrust.INDEPENDENT_TRUSTED:
                raise ValueError(
                    "ExecutionResult cannot carry INDEPENDENT_TRUSTED evidence; "
                    "only DesktopObserverPort may produce independent evidence"
                )
