"""Verification contract — trusted predicate evaluation against independent observations."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

from jarvis_core.contracts.common import SCHEMA_VERSION, FailureRecord


class VerificationOutcome(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class PredicateEvaluation:
    effect_id: str
    predicate_id: str
    predicate_version: str
    evaluator_id: str
    outcome: VerificationOutcome
    evidence_ids: Tuple[str, ...] = ()
    reason: str = ""
    version: str = SCHEMA_VERSION


@dataclass(frozen=True, slots=True)
class VerificationRecord:
    verification_id: str
    attempt_id: str
    action_id: str
    task_id: str
    outcome: VerificationOutcome
    independent_observer_verified: bool
    predicate_evaluations: Tuple[PredicateEvaluation, ...] = ()
    observation_ids: Tuple[str, ...] = ()
    verified_at_utc: str = ""
    failure: Optional[FailureRecord] = None
    trace_id: str = ""
    version: str = SCHEMA_VERSION
