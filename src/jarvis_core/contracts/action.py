"""Action contract — logical operations, preconditions, and expected effects."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping, Optional, Tuple

from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    JsonValue,
    RiskClass,
    freeze_json_mapping,
    sha256_canonical,
)
from jarvis_core.contracts.target import TargetIdentity


class ActionState(str, Enum):
    PROPOSED = "proposed"
    AUTHORIZED = "authorized"
    EXECUTING = "executing"
    RECONCILIATION_REQUIRED = "reconciliation_required"
    OBSERVED = "observed"
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FAILED = "failed"
    CANCELLED = "cancelled"


class IdempotencyClass(str, Enum):
    IDEMPOTENT = "idempotent"
    NON_IDEMPOTENT = "non_idempotent"
    COMPENSATABLE = "compensatable"


@dataclass(frozen=True, slots=True)
class Precondition:
    predicate_id: str
    predicate_version: str
    target_id: str
    parameters: Mapping[str, JsonValue] = field(
        default_factory=lambda: MappingProxyType({})
    )
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "parameters",
            freeze_json_mapping(self.parameters, path="$.parameters"),
        )


@dataclass(frozen=True, slots=True)
class ExpectedEffect:
    effect_id: str
    predicate_id: str
    predicate_version: str
    target_id: str
    parameters: Mapping[str, JsonValue] = field(
        default_factory=lambda: MappingProxyType({})
    )
    required: bool = True
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "parameters",
            freeze_json_mapping(self.parameters, path="$.parameters"),
        )


@dataclass(frozen=True, slots=True)
class ActionRecord:
    action_id: str
    task_id: str
    sequence_index: int
    operation: str
    target: TargetIdentity
    arguments: Mapping[str, JsonValue] = field(
        default_factory=lambda: MappingProxyType({})
    )
    arguments_digest: str = ""
    depends_on: Tuple[str, ...] = ()
    risk_class: RiskClass = RiskClass.UNKNOWN
    idempotency: IdempotencyClass = IdempotencyClass.NON_IDEMPOTENT
    required: bool = True
    externally_consequential: bool = True
    preconditions: Tuple[Precondition, ...] = ()
    expected_effects: Tuple[ExpectedEffect, ...] = ()
    timeout_ms: int = 10000
    max_attempts: int = 1
    state: ActionState = ActionState.PROPOSED
    active_permission_decision_id: Optional[str] = None
    attempt_ids: Tuple[str, ...] = ()
    rejected_attempt_ids: Tuple[str, ...] = ()
    trace_id: str = ""
    version: str = SCHEMA_VERSION
    task_plan_digest: str = ""

    @property
    def all_attempt_ids(self) -> Tuple[str, ...]:
        """Return all persisted attempt IDs (execution + pre-execution rejected/cancelled)."""
        return self.attempt_ids + self.rejected_attempt_ids

    def __post_init__(self) -> None:
        if not self.action_id or not self.task_id:
            raise ValueError("action_id and task_id must be non-empty")
        if self.operation.strip().lower() in {"shell", "shell.exec", "bash", "powershell", "cmd"}:
            raise ValueError(
                f"Unrestricted shell operation '{self.operation}' is forbidden in Jarvis Core"
            )
        if self.timeout_ms <= 0 or self.max_attempts <= 0:
            raise ValueError("timeout_ms and max_attempts must be positive")
        frozen_args = freeze_json_mapping(self.arguments, path="$.arguments")
        object.__setattr__(self, "arguments", frozen_args)
        computed_digest = sha256_canonical(frozen_args)
        if self.arguments_digest and self.arguments_digest != computed_digest:
            raise ValueError("arguments_digest does not match canonical arguments")
        if not self.arguments_digest:
            object.__setattr__(self, "arguments_digest", computed_digest)

    def expected_effects_digest(self) -> str:
        """Compute canonical digest of expected effects for approval binding."""
        return sha256_canonical(
            [
                {
                    "effect_id": e.effect_id,
                    "predicate_id": e.predicate_id,
                    "predicate_version": e.predicate_version,
                    "target_id": e.target_id,
                    "parameters": e.parameters,
                    "required": e.required,
                    "version": e.version,
                }
                for e in self.expected_effects
            ]
        )

    def compute_plan_digest(self) -> str:
        """Bind approval to this action and, when present, its complete ordered task plan."""
        action_digest = self.compute_action_plan_digest()
        if self.task_plan_digest:
            return sha256_canonical(
                {
                    "action_plan_digest": action_digest,
                    "task_plan_digest": self.task_plan_digest,
                }
            )
        return sha256_canonical(
            {
                "task_id": self.task_id,
                "action_id": self.action_id,
                "operation": self.operation,
                "target_digest": self.target.canonical_digest(),
                "arguments_digest": self.arguments_digest,
                "risk_class": self.risk_class.value,
                "idempotency": self.idempotency.value,
                "required": self.required,
                "externally_consequential": self.externally_consequential,
                "preconditions": [
                    {
                        "predicate_id": item.predicate_id,
                        "predicate_version": item.predicate_version,
                        "target_id": item.target_id,
                        "parameters": item.parameters,
                        "version": item.version,
                    }
                    for item in self.preconditions
                ],
                "expected_effects_digest": self.expected_effects_digest(),
                "timeout_ms": self.timeout_ms,
                "max_attempts": self.max_attempts,
                "version": self.version,
            }
        )

    def compute_action_plan_digest(self) -> str:
        """Digest one action including its explicit order and prerequisite links."""
        return sha256_canonical(
            {
                "task_id": self.task_id,
                "action_id": self.action_id,
                "sequence_index": self.sequence_index,
                "depends_on": list(self.depends_on),
                "operation": self.operation,
                "target_digest": self.target.canonical_digest(),
                "arguments_digest": self.arguments_digest,
                "risk_class": self.risk_class.value,
                "idempotency": self.idempotency.value,
                "required": self.required,
                "externally_consequential": self.externally_consequential,
                "preconditions": [
                    {
                        "predicate_id": item.predicate_id,
                        "predicate_version": item.predicate_version,
                        "target_id": item.target_id,
                        "parameters": item.parameters,
                        "version": item.version,
                    }
                    for item in self.preconditions
                ],
                "expected_effects_digest": self.expected_effects_digest(),
                "timeout_ms": self.timeout_ms,
                "max_attempts": self.max_attempts,
                "version": self.version,
            }
        )
