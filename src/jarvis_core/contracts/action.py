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
    unfreeze_json_value,
)
from jarvis_core.contracts.jcs_v2 import (
    JCS_V2_SCHEME,
    V2DigestEnvelope,
    compute_v2_digest,
    validate_v2_action_payload,
    validate_v2_arguments_payload,
    validate_v2_expected_effects_payload,
    validate_v2_target_payload,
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
    digest_scheme: Optional[str] = None
    operation_version: str = "1.0"
    target_freshness_ttl_ms: Optional[int] = None
    v2_target_digest: Optional[V2DigestEnvelope] = None
    v2_arguments_digest: Optional[V2DigestEnvelope] = None
    v2_expected_effects_digest: Optional[V2DigestEnvelope] = None
    v2_action_digest: Optional[V2DigestEnvelope] = None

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

        has_any_v2_env = any(
            x is not None
            for x in (
                self.v2_target_digest,
                self.v2_arguments_digest,
                self.v2_expected_effects_digest,
                self.v2_action_digest,
                self.target_freshness_ttl_ms,
            )
        )
        if self.digest_scheme is None:
            if has_any_v2_env:
                raise ValueError("V2 envelope/TTL fields require digest_scheme='jarvis-jcs-sha256-v2'")
        else:
            if self.digest_scheme != JCS_V2_SCHEME:
                raise ValueError(f"Unsupported ActionRecord digest_scheme: {self.digest_scheme!r}")
            self._validate_and_bind_v2()

    def _validate_and_bind_v2(self) -> None:
        if self.target_freshness_ttl_ms is None:
            raise ValueError("V2 ActionRecord requires target_freshness_ttl_ms")
        if self.target.freshness_ttl_ms != self.target_freshness_ttl_ms:
            raise ValueError("Persisted target freshness_ttl_ms must equal the immutable action-bound TTL")
        target_payload = validate_v2_target_payload(
            {
                "target_id": self.target.target_id,
                "adapter_namespace": self.target.adapter_namespace,
                "strategy": self.target.strategy.value,
                "semantic_locator": unfreeze_json_value(self.target.semantic_locator),
                "version": self.target.version,
            }
        )
        t_env = V2DigestEnvelope(JCS_V2_SCHEME, "target", compute_v2_digest("target", target_payload))
        if self.v2_target_digest is not None and self.v2_target_digest != t_env:
            raise ValueError("v2_target_digest mismatch")
        object.__setattr__(self, "v2_target_digest", t_env)

        args_payload = validate_v2_arguments_payload(unfreeze_json_value(self.arguments))
        if self.operation == "notepad.create_and_save":
            if self.operation_version != "1.0":
                raise ValueError("Unregistered Notepad operation version")
            loc = unfreeze_json_value(self.target.semantic_locator)
            payload = args_payload["payload"]
            if self.target.adapter_namespace != "windows.filesystem" or self.target.strategy.value != "filesystem_path":
                raise ValueError("Notepad V2 action requires a windows.filesystem target")
            if loc != {"path": payload["output_path"], "allowed_root": payload["allowed_root"]}:
                raise ValueError("Notepad target locator must match the bound output_path and allowed_root")
            expected_hash = payload["content_sha256"]
            if len(self.expected_effects) != 1 or self.expected_effects[0].predicate_id != "fs.content_sha256_equals" or self.expected_effects[0].predicate_version != "1.0" or unfreeze_json_value(self.expected_effects[0].parameters) != {"sha256": expected_hash}:
                raise ValueError("Notepad V2 action requires an expected content hash matching its arguments")
            if self.max_attempts != 1 or self.target_freshness_ttl_ms > 60000:
                raise ValueError("Notepad V2 create/save must be one-time and use a freshness TTL at most 60000ms")
        elif self.operation == "ui.window_activate":
            if self.operation_version != "1.0" or self.target.adapter_namespace != "windows.ui" or self.target.strategy.value != "window_identity":
                raise ValueError("ui.window_activate@1.0 requires a windows.ui window_identity target")
            if len(self.expected_effects) != 1 or self.expected_effects[0].predicate_id != "ui.window_foreground" or self.expected_effects[0].predicate_version != "1.0" or unfreeze_json_value(self.expected_effects[0].parameters) != {"expected": True}:
                raise ValueError("ui.window_activate@1.0 requires its foreground verification predicate")
        a_env = V2DigestEnvelope(JCS_V2_SCHEME, "arguments", compute_v2_digest("arguments", args_payload))
        if self.v2_arguments_digest is not None and self.v2_arguments_digest != a_env:
            raise ValueError("v2_arguments_digest mismatch")
        object.__setattr__(self, "v2_arguments_digest", a_env)

        eff_payload = validate_v2_expected_effects_payload(
            [
                {
                    "effect_id": e.effect_id,
                    "predicate_id": e.predicate_id,
                    "predicate_version": e.predicate_version,
                    "target_id": e.target_id,
                    "parameters": unfreeze_json_value(e.parameters),
                    "required": e.required,
                    "version": e.version,
                }
                for e in self.expected_effects
            ]
        )
        e_env = V2DigestEnvelope(
            JCS_V2_SCHEME, "expected_effects", compute_v2_digest("expected_effects", eff_payload)
        )
        if self.v2_expected_effects_digest is not None and self.v2_expected_effects_digest != e_env:
            raise ValueError("v2_expected_effects_digest mismatch")
        object.__setattr__(self, "v2_expected_effects_digest", e_env)

        action_payload = validate_v2_action_payload(
            {
                "task_id": self.task_id,
                "action_id": self.action_id,
                "sequence_index": self.sequence_index,
                "depends_on": list(self.depends_on),
                "operation": self.operation,
                "operation_version": self.operation_version,
                "target_digest": t_env.to_dict(),
                "arguments_digest": a_env.to_dict(),
                "risk_class": self.risk_class.value,
                "idempotency": self.idempotency.value,
                "required": self.required,
                "externally_consequential": self.externally_consequential,
                "preconditions": list(self.preconditions),
                "expected_effects_digest": e_env.to_dict(),
                "timeout_ms": self.timeout_ms,
                "max_attempts": self.max_attempts,
                "target_freshness_ttl_ms": self.target_freshness_ttl_ms,
                "version": self.version,
            }
        )
        act_env = V2DigestEnvelope(JCS_V2_SCHEME, "action", compute_v2_digest("action", action_payload))
        if self.v2_action_digest is not None and self.v2_action_digest != act_env:
            raise ValueError("v2_action_digest mismatch")
        object.__setattr__(self, "v2_action_digest", act_env)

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
