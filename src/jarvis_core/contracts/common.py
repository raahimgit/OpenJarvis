"""Common types, JSON validation/freezing, risk, failure, and evidence contracts."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping, Optional, Tuple, Union

SCHEMA_VERSION = "1.0"

JsonPrimitive = Union[str, int, float, bool, None]
JsonValue = Union[JsonPrimitive, Tuple["JsonValue", ...], Mapping[str, "JsonValue"]]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def validate_and_freeze_json(value: Any, *, path: str = "$") -> JsonValue:
    """Validate that *value* is strictly JSON-compatible and return a deeply immutable copy.

    Rejects non-JSON Python objects, non-string dict keys, and non-finite floats (NaN/Inf).
    """
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float at {path} is not valid JSON")
        return value
    if isinstance(value, (list, tuple)):
        return tuple(
            validate_and_freeze_json(item, path=f"{path}[{idx}]")
            for idx, item in enumerate(value)
        )
    if isinstance(value, (dict, Mapping)):
        frozen: dict[str, JsonValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(
                    f"JSON object key at {path} must be str, got {type(key).__name__}"
                )
            frozen[key] = validate_and_freeze_json(item, path=f"{path}.{key}")
        return MappingProxyType(frozen)
    raise TypeError(
        f"Unsupported non-JSON value at {path}: {type(value).__name__}"
    )


def freeze_json_mapping(
    mapping: Optional[Mapping[str, Any]], *, path: str = "$"
) -> Mapping[str, JsonValue]:
    """Validate and deeply freeze a JSON object mapping."""
    if mapping is None:
        return MappingProxyType({})
    if not isinstance(mapping, Mapping):
        raise TypeError(f"Expected mapping at {path}, got {type(mapping).__name__}")
    result = validate_and_freeze_json(mapping, path=path)
    assert isinstance(result, Mapping)
    return result


def unfreeze_json_value(value: Any) -> Any:
    """Convert frozen MappingProxyType/tuple structures back to plain JSON-serializable types."""
    if isinstance(value, Mapping):
        return {k: unfreeze_json_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [unfreeze_json_value(v) for v in value]
    return value


def canonical_json_dumps(value: Any) -> str:
    """Serialize a JSON-compatible structure deterministically for hashing/signing."""
    plain = unfreeze_json_value(validate_and_freeze_json(value))
    return json.dumps(plain, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_canonical(value: Any) -> str:
    """Return 'sha256:<hex>' digest over canonical JSON representation."""
    digest = hashlib.sha256(canonical_json_dumps(value).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


class RiskClass(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"  # Fail-closed


class SensitivityClass(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class EvidenceSourceTrust(str, Enum):
    INDEPENDENT_TRUSTED = "independent_trusted"
    ADAPTER_SELF_REPORTED = "adapter_self_reported"
    UNTRUSTED_UI = "untrusted_ui"


class FailureCategory(str, Enum):
    POLICY_DENIAL = "policy_denial"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_REVOKED = "approval_revoked"
    APPROVAL_INVALID_SIGNATURE = "approval_invalid_signature"
    APPROVAL_ALREADY_CONSUMED = "approval_already_consumed"
    SCOPE_MISMATCH = "scope_mismatch"
    DEPENDENCY_FAILED = "dependency_failed"
    TARGET_NOT_FOUND = "target_not_found"
    TARGET_STALE = "target_stale"
    TARGET_AMBIGUOUS = "target_ambiguous"
    PRECONDITION_FAILED = "precondition_failed"
    EXECUTION_FAILURE = "execution_failure"
    EXECUTION_TIMEOUT = "execution_timeout"
    OBSERVATION_FAILURE = "observation_failure"
    UNTRUSTED_EVIDENCE = "untrusted_evidence"
    VERIFICATION_FAILURE = "verification_failure"
    VERIFICATION_INCONCLUSIVE = "verification_inconclusive"
    AUDIT_PERSISTENCE_FAILURE = "audit_persistence_failure"
    CANCELLED = "cancelled"
    OUTCOME_UNKNOWN = "outcome_unknown"
    INVALID_TASK = "invalid_task"


class EvidenceExpiredError(ValueError):
    """Raised when an EvidenceRef has exceeded its retention_ttl_seconds."""


@dataclass(frozen=True, slots=True)
class FailureRecord:
    category: FailureCategory
    code: str
    message: str
    retryable: bool
    requires_reconciliation: bool
    details: Mapping[str, JsonValue] = field(default_factory=lambda: MappingProxyType({}))
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "details", freeze_json_mapping(self.details, path="$.details")
        )


class EvidenceExpiredError(ValueError):
    """Raised when an EvidenceRef has exceeded its retention_ttl_seconds."""


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """Opaque evidence reference resolved exclusively through EvidenceStorePort."""

    evidence_id: str
    content_hash: str
    media_type: str
    byte_length: int
    captured_at_utc: str
    source_identity: str
    source_trust: EvidenceSourceTrust
    sensitivity: SensitivityClass = SensitivityClass.INTERNAL
    retention_ttl_seconds: Optional[int] = None
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.evidence_id:
            raise ValueError("evidence_id must be non-empty")
        if not self.content_hash.startswith("sha256:"):
            raise ValueError("content_hash must use 'sha256:<hex>' format")
        if self.byte_length < 0:
            raise ValueError("byte_length must be non-negative")
