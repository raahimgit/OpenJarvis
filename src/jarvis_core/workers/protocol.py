"""Versioned, bounded, JSON-only IPC protocol for supervised worker processes."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from jarvis_core.contracts.action import ActionRecord
from jarvis_core.contracts.attempt import AttemptRecord
from jarvis_core.contracts.common import (
    FailureCategory,
    FailureRecord,
    unfreeze_json_value,
)
from jarvis_core.contracts.execution import ExecutionResult, ReportedEffect
from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME

IPC_PROTOCOL_VERSION = "1.0"
MAX_IPC_MESSAGE_BYTES = 1_048_576  # 1 MiB hard bound
JCS_V2_IPC_SCHEME = JCS_V2_SCHEME
_ALLOWED_REQUEST_KEYS = frozenset(
    {
        "protocol_version",
        "worker_id",
        "attempt_id",
        "task_id",
        "action_id",
        "operation",
        "target_id",
        "adapter_namespace",
        "semantic_locator",
        "arguments",
        "timeout_ms",
        "attempt_number",
        "trace_id",
        "native_handle_token",
        "digest_scheme",
        "target_freshness_ttl_ms",
    }
)


class WorkerProtocolError(ValueError):
    """Raised when an IPC request or response is malformed, oversized, or mismatched."""


def _require_non_empty_str(d: Dict[str, Any], key: str) -> str:
    val = d.get(key)
    if not isinstance(val, str) or not val.strip():
        raise WorkerProtocolError(f"Missing or invalid '{key}' in IPC payload")
    return val


def _require_bool(d: Dict[str, Any], key: str) -> bool:
    val = d.get(key)
    if not isinstance(val, bool):
        raise WorkerProtocolError(f"Field '{key}' must be a boolean")
    return val


@dataclass(frozen=True, slots=True)
class WorkerExecuteRequest:
    """Structured execution request sent to an isolated worker (no DB/key material)."""

    protocol_version: str
    worker_id: str
    attempt_id: str
    task_id: str
    action_id: str
    operation: str
    target_id: str
    adapter_namespace: str
    semantic_locator: Dict[str, Any]
    arguments: Dict[str, Any]
    timeout_ms: int
    attempt_number: int
    trace_id: str
    native_handle_token: Optional[str] = None
    digest_scheme: Optional[str] = None
    target_freshness_ttl_ms: Optional[int] = None

    @classmethod
    def from_action_and_attempt(
        cls,
        *,
        worker_id: str,
        action: ActionRecord,
        attempt: AttemptRecord,
    ) -> WorkerExecuteRequest:
        is_v2 = action.digest_scheme == JCS_V2_IPC_SCHEME
        if is_v2 and (not action.target.native_handle_token or not action.target.native_handle_token.strip()):
            raise WorkerProtocolError("V2 WorkerExecuteRequest requires a non-empty native_handle_token")
        return cls(
            protocol_version=IPC_PROTOCOL_VERSION,
            worker_id=worker_id,
            attempt_id=attempt.attempt_id,
            task_id=action.task_id,
            action_id=action.action_id,
            operation=action.operation,
            target_id=action.target.target_id,
            adapter_namespace=action.target.adapter_namespace,
            semantic_locator=dict(unfreeze_json_value(action.target.semantic_locator)),
            arguments=dict(unfreeze_json_value(action.arguments)),
            timeout_ms=action.timeout_ms,
            attempt_number=attempt.attempt_number,
            trace_id=action.trace_id,
            native_handle_token=action.target.native_handle_token,
            digest_scheme=action.digest_scheme,
            target_freshness_ttl_ms=action.target_freshness_ttl_ms if is_v2 else None,
        )

    def to_json_line(self) -> bytes:
        payload = {
            "protocol_version": self.protocol_version,
            "worker_id": self.worker_id,
            "attempt_id": self.attempt_id,
            "task_id": self.task_id,
            "action_id": self.action_id,
            "operation": self.operation,
            "target_id": self.target_id,
            "adapter_namespace": self.adapter_namespace,
            "semantic_locator": self.semantic_locator,
            "arguments": self.arguments,
            "timeout_ms": self.timeout_ms,
            "attempt_number": self.attempt_number,
            "trace_id": self.trace_id,
            "native_handle_token": self.native_handle_token,
            "digest_scheme": self.digest_scheme,
            "target_freshness_ttl_ms": self.target_freshness_ttl_ms,
        }
        raw = (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        if len(raw) > MAX_IPC_MESSAGE_BYTES:
            raise WorkerProtocolError(
                f"IPC request size {len(raw)} exceeds MAX_IPC_MESSAGE_BYTES={MAX_IPC_MESSAGE_BYTES}"
            )
        return raw

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> WorkerExecuteRequest:
        if len(raw) > MAX_IPC_MESSAGE_BYTES:
            raise WorkerProtocolError("IPC request exceeds MAX_IPC_MESSAGE_BYTES")
        try:
            d = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise WorkerProtocolError(f"Malformed IPC request JSON: {exc}") from exc
        if not isinstance(d, dict):
            raise WorkerProtocolError("IPC request must be a JSON object")
        extra_keys = sorted(set(d.keys()) - _ALLOWED_REQUEST_KEYS)
        if extra_keys:
            raise WorkerProtocolError(f"Unsupported IPC request fields: {extra_keys}")
        if d.get("protocol_version") != IPC_PROTOCOL_VERSION:
            raise WorkerProtocolError(
                f"Unsupported IPC protocol_version: {d.get('protocol_version')!r}"
            )
        for req_key in ("worker_id", "attempt_id", "task_id", "action_id", "operation"):
            _require_non_empty_str(d, req_key)
        tok_raw = d.get("native_handle_token")
        if tok_raw is not None and not isinstance(tok_raw, str):
            raise WorkerProtocolError("native_handle_token must be a string or null")
        scheme_raw = d.get("digest_scheme")
        ttl_raw = d.get("target_freshness_ttl_ms")
        if scheme_raw is not None:
            if scheme_raw != JCS_V2_IPC_SCHEME:
                raise WorkerProtocolError(f"Unsupported digest_scheme: {scheme_raw!r}")
            if not isinstance(tok_raw, str) or not tok_raw.strip():
                raise WorkerProtocolError("V2 IPC request requires non-empty native_handle_token")
            if isinstance(ttl_raw, bool) or not isinstance(ttl_raw, int) or ttl_raw < 1 or ttl_raw > 60000:
                raise WorkerProtocolError(f"Invalid V2 target_freshness_ttl_ms: {ttl_raw!r}")
            if d["operation"] not in {"ui.window_activate", "notepad.create_and_save"}:
                raise WorkerProtocolError(f"Unsupported V2 operation: {d['operation']!r}")
        elif ttl_raw is not None:
            raise WorkerProtocolError("target_freshness_ttl_ms requires digest_scheme='jcs_v2'")
        return cls(
            protocol_version=d["protocol_version"],
            worker_id=d["worker_id"],
            attempt_id=d["attempt_id"],
            task_id=d["task_id"],
            action_id=d["action_id"],
            operation=d["operation"],
            target_id=str(d.get("target_id", "")),
            adapter_namespace=str(d.get("adapter_namespace", "")),
            semantic_locator=dict(d.get("semantic_locator") or {}),
            arguments=dict(d.get("arguments") or {}),
            timeout_ms=int(d.get("timeout_ms", 10000)),
            attempt_number=int(d.get("attempt_number", 1)),
            trace_id=str(d.get("trace_id", "")),
            native_handle_token=tok_raw,
            digest_scheme=scheme_raw,
            target_freshness_ttl_ms=ttl_raw,
        )


def parse_worker_response(
    raw: bytes,
    *,
    expected_worker_id: str,
    expected_attempt_id: str,
    action: ActionRecord,
) -> ExecutionResult:
    """Validate bounded JSON worker response strictly and convert to ExecutionResult."""
    if len(raw) > MAX_IPC_MESSAGE_BYTES:
        raise WorkerProtocolError(
            f"IPC response size {len(raw)} exceeds MAX_IPC_MESSAGE_BYTES={MAX_IPC_MESSAGE_BYTES}"
        )
    if not raw.strip():
        raise WorkerProtocolError("Empty IPC response from worker")
    try:
        d = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise WorkerProtocolError(f"Malformed IPC response JSON: {exc}") from exc
    if not isinstance(d, dict):
        raise WorkerProtocolError("IPC response must be a JSON object")
    if d.get("protocol_version") != IPC_PROTOCOL_VERSION:
        raise WorkerProtocolError(
            f"Mismatched IPC protocol_version: {d.get('protocol_version')!r}"
        )
    worker_id = _require_non_empty_str(d, "worker_id")
    if worker_id != expected_worker_id:
        raise WorkerProtocolError(
            f"Stale/mismatched worker_id: expected {expected_worker_id!r}, got {worker_id!r}"
        )
    attempt_id = _require_non_empty_str(d, "attempt_id")
    if attempt_id != expected_attempt_id:
        raise WorkerProtocolError(
            f"Stale/mismatched attempt_id: expected {expected_attempt_id!r}, got {attempt_id!r}"
        )

    execution_result_id = _require_non_empty_str(d, "execution_result_id")
    adapter_id = _require_non_empty_str(d, "adapter_id")
    adapter_reported_success = _require_bool(d, "adapter_reported_success")
    started_at_utc = _require_non_empty_str(d, "started_at_utc")
    ended_at_utc = _require_non_empty_str(d, "ended_at_utc")

    dur_raw = d.get("duration_ms")
    if (
        isinstance(dur_raw, bool)
        or not isinstance(dur_raw, int)
        or isinstance(dur_raw, float)
        and (math.isnan(dur_raw) or math.isinf(dur_raw))
    ):
        raise WorkerProtocolError(f"Invalid duration_ms: {dur_raw!r}")
    if dur_raw < 0:
        raise WorkerProtocolError(f"Negative duration_ms is not allowed: {dur_raw!r}")

    if "reported_effects" not in d or not isinstance(d["reported_effects"], list):
        raise WorkerProtocolError("reported_effects must be a list")
    effects_list: list[ReportedEffect] = []
    for idx, eff in enumerate(d["reported_effects"]):
        if not isinstance(eff, dict):
            raise WorkerProtocolError(
                f"reported_effects[{idx}] must be a JSON object"
            )
        desc = eff.get("description")
        if not isinstance(desc, str):
            raise WorkerProtocolError(
                f"reported_effects[{idx}].description must be a string"
            )
        claimed = eff.get("claimed_success")
        if not isinstance(claimed, bool):
            raise WorkerProtocolError(
                f"reported_effects[{idx}].claimed_success must be a boolean"
            )
        raw_code = eff.get("raw_adapter_code")
        if raw_code is not None and not isinstance(raw_code, str):
            raise WorkerProtocolError(
                f"reported_effects[{idx}].raw_adapter_code must be a string or null"
            )
        effects_list.append(
            ReportedEffect(
                description=desc,
                claimed_success=claimed,
                raw_adapter_code=raw_code,
            )
        )
    reported_effects: Tuple[ReportedEffect, ...] = tuple(effects_list)

    failure_raw = d.get("failure")
    failure: Optional[FailureRecord] = None
    if failure_raw is not None:
        if not isinstance(failure_raw, dict):
            raise WorkerProtocolError("failure must be a JSON object or null")
        cat_raw = failure_raw.get("category")
        if not isinstance(cat_raw, str):
            raise WorkerProtocolError("failure.category must be a string")
        try:
            category = FailureCategory(cat_raw)
        except ValueError as exc:
            raise WorkerProtocolError(
                f"Invalid failure.category: {cat_raw!r}"
            ) from exc
        code = _require_non_empty_str(failure_raw, "code")
        msg = failure_raw.get("message")
        if not isinstance(msg, str):
            raise WorkerProtocolError("failure.message must be a string")
        retryable = _require_bool(failure_raw, "retryable")
        requires_reconciliation = _require_bool(
            failure_raw, "requires_reconciliation"
        )
        failure = FailureRecord(
            category=category,
            code=code,
            message=msg,
            retryable=retryable,
            requires_reconciliation=requires_reconciliation,
        )

    return ExecutionResult(
        execution_result_id=execution_result_id,
        attempt_id=expected_attempt_id,
        action_id=action.action_id,
        task_id=action.task_id,
        adapter_id=adapter_id,
        adapter_reported_success=adapter_reported_success,
        reported_effects=reported_effects,
        evidence_refs=(),  # Workers never mint INDEPENDENT_TRUSTED evidence
        started_at_utc=started_at_utc,
        ended_at_utc=ended_at_utc,
        duration_ms=dur_raw,
        failure=failure,
        trace_id=action.trace_id,
    )
