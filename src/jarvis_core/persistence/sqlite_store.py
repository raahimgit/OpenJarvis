"""SQLite transactional persistence adapter for Jarvis Core state and audit outbox."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Union

from jarvis_core.audit.events import JarvisLifecycleEvent
from jarvis_core.audit.outbox import AuditPersistenceError
from jarvis_core.contracts.action import (
    ActionRecord,
    ActionState,
    ExpectedEffect,
    IdempotencyClass,
    Precondition,
)
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import (
    EvidenceExpiredError,
    EvidenceRef,
    EvidenceSourceTrust,
    FailureCategory,
    FailureRecord,
    RiskClass,
    SensitivityClass,
    unfreeze_json_value,
    utc_now_iso,
)
from jarvis_core.contracts.execution import ExecutionResult, ReportedEffect
from jarvis_core.contracts.jcs_v2 import (
    JCS_V2_SCHEME,
    JcsV2Error,
    V2DigestEnvelope,
    validate_v2_digest_envelope,
)
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.contracts.native_approval import (
    ApprovalChallengeState,
    NativeApprovalChallenge,
)
from jarvis_core.contracts.permission import (
    ApprovalMethod,
    ApprovalOutcome,
    PermissionDecision,
    PermissionGrantState,
    PermissionRequest,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskAggregationPolicy, TaskRecord, TaskState
from jarvis_core.contracts.verification import (
    PredicateEvaluation,
    VerificationOutcome,
    VerificationPhase,
    VerificationRecord,
)
from jarvis_core.lifecycle.policy import sign_decision
from jarvis_core.ports.executor import SigningKeyProviderPort

CURRENT_SCHEMA_VERSION = 4


class StatePersistenceError(RuntimeError):
    """Raised when durable SQLite state persistence fails."""


# ---------------------------------------------------------------------------
# JSON serialization / deserialization helpers
# ---------------------------------------------------------------------------


def _failure_to_dict(f: Optional[FailureRecord]) -> Optional[Dict[str, Any]]:
    if f is None:
        return None
    return {
        "version": f.version,
        "category": f.category.value,
        "code": f.code,
        "message": f.message,
        "retryable": f.retryable,
        "requires_reconciliation": f.requires_reconciliation,
        "details": unfreeze_json_value(f.details),
    }


def _failure_from_dict(d: Optional[Dict[str, Any]]) -> Optional[FailureRecord]:
    if d is None:
        return None
    return FailureRecord(
        category=FailureCategory(d["category"]),
        code=d["code"],
        message=d["message"],
        retryable=bool(d["retryable"]),
        requires_reconciliation=bool(d["requires_reconciliation"]),
        details=d.get("details") or {},
        version=d.get("version", "1.0"),
    )


def _evidence_to_dict(r: EvidenceRef) -> Dict[str, Any]:
    return {
        "version": r.version,
        "evidence_id": r.evidence_id,
        "content_hash": r.content_hash,
        "media_type": r.media_type,
        "byte_length": r.byte_length,
        "captured_at_utc": r.captured_at_utc,
        "source_identity": r.source_identity,
        "source_trust": r.source_trust.value,
        "sensitivity": r.sensitivity.value,
        "retention_ttl_seconds": r.retention_ttl_seconds,
    }


def _evidence_from_dict(d: Dict[str, Any]) -> EvidenceRef:
    return EvidenceRef(
        evidence_id=d["evidence_id"],
        content_hash=d["content_hash"],
        media_type=d["media_type"],
        byte_length=int(d["byte_length"]),
        captured_at_utc=d["captured_at_utc"],
        source_identity=d["source_identity"],
        source_trust=EvidenceSourceTrust(d["source_trust"]),
        sensitivity=SensitivityClass(d.get("sensitivity", "internal")),
        retention_ttl_seconds=d.get("retention_ttl_seconds"),
        version=d.get("version", "1.0"),
    )


def _target_to_dict(t: TargetIdentity) -> Dict[str, Any]:
    return {
        "version": t.version,
        "target_id": t.target_id,
        "adapter_namespace": t.adapter_namespace,
        "strategy": t.strategy.value,
        "semantic_locator": unfreeze_json_value(t.semantic_locator),
        "native_handle_token": t.native_handle_token,
        "generation": t.generation,
        "resolved_at_utc": t.resolved_at_utc,
        "freshness_ttl_ms": t.freshness_ttl_ms,
        "untrusted_label_hash": t.untrusted_label_hash,
    }


def _target_from_dict(d: Dict[str, Any]) -> TargetIdentity:
    return TargetIdentity(
        target_id=d["target_id"],
        adapter_namespace=d["adapter_namespace"],
        strategy=LocatorStrategy(d["strategy"]),
        semantic_locator=d.get("semantic_locator") or {},
        native_handle_token=d.get("native_handle_token"),
        generation=int(d.get("generation", 0)),
        resolved_at_utc=d.get("resolved_at_utc"),
        freshness_ttl_ms=int(d.get("freshness_ttl_ms", 5000)),
        untrusted_label_hash=d.get("untrusted_label_hash"),
        version=d.get("version", "1.0"),
    )


def _task_to_json(t: TaskRecord) -> str:
    return json.dumps(
        {
            "version": t.version,
            "task_id": t.task_id,
            "correlation_id": t.correlation_id,
            "trace_id": t.trace_id,
            "goal_summary": t.goal_summary,
            "initiated_by": t.initiated_by,
            "state": t.state.value,
            "aggregation_policy": t.aggregation_policy.value,
            "action_ids": list(t.action_ids),
            "plan_digest": t.plan_digest,
            "created_at_utc": t.created_at_utc,
            "updated_at_utc": t.updated_at_utc,
            "expires_at_utc": t.expires_at_utc,
            "cancellation_requested": t.cancellation_requested,
            "has_unverified_side_effects": t.has_unverified_side_effects,
            "optional_failures": list(t.optional_failures),
            "optional_unverified": list(t.optional_unverified),
            "failure": _failure_to_dict(t.failure),
        },
        sort_keys=True,
    )


def _task_from_row(raw: str, schema_provenance: Optional[str], v2_env_json: Optional[str]) -> TaskRecord:
    if schema_provenance is None:
        raise StatePersistenceError("Unmigrated task missing schema_provenance; never infer V1")
    d = json.loads(raw)
    if schema_provenance == "v1_legacy_provenance":
        if v2_env_json is not None or "digest_scheme" in d:
            raise StatePersistenceError("Conflicting V1 task provenance with V2 metadata")
        return _task_from_json(raw)
    if schema_provenance == JCS_V2_SCHEME:
        if not v2_env_json:
            raise StatePersistenceError("V2 task missing v2_task_envelope_json")
        try:
            env = validate_v2_digest_envelope(json.loads(v2_env_json), expected_domain="task")
        except (json.JSONDecodeError, JcsV2Error, ValueError) as exc:
            raise StatePersistenceError(f"Invalid V2 task envelope: {exc}") from exc
        t = _task_from_json(raw)
        if t.plan_digest and t.plan_digest != env.digest:
            raise StatePersistenceError("V2 task plan_digest conflicts with v2_task_envelope_json")
        return TaskRecord(
            task_id=t.task_id,
            correlation_id=t.correlation_id,
            trace_id=t.trace_id,
            goal_summary=t.goal_summary,
            initiated_by=t.initiated_by,
            state=t.state,
            aggregation_policy=t.aggregation_policy,
            action_ids=t.action_ids,
            plan_digest=t.plan_digest,
            created_at_utc=t.created_at_utc,
            updated_at_utc=t.updated_at_utc,
            expires_at_utc=t.expires_at_utc,
            cancellation_requested=t.cancellation_requested,
            has_unverified_side_effects=t.has_unverified_side_effects,
            optional_failures=t.optional_failures,
            optional_unverified=t.optional_unverified,
            failure=t.failure,
            version=t.version,
            digest_scheme=JCS_V2_SCHEME,
            v2_task_digest=env,
        )
    raise StatePersistenceError(f"Unknown task schema_provenance: {schema_provenance!r}")


def _task_from_json(raw: str) -> TaskRecord:
    d = json.loads(raw)
    return TaskRecord(
        task_id=d["task_id"],
        correlation_id=d["correlation_id"],
        trace_id=d["trace_id"],
        goal_summary=d["goal_summary"],
        initiated_by=d["initiated_by"],
        state=TaskState(d["state"]),
        aggregation_policy=TaskAggregationPolicy(d["aggregation_policy"]),
        action_ids=tuple(d.get("action_ids") or ()),
        plan_digest=d.get("plan_digest", ""),
        created_at_utc=d.get("created_at_utc", ""),
        updated_at_utc=d.get("updated_at_utc", ""),
        expires_at_utc=d.get("expires_at_utc"),
        cancellation_requested=bool(d.get("cancellation_requested", False)),
        has_unverified_side_effects=bool(d.get("has_unverified_side_effects", False)),
        optional_failures=tuple(d.get("optional_failures") or ()),
        optional_unverified=tuple(d.get("optional_unverified") or ()),
        failure=_failure_from_dict(d.get("failure")),
        version=d.get("version", "1.0"),
    )


def _action_to_json(a: ActionRecord) -> str:
    return json.dumps(
        {
            "version": a.version,
            "action_id": a.action_id,
            "task_id": a.task_id,
            "sequence_index": a.sequence_index,
            "operation": a.operation,
            "target": _target_to_dict(a.target),
            "arguments": unfreeze_json_value(a.arguments),
            "arguments_digest": a.arguments_digest,
            "depends_on": list(a.depends_on),
            "task_plan_digest": a.task_plan_digest,
            "risk_class": a.risk_class.value,
            "idempotency": a.idempotency.value,
            "required": a.required,
            "externally_consequential": a.externally_consequential,
            "preconditions": [
                {
                    "version": p.version,
                    "predicate_id": p.predicate_id,
                    "predicate_version": p.predicate_version,
                    "target_id": p.target_id,
                    "parameters": unfreeze_json_value(p.parameters),
                }
                for p in a.preconditions
            ],
            "expected_effects": [
                {
                    "version": e.version,
                    "effect_id": e.effect_id,
                    "predicate_id": e.predicate_id,
                    "predicate_version": e.predicate_version,
                    "target_id": e.target_id,
                    "parameters": unfreeze_json_value(e.parameters),
                    "required": e.required,
                }
                for e in a.expected_effects
            ],
            "timeout_ms": a.timeout_ms,
            "max_attempts": a.max_attempts,
            "state": a.state.value,
            "active_permission_decision_id": a.active_permission_decision_id,
            "attempt_ids": list(a.attempt_ids),
            "rejected_attempt_ids": list(a.rejected_attempt_ids),
            "trace_id": a.trace_id,
        },
        sort_keys=True,
    )


def _action_from_row(
    raw: str, schema_provenance: Optional[str], v2_envs_json: Optional[str]
) -> ActionRecord:
    if schema_provenance is None:
        raise StatePersistenceError("Unmigrated action missing schema_provenance; never infer V1")
    d = json.loads(raw)
    if schema_provenance == "v1_legacy_provenance":
        if v2_envs_json is not None or "digest_scheme" in d:
            raise StatePersistenceError("Conflicting V1 action provenance with V2 metadata")
        return _action_from_json(raw)
    if schema_provenance == JCS_V2_SCHEME:
        if not v2_envs_json:
            raise StatePersistenceError("V2 action missing v2_envelopes_json")
        try:
            envs = json.loads(v2_envs_json)
            t_env = validate_v2_digest_envelope(envs.get("target_digest"), expected_domain="target")
            a_env = validate_v2_digest_envelope(envs.get("arguments_digest"), expected_domain="arguments")
            e_env = validate_v2_digest_envelope(
                envs.get("expected_effects_digest"), expected_domain="expected_effects"
            )
            act_env = validate_v2_digest_envelope(envs.get("action_digest"), expected_domain="action")
            ttl = envs.get("target_freshness_ttl_ms")
            op_ver = envs.get("operation_version", "1.0")
        except (json.JSONDecodeError, JcsV2Error, ValueError, AttributeError) as exc:
            raise StatePersistenceError(f"Invalid V2 action envelopes: {exc}") from exc
        base = _action_from_json(raw)
        try:
            return ActionRecord(
                action_id=base.action_id,
                task_id=base.task_id,
                sequence_index=base.sequence_index,
                operation=base.operation,
                target=base.target,
                arguments=base.arguments,
                arguments_digest=base.arguments_digest,
                depends_on=base.depends_on,
                task_plan_digest=base.task_plan_digest,
                risk_class=base.risk_class,
                idempotency=base.idempotency,
                required=base.required,
                externally_consequential=base.externally_consequential,
                preconditions=base.preconditions,
                expected_effects=base.expected_effects,
                timeout_ms=base.timeout_ms,
                max_attempts=base.max_attempts,
                state=base.state,
                active_permission_decision_id=base.active_permission_decision_id,
                attempt_ids=base.attempt_ids,
                rejected_attempt_ids=base.rejected_attempt_ids,
                trace_id=base.trace_id,
                version=base.version,
                digest_scheme=JCS_V2_SCHEME,
                operation_version=op_ver,
                target_freshness_ttl_ms=ttl,
                v2_target_digest=t_env,
                v2_arguments_digest=a_env,
                v2_expected_effects_digest=e_env,
                v2_action_digest=act_env,
            )
        except (JcsV2Error, ValueError) as exc:
            raise StatePersistenceError(f"V2 action integrity check failed on load: {exc}") from exc
    raise StatePersistenceError(f"Unknown action schema_provenance: {schema_provenance!r}")


def _action_from_json(raw: str) -> ActionRecord:
    d = json.loads(raw)
    return ActionRecord(
        action_id=d["action_id"],
        task_id=d["task_id"],
        sequence_index=int(d["sequence_index"]),
        operation=d["operation"],
        target=_target_from_dict(d["target"]),
        arguments=d.get("arguments") or {},
        arguments_digest=d.get("arguments_digest", ""),
        depends_on=tuple(d.get("depends_on") or ()),
        task_plan_digest=d.get("task_plan_digest", ""),
        risk_class=RiskClass(d["risk_class"]),
        idempotency=IdempotencyClass(d["idempotency"]),
        required=bool(d.get("required", True)),
        externally_consequential=bool(d.get("externally_consequential", True)),
        preconditions=tuple(
            Precondition(
                predicate_id=p["predicate_id"],
                predicate_version=p["predicate_version"],
                target_id=p["target_id"],
                parameters=p.get("parameters") or {},
                version=p.get("version", "1.0"),
            )
            for p in d.get("preconditions") or ()
        ),
        expected_effects=tuple(
            ExpectedEffect(
                effect_id=e["effect_id"],
                predicate_id=e["predicate_id"],
                predicate_version=e["predicate_version"],
                target_id=e["target_id"],
                parameters=e.get("parameters") or {},
                required=bool(e.get("required", True)),
                version=e.get("version", "1.0"),
            )
            for e in d.get("expected_effects") or ()
        ),
        timeout_ms=int(d.get("timeout_ms", 10000)),
        max_attempts=int(d.get("max_attempts", 1)),
        state=ActionState(d["state"]),
        active_permission_decision_id=d.get("active_permission_decision_id"),
        attempt_ids=tuple(d.get("attempt_ids") or ()),
        rejected_attempt_ids=tuple(d.get("rejected_attempt_ids") or ()),
        trace_id=d.get("trace_id", ""),
        version=d.get("version", "1.0"),
    )


def _attempt_to_json(a: AttemptRecord) -> str:
    return json.dumps(
        {
            "version": a.version,
            "attempt_id": a.attempt_id,
            "action_id": a.action_id,
            "task_id": a.task_id,
            "attempt_number": a.attempt_number,
            "permission_decision_id": a.permission_decision_id,
            "state": a.state.value,
            "started_at_utc": a.started_at_utc,
            "ended_at_utc": a.ended_at_utc,
            "timeout_ms": a.timeout_ms,
            "cancellation_requested_at_utc": a.cancellation_requested_at_utc,
            "execution_result_id": a.execution_result_id,
            "observation_ids": list(a.observation_ids),
            "verification_id": a.verification_id,
            "failure": _failure_to_dict(a.failure),
        },
        sort_keys=True,
    )


def _attempt_from_json(raw: str) -> AttemptRecord:
    d = json.loads(raw)
    return AttemptRecord(
        attempt_id=d["attempt_id"],
        action_id=d["action_id"],
        task_id=d["task_id"],
        attempt_number=int(d["attempt_number"]),
        permission_decision_id=d["permission_decision_id"],
        state=AttemptState(d["state"]),
        started_at_utc=d.get("started_at_utc"),
        ended_at_utc=d.get("ended_at_utc"),
        timeout_ms=int(d.get("timeout_ms", 10000)),
        cancellation_requested_at_utc=d.get("cancellation_requested_at_utc"),
        execution_result_id=d.get("execution_result_id"),
        observation_ids=tuple(d.get("observation_ids") or ()),
        verification_id=d.get("verification_id"),
        failure=_failure_from_dict(d.get("failure")),
        version=d.get("version", "1.0"),
    )


def _exec_result_to_json(r: ExecutionResult) -> str:
    return json.dumps(
        {
            "version": r.version,
            "execution_result_id": r.execution_result_id,
            "attempt_id": r.attempt_id,
            "action_id": r.action_id,
            "task_id": r.task_id,
            "adapter_id": r.adapter_id,
            "adapter_reported_success": r.adapter_reported_success,
            "reported_effects": [
                {
                    "version": e.version,
                    "description": e.description,
                    "claimed_success": e.claimed_success,
                    "raw_adapter_code": e.raw_adapter_code,
                }
                for e in r.reported_effects
            ],
            "evidence_refs": [_evidence_to_dict(ref) for ref in r.evidence_refs],
            "started_at_utc": r.started_at_utc,
            "ended_at_utc": r.ended_at_utc,
            "duration_ms": r.duration_ms,
            "failure": _failure_to_dict(r.failure),
            "trace_id": r.trace_id,
        },
        sort_keys=True,
    )


def _exec_result_from_json(raw: str) -> ExecutionResult:
    d = json.loads(raw)
    return ExecutionResult(
        execution_result_id=d["execution_result_id"],
        attempt_id=d["attempt_id"],
        action_id=d["action_id"],
        task_id=d["task_id"],
        adapter_id=d["adapter_id"],
        adapter_reported_success=bool(d["adapter_reported_success"]),
        reported_effects=tuple(
            ReportedEffect(
                description=e["description"],
                claimed_success=bool(e["claimed_success"]),
                raw_adapter_code=e.get("raw_adapter_code"),
                version=e.get("version", "1.0"),
            )
            for e in d.get("reported_effects") or ()
        ),
        evidence_refs=tuple(_evidence_from_dict(r) for r in d.get("evidence_refs") or ()),
        started_at_utc=d.get("started_at_utc", ""),
        ended_at_utc=d.get("ended_at_utc", ""),
        duration_ms=int(d.get("duration_ms", 0)),
        failure=_failure_from_dict(d.get("failure")),
        trace_id=d.get("trace_id", ""),
        version=d.get("version", "1.0"),
    )


def _observation_to_json(o: ObservationRecord) -> str:
    return json.dumps(
        {
            "version": o.version,
            "observation_id": o.observation_id,
            "attempt_id": o.attempt_id,
            "action_id": o.action_id,
            "task_id": o.task_id,
            "target_id": o.target_id,
            "observer_id": o.observer_id,
            "observer_trust": o.observer_trust.value,
            "method": o.method.value,
            "is_direct": o.is_direct,
            "completeness": o.completeness.value,
            "observed_at_utc": o.observed_at_utc,
            "freshness_ms": o.freshness_ms,
            "structured_state": unfreeze_json_value(o.structured_state),
            "evidence_refs": [_evidence_to_dict(r) for r in o.evidence_refs],
            "failure": _failure_to_dict(o.failure),
            "preflight_check_id": o.preflight_check_id,
            "trace_id": o.trace_id,
        },
        sort_keys=True,
    )


def _observation_from_json(raw: str) -> ObservationRecord:
    d = json.loads(raw)
    return ObservationRecord(
        observation_id=d["observation_id"],
        attempt_id=d.get("attempt_id"),
        action_id=d["action_id"],
        task_id=d["task_id"],
        target_id=d["target_id"],
        observer_id=d["observer_id"],
        observer_trust=EvidenceSourceTrust(d["observer_trust"]),
        method=ObservationMethod(d["method"]),
        is_direct=bool(d["is_direct"]),
        completeness=ObservationCompleteness(d["completeness"]),
        observed_at_utc=d["observed_at_utc"],
        freshness_ms=int(d["freshness_ms"]),
        structured_state=d.get("structured_state") or {},
        evidence_refs=tuple(_evidence_from_dict(r) for r in d.get("evidence_refs") or ()),
        failure=_failure_from_dict(d.get("failure")),
        preflight_check_id=d.get("preflight_check_id"),
        trace_id=d.get("trace_id", ""),
        version=d.get("version", "1.0"),
    )


def _verification_to_json(v: VerificationRecord) -> str:
    return json.dumps(
        {
            "version": v.version,
            "verification_id": v.verification_id,
            "attempt_id": v.attempt_id,
            "action_id": v.action_id,
            "task_id": v.task_id,
            "outcome": v.outcome.value,
            "independent_observer_verified": v.independent_observer_verified,
            "predicate_evaluations": [
                {
                    "version": pe.version,
                    "effect_id": pe.effect_id,
                    "predicate_id": pe.predicate_id,
                    "predicate_version": pe.predicate_version,
                    "evaluator_id": pe.evaluator_id,
                    "outcome": pe.outcome.value,
                    "evidence_ids": list(pe.evidence_ids),
                    "reason": pe.reason,
                }
                for pe in v.predicate_evaluations
            ],
            "observation_ids": list(v.observation_ids),
            "verified_at_utc": v.verified_at_utc,
            "failure": _failure_to_dict(v.failure),
            "phase": v.phase.value,
            "preflight_check_id": v.preflight_check_id,
            "trace_id": v.trace_id,
        },
        sort_keys=True,
    )


def _verification_from_json(raw: str) -> VerificationRecord:
    d = json.loads(raw)
    return VerificationRecord(
        verification_id=d["verification_id"],
        attempt_id=d.get("attempt_id"),
        action_id=d["action_id"],
        task_id=d["task_id"],
        outcome=VerificationOutcome(d["outcome"]),
        independent_observer_verified=bool(d["independent_observer_verified"]),
        predicate_evaluations=tuple(
            PredicateEvaluation(
                effect_id=pe["effect_id"],
                predicate_id=pe["predicate_id"],
                predicate_version=pe["predicate_version"],
                evaluator_id=pe["evaluator_id"],
                outcome=VerificationOutcome(pe["outcome"]),
                evidence_ids=tuple(pe.get("evidence_ids") or ()),
                reason=pe.get("reason", ""),
                version=pe.get("version", "1.0"),
            )
            for pe in d.get("predicate_evaluations") or ()
        ),
        observation_ids=tuple(d.get("observation_ids") or ()),
        verified_at_utc=d.get("verified_at_utc", ""),
        failure=_failure_from_dict(d.get("failure")),
        phase=VerificationPhase(d.get("phase", "post_execution")),
        preflight_check_id=d.get("preflight_check_id"),
        trace_id=d.get("trace_id", ""),
        version=d.get("version", "1.0"),
    )


def _permission_decision_to_json(d: PermissionDecision) -> str:
    return json.dumps(
        {
            "version": d.version,
            "permission_decision_id": d.permission_decision_id,
            "permission_request_id": d.permission_request_id,
            "task_id": d.task_id,
            "action_id": d.action_id,
            "outcome": d.outcome.value,
            "bound_plan_digest": d.bound_plan_digest,
            "approving_principal": d.approving_principal,
            "principal_authenticated": d.principal_authenticated,
            "approval_method": d.approval_method.value,
            "decided_at_utc": d.decided_at_utc,
            "expires_at_utc": d.expires_at_utc,
            "one_time": d.one_time,
            "max_uses": d.max_uses,
            "reauth_verified": d.reauth_verified,
            "key_id": d.key_id,
            "hmac_signature": d.hmac_signature,
        },
        sort_keys=True,
    )


def _permission_decision_from_json(raw: str) -> PermissionDecision:
    d = json.loads(raw)
    return PermissionDecision(
        permission_decision_id=d["permission_decision_id"],
        permission_request_id=d["permission_request_id"],
        task_id=d["task_id"],
        action_id=d["action_id"],
        outcome=ApprovalOutcome(d["outcome"]),
        bound_plan_digest=d["bound_plan_digest"],
        approving_principal=d["approving_principal"],
        principal_authenticated=bool(d["principal_authenticated"]),
        approval_method=ApprovalMethod(d["approval_method"]),
        decided_at_utc=d["decided_at_utc"],
        expires_at_utc=d["expires_at_utc"],
        one_time=bool(d.get("one_time", True)),
        max_uses=int(d.get("max_uses", 1)),
        reauth_verified=bool(d.get("reauth_verified", False)),
        key_id=d.get("key_id", "legacy-default"),
        hmac_signature=d.get("hmac_signature", ""),
        version=d.get("version", "1.0"),
    )


def _grant_state_to_json(g: PermissionGrantState) -> str:
    return json.dumps(
        {
            "version": g.version,
            "permission_decision_id": g.permission_decision_id,
            "uses_remaining": g.uses_remaining,
            "consumed_attempt_ids": list(g.consumed_attempt_ids),
            "revoked_at_utc": g.revoked_at_utc,
            "revocation_reason": g.revocation_reason,
        },
        sort_keys=True,
    )


def _grant_state_from_json(raw: str) -> PermissionGrantState:
    d = json.loads(raw)
    uses = int(d["uses_remaining"])
    if uses < 0:
        raise ValueError("Corrupted grant state: negative uses_remaining")
    return PermissionGrantState(
        permission_decision_id=d["permission_decision_id"],
        uses_remaining=uses,
        consumed_attempt_ids=tuple(d.get("consumed_attempt_ids") or ()),
        revoked_at_utc=d.get("revoked_at_utc"),
        revocation_reason=d.get("revocation_reason"),
        version=d.get("version", "1.0"),
    )


# ---------------------------------------------------------------------------
# SqliteJarvisStore
# ---------------------------------------------------------------------------


_DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provenance_migrations (
    migration_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    started_at_utc TEXT NOT NULL,
    completed_at_utc TEXT
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS native_approval_challenges (
    challenge_id TEXT PRIMARY KEY,
    proposal_id TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    plan_digest TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    nonce TEXT NOT NULL UNIQUE,
    created_at_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    state TEXT NOT NULL,
    decision TEXT,
    decided_at_utc TEXT,
    version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_native_approval_task_state
    ON native_approval_challenges(task_id, state);

CREATE TABLE IF NOT EXISTS native_review_intents (
    nonce TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    consumed_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    sequence_index INTEGER NOT NULL,
    state TEXT NOT NULL,
    active_permission_decision_id TEXT,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_task_seq ON actions(task_id, sequence_index);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL REFERENCES actions(action_id),
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    attempt_number INTEGER NOT NULL,
    state TEXT NOT NULL,
    permission_decision_id TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_action_num ON attempts(action_id, attempt_number);

CREATE TABLE IF NOT EXISTS execution_results (
    execution_result_id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
    action_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    observation_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    attempt_id TEXT,
    preflight_check_id TEXT,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verifications (
    verification_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    attempt_id TEXT,
    preflight_check_id TEXT,
    outcome TEXT NOT NULL,
    phase TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    action_id TEXT,
    attempt_id TEXT,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_task_seq ON audit_events(task_id, seq);

CREATE TABLE IF NOT EXISTS permission_decisions (
    permission_decision_id TEXT PRIMARY KEY,
    permission_request_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    bound_plan_digest TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    key_id TEXT NOT NULL DEFAULT 'legacy-default',
    hmac_signature TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pdec_task_action ON permission_decisions(task_id, action_id);

CREATE TABLE IF NOT EXISTS permission_grants (
    permission_decision_id TEXT PRIMARY KEY REFERENCES permission_decisions(permission_decision_id),
    uses_remaining INTEGER NOT NULL,
    revoked_at_utc TEXT,
    revocation_reason TEXT,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_blobs (
    evidence_id TEXT PRIMARY KEY,
    content_hash TEXT NOT NULL,
    media_type TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    captured_at_utc TEXT NOT NULL,
    source_identity TEXT NOT NULL,
    source_trust TEXT NOT NULL,
    sensitivity TEXT NOT NULL,
    retention_ttl_seconds INTEGER,
    payload_blob BLOB NOT NULL,
    metadata_json TEXT NOT NULL
);
"""


class SqliteJarvisStore:
    """Single-connection SQLite adapter implementing TaskStateStorePort and AuditOutboxPort.

    Both state mutations and audit outbox appends share the same SQLite database,
    connection, lock, and ``BEGIN IMMEDIATE`` transaction boundary.
    """

    def __init__(
        self,
        db_path: Union[str, Path],
        *,
        _fail_migration_for_test: bool = False,
    ) -> None:
        self._db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._unhealthy = False
        self._fail_migration_for_test = _fail_migration_for_test
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
            isolation_level=None,  # Explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
        )
        # Fault-injection hooks for tests (must be set before _init_schema)
        self.fail_on_save_task = False
        self.fail_on_save_action = False
        self.fail_on_audit_append = False
        self.fail_on_commit = False
        self.commit_error_override: Optional[BaseException] = None
        self.fail_on_rollback = False

        try:
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA busy_timeout = 30000")
            self._conn.execute("PRAGMA synchronous = FULL")
            self._init_schema()
        except BaseException:
            try:
                self.close()
            except Exception:
                pass
            raise

    def _init_schema(self) -> None:
        statements = [s.strip() for s in _DDL.split(";") if s.strip()]
        try:
            with self.transaction():
                for stmt in statements:
                    self._conn.execute(stmt)
                cols = {
                    r[1]
                    for r in self._conn.execute(
                        "PRAGMA table_info(permission_decisions)"
                    ).fetchall()
                }
                if "key_id" not in cols:
                    self._conn.execute(
                        "ALTER TABLE permission_decisions ADD COLUMN key_id TEXT NOT NULL DEFAULT 'legacy-default'"
                    )
                task_cols = {
                    r[1] for r in self._conn.execute("PRAGMA table_info(tasks)").fetchall()
                }
                adding_provenance = "schema_provenance" not in task_cols
                if "schema_provenance" not in task_cols:
                    self._conn.execute("ALTER TABLE tasks ADD COLUMN schema_provenance TEXT")
                if "v2_task_envelope_json" not in task_cols:
                    self._conn.execute("ALTER TABLE tasks ADD COLUMN v2_task_envelope_json TEXT")
                act_cols = {
                    r[1] for r in self._conn.execute("PRAGMA table_info(actions)").fetchall()
                }
                if "schema_provenance" not in act_cols:
                    adding_provenance = True
                    self._conn.execute("ALTER TABLE actions ADD COLUMN schema_provenance TEXT")
                if "v2_envelopes_json" not in act_cols:
                    self._conn.execute("ALTER TABLE actions ADD COLUMN v2_envelopes_json TEXT")
                if self._fail_migration_for_test:
                    raise StatePersistenceError("Simulated schema migration failure")
                if adding_provenance:
                    self.migrate_legacy_v1_provenance()
                row = self._conn.execute(
                    "SELECT version FROM schema_migrations WHERE version = ?",
                    (CURRENT_SCHEMA_VERSION,),
                ).fetchone()
                if row is None:
                    self._conn.execute(
                        "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?, ?)",
                        (CURRENT_SCHEMA_VERSION, utc_now_iso()),
                    )
        except sqlite3.Error as exc:
            raise StatePersistenceError(f"Schema migration failed: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _execute_commit(self) -> None:
        if self.commit_error_override is not None:
            raise self.commit_error_override
        if self.fail_on_commit:
            raise sqlite3.OperationalError("Simulated SQLite commit failure")
        self._conn.execute("COMMIT")

    def _execute_rollback(self) -> None:
        if self.fail_on_rollback:
            raise sqlite3.OperationalError("Simulated SQLite rollback failure")
        if self._conn.in_transaction:
            self._conn.execute("ROLLBACK")

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Acquire the store lock and run an atomic ``BEGIN IMMEDIATE`` transaction."""
        with self._lock:
            if self._unhealthy:
                raise StatePersistenceError(
                    "SQLite connection is unhealthy after a failed rollback; close and reopen store."
                )
            is_outer = self._tx_depth == 0
            if is_outer:
                if self._conn.in_transaction:
                    self._unhealthy = True
                    raise StatePersistenceError(
                        "Unexpected active SQLite transaction before BEGIN IMMEDIATE."
                    )
                try:
                    self._conn.execute("BEGIN IMMEDIATE")
                except sqlite3.Error as exc:
                    raise StatePersistenceError(f"Failed to begin SQLite transaction: {exc}") from exc
            self._tx_depth += 1
            try:
                yield
            except BaseException:
                self._tx_depth -= 1
                if is_outer:
                    try:
                        self._execute_rollback()
                    except sqlite3.Error:
                        self._unhealthy = True
                raise
            else:
                self._tx_depth -= 1
                if is_outer:
                    try:
                        self._execute_commit()
                    except sqlite3.Error as commit_exc:
                        try:
                            self._execute_rollback()
                        except sqlite3.Error as rb_exc:
                            self._unhealthy = True
                            raise StatePersistenceError(
                                f"SQLite COMMIT failed ({commit_exc}) and ROLLBACK failed ({rb_exc})"
                            ) from commit_exc
                        raise StatePersistenceError(
                            f"SQLite COMMIT failed: {commit_exc}"
                        ) from commit_exc

    # -- TaskStateStorePort --------------------------------------------------

    def save_task(self, task: TaskRecord) -> None:
        with self.transaction():
            if self.fail_on_save_task:
                raise StatePersistenceError("Simulated save_task failure")
            if task.digest_scheme is None:
                prov = "v1_legacy_provenance"
                v2_json = None
            elif task.digest_scheme == JCS_V2_SCHEME:
                if task.v2_task_digest is None:
                    raise StatePersistenceError("V2 TaskRecord missing v2_task_digest envelope")
                prov = JCS_V2_SCHEME
                v2_json = json.dumps(task.v2_task_digest.to_dict(), sort_keys=True)
            else:
                raise StatePersistenceError(f"Unsupported TaskRecord digest_scheme: {task.digest_scheme!r}")
            try:
                self._conn.execute(
                    """
                    INSERT INTO tasks (task_id, correlation_id, trace_id, state, created_at_utc, updated_at_utc, payload_json, schema_provenance, v2_task_envelope_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(task_id) DO UPDATE SET
                        state = excluded.state,
                        updated_at_utc = excluded.updated_at_utc,
                        payload_json = excluded.payload_json,
                        schema_provenance = excluded.schema_provenance,
                        v2_task_envelope_json = excluded.v2_task_envelope_json
                    """,
                    (
                        task.task_id,
                        task.correlation_id,
                        task.trace_id,
                        task.state.value,
                        task.created_at_utc,
                        task.updated_at_utc,
                        _task_to_json(task),
                        prov,
                        v2_json,
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(f"Failed to save task {task.task_id}: {exc}") from exc

    def get_task(self, task_id: str) -> Optional[TaskRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, schema_provenance, v2_task_envelope_json FROM tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            return _task_from_row(row[0], row[1], row[2]) if row else None

    def list_tasks(self) -> Sequence[TaskRecord]:
        """Return persisted tasks in creation order for owner-filtered lifecycle APIs."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json, schema_provenance, v2_task_envelope_json FROM tasks ORDER BY created_at_utc, task_id"
            ).fetchall()
            return [_task_from_row(r[0], r[1], r[2]) for r in rows]

    def save_action(self, action: ActionRecord) -> None:
        with self.transaction():
            if self.fail_on_save_action:
                raise StatePersistenceError("Simulated save_action failure")
            if action.digest_scheme is None:
                prov = "v1_legacy_provenance"
                v2_json = None
            elif action.digest_scheme == JCS_V2_SCHEME:
                if (
                    action.v2_target_digest is None
                    or action.v2_arguments_digest is None
                    or action.v2_expected_effects_digest is None
                    or action.v2_action_digest is None
                ):
                    raise StatePersistenceError("V2 ActionRecord missing required V2 digest envelopes")
                prov = JCS_V2_SCHEME
                v2_json = json.dumps(
                    {
                        "operation_version": action.operation_version,
                        "target_freshness_ttl_ms": action.target_freshness_ttl_ms,
                        "target_digest": action.v2_target_digest.to_dict(),
                        "arguments_digest": action.v2_arguments_digest.to_dict(),
                        "expected_effects_digest": action.v2_expected_effects_digest.to_dict(),
                        "action_digest": action.v2_action_digest.to_dict(),
                    },
                    sort_keys=True,
                )
            else:
                raise StatePersistenceError(f"Unsupported ActionRecord digest_scheme: {action.digest_scheme!r}")
            try:
                self._conn.execute(
                    """
                    INSERT INTO actions (action_id, task_id, sequence_index, state, active_permission_decision_id, payload_json, schema_provenance, v2_envelopes_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(action_id) DO UPDATE SET
                        state = excluded.state,
                        active_permission_decision_id = excluded.active_permission_decision_id,
                        payload_json = excluded.payload_json,
                        schema_provenance = excluded.schema_provenance,
                        v2_envelopes_json = excluded.v2_envelopes_json
                    """,
                    (
                        action.action_id,
                        action.task_id,
                        action.sequence_index,
                        action.state.value,
                        action.active_permission_decision_id,
                        _action_to_json(action),
                        prov,
                        v2_json,
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(f"Failed to save action {action.action_id}: {exc}") from exc

    def get_action(self, action_id: str) -> Optional[ActionRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, schema_provenance, v2_envelopes_json FROM actions WHERE action_id = ?",
                (action_id,),
            ).fetchone()
            return _action_from_row(row[0], row[1], row[2]) if row else None

    def list_actions(self, task_id: str) -> Sequence[ActionRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json, schema_provenance, v2_envelopes_json FROM actions WHERE task_id = ? ORDER BY sequence_index ASC",
                (task_id,),
            ).fetchall()
            return [_action_from_row(r[0], r[1], r[2]) for r in rows]

    def migrate_legacy_v1_provenance(self, *, _fail_after_tasks: bool = False) -> Dict[str, int]:
        """Transactional, idempotent, restart-safe backfill of explicit V1 provenance markers."""
        mig_id = "v1_provenance_backfill_v1"
        with self.transaction():
            existing = self._conn.execute(
                "SELECT status FROM provenance_migrations WHERE migration_id = ?",
                (mig_id,),
            ).fetchone()
            null_tasks = self._conn.execute(
                "SELECT task_id, payload_json, v2_task_envelope_json FROM tasks WHERE schema_provenance IS NULL"
            ).fetchall()
            null_actions = self._conn.execute(
                "SELECT action_id, payload_json, v2_envelopes_json FROM actions WHERE schema_provenance IS NULL"
            ).fetchall()
            if existing and existing[0] == "completed" and not null_tasks and not null_actions:
                return {"tasks_migrated": 0, "actions_migrated": 0, "already_completed": 1}

            now = utc_now_iso()
            self._conn.execute(
                """
                INSERT INTO provenance_migrations (migration_id, status, started_at_utc, completed_at_utc)
                VALUES (?, 'in_progress', ?, NULL)
                ON CONFLICT(migration_id) DO UPDATE SET
                    status = 'in_progress',
                    started_at_utc = excluded.started_at_utc,
                    completed_at_utc = NULL
                """,
                (mig_id, now),
            )
            for tid, pjson, v2_env in null_tasks:
                if v2_env is not None or "digest_scheme" in json.loads(pjson):
                    raise StatePersistenceError(f"Conflicting V2 metadata in unmigrated task {tid}")
            for aid, pjson, v2_env in null_actions:
                if v2_env is not None or "digest_scheme" in json.loads(pjson):
                    raise StatePersistenceError(f"Conflicting V2 metadata in unmigrated action {aid}")

            t_cnt = self._conn.execute(
                "UPDATE tasks SET schema_provenance = 'v1_legacy_provenance' WHERE schema_provenance IS NULL"
            ).rowcount
            if _fail_after_tasks:
                raise StatePersistenceError("Simulated interruption after tasks provenance migration")
            a_cnt = self._conn.execute(
                "UPDATE actions SET schema_provenance = 'v1_legacy_provenance' WHERE schema_provenance IS NULL"
            ).rowcount
            self._conn.execute(
                "UPDATE provenance_migrations SET status = 'completed', completed_at_utc = ? WHERE migration_id = ?",
                (utc_now_iso(), mig_id),
            )
            return {"tasks_migrated": int(t_cnt), "actions_migrated": int(a_cnt), "already_completed": 0}

    def create_native_approval_challenge(
        self, challenge: NativeApprovalChallenge
    ) -> None:
        """Persist a challenge and invalidate any older pending task challenge."""
        with self.transaction():
            self._conn.execute(
                "UPDATE native_approval_challenges SET state = ? "
                "WHERE task_id = ? AND state = ?",
                (
                    ApprovalChallengeState.SUPERSEDED.value,
                    challenge.task_id,
                    ApprovalChallengeState.PENDING.value,
                ),
            )
            self._conn.execute(
                """INSERT INTO native_approval_challenges (
                    challenge_id, proposal_id, task_id, plan_digest, principal_id,
                    nonce, created_at_utc, expires_at_utc, state, decision,
                    decided_at_utc, version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    challenge.challenge_id,
                    challenge.proposal_id,
                    challenge.task_id,
                    challenge.plan_digest,
                    challenge.principal_id,
                    challenge.nonce,
                    challenge.created_at_utc,
                    challenge.expires_at_utc,
                    challenge.state.value,
                    challenge.decision,
                    challenge.decided_at_utc,
                    challenge.version,
                ),
            )

    def consume_native_review_intent(
        self, *, nonce: str, task_id: str, consumed_at_utc: str
    ) -> bool:
        """Persistently reject replayed native task-selection requests."""
        with self.transaction():
            cutoff = (
                datetime.fromisoformat(consumed_at_utc).astimezone(timezone.utc)
                - timedelta(days=7)
            ).isoformat()
            self._conn.execute(
                "DELETE FROM native_review_intents WHERE consumed_at_utc < ?",
                (cutoff,),
            )
            try:
                self._conn.execute(
                    "INSERT INTO native_review_intents (nonce, task_id, consumed_at_utc) VALUES (?, ?, ?)",
                    (nonce, task_id, consumed_at_utc),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def get_native_approval_challenge(
        self, challenge_id: str
    ) -> Optional[NativeApprovalChallenge]:
        with self._lock:
            row = self._conn.execute(
                """SELECT challenge_id, proposal_id, task_id, plan_digest,
                    principal_id, nonce, created_at_utc, expires_at_utc, state,
                    decision, decided_at_utc, version
                    FROM native_approval_challenges WHERE challenge_id = ?""",
                (challenge_id,),
            ).fetchone()
        return self._native_challenge_from_row(row) if row else None

    def get_approved_native_challenge(
        self, *, task_id: str, plan_digest: str, principal_id: str
    ) -> Optional[NativeApprovalChallenge]:
        """Find durable explicit approval evidence matching one task plan/principal."""
        with self._lock:
            row = self._conn.execute(
                """SELECT challenge_id, proposal_id, task_id, plan_digest,
                    principal_id, nonce, created_at_utc, expires_at_utc, state,
                    decision, decided_at_utc, version
                    FROM native_approval_challenges
                    WHERE task_id = ? AND plan_digest = ? AND principal_id = ?
                      AND state = ? AND decision = 'approve'
                    ORDER BY decided_at_utc DESC LIMIT 1""",
                (
                    task_id, plan_digest, principal_id,
                    ApprovalChallengeState.APPROVED.value,
                ),
            ).fetchone()
        return self._native_challenge_from_row(row) if row else None

    @staticmethod
    def _native_challenge_from_row(row) -> NativeApprovalChallenge:
        return NativeApprovalChallenge(
            challenge_id=row[0], proposal_id=row[1], task_id=row[2],
            plan_digest=row[3], principal_id=row[4], nonce=row[5],
            created_at_utc=row[6], expires_at_utc=row[7],
            state=ApprovalChallengeState(row[8]), decision=row[9],
            decided_at_utc=row[10], version=row[11],
        )

    def consume_native_approval_challenge(
        self,
        *,
        challenge_id: str,
        proposal_id: str,
        task_id: str,
        plan_digest: str,
        principal_id: str,
        nonce: str,
        expires_at_utc: str,
        decision: str,
        now_utc: str,
    ) -> bool:
        """Atomically consume a matching, unexpired, one-time challenge."""
        if decision not in {"approve", "deny", "cancel"}:
            return False
        target_state = {
            "approve": ApprovalChallengeState.APPROVED,
            "deny": ApprovalChallengeState.DENIED,
            "cancel": ApprovalChallengeState.CANCELLED,
        }[decision]
        with self.transaction():
            cursor = self._conn.execute(
                """UPDATE native_approval_challenges
                   SET state = ?, decision = ?, decided_at_utc = ?
                   WHERE challenge_id = ? AND proposal_id = ? AND task_id = ?
                     AND plan_digest = ? AND principal_id = ? AND nonce = ?
                     AND expires_at_utc = ? AND state = ? AND expires_at_utc > ?""",
                (
                    target_state.value, decision, now_utc, challenge_id,
                    proposal_id, task_id, plan_digest, principal_id, nonce,
                    expires_at_utc,
                    ApprovalChallengeState.PENDING.value, now_utc,
                ),
            )
            if cursor.rowcount == 0:
                self._conn.execute(
                    """UPDATE native_approval_challenges SET state = ?
                       WHERE challenge_id = ? AND state = ? AND expires_at_utc <= ?""",
                    (
                        ApprovalChallengeState.EXPIRED.value, challenge_id,
                        ApprovalChallengeState.PENDING.value, now_utc,
                    ),
                )
                return False
            return True

    def save_attempt(self, attempt: AttemptRecord) -> None:
        with self.transaction():
            try:
                self._conn.execute(
                    """
                    INSERT INTO attempts (attempt_id, action_id, task_id, attempt_number, state, permission_decision_id, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(attempt_id) DO UPDATE SET
                        state = excluded.state,
                        payload_json = excluded.payload_json
                    """,
                    (
                        attempt.attempt_id,
                        attempt.action_id,
                        attempt.task_id,
                        attempt.attempt_number,
                        attempt.state.value,
                        attempt.permission_decision_id,
                        _attempt_to_json(attempt),
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(f"Failed to save attempt {attempt.attempt_id}: {exc}") from exc

    def get_attempt(self, attempt_id: str) -> Optional[AttemptRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM attempts WHERE attempt_id = ?", (attempt_id,)
            ).fetchone()
            return _attempt_from_json(row[0]) if row else None

    def list_attempts(self, action_id: str) -> Sequence[AttemptRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM attempts WHERE action_id = ? ORDER BY attempt_number ASC, rowid ASC",
                (action_id,),
            ).fetchall()
            return [_attempt_from_json(r[0]) for r in rows]

    def save_execution_result(self, result: ExecutionResult) -> None:
        with self.transaction():
            try:
                self._conn.execute(
                    """
                    INSERT INTO execution_results (execution_result_id, attempt_id, action_id, task_id, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(execution_result_id) DO UPDATE SET
                        payload_json = excluded.payload_json
                    """,
                    (
                        result.execution_result_id,
                        result.attempt_id,
                        result.action_id,
                        result.task_id,
                        _exec_result_to_json(result),
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(
                    f"Failed to save execution_result {result.execution_result_id}: {exc}"
                ) from exc

    def get_execution_result(self, execution_result_id: str) -> Optional[ExecutionResult]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM execution_results WHERE execution_result_id = ?",
                (execution_result_id,),
            ).fetchone()
            return _exec_result_from_json(row[0]) if row else None

    def save_observation(self, observation: ObservationRecord) -> None:
        with self.transaction():
            try:
                self._conn.execute(
                    """
                    INSERT INTO observations (observation_id, task_id, action_id, attempt_id, preflight_check_id, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(observation_id) DO UPDATE SET
                        payload_json = excluded.payload_json
                    """,
                    (
                        observation.observation_id,
                        observation.task_id,
                        observation.action_id,
                        observation.attempt_id,
                        observation.preflight_check_id,
                        _observation_to_json(observation),
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(
                    f"Failed to save observation {observation.observation_id}: {exc}"
                ) from exc

    def get_observation(self, observation_id: str) -> Optional[ObservationRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM observations WHERE observation_id = ?",
                (observation_id,),
            ).fetchone()
            return _observation_from_json(row[0]) if row else None

    def save_verification(self, verification: VerificationRecord) -> None:
        with self.transaction():
            try:
                self._conn.execute(
                    """
                    INSERT INTO verifications (verification_id, task_id, action_id, attempt_id, preflight_check_id, outcome, phase, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(verification_id) DO UPDATE SET
                        payload_json = excluded.payload_json
                    """,
                    (
                        verification.verification_id,
                        verification.task_id,
                        verification.action_id,
                        verification.attempt_id,
                        verification.preflight_check_id,
                        verification.outcome.value,
                        verification.phase.value,
                        _verification_to_json(verification),
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(
                    f"Failed to save verification {verification.verification_id}: {exc}"
                ) from exc

    def get_verification(self, verification_id: str) -> Optional[VerificationRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM verifications WHERE verification_id = ?",
                (verification_id,),
            ).fetchone()
            return _verification_from_json(row[0]) if row else None

    # -- AuditOutboxPort -----------------------------------------------------

    def append(self, event: JarvisLifecycleEvent) -> None:
        with self.transaction():
            if self.fail_on_audit_append:
                raise AuditPersistenceError("Simulated SQLite audit append failure")
            try:
                self._conn.execute(
                    """
                    INSERT INTO audit_events (
                        event_id, task_id, trace_id, correlation_id,
                        event_type, timestamp_utc, action_id, attempt_id, payload_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        event.task_id,
                        event.trace_id,
                        event.correlation_id,
                        event.event_type,
                        event.timestamp_utc,
                        event.action_id,
                        event.attempt_id,
                        json.dumps(unfreeze_json_value(event.payload), sort_keys=True),
                    ),
                )
            except sqlite3.Error as exc:
                raise AuditPersistenceError(
                    f"Failed to persist audit event {event.event_id}: {exc}"
                ) from exc

    def list_events(self, task_id: str) -> List[JarvisLifecycleEvent]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT event_id, event_type, task_id, trace_id, correlation_id,
                       timestamp_utc, action_id, attempt_id, payload_json
                FROM audit_events
                WHERE task_id = ?
                ORDER BY seq ASC
                """,
                (task_id,),
            ).fetchall()
            return [
                JarvisLifecycleEvent(
                    event_id=r[0],
                    event_type=r[1],
                    task_id=r[2],
                    trace_id=r[3],
                    correlation_id=r[4],
                    timestamp_utc=r[5],
                    action_id=r[6],
                    attempt_id=r[7],
                    payload=json.loads(r[8]),
                )
                for r in rows
            ]

    # -- Authorization persistence ------------------------------------------

    def save_permission_decision(
        self, decision: PermissionDecision, grant_state: PermissionGrantState
    ) -> None:
        with self.transaction():
            try:
                self._conn.execute(
                    """
                    INSERT INTO permission_decisions (
                        permission_decision_id, permission_request_id, task_id, action_id,
                        outcome, bound_plan_digest, expires_at_utc, key_id, hmac_signature, payload_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        decision.permission_decision_id,
                        decision.permission_request_id,
                        decision.task_id,
                        decision.action_id,
                        decision.outcome.value,
                        decision.bound_plan_digest,
                        decision.expires_at_utc,
                        decision.key_id,
                        decision.hmac_signature,
                        _permission_decision_to_json(decision),
                    ),
                )
                self._conn.execute(
                    """
                    INSERT INTO permission_grants (
                        permission_decision_id, uses_remaining, revoked_at_utc,
                        revocation_reason, payload_json
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        grant_state.permission_decision_id,
                        grant_state.uses_remaining,
                        grant_state.revoked_at_utc,
                        grant_state.revocation_reason,
                        _grant_state_to_json(grant_state),
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(
                    f"Failed to persist PermissionDecision {decision.permission_decision_id}: {exc}"
                ) from exc

    def get_permission_decision(
        self, permission_decision_id: str
    ) -> Optional[PermissionDecision]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM permission_decisions WHERE permission_decision_id = ?",
                (permission_decision_id,),
            ).fetchone()
            if row is None:
                return None
            try:
                return _permission_decision_from_json(row[0])
            except Exception as exc:
                raise StatePersistenceError(
                    f"Corrupted PermissionDecision {permission_decision_id}: {exc}"
                ) from exc

    def get_grant_state(
        self, permission_decision_id: str
    ) -> Optional[PermissionGrantState]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM permission_grants WHERE permission_decision_id = ?",
                (permission_decision_id,),
            ).fetchone()
            if row is None:
                return None
            try:
                return _grant_state_from_json(row[0])
            except Exception as exc:
                raise StatePersistenceError(
                    f"Corrupted PermissionGrantState {permission_decision_id}: {exc}"
                ) from exc

    def save_grant_state(self, grant_state: PermissionGrantState) -> None:
        with self.transaction():
            try:
                cur = self._conn.execute(
                    """
                    UPDATE permission_grants
                    SET uses_remaining = ?,
                        revoked_at_utc = ?,
                        revocation_reason = ?,
                        payload_json = ?
                    WHERE permission_decision_id = ?
                    """,
                    (
                        grant_state.uses_remaining,
                        grant_state.revoked_at_utc,
                        grant_state.revocation_reason,
                        _grant_state_to_json(grant_state),
                        grant_state.permission_decision_id,
                    ),
                )
                if cur.rowcount != 1:
                    raise StatePersistenceError(
                        f"Missing PermissionGrantState for {grant_state.permission_decision_id}"
                    )
            except sqlite3.Error as exc:
                raise StatePersistenceError(
                    f"Failed to update PermissionGrantState {grant_state.permission_decision_id}: {exc}"
                ) from exc

    # -- EvidenceStorePort ---------------------------------------------------

    def put(
        self,
        data: bytes,
        *,
        media_type: str,
        source_identity: str,
        source_trust: EvidenceSourceTrust,
        sensitivity: SensitivityClass = SensitivityClass.INTERNAL,
        retention_ttl_seconds: Optional[int] = None,
    ) -> EvidenceRef:
        evidence_id = f"ev-{uuid.uuid4().hex[:12]}"
        digest = f"sha256:{hashlib.sha256(data).hexdigest()}"
        captured_at = utc_now_iso()
        ref = EvidenceRef(
            evidence_id=evidence_id,
            content_hash=digest,
            media_type=media_type,
            byte_length=len(data),
            captured_at_utc=captured_at,
            source_identity=source_identity,
            source_trust=source_trust,
            sensitivity=sensitivity,
            retention_ttl_seconds=retention_ttl_seconds,
        )
        metadata_json = json.dumps(_evidence_to_dict(ref), sort_keys=True)
        with self.transaction():
            try:
                self._conn.execute(
                    """
                    INSERT INTO evidence_blobs (
                        evidence_id, content_hash, media_type, byte_length,
                        captured_at_utc, source_identity, source_trust,
                        sensitivity, retention_ttl_seconds, payload_blob, metadata_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ref.evidence_id,
                        ref.content_hash,
                        ref.media_type,
                        ref.byte_length,
                        ref.captured_at_utc,
                        ref.source_identity,
                        ref.source_trust.value,
                        ref.sensitivity.value,
                        ref.retention_ttl_seconds,
                        sqlite3.Binary(data),
                        metadata_json,
                    ),
                )
            except sqlite3.Error as exc:
                raise StatePersistenceError(
                    f"Failed to store evidence {ref.evidence_id}: {exc}"
                ) from exc
        return ref

    def get_evidence_ref(self, evidence_id: str) -> Optional[EvidenceRef]:
        with self._lock:
            row = self._conn.execute(
                "SELECT metadata_json FROM evidence_blobs WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                return None
            return _evidence_from_dict(json.loads(row[0]))

    def get(
        self, ref: EvidenceRef, *, now_utc: Optional[str] = None
    ) -> bytes:
        with self._lock:
            row = self._conn.execute(
                "SELECT content_hash, byte_length, captured_at_utc, retention_ttl_seconds, payload_blob "
                "FROM evidence_blobs WHERE evidence_id = ?",
                (ref.evidence_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Evidence '{ref.evidence_id}' not found")
            stored_hash, stored_len, captured_at_utc, stored_ttl, blob = row
            data = bytes(blob)
            if stored_hash != ref.content_hash or stored_len != len(data):
                raise ValueError(
                    f"Evidence metadata mismatch for '{ref.evidence_id}'"
                )
            actual_hash = f"sha256:{hashlib.sha256(data).hexdigest()}"
            if actual_hash != ref.content_hash:
                raise ValueError(
                    f"Evidence integrity mismatch for '{ref.evidence_id}': "
                    f"expected {ref.content_hash}, got {actual_hash}"
                )
            effective_ttl = stored_ttl if stored_ttl is not None else ref.retention_ttl_seconds
            if effective_ttl is not None:
                now_dt = (
                    datetime.fromisoformat(now_utc)
                    if now_utc is not None
                    else datetime.now(timezone.utc)
                )
                if now_dt.tzinfo is None:
                    now_dt = now_dt.replace(tzinfo=timezone.utc)
                cap_dt = datetime.fromisoformat(captured_at_utc)
                if cap_dt.tzinfo is None:
                    cap_dt = cap_dt.replace(tzinfo=timezone.utc)
                if now_dt >= cap_dt + timedelta(seconds=int(effective_ttl)):
                    raise EvidenceExpiredError(
                        f"Evidence '{ref.evidence_id}' expired at "
                        f"{(cap_dt + timedelta(seconds=int(effective_ttl))).isoformat()}"
                    )
            return data

    def prune_expired_evidence(self, *, now_utc: Optional[str] = None) -> int:
        """Delete expired evidence rows not protected by active/non-terminal actions."""
        now_dt = (
            datetime.fromisoformat(now_utc)
            if now_utc is not None
            else datetime.now(timezone.utc)
        )
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)

        with self.transaction():
            # Protect any evidence referenced by non-terminal actions
            protected_ids: set[str] = set()
            obs_rows = self._conn.execute(
                """
                SELECT o.payload_json
                FROM observations o
                JOIN actions a ON o.action_id = a.action_id
                WHERE a.state IN ('proposed', 'authorized', 'executing', 'observed', 'reconciliation_required')
                """
            ).fetchall()
            for (obs_json,) in obs_rows:
                obs_data = json.loads(obs_json)
                for ev in obs_data.get("evidence_refs") or ():
                    if isinstance(ev, dict) and ev.get("evidence_id"):
                        protected_ids.add(str(ev["evidence_id"]))

            candidates = self._conn.execute(
                """
                SELECT evidence_id, captured_at_utc, retention_ttl_seconds
                FROM evidence_blobs
                WHERE retention_ttl_seconds IS NOT NULL
                """
            ).fetchall()
            to_delete: list[str] = []
            for ev_id, cap_str, ttl in candidates:
                if ev_id in protected_ids:
                    continue
                cap_dt = datetime.fromisoformat(cap_str)
                if cap_dt.tzinfo is None:
                    cap_dt = cap_dt.replace(tzinfo=timezone.utc)
                if now_dt >= cap_dt + timedelta(seconds=int(ttl)):
                    to_delete.append(ev_id)

            for ev_id in to_delete:
                self._conn.execute(
                    "DELETE FROM evidence_blobs WHERE evidence_id = ?", (ev_id,)
                )
            return len(to_delete)


class SqliteApprovalProvider:
    """Durable ApprovalProviderPort backed by SqliteJarvisStore."""

    def __init__(
        self,
        store: SqliteJarvisStore,
        *,
        signing_key: Optional[bytes] = None,
        key_provider: Optional[SigningKeyProviderPort] = None,
        auto_outcome: ApprovalOutcome = ApprovalOutcome.APPROVED,
        principal: str = "user:local-owner",
        principal_authenticated: bool = True,
        method: ApprovalMethod = ApprovalMethod.INTERACTIVE_USER,
        reauth_verified: bool = False,
    ) -> None:
        from jarvis_core.adapters.fake import InMemorySigningKeyProvider

        self._store = store
        if key_provider is not None:
            self._key_provider: SigningKeyProviderPort = key_provider
        elif signing_key is not None:
            self._key_provider = InMemorySigningKeyProvider(signing_key)
        else:
            raise ValueError("Either key_provider or signing_key must be provided")
        self.auto_outcome = auto_outcome
        self.principal = principal
        self.principal_authenticated = principal_authenticated
        self.method = method
        self.reauth_verified = reauth_verified

    def request_approval(self, request: PermissionRequest) -> PermissionDecision:
        active_key = self._key_provider.get_active_signing_key()
        raw = PermissionDecision(
            permission_decision_id=f"pdec-{uuid.uuid4().hex[:12]}",
            permission_request_id=request.permission_request_id,
            task_id=request.task_id,
            action_id=request.action_id,
            outcome=self.auto_outcome,
            bound_plan_digest=request.scope.plan_digest,
            approving_principal=self.principal,
            principal_authenticated=self.principal_authenticated,
            approval_method=self.method,
            decided_at_utc=utc_now_iso(),
            expires_at_utc=request.expires_at_utc,
            one_time=request.scope.one_time,
            max_uses=request.scope.max_uses,
            reauth_verified=self.reauth_verified,
            key_id=active_key.key_id,
        )
        signed = sign_decision(raw, active_key.secret, key_id=active_key.key_id)
        grant_state = PermissionGrantState(
            permission_decision_id=signed.permission_decision_id,
            uses_remaining=(
                signed.max_uses if signed.outcome == ApprovalOutcome.APPROVED else 0
            ),
        )
        self._store.save_permission_decision(signed, grant_state)
        return signed

    def get_grant_state(
        self, permission_decision_id: str
    ) -> Optional[PermissionGrantState]:
        return self._store.get_grant_state(permission_decision_id)

    def consume_atomically(
        self,
        decision: PermissionDecision,
        *,
        attempt_id: str,
        now_utc: str,
    ) -> PermissionGrantState:
        with self._store.transaction():
            stored_decision = self._store.get_permission_decision(
                decision.permission_decision_id
            )
            if stored_decision is None:
                raise KeyError(
                    f"Unknown permission_decision_id: {decision.permission_decision_id}"
                )
            if stored_decision.hmac_signature != decision.hmac_signature:
                raise RuntimeError("PermissionDecision signature mismatch against durable store")
            state = self._store.get_grant_state(decision.permission_decision_id)
            if state is None:
                raise KeyError(
                    f"Missing grant state for: {decision.permission_decision_id}"
                )
            if state.revoked_at_utc is not None:
                raise RuntimeError("PermissionDecision has been revoked")
            if state.uses_remaining <= 0:
                raise RuntimeError("PermissionDecision has no remaining uses")
            now_dt = datetime.fromisoformat(now_utc)
            exp_dt = datetime.fromisoformat(stored_decision.expires_at_utc)
            if now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=timezone.utc)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if now_dt >= exp_dt:
                raise RuntimeError("PermissionDecision has expired")

            updated = replace(
                state,
                uses_remaining=state.uses_remaining - 1,
                consumed_attempt_ids=state.consumed_attempt_ids + (attempt_id,),
            )
            self._store.save_grant_state(updated)
            return updated

    def revoke(
        self, permission_decision_id: str, *, reason: str
    ) -> PermissionGrantState:
        with self._store.transaction():
            state = self._store.get_grant_state(permission_decision_id)
            if state is None:
                raise KeyError(
                    f"Unknown permission_decision_id: {permission_decision_id}"
                )
            if state.revoked_at_utc is not None:
                return state
            updated = replace(
                state,
                revoked_at_utc=utc_now_iso(),
                revocation_reason=reason,
            )
            self._store.save_grant_state(updated)
            return updated
