"""Deterministic fake adapter, independent observer, and in-memory stores for testing."""

from __future__ import annotations

import hashlib
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterator, List, Optional, Sequence

from jarvis_core.contracts.action import ActionRecord
from jarvis_core.contracts.attempt import AttemptRecord
from jarvis_core.contracts.common import (
    EvidenceExpiredError,
    EvidenceRef,
    EvidenceSourceTrust,
    FailureCategory,
    SensitivityClass,
    utc_now_iso,
)
from jarvis_core.contracts.execution import ExecutionResult, ReportedEffect
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.contracts.permission import (
    ApprovalMethod,
    ApprovalOutcome,
    KeyStatus,
    PermissionDecision,
    PermissionGrantState,
    PermissionRequest,
    SigningKeyMaterial,
)
from jarvis_core.contracts.target import TargetIdentity
from jarvis_core.contracts.task import TaskRecord
from jarvis_core.contracts.verification import VerificationRecord
from jarvis_core.lifecycle.coordinator import (
    AdapterCrashOrTimeoutError,
    TargetResolutionError,
)
from jarvis_core.lifecycle.policy import sign_decision
from jarvis_core.ports.executor import SigningKeyProviderPort


class InMemoryEvidenceStore:
    """Controlled evidence store that verifies SHA-256 integrity on every read."""

    def __init__(self) -> None:
        self._blobs: Dict[str, bytes] = {}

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
        self._blobs[evidence_id] = data
        return EvidenceRef(
            evidence_id=evidence_id,
            content_hash=digest,
            media_type=media_type,
            byte_length=len(data),
            captured_at_utc=utc_now_iso(),
            source_identity=source_identity,
            source_trust=source_trust,
            sensitivity=sensitivity,
            retention_ttl_seconds=retention_ttl_seconds,
        )

    def tamper_blob_for_test(self, evidence_id: str, new_data: bytes) -> None:
        self._blobs[evidence_id] = new_data

    def get(self, ref: EvidenceRef) -> bytes:
        if ref.evidence_id not in self._blobs:
            raise KeyError(f"Evidence '{ref.evidence_id}' not found")
        data = self._blobs[ref.evidence_id]
        actual = f"sha256:{hashlib.sha256(data).hexdigest()}"
        if actual != ref.content_hash:
            raise ValueError(
                f"Evidence integrity mismatch for '{ref.evidence_id}': "
                f"expected {ref.content_hash}, got {actual}"
            )
        if ref.retention_ttl_seconds is not None:
            captured_dt = datetime.fromisoformat(ref.captured_at_utc)
            if captured_dt.tzinfo is None:
                captured_dt = captured_dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) >= captured_dt + timedelta(
                seconds=ref.retention_ttl_seconds
            ):
                raise EvidenceExpiredError(
                    f"Evidence '{ref.evidence_id}' has expired"
                )
        return data


class InMemorySigningKeyProvider:
    """Development/test-only in-memory SigningKeyProviderPort with rotation & revocation.

    NOT for production key storage; production deployments must back
    SigningKeyProviderPort with an OS keychain / HSM.
    """

    def __init__(self, initial_secret: bytes, *, key_id: str = "legacy-default") -> None:
        self._lock = threading.Lock()
        self._keys: Dict[str, SigningKeyMaterial] = {
            key_id: SigningKeyMaterial(
                key_id=key_id,
                secret=initial_secret,
                status=KeyStatus.ACTIVE,
                created_at_utc=utc_now_iso(),
            )
        }
        self._active_key_id = key_id

    def get_active_signing_key(self) -> SigningKeyMaterial:
        with self._lock:
            mat = self._keys.get(self._active_key_id)
            if mat is None or mat.status != KeyStatus.ACTIVE:
                raise RuntimeError("No active signing key available")
            return mat

    def get_verification_key(self, key_id: str) -> Optional[SigningKeyMaterial]:
        with self._lock:
            return self._keys.get(key_id)

    def rotate_key(self, new_secret: bytes, *, new_key_id: str) -> SigningKeyMaterial:
        with self._lock:
            if new_key_id in self._keys:
                raise ValueError(f"Key '{new_key_id}' already exists")
            old = self._keys.get(self._active_key_id)
            if old is not None and old.status == KeyStatus.ACTIVE:
                self._keys[self._active_key_id] = replace(old, status=KeyStatus.RETIRED)
            new_mat = SigningKeyMaterial(
                key_id=new_key_id,
                secret=new_secret,
                status=KeyStatus.ACTIVE,
                created_at_utc=utc_now_iso(),
            )
            self._keys[new_key_id] = new_mat
            self._active_key_id = new_key_id
            return new_mat

    def retire_key(self, key_id: str) -> None:
        with self._lock:
            mat = self._keys[key_id]
            self._keys[key_id] = replace(mat, status=KeyStatus.RETIRED)

    def revoke_key(self, key_id: str) -> None:
        with self._lock:
            mat = self._keys[key_id]
            self._keys[key_id] = replace(mat, status=KeyStatus.REVOKED)


class InMemoryApprovalProvider:
    """Protected approval store with HMAC signing and atomic one-time consumption."""

    def __init__(
        self,
        *,
        signing_key: Optional[bytes] = None,
        key_provider: Optional[SigningKeyProviderPort] = None,
        auto_outcome: ApprovalOutcome = ApprovalOutcome.APPROVED,
        principal: str = "user:local-owner",
        principal_authenticated: bool = True,
        method: ApprovalMethod = ApprovalMethod.INTERACTIVE_USER,
        reauth_verified: bool = False,
    ) -> None:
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
        self._lock = threading.Lock()
        self._grants: Dict[str, PermissionGrantState] = {}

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
        with self._lock:
            self._grants[signed.permission_decision_id] = PermissionGrantState(
                permission_decision_id=signed.permission_decision_id,
                uses_remaining=signed.max_uses if signed.outcome == ApprovalOutcome.APPROVED else 0,
            )
        return signed

    def get_grant_state(self, permission_decision_id: str) -> Optional[PermissionGrantState]:
        with self._lock:
            return self._grants.get(permission_decision_id)

    def consume_atomically(
        self,
        decision: PermissionDecision,
        *,
        attempt_id: str,
        now_utc: str,
    ) -> PermissionGrantState:
        with self._lock:
            state = self._grants.get(decision.permission_decision_id)
            if state is None:
                raise KeyError(f"Unknown permission_decision_id: {decision.permission_decision_id}")
            if state.revoked_at_utc is not None:
                raise RuntimeError("PermissionDecision has been revoked")
            if state.uses_remaining <= 0:
                raise RuntimeError("PermissionDecision has no remaining uses")
            now_dt = datetime.fromisoformat(now_utc)
            exp_dt = datetime.fromisoformat(decision.expires_at_utc)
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
            self._grants[decision.permission_decision_id] = updated
            return updated

    def revoke(self, permission_decision_id: str, *, reason: str) -> PermissionGrantState:
        with self._lock:
            state = self._grants[permission_decision_id]
            if state.revoked_at_utc is not None:
                return state
            updated = replace(
                state,
                revoked_at_utc=utc_now_iso(),
                revocation_reason=reason,
            )
            self._grants[permission_decision_id] = updated
            return updated


class InMemoryTaskStateStore:
    """In-memory TaskStateStorePort for prototype and conformance testing."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tasks: Dict[str, TaskRecord] = {}
        self._actions: Dict[str, ActionRecord] = {}
        self._attempts: Dict[str, AttemptRecord] = {}
        self._results: Dict[str, ExecutionResult] = {}
        self._observations: Dict[str, ObservationRecord] = {}
        self._verifications: Dict[str, VerificationRecord] = {}

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """In-memory transaction boundary with snapshot rollback on exception."""
        with self._lock:
            snapshot = (
                self._tasks.copy(),
                self._actions.copy(),
                self._attempts.copy(),
                self._results.copy(),
                self._observations.copy(),
                self._verifications.copy(),
            )
            try:
                yield
            except BaseException:
                (
                    self._tasks,
                    self._actions,
                    self._attempts,
                    self._results,
                    self._observations,
                    self._verifications,
                ) = snapshot
                raise

    def save_task(self, task: TaskRecord) -> None:
        self._tasks[task.task_id] = task

    def get_task(self, task_id: str) -> Optional[TaskRecord]:
        return self._tasks.get(task_id)

    def save_action(self, action: ActionRecord) -> None:
        self._actions[action.action_id] = action

    def get_action(self, action_id: str) -> Optional[ActionRecord]:
        return self._actions.get(action_id)

    def list_actions(self, task_id: str) -> Sequence[ActionRecord]:
        return sorted(
            (a for a in self._actions.values() if a.task_id == task_id),
            key=lambda a: a.sequence_index,
        )

    def save_attempt(self, attempt: AttemptRecord) -> None:
        self._attempts[attempt.attempt_id] = attempt

    def get_attempt(self, attempt_id: str) -> Optional[AttemptRecord]:
        return self._attempts.get(attempt_id)

    def list_attempts(self, action_id: str) -> Sequence[AttemptRecord]:
        return sorted(
            (a for a in self._attempts.values() if a.action_id == action_id),
            key=lambda a: a.attempt_number,
        )

    def save_execution_result(self, result: ExecutionResult) -> None:
        self._results[result.execution_result_id] = result

    def get_execution_result(self, execution_result_id: str) -> Optional[ExecutionResult]:
        return self._results.get(execution_result_id)

    def save_observation(self, observation: ObservationRecord) -> None:
        self._observations[observation.observation_id] = observation

    def get_observation(self, observation_id: str) -> Optional[ObservationRecord]:
        return self._observations.get(observation_id)

    def save_verification(self, verification: VerificationRecord) -> None:
        self._verifications[verification.verification_id] = verification

    def get_verification(self, verification_id: str) -> Optional[VerificationRecord]:
        return self._verifications.get(verification_id)


@dataclass
class FakeWorldState:
    """Shared simulated desktop/filesystem state observed independently."""

    files: Dict[str, bytes] = field(default_factory=dict)
    windows: Dict[str, bool] = field(default_factory=dict)
    controls: Dict[str, str] = field(default_factory=dict)


class FakeDesktopAdapter:
    """Fake DesktopExecutorPort with fault-injection modes."""

    adapter_id = "fake.desktop:1.0"
    adapter_namespace = "fake"

    def __init__(self, world: FakeWorldState) -> None:
        self.world = world
        self.fabricate_success: bool = False
        self.crash_after_apply: bool = False
        self.crash_before_apply: bool = False
        self.stale_target: bool = False
        self.return_stale_timestamp: bool = False
        self.ambiguous_target: bool = False
        self.allow_cancel: bool = True
        self.simulate_delay_seconds: float = 0.0
        self.apply_before_delay: bool = False
        self.execution_gate: Optional[threading.Event] = None
        self.late_completion_event: Optional[threading.Event] = None

    def resolve_target(self, target: TargetIdentity) -> TargetIdentity:
        if self.stale_target:
            raise TargetResolutionError(
                FailureCategory.TARGET_STALE, "Simulated stale target"
            )
        if self.ambiguous_target:
            raise TargetResolutionError(
                FailureCategory.TARGET_AMBIGUOUS, "Simulated ambiguous target (2 matches)"
            )
        resolved_ts = (
            "2020-01-01T00:00:00+00:00"
            if self.return_stale_timestamp
            else utc_now_iso()
        )
        return replace(
            target,
            generation=target.generation + 1,
            resolved_at_utc=resolved_ts,
        )

    def execute(self, action: ActionRecord, attempt: AttemptRecord) -> ExecutionResult:
        if self.crash_before_apply:
            raise AdapterCrashOrTimeoutError("Adapter crashed before applying effect")

        if self.apply_before_delay and not self.fabricate_success:
            self._apply_effect(action)

        if self.execution_gate is not None:
            self.execution_gate.wait(timeout=5.0)
        elif self.simulate_delay_seconds > 0:
            time.sleep(self.simulate_delay_seconds)

        if not self.apply_before_delay and not self.fabricate_success:
            self._apply_effect(action)

        if self.late_completion_event is not None:
            self.late_completion_event.set()

        if self.crash_after_apply:
            raise AdapterCrashOrTimeoutError(
                "Adapter crashed after applying effect before returning result"
            )

        return ExecutionResult(
            execution_result_id=f"exec-{uuid.uuid4().hex[:12]}",
            attempt_id=attempt.attempt_id,
            action_id=action.action_id,
            task_id=action.task_id,
            adapter_id=self.adapter_id,
            adapter_reported_success=True,
            reported_effects=(
                ReportedEffect(
                    description=f"Executed {action.operation}",
                    claimed_success=True,
                ),
            ),
            started_at_utc=attempt.started_at_utc or utc_now_iso(),
            ended_at_utc=utc_now_iso(),
            duration_ms=5,
            trace_id=action.trace_id,
        )

    def cancel(self, attempt_id: str) -> bool:
        return self.allow_cancel

    def _apply_effect(self, action: ActionRecord) -> None:
        loc = action.target.semantic_locator
        if action.operation == "fs.write":
            path = str(loc.get("path", ""))
            content = str(action.arguments.get("content", "")).encode("utf-8")
            self.world.files[path] = content
        elif action.operation == "ui.set_value":
            ctrl = str(loc.get("control_key", ""))
            self.world.controls[ctrl] = str(action.arguments.get("value", ""))
        elif action.operation == "ui.open_window":
            win = str(loc.get("window_key", ""))
            self.world.windows[win] = True


class FakeIndependentObserver:
    """Independent DesktopObserverPort reading FakeWorldState directly."""

    observer_id = "fake.independent.observer:1.0"
    observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

    def __init__(self, world: FakeWorldState, evidence_store: InMemoryEvidenceStore) -> None:
        self.world = world
        self.evidence_store = evidence_store
        self.unavailable: bool = False
        self.spoof_as_adapter_id: Optional[str] = None

    def observe(
        self,
        *,
        task_id: str,
        action: ActionRecord,
        attempt_id: Optional[str] = None,
        preflight_check_id: Optional[str] = None,
        trace_id: str,
    ) -> ObservationRecord:
        observer_id = self.spoof_as_adapter_id or self.observer_id
        if self.unavailable:
            return ObservationRecord(
                observation_id=f"obs-{uuid.uuid4().hex[:12]}",
                attempt_id=attempt_id,
                action_id=action.action_id,
                task_id=task_id,
                target_id=action.target.target_id,
                observer_id=observer_id,
                observer_trust=self.observer_trust,
                method=ObservationMethod.DIRECT_STATE_QUERY,
                is_direct=True,
                completeness=ObservationCompleteness.UNAVAILABLE,
                observed_at_utc=utc_now_iso(),
                freshness_ms=0,
                preflight_check_id=preflight_check_id,
                trace_id=trace_id,
            )

        loc = action.target.semantic_locator
        state: Dict[str, object] = {}
        refs: List[EvidenceRef] = []

        if "path" in loc:
            path = str(loc["path"])
            exists = path in self.world.files
            state["file_exists"] = exists
            if exists:
                data = self.world.files[path]
                state["content_sha256"] = f"sha256:{hashlib.sha256(data).hexdigest()}"
                refs.append(
                    self.evidence_store.put(
                        data,
                        media_type="application/octet-stream",
                        source_identity=observer_id,
                        source_trust=self.observer_trust,
                    )
                )
        if "window_key" in loc:
            win = str(loc["window_key"])
            state["window_exists"] = self.world.windows.get(win, False)
        if "control_key" in loc:
            ctrl = str(loc["control_key"])
            if ctrl in self.world.controls:
                state["control_value"] = self.world.controls[ctrl]

        return ObservationRecord(
            observation_id=f"obs-{uuid.uuid4().hex[:12]}",
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task_id,
            target_id=action.target.target_id,
            observer_id=observer_id,
            observer_trust=self.observer_trust,
            method=ObservationMethod.DIRECT_STATE_QUERY,
            is_direct=True,
            completeness=ObservationCompleteness.COMPLETE,
            observed_at_utc=utc_now_iso(),
            freshness_ms=1,
            structured_state=state,
            evidence_refs=tuple(refs),
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
        )
