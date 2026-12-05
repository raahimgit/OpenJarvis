"""Port interfaces (Protocols) for replaceable platform adapters and stores."""

from __future__ import annotations

from typing import ContextManager, Optional, Protocol, Sequence

from jarvis_core.contracts.action import ActionRecord
from jarvis_core.contracts.attempt import AttemptRecord
from jarvis_core.contracts.common import EvidenceRef, EvidenceSourceTrust, SensitivityClass
from jarvis_core.contracts.execution import ExecutionResult
from jarvis_core.contracts.observation import ObservationRecord
from jarvis_core.contracts.permission import (
    KeyStatus,
    PermissionDecision,
    PermissionGrantState,
    PermissionRequest,
    SigningKeyMaterial,
)
from jarvis_core.contracts.target import TargetIdentity
from jarvis_core.contracts.task import TaskRecord
from jarvis_core.contracts.verification import VerificationRecord


class DesktopExecutorPort(Protocol):
    """Replaceable platform adapter for executing desktop operations."""

    adapter_id: str
    adapter_namespace: str

    def resolve_target(self, target: TargetIdentity) -> TargetIdentity:
        """Re-resolve target freshness/generation or raise TargetResolutionError."""
        ...

    def execute(self, action: ActionRecord, attempt: AttemptRecord) -> ExecutionResult:
        """Execute one authorized action attempt."""
        ...

    def cancel(self, attempt_id: str) -> bool:
        """Best-effort cancellation of a running attempt; returns True if cancelled."""
        ...


class DesktopObserverPort(Protocol):
    """Independent observation port — must not rely on executor's self-reported claims."""

    observer_id: str
    observer_trust: EvidenceSourceTrust

    def observe(
        self,
        *,
        task_id: str,
        action: ActionRecord,
        attempt_id: Optional[str] = None,
        preflight_check_id: Optional[str] = None,
        trace_id: str,
    ) -> ObservationRecord:
        """Capture an independent observation of the target's actual state."""
        ...


class EvidenceStorePort(Protocol):
    """Controlled evidence store that verifies SHA-256 integrity on read."""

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
        """Store bytes and return an integrity-bound EvidenceRef."""
        ...

    def get(self, ref: EvidenceRef) -> bytes:
        """Retrieve bytes and verify SHA-256 content_hash; raise on mismatch or missing."""
        ...


class ApprovalProviderPort(Protocol):
    """Protected approval store & prompt provider with atomic consumption."""

    def request_approval(self, request: PermissionRequest) -> PermissionDecision:
        """Evaluate/prompt for approval and return a signed immutable PermissionDecision."""
        ...

    def get_grant_state(self, permission_decision_id: str) -> Optional[PermissionGrantState]:
        """Return current consumption/revocation state for a decision."""
        ...

    def consume_atomically(
        self,
        decision: PermissionDecision,
        *,
        attempt_id: str,
        now_utc: str,
    ) -> PermissionGrantState:
        """Atomically verify & decrement uses_remaining; raise if exhausted/revoked/expired."""
        ...

    def revoke(self, permission_decision_id: str, *, reason: str) -> PermissionGrantState:
        """Revoke an existing approval decision."""
        ...


class SigningKeyProviderPort(Protocol):
    """Port for managed HMAC signing & historical verification keys.

    Production implementations should back this with OS keychains / HSMs;
    plaintext keys must never be persisted in SQLite or exposed in logs/errors.
    """

    def get_active_signing_key(self) -> SigningKeyMaterial:
        """Return the active key used to sign new PermissionDecisions."""
        ...

    def get_verification_key(self, key_id: str) -> Optional[SigningKeyMaterial]:
        """Return key material (ACTIVE, RETIRED, or REVOKED) for *key_id*, or None if unknown."""
        ...


class TaskStateStorePort(Protocol):
    """Durable state store for tasks, actions, attempts, and lifecycle artifacts."""

    def transaction(self) -> ContextManager[None]: ...
    def save_task(self, task: TaskRecord) -> None: ...
    def get_task(self, task_id: str) -> Optional[TaskRecord]: ...
    def save_action(self, action: ActionRecord) -> None: ...
    def get_action(self, action_id: str) -> Optional[ActionRecord]: ...
    def list_actions(self, task_id: str) -> Sequence[ActionRecord]: ...
    def save_attempt(self, attempt: AttemptRecord) -> None: ...
    def get_attempt(self, attempt_id: str) -> Optional[AttemptRecord]: ...
    def list_attempts(self, action_id: str) -> Sequence[AttemptRecord]: ...
    def save_execution_result(self, result: ExecutionResult) -> None: ...
    def get_execution_result(self, execution_result_id: str) -> Optional[ExecutionResult]: ...
    def save_observation(self, observation: ObservationRecord) -> None: ...
    def get_observation(self, observation_id: str) -> Optional[ObservationRecord]: ...
    def save_verification(self, verification: VerificationRecord) -> None: ...
    def get_verification(self, verification_id: str) -> Optional[VerificationRecord]: ...
