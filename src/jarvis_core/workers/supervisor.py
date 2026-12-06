"""SupervisedWorkerExecutor — DesktopExecutorPort backed by isolated worker processes."""

from __future__ import annotations

import subprocess
import sys
import threading
import uuid
from dataclasses import replace
from typing import Dict, Optional, Sequence

from jarvis_core.contracts.action import ActionRecord
from jarvis_core.contracts.attempt import AttemptRecord
from jarvis_core.contracts.common import FailureCategory, utc_now_iso
from jarvis_core.contracts.execution import ExecutionResult
from jarvis_core.contracts.target import TargetIdentity
from jarvis_core.lifecycle.coordinator import (
    AdapterCrashOrTimeoutError,
    TargetResolutionError,
)
from jarvis_core.workers.process_supervisor import (
    MAX_IPC_STDERR_BYTES,
    ProcessExitStatus,
    ProcessSupervisorPort,
    SupervisedProcessHandle,
    WorkerContainmentError,
    get_default_process_supervisor,
)
from jarvis_core.workers.protocol import (
    MAX_IPC_MESSAGE_BYTES,
    WorkerExecuteRequest,
    WorkerProtocolError,
    parse_worker_response,
)


class SupervisedWorkerExecutor:
    """Executes actions in an isolated, killable worker subprocess."""

    adapter_id = "supervised.worker:1.0"
    adapter_namespace = "worker"

    def __init__(
        self,
        *,
        worker_cmd: Optional[Sequence[str]] = None,
        supervisor: Optional[ProcessSupervisorPort] = None,
        require_tree_containment: bool = True,
        stale_target: bool = False,
        ambiguous_target: bool = False,
    ) -> None:
        self._worker_cmd = (
            list(worker_cmd)
            if worker_cmd is not None
            else [sys.executable, "-m", "jarvis_core.workers.fake_worker"]
        )
        self._require_tree_containment = require_tree_containment
        self._supervisor: ProcessSupervisorPort = (
            supervisor
            or get_default_process_supervisor(
                require_tree_containment=require_tree_containment
            )
        )
        self._lock = threading.Lock()
        self._active: Dict[str, SupervisedProcessHandle] = {}
        self._history: Dict[str, ProcessExitStatus] = {}
        self.stale_target = stale_target
        self.ambiguous_target = ambiguous_target

    def get_exit_status(self, attempt_id: str) -> Optional[ProcessExitStatus]:
        with self._lock:
            return self._history.get(attempt_id)

    def active_pids(self) -> Dict[str, int]:
        with self._lock:
            return {aid: h.pid for aid, h in self._active.items()}

    def resolve_target(self, target: TargetIdentity) -> TargetIdentity:
        if self.stale_target:
            raise TargetResolutionError(
                FailureCategory.TARGET_STALE, "Target is stale"
            )
        if self.ambiguous_target:
            raise TargetResolutionError(
                FailureCategory.TARGET_AMBIGUOUS, "Target matched multiple controls"
            )
        return replace(
            target,
            generation=target.generation + 1,
            resolved_at_utc=utc_now_iso(),
        )

    def execute(self, action: ActionRecord, attempt: AttemptRecord) -> ExecutionResult:
        worker_id = f"wrk-{uuid.uuid4().hex[:12]}"
        req = WorkerExecuteRequest.from_action_and_attempt(
            worker_id=worker_id, action=action, attempt=attempt
        )
        req_bytes = req.to_json_line()

        with self._lock:
            if attempt.attempt_id in self._active:
                raise AdapterCrashOrTimeoutError(
                    f"Duplicate worker execution rejected for attempt {attempt.attempt_id}"
                )
            try:
                handle = self._supervisor.spawn(
                    self._worker_cmd,
                    worker_id=worker_id,
                    attempt_id=attempt.attempt_id,
                )
            except WorkerContainmentError as exc:
                raise AdapterCrashOrTimeoutError(
                    f"Worker {worker_id} containment failed: {exc}"
                ) from exc

            if self._require_tree_containment and not handle.tree_contained:
                status = handle.terminate_tree()
                self._history[attempt.attempt_id] = replace(
                    status,
                    containment_error="Tree containment unavailable (fail-closed)",
                )
                raise AdapterCrashOrTimeoutError(
                    f"Worker {worker_id} failed tree containment check (fail-closed)"
                )
            self._active[attempt.attempt_id] = handle

        timeout_s = max(0.01, action.timeout_ms / 1000.0)
        try:
            stdout, stderr, rc = handle.communicate_bounded(
                req_bytes,
                timeout_seconds=timeout_s,
                max_stdout_bytes=MAX_IPC_MESSAGE_BYTES,
                max_stderr_bytes=MAX_IPC_STDERR_BYTES,
            )
        except subprocess.TimeoutExpired as exc:
            status = handle.terminate_tree()
            with self._lock:
                if attempt.attempt_id in self._active:
                    self._active.pop(attempt.attempt_id, None)
                    self._history[attempt.attempt_id] = replace(status, timed_out=True)
            raise AdapterCrashOrTimeoutError(
                f"Worker {worker_id} (pid={handle.pid}) timed out after {action.timeout_ms}ms"
            ) from exc
        except Exception as exc:
            status = handle.terminate_tree()
            with self._lock:
                if attempt.attempt_id in self._active:
                    self._active.pop(attempt.attempt_id, None)
                    self._history[attempt.attempt_id] = status
            raise AdapterCrashOrTimeoutError(
                f"Worker {worker_id} communication failed: {type(exc).__name__}: {exc}"
            ) from exc

        with self._lock:
            still_active = self._active.pop(attempt.attempt_id, None) is not None

        if not still_active:
            # cancel() or shutdown_all() already terminated this worker and recorded history
            raise AdapterCrashOrTimeoutError(
                f"Worker {worker_id} (pid={handle.pid}) was cancelled during execution"
            )

        status = handle.terminate_tree()
        with self._lock:
            self._history[attempt.attempt_id] = replace(status, exit_code=rc)

        if rc != 0 and not stdout.strip():
            raise AdapterCrashOrTimeoutError(
                f"Worker {worker_id} (pid={handle.pid}) crashed with exit code {rc}: "
                f"{stderr.decode('utf-8', errors='replace')[:120]}"
            )

        try:
            return parse_worker_response(
                stdout,
                expected_worker_id=worker_id,
                expected_attempt_id=attempt.attempt_id,
                action=action,
            )
        except WorkerProtocolError as exc:
            raise AdapterCrashOrTimeoutError(
                f"Invalid IPC response from worker {worker_id}: {exc}"
            ) from exc

    def cancel(self, attempt_id: str, *, timed_out: bool = False) -> bool:
        """Terminate the worker process tree; returns False so outcome is reconciled."""
        with self._lock:
            handle = self._active.pop(attempt_id, None)
            if handle is None:
                if timed_out and attempt_id in self._history and not self._history[attempt_id].timed_out:
                    self._history[attempt_id] = replace(self._history[attempt_id], timed_out=True)
                return False
        status = handle.terminate_tree()
        with self._lock:
            self._history[attempt_id] = replace(status, timed_out=True) if timed_out else status
        # Terminating a worker does not prove no external side effect already happened.
        return False

    def shutdown_all(self) -> None:
        """Terminate all active worker processes during coordinator shutdown."""
        with self._lock:
            handles = list(self._active.items())
            self._active.clear()
        for attempt_id, handle in handles:
            status = handle.terminate_tree()
            with self._lock:
                self._history[attempt_id] = status
