"""SupervisedWorkerExecutor — DesktopExecutorPort backed by isolated worker processes."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import uuid
from dataclasses import replace
from typing import Any, Callable, Dict, Mapping, Optional, Sequence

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


def resolve_windows_ui_target(
    target: TargetIdentity,
    *,
    interactor: Optional[Any] = None,
) -> TargetIdentity:
    """Strictly read-only preflight resolution of Windows UI window/control identity."""
    from jarvis_core.adapters.windows_uia_interactor import (
        UIInteractionError,
        WindowsUIInteractor,
    )
    from jarvis_core.workers.windows_ui_worker import (
        UIWorkerValidationError,
        _parse_control_selector,
        _parse_window_selector,
    )

    loc = target.semantic_locator
    try:
        ws = _parse_window_selector(loc.get("window_selector"))
        cs_raw = loc.get("control_selector")
        cs = _parse_control_selector(cs_raw) if cs_raw is not None else None
    except UIWorkerValidationError as exc:
        raise TargetResolutionError(FailureCategory.TARGET_NOT_FOUND, exc.message) from exc

    active = interactor or WindowsUIInteractor()
    try:
        win_id = active.resolve_window(ws, timeout_ms=min(4000, target.freshness_ttl_ms))
        ctrl_id = (
            active.resolve_control(win_id, cs, timeout_ms=min(4000, target.freshness_ttl_ms))
            if cs is not None
            else None
        )
    except UIInteractionError as exc:
        raise TargetResolutionError(exc.category, exc.message) from exc

    token_payload = {
        "version": "1.0",
        "window": {
            "hwnd": win_id.hwnd,
            "process_id": win_id.process_id,
            "process_created_at_utc": win_id.process_created_at_utc,
            "executable_name": win_id.executable_name,
            "executable_path": win_id.executable_path,
            "class_name": win_id.class_name,
            "title": win_id.title,
            "resolved_at_utc": win_id.resolved_at_utc,
        },
        "control": (
            {
                "control_type": ctrl_id.control_type,
                "automation_id": ctrl_id.automation_id,
                "name": ctrl_id.name,
                "class_name": ctrl_id.class_name,
                "tree_path": list(ctrl_id.tree_path),
                "ancestors": [
                    {
                        "control_type": a.control_type,
                        "automation_id": a.automation_id,
                        "name": a.name,
                        "class_name": a.class_name,
                    }
                    for a in ctrl_id.ancestors
                ],
                "resolved_at_utc": ctrl_id.resolved_at_utc,
            }
            if ctrl_id is not None
            else None
        ),
    }
    # For V2 window_identity@1.0 locators, fail closed if any required identity field is missing
    if (
        isinstance(loc, Mapping)
        and set(loc.keys()) == {"window_selector"}
        and isinstance(loc.get("window_selector"), Mapping)
        and "title_exact" in loc["window_selector"]
    ):
        missing = [
            k
            for k in ("hwnd", "process_id", "process_created_at_utc", "executable_name", "class_name")
            if not token_payload["window"].get(k)
        ]
        if missing:
            raise TargetResolutionError(
                FailureCategory.TARGET_NOT_FOUND,
                f"Trusted resolver missing required V2 identity fields: {missing}",
            )
    return replace(
        target,
        native_handle_token=json.dumps(token_payload, sort_keys=True, separators=(",", ":")),
        generation=target.generation + 1,
        resolved_at_utc=utc_now_iso(),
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
        target_resolver: Optional[Callable[[TargetIdentity], TargetIdentity]] = None,
        preflight_ui_resolution: Optional[bool] = None,
        restrict_child_processes: Optional[bool] = None,
        active_process_limit: Optional[int] = None,
    ) -> None:
        self._worker_cmd = (
            list(worker_cmd)
            if worker_cmd is not None
            else [sys.executable, "-m", "jarvis_core.workers.fake_worker"]
        )
        is_ui_worker = any("windows_ui_worker" in str(part) for part in self._worker_cmd)
        eff_restrict_child = (
            is_ui_worker if restrict_child_processes is None else restrict_child_processes
        )
        eff_active_limit = (
            1 if (active_process_limit is None and eff_restrict_child) else active_process_limit
        )
        self._require_tree_containment = require_tree_containment
        self._supervisor: ProcessSupervisorPort = (
            supervisor
            or get_default_process_supervisor(
                require_tree_containment=require_tree_containment,
                active_process_limit=eff_active_limit,
                restrict_child_processes=eff_restrict_child,
            )
        )
        self._lock = threading.Lock()
        self._active: Dict[str, SupervisedProcessHandle] = {}
        self._history: Dict[str, ProcessExitStatus] = {}
        self.stale_target = stale_target
        self.ambiguous_target = ambiguous_target
        self._target_resolver = target_resolver
        if preflight_ui_resolution is None:
            self._preflight_ui_resolution = sys.platform == "win32" and any(
                "windows_ui_worker" in str(part) for part in self._worker_cmd
            )
        else:
            self._preflight_ui_resolution = preflight_ui_resolution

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
        if self._target_resolver is not None:
            return self._target_resolver(target)
        if target.adapter_namespace == "windows.filesystem" and target.strategy.value == "filesystem_path":
            if sys.platform != "win32":
                raise TargetResolutionError(FailureCategory.POLICY_DENIAL, "Filesystem V2 target resolution requires Windows")
            from jarvis_core.adapters.windows_notepad_mutator import validate_safe_output_path
            import json

            loc = target.semantic_locator
            if set(loc) != {"path", "allowed_root"}:
                raise TargetResolutionError(FailureCategory.TARGET_NOT_FOUND, "Invalid filesystem target locator")
            try:
                path = validate_safe_output_path(str(loc["path"]), str(loc["allowed_root"]))
                parent = path.parent.stat()
                if int(parent.st_dev) <= 0 or int(parent.st_ino) <= 0:
                    raise ValueError("Filesystem resolver did not provide stable parent identity")
            except Exception as exc:
                raise TargetResolutionError(FailureCategory.TARGET_NOT_FOUND, f"Filesystem target could not be safely resolved: {exc}") from exc
            identity = {
                "identity_type": "filesystem_path",
                "path": str(path),
                "allowed_root": str(Path(str(loc["allowed_root"])).resolve(strict=True)),
                "parent_identity": {"device": int(parent.st_dev), "inode": int(parent.st_ino)},
            }
            return replace(target, native_handle_token=json.dumps({"filesystem_path": identity}, separators=(",", ":")), resolved_at_utc=utc_now_iso())
        if self._preflight_ui_resolution and target.adapter_namespace == "windows.ui":
            return resolve_windows_ui_target(target)
        loc = target.semantic_locator
        if (
            isinstance(loc, Mapping)
            and set(loc.keys()) == {"window_selector"}
            and isinstance(loc.get("window_selector"), Mapping)
            and set(loc["window_selector"].keys()) == {"title_exact", "require_visible", "require_enabled"}
        ):
            raise TargetResolutionError(
                FailureCategory.TARGET_NOT_FOUND,
                "V2 targets require real native preflight resolution; synthetic resolution is forbidden",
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
