"""Read-only Windows UI Automation observer implementing DesktopObserverPort."""

from __future__ import annotations

import ctypes
import json
import hashlib
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from jarvis_core.contracts.action import ActionRecord
from jarvis_core.contracts.common import (
    EvidenceRef,
    EvidenceSourceTrust,
    FailureCategory,
    FailureRecord,
    SensitivityClass,
    utc_now_iso,
)
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.adapters.windows_uia_native import (
    NativeUiaClientPort,
    NativeWindowsUiaBackend,
)
from jarvis_core.ports.executor import EvidenceStorePort

CommandRunner = Callable[[Sequence[str], float], str]
ForegroundWindowReader = Callable[[], Optional[int]]


def _read_foreground_hwnd() -> Optional[int]:
    """Read the desktop foreground HWND independently of the UI interaction worker."""
    if sys.platform != "win32":
        return None
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    get_foreground = user32.GetForegroundWindow
    get_foreground.argtypes = []
    get_foreground.restype = ctypes.c_void_p
    hwnd = get_foreground()
    return int(hwnd) if hwnd else None

_SENSITIVE_TEXT_RE = re.compile(
    r"(?i)(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._\-]{16,})"
)

_ERROR_CODE_MAP: Dict[str, FailureCategory] = {
    "target_not_found": FailureCategory.TARGET_NOT_FOUND,
    "target_ambiguous": FailureCategory.TARGET_AMBIGUOUS,
    "target_stale": FailureCategory.TARGET_STALE,
    "access_denied": FailureCategory.OBSERVATION_FAILURE,
    "timeout": FailureCategory.OBSERVATION_FAILURE,
    "provider_unavailable": FailureCategory.OBSERVATION_FAILURE,
    "observer_error": FailureCategory.OBSERVATION_FAILURE,
}


def _default_runner(args: Sequence[str], timeout_seconds: float) -> str:
    proc = subprocess.run(
        list(args),
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(
            f"Windows UIA helper exited with code {proc.returncode}: {proc.stderr.strip()}"
        )
    return proc.stdout


def _redact_text(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    return _SENSITIVE_TEXT_RE.sub("[REDACTED]", value)


def _sanitize_tree(node: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if node is None:
        return None
    cleaned = dict(node)
    if isinstance(cleaned.get("text"), str):
        cleaned["text"] = _redact_text(cleaned["text"])
    if isinstance(cleaned.get("name"), str):
        cleaned["name"] = _redact_text(cleaned["name"])
    children = cleaned.get("children")
    if isinstance(children, list):
        cleaned["children"] = [_sanitize_tree(c) for c in children if isinstance(c, dict)]
    return cleaned


def _collect_matching_nodes(
    node: Optional[Dict[str, Any]],
    *,
    automation_id: Optional[str],
    control_name: Optional[str],
    control_type: Optional[str] = None,
    out: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    matches = out if out is not None else []
    if not isinstance(node, dict):
        return matches
    has_filter = bool(automation_id or control_name or control_type)
    if has_filter:
        ok = True
        if automation_id and node.get("automation_id") != automation_id:
            ok = False
        if control_name and node.get("name") != control_name:
            ok = False
        if control_type and node.get("control_type") != control_type:
            ok = False
        if ok:
            matches.append(node)
    for child in node.get("children") or []:
        _collect_matching_nodes(
            child,
            automation_id=automation_id,
            control_name=control_name,
            control_type=control_type,
            out=matches,
        )
    return matches


def _find_unique_control_node(
    node: Optional[Dict[str, Any]],
    *,
    automation_id: Optional[str],
    control_name: Optional[str],
    control_type: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    matches = _collect_matching_nodes(
        node,
        automation_id=automation_id,
        control_name=control_name,
        control_type=control_type,
    )
    if len(matches) != 1:
        return None
    return matches[0]


def _find_control_value(
    node: Optional[Dict[str, Any]],
    *,
    automation_id: Optional[str],
    control_name: Optional[str],
) -> Optional[str]:
    if not isinstance(node, dict):
        return None
    if automation_id and node.get("automation_id") == automation_id:
        text = node.get("text")
        return str(text) if text is not None else None
    if control_name and node.get("name") == control_name:
        text = node.get("text")
        return str(text) if text is not None else None
    for child in node.get("children") or []:
        found = _find_control_value(
            child, automation_id=automation_id, control_name=control_name
        )
        if found is not None:
            return found
    return None


class WindowsObserverAdapter:
    """Strictly read-only DesktopObserverPort backed by the native C# UIA helper."""

    observer_id = "windows.uia.observer:1.0"
    observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

    def __init__(
        self,
        *,
        evidence_store: EvidenceStorePort,
        helper_exe_path: Optional[str | Path] = None,
        runner: Optional[CommandRunner] = None,
        native_backend: Optional[NativeUiaClientPort] = None,
        foreground_window_reader: Optional[ForegroundWindowReader] = None,
        default_timeout_ms: int = 4000,
    ) -> None:
        self._evidence_store = evidence_store
        self._helper_exe_explicit = helper_exe_path is not None
        self._helper_exe = (
            Path(helper_exe_path)
            if helper_exe_path is not None
            else Path(__file__).resolve().parent / "windows_uia" / "JarvisWinObserver.exe"
        )
        self._runner_explicit = runner is not None
        self._runner = runner or _default_runner
        self._native_backend = native_backend
        self._foreground_window_reader = foreground_window_reader or (
            _read_foreground_hwnd if sys.platform == "win32" else None
        )
        self._default_timeout_ms = default_timeout_ms

    def _get_native_backend(self) -> Optional[NativeUiaClientPort]:
        if self._native_backend is not None:
            return self._native_backend
        if (
            sys.platform == "win32"
            and not self._runner_explicit
            and not self._helper_exe_explicit
            and not self._helper_exe.exists()
        ):
            self._native_backend = NativeWindowsUiaBackend()
            return self._native_backend
        return None

    def enumerate_windows(self, *, timeout_ms: Optional[int] = None) -> Dict[str, Any]:
        """Enumerate accessible top-level desktop windows (read-only)."""
        eff_timeout = timeout_ms or self._default_timeout_ms
        backend = self._get_native_backend()
        if backend is not None:
            try:
                res = backend.enumerate_windows(timeout_ms=eff_timeout)
                if not isinstance(res, dict):
                    raise ValueError("Native UIA backend returned non-dict response")
                return res
            except Exception as exc:
                return {
                    "status": "error",
                    "completeness": "unavailable",
                    "observed_at_utc": utc_now_iso(),
                    "error_code": "observer_error",
                    "error_message": str(exc),
                }
        args = [str(self._helper_exe), "--mode", "enumerate", "--timeout-ms", str(eff_timeout)]
        return self._invoke_helper(args, eff_timeout)

    def inspect_window(
        self,
        *,
        hwnd: Optional[str] = None,
        process_id: Optional[int] = None,
        process_name: Optional[str] = None,
        title_contains: Optional[str] = None,
        view: str = "control",
        max_depth: int = 4,
        max_nodes: int = 250,
        timeout_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Inspect a selected window's UIA tree (read-only)."""
        eff_timeout = timeout_ms or self._default_timeout_ms
        backend = self._get_native_backend()
        if backend is not None:
            try:
                res = backend.inspect_window(
                    hwnd=hwnd,
                    process_id=process_id,
                    process_name=process_name,
                    title_contains=title_contains,
                    view=view,
                    max_depth=max_depth,
                    max_nodes=max_nodes,
                    timeout_ms=eff_timeout,
                )
                if not isinstance(res, dict):
                    raise ValueError("Native UIA backend returned non-dict response")
                return res
            except Exception as exc:
                return {
                    "status": "error",
                    "completeness": "unavailable",
                    "observed_at_utc": utc_now_iso(),
                    "error_code": "observer_error",
                    "error_message": str(exc),
                }
        args: List[str] = [
            str(self._helper_exe),
            "--mode",
            "inspect",
            "--max-depth",
            str(max_depth),
            "--max-nodes",
            str(max_nodes),
            "--timeout-ms",
            str(eff_timeout),
        ]
        if hwnd:
            args.extend(["--hwnd", str(hwnd)])
        if process_id is not None:
            args.extend(["--pid", str(process_id)])
        if process_name:
            args.extend(["--process-name", str(process_name)])
        if title_contains:
            args.extend(["--title-contains", str(title_contains)])
        return self._invoke_helper(args, eff_timeout)

    def _verify_v2_observed_identity(
        self,
        *,
        action: ActionRecord,
        raw: Dict[str, Any],
        selected: Dict[str, Any],
        foreground_hwnd: Optional[int],
    ) -> None:
        token_raw = action.target.native_handle_token
        if not token_raw:
            selected["is_foreground"] = False
            raw["error_code"] = "bound_identity_missing"
            raw["error_message"] = "V2 target missing approval-bound native_handle_token"
            return
        try:
            bound = json.loads(token_raw).get("window") or {}
        except Exception as exc:
            selected["is_foreground"] = False
            raw["error_code"] = "bound_identity_invalid"
            raw["error_message"] = f"Invalid native_handle_token: {exc}"
            return

        req_fields = ("hwnd", "process_id", "process_created_at_utc", "executable_name", "class_name")
        if any(not bound.get(k) for k in req_fields):
            selected["is_foreground"] = False
            raw["error_code"] = "bound_identity_incomplete"
            raw["error_message"] = "Approval-bound identity missing required fields"
            return

        if not action.expected_effects or action.expected_effects[0].target_id != action.target.target_id:
            selected["is_foreground"] = False
            raw["error_code"] = "observer_target_id_mismatch"
            raw["error_message"] = "Expected effect target_id does not match action.target.target_id"
            return

        try:
            obs_hwnd = int(str(selected.get("hwnd", "")), 0)
            exp_hwnd = int(str(bound["hwnd"]), 0)
            obs_pid = int(selected.get("process_id", 0))
            exp_pid = int(bound["process_id"])
        except (TypeError, ValueError):
            selected["is_foreground"] = False
            raw["error_code"] = "observer_identity_mismatch"
            raw["error_message"] = "Invalid observed HWND or PID"
            return

        if (
            obs_hwnd != exp_hwnd
            or obs_pid != exp_pid
            or selected.get("process_created_at_utc") != bound["process_created_at_utc"]
            or str(selected.get("executable_name", "")).lower() != str(bound["executable_name"]).lower()
            or selected.get("class_name") != bound["class_name"]
            or foreground_hwnd != exp_hwnd
        ):
            selected["is_foreground"] = False
            raw["error_code"] = "observer_identity_mismatch"
            raw["error_message"] = "Observed target identity or foreground HWND does not match approval-bound target"

    def observe(
        self,
        *,
        task_id: str,
        action: ActionRecord,
        attempt_id: Optional[str] = None,
        preflight_check_id: Optional[str] = None,
        trace_id: str,
    ) -> ObservationRecord:
        """Observe target window/desktop state and map to ObservationRecord + EvidenceRef."""
        t0 = time.perf_counter()
        loc: Mapping[str, Any] = action.target.semantic_locator
        is_v2 = getattr(action, "digest_scheme", None) == "jarvis-jcs-sha256-v2"

        if action.operation == "notepad.create_and_save":
            try:
                payload = action.arguments["payload"]
                path = Path(str(payload["output_path"]))
                root = Path(str(payload["allowed_root"]))
                if set(loc) != {"path", "allowed_root"} or str(loc["path"]) != str(path) or str(loc["allowed_root"]) != str(root):
                    raise ValueError("V2 filesystem target and arguments do not match")
                from jarvis_core.adapters.windows_notepad_mutator import _is_reparse_or_symlink
                if not path.is_absolute() or not root.is_absolute() or ".." in path.parts or not root.is_dir() or _is_reparse_or_symlink(root):
                    raise ValueError("Filesystem target is not an absolute safe path under a regular root")
                resolved_root = root.resolve(strict=True)
                resolved_path = path.resolve(strict=False)
                if resolved_path == resolved_root or not resolved_path.is_relative_to(resolved_root):
                    raise ValueError("Observed output path is outside the authorized root")
                try:
                    bound = json.loads(action.target.native_handle_token or "{}")["filesystem_path"]
                except (ValueError, KeyError, TypeError) as exc:
                    raise ValueError("Approval-bound filesystem identity is unavailable") from exc
                if bound.get("path") != str(resolved_path) or bound.get("allowed_root") != str(resolved_root):
                    raise ValueError("Observed path differs from approval-bound filesystem identity")
                current = resolved_root
                for component in resolved_path.relative_to(resolved_root).parts[:-1]:
                    current = current / component
                    if _is_reparse_or_symlink(current):
                        raise ValueError("Observed output path traverses a reparse point")
                parent_stat = resolved_path.parent.stat()
                parent_identity = bound.get("parent_identity")
                if not isinstance(parent_identity, Mapping) or (int(parent_stat.st_dev), int(parent_stat.st_ino)) != (parent_identity.get("device"), parent_identity.get("inode")):
                    raise ValueError("Observed parent directory differs from approval-bound identity")
                if not resolved_path.exists():
                    raw = {"status": "ok", "completeness": "complete", "observed_at_utc": utc_now_iso(), "file_exists": False}
                elif _is_reparse_or_symlink(resolved_path) or not resolved_path.is_file():
                    raise ValueError("Observed output is not a regular file")
                else:
                    if resolved_path.stat().st_size > 1_048_576:
                        raise ValueError("Observed file exceeds 1 MiB evidence limit")
                    data = resolved_path.read_bytes()
                    raw = {"status": "ok", "completeness": "complete", "observed_at_utc": utc_now_iso(), "file_exists": True, "content_sha256": f"sha256:{hashlib.sha256(data).hexdigest()}", "_evidence_bytes": data}
            except Exception as exc:
                raw = {"status": "error", "completeness": "unavailable", "observed_at_utc": utc_now_iso(), "error_code": "observer_error", "error_message": f"Independent filesystem observation failed: {exc}"}
            elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
            return self._map_response_to_record(raw=raw, task_id=task_id, action=action, attempt_id=attempt_id, preflight_check_id=preflight_check_id, trace_id=trace_id, elapsed_ms=elapsed_ms)

        if is_v2:
            if set(loc.keys()) != {"window_selector"} or not isinstance(loc.get("window_selector"), Mapping):
                raw = {
                    "status": "error",
                    "completeness": "unavailable",
                    "observed_at_utc": utc_now_iso(),
                    "error_code": "invalid_v2_locator",
                    "error_message": "V2 observer requires strict nested window_selector",
                }
            else:
                ws = loc["window_selector"]
                title_exact = ws.get("title_exact")
                raw = self.inspect_window(
                    title_contains=str(title_exact) if title_exact else None,
                    max_depth=1,
                    max_nodes=1,
                    timeout_ms=min(action.timeout_ms, self._default_timeout_ms),
                )
        else:
            mode = str(loc.get("mode", "")).lower()
            ws = loc.get("window_selector") if isinstance(loc.get("window_selector"), Mapping) else {}
            hwnd = loc.get("hwnd") or ws.get("hwnd")
            pid = loc.get("process_id") if loc.get("process_id") is not None else ws.get("process_id")
            proc_name = loc.get("process_name") or ws.get("process_name")
            title_contains = (
                loc.get("title_contains")
                or loc.get("title")
                or loc.get("window_key")
                or ws.get("title_contains")
                or ws.get("title_exact")
            )

            if mode == "enumerate" or not any([hwnd, pid, proc_name, title_contains]):
                raw = self.enumerate_windows(timeout_ms=action.timeout_ms)
            else:
                raw = self.inspect_window(
                    hwnd=str(hwnd) if hwnd else None,
                    process_id=int(pid) if pid is not None else None,
                    process_name=str(proc_name) if proc_name else None,
                    title_contains=str(title_contains) if title_contains else None,
                    max_depth=int(loc.get("max_depth", 4)),
                    max_nodes=int(loc.get("max_nodes", 250)),
                    timeout_ms=min(action.timeout_ms, self._default_timeout_ms),
                )

        if action.operation == "ui.window_activate" and self._foreground_window_reader:
            selected = raw.get("selected_window")
            if isinstance(selected, dict) and selected.get("hwnd"):
                try:
                    foreground_hwnd = self._foreground_window_reader()
                except Exception as exc:
                    raw["error_code"] = "observer_error"
                    raw["error_message"] = (
                        "Unable to independently observe the foreground window: "
                        f"{type(exc).__name__}"
                    )
                else:
                    raw["foreground_hwnd"] = (
                        hex(foreground_hwnd) if foreground_hwnd is not None else None
                    )
                    selected["is_foreground"] = (
                        foreground_hwnd is not None
                        and int(str(selected["hwnd"]), 0) == foreground_hwnd
                    )
                    if is_v2:
                        self._verify_v2_observed_identity(
                            action=action,
                            raw=raw,
                            selected=selected,
                            foreground_hwnd=foreground_hwnd,
                        )
            elif is_v2 and "error_code" not in raw:
                raw["error_code"] = "observer_target_missing"
                raw["error_message"] = "V2 observer did not resolve a selected_window"

        elapsed_ms = max(0, int((time.perf_counter() - t0) * 1000))
        return self._map_response_to_record(
            raw=raw,
            task_id=task_id,
            action=action,
            attempt_id=attempt_id,
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
            elapsed_ms=elapsed_ms,
        )

    def _invoke_helper(self, args: Sequence[str], timeout_ms: int) -> Dict[str, Any]:
        if self._runner is _default_runner and not self._helper_exe.exists():
            return {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": utc_now_iso(),
                "error_code": "provider_unavailable",
                "error_message": f"Windows UIA helper not found at {self._helper_exe}",
            }
        try:
            stdout = self._runner(args, (timeout_ms / 1000.0) + 2.0)
        except subprocess.TimeoutExpired:
            return {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": utc_now_iso(),
                "error_code": "timeout",
                "error_message": f"Windows UIA helper timed out after {timeout_ms}ms",
            }
        except Exception as exc:
            return {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": utc_now_iso(),
                "error_code": "provider_unavailable",
                "error_message": str(exc),
            }

        try:
            parsed = json.loads(stdout)
            if not isinstance(parsed, dict):
                raise ValueError("Helper output must be a JSON object")
            return parsed
        except Exception as exc:
            return {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": utc_now_iso(),
                "error_code": "observer_error",
                "error_message": f"Invalid JSON from Windows UIA helper: {exc}",
            }

    def _map_response_to_record(
        self,
        *,
        raw: Dict[str, Any],
        task_id: str,
        action: ActionRecord,
        attempt_id: Optional[str],
        preflight_check_id: Optional[str],
        trace_id: str,
        elapsed_ms: int,
    ) -> ObservationRecord:
        comp_str = str(raw.get("completeness", "unavailable")).lower()
        if comp_str == "complete":
            completeness = ObservationCompleteness.COMPLETE
        elif comp_str == "partial":
            completeness = ObservationCompleteness.PARTIAL
        else:
            completeness = ObservationCompleteness.UNAVAILABLE

        error_code = raw.get("error_code")
        failure: Optional[FailureRecord] = None
        if raw.get("status") == "error" or error_code:
            code_str = str(error_code or "observer_error")
            category = _ERROR_CODE_MAP.get(code_str, FailureCategory.OBSERVATION_FAILURE)
            failure = FailureRecord(
                category=category,
                code=code_str,
                message=str(raw.get("error_message") or "Windows UIA observation error"),
                retryable=False,
                requires_reconciliation=True,
            )

        sanitized_tree = _sanitize_tree(raw.get("tree"))
        state: Dict[str, Any] = {
            "native_observer_id": raw.get("observer_id", ""),
            "partial_reasons": raw.get("partial_reasons") or [],
            "node_count": int(raw.get("node_count") or 0),
            "redacted_count": int(raw.get("redacted_count") or 0),
        }
        if isinstance(raw.get("windows"), list):
            state["windows"] = raw["windows"]
        for key in ("file_exists", "content_sha256"):
            if key in raw:
                state[key] = raw[key]
        if isinstance(raw.get("selected_window"), dict):
            state["selected_window"] = raw["selected_window"]
            state["window_exists"] = True
            if "is_foreground" in raw["selected_window"]:
                state["is_foreground"] = bool(raw["selected_window"]["is_foreground"])
        elif error_code == "target_not_found":
            state["window_exists"] = False

        if sanitized_tree is not None:
            state["tree"] = sanitized_tree
            loc = action.target.semantic_locator
            cs = loc.get("control_selector") if isinstance(loc.get("control_selector"), Mapping) else {}
            auto_id = loc.get("automation_id") or cs.get("automation_id")
            ctrl_name = loc.get("control_name") or loc.get("control_key") or cs.get("name")
            ctrl_type = cs.get("control_type")
            if auto_id or ctrl_name or ctrl_type:
                matched_node = _find_unique_control_node(
                    sanitized_tree,
                    automation_id=str(auto_id) if auto_id else None,
                    control_name=str(ctrl_name) if ctrl_name else None,
                    control_type=str(ctrl_type) if ctrl_type else None,
                )
                state["control_exists"] = matched_node is not None
                if matched_node is not None:
                    if matched_node.get("text") is not None:
                        state["control_value"] = str(matched_node["text"])
                    for k in ("toggle_state", "is_selected", "expand_collapse_state", "v_scroll_pct", "h_scroll_pct"):
                        if k in matched_node:
                            state[k] = matched_node[k]
            else:
                ctrl_val = _find_control_value(
                    sanitized_tree,
                    automation_id=None,
                    control_name=None,
                )
                if ctrl_val is not None:
                    state["control_value"] = ctrl_val

        evidence_refs: tuple[EvidenceRef, ...] = ()
        if completeness != ObservationCompleteness.UNAVAILABLE and not isinstance(raw.get("_evidence_bytes"), bytes):
            payload_bytes = json.dumps(state, sort_keys=True).encode("utf-8")
            ref = self._evidence_store.put(
                payload_bytes,
                media_type="application/json",
                source_identity=self.observer_id,
                source_trust=self.observer_trust,
                sensitivity=SensitivityClass.INTERNAL,
            )
            evidence_refs = (ref,)
        evidence_bytes = raw.get("_evidence_bytes")
        if completeness != ObservationCompleteness.UNAVAILABLE and isinstance(evidence_bytes, bytes):
            evidence_refs = (self._evidence_store.put(
                evidence_bytes,
                media_type="text/plain",
                source_identity=self.observer_id,
                source_trust=self.observer_trust,
                sensitivity=SensitivityClass.INTERNAL,
            ),)

        return ObservationRecord(
            observation_id=f"obs-{uuid.uuid4().hex[:12]}",
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task_id,
            target_id=action.target.target_id,
            observer_id=self.observer_id,
            observer_trust=self.observer_trust,
            method=ObservationMethod.DIRECT_STATE_QUERY,
            is_direct=True,
            completeness=completeness,
            observed_at_utc=str(raw.get("observed_at_utc") or utc_now_iso()),
            freshness_ms=elapsed_ms,
            structured_state=state,
            evidence_refs=evidence_refs,
            failure=failure,
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
        )
