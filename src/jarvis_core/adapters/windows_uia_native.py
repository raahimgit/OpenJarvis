"""Strictly read-only native Windows UI Automation (COM) & Win32 window observer.

Delegates low-level Win32/COM session, window enumeration, and UIA tree reading
to ``windows_uia_core.WindowsUiaCore``.
"""

from __future__ import annotations

import ctypes
import time
from typing import Any, Dict, List, Optional, Protocol, Tuple

from jarvis_core.adapters.windows_uia_core import (
    UIA_E_ELEMENTNOTAVAILABLE,
    WindowMeta,
    WindowsUiaCore,
    com_release as _com_release,
    com_vtable_call as _com_vtable_call,
)
from jarvis_core.contracts.common import utc_now_iso


class NativeUiaClientPort(Protocol):
    """Testable abstraction over native Win32 window enumeration and UIA tree access."""

    def enumerate_windows(self, *, timeout_ms: int) -> Dict[str, Any]: ...

    def inspect_window(
        self,
        *,
        hwnd: Optional[str],
        process_id: Optional[int],
        process_name: Optional[str],
        title_contains: Optional[str],
        view: str,
        max_depth: int,
        max_nodes: int,
        timeout_ms: int,
    ) -> Dict[str, Any]: ...


class NativeWindowsUiaBackend:
    """Strictly read-only Windows UIA COM & Win32 window observer."""

    observer_id = "windows.uia.com_native:1.0"

    def __init__(self, *, core: Optional[WindowsUiaCore] = None) -> None:
        self._core = core or WindowsUiaCore()
        self._user32 = self._core.user32
        self._oleaut32 = self._core.oleaut32
        # Preserve SysAllocString signature for existing P3 Notepad mutator compatibility
        if hasattr(self._oleaut32, "SysAllocString"):
            self._oleaut32.SysAllocString.argtypes = [ctypes.c_wchar_p]
            self._oleaut32.SysAllocString.restype = ctypes.c_void_p

    # Compatibility delegates for existing P3 Notepad mutator (untouched in Step 2)
    def _com_session(self):
        return self._core.com_session()

    def _read_bstr_prop(self, elem_ptr: int, vtable_idx: int) -> str:
        return self._core.read_bstr_prop(elem_ptr, vtable_idx)

    def _read_int_prop(self, elem_ptr: int, vtable_idx: int) -> Optional[int]:
        return self._core.read_int_prop(elem_ptr, vtable_idx)

    def _read_bool_prop(self, elem_ptr: int, vtable_idx: int) -> Optional[bool]:
        return self._core.read_bool_prop(elem_ptr, vtable_idx)

    def _read_patterns_and_text(
        self, elem_ptr: int, is_password: bool
    ) -> Tuple[List[str], Optional[str]]:
        return self._core.read_patterns_and_text(elem_ptr, is_password=is_password)

    def enumerate_windows(self, *, timeout_ms: int = 4000) -> Dict[str, Any]:
        deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
        windows, partial_reasons = self._core.enum_win32_windows(deadline=deadline)
        return {
            "status": "ok",
            "completeness": "partial" if partial_reasons else "complete",
            "observed_at_utc": utc_now_iso(),
            "observer_id": self.observer_id,
            "windows": [w.to_dict() for w in windows],
            "node_count": len(windows),
            "redacted_count": 0,
            "partial_reasons": partial_reasons,
        }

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
        timeout_ms: int = 4000,
    ) -> Dict[str, Any]:
        deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
        windows, partial_reasons = self._core.enum_win32_windows(deadline=deadline)
        matches: List[WindowMeta] = []
        hwnd_int = int(hwnd, 0) if hwnd else None
        for w in windows:
            if hwnd_int is not None and w.hwnd != hwnd_int:
                continue
            if process_id is not None and w.process_id != process_id:
                continue
            if process_name and process_name.lower() not in w.process_name.lower():
                continue
            if title_contains and title_contains.lower() not in w.title.lower():
                continue
            matches.append(w)

        if not matches:
            return {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": utc_now_iso(),
                "observer_id": self.observer_id,
                "error_code": "target_not_found",
                "error_message": "No matching visible top-level window found",
            }
        if len(matches) > 1 and hwnd_int is None and process_id is None:
            return {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": utc_now_iso(),
                "observer_id": self.observer_id,
                "error_code": "target_ambiguous",
                "error_message": f"Multiple ({len(matches)}) top-level windows matched target criteria",
            }

        selected = matches[0]
        with self._core.com_session() as uia_ptr:
            elem_ptr = ctypes.c_void_p()
            hr_el = int(
                _com_vtable_call(
                    uia_ptr,
                    6,  # IUIAutomation::ElementFromHandle
                    ctypes.c_int32,
                    (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                    selected.hwnd,
                    ctypes.byref(elem_ptr),
                )
            )
            if hr_el == UIA_E_ELEMENTNOTAVAILABLE or hr_el < 0 or not elem_ptr.value:
                return {
                    "status": "error",
                    "completeness": "unavailable",
                    "observed_at_utc": utc_now_iso(),
                    "observer_id": self.observer_id,
                    "error_code": "target_stale",
                    "error_message": f"Window handle {hex(selected.hwnd)} is stale or inaccessible",
                }
            walker_ptr = ctypes.c_void_p()
            walker_slot = 15 if view.lower() == "content" else 14
            try:
                hr_wk = int(
                    _com_vtable_call(
                        uia_ptr,
                        walker_slot,
                        ctypes.c_int32,
                        (ctypes.POINTER(ctypes.c_void_p),),
                        ctypes.byref(walker_ptr),
                    )
                )
                if hr_wk < 0 or not walker_ptr.value:
                    raise RuntimeError(f"Failed to acquire UIA TreeWalker (hr={hr_wk:#x})")
                counter = [0]
                tree = self._core.walk_uia_tree(
                    walker_ptr=int(walker_ptr.value),
                    elem_ptr=int(elem_ptr.value),
                    depth=0,
                    max_depth=max(0, max_depth),
                    max_nodes=max(1, max_nodes),
                    deadline=deadline,
                    counter=counter,
                    partial_reasons=partial_reasons,
                )
            finally:
                _com_release(walker_ptr.value)
                _com_release(elem_ptr.value)

        return {
            "status": "ok",
            "completeness": "partial" if partial_reasons else "complete",
            "observed_at_utc": utc_now_iso(),
            "observer_id": self.observer_id,
            "selected_window": selected.to_dict(),
            "tree": tree,
            "node_count": counter[0],
            "redacted_count": 0,
            "partial_reasons": partial_reasons,
        }
