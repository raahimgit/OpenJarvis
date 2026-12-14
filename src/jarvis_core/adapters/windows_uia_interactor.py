"""Generic, policy-gated Windows UIA & Win32 interaction adapter (P4 Step 3).

Implements ``WindowsInteractionPort`` using shared read-only ``WindowsUiaCore``
for COM sessions, window enumeration, and property reads, while keeping all
mutating UIA pattern calls and restricted input fallbacks isolated here.
"""

from __future__ import annotations

import ctypes
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from jarvis_core.adapters.windows_uia_core import (
    CONTROL_TYPE_NAMES,
    UIA_E_ELEMENTNOTAVAILABLE,
    UIA_EXPAND_COLLAPSE_PATTERN_ID,
    UIA_INVOKE_PATTERN_ID,
    UIA_SCROLL_PATTERN_ID,
    UIA_SELECTION_ITEM_PATTERN_ID,
    UIA_TOGGLE_PATTERN_ID,
    UIA_VALUE_PATTERN_ID,
    WindowMeta,
    WindowsUiaCore,
    _read_process_metadata,
    com_release,
    com_vtable_call,
)
from jarvis_core.contracts.common import FailureCategory, FailureRecord, JsonValue, utc_now_iso
from jarvis_core.contracts.ui_interaction import (
    ButtonInvokePayload,
    ControlAncestor,
    ControlFocusPayload,
    ControlSelector,
    ExpandCollapsePayload,
    ExpandCollapseState,
    KeyboardFallbackPayload,
    MouseButton,
    MouseFallbackPayload,
    ResolvedControlIdentity,
    ResolvedWindowIdentity,
    ScrollAmount,
    ScrollPayload,
    SelectionMode,
    SelectionSelectPayload,
    ToggleSetPayload,
    ToggleState,
    UIAView,
    UIInteractionOp,
    UIInteractionRequest,
    UIInteractionResult,
    ValueSetPayload,
    WindowActivatePayload,
    WindowSelector,
)

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_VIRTUALDESK = 0x4000
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79
DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4

_VK_MAP: Dict[str, int] = {
    "CTRL": 0x11,
    "CONTROL": 0x11,
    "SHIFT": 0x10,
    "ALT": 0x12,
    "ENTER": 0x0D,
    "RETURN": 0x0D,
    "TAB": 0x09,
    "ESC": 0x1B,
    "ESCAPE": 0x1B,
    "SPACE": 0x20,
    "BACKSPACE": 0x08,
    "DELETE": 0x2E,
    "HOME": 0x24,
    "END": 0x23,
    "UP": 0x26,
    "DOWN": 0x28,
    "LEFT": 0x25,
    "RIGHT": 0x27,
}

_SCROLL_INT: Dict[ScrollAmount, int] = {
    ScrollAmount.LARGE_DECREMENT: 0,
    ScrollAmount.SMALL_DECREMENT: 1,
    ScrollAmount.NO_AMOUNT: 2,
    ScrollAmount.LARGE_INCREMENT: 3,
    ScrollAmount.SMALL_INCREMENT: 4,
}

_TOGGLE_FROM_INT: Dict[int, ToggleState] = {
    0: ToggleState.OFF,
    1: ToggleState.ON,
    2: ToggleState.INDETERMINATE,
}

_EXPAND_FROM_INT: Dict[int, ExpandCollapseState] = {
    0: ExpandCollapseState.COLLAPSED,
    1: ExpandCollapseState.EXPANDED,
}

_EXPAND_STATE_NAME: Dict[int, str] = {
    0: ExpandCollapseState.COLLAPSED.value,
    1: ExpandCollapseState.EXPANDED.value,
    2: "partially_expanded",
    3: "leaf_node",
}


class UIInteractionError(RuntimeError):
    """Structured failure carrying stage, code, and FailureCategory."""

    def __init__(
        self,
        *,
        stage: str,
        code: str,
        message: str,
        category: FailureCategory = FailureCategory.EXECUTION_FAILURE,
        details: Optional[Mapping[str, JsonValue]] = None,
        requires_reconciliation: bool = True,
    ) -> None:
        super().__init__(f"[{stage}:{code}] {message}")
        self.stage = stage
        self.code = code
        self.message = message
        self.category = category
        self.details = dict(details or {})
        self.requires_reconciliation = requires_reconciliation


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.c_int32),
        ("dy", ctypes.c_int32),
        ("mouseData", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.c_uint16),
        ("wScan", ctypes.c_uint16),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("padding", ctypes.c_ubyte * 32)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("union", _INPUT_UNION)]


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_int32),
        ("top", ctypes.c_int32),
        ("right", ctypes.c_int32),
        ("bottom", ctypes.c_int32),
    ]


@dataclass
class _DiscoveredElement:
    ptr: int
    control_type: str
    automation_id: str
    name: str
    class_name: str
    tree_path: Tuple[int, ...]
    ancestors: Tuple[ControlAncestor, ...]


def _check_deadline(deadline: float, *, stage: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise UIInteractionError(
            stage=stage,
            code="timeout",
            message=f"Operation timed out during stage '{stage}'",
        )
    return remaining


class WindowsUIInteractor:
    """Generic, bounded, UIA-pattern-first Windows interaction adapter."""

    def __init__(
        self,
        *,
        core: Optional[WindowsUiaCore] = None,
        vtable_caller: Any = com_vtable_call,
    ) -> None:
        self._core = core or WindowsUiaCore()
        self._vtable_call = vtable_caller
        self._user32 = self._core.user32
        self._oleaut32 = self._core.oleaut32
        self._configure_win32_apis()

    def _configure_win32_apis(self) -> None:
        if hasattr(self._oleaut32, "SysAllocString"):
            self._oleaut32.SysAllocString.argtypes = [ctypes.c_wchar_p]
            self._oleaut32.SysAllocString.restype = ctypes.c_void_p

        specs = {
            "IsWindow": ([ctypes.c_void_p], ctypes.c_int32),
            "GetForegroundWindow": ([], ctypes.c_void_p),
            "SetForegroundWindow": ([ctypes.c_void_p], ctypes.c_int32),
            "GetSystemMetrics": ([ctypes.c_int32], ctypes.c_int32),
            "SendInput": ([ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int32], ctypes.c_uint32),
            "SetThreadDpiAwarenessContext": ([ctypes.c_void_p], ctypes.c_void_p),
        }
        for name, (argtypes, restype) in specs.items():
            fn = getattr(self._user32, name, None)
            if fn is not None:
                fn.argtypes = argtypes
                fn.restype = restype

    # ------------------------------------------------------------------
    # Discovery & strict target identity validation
    # ------------------------------------------------------------------

    def _window_matches(self, w: WindowMeta, sel: WindowSelector) -> bool:
        if sel.hwnd is not None and int(sel.hwnd, 0) != w.hwnd:
            return False
        if sel.process_id is not None and sel.process_id != w.process_id:
            return False
        if sel.process_name and sel.process_name.lower() not in w.process_name.lower():
            return False
        if sel.executable_name:
            exe_base = (w.executable_path or w.process_name).lower()
            if sel.executable_name.lower() not in exe_base:
                return False
        if sel.title_exact is not None and w.title != sel.title_exact:
            return False
        if sel.title_contains and sel.title_contains.lower() not in w.title.lower():
            return False
        if sel.class_name is not None and w.class_name != sel.class_name:
            return False
        if sel.require_visible and not w.is_visible:
            return False
        if sel.require_enabled and not w.is_enabled:
            return False
        return True

    def resolve_window(
        self, selector: WindowSelector, *, timeout_ms: int = 4000
    ) -> ResolvedWindowIdentity:
        deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
        windows, _ = self._core.enum_win32_windows(deadline=deadline)
        matches = [w for w in windows if self._window_matches(w, selector)]
        if not matches:
            raise UIInteractionError(
                stage="window_resolve",
                code="target_not_found",
                message="No visible window matched WindowSelector",
                category=FailureCategory.TARGET_NOT_FOUND,
            )
        if len(matches) > 1:
            raise UIInteractionError(
                stage="window_resolve",
                code="target_ambiguous",
                message=f"WindowSelector matched {len(matches)} windows (expected exactly 1)",
                category=FailureCategory.TARGET_AMBIGUOUS,
            )
        w = matches[0]
        return ResolvedWindowIdentity(
            hwnd=hex(w.hwnd),
            process_id=w.process_id,
            process_created_at_utc=w.process_created_at_utc,
            executable_name=w.process_name,
            executable_path=w.executable_path,
            title=w.title,
            class_name=w.class_name,
            is_visible=w.is_visible,
            is_enabled=w.is_enabled,
            resolved_at_utc=utc_now_iso(),
        )

    def _revalidate_window(self, window: ResolvedWindowIdentity, *, stage: str) -> int:
        hwnd_int = int(window.hwnd, 0)
        if not self._user32.IsWindow(hwnd_int):
            raise UIInteractionError(
                stage=stage,
                code="target_stale",
                message=f"Window handle {window.hwnd} is no longer valid",
                category=FailureCategory.TARGET_STALE,
            )
        pid = ctypes.c_uint32(0)
        self._user32.GetWindowThreadProcessId(hwnd_int, ctypes.byref(pid))
        if int(pid.value) != window.process_id:
            raise UIInteractionError(
                stage=stage,
                code="process_identity_mismatch",
                message=f"HWND {window.hwnd} PID changed ({pid.value} != {window.process_id})",
                category=FailureCategory.TARGET_STALE,
            )
        if window.process_created_at_utc or window.executable_name:
            pname, ctime, _ = _read_process_metadata(window.process_id)
            if window.executable_name:
                if not pname:
                    raise UIInteractionError(
                        stage=stage,
                        code="process_metadata_unavailable",
                        message="Owning process executable could not be revalidated",
                        category=FailureCategory.TARGET_STALE,
                    )
                if pname.lower() != window.executable_name.lower():
                    raise UIInteractionError(
                        stage=stage,
                        code="executable_identity_mismatch",
                        message="Owning process executable changed",
                        category=FailureCategory.TARGET_STALE,
                    )
            if window.process_created_at_utc:
                if not ctime:
                    raise UIInteractionError(
                        stage=stage,
                        code="process_metadata_unavailable",
                        message="Owning PID creation timestamp could not be revalidated",
                        category=FailureCategory.TARGET_STALE,
                    )
                if ctime != window.process_created_at_utc:
                    raise UIInteractionError(
                        stage=stage,
                        code="process_reused_mismatch",
                        message="Owning PID creation timestamp changed",
                        category=FailureCategory.TARGET_STALE,
                    )
        if window.class_name and sys.platform == "win32" and hasattr(self._user32, "GetClassNameW"):
            cls_buf = ctypes.create_unicode_buffer(256)
            cls_len = self._user32.GetClassNameW(hwnd_int, cls_buf, 256)
            if cls_len <= 0 or cls_buf.value != window.class_name:
                raise UIInteractionError(
                    stage=stage,
                    code="window_class_mismatch",
                    message=f"HWND {window.hwnd} class changed ({cls_buf.value!r} != {window.class_name!r})",
                    category=FailureCategory.TARGET_STALE,
                )
        return hwnd_int

    def _collect_matching_controls(
        self,
        *,
        uia_ptr: int,
        hwnd_int: int,
        selector: ControlSelector,
        deadline: float,
    ) -> List[_DiscoveredElement]:
        win_ptr = ctypes.c_void_p()
        hr_el = int(
            self._vtable_call(
                uia_ptr,
                6,  # ElementFromHandle
                ctypes.c_int32,
                (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                hwnd_int,
                ctypes.byref(win_ptr),
            )
        )
        if hr_el == UIA_E_ELEMENTNOTAVAILABLE or hr_el < 0 or not win_ptr.value:
            raise UIInteractionError(
                stage="control_resolve",
                code="target_stale",
                message=f"Window {hex(hwnd_int)} unavailable in UIA",
                category=FailureCategory.TARGET_STALE,
            )

        walker_ptr = ctypes.c_void_p()
        slot = 15 if selector.view == UIAView.CONTENT else 14
        hr_wk = int(
            self._vtable_call(
                uia_ptr,
                slot,
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_void_p),),
                ctypes.byref(walker_ptr),
            )
        )
        if hr_wk < 0 or not walker_ptr.value:
            com_release(win_ptr.value, vtable_caller=self._vtable_call)
            raise UIInteractionError(
                stage="control_resolve",
                code="uia_walker_unavailable",
                message="Failed to acquire UIA TreeWalker",
            )

        walker = int(walker_ptr.value)
        root = int(win_ptr.value)
        matches: List[_DiscoveredElement] = []
        visited = 0

        def _matches(
            ct: str, aid: str, name: str, cls: str, path: Tuple[int, ...], ancs: Tuple[ControlAncestor, ...]
        ) -> bool:
            if selector.automation_id is not None and aid != selector.automation_id:
                return False
            if selector.name is not None and name != selector.name:
                return False
            if selector.name_contains and selector.name_contains.lower() not in name.lower():
                return False
            if selector.control_type is not None and ct != selector.control_type:
                return False
            if selector.class_name is not None and cls != selector.class_name:
                return False
            if selector.tree_path and path != selector.tree_path:
                return False
            if selector.ancestors:
                if len(ancs) < len(selector.ancestors):
                    return False
                tail = ancs[-len(selector.ancestors) :]
                for exp, act in zip(selector.ancestors, tail):
                    if exp.control_type != act.control_type:
                        return False
                    if exp.automation_id and exp.automation_id != act.automation_id:
                        return False
                    if exp.name and exp.name != act.name:
                        return False
                    if exp.class_name and exp.class_name != act.class_name:
                        return False
            return True

        def _dfs(elem: int, depth: int, path: Tuple[int, ...], ancs: Tuple[ControlAncestor, ...]) -> None:
            nonlocal visited
            keep = False
            cval = 0
            nval = 0
            try:
                _check_deadline(deadline, stage="control_resolve")
                if visited >= selector.max_nodes:
                    return
                visited += 1

                ct_id = self._core.read_int_prop(elem, 21)
                ct = CONTROL_TYPE_NAMES.get(ct_id, f"ControlType({ct_id})") if ct_id is not None else ""
                aid = self._core.read_bstr_prop(elem, 29)
                name = self._core.read_bstr_prop(elem, 23)
                cls = self._core.read_bstr_prop(elem, 30)

                keep = _matches(ct, aid, name, cls, path, ancs)
                if keep:
                    matches.append(
                        _DiscoveredElement(
                            ptr=elem,
                            control_type=ct,
                            automation_id=aid,
                            name=name,
                            class_name=cls,
                            tree_path=path,
                            ancestors=ancs,
                        )
                    )

                if depth < selector.max_depth and visited < selector.max_nodes:
                    child_ptr = ctypes.c_void_p()
                    hr_c = int(
                        self._vtable_call(
                            walker,
                            4,
                            ctypes.c_int32,
                            (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                            elem,
                            ctypes.byref(child_ptr),
                        )
                    )
                    cval = int(child_ptr.value) if hr_c >= 0 and child_ptr.value else 0
                    idx = 0
                    cur_anc = ControlAncestor(
                        control_type=ct or "Unknown",
                        automation_id=aid,
                        name=name,
                        class_name=cls,
                    )
                    while cval:
                        next_ptr = ctypes.c_void_p()
                        hr_n = int(
                            self._vtable_call(
                                walker,
                                6,
                                ctypes.c_int32,
                                (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                                cval,
                                ctypes.byref(next_ptr),
                            )
                        )
                        nval = int(next_ptr.value) if hr_n >= 0 and next_ptr.value else 0
                        cur_child = cval
                        cval = 0
                        _dfs(cur_child, depth + 1, path + (idx,), ancs + (cur_anc,))
                        cval = nval
                        nval = 0
                        idx += 1
            finally:
                if cval:
                    com_release(cval, vtable_caller=self._vtable_call)
                if nval:
                    com_release(nval, vtable_caller=self._vtable_call)
                if not keep:
                    com_release(elem, vtable_caller=self._vtable_call)

        try:
            _dfs(root, 0, (), ())
        except Exception:
            for m in matches:
                com_release(m.ptr, vtable_caller=self._vtable_call)
            raise
        finally:
            com_release(walker, vtable_caller=self._vtable_call)
        return matches

    def _read_bounding_rect(self, elem_ptr: int) -> Optional[Tuple[int, int, int, int]]:
        rect = _RECT()
        hr = int(
            self._vtable_call(
                elem_ptr,
                43,  # get_CurrentBoundingRectangle
                ctypes.c_int32,
                (ctypes.POINTER(_RECT),),
                ctypes.byref(rect),
            )
        )
        if hr < 0:
            return None
        return (int(rect.left), int(rect.top), int(rect.right), int(rect.bottom))

    def _build_resolved_control_identity(
        self,
        window: ResolvedWindowIdentity,
        el: _DiscoveredElement,
    ) -> ResolvedControlIdentity:
        is_pw = bool(self._core.read_bool_prop(el.ptr, 35) or False)
        pats, _ = self._core.read_patterns_and_text(el.ptr, is_password=is_pw)
        bbox = self._read_bounding_rect(el.ptr)
        return ResolvedControlIdentity(
            window=window,
            control_type=el.control_type or "Unknown",
            automation_id=el.automation_id,
            name=el.name,
            class_name=el.class_name,
            tree_path=el.tree_path,
            ancestors=el.ancestors,
            supported_patterns=tuple(pats),
            bounding_rect=bbox,
            resolved_at_utc=utc_now_iso(),
        )

    def resolve_control(
        self,
        window: ResolvedWindowIdentity,
        selector: ControlSelector,
        *,
        timeout_ms: int = 4000,
    ) -> ResolvedControlIdentity:
        deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
        hwnd_int = self._revalidate_window(window, stage="control_resolve")
        with self._core.com_session() as uia_ptr:
            matches = self._collect_matching_controls(
                uia_ptr=uia_ptr,
                hwnd_int=hwnd_int,
                selector=selector,
                deadline=deadline,
            )
            try:
                if not matches:
                    raise UIInteractionError(
                        stage="control_resolve",
                        code="target_not_found",
                        message="No control matched ControlSelector",
                        category=FailureCategory.TARGET_NOT_FOUND,
                    )
                if len(matches) > 1:
                    raise UIInteractionError(
                        stage="control_resolve",
                        code="target_ambiguous",
                        message=f"ControlSelector matched {len(matches)} controls (expected 1)",
                        category=FailureCategory.TARGET_AMBIGUOUS,
                    )
                return self._build_resolved_control_identity(window, matches[0])
            finally:
                for m in matches:
                    com_release(m.ptr, vtable_caller=self._vtable_call)

    # ------------------------------------------------------------------
    # Pattern helpers & foreground-verified input fallbacks
    # ------------------------------------------------------------------

    def _get_pattern(self, elem_ptr: int, pattern_id: int) -> int:
        pat_ptr = ctypes.c_void_p()
        hr = int(
            self._vtable_call(
                elem_ptr,
                16,  # GetCurrentPattern
                ctypes.c_int32,
                (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                pattern_id,
                ctypes.byref(pat_ptr),
            )
        )
        if hr == UIA_E_ELEMENTNOTAVAILABLE:
            raise UIInteractionError(
                stage="pattern_acquire",
                code="target_stale",
                message="Element became unavailable",
                category=FailureCategory.TARGET_STALE,
            )
        if hr < 0 or not pat_ptr.value:
            raise UIInteractionError(
                stage="pattern_acquire",
                code="unsupported_pattern",
                message=f"Control does not support UIA pattern {pattern_id}",
            )
        return int(pat_ptr.value)

    def _verify_foreground(self, expected_hwnd: int, expected_pid: int, *, stage: str) -> None:
        fg = self._user32.GetForegroundWindow()
        if not fg or int(fg) != expected_hwnd:
            raise UIInteractionError(
                stage=stage,
                code="focus_verification_failed",
                message=f"Foreground HWND ({fg}) does not match bound target ({expected_hwnd})",
            )
        pid = ctypes.c_uint32(0)
        self._user32.GetWindowThreadProcessId(int(fg), ctypes.byref(pid))
        if int(pid.value) != expected_pid:
            raise UIInteractionError(
                stage=stage,
                code="focus_process_mismatch",
                message="Foreground window PID does not match bound target PID",
            )

    def _activate_hwnd(self, hwnd_int: int, expected_pid: int, *, deadline: float, stage: str) -> None:
        fg = self._user32.GetForegroundWindow()
        if fg and int(fg) == hwnd_int:
            self._verify_foreground(hwnd_int, expected_pid, stage=stage)
            return

        _check_deadline(deadline, stage=stage)
        api_return = int(self._user32.SetForegroundWindow(hwnd_int))
        fg = self._user32.GetForegroundWindow()
        if fg and int(fg) == hwnd_int:
            self._verify_foreground(hwnd_int, expected_pid, stage=stage)
            return

        details: Dict[str, JsonValue] = {
            "target_hwnd": hex(hwnd_int),
            "target_process_id": expected_pid,
            "set_foreground_window_return": api_return,
            "observed_foreground_hwnd": hex(int(fg)) if fg else None,
        }
        if api_return == 0:
            raise UIInteractionError(
                stage=stage,
                code="foreground_activation_denied",
                message=(
                    "SetForegroundWindow returned FALSE and observed foreground state "
                    "still identifies a different window"
                ),
                details=details,
                requires_reconciliation=False,
            )

        while time.monotonic() < deadline:
            fg = self._user32.GetForegroundWindow()
            if fg and int(fg) == hwnd_int:
                self._verify_foreground(hwnd_int, expected_pid, stage=stage)
                return
            time.sleep(0.03)

        details["observed_foreground_hwnd"] = hex(int(fg)) if fg else None
        raise UIInteractionError(
            stage=stage,
            code="focus_verification_failed",
            message=(
                "SetForegroundWindow returned TRUE, but observed foreground HWND "
                f"({fg}) did not match target ({hwnd_int}) before the deadline"
            ),
            details=details,
        )

    def _capture_control_state(self, elem_ptr: int, *, op: UIInteractionOp) -> Dict[str, JsonValue]:
        is_enabled = self._core.read_bool_prop(elem_ptr, 28)
        has_focus = self._core.read_bool_prop(elem_ptr, 26)
        is_pw = bool(self._core.read_bool_prop(elem_ptr, 35) or False)
        state: Dict[str, JsonValue] = {
            "is_enabled": is_enabled,
            "has_keyboard_focus": has_focus,
        }
        if op in (UIInteractionOp.VALUE_SET, UIInteractionOp.KEYBOARD_FALLBACK):
            _, txt = self._core.read_patterns_and_text(elem_ptr, is_password=is_pw)
            if txt is not None:
                state["value"] = "[REDACTED]" if is_pw else txt
        elif op == UIInteractionOp.SELECTION_SELECT:
            try:
                p = self._get_pattern(elem_ptr, UIA_SELECTION_ITEM_PATTERN_ID)
                try:
                    sel = ctypes.c_int32(0)
                    if int(self._vtable_call(p, 6, ctypes.c_int32, (ctypes.POINTER(ctypes.c_int32),), ctypes.byref(sel))) >= 0:
                        state["is_selected"] = bool(sel.value)
                finally:
                    com_release(p, vtable_caller=self._vtable_call)
            except UIInteractionError:
                pass
        elif op == UIInteractionOp.TOGGLE_SET:
            try:
                p = self._get_pattern(elem_ptr, UIA_TOGGLE_PATTERN_ID)
                try:
                    ts = ctypes.c_int32(0)
                    if int(self._vtable_call(p, 4, ctypes.c_int32, (ctypes.POINTER(ctypes.c_int32),), ctypes.byref(ts))) >= 0:
                        st = _TOGGLE_FROM_INT.get(int(ts.value))
                        if st is not None:
                            state["toggle_state"] = st.value
                finally:
                    com_release(p, vtable_caller=self._vtable_call)
            except UIInteractionError:
                pass
        elif op == UIInteractionOp.EXPAND_COLLAPSE:
            try:
                p = self._get_pattern(elem_ptr, UIA_EXPAND_COLLAPSE_PATTERN_ID)
                try:
                    es = ctypes.c_int32(0)
                    if int(self._vtable_call(p, 5, ctypes.c_int32, (ctypes.POINTER(ctypes.c_int32),), ctypes.byref(es))) >= 0:
                        st_name = _EXPAND_STATE_NAME.get(int(es.value))
                        if st_name is not None:
                            state["expand_collapse_state"] = st_name
                finally:
                    com_release(p, vtable_caller=self._vtable_call)
            except UIInteractionError:
                pass
        elif op == UIInteractionOp.SCROLL:
            try:
                p = self._get_pattern(elem_ptr, UIA_SCROLL_PATTERN_ID)
                try:
                    hp = ctypes.c_double(0.0)
                    vp = ctypes.c_double(0.0)
                    hs = ctypes.c_int32(0)
                    vs = ctypes.c_int32(0)
                    if int(self._vtable_call(p, 5, ctypes.c_int32, (ctypes.POINTER(ctypes.c_double),), ctypes.byref(hp))) >= 0:
                        state["horizontal_scroll_percent"] = round(float(hp.value), 3)
                    if int(self._vtable_call(p, 6, ctypes.c_int32, (ctypes.POINTER(ctypes.c_double),), ctypes.byref(vp))) >= 0:
                        state["vertical_scroll_percent"] = round(float(vp.value), 3)
                    if int(self._vtable_call(p, 9, ctypes.c_int32, (ctypes.POINTER(ctypes.c_int32),), ctypes.byref(hs))) >= 0:
                        state["horizontally_scrollable"] = bool(hs.value)
                    if int(self._vtable_call(p, 10, ctypes.c_int32, (ctypes.POINTER(ctypes.c_int32),), ctypes.byref(vs))) >= 0:
                        state["vertically_scrollable"] = bool(vs.value)
                finally:
                    com_release(p, vtable_caller=self._vtable_call)
            except UIInteractionError:
                pass
        return state

    def _send_keyboard_fallback(
        self, hwnd_int: int, expected_pid: int, payload: KeyboardFallbackPayload
    ) -> None:
        self._verify_foreground(hwnd_int, expected_pid, stage="keyboard_fallback")
        inputs: List[_INPUT] = []
        if payload.text is not None:
            for ch in payload.text:
                code = ord(ch)
                d = _INPUT(type=INPUT_KEYBOARD)
                d.union.ki = _KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)
                u = _INPUT(type=INPUT_KEYBOARD)
                u.union.ki = _KEYBDINPUT(
                    wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, time=0, dwExtraInfo=0
                )
                inputs.extend([d, u])
        else:
            vks: List[int] = []
            for k in payload.keys:
                ku = k.strip().upper()
                if ku in _VK_MAP:
                    vks.append(_VK_MAP[ku])
                elif len(ku) == 1 and ku.isalnum():
                    vks.append(ord(ku))
                else:
                    raise UIInteractionError(
                        stage="keyboard_fallback",
                        code="invalid_key_name",
                        message=f"Unsupported key name: {k!r}",
                    )
            for vk in vks:
                d = _INPUT(type=INPUT_KEYBOARD)
                d.union.ki = _KEYBDINPUT(wVk=vk, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
                inputs.append(d)
            for vk in reversed(vks):
                u = _INPUT(type=INPUT_KEYBOARD)
                u.union.ki = _KEYBDINPUT(wVk=vk, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
                inputs.append(u)

        arr = (_INPUT * len(inputs))(*inputs)
        sent = int(self._user32.SendInput(len(inputs), ctypes.byref(arr), ctypes.sizeof(_INPUT)))
        if sent != len(inputs):
            raise UIInteractionError(
                stage="keyboard_fallback",
                code="send_input_incomplete",
                message=f"SendInput sent {sent}/{len(inputs)} keyboard events",
            )
        self._verify_foreground(hwnd_int, expected_pid, stage="keyboard_fallback")

    def _send_mouse_fallback(
        self,
        hwnd_int: int,
        expected_pid: int,
        bbox: Optional[Tuple[int, int, int, int]],
        payload: MouseFallbackPayload,
    ) -> None:
        if bbox is None or bbox[2] <= bbox[0] or bbox[3] <= bbox[1]:
            raise UIInteractionError(
                stage="mouse_fallback",
                code="invalid_bounding_rect",
                message="Target control has no valid clickable bounding rectangle",
            )
        self._verify_foreground(hwnd_int, expected_pid, stage="mouse_fallback")
        cx = (bbox[0] + bbox[2]) // 2 + payload.offset_x
        cy = (bbox[1] + bbox[3]) // 2 + payload.offset_y
        if not (bbox[0] <= cx < bbox[2] and bbox[1] <= cy < bbox[3]):
            raise UIInteractionError(
                stage="mouse_fallback",
                code="offset_outside_control",
                message="Mouse offset falls outside target control bounding rectangle",
                category=FailureCategory.POLICY_DENIAL,
            )
        vw = int(self._user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
        vh = int(self._user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
        if vw > 0 and vh > 0:
            vx = int(self._user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
            vy = int(self._user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
            if not (vx <= cx < vx + vw and vy <= cy < vy + vh):
                raise UIInteractionError(
                    stage="mouse_fallback",
                    code="coordinates_out_of_virtual_screen",
                    message="Target control click coordinates fall outside virtual desktop bounds",
                )
            nx = int((cx - vx) * 65535 / max(1, vw - 1))
            ny = int((cy - vy) * 65535 / max(1, vh - 1))
            move_flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
        else:
            sw = int(self._user32.GetSystemMetrics(0))
            sh = int(self._user32.GetSystemMetrics(1))
            if sw <= 0 or sh <= 0:
                raise UIInteractionError(
                    stage="mouse_fallback",
                    code="display_metrics_unavailable",
                    message="Display screen metrics unavailable for mouse fallback",
                )
            if not (0 <= cx < sw and 0 <= cy < sh):
                raise UIInteractionError(
                    stage="mouse_fallback",
                    code="coordinates_out_of_screen",
                    message="Target control click coordinates fall outside primary screen bounds",
                )
            nx = int(cx * 65535 / max(1, sw - 1))
            ny = int(cy * 65535 / max(1, sh - 1))
            move_flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE

        down_flag = MOUSEEVENTF_LEFTDOWN if payload.button == MouseButton.LEFT else MOUSEEVENTF_RIGHTDOWN
        up_flag = MOUSEEVENTF_LEFTUP if payload.button == MouseButton.LEFT else MOUSEEVENTF_RIGHTUP

        events: List[_INPUT] = []
        mv = _INPUT(type=INPUT_MOUSE)
        mv.union.mi = _MOUSEINPUT(dx=nx, dy=ny, mouseData=0, dwFlags=move_flags, time=0, dwExtraInfo=0)
        events.append(mv)
        for _ in range(payload.click_count):
            dn = _INPUT(type=INPUT_MOUSE)
            dn.union.mi = _MOUSEINPUT(dx=nx, dy=ny, mouseData=0, dwFlags=down_flag, time=0, dwExtraInfo=0)
            up = _INPUT(type=INPUT_MOUSE)
            up.union.mi = _MOUSEINPUT(dx=nx, dy=ny, mouseData=0, dwFlags=up_flag, time=0, dwExtraInfo=0)
            events.extend([dn, up])

        arr = (_INPUT * len(events))(*events)
        sent = int(self._user32.SendInput(len(events), ctypes.byref(arr), ctypes.sizeof(_INPUT)))
        if sent != len(events):
            raise UIInteractionError(
                stage="mouse_fallback",
                code="send_input_incomplete",
                message=f"SendInput sent {sent}/{len(events)} mouse events",
            )
        self._verify_foreground(hwnd_int, expected_pid, stage="mouse_fallback")

    # ------------------------------------------------------------------
    # Public execution entrypoint
    # ------------------------------------------------------------------

    @contextmanager
    def _dpi_aware_scope(self) -> Iterator[None]:
        setter = getattr(self._user32, "SetThreadDpiAwarenessContext", None)
        if setter is None:
            yield
            return
        prev = None
        try:
            prev = setter(ctypes.c_void_p(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        except Exception:
            prev = None
        try:
            yield
        finally:
            if prev:
                try:
                    setter(prev)
                except Exception:
                    pass

    def _verify_preflight_window(
        self, expected: ResolvedWindowIdentity, actual: ResolvedWindowIdentity
    ) -> None:
        if expected.hwnd.lower() != actual.hwnd.lower():
            raise UIInteractionError(
                stage="preflight_revalidate",
                code="window_identity_changed",
                message=f"Window HWND changed since preflight ({expected.hwnd} != {actual.hwnd})",
                category=FailureCategory.TARGET_STALE,
            )
        if expected.process_id != actual.process_id:
            raise UIInteractionError(
                stage="preflight_revalidate",
                code="window_identity_changed",
                message=f"Window PID changed since preflight ({expected.process_id} != {actual.process_id})",
                category=FailureCategory.TARGET_STALE,
            )
        if expected.process_created_at_utc and expected.process_created_at_utc != actual.process_created_at_utc:
            raise UIInteractionError(
                stage="preflight_revalidate",
                code="window_identity_changed",
                message="Window process creation time changed since preflight (PID reuse or restart)",
                category=FailureCategory.TARGET_STALE,
            )
        if expected.executable_name and expected.executable_name.lower() != actual.executable_name.lower():
            raise UIInteractionError(
                stage="preflight_revalidate",
                code="window_identity_changed",
                message="Window executable changed since preflight",
                category=FailureCategory.TARGET_STALE,
            )
        if expected.class_name != actual.class_name:
            raise UIInteractionError(
                stage="preflight_revalidate",
                code="window_identity_changed",
                message="Window class_name changed since preflight",
                category=FailureCategory.TARGET_STALE,
            )

    def _verify_preflight_control(
        self, expected: ResolvedControlIdentity, actual: ResolvedControlIdentity
    ) -> None:
        if (
            expected.control_type != actual.control_type
            or expected.automation_id != actual.automation_id
            or expected.class_name != actual.class_name
            or expected.tree_path != actual.tree_path
            or expected.ancestors != actual.ancestors
        ):
            raise UIInteractionError(
                stage="preflight_revalidate",
                code="control_identity_changed",
                message="Control identity or tree position changed since preflight",
                category=FailureCategory.TARGET_STALE,
            )

    def execute_interaction(
        self, request: UIInteractionRequest
    ) -> UIInteractionResult:
        t0 = time.perf_counter()
        deadline = time.monotonic() + max(0.05, request.timeout_ms / 1000.0)
        bound_window: Optional[ResolvedWindowIdentity] = None
        bound_control: Optional[ResolvedControlIdentity] = None
        pre_state: Dict[str, JsonValue] = {}
        post_state: Dict[str, JsonValue] = {}
        method_used = "none"

        try:
            bound_window = self.resolve_window(
                request.window_selector, timeout_ms=request.timeout_ms
            )
            if request.expected_window is not None:
                self._verify_preflight_window(request.expected_window, bound_window)
            hwnd_int = self._revalidate_window(bound_window, stage="window_revalidate")

            if request.op == UIInteractionOp.WINDOW_ACTIVATE:
                _check_deadline(deadline, stage="window_activate")
                fg_before = self._user32.GetForegroundWindow()
                pre_state = {
                    "is_foreground": bool(fg_before and int(fg_before) == hwnd_int),
                    "is_visible": bound_window.is_visible,
                    "is_enabled": bound_window.is_enabled,
                }
                method_used = "win32_set_foreground_window"
                self._activate_hwnd(
                    hwnd_int, bound_window.process_id, deadline=deadline, stage="window_activate"
                )
                fg_after = self._user32.GetForegroundWindow()
                post_state = {
                    "is_foreground": bool(fg_after and int(fg_after) == hwnd_int),
                }
                return UIInteractionResult(
                    op=request.op,
                    worker_reported_success=True,
                    stage="complete",
                    method_used=method_used,
                    bound_window=bound_window,
                    pre_state=pre_state,
                    post_state=post_state,
                    elapsed_ms=max(0, int((time.perf_counter() - t0) * 1000)),
                )

            assert request.control_selector is not None
            with self._core.com_session() as uia_ptr:
                self._revalidate_window(bound_window, stage="control_resolve")
                matches = self._collect_matching_controls(
                    uia_ptr=uia_ptr,
                    hwnd_int=hwnd_int,
                    selector=request.control_selector,
                    deadline=deadline,
                )
                try:
                    if not matches:
                        raise UIInteractionError(
                            stage="control_resolve",
                            code="target_not_found",
                            message="No control matched ControlSelector",
                            category=FailureCategory.TARGET_NOT_FOUND,
                        )
                    if len(matches) > 1:
                        raise UIInteractionError(
                            stage="control_resolve",
                            code="target_ambiguous",
                            message=f"ControlSelector matched {len(matches)} controls (expected 1)",
                            category=FailureCategory.TARGET_AMBIGUOUS,
                        )
                    bound_control = self._build_resolved_control_identity(bound_window, matches[0])
                    if request.expected_control is not None:
                        self._verify_preflight_control(request.expected_control, bound_control)
                    elem_ptr = matches[0].ptr
                    pre_state = self._capture_control_state(elem_ptr, op=request.op)
                    enabled = pre_state.get("is_enabled")
                    if enabled is False and request.op != UIInteractionOp.SCROLL:
                        raise UIInteractionError(
                            stage="precondition",
                            code="control_disabled",
                            message="Target control is disabled",
                        )

                    if request.op == UIInteractionOp.CONTROL_FOCUS:
                        assert isinstance(request.payload, ControlFocusPayload)
                        method_used = "uia_set_focus"
                        hr = int(self._vtable_call(elem_ptr, 3, ctypes.c_int32, ()))
                        if hr < 0:
                            raise UIInteractionError(
                                stage="control_focus",
                                code="set_focus_failed",
                                message=f"IUIAutomationElement::SetFocus failed (hr={hr:#x})",
                            )

                    elif request.op == UIInteractionOp.VALUE_SET:
                        assert isinstance(request.payload, ValueSetPayload)
                        method_used = "uia_value_pattern"
                        pat = self._get_pattern(elem_ptr, UIA_VALUE_PATTERN_ID)
                        try:
                            ro = ctypes.c_int32(0)
                            hr_ro = int(
                                self._vtable_call(
                                    pat, 5, ctypes.c_int32, (ctypes.POINTER(ctypes.c_int32),), ctypes.byref(ro)
                                )
                            )
                            if hr_ro >= 0 and ro.value:
                                raise UIInteractionError(
                                    stage="value_set",
                                    code="read_only_control",
                                    message="ValuePattern reports control is read-only",
                                )
                            bstr = self._oleaut32.SysAllocString(request.payload.value)
                            if not bstr:
                                raise UIInteractionError(
                                    stage="value_set",
                                    code="bstr_alloc_failed",
                                    message="SysAllocString failed",
                                )
                            try:
                                hr_set = int(
                                    self._vtable_call(
                                        pat, 3, ctypes.c_int32, (ctypes.c_void_p,), bstr
                                    )
                                )
                                if hr_set < 0:
                                    raise UIInteractionError(
                                        stage="value_set",
                                        code="set_value_failed",
                                        message=f"ValuePattern::SetValue failed (hr={hr_set:#x})",
                                    )
                            finally:
                                self._oleaut32.SysFreeString(bstr)
                        finally:
                            com_release(pat, vtable_caller=self._vtable_call)

                    elif request.op == UIInteractionOp.BUTTON_INVOKE:
                        assert isinstance(request.payload, ButtonInvokePayload)
                        method_used = "uia_invoke_pattern"
                        pat = self._get_pattern(elem_ptr, UIA_INVOKE_PATTERN_ID)
                        try:
                            hr_inv = int(self._vtable_call(pat, 3, ctypes.c_int32, ()))
                            if hr_inv < 0:
                                raise UIInteractionError(
                                    stage="button_invoke",
                                    code="invoke_failed",
                                    message=f"InvokePattern::Invoke failed (hr={hr_inv:#x})",
                                )
                        finally:
                            com_release(pat, vtable_caller=self._vtable_call)

                    elif request.op == UIInteractionOp.SELECTION_SELECT:
                        assert isinstance(request.payload, SelectionSelectPayload)
                        method_used = "uia_selection_item_pattern"
                        pat = self._get_pattern(elem_ptr, UIA_SELECTION_ITEM_PATTERN_ID)
                        slot = {
                            SelectionMode.SELECT: 3,
                            SelectionMode.ADD: 4,
                            SelectionMode.REMOVE: 5,
                        }[request.payload.mode]
                        try:
                            hr_sel = int(self._vtable_call(pat, slot, ctypes.c_int32, ()))
                            if hr_sel < 0:
                                raise UIInteractionError(
                                    stage="selection_select",
                                    code="selection_failed",
                                    message=f"SelectionItemPattern failed (hr={hr_sel:#x})",
                                )
                        finally:
                            com_release(pat, vtable_caller=self._vtable_call)

                    elif request.op == UIInteractionOp.TOGGLE_SET:
                        assert isinstance(request.payload, ToggleSetPayload)
                        method_used = "uia_toggle_pattern"
                        pat = self._get_pattern(elem_ptr, UIA_TOGGLE_PATTERN_ID)
                        try:
                            def _read_toggle_state() -> Optional[ToggleState]:
                                ts = ctypes.c_int32(0)
                                hr_ts = int(
                                    self._vtable_call(
                                        pat, 4, ctypes.c_int32, (ctypes.POINTER(ctypes.c_int32),), ctypes.byref(ts)
                                    )
                                )
                                if hr_ts < 0:
                                    raise UIInteractionError(
                                        stage="toggle_set",
                                        code="toggle_read_failed",
                                        message="Failed to read CurrentToggleState",
                                    )
                                return _TOGGLE_FROM_INT.get(int(ts.value))

                            initial_state = _read_toggle_state()
                            current_state = initial_state
                            if current_state != request.payload.target_state:
                                # UIA ToggleState has at most 3 states (Off, On, Indeterminate),
                                # so any reachable state is at most 2 transitions away.
                                for _ in range(2):
                                    _check_deadline(deadline, stage="toggle_set")
                                    hr_tg = int(self._vtable_call(pat, 3, ctypes.c_int32, ()))
                                    if hr_tg < 0:
                                        raise UIInteractionError(
                                            stage="toggle_set",
                                            code="toggle_failed",
                                            message=f"TogglePattern::Toggle failed (hr={hr_tg:#x})",
                                        )
                                    next_state = _read_toggle_state()
                                    if next_state == request.payload.target_state:
                                        current_state = next_state
                                        break
                                    if next_state == current_state or next_state == initial_state:
                                        raise UIInteractionError(
                                            stage="toggle_set",
                                            code="toggle_state_unreachable",
                                            message=(
                                                f"Target toggle state '{request.payload.target_state.value}' "
                                                f"is unreachable (observed '{next_state.value if next_state else None}')"
                                            ),
                                        )
                                    current_state = next_state
                        finally:
                            com_release(pat, vtable_caller=self._vtable_call)

                    elif request.op == UIInteractionOp.EXPAND_COLLAPSE:
                        assert isinstance(request.payload, ExpandCollapsePayload)
                        method_used = "uia_expand_collapse_pattern"
                        pat = self._get_pattern(elem_ptr, UIA_EXPAND_COLLAPSE_PATTERN_ID)
                        slot = 3 if request.payload.target_state == ExpandCollapseState.EXPANDED else 4
                        try:
                            if pre_state.get("expand_collapse_state") != request.payload.target_state.value:
                                hr_ec = int(self._vtable_call(pat, slot, ctypes.c_int32, ()))
                                if hr_ec < 0:
                                    raise UIInteractionError(
                                        stage="expand_collapse",
                                        code="expand_collapse_failed",
                                        message=f"ExpandCollapsePattern failed (hr={hr_ec:#x})",
                                    )
                        finally:
                            com_release(pat, vtable_caller=self._vtable_call)

                    elif request.op == UIInteractionOp.SCROLL:
                        assert isinstance(request.payload, ScrollPayload)
                        method_used = "uia_scroll_pattern"
                        pat = self._get_pattern(elem_ptr, UIA_SCROLL_PATTERN_ID)
                        try:
                            hr_sc = int(
                                self._vtable_call(
                                    pat,
                                    3,
                                    ctypes.c_int32,
                                    (ctypes.c_int32, ctypes.c_int32),
                                    _SCROLL_INT[request.payload.horizontal],
                                    _SCROLL_INT[request.payload.vertical],
                                )
                            )
                            if hr_sc < 0:
                                raise UIInteractionError(
                                    stage="scroll",
                                    code="scroll_failed",
                                    message=f"ScrollPattern::Scroll failed (hr={hr_sc:#x})",
                                )
                        finally:
                            com_release(pat, vtable_caller=self._vtable_call)

                    elif request.op == UIInteractionOp.KEYBOARD_FALLBACK:
                        assert isinstance(request.payload, KeyboardFallbackPayload)
                        if not request.fallback_policy.allow_keyboard_fallback:
                            raise UIInteractionError(
                                stage="keyboard_fallback",
                                code="fallback_not_authorized",
                                message="Keyboard fallback not authorized",
                                category=FailureCategory.POLICY_DENIAL,
                            )
                        method_used = "controlled_keyboard_fallback"
                        self._activate_hwnd(
                            hwnd_int, bound_window.process_id, deadline=deadline, stage="keyboard_fallback"
                        )
                        hr_focus = int(self._vtable_call(elem_ptr, 3, ctypes.c_int32, ()))
                        if hr_focus < 0:
                            raise UIInteractionError(
                                stage="keyboard_fallback",
                                code="set_focus_failed",
                                message=f"IUIAutomationElement::SetFocus failed (hr={hr_focus:#x})",
                            )
                        self._send_keyboard_fallback(
                            hwnd_int, bound_window.process_id, request.payload
                        )

                    elif request.op == UIInteractionOp.MOUSE_FALLBACK:
                        assert isinstance(request.payload, MouseFallbackPayload)
                        if not request.fallback_policy.allow_mouse_fallback:
                            raise UIInteractionError(
                                stage="mouse_fallback",
                                code="fallback_not_authorized",
                                message="Mouse fallback not authorized",
                                category=FailureCategory.POLICY_DENIAL,
                            )
                        method_used = "controlled_mouse_fallback"
                        self._activate_hwnd(
                            hwnd_int, bound_window.process_id, deadline=deadline, stage="mouse_fallback"
                        )
                        with self._dpi_aware_scope():
                            fresh_bbox = self._read_bounding_rect(elem_ptr) or bound_control.bounding_rect
                            self._send_mouse_fallback(
                                hwnd_int, bound_window.process_id, fresh_bbox, request.payload
                            )

                    # Post-state capture & state-transition verification
                    post_state = self._capture_control_state(elem_ptr, op=request.op)
                    self._verify_post_state(request, post_state)

                    return UIInteractionResult(
                        op=request.op,
                        worker_reported_success=True,
                        stage="complete",
                        method_used=method_used,
                        bound_window=bound_window,
                        bound_control=bound_control,
                        pre_state=pre_state,
                        post_state=post_state,
                        elapsed_ms=max(0, int((time.perf_counter() - t0) * 1000)),
                    )
                finally:
                    for m in matches:
                        com_release(m.ptr, vtable_caller=self._vtable_call)
        except UIInteractionError as exc:
            return UIInteractionResult(
                op=request.op,
                worker_reported_success=False,
                stage=exc.stage,
                method_used=method_used,
                bound_window=bound_window,
                bound_control=bound_control,
                pre_state=pre_state,
                post_state=post_state,
                elapsed_ms=max(0, int((time.perf_counter() - t0) * 1000)),
                failure=FailureRecord(
                    category=exc.category,
                    code=f"{exc.stage}:{exc.code}",
                    message=exc.message,
                    retryable=False,
                    requires_reconciliation=exc.requires_reconciliation,
                    details=exc.details,
                ),
            )

    def _verify_post_state(
        self, request: UIInteractionRequest, post_state: Dict[str, JsonValue]
    ) -> None:
        if request.op == UIInteractionOp.VALUE_SET:
            assert isinstance(request.payload, ValueSetPayload)
            if "value" in post_state and post_state["value"] not in (request.payload.value, "[REDACTED]"):
                raise UIInteractionError(
                    stage="post_verify",
                    code="value_mismatch",
                    message="Control value did not match expected ValueSetPayload",
                )
        elif request.op == UIInteractionOp.SELECTION_SELECT:
            assert isinstance(request.payload, SelectionSelectPayload)
            expected_sel = request.payload.mode != SelectionMode.REMOVE
            if post_state.get("is_selected") != expected_sel:
                raise UIInteractionError(
                    stage="post_verify",
                    code="selection_state_mismatch",
                    message=f"Expected is_selected={expected_sel}, got {post_state.get('is_selected')}",
                )
        elif request.op == UIInteractionOp.TOGGLE_SET:
            assert isinstance(request.payload, ToggleSetPayload)
            if post_state.get("toggle_state") != request.payload.target_state.value:
                raise UIInteractionError(
                    stage="post_verify",
                    code="toggle_state_mismatch",
                    message=(
                        f"Expected toggle_state={request.payload.target_state.value}, "
                        f"got {post_state.get('toggle_state')}"
                    ),
                )
        elif request.op == UIInteractionOp.EXPAND_COLLAPSE:
            assert isinstance(request.payload, ExpandCollapsePayload)
            if post_state.get("expand_collapse_state") != request.payload.target_state.value:
                raise UIInteractionError(
                    stage="post_verify",
                    code="expand_collapse_mismatch",
                    message=(
                        f"Expected expand_collapse_state={request.payload.target_state.value}, "
                        f"got {post_state.get('expand_collapse_state')}"
                    ),
                )
