"""Strictly read-only native Windows UI Automation (COM) & Win32 window observer.

Security & safety boundaries:
- Never invokes UIA patterns (no Invoke, SetValue, Close, Move, Resize, SetFocus).
- Never sends keyboard/mouse input or modifies application state.
- Bounds traversal by max_depth, max_nodes, and wall-clock timeout_ms.
- Initializes COM per call with apartment-mode awareness and releases every COM
  interface pointer and BSTR in guaranteed cleanup blocks.
"""

from __future__ import annotations

import ctypes
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Protocol, Sequence, Tuple

import psutil

from jarvis_core.contracts.common import utc_now_iso

# COM / UIA constants
COINIT_MULTITHREADED = 0x0
CLSCTX_INPROC_SERVER = 0x1
S_OK = 0
S_FALSE = 1
RPC_E_CHANGED_MODE = -2147417850  # 0x80010106 signed 32-bit
UIA_E_ELEMENTNOTAVAILABLE = -2147220991  # 0x80040201

CLSID_CUIAutomation = "{FF48DBA4-60EF-4201-AA87-54103EEF594E}"
IID_IUIAutomation = "{30CBE57D-D9D0-452A-AB13-7AC5AC4825EE}"

# Read-only UIA Pattern IDs (only queried for capability presence or read-only text/value)
UIA_INVOKE_PATTERN_ID = 10000
UIA_SELECTION_PATTERN_ID = 10001
UIA_VALUE_PATTERN_ID = 10002
UIA_WINDOW_PATTERN_ID = 10009
UIA_TEXT_PATTERN_ID = 10014
UIA_TOGGLE_PATTERN_ID = 10015

_KNOWN_PATTERNS: Tuple[Tuple[int, str], ...] = (
    (UIA_WINDOW_PATTERN_ID, "WindowPattern"),
    (UIA_TEXT_PATTERN_ID, "TextPattern"),
    (UIA_VALUE_PATTERN_ID, "ValuePattern"),
    (UIA_INVOKE_PATTERN_ID, "InvokePattern"),
    (UIA_SELECTION_PATTERN_ID, "SelectionPattern"),
    (UIA_TOGGLE_PATTERN_ID, "TogglePattern"),
)

_CONTROL_TYPE_NAMES: Dict[int, str] = {
    50000: "Button",
    50001: "Calendar",
    50002: "CheckBox",
    50003: "ComboBox",
    50004: "Edit",
    50005: "Hyperlink",
    50006: "Image",
    50007: "ListItem",
    50008: "List",
    50009: "Menu",
    50010: "MenuBar",
    50011: "MenuItem",
    50012: "ProgressBar",
    50013: "RadioButton",
    50014: "ScrollBar",
    50015: "Slider",
    50016: "Spinner",
    50017: "StatusBar",
    50018: "Tab",
    50019: "TabItem",
    50020: "Text",
    50021: "ToolBar",
    50022: "ToolTip",
    50023: "Tree",
    50024: "TreeItem",
    50025: "Custom",
    50026: "Group",
    50027: "Thumb",
    50028: "DataGrid",
    50029: "DataItem",
    50030: "Document",
    50031: "SplitButton",
    50032: "Window",
    50033: "Pane",
    50034: "Header",
    50035: "HeaderItem",
    50036: "Table",
    50037: "TitleBar",
    50038: "Separator",
}


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, guid_str: str) -> _GUID:
        clean = guid_str.strip("{}")
        parts = clean.split("-")
        d4 = bytes.fromhex(parts[3] + parts[4])
        return cls(
            int(parts[0], 16),
            int(parts[1], 16),
            int(parts[2], 16),
            (ctypes.c_ubyte * 8)(*d4),
        )


def _com_vtable_call(
    ptr: int,
    index: int,
    restype: Any,
    argtypes: Sequence[Any],
    *args: Any,
) -> Any:
    """Invoke a COM vtable slot on interface pointer *ptr*."""
    vtable_ptr = ctypes.cast(ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    fn_addr = vtable_ptr[index]
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    fn = proto(fn_addr)
    return fn(ptr, *args)


def _com_release(ptr: Optional[int]) -> None:
    if ptr:
        try:
            _com_vtable_call(ptr, 2, ctypes.c_uint32, ())
        except Exception:
            pass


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


@dataclass(frozen=True, slots=True)
class _WindowMeta:
    hwnd: int
    process_id: int
    process_name: str
    title: str
    class_name: str
    is_visible: bool
    is_enabled: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hwnd": hex(self.hwnd),
            "process_id": self.process_id,
            "process_name": self.process_name,
            "title": self.title,
            "class_name": self.class_name,
            "is_visible": self.is_visible,
            "is_enabled": self.is_enabled,
        }


class NativeWindowsUiaBackend:
    """Strictly read-only Windows UIA COM & Win32 window observer."""

    observer_id = "windows.uia.com_native:1.0"

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("NativeWindowsUiaBackend requires Windows (win32)")
        self._user32 = ctypes.WinDLL("user32", use_last_error=True)
        self._ole32 = ctypes.WinDLL("ole32", use_last_error=True)
        self._oleaut32 = ctypes.WinDLL("oleaut32", use_last_error=True)
        self._configure_apis()

    def _configure_apis(self) -> None:
        self._ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self._ole32.CoInitializeEx.restype = ctypes.c_int32
        self._ole32.CoUninitialize.argtypes = []
        self._ole32.CoUninitialize.restype = None
        self._ole32.CoCreateInstance.argtypes = [
            ctypes.POINTER(_GUID),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self._ole32.CoCreateInstance.restype = ctypes.c_int32

        self._oleaut32.SysAllocString.argtypes = [ctypes.c_wchar_p]
        self._oleaut32.SysAllocString.restype = ctypes.c_void_p
        self._oleaut32.SysFreeString.argtypes = [ctypes.c_void_p]
        self._oleaut32.SysFreeString.restype = None

        self._user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
        self._user32.IsWindowVisible.restype = ctypes.c_int32
        self._user32.IsWindowEnabled.argtypes = [ctypes.c_void_p]
        self._user32.IsWindowEnabled.restype = ctypes.c_int32
        self._user32.GetWindowTextLengthW.argtypes = [ctypes.c_void_p]
        self._user32.GetWindowTextLengthW.restype = ctypes.c_int32
        self._user32.GetWindowTextW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_int32,
        ]
        self._user32.GetWindowTextW.restype = ctypes.c_int32
        self._user32.GetClassNameW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_int32,
        ]
        self._user32.GetClassNameW.restype = ctypes.c_int32
        self._user32.GetWindowThreadProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._user32.GetWindowThreadProcessId.restype = ctypes.c_uint32

    @contextmanager
    def _com_session(self) -> Iterator[int]:
        hr = int(self._ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
        should_uninit = hr in (S_OK, S_FALSE)
        if hr not in (S_OK, S_FALSE, RPC_E_CHANGED_MODE):
            raise RuntimeError(f"CoInitializeEx failed (hr={hr:#x})")

        uia_ptr = ctypes.c_void_p()
        clsid = _GUID.from_str(CLSID_CUIAutomation)
        iid = _GUID.from_str(IID_IUIAutomation)
        try:
            hr_inst = int(
                self._ole32.CoCreateInstance(
                    ctypes.byref(clsid),
                    None,
                    CLSCTX_INPROC_SERVER,
                    ctypes.byref(iid),
                    ctypes.byref(uia_ptr),
                )
            )
            if hr_inst < 0 or not uia_ptr.value:
                raise RuntimeError(f"CoCreateInstance(CUIAutomation) failed (hr={hr_inst:#x})")
            yield int(uia_ptr.value)
        finally:
            _com_release(uia_ptr.value)
            if should_uninit:
                self._ole32.CoUninitialize()

    def _read_bstr_prop(self, elem_ptr: int, vtable_idx: int) -> str:
        bstr_ptr = ctypes.c_void_p()
        hr = int(
            _com_vtable_call(
                elem_ptr,
                vtable_idx,
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_void_p),),
                ctypes.byref(bstr_ptr),
            )
        )
        if hr < 0 or not bstr_ptr.value:
            return ""
        try:
            return ctypes.wstring_at(bstr_ptr.value)
        finally:
            self._oleaut32.SysFreeString(bstr_ptr.value)

    def _read_int_prop(self, elem_ptr: int, vtable_idx: int) -> Optional[int]:
        val = ctypes.c_int32(0)
        hr = int(
            _com_vtable_call(
                elem_ptr,
                vtable_idx,
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_int32),),
                ctypes.byref(val),
            )
        )
        return int(val.value) if hr >= 0 else None

    def _read_bool_prop(self, elem_ptr: int, vtable_idx: int) -> Optional[bool]:
        val = ctypes.c_int32(0)
        hr = int(
            _com_vtable_call(
                elem_ptr,
                vtable_idx,
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_int32),),
                ctypes.byref(val),
            )
        )
        return bool(val.value) if hr >= 0 else None

    def _read_patterns_and_text(self, elem_ptr: int, is_password: bool) -> Tuple[List[str], Optional[str]]:
        patterns: List[str] = []
        text_val: Optional[str] = None
        for pat_id, pat_name in _KNOWN_PATTERNS:
            pat_ptr = ctypes.c_void_p()
            hr = int(
                _com_vtable_call(
                    elem_ptr,
                    16,  # IUIAutomationElement::GetCurrentPattern
                    ctypes.c_int32,
                    (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                    pat_id,
                    ctypes.byref(pat_ptr),
                )
            )
            if hr >= 0 and pat_ptr.value:
                patterns.append(pat_name)
                try:
                    if not is_password and text_val is None:
                        if pat_id == UIA_TEXT_PATTERN_ID:
                            range_ptr = ctypes.c_void_p()
                            hr_rng = int(
                                _com_vtable_call(
                                    int(pat_ptr.value),
                                    7,  # IUIAutomationTextPattern::get_DocumentRange
                                    ctypes.c_int32,
                                    (ctypes.POINTER(ctypes.c_void_p),),
                                    ctypes.byref(range_ptr),
                                )
                            )
                            if hr_rng >= 0 and range_ptr.value:
                                try:
                                    bstr_txt = ctypes.c_void_p()
                                    hr_txt = int(
                                        _com_vtable_call(
                                            int(range_ptr.value),
                                            12,  # IUIAutomationTextRange::GetText
                                            ctypes.c_int32,
                                            (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                                            4096,
                                            ctypes.byref(bstr_txt),
                                        )
                                    )
                                    if hr_txt >= 0 and bstr_txt.value:
                                        try:
                                            text_val = ctypes.wstring_at(bstr_txt.value)
                                        finally:
                                            self._oleaut32.SysFreeString(bstr_txt.value)
                                finally:
                                    _com_release(range_ptr.value)
                        elif pat_id == UIA_VALUE_PATTERN_ID:
                            bstr_val = ctypes.c_void_p()
                            hr_val = int(
                                _com_vtable_call(
                                    int(pat_ptr.value),
                                    4,  # IUIAutomationValuePattern::get_CurrentValue
                                    ctypes.c_int32,
                                    (ctypes.POINTER(ctypes.c_void_p),),
                                    ctypes.byref(bstr_val),
                                )
                            )
                            if hr_val >= 0 and bstr_val.value:
                                try:
                                    text_val = ctypes.wstring_at(bstr_val.value)
                                finally:
                                    self._oleaut32.SysFreeString(bstr_val.value)
                finally:
                    _com_release(pat_ptr.value)
        return patterns, text_val

    def _enum_win32_windows(self, *, deadline: float) -> Tuple[List[_WindowMeta], List[str]]:
        windows: List[_WindowMeta] = []
        partial_reasons: List[str] = []
        enum_proc_type = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p)
        self._user32.EnumWindows.argtypes = [enum_proc_type, ctypes.c_void_p]
        self._user32.EnumWindows.restype = ctypes.c_int32

        def _cb(hwnd_val: int, _lparam: int) -> int:
            if time.monotonic() >= deadline:
                if "timeout_during_window_enum" not in partial_reasons:
                    partial_reasons.append("timeout_during_window_enum")
                return 0
            if not self._user32.IsWindowVisible(hwnd_val):
                return 1
            tlen = int(self._user32.GetWindowTextLengthW(hwnd_val))
            title = ""
            if tlen > 0:
                buf = ctypes.create_unicode_buffer(tlen + 1)
                self._user32.GetWindowTextW(hwnd_val, buf, tlen + 1)
                title = buf.value
            cbuf = ctypes.create_unicode_buffer(256)
            self._user32.GetClassNameW(hwnd_val, cbuf, 256)
            cls_name = cbuf.value
            pid = ctypes.c_uint32(0)
            self._user32.GetWindowThreadProcessId(hwnd_val, ctypes.byref(pid))
            proc_name = ""
            if pid.value:
                try:
                    proc_name = psutil.Process(int(pid.value)).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = ""
            if title or proc_name:
                windows.append(
                    _WindowMeta(
                        hwnd=int(hwnd_val),
                        process_id=int(pid.value),
                        process_name=proc_name,
                        title=title,
                        class_name=cls_name,
                        is_visible=True,
                        is_enabled=bool(self._user32.IsWindowEnabled(hwnd_val)),
                    )
                )
            return 1

        cb_fn = enum_proc_type(_cb)
        self._user32.EnumWindows(cb_fn, None)
        return windows, partial_reasons

    def enumerate_windows(self, *, timeout_ms: int = 4000) -> Dict[str, Any]:
        deadline = time.monotonic() + max(0.05, timeout_ms / 1000.0)
        windows, partial_reasons = self._enum_win32_windows(deadline=deadline)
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

    def _walk_uia_tree(
        self,
        *,
        walker_ptr: int,
        elem_ptr: int,
        depth: int,
        max_depth: int,
        max_nodes: int,
        deadline: float,
        counter: List[int],
        partial_reasons: List[str],
    ) -> Optional[Dict[str, Any]]:
        if time.monotonic() >= deadline:
            if "timeout_during_tree_walk" not in partial_reasons:
                partial_reasons.append("timeout_during_tree_walk")
            return None
        if counter[0] >= max_nodes:
            if "max_nodes_reached" not in partial_reasons:
                partial_reasons.append("max_nodes_reached")
            return None

        counter[0] += 1
        ct_id = self._read_int_prop(elem_ptr, 21)
        ct_name = _CONTROL_TYPE_NAMES.get(ct_id, f"ControlType({ct_id})") if ct_id is not None else ""
        is_pw = bool(self._read_bool_prop(elem_ptr, 35) or False)
        patterns, text_val = self._read_patterns_and_text(elem_ptr, is_password=is_pw)
        if is_pw and text_val is not None:
            text_val = "[REDACTED]"

        node: Dict[str, Any] = {
            "name": self._read_bstr_prop(elem_ptr, 23),
            "automation_id": self._read_bstr_prop(elem_ptr, 29),
            "control_type": ct_name,
            "localized_control_type": self._read_bstr_prop(elem_ptr, 22),
            "class_name": self._read_bstr_prop(elem_ptr, 30),
            "process_id": self._read_int_prop(elem_ptr, 20),
            "is_enabled": self._read_bool_prop(elem_ptr, 28),
            "is_offscreen": self._read_bool_prop(elem_ptr, 38),
            "is_password": is_pw,
            "patterns": patterns,
            "text": text_val,
            "redacted": is_pw,
            "children": [],
        }

        if depth >= max_depth:
            return node

        child_ptr = ctypes.c_void_p()
        hr_child = int(
            _com_vtable_call(
                walker_ptr,
                4,  # IUIAutomationTreeWalker::GetFirstChildElement
                ctypes.c_int32,
                (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                elem_ptr,
                ctypes.byref(child_ptr),
            )
        )
        if hr_child < 0:
            if "partial_child_access_error" not in partial_reasons:
                partial_reasons.append("partial_child_access_error")
            return node

        curr_ptr = int(child_ptr.value) if child_ptr.value else 0
        while curr_ptr:
            try:
                child_node = self._walk_uia_tree(
                    walker_ptr=walker_ptr,
                    elem_ptr=curr_ptr,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_nodes=max_nodes,
                    deadline=deadline,
                    counter=counter,
                    partial_reasons=partial_reasons,
                )
                if child_node is not None:
                    node["children"].append(child_node)

                if counter[0] >= max_nodes or time.monotonic() >= deadline:
                    break

                next_ptr = ctypes.c_void_p()
                hr_next = int(
                    _com_vtable_call(
                        walker_ptr,
                        6,  # IUIAutomationTreeWalker::GetNextSiblingElement
                        ctypes.c_int32,
                        (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                        curr_ptr,
                        ctypes.byref(next_ptr),
                    )
                )
                next_val = int(next_ptr.value) if hr_next >= 0 and next_ptr.value else 0
            finally:
                _com_release(curr_ptr)
            curr_ptr = next_val

        return node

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
        windows, partial_reasons = self._enum_win32_windows(deadline=deadline)
        matches: List[_WindowMeta] = []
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
            # Prefer exact/first match only if caller didn't want ambiguity? No, fail closed on ambiguity
            return {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": utc_now_iso(),
                "observer_id": self.observer_id,
                "error_code": "target_ambiguous",
                "error_message": f"Multiple ({len(matches)}) top-level windows matched target criteria",
            }

        selected = matches[0]
        with self._com_session() as uia_ptr:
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
                tree = self._walk_uia_tree(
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
