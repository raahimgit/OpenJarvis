"""Shared strictly read-only Windows COM/UIA and Win32 window enumeration core.

Safety & COM threading rules:
- Strictly read-only: no UIA pattern invocation, no SetFocus/SetValue, no SendInput.
- Every COM session initializes MTA (COINIT_MULTITHREADED) per call on the active
  thread, handles RPC_E_CHANGED_MODE without unbalanced CoUninitialize, and never
  shares raw COM interface pointers across threads or apartments.
- Releases every acquired COM interface pointer and BSTR in guaranteed cleanup blocks.
- Safe to import on Linux/WSL (WinDLLs are loaded only on win32 or when injected).
"""

from __future__ import annotations

import ctypes
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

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

# Read-only UIA Pattern IDs
UIA_INVOKE_PATTERN_ID = 10000
UIA_SELECTION_PATTERN_ID = 10001
UIA_VALUE_PATTERN_ID = 10002
UIA_SCROLL_PATTERN_ID = 10004
UIA_EXPAND_COLLAPSE_PATTERN_ID = 10005
UIA_WINDOW_PATTERN_ID = 10009
UIA_SELECTION_ITEM_PATTERN_ID = 10010
UIA_TEXT_PATTERN_ID = 10014
UIA_TOGGLE_PATTERN_ID = 10015

KNOWN_PATTERNS: Tuple[Tuple[int, str], ...] = (
    (UIA_WINDOW_PATTERN_ID, "WindowPattern"),
    # Prefer ValuePattern for editable controls; TextPattern may expose a
    # document-range representation with provider-specific cursor artifacts.
    (UIA_VALUE_PATTERN_ID, "ValuePattern"),
    (UIA_TEXT_PATTERN_ID, "TextPattern"),
    (UIA_INVOKE_PATTERN_ID, "InvokePattern"),
    (UIA_SELECTION_PATTERN_ID, "SelectionPattern"),
    (UIA_SELECTION_ITEM_PATTERN_ID, "SelectionItemPattern"),
    (UIA_TOGGLE_PATTERN_ID, "TogglePattern"),
    (UIA_EXPAND_COLLAPSE_PATTERN_ID, "ExpandCollapsePattern"),
    (UIA_SCROLL_PATTERN_ID, "ScrollPattern"),
)

CONTROL_TYPE_NAMES: Dict[int, str] = {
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


def com_vtable_call(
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


def com_release(
    ptr: Optional[int],
    *,
    vtable_caller: Any = com_vtable_call,
) -> None:
    """Safely release a COM interface pointer (vtable slot 2)."""
    if ptr:
        try:
            vtable_caller(ptr, 2, ctypes.c_uint32, ())
        except Exception:
            pass


@dataclass(frozen=True, slots=True)
class WindowMeta:
    """Immutable metadata for an enumerated visible top-level window."""

    hwnd: int
    process_id: int
    process_name: str
    title: str
    class_name: str
    is_visible: bool
    is_enabled: bool
    process_created_at_utc: Optional[str] = None
    executable_path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        # process_name comes from psutil.Process.name() (executable filename).
        # Preserve all V1 fields and emit V2 identity fields without fabricating missing values.
        return {
            "hwnd": hex(self.hwnd),
            "process_id": self.process_id,
            "process_name": self.process_name,
            "executable_name": self.process_name,
            "executable_path": self.executable_path,
            "process_created_at_utc": self.process_created_at_utc,
            "title": self.title,
            "class_name": self.class_name,
            "is_visible": self.is_visible,
            "is_enabled": self.is_enabled,
        }


def _read_process_metadata(pid: int) -> Tuple[str, Optional[str], Optional[str]]:
    if pid <= 0:
        return "", None, None
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        try:
            ctime = (
                datetime.fromtimestamp(proc.create_time(), tz=timezone.utc)
                .isoformat()
                .replace("+00:00", "Z")
            )
        except (psutil.Error, OSError, ValueError):
            ctime = None
        try:
            exe = proc.exe() or None
        except (psutil.Error, OSError):
            exe = None
        return name, ctime, exe
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "", None, None


class WindowsUiaCore:
    """Strictly read-only Win32/COM UIA session, window enumeration, and tree reader."""

    def __init__(
        self,
        *,
        user32: Any = None,
        ole32: Any = None,
        oleaut32: Any = None,
        vtable_caller: Any = com_vtable_call,
    ) -> None:
        if user32 is None or ole32 is None or oleaut32 is None:
            if sys.platform != "win32":
                raise RuntimeError("WindowsUiaCore requires Windows (win32)")
            user32 = user32 or ctypes.WinDLL("user32", use_last_error=True)
            ole32 = ole32 or ctypes.WinDLL("ole32", use_last_error=True)
            oleaut32 = oleaut32 or ctypes.WinDLL("oleaut32", use_last_error=True)
        self.user32 = user32
        self.ole32 = ole32
        self.oleaut32 = oleaut32
        self._vtable_call = vtable_caller
        self._configure_apis()

    def _configure_apis(self) -> None:
        self.ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self.ole32.CoInitializeEx.restype = ctypes.c_int32
        self.ole32.CoUninitialize.argtypes = []
        self.ole32.CoUninitialize.restype = None
        self.ole32.CoCreateInstance.argtypes = [
            ctypes.POINTER(_GUID),
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.ole32.CoCreateInstance.restype = ctypes.c_int32

        self.oleaut32.SysFreeString.argtypes = [ctypes.c_void_p]
        self.oleaut32.SysFreeString.restype = None

        self.user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
        self.user32.IsWindowVisible.restype = ctypes.c_int32
        self.user32.IsWindowEnabled.argtypes = [ctypes.c_void_p]
        self.user32.IsWindowEnabled.restype = ctypes.c_int32
        get_foreground_window = getattr(self.user32, "GetForegroundWindow", None)
        if get_foreground_window is not None:
            get_foreground_window.argtypes = []
            get_foreground_window.restype = ctypes.c_void_p
        self.user32.GetWindowTextLengthW.argtypes = [ctypes.c_void_p]
        self.user32.GetWindowTextLengthW.restype = ctypes.c_int32
        self.user32.GetWindowTextW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_int32,
        ]
        self.user32.GetWindowTextW.restype = ctypes.c_int32
        self.user32.GetClassNameW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_int32,
        ]
        self.user32.GetClassNameW.restype = ctypes.c_int32
        self.user32.GetWindowThreadProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self.user32.GetWindowThreadProcessId.restype = ctypes.c_uint32

    @contextmanager
    def com_session(self) -> Iterator[int]:
        """Acquire a thread-local COM MTA session and CUIAutomation pointer."""
        hr = int(self.ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
        should_uninit = hr in (S_OK, S_FALSE)
        if hr not in (S_OK, S_FALSE, RPC_E_CHANGED_MODE):
            raise RuntimeError(f"CoInitializeEx failed (hr={hr:#x})")

        uia_ptr = ctypes.c_void_p()
        clsid = _GUID.from_str(CLSID_CUIAutomation)
        iid = _GUID.from_str(IID_IUIAutomation)
        try:
            hr_inst = int(
                self.ole32.CoCreateInstance(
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
            com_release(uia_ptr.value, vtable_caller=self._vtable_call)
            if should_uninit:
                self.ole32.CoUninitialize()

    def _read_bstr_ptr(self, bstr_val: Any) -> str:
        if not bstr_val:
            return ""
        try:
            return ctypes.wstring_at(bstr_val)
        finally:
            self.oleaut32.SysFreeString(bstr_val)

    def read_bstr_prop(self, elem_ptr: int, vtable_idx: int) -> str:
        bstr_ptr = ctypes.c_void_p()
        hr = int(
            self._vtable_call(
                elem_ptr,
                vtable_idx,
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_void_p),),
                ctypes.byref(bstr_ptr),
            )
        )
        if hr < 0 or not bstr_ptr.value:
            return ""
        return self._read_bstr_ptr(bstr_ptr.value)

    def read_int_prop(self, elem_ptr: int, vtable_idx: int) -> Optional[int]:
        val = ctypes.c_int32(0)
        hr = int(
            self._vtable_call(
                elem_ptr,
                vtable_idx,
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_int32),),
                ctypes.byref(val),
            )
        )
        return int(val.value) if hr >= 0 else None

    def read_bool_prop(self, elem_ptr: int, vtable_idx: int) -> Optional[bool]:
        val = ctypes.c_int32(0)
        hr = int(
            self._vtable_call(
                elem_ptr,
                vtable_idx,
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_int32),),
                ctypes.byref(val),
            )
        )
        return bool(val.value) if hr >= 0 else None

    def read_patterns_and_text(
        self, elem_ptr: int, *, is_password: bool
    ) -> Tuple[List[str], Optional[str]]:
        patterns: List[str] = []
        text_val: Optional[str] = None
        for pat_id, pat_name in KNOWN_PATTERNS:
            pat_ptr = ctypes.c_void_p()
            hr = int(
                self._vtable_call(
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
                                self._vtable_call(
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
                                        self._vtable_call(
                                            int(range_ptr.value),
                                            12,  # IUIAutomationTextRange::GetText
                                            ctypes.c_int32,
                                            (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                                            4096,
                                            ctypes.byref(bstr_txt),
                                        )
                                    )
                                    if hr_txt >= 0 and bstr_txt.value:
                                        text_val = self._read_bstr_ptr(bstr_txt.value)
                                finally:
                                    com_release(
                                        range_ptr.value, vtable_caller=self._vtable_call
                                    )
                        elif pat_id == UIA_VALUE_PATTERN_ID:
                            bstr_val = ctypes.c_void_p()
                            hr_val = int(
                                self._vtable_call(
                                    int(pat_ptr.value),
                                    4,  # IUIAutomationValuePattern::get_CurrentValue
                                    ctypes.c_int32,
                                    (ctypes.POINTER(ctypes.c_void_p),),
                                    ctypes.byref(bstr_val),
                                )
                            )
                            if hr_val >= 0 and bstr_val.value:
                                text_val = self._read_bstr_ptr(bstr_val.value)
                finally:
                    com_release(pat_ptr.value, vtable_caller=self._vtable_call)
        return patterns, text_val

    def read_toggle_state(self, elem_ptr: int) -> Optional[str]:
        """Read CurrentToggleState without invoking TogglePattern.Toggle()."""
        pattern_ptr = ctypes.c_void_p()
        hr_pattern = int(
            self._vtable_call(
                elem_ptr,
                16,  # IUIAutomationElement::GetCurrentPattern
                ctypes.c_int32,
                (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                UIA_TOGGLE_PATTERN_ID,
                ctypes.byref(pattern_ptr),
            )
        )
        if hr_pattern < 0 or not pattern_ptr.value:
            return None
        try:
            state = ctypes.c_int32(0)
            hr_state = int(
                self._vtable_call(
                    int(pattern_ptr.value),
                    4,  # IUIAutomationTogglePattern::get_CurrentToggleState
                    ctypes.c_int32,
                    (ctypes.POINTER(ctypes.c_int32),),
                    ctypes.byref(state),
                )
            )
            return {0: "off", 1: "on", 2: "indeterminate"}.get(int(state.value)) if hr_state >= 0 else None
        finally:
            com_release(pattern_ptr.value, vtable_caller=self._vtable_call)

    def _get_current_pattern(self, elem_ptr: int, pattern_id: int) -> Optional[int]:
        pattern_ptr = ctypes.c_void_p()
        hr = int(
            self._vtable_call(
                elem_ptr,
                16,
                ctypes.c_int32,
                (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                pattern_id,
                ctypes.byref(pattern_ptr),
            )
        )
        return int(pattern_ptr.value) if hr >= 0 and pattern_ptr.value else None

    def read_selection_state(self, elem_ptr: int) -> Optional[bool]:
        pattern_ptr = self._get_current_pattern(elem_ptr, UIA_SELECTION_ITEM_PATTERN_ID)
        if pattern_ptr is None:
            return None
        try:
            value = ctypes.c_int32(0)
            hr = int(
                self._vtable_call(
                    pattern_ptr,
                    6,  # IUIAutomationSelectionItemPattern::get_CurrentIsSelected
                    ctypes.c_int32,
                    (ctypes.POINTER(ctypes.c_int32),),
                    ctypes.byref(value),
                )
            )
            return bool(value.value) if hr >= 0 else None
        finally:
            com_release(pattern_ptr, vtable_caller=self._vtable_call)

    def read_expand_collapse_state(self, elem_ptr: int) -> Optional[str]:
        pattern_ptr = self._get_current_pattern(elem_ptr, UIA_EXPAND_COLLAPSE_PATTERN_ID)
        if pattern_ptr is None:
            return None
        try:
            value = ctypes.c_int32(0)
            hr = int(
                self._vtable_call(
                    pattern_ptr,
                    5,  # IUIAutomationExpandCollapsePattern::get_CurrentState
                    ctypes.c_int32,
                    (ctypes.POINTER(ctypes.c_int32),),
                    ctypes.byref(value),
                )
            )
            return {0: "collapsed", 1: "expanded", 2: "partially_expanded", 3: "leaf_node"}.get(
                int(value.value)
            ) if hr >= 0 else None
        finally:
            com_release(pattern_ptr, vtable_caller=self._vtable_call)

    def read_scroll_percentages(self, elem_ptr: int) -> Dict[str, float]:
        pattern_ptr = self._get_current_pattern(elem_ptr, UIA_SCROLL_PATTERN_ID)
        if pattern_ptr is None:
            return {}
        values: Dict[str, float] = {}
        try:
            for slot, name in ((5, "h_scroll_pct"), (6, "v_scroll_pct")):
                value = ctypes.c_double(0.0)
                hr = int(
                    self._vtable_call(
                        pattern_ptr,
                        slot,
                        ctypes.c_int32,
                        (ctypes.POINTER(ctypes.c_double),),
                        ctypes.byref(value),
                    )
                )
                if hr >= 0:
                    values[name] = round(float(value.value), 3)
        finally:
            com_release(pattern_ptr, vtable_caller=self._vtable_call)
        return values

    def enum_win32_windows(self, *, deadline: float) -> Tuple[List[WindowMeta], List[str]]:
        windows: List[WindowMeta] = []
        partial_reasons: List[str] = []
        enum_proc_type = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p)
        self.user32.EnumWindows.argtypes = [enum_proc_type, ctypes.c_void_p]
        self.user32.EnumWindows.restype = ctypes.c_int32

        def _cb(hwnd_val: int, _lparam: int) -> int:
            if time.monotonic() >= deadline:
                if "timeout_during_window_enum" not in partial_reasons:
                    partial_reasons.append("timeout_during_window_enum")
                return 0
            if not self.user32.IsWindowVisible(hwnd_val):
                return 1
            tlen = int(self.user32.GetWindowTextLengthW(hwnd_val))
            title = ""
            if tlen > 0:
                buf = ctypes.create_unicode_buffer(tlen + 1)
                self.user32.GetWindowTextW(hwnd_val, buf, tlen + 1)
                title = buf.value
            cbuf = ctypes.create_unicode_buffer(256)
            self.user32.GetClassNameW(hwnd_val, cbuf, 256)
            cls_name = cbuf.value
            pid = ctypes.c_uint32(0)
            self.user32.GetWindowThreadProcessId(hwnd_val, ctypes.byref(pid))
            pid_int = int(pid.value)
            proc_name, ctime, exe_path = _read_process_metadata(pid_int)
            if title or proc_name:
                windows.append(
                    WindowMeta(
                        hwnd=int(hwnd_val),
                        process_id=pid_int,
                        process_name=proc_name,
                        title=title,
                        class_name=cls_name,
                        is_visible=True,
                        is_enabled=bool(self.user32.IsWindowEnabled(hwnd_val)),
                        process_created_at_utc=ctime,
                        executable_path=exe_path,
                    )
                )
            return 1

        cb_fn = enum_proc_type(_cb)
        self.user32.EnumWindows(cb_fn, None)
        return windows, partial_reasons

    def walk_uia_tree(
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
        ct_id = self.read_int_prop(elem_ptr, 21)
        ct_name = (
            CONTROL_TYPE_NAMES.get(ct_id, f"ControlType({ct_id})")
            if ct_id is not None
            else ""
        )
        is_pw = bool(self.read_bool_prop(elem_ptr, 35) or False)
        patterns, text_val = self.read_patterns_and_text(elem_ptr, is_password=is_pw)
        toggle_state = self.read_toggle_state(elem_ptr)
        if is_pw and text_val is not None:
            text_val = "[REDACTED]"

        node: Dict[str, Any] = {
            "name": self.read_bstr_prop(elem_ptr, 23),
            "automation_id": self.read_bstr_prop(elem_ptr, 29),
            "control_type": ct_name,
            "localized_control_type": self.read_bstr_prop(elem_ptr, 22),
            "class_name": self.read_bstr_prop(elem_ptr, 30),
            "process_id": self.read_int_prop(elem_ptr, 20),
            "is_enabled": self.read_bool_prop(elem_ptr, 28),
            "is_offscreen": self.read_bool_prop(elem_ptr, 38),
            "is_password": is_pw,
            "patterns": patterns,
            "text": text_val,
            "toggle_state": toggle_state,
            "redacted": is_pw,
            "children": [],
        }
        if "SelectionItemPattern" in patterns:
            selected = self.read_selection_state(elem_ptr)
            if selected is not None:
                node["is_selected"] = selected
        if "ExpandCollapsePattern" in patterns:
            expand_state = self.read_expand_collapse_state(elem_ptr)
            if expand_state is not None:
                node["expand_collapse_state"] = expand_state
        if "ScrollPattern" in patterns:
            node.update(self.read_scroll_percentages(elem_ptr))

        if depth >= max_depth:
            return node

        child_ptr = ctypes.c_void_p()
        hr_child = int(
            self._vtable_call(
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
                child_node = self.walk_uia_tree(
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
                    self._vtable_call(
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
                com_release(curr_ptr, vtable_caller=self._vtable_call)
            curr_ptr = next_val

        return node
