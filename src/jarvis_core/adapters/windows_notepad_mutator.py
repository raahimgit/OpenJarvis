"""Controlled, narrow Windows Notepad create-and-save operation.

Safety boundaries:
- Strictly scoped to ``notepad.create_and_save`` within an explicit ``allowed_root``.
- Validates output_path against traversal, symlinks/reparse points, and existing files.
- Never overwrites an existing destination file.
- Prefers editable UIA patterns (ValuePattern.SetValue, InvokePattern.Invoke);
  uses SendInput only as a controlled fallback with immediate foreground-window
  verification (GetForegroundWindow() == target_hwnd).
- Cleans up ONLY the operation-created HWND via WM_CLOSE (never TerminateProcess on
  shared Windows 11 Notepad host processes).
"""

from __future__ import annotations

import ctypes
import os
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Set, Tuple

import psutil

from jarvis_core.contracts.common import FailureCategory, FailureRecord, utc_now_iso
from jarvis_core.contracts.execution import ExecutionResult, ReportedEffect

WM_CLOSE = 0x0010
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
VK_CONTROL = 0x11
VK_SHIFT = 0x10
VK_BACK = 0x08
VK_RETURN = 0x0D
VK_SPACE = 0x20
VK_END = 0x23
VK_A = 0x41
VK_S = 0x53

UIA_INVOKE_PATTERN_ID = 10000
UIA_VALUE_PATTERN_ID = 10002
UIA_TEXT_PATTERN_ID = 10014
UIA_BUTTON_CONTROL_TYPE = 50000
UIA_COMBOBOX_CONTROL_TYPE = 50003
UIA_EDIT_CONTROL_TYPE = 50004
UIA_DOCUMENT_CONTROL_TYPE = 50030
UIA_WINDOW_CONTROL_TYPE = 50032


class NotepadMutationError(RuntimeError):
    """Structured failure carrying stage and FailureCategory for diagnostics."""

    def __init__(
        self,
        *,
        stage: str,
        code: str,
        message: str,
        category: FailureCategory = FailureCategory.EXECUTION_FAILURE,
    ) -> None:
        super().__init__(f"[{stage}:{code}] {message}")
        self.stage = stage
        self.code = code
        self.message = message
        self.category = category


def windows_documents_directory() -> Path:
    """Return the current user's Documents known folder, including redirection."""
    if sys.platform != "win32":
        raise RuntimeError("The Notepad desktop operation is available only on Windows")
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    folder = GUID(0xFDD39AD0, 0x238F, 0x46AF, (ctypes.c_ubyte * 8)(0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7))
    result = wintypes.LPWSTR()
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(wintypes.LPWSTR)]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    hr = shell32.SHGetKnownFolderPath(ctypes.byref(folder), 0, None, ctypes.byref(result))
    if hr < 0 or not result.value:
        raise OSError(f"SHGetKnownFolderPath(FOLDERID_Documents) failed: HRESULT 0x{hr & 0xffffffff:08x}")
    try:
        path = Path(result.value)
        if not path.is_dir() or _is_reparse_or_symlink(path):
            raise RuntimeError("The Documents known folder is unavailable or uses an unsupported reparse point")
        return path.resolve(strict=True)
    finally:
        ole32.CoTaskMemFree(result)


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(file_attrs & reparse_flag)


def validate_safe_output_path(
    output_path: str | Path,
    allowed_root: str | Path,
) -> Path:
    """Validate *output_path* is a non-existing regular path inside *allowed_root*."""
    if not str(output_path).strip() or not str(allowed_root).strip():
        raise NotepadMutationError(
            stage="path_validation",
            code="invalid_output_path",
            message="Both output_path and allowed_root must be non-empty",
        )
    raw_out = Path(output_path)
    raw_root = Path(allowed_root)
    if ".." in raw_out.parts:
        raise NotepadMutationError(
            stage="path_validation",
            code="path_traversal_rejected",
            message="Parent directory traversal ('..') is forbidden in output_path",
            category=FailureCategory.POLICY_DENIAL,
        )
    if not raw_root.exists() or not raw_root.is_dir() or _is_reparse_or_symlink(raw_root):
        raise NotepadMutationError(
            stage="path_validation",
            code="invalid_allowed_root",
            message="allowed_root must be an existing non-symlink directory",
            category=FailureCategory.POLICY_DENIAL,
        )

    resolved_root = raw_root.resolve(strict=True)
    # Check each existing parent segment under raw_root for symlink/reparse escapes
    resolved_out = raw_out.resolve(strict=False)
    if not resolved_out.is_relative_to(resolved_root) or resolved_out == resolved_root:
        raise NotepadMutationError(
            stage="path_validation",
            code="path_outside_allowed_root",
            message="output_path must reside strictly inside allowed_root",
            category=FailureCategory.POLICY_DENIAL,
        )

    rel_parts = resolved_out.relative_to(resolved_root).parts
    cur = resolved_root
    for part in rel_parts[:-1]:
        cur = cur / part
        if _is_reparse_or_symlink(cur):
            raise NotepadMutationError(
                stage="path_validation",
                code="symlink_or_reparse_rejected",
                message=f"Symlink or reparse point forbidden in path: {cur}",
                category=FailureCategory.POLICY_DENIAL,
            )
    if _is_reparse_or_symlink(resolved_out) or os.path.lexists(resolved_out):
        raise NotepadMutationError(
            stage="path_validation",
            code="destination_already_exists",
            message=f"Refusing to overwrite existing destination: {resolved_out}",
            category=FailureCategory.POLICY_DENIAL,
        )
    if not resolved_out.parent.exists() or not resolved_out.parent.is_dir():
        raise NotepadMutationError(
            stage="path_validation",
            code="missing_parent_directory",
            message=f"Destination parent directory does not exist: {resolved_out.parent}",
        )
    return resolved_out


class NotepadDriverPort(Protocol):
    """Testable driver abstraction for controlled Notepad UIA + Win32 operations."""

    def snapshot_notepad_hwnds(self) -> Set[int]: ...
    def launch_notepad(self) -> Optional[int]: ...
    def wait_for_unique_new_window(
        self, before_hwnds: Set[int], *, timeout_s: float
    ) -> int: ...
    def enter_text_and_verify(
        self, hwnd: int, text: str, *, timeout_s: float
    ) -> str: ...
    def save_to_path(
        self, hwnd: int, output_path: Path, *, timeout_s: float
    ) -> None: ...
    def close_window(self, hwnd: int, *, timeout_s: float) -> bool: ...


# Win32 SendInput structures
class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.c_uint16),
        ("wScan", ctypes.c_uint16),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("ki", _KEYBDINPUT), ("padding", ctypes.c_ubyte * 32)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("union", _INPUT_UNION)]


class _Win32NotepadDriver:
    """Native Windows UIA + controlled SendInput driver for Notepad."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("_Win32NotepadDriver requires Windows (win32)")
        from jarvis_core.adapters.windows_uia_native import (
            NativeWindowsUiaBackend,
            _com_release,
            _com_vtable_call,
        )

        self._uia = NativeWindowsUiaBackend()
        self._com_release = _com_release
        self._com_vtable_call = _com_vtable_call
        self._user32 = self._uia._user32
        self._user32.GetWindow.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self._user32.GetWindow.restype = ctypes.c_void_p
        self._user32.GetWindowThreadProcessId.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
        self._user32.GetForegroundWindow.argtypes = []
        self._user32.GetForegroundWindow.restype = ctypes.c_void_p
        self._user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        self._user32.SetForegroundWindow.restype = ctypes.c_int32
        self._user32.IsWindow.argtypes = [ctypes.c_void_p]
        self._user32.IsWindow.restype = ctypes.c_int32
        self._user32.PostMessageW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_size_t,
            ctypes.c_ssize_t,
        ]
        self._user32.PostMessageW.restype = ctypes.c_int32
        self._user32.SendInput.argtypes = [
            ctypes.c_uint32,
            ctypes.POINTER(_INPUT),
            ctypes.c_int32,
        ]
        self._user32.SendInput.restype = ctypes.c_uint32

    def snapshot_notepad_hwnds(self) -> Set[int]:
        res = self._uia.enumerate_windows(timeout_ms=3000)
        hwnds: Set[int] = set()
        for w in res.get("windows") or []:
            pname = str(w.get("process_name", "")).lower()
            title = str(w.get("title", "")).lower()
            if "notepad" in pname or "notepad" in title:
                hwnds.add(int(str(w["hwnd"]), 0))
        return hwnds

    def launch_notepad(self) -> Optional[int]:
        proc = subprocess.Popen(["notepad.exe"], shell=False)
        return proc.pid

    def wait_for_unique_new_window(
        self, before_hwnds: Set[int], *, timeout_s: float
    ) -> int:
        deadline = time.monotonic() + max(0.2, timeout_s)
        while time.monotonic() < deadline:
            cur = self.snapshot_notepad_hwnds()
            new_hwnds = cur - before_hwnds
            if len(new_hwnds) > 1:
                raise NotepadMutationError(
                    stage="window_bind",
                    code="target_ambiguous",
                    message=f"Ambiguous Notepad launch: {len(new_hwnds)} new windows appeared",
                    category=FailureCategory.TARGET_AMBIGUOUS,
                )
            if len(new_hwnds) == 1:
                return next(iter(new_hwnds))
            time.sleep(0.05)
        raise NotepadMutationError(
            stage="window_bind",
            code="target_not_found",
            message="Timed out waiting for unique new Notepad window",
            category=FailureCategory.TARGET_NOT_FOUND,
        )

    def _verify_foreground(self, expected_hwnd: int, *, stage: str) -> None:
        fg = self._user32.GetForegroundWindow()
        if not fg or int(fg) != expected_hwnd:
            raise NotepadMutationError(
                stage=stage,
                code="focus_verification_failed",
                message=f"Foreground window ({fg}) does not match bound target ({expected_hwnd})",
            )

    def _focus_hwnd(self, hwnd: int, *, stage: str) -> None:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            self._user32.SetForegroundWindow(hwnd)
            fg = self._user32.GetForegroundWindow()
            if fg and int(fg) == hwnd:
                return
            time.sleep(0.05)
        self._verify_foreground(hwnd, stage=stage)

    def _send_unicode_text(self, hwnd: int, text: str, *, stage: str) -> None:
        self._verify_foreground(hwnd, stage=stage)
        inputs: List[_INPUT] = []
        for ch in text:
            code = ord(ch)
            if ch == "\n":
                # Enter key
                down = _INPUT(type=INPUT_KEYBOARD)
                down.union.ki = _KEYBDINPUT(wVk=0x0D, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
                up = _INPUT(type=INPUT_KEYBOARD)
                up.union.ki = _KEYBDINPUT(wVk=0x0D, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
                inputs.extend([down, up])
            else:
                down = _INPUT(type=INPUT_KEYBOARD)
                down.union.ki = _KEYBDINPUT(
                    wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0
                )
                up = _INPUT(type=INPUT_KEYBOARD)
                up.union.ki = _KEYBDINPUT(
                    wVk=0,
                    wScan=code,
                    dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time=0,
                    dwExtraInfo=0,
                )
                inputs.extend([down, up])
        if not inputs:
            return
        arr = (_INPUT * len(inputs))(*inputs)
        sent = int(self._user32.SendInput(len(inputs), arr, ctypes.sizeof(_INPUT)))
        if sent != len(inputs):
            raise NotepadMutationError(
                stage=stage,
                code="send_input_incomplete",
                message=f"SendInput sent {sent}/{len(inputs)} events",
            )
        self._verify_foreground(hwnd, stage=stage)

    def _send_ctrl_a(self, hwnd: int, *, stage: str) -> None:
        self._verify_foreground(hwnd, stage=stage)
        seq = [_INPUT(type=INPUT_KEYBOARD) for _ in range(4)]
        seq[0].union.ki = _KEYBDINPUT(wVk=VK_CONTROL, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
        seq[1].union.ki = _KEYBDINPUT(wVk=VK_A, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
        seq[2].union.ki = _KEYBDINPUT(wVk=VK_A, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        seq[3].union.ki = _KEYBDINPUT(wVk=VK_CONTROL, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        arr = (_INPUT * 4)(*seq)
        sent = int(self._user32.SendInput(4, arr, ctypes.sizeof(_INPUT)))
        if sent != 4:
            raise NotepadMutationError(
                stage=stage,
                code="send_input_incomplete",
                message=f"SendInput(Ctrl+A) sent {sent}/4 events",
            )

    def _send_ctrl_shift_s(self, hwnd: int, *, stage: str) -> None:
        self._verify_foreground(hwnd, stage=stage)
        seq = [_INPUT(type=INPUT_KEYBOARD) for _ in range(6)]
        seq[0].union.ki = _KEYBDINPUT(wVk=VK_CONTROL, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
        seq[1].union.ki = _KEYBDINPUT(wVk=VK_SHIFT, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
        seq[2].union.ki = _KEYBDINPUT(wVk=VK_S, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
        seq[3].union.ki = _KEYBDINPUT(wVk=VK_S, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        seq[4].union.ki = _KEYBDINPUT(wVk=VK_SHIFT, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        seq[5].union.ki = _KEYBDINPUT(wVk=VK_CONTROL, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        arr = (_INPUT * 6)(*seq)
        sent = int(self._user32.SendInput(6, arr, ctypes.sizeof(_INPUT)))
        if sent != 6:
            raise NotepadMutationError(
                stage=stage,
                code="send_input_incomplete",
                message=f"SendInput(Ctrl+Shift+S) sent {sent}/6 events",
            )

    def _find_elements_bfs(
        self,
        uia_ptr: int,
        root_ptr: int,
        *,
        max_nodes: int = 120,
    ) -> List[Tuple[int, int, str, str]]:
        """Return list of (elem_ptr_owned, control_type, name, automation_id)."""
        walker_ptr = ctypes.c_void_p()
        hr = int(
            self._com_vtable_call(
                uia_ptr,
                14,  # get_ControlViewWalker
                ctypes.c_int32,
                (ctypes.POINTER(ctypes.c_void_p),),
                ctypes.byref(walker_ptr),
            )
        )
        if hr < 0 or not walker_ptr.value:
            raise NotepadMutationError(
                stage="document_locate",
                code="uia_walker_unavailable",
                message="Failed to acquire UIA ControlViewWalker",
            )
        walker = int(walker_ptr.value)
        results: List[Tuple[int, int, str, str]] = []
        queue: List[int] = [root_ptr]
        try:
            while queue and len(results) < max_nodes:
                cur = queue.pop(0)
                ct = self._uia._read_int_prop(cur, 21) or 0
                name = self._uia._read_bstr_prop(cur, 23)
                aid = self._uia._read_bstr_prop(cur, 29)
                results.append((cur, ct, name, aid))

                child_ptr = ctypes.c_void_p()
                hr_c = int(
                    self._com_vtable_call(
                        walker,
                        4,
                        ctypes.c_int32,
                        (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                        cur,
                        ctypes.byref(child_ptr),
                    )
                )
                cval = int(child_ptr.value) if hr_c >= 0 and child_ptr.value else 0
                while cval:
                    queue.append(cval)
                    next_ptr = ctypes.c_void_p()
                    hr_n = int(
                        self._com_vtable_call(
                            walker,
                            6,
                            ctypes.c_int32,
                            (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                            cval,
                            ctypes.byref(next_ptr),
                        )
                    )
                    cval = int(next_ptr.value) if hr_n >= 0 and next_ptr.value else 0
            for rem in queue:
                if rem != root_ptr:
                    self._com_release(rem)
        finally:
            self._com_release(walker)
        return results

    def _try_set_value_pattern(self, elem_ptr: int, value: str) -> bool:
        pat_ptr = ctypes.c_void_p()
        hr = int(
            self._com_vtable_call(
                elem_ptr,
                16,
                ctypes.c_int32,
                (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                UIA_VALUE_PATTERN_ID,
                ctypes.byref(pat_ptr),
            )
        )
        if hr < 0 or not pat_ptr.value:
            return False
        try:
            ro = ctypes.c_int32(0)
            hr_ro = int(
                self._com_vtable_call(
                    int(pat_ptr.value),
                    5,  # get_CurrentIsReadOnly
                    ctypes.c_int32,
                    (ctypes.POINTER(ctypes.c_int32),),
                    ctypes.byref(ro),
                )
            )
            if hr_ro >= 0 and ro.value:
                return False
            bstr = self._uia._oleaut32.SysAllocString(value)
            if not bstr:
                return False
            try:
                hr_set = int(
                    self._com_vtable_call(
                        int(pat_ptr.value),
                        3,  # IUIAutomationValuePattern::SetValue([in] BSTR val)
                        ctypes.c_int32,
                        (ctypes.c_void_p,),
                        bstr,
                    )
                )
                return hr_set >= 0
            finally:
                self._uia._oleaut32.SysFreeString(bstr)
        finally:
            self._com_release(pat_ptr.value)

    def _try_invoke_pattern(self, elem_ptr: int) -> bool:
        pat_ptr = ctypes.c_void_p()
        hr = int(
            self._com_vtable_call(
                elem_ptr,
                16,
                ctypes.c_int32,
                (ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)),
                UIA_INVOKE_PATTERN_ID,
                ctypes.byref(pat_ptr),
            )
        )
        if hr < 0 or not pat_ptr.value:
            return False
        try:
            hr_inv = int(
                self._com_vtable_call(
                    int(pat_ptr.value),
                    3,  # IUIAutomationInvokePattern::Invoke
                    ctypes.c_int32,
                    (),
                )
            )
            return hr_inv >= 0
        finally:
            self._com_release(pat_ptr.value)

    def enter_text_and_verify(
        self, hwnd: int, text: str, *, timeout_s: float
    ) -> str:
        with self._uia._com_session() as uia_ptr:
            locate_deadline = time.monotonic() + min(3.0, timeout_s)
            elems: List[Tuple[int, int, str, str]] = []
            doc_matches: List[Tuple[int, int, str, str]] = []
            while time.monotonic() < locate_deadline:
                win_ptr = ctypes.c_void_p()
                hr = int(
                    self._com_vtable_call(
                        uia_ptr,
                        6,  # ElementFromHandle
                        ctypes.c_int32,
                        (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                        hwnd,
                        ctypes.byref(win_ptr),
                    )
                )
                if hr < 0 or not win_ptr.value:
                    raise NotepadMutationError(
                        stage="document_locate",
                        code="target_stale",
                        message=f"Bound Notepad window {hex(hwnd)} is stale",
                        category=FailureCategory.TARGET_STALE,
                    )
                elems = self._find_elements_bfs(uia_ptr, int(win_ptr.value), max_nodes=200)
                doc_matches = [
                    e
                    for e in elems
                    if e[1] in (UIA_DOCUMENT_CONTROL_TYPE, UIA_EDIT_CONTROL_TYPE)
                ]
                if doc_matches:
                    break
                for e in elems:
                    self._com_release(e[0])
                elems = []
                time.sleep(0.05)

            if not doc_matches:
                raise NotepadMutationError(
                    stage="document_locate",
                    code="document_control_not_found",
                    message="No Document or Edit control found in Notepad window",
                )
            try:
                doc_ptr = doc_matches[0][0]
                used_method = "uia_value_pattern"
                if not self._try_set_value_pattern(doc_ptr, text):
                    # Windows 11 Notepad RichEditD2DPT exposes read-only TextPattern only;
                    # use controlled SendInput fallback with strict foreground verification.
                    used_method = "controlled_send_input"
                    self._focus_hwnd(hwnd, stage="text_entry")
                    self._com_vtable_call(doc_ptr, 3, ctypes.c_int32, ())  # SetFocus
                    self._send_unicode_text(hwnd, text, stage="text_entry")

                # Bounded read-only UIA verification that document received text
                deadline = time.monotonic() + min(2.0, timeout_s)
                expected_norm = text.replace("\r\n", "\n")
                while time.monotonic() < deadline:
                    _, observed_txt = self._uia._read_patterns_and_text(
                        doc_ptr, is_password=False
                    )
                    if observed_txt is not None:
                        obs_norm = observed_txt.replace("\r\n", "\n").replace("\r", "\n")
                        if expected_norm in obs_norm:
                            return used_method
                    time.sleep(0.05)
                raise NotepadMutationError(
                    stage="text_entry",
                    code="document_text_mismatch",
                    message="Document control did not reflect entered text via UIA",
                )
            finally:
                for e in elems:
                    self._com_release(e[0])

    def _find_save_dialog_hwnd(self, owner_hwnd: int) -> Optional[int]:
        """Find an owned Save dialog HWND (top-level #32770 or owned Save window)."""
        fg = self._user32.GetForegroundWindow()
        if fg and int(fg) != owner_hwnd:
            fg_int = int(fg)
            owner = self._user32.GetWindow(fg_int, 4)  # GW_OWNER = 4
            owner_pid = ctypes.c_uint32(0)
            fg_pid = ctypes.c_uint32(0)
            self._user32.GetWindowThreadProcessId(owner_hwnd, ctypes.byref(owner_pid))
            self._user32.GetWindowThreadProcessId(fg_int, ctypes.byref(fg_pid))
            if (owner and int(owner) == owner_hwnd) or (
                owner_pid.value and fg_pid.value == owner_pid.value
            ):
                return fg_int
        return None

    def save_to_path(
        self, hwnd: int, output_path: Path, *, timeout_s: float
    ) -> None:
        self._focus_hwnd(hwnd, stage="save_dialog")
        self._send_ctrl_shift_s(hwnd, stage="save_dialog")

        with self._uia._com_session() as uia_ptr:
            deadline = time.monotonic() + max(0.5, timeout_s)
            saved_invoked = False
            while time.monotonic() < deadline:
                dlg_hwnd = self._find_save_dialog_hwnd(hwnd)
                target_root_hwnd = dlg_hwnd if dlg_hwnd is not None else hwnd
                win_ptr = ctypes.c_void_p()
                hr = int(
                    self._com_vtable_call(
                        uia_ptr,
                        6,
                        ctypes.c_int32,
                        (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                        target_root_hwnd,
                        ctypes.byref(win_ptr),
                    )
                )
                if hr >= 0 and win_ptr.value:
                    root_val = int(win_ptr.value)
                    try:
                        elems = self._find_elements_bfs(uia_ptr, root_val, max_nodes=600)
                        try:
                            if dlg_hwnd is not None:
                                dlg_root = root_val
                            else:
                                dialog_wins = [
                                    e
                                    for e in elems
                                    if e[0] != root_val
                                    and e[1] == UIA_WINDOW_CONTROL_TYPE
                                    and "save" in e[2].lower()
                                ]
                                dlg_root = dialog_wins[0][0] if dialog_wins else 0

                            if dlg_root:
                                dlg_elems = (
                                    elems
                                    if dlg_root == root_val
                                    else self._find_elements_bfs(uia_ptr, dlg_root, max_nodes=600)
                                )
                                try:
                                    edit_boxes = [
                                        e
                                        for e in dlg_elems
                                        if e[1] == UIA_EDIT_CONTROL_TYPE
                                        and (
                                            "file name" in e[2].lower()
                                            or e[3] == "1001"
                                        )
                                    ]
                                    save_btns = [
                                        e
                                        for e in dlg_elems
                                        if e[1] == UIA_BUTTON_CONTROL_TYPE
                                        and (e[3] == "1" or e[2].strip().lower() == "save")
                                    ]
                                    if len(edit_boxes) == 1 and len(save_btns) >= 1:
                                        edit_ptr = edit_boxes[0][0]
                                        if not self._try_set_value_pattern(
                                            edit_ptr, str(output_path)
                                        ):
                                            raise NotepadMutationError(
                                                stage="save_dialog",
                                                code="filename_pattern_unsupported",
                                                message="Save dialog filename Edit does not support ValuePattern",
                                            )
                                        _, cur_val = self._uia._read_patterns_and_text(
                                            edit_ptr, is_password=False
                                        )
                                        if cur_val != str(output_path):
                                            raise NotepadMutationError(
                                                stage="save_dialog",
                                                code="filename_verification_failed",
                                                message=(
                                                    f"Filename field mismatch: expected {str(output_path)!r}, "
                                                    f"got {cur_val!r}"
                                                ),
                                            )
                                        if os.path.lexists(output_path):
                                            raise NotepadMutationError(
                                                stage="save_commit",
                                                code="destination_race_detected",
                                                message="Destination path appeared before Save invocation",
                                                category=FailureCategory.POLICY_DENIAL,
                                            )
                                        input_hwnd = dlg_hwnd if dlg_hwnd is not None else hwnd
                                        self._focus_hwnd(input_hwnd, stage="save_commit")
                                        self._com_vtable_call(edit_ptr, 3, ctypes.c_int32, ())  # SetFocus
                                        # Trigger EN_CHANGE/CBN_EDITCHANGE on #32770 Edit 1001 without SHAutoComplete splitting '\'
                                        nudge_vks = (VK_END, VK_SPACE, VK_BACK)
                                        nudge_seq = [_INPUT(type=INPUT_KEYBOARD) for _ in range(len(nudge_vks) * 2)]
                                        for i, vk in enumerate(nudge_vks):
                                            nudge_seq[i * 2].union.ki = _KEYBDINPUT(wVk=vk, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
                                            nudge_seq[i * 2 + 1].union.ki = _KEYBDINPUT(wVk=vk, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
                                        nudge_arr = (_INPUT * len(nudge_seq))(*nudge_seq)
                                        self._user32.SendInput(len(nudge_seq), nudge_arr, ctypes.sizeof(_INPUT))
                                        nudge_deadline = time.monotonic() + 0.5
                                        cur_after = None
                                        while time.monotonic() < nudge_deadline:
                                            _, cur_after = self._uia._read_patterns_and_text(
                                                edit_ptr, is_password=False
                                            )
                                            if cur_after == str(output_path):
                                                break
                                            time.sleep(0.02)
                                        if cur_after != str(output_path):
                                            raise NotepadMutationError(
                                                stage="save_dialog",
                                                code="filename_verification_failed",
                                                message=(
                                                    f"Filename field changed after EN_CHANGE nudge: "
                                                    f"expected {str(output_path)!r}, got {cur_after!r}"
                                                ),
                                            )
                                        # Send Return on the focused filename Edit so #32770 commits the verified path
                                        ret_seq = [_INPUT(type=INPUT_KEYBOARD) for _ in range(2)]
                                        ret_seq[0].union.ki = _KEYBDINPUT(wVk=VK_RETURN, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
                                        ret_seq[1].union.ki = _KEYBDINPUT(wVk=VK_RETURN, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
                                        arr = (_INPUT * 2)(*ret_seq)
                                        self._user32.SendInput(2, arr, ctypes.sizeof(_INPUT))
                                        saved_invoked = True
                                        break
                                finally:
                                    if dlg_root != root_val:
                                        for de in dlg_elems:
                                            if de[0] != dlg_root:
                                                self._com_release(de[0])
                        finally:
                            for e in elems:
                                if e[0] != root_val:
                                    self._com_release(e[0])
                    finally:
                        self._com_release(root_val)
                time.sleep(0.05)

            if not saved_invoked:
                raise NotepadMutationError(
                    stage="save_dialog",
                    code="save_dialog_timeout",
                    message="Timed out waiting for Notepad Save dialog",
                )

            # Wait boundedly for output_path; reject any overwrite confirmation dialog (never click Yes)
            file_deadline = time.monotonic() + min(4.0, timeout_s)
            while time.monotonic() < file_deadline:
                conf_hwnd = self._find_save_dialog_hwnd(hwnd)
                if conf_hwnd is not None:
                    c_ptr = ctypes.c_void_p()
                    hr_c = int(
                        self._com_vtable_call(
                            uia_ptr,
                            6,
                            ctypes.c_int32,
                            (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                            conf_hwnd,
                            ctypes.byref(c_ptr),
                        )
                    )
                    if hr_c >= 0 and c_ptr.value:
                        c_elems = self._find_elements_bfs(uia_ptr, int(c_ptr.value), max_nodes=80)
                        try:
                            title = c_elems[0][2].lower() if c_elems else ""
                            if "confirm save as" in title or "already exists" in " ".join(
                                e[2].lower() for e in c_elems
                            ):
                                no_btns = [
                                    e
                                    for e in c_elems
                                    if e[1] == UIA_BUTTON_CONTROL_TYPE
                                    and e[2].strip().lower() in ("no", "cancel")
                                ]
                                if no_btns:
                                    self._try_invoke_pattern(no_btns[0][0])
                                raise NotepadMutationError(
                                    stage="save_commit",
                                    code="overwrite_confirmation_rejected",
                                    message="Save triggered overwrite confirmation; cancelled without overwriting",
                                    category=FailureCategory.POLICY_DENIAL,
                                )
                        finally:
                            for ce in c_elems:
                                self._com_release(ce[0])
                if output_path.exists() and output_path.stat().st_size > 0:
                    return
                time.sleep(0.05)
        raise NotepadMutationError(
            stage="save_commit",
            code="output_file_not_created",
            message=f"Save completed without creating non-empty file at {output_path}",
        )

    def _dismiss_unsaved_prompt(self, hwnd: int) -> None:
        """Click 'Don't save' only on the test-created HWND's close prompt on failure paths."""
        with self._uia._com_session() as uia_ptr:
            for target_h in (self._find_save_dialog_hwnd(hwnd), hwnd):
                if target_h is None:
                    continue
                wp = ctypes.c_void_p()
                hr = int(
                    self._com_vtable_call(
                        uia_ptr,
                        6,
                        ctypes.c_int32,
                        (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
                        target_h,
                        ctypes.byref(wp),
                    )
                )
                if hr >= 0 and wp.value:
                    elems = self._find_elements_bfs(uia_ptr, int(wp.value), max_nodes=120)
                    try:
                        dont_save = [
                            e
                            for e in elems
                            if e[1] == UIA_BUTTON_CONTROL_TYPE
                            and e[2].strip().lower() in ("don't save", "dont save", "cancel")
                        ]
                        if dont_save:
                            self._try_invoke_pattern(dont_save[0][0])
                            return
                    finally:
                        for e in elems:
                            self._com_release(e[0])

    def close_window(self, hwnd: int, *, timeout_s: float) -> bool:
        if not self._user32.IsWindow(hwnd):
            return True
        self._user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        deadline = time.monotonic() + max(0.2, timeout_s)
        dismissed = False
        while time.monotonic() < deadline:
            if not self._user32.IsWindow(hwnd):
                return True
            if not dismissed and time.monotonic() + (timeout_s - 0.35) < deadline:
                dismissed = True
                try:
                    self._dismiss_unsaved_prompt(hwnd)
                except Exception:
                    pass
            time.sleep(0.05)
        return not bool(self._user32.IsWindow(hwnd))


class WindowsNotepadMutator:
    """Narrow controlled Notepad mutator for ``notepad.create_and_save``."""

    adapter_id = "windows.notepad.mutator:1.0"

    def __init__(self, *, driver: Optional[NotepadDriverPort] = None) -> None:
        self._driver: Optional[NotepadDriverPort] = driver

    def _get_driver(self) -> NotepadDriverPort:
        if self._driver is None:
            self._driver = _Win32NotepadDriver()
        return self._driver

    def create_and_save(
        self,
        *,
        attempt_id: str,
        action_id: str,
        task_id: str,
        trace_id: str,
        output_path: str | Path,
        allowed_root: str | Path,
        text: str,
        timeout_ms: int = 8000,
        expected_parent_identity: tuple[int, int] | None = None,
        resolved_at_monotonic: float | None = None,
        freshness_ttl_ms: int | None = None,
    ) -> ExecutionResult:
        started_at = utc_now_iso()
        t0 = time.perf_counter()
        timeout_s = max(0.5, timeout_ms / 1000.0)
        created_hwnd: Optional[int] = None
        driver = self._get_driver()

        try:
            safe_path = validate_safe_output_path(output_path, allowed_root)
            before_hwnds = driver.snapshot_notepad_hwnds()
            driver.launch_notepad()
            created_hwnd = driver.wait_for_unique_new_window(
                before_hwnds, timeout_s=min(5.0, timeout_s)
            )
            entry_method = driver.enter_text_and_verify(
                created_hwnd, text, timeout_s=min(4.0, timeout_s)
            )
            if expected_parent_identity is not None:
                # Recheck the exact authorized directory immediately before the
                # save operation; UIA work can consume a meaningful part of TTL.
                safe_path = validate_safe_output_path(output_path, allowed_root)
                parent = safe_path.parent.stat()
                if (int(parent.st_dev), int(parent.st_ino)) != expected_parent_identity:
                    raise NotepadMutationError(stage="path_validation", code="parent_identity_changed", message="Authorized output directory changed before save", category=FailureCategory.TARGET_STALE)
                if resolved_at_monotonic is None or freshness_ttl_ms is None or (time.monotonic() - resolved_at_monotonic) * 1000 > freshness_ttl_ms:
                    raise NotepadMutationError(stage="path_validation", code="target_freshness_expired", message="Authorized filesystem target expired before save", category=FailureCategory.TARGET_STALE)
            driver.save_to_path(
                created_hwnd, safe_path, timeout_s=min(5.0, timeout_s)
            )
            closed = driver.close_window(created_hwnd, timeout_s=3.0)
            duration_ms = max(0, int((time.perf_counter() - t0) * 1000))
            return ExecutionResult(
                execution_result_id=f"exec-{attempt_id}",
                attempt_id=attempt_id,
                action_id=action_id,
                task_id=task_id,
                adapter_id=self.adapter_id,
                adapter_reported_success=True,
                reported_effects=(
                    ReportedEffect(
                        description=f"Entered text via {entry_method} and saved {safe_path.name}",
                        claimed_success=True,
                    ),
                    ReportedEffect(
                        description=f"Closed operation-created HWND {hex(created_hwnd)}={closed}",
                        claimed_success=closed,
                    ),
                ),
                evidence_refs=(),
                started_at_utc=started_at,
                ended_at_utc=utc_now_iso(),
                duration_ms=duration_ms,
                failure=None,
                trace_id=trace_id,
            )
        except NotepadMutationError as exc:
            if created_hwnd is not None:
                try:
                    driver.close_window(created_hwnd, timeout_s=1.5)
                except Exception:
                    pass
            duration_ms = max(0, int((time.perf_counter() - t0) * 1000))
            return ExecutionResult(
                execution_result_id=f"exec-{attempt_id}",
                attempt_id=attempt_id,
                action_id=action_id,
                task_id=task_id,
                adapter_id=self.adapter_id,
                adapter_reported_success=False,
                reported_effects=(),
                evidence_refs=(),
                started_at_utc=started_at,
                ended_at_utc=utc_now_iso(),
                duration_ms=duration_ms,
                failure=FailureRecord(
                    category=exc.category,
                    code=f"{exc.stage}:{exc.code}",
                    message=exc.message,
                    retryable=False,
                    requires_reconciliation=True,
                ),
                trace_id=trace_id,
            )
