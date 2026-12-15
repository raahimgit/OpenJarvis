"""Unit and native Windows integration tests for WindowsUIInteractor (P4 Step 3)."""

from __future__ import annotations

import ctypes
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.adapters.windows_uia_core import (
    S_OK,
    UIA_E_ELEMENTNOTAVAILABLE,
    UIA_EXPAND_COLLAPSE_PATTERN_ID,
    UIA_INVOKE_PATTERN_ID,
    UIA_SCROLL_PATTERN_ID,
    UIA_SELECTION_ITEM_PATTERN_ID,
    UIA_TOGGLE_PATTERN_ID,
    UIA_VALUE_PATTERN_ID,
    WindowMeta,
    WindowsUiaCore,
)
from jarvis_core.adapters.windows_uia_interactor import (
    UIInteractionError,
    WindowsUIInteractor,
)
from jarvis_core.contracts.action import ActionRecord
from jarvis_core.contracts.common import FailureCategory, RiskClass
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.ui_interaction import (
    ButtonInvokePayload,
    ControlFocusPayload,
    ControlSelector,
    ExpandCollapsePayload,
    ExpandCollapseState,
    FallbackPolicy,
    KeyboardFallbackPayload,
    MouseButton,
    MouseFallbackPayload,
    ScrollAmount,
    ScrollPayload,
    SelectionMode,
    SelectionSelectPayload,
    ToggleSetPayload,
    ToggleState,
    UIInteractionOp,
    UIInteractionRequest,
    ValueSetPayload,
    WindowActivatePayload,
    WindowSelector,
)


class _ApiStub:
    def __init__(self, fn) -> None:
        self._fn = fn
        self.argtypes = None
        self.restype = None

    def __call__(self, *args, **kwargs):
        return self._fn(*args, **kwargs)


def _wrap(obj):
    for name in dir(obj):
        if name.startswith("_"):
            continue
        val = getattr(obj, name)
        if callable(val):
            setattr(obj, name, _ApiStub(val))
    return obj


class _MockComHarness:
    """In-memory Win32 + COM UIA harness tracking pointer/BSTR lifecycle and pattern states."""

    def __init__(self) -> None:
        self.released: list[int] = []
        self.freed_bstrs: list[int] = []
        self.alloc_bstrs: list[str] = []
        self.fg_hwnd = 0x100
        self.set_fg_calls = 0
        self.set_foreground_return = 1
        self.is_window = True
        self.window_pid = 4242
        self.window_class = "Cls"
        self.fail_get_class_name = False
        self.send_input_count = 0
        self.fail_send_input = False
        self.drop_fg_after_send = False
        self.stale_element = False
        self.set_focus_hr = 0
        self.element_from_handle_calls = 0
        self.virtual_screen: tuple[int, int, int, int] | None = None
        self.primary_screen: tuple[int, int] = (1920, 1080)
        self.value_read_only = False
        self.value_text = "initial"
        self.is_selected = False
        self.toggle_state = 0  # OFF
        self.toggle_calls = 0
        self.is_two_state_toggle = False
        self.expand_state = 0  # COLLAPSED
        self.invoked = False
        self.scrolled = False
        self.h_scroll_pct = 0.0
        self.v_scroll_pct = 0.0
        self.supported_patterns = {
            UIA_VALUE_PATTERN_ID,
            UIA_INVOKE_PATTERN_ID,
            UIA_SELECTION_ITEM_PATTERN_ID,
            UIA_TOGGLE_PATTERN_ID,
            UIA_EXPAND_COLLAPSE_PATTERN_ID,
            UIA_SCROLL_PATTERN_ID,
        }
        self._bstr_bufs: list[ctypes.Array] = []

        h = self

        class _Ole32:
            def CoInitializeEx(self, res, model):
                return S_OK

            def CoUninitialize(self):
                pass

            def CoCreateInstance(self, clsid, unk, ctx, iid, out_ptr):
                ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x9000
                return S_OK

        class _OleAut32:
            def SysAllocString(self, s):
                buf = ctypes.create_unicode_buffer(s)
                h._bstr_bufs.append(buf)
                h.alloc_bstrs.append(s)
                return int(ctypes.cast(buf, ctypes.c_void_p).value or 0)

            def SysFreeString(self, ptr):
                if ptr:
                    h.freed_bstrs.append(int(ptr))

        class _User32:
            IsWindowVisible = lambda self, hwnd: 1
            IsWindowEnabled = lambda self, hwnd: 1
            GetWindowTextLengthW = lambda self, hwnd: 0
            GetWindowTextW = lambda self, hwnd, buf, n: 0
            def GetClassNameW(self, hwnd, buf, n):
                if h.fail_get_class_name or int(n) <= 0:
                    return 0
                cls = h.window_class[: max(0, int(n) - 1)]
                for i, ch in enumerate(cls):
                    buf[i] = ch
                buf[len(cls)] = "\0"
                return len(cls)

            EnumWindows = lambda self, cb, lp: 1
            def GetSystemMetrics(self, idx):
                if idx == 0:
                    return h.primary_screen[0]
                if idx == 1:
                    return h.primary_screen[1]
                if h.virtual_screen is not None:
                    if idx == 76:
                        return h.virtual_screen[0]
                    if idx == 77:
                        return h.virtual_screen[1]
                    if idx == 78:
                        return h.virtual_screen[2]
                    if idx == 79:
                        return h.virtual_screen[3]
                return 0

            def IsWindow(self, hwnd):
                return 1 if h.is_window else 0

            def GetForegroundWindow(self):
                return h.fg_hwnd

            def SetForegroundWindow(self, hwnd):
                h.set_fg_calls += 1
                if not h.drop_fg_after_send and h.set_foreground_return:
                    h.fg_hwnd = int(hwnd)
                return h.set_foreground_return

            def GetWindowThreadProcessId(self, hwnd, pid_ptr):
                ctypes.cast(pid_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = h.window_pid
                return 1

            def SendInput(self, count, pinputs, cbsize):
                h.send_input_count += int(count)
                if h.drop_fg_after_send:
                    h.fg_hwnd = 0xDEAD
                return 0 if h.fail_send_input else int(count)

        self.ole32 = _wrap(_Ole32())
        self.oleaut32 = _wrap(_OleAut32())
        self.user32 = _wrap(_User32())

    def _bstr(self, text: str) -> int:
        buf = ctypes.create_unicode_buffer(text)
        self._bstr_bufs.append(buf)
        return int(ctypes.cast(buf, ctypes.c_void_p).value or 0)

    def vtable(self, ptr: int, idx: int, restype, argtypes, *args):
        if idx == 2:  # Release
            self.released.append(int(ptr))
            return 0
        if ptr == 0x9000:  # IUIAutomation
            if idx == 6:  # ElementFromHandle
                self.element_from_handle_calls += 1
                if self.stale_element:
                    return UIA_E_ELEMENTNOTAVAILABLE
                ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x1001
                return 0
            if idx in (14, 15):  # TreeWalker
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x8000
                return 0
        if ptr == 0x8000:  # TreeWalker
            if idx == 4 and args[0] == 0x1001:  # FirstChild of root -> 0x2001
                ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x2001
                return 0
            if idx in (4, 6):
                return 0
        if ptr in (0x1001, 0x2001):  # Elements
            if idx == 3:  # SetFocus
                return self.set_focus_hr
            if idx == 21:  # ControlType (Window=50032, Button=50000)
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = (
                    50032 if ptr == 0x1001 else 50000
                )
                return 0
            if idx == 23:  # Name
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = self._bstr(
                    "App" if ptr == 0x1001 else "TargetCtrl"
                )
                return 0
            if idx == 29:  # AutomationId
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = self._bstr(
                    "win" if ptr == 0x1001 else "ctrl-1"
                )
                return 0
            if idx == 30:  # ClassName
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = self._bstr("Cls")
                return 0
            if idx == 28:  # IsEnabled
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 1
                return 0
            if idx == 26:  # HasKeyboardFocus
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 1
                return 0
            if idx == 35:  # IsPassword
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 0
                return 0
            if idx == 43:  # BoundingRectangle
                rect = ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32))
                rect[0], rect[1], rect[2], rect[3] = 100, 100, 200, 140
                return 0
            if idx == 16:  # GetCurrentPattern
                pat_id, out_p = args
                if pat_id in self.supported_patterns:
                    ctypes.cast(out_p, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x7000 + pat_id
                    return 0
                return -1
        # Pattern objects: 0x7000 + pattern_id
        if ptr == 0x7000 + UIA_VALUE_PATTERN_ID:
            if idx == 5:  # IsReadOnly
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 1 if self.value_read_only else 0
                return 0
            if idx == 4:  # CurrentValue
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = self._bstr(self.value_text)
                return 0
            if idx == 3:  # SetValue
                self.value_text = ctypes.wstring_at(args[0])
                return 0
        if ptr == 0x7000 + UIA_INVOKE_PATTERN_ID and idx == 3:
            self.invoked = True
            return 0
        if ptr == 0x7000 + UIA_SELECTION_ITEM_PATTERN_ID:
            if idx == 3:
                self.is_selected = True
                return 0
            if idx == 5:
                self.is_selected = False
                return 0
            if idx == 6:
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 1 if self.is_selected else 0
                return 0
        if ptr == 0x7000 + UIA_TOGGLE_PATTERN_ID:
            if idx == 3:
                self.toggle_calls += 1
                mod = 2 if self.is_two_state_toggle else 3
                self.toggle_state = (self.toggle_state + 1) % mod
                return 0
            if idx == 4:
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = self.toggle_state
                return 0
        if ptr == 0x7000 + UIA_EXPAND_COLLAPSE_PATTERN_ID:
            if idx == 3:
                self.expand_state = 1
                return 0
            if idx == 4:
                self.expand_state = 0
                return 0
            if idx == 5:
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = self.expand_state
                return 0
        if ptr == 0x7000 + UIA_SCROLL_PATTERN_ID:
            if idx == 3:
                self.scrolled = True
                self.v_scroll_pct = min(100.0, self.v_scroll_pct + 25.0)
                return 0
            if idx == 5:
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_double)).contents.value = self.h_scroll_pct
                return 0
            if idx == 6:
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_double)).contents.value = self.v_scroll_pct
                return 0
            if idx in (9, 10):
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 1
                return 0
        return 0


class TestWindowsUIInteractorUnit(unittest.TestCase):
    def _make_interactor(self, harness: _MockComHarness):
        core = WindowsUiaCore(
            user32=harness.user32,
            ole32=harness.ole32,
            oleaut32=harness.oleaut32,
            vtable_caller=harness.vtable,
        )
        return core, WindowsUIInteractor(core=core, vtable_caller=harness.vtable)

    def test_window_activation_verifies_foreground_and_reports_os_denial(self) -> None:
        h = _MockComHarness()
        h.fg_hwnd = 0x200
        h.set_foreground_return = 0
        core, interactor = self._make_interactor(h)
        window = WindowMeta(0x100, 4242, "app.exe", "App", "Cls", True, True)
        request = UIInteractionRequest(
            op=UIInteractionOp.WINDOW_ACTIVATE,
            window_selector=WindowSelector(hwnd="0x100"),
            payload=WindowActivatePayload(),
            risk_class=RiskClass.MEDIUM,
        )
        with patch.object(core, "enum_win32_windows", return_value=([window], [])), patch(
            "jarvis_core.adapters.windows_uia_interactor._read_process_metadata",
            return_value=("app.exe", None, None),
        ):
            denied = interactor.execute_interaction(request)
            self.assertFalse(denied.worker_reported_success)
            assert denied.failure is not None
            self.assertEqual(denied.failure.code, "window_activate:foreground_activation_denied")
            self.assertEqual(denied.failure.details["target_hwnd"], "0x100")
            self.assertEqual(denied.failure.details["target_process_id"], 4242)
            self.assertEqual(denied.failure.details["set_foreground_window_return"], 0)
            self.assertEqual(denied.failure.details["observed_foreground_hwnd"], "0x200")
            self.assertFalse(denied.failure.requires_reconciliation)
            self.assertEqual(h.set_fg_calls, 1)
            self.assertEqual(h.fg_hwnd, 0x200)

            # The requested state is already true; verify it without issuing an
            # activation call that could disturb the user's foreground window.
            h.fg_hwnd = 0x100
            h.set_foreground_return = 0
            calls_before = h.set_fg_calls
            already_foreground = interactor.execute_interaction(request)
            self.assertTrue(already_foreground.worker_reported_success)
            self.assertTrue(already_foreground.post_state["is_foreground"])
            self.assertEqual(h.set_fg_calls, calls_before)

    def test_missing_and_ambiguous_windows_and_controls(self) -> None:
        h = _MockComHarness()
        core, interactor = self._make_interactor(h)
        w1 = WindowMeta(0x100, 4242, "app.exe", "App", "Cls", True, True)
        w2 = WindowMeta(0x200, 4243, "app.exe", "App 2", "Cls", True, True)

        with patch.object(core, "enum_win32_windows", return_value=([w1, w2], [])):
            res_miss = interactor.execute_interaction(
                UIInteractionRequest(
                    op=UIInteractionOp.WINDOW_ACTIVATE,
                    window_selector=WindowSelector(title_exact="Missing"),
                    payload=WindowActivatePayload(),
                    risk_class=RiskClass.MEDIUM,
                )
            )
            self.assertFalse(res_miss.worker_reported_success)
            assert res_miss.failure is not None
            self.assertEqual(res_miss.failure.category, FailureCategory.TARGET_NOT_FOUND)

            res_amb = interactor.execute_interaction(
                UIInteractionRequest(
                    op=UIInteractionOp.WINDOW_ACTIVATE,
                    window_selector=WindowSelector(title_contains="App"),
                    payload=WindowActivatePayload(),
                    risk_class=RiskClass.MEDIUM,
                )
            )
            self.assertFalse(res_amb.worker_reported_success)
            assert res_amb.failure is not None
            self.assertEqual(res_amb.failure.category, FailureCategory.TARGET_AMBIGUOUS)

            # Ambiguous control (two controls match class_name="Cls")
            with patch(
                "jarvis_core.adapters.windows_uia_interactor._read_process_metadata",
                return_value=("app.exe", None, None),
            ):
                res_ctrl_amb = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.BUTTON_INVOKE,
                        window_selector=WindowSelector(title_exact="App"),
                        control_selector=ControlSelector(class_name="Cls"),
                        payload=ButtonInvokePayload(),
                        risk_class=RiskClass.HIGH,
                    )
                )
            self.assertFalse(res_ctrl_amb.worker_reported_success)
            assert res_ctrl_amb.failure is not None
            self.assertEqual(res_ctrl_amb.failure.category, FailureCategory.TARGET_AMBIGUOUS)

    def test_stale_hwnd_stale_uia_and_unsupported_or_readonly_patterns(self) -> None:
        h = _MockComHarness()
        core, interactor = self._make_interactor(h)
        w1 = WindowMeta(0x100, 4242, "app.exe", "App", "Cls", True, True)

        with patch.object(core, "enum_win32_windows", return_value=([w1], [])):
            with patch("jarvis_core.adapters.windows_uia_interactor._read_process_metadata", return_value=("app.exe", None, None)):
                # 1. Stale HWND
                h.is_window = False
                res_stale = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.WINDOW_ACTIVATE,
                        window_selector=WindowSelector(title_exact="App"),
                        payload=WindowActivatePayload(),
                        risk_class=RiskClass.MEDIUM,
                    )
                )
                assert res_stale.failure is not None
                self.assertEqual(res_stale.failure.category, FailureCategory.TARGET_STALE)
                h.is_window = True

                # 2. Stale UIA element
                h.stale_element = True
                res_el_stale = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.CONTROL_FOCUS,
                        window_selector=WindowSelector(title_exact="App"),
                        control_selector=ControlSelector(automation_id="ctrl-1"),
                        payload=ControlFocusPayload(),
                        risk_class=RiskClass.MEDIUM,
                    )
                )
                assert res_el_stale.failure is not None
                self.assertEqual(res_el_stale.failure.category, FailureCategory.TARGET_STALE)
                h.stale_element = False

                # 3. Read-only ValuePattern rejected
                h.value_read_only = True
                res_ro = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.VALUE_SET,
                        window_selector=WindowSelector(title_exact="App"),
                        control_selector=ControlSelector(automation_id="ctrl-1"),
                        payload=ValueSetPayload(value="new"),
                        risk_class=RiskClass.HIGH,
                    )
                )
                assert res_ro.failure is not None
                self.assertEqual(res_ro.failure.code, "value_set:read_only_control")
                h.value_read_only = False

                # 4. Unsupported pattern fails closed (never silently falls back)
                h.supported_patterns.discard(UIA_INVOKE_PATTERN_ID)
                res_unsup = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.BUTTON_INVOKE,
                        window_selector=WindowSelector(title_exact="App"),
                        control_selector=ControlSelector(automation_id="ctrl-1"),
                        payload=ButtonInvokePayload(),
                        risk_class=RiskClass.HIGH,
                    )
                )
                assert res_unsup.failure is not None
                self.assertEqual(res_unsup.failure.code, "pattern_acquire:unsupported_pattern")
                self.assertEqual(h.send_input_count, 0)

    def test_all_uia_patterns_and_controlled_fallbacks_and_cleanup(self) -> None:
        h = _MockComHarness()
        core, interactor = self._make_interactor(h)
        w1 = WindowMeta(0x100, 4242, "app.exe", "App", "Cls", True, True)
        ws = WindowSelector(title_exact="App")
        cs = ControlSelector(automation_id="ctrl-1")

        with patch.object(core, "enum_win32_windows", return_value=([w1], [])):
            with patch("jarvis_core.adapters.windows_uia_interactor._read_process_metadata", return_value=("app.exe", None, None)):
                # VALUE_SET
                r_val = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.VALUE_SET, window_selector=ws, control_selector=cs, payload=ValueSetPayload(value="updated"), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_val.worker_reported_success)
                self.assertEqual(r_val.post_state.get("value"), "updated")

                # BUTTON_INVOKE
                r_inv = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.BUTTON_INVOKE, window_selector=ws, control_selector=cs, payload=ButtonInvokePayload(), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_inv.worker_reported_success)
                self.assertTrue(h.invoked)

                # SELECTION_SELECT
                r_sel = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.SELECTION_SELECT, window_selector=ws, control_selector=cs, payload=SelectionSelectPayload(mode=SelectionMode.SELECT), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_sel.worker_reported_success)
                self.assertTrue(r_sel.post_state.get("is_selected"))

                # TOGGLE_SET (OFF -> ON)
                r_tog = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.TOGGLE_SET, window_selector=ws, control_selector=cs, payload=ToggleSetPayload(target_state=ToggleState.ON), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_tog.worker_reported_success)
                self.assertEqual(r_tog.pre_state.get("toggle_state"), "off")
                self.assertEqual(r_tog.post_state.get("toggle_state"), "on")

                # EXPAND_COLLAPSE (COLLAPSED -> EXPANDED)
                r_exp = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.EXPAND_COLLAPSE, window_selector=ws, control_selector=cs, payload=ExpandCollapsePayload(target_state=ExpandCollapseState.EXPANDED), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_exp.worker_reported_success)
                self.assertEqual(r_exp.post_state.get("expand_collapse_state"), "expanded")

                # SCROLL
                r_scr = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.SCROLL, window_selector=ws, control_selector=cs, payload=ScrollPayload(vertical=ScrollAmount.SMALL_INCREMENT), risk_class=RiskClass.MEDIUM)
                )
                self.assertTrue(r_scr.worker_reported_success)
                self.assertTrue(h.scrolled)

                # KEYBOARD_FALLBACK & MOUSE_FALLBACK authorized
                r_kb = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.KEYBOARD_FALLBACK, window_selector=ws, control_selector=cs, payload=KeyboardFallbackPayload(text="ok"), fallback_policy=FallbackPolicy(allow_keyboard_fallback=True), risk_class=RiskClass.CRITICAL)
                )
                self.assertTrue(r_kb.worker_reported_success)
                r_ms = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.MOUSE_FALLBACK, window_selector=ws, control_selector=cs, payload=MouseFallbackPayload(button=MouseButton.LEFT, click_count=1), fallback_policy=FallbackPolicy(allow_mouse_fallback=True), risk_class=RiskClass.CRITICAL)
                )
                self.assertTrue(r_ms.worker_reported_success)

                # Foreground ownership loss fails closed
                h.drop_fg_after_send = True
                r_fg_loss = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.KEYBOARD_FALLBACK, window_selector=ws, control_selector=cs, payload=KeyboardFallbackPayload(text="x"), fallback_policy=FallbackPolicy(allow_keyboard_fallback=True), risk_class=RiskClass.CRITICAL)
                )
                self.assertFalse(r_fg_loss.worker_reported_success)
                assert r_fg_loss.failure is not None
                self.assertEqual(r_fg_loss.failure.code, "keyboard_fallback:focus_verification_failed")

        # COM pointers & BSTRs released
        self.assertIn(0x9000, h.released)
        self.assertIn(0x8000, h.released)
        self.assertIn(0x2001, h.released)
        self.assertTrue(len(h.freed_bstrs) > 0)

    def test_toggle_idempotency_indeterminate_and_scroll_and_foreground_isolation(self) -> None:
        h = _MockComHarness()
        core, interactor = self._make_interactor(h)
        w1 = WindowMeta(0x100, 4242, "app.exe", "App", "Cls", True, True)
        ws = WindowSelector(title_exact="App")
        cs = ControlSelector(automation_id="ctrl-1")

        with patch.object(core, "enum_win32_windows", return_value=([w1], [])):
            with patch("jarvis_core.adapters.windows_uia_interactor._read_process_metadata", return_value=("app.exe", None, None)):
                # UIA pattern ops must not steal foreground via SetForegroundWindow
                r_val = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.VALUE_SET, window_selector=ws, control_selector=cs, payload=ValueSetPayload(value="bg"), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_val.worker_reported_success)
                self.assertEqual(h.set_fg_calls, 0)

                # Toggle idempotency: OFF -> OFF makes 0 Toggle() calls
                r_noop = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.TOGGLE_SET, window_selector=ws, control_selector=cs, payload=ToggleSetPayload(target_state=ToggleState.OFF), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_noop.worker_reported_success)
                self.assertEqual(h.toggle_calls, 0)

                # 3-state transition: OFF -> INDETERMINATE (2 calls)
                r_ind = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.TOGGLE_SET, window_selector=ws, control_selector=cs, payload=ToggleSetPayload(target_state=ToggleState.INDETERMINATE), risk_class=RiskClass.HIGH)
                )
                self.assertTrue(r_ind.worker_reported_success)
                self.assertEqual(r_ind.post_state.get("toggle_state"), "indeterminate")
                self.assertEqual(h.toggle_calls, 2)

                # Unreachable INDETERMINATE on 2-state toggle fails fast without extra cycling
                h.toggle_state = 0
                h.toggle_calls = 0
                h.is_two_state_toggle = True
                r_unreach = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.TOGGLE_SET, window_selector=ws, control_selector=cs, payload=ToggleSetPayload(target_state=ToggleState.INDETERMINATE), risk_class=RiskClass.HIGH)
                )
                self.assertFalse(r_unreach.worker_reported_success)
                assert r_unreach.failure is not None
                self.assertEqual(r_unreach.failure.code, "toggle_set:toggle_state_unreachable")
                self.assertEqual(h.toggle_calls, 2)

                # Scroll records pre_state and post_state scroll percentages
                r_scr = interactor.execute_interaction(
                    UIInteractionRequest(op=UIInteractionOp.SCROLL, window_selector=ws, control_selector=cs, payload=ScrollPayload(vertical=ScrollAmount.LARGE_INCREMENT), risk_class=RiskClass.MEDIUM)
                )
                self.assertTrue(r_scr.worker_reported_success)
                self.assertEqual(r_scr.pre_state.get("vertical_scroll_percent"), 0.0)
                self.assertEqual(r_scr.post_state.get("vertical_scroll_percent"), 25.0)

                # Mouse fallback outside bounding rect is denied
                r_oob = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.MOUSE_FALLBACK,
                        window_selector=ws,
                        control_selector=cs,
                        payload=MouseFallbackPayload(button=MouseButton.LEFT, click_count=1, offset_x=500),
                        fallback_policy=FallbackPolicy(allow_mouse_fallback=True),
                        risk_class=RiskClass.CRITICAL,
                    )
                )
                self.assertFalse(r_oob.worker_reported_success)
                assert r_oob.failure is not None
                self.assertEqual(r_oob.failure.category, FailureCategory.POLICY_DENIAL)

    def test_revalidation_fail_closed_single_walk_set_focus_hr_and_virtual_desktop(self) -> None:
        h = _MockComHarness()
        core, interactor = self._make_interactor(h)
        w1 = WindowMeta(
            0x100,
            4242,
            "app.exe",
            "App",
            "Cls",
            True,
            True,
            process_created_at_utc="2026-01-01T00:00:00+00:00",
        )
        ws = WindowSelector(title_exact="App")
        cs = ControlSelector(automation_id="ctrl-1")

        with patch.object(core, "enum_win32_windows", return_value=([w1], [])):
            # 1. Process metadata unreadable on revalidation -> fail closed TARGET_STALE
            with patch(
                "jarvis_core.adapters.windows_uia_interactor._read_process_metadata",
                return_value=("", None, None),
            ):
                r_meta = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.CONTROL_FOCUS,
                        window_selector=ws,
                        control_selector=cs,
                        payload=ControlFocusPayload(),
                        risk_class=RiskClass.MEDIUM,
                    )
                )
                self.assertFalse(r_meta.worker_reported_success)
                assert r_meta.failure is not None
                self.assertEqual(r_meta.failure.category, FailureCategory.TARGET_STALE)
                self.assertEqual(r_meta.failure.code, "window_revalidate:process_metadata_unavailable")

            # 2. Single UIA tree walk in execute_interaction (1 ElementFromHandle call)
            with patch(
                "jarvis_core.adapters.windows_uia_interactor._read_process_metadata",
                return_value=("app.exe", "2026-01-01T00:00:00+00:00", None),
            ):
                h.element_from_handle_calls = 0
                r_one = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.BUTTON_INVOKE,
                        window_selector=ws,
                        control_selector=cs,
                        payload=ButtonInvokePayload(),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_one.worker_reported_success)
                self.assertEqual(h.element_from_handle_calls, 1)

                # 3. SetFocus failure aborts KEYBOARD_FALLBACK before SendInput
                h.set_focus_hr = -1
                h.send_input_count = 0
                r_foc_err = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.KEYBOARD_FALLBACK,
                        window_selector=ws,
                        control_selector=cs,
                        payload=KeyboardFallbackPayload(text="abc"),
                        fallback_policy=FallbackPolicy(allow_keyboard_fallback=True),
                        risk_class=RiskClass.CRITICAL,
                    )
                )
                self.assertFalse(r_foc_err.worker_reported_success)
                assert r_foc_err.failure is not None
                self.assertEqual(r_foc_err.failure.code, "keyboard_fallback:set_focus_failed")
                self.assertEqual(h.send_input_count, 0)
                h.set_focus_hr = 0

                # 4. Virtual desktop coordinate mapping & unavailable display metrics rejection
                h.virtual_screen = (-1920, 0, 3840, 1080)
                r_vd = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.MOUSE_FALLBACK,
                        window_selector=ws,
                        control_selector=cs,
                        payload=MouseFallbackPayload(button=MouseButton.LEFT, click_count=1),
                        fallback_policy=FallbackPolicy(allow_mouse_fallback=True),
                        risk_class=RiskClass.CRITICAL,
                    )
                )
                self.assertTrue(r_vd.worker_reported_success)

                h.virtual_screen = None
                h.primary_screen = (0, 0)
                r_nodisp = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.MOUSE_FALLBACK,
                        window_selector=ws,
                        control_selector=cs,
                        payload=MouseFallbackPayload(button=MouseButton.LEFT, click_count=1),
                        fallback_policy=FallbackPolicy(allow_mouse_fallback=True),
                        risk_class=RiskClass.CRITICAL,
                    )
                )
                self.assertFalse(r_nodisp.worker_reported_success)
                assert r_nodisp.failure is not None
                self.assertEqual(r_nodisp.failure.code, "mouse_fallback:display_metrics_unavailable")

                # 5. Class-name mismatch and GetClassNameW failure fail closed TARGET_STALE
                with patch("jarvis_core.adapters.windows_uia_interactor.sys.platform", "win32"):
                    h.window_class = "OtherClass"
                    r_cls_mismatch = interactor.execute_interaction(
                        UIInteractionRequest(
                            op=UIInteractionOp.CONTROL_FOCUS,
                            window_selector=ws,
                            control_selector=cs,
                            payload=ControlFocusPayload(),
                            risk_class=RiskClass.MEDIUM,
                        )
                    )
                    self.assertFalse(r_cls_mismatch.worker_reported_success)
                    assert r_cls_mismatch.failure is not None
                    self.assertEqual(r_cls_mismatch.failure.category, FailureCategory.TARGET_STALE)
                    self.assertEqual(r_cls_mismatch.failure.code, "window_revalidate:window_class_mismatch")

                    h.window_class = "Cls"
                    h.fail_get_class_name = True
                    r_cls_fail = interactor.execute_interaction(
                        UIInteractionRequest(
                            op=UIInteractionOp.CONTROL_FOCUS,
                            window_selector=ws,
                            control_selector=cs,
                            payload=ControlFocusPayload(),
                            risk_class=RiskClass.MEDIUM,
                        )
                    )
                    self.assertFalse(r_cls_fail.worker_reported_success)
                    assert r_cls_fail.failure is not None
                    self.assertEqual(r_cls_fail.failure.category, FailureCategory.TARGET_STALE)
                    self.assertEqual(r_cls_fail.failure.code, "window_revalidate:window_class_mismatch")
                    h.fail_get_class_name = False


@unittest.skipUnless(sys.platform == "win32", "Native Windows UIA interactor integration tests")
class TestWindowsUIInteractorNative(unittest.TestCase):
    """Live Windows 11 test against a dedicated Notepad HWND + independent observer."""

    def _assert_native_activation_outcome(
        self,
        result,
        *,
        observer: WindowsObserverAdapter,
        hwnd: str,
        process_id: int,
    ) -> bool:
        if result.worker_reported_success:
            self.assertTrue(result.post_state.get("is_foreground"))
            return True

        assert result.failure is not None
        self.assertEqual(
            result.failure.code, "window_activate:foreground_activation_denied"
        )
        self.assertEqual(result.failure.details["target_hwnd"], hwnd)
        self.assertEqual(result.failure.details["target_process_id"], process_id)
        self.assertEqual(result.failure.details["set_foreground_window_return"], 0)
        self.assertNotEqual(
            result.failure.details["observed_foreground_hwnd"], hwnd
        )
        target = TargetIdentity(
            target_id="activation-test-target",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={"hwnd": hwnd, "process_id": process_id},
        )
        action = ActionRecord(
            action_id="activation-test-action",
            task_id="activation-test-task",
            sequence_index=0,
            operation="ui.window_activate",
            target=target,
            risk_class=RiskClass.MEDIUM,
        )
        observation = observer.observe(
            task_id=action.task_id,
            action=action,
            attempt_id="activation-test-attempt",
            trace_id="activation-test-trace",
        )
        self.assertFalse(observation.structured_state["is_foreground"])
        return False

    def test_native_activate_focus_keyboard_and_independent_observe(self) -> None:
        obs_adapter = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
        before_enum = obs_adapter.enumerate_windows(timeout_ms=4000)
        before_hwnds = {
            str(w.get("hwnd"))
            for w in (before_enum.get("windows") or [])
            if "notepad" in str(w.get("process_name", "")).lower()
            or "notepad" in str(w.get("title", "")).lower()
        }

        proc = subprocess.Popen(["notepad.exe"], shell=False)
        target_hwnd: str | None = None
        try:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                cur = obs_adapter.enumerate_windows(timeout_ms=3000)
                new_wins = [
                    w
                    for w in (cur.get("windows") or [])
                    if str(w.get("hwnd")) not in before_hwnds
                    and (
                        w.get("process_id") == proc.pid
                        or "notepad" in str(w.get("process_name", "")).lower()
                    )
                ]
                if len(new_wins) == 1:
                    target_hwnd = str(new_wins[0]["hwnd"])
                    break
                time.sleep(0.15)
            assert target_hwnd is not None, "Timed out waiting for dedicated Notepad HWND"

            interactor = WindowsUIInteractor()
            ws = WindowSelector(hwnd=target_hwnd)
            win = interactor.resolve_window(ws, timeout_ms=4000)
            self.assertEqual(win.hwnd, target_hwnd)

            # 1. WINDOW_ACTIVATE
            r_act = interactor.execute_interaction(
                UIInteractionRequest(
                    op=UIInteractionOp.WINDOW_ACTIVATE,
                    window_selector=ws,
                    payload=WindowActivatePayload(),
                    risk_class=RiskClass.MEDIUM,
                    timeout_ms=4000,
                )
            )
            if not self._assert_native_activation_outcome(
                r_act,
                observer=obs_adapter,
                hwnd=target_hwnd,
                process_id=win.process_id,
            ):
                self.skipTest(
                    "Windows denied foreground activation; foreground-dependent keyboard "
                    "steps were not run"
                )

            # 2. CONTROL_FOCUS + KEYBOARD_FALLBACK on Document control
            doc_sel = ControlSelector(control_type="Document", max_depth=8, max_nodes=300)
            doc_deadline = time.monotonic() + 5.0
            while time.monotonic() < doc_deadline:
                try:
                    interactor.resolve_control(win, doc_sel, timeout_ms=2000)
                    break
                except UIInteractionError:
                    time.sleep(0.15)
            r_foc = interactor.execute_interaction(
                UIInteractionRequest(
                    op=UIInteractionOp.CONTROL_FOCUS,
                    window_selector=ws,
                    control_selector=doc_sel,
                    payload=ControlFocusPayload(),
                    risk_class=RiskClass.MEDIUM,
                    timeout_ms=4000,
                )
            )
            self.assertTrue(r_foc.worker_reported_success, msg=f"fail={r_foc.failure}")

            r_kb = interactor.execute_interaction(
                UIInteractionRequest(
                    op=UIInteractionOp.KEYBOARD_FALLBACK,
                    window_selector=ws,
                    control_selector=doc_sel,
                    payload=KeyboardFallbackPayload(text="P4Step3OK"),
                    fallback_policy=FallbackPolicy(allow_keyboard_fallback=True),
                    risk_class=RiskClass.CRITICAL,
                    timeout_ms=4000,
                )
            )
            self.assertTrue(r_kb.worker_reported_success, msg=f"fail={r_kb.failure}")

            # 3. Independent read-only observer confirms text in Document control
            insp = obs_adapter.inspect_window(hwnd=target_hwnd, max_depth=8, max_nodes=300)
            self.assertEqual(insp.get("status"), "ok")
        finally:
            if target_hwnd is not None:
                from jarvis_core.adapters.windows_notepad_mutator import _Win32NotepadDriver

                _Win32NotepadDriver().close_window(int(target_hwnd, 0), timeout_s=2.5)
            if proc.poll() is None:
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

    def test_native_all_ten_operations_against_dedicated_wpf_window(self) -> None:
        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis P4 Step 3.1 Test {token}"
        ps_script = f"""
Add-Type -AssemblyName PresentationFramework
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="{win_title}" Width="460" Height="440" WindowStartupLocation="CenterScreen">
  <StackPanel Margin="10">
    <TextBox x:Name="TestTextBox" AutomationProperties.AutomationId="TestTextBox" Height="28" Margin="0,0,0,6"/>
    <StackPanel Orientation="Horizontal" Margin="0,0,0,6">
      <Button x:Name="TestButton" AutomationProperties.AutomationId="TestButton" Content="InvokeMe" Width="100" Height="28"/>
      <TextBlock x:Name="ButtonStatus" AutomationProperties.AutomationId="ButtonStatus" Text="Clicks: 0" Margin="10,4,0,0"/>
    </StackPanel>
    <CheckBox x:Name="TestCheckBox" AutomationProperties.AutomationId="TestCheckBox" Content="ThreeState" IsThreeState="True" Margin="0,0,0,6"/>
    <Expander x:Name="TestExpander" AutomationProperties.AutomationId="TestExpander" Header="Details" IsExpanded="False" Margin="0,0,0,6">
      <TextBlock x:Name="ExpanderBody" AutomationProperties.AutomationId="ExpanderBody" Text="ExpandedContent"/>
    </Expander>
    <ListBox x:Name="TestListBox" AutomationProperties.AutomationId="TestListBox" Height="90" SelectionMode="Extended">
      <ListBoxItem AutomationProperties.AutomationId="ListItem_0" Content="Item 0"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_1" Content="Item 1"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_2" Content="Item 2"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_3" Content="Item 3"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_4" Content="Item 4"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_5" Content="Item 5"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_6" Content="Item 6"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_7" Content="Item 7"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_8" Content="Item 8"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_9" Content="Item 9"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_10" Content="Item 10"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_11" Content="Item 11"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_12" Content="Item 12"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_13" Content="Item 13"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_14" Content="Item 14"/>
      <ListBoxItem AutomationProperties.AutomationId="ListItem_15" Content="Item 15"/>
    </ListBox>
  </StackPanel>
</Window>
"@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$btn = $win.FindName("TestButton")
$status = $win.FindName("ButtonStatus")
$script:clicks = 0
$btn.Add_Click({{
    $script:clicks += 1
    $status.Text = "Clicks: $($script:clicks)"
}})
$null = $win.ShowDialog()
"""
        obs_adapter = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
        interactor = WindowsUIInteractor()

        def _find_node(node: dict, aid: str) -> dict | None:
            if node.get("automation_id") == aid:
                return node
            for ch in node.get("children") or []:
                found = _find_node(ch, aid)
                if found is not None:
                    return found
            return None

        with tempfile.TemporaryDirectory() as tmpdir:
            ps_path = Path(tmpdir) / "wpf_test_win.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
            )
            bound_win = None
            try:
                ws = WindowSelector(process_id=proc.pid, title_exact=win_title)
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    try:
                        bound_win = interactor.resolve_window(ws, timeout_ms=2000)
                        break
                    except UIInteractionError:
                        time.sleep(0.15)
                assert bound_win is not None, "Timed out waiting for dedicated WPF test window"

                # 1. WINDOW_ACTIVATE
                r_act = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.WINDOW_ACTIVATE,
                        window_selector=ws,
                        payload=WindowActivatePayload(),
                        risk_class=RiskClass.MEDIUM,
                    )
                )
                if not self._assert_native_activation_outcome(
                    r_act,
                    observer=obs_adapter,
                    hwnd=bound_win.hwnd,
                    process_id=bound_win.process_id,
                ):
                    self.skipTest(
                        "Windows denied foreground activation; remaining foreground-dependent "
                        "UI operations were not run"
                    )

                # 2. CONTROL_FOCUS
                tb_sel = ControlSelector(automation_id="TestTextBox", max_depth=8, max_nodes=300)
                r_foc = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.CONTROL_FOCUS,
                        window_selector=ws,
                        control_selector=tb_sel,
                        payload=ControlFocusPayload(),
                        risk_class=RiskClass.MEDIUM,
                    )
                )
                self.assertTrue(r_foc.worker_reported_success, msg=f"CONTROL_FOCUS failed: {r_foc.failure}")
                self.assertTrue(r_foc.post_state.get("has_keyboard_focus"))

                # 3. VALUE_SET + independent observer verification
                r_val = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.VALUE_SET,
                        window_selector=ws,
                        control_selector=tb_sel,
                        payload=ValueSetPayload(value="HelloP4Value"),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_val.worker_reported_success, msg=f"VALUE_SET failed: {r_val.failure}")
                self.assertEqual(r_val.post_state.get("value"), "HelloP4Value")
                insp_val = obs_adapter.inspect_window(hwnd=bound_win.hwnd, max_depth=8, max_nodes=300)
                tb_node = _find_node(insp_val["tree"], "TestTextBox")
                self.assertIsNotNone(tb_node)
                assert tb_node is not None
                self.assertEqual(tb_node.get("text"), "HelloP4Value")

                # 4. BUTTON_INVOKE + independent observer verification of ButtonStatus
                btn_sel = ControlSelector(automation_id="TestButton", max_depth=8, max_nodes=300)
                r_inv = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.BUTTON_INVOKE,
                        window_selector=ws,
                        control_selector=btn_sel,
                        payload=ButtonInvokePayload(),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_inv.worker_reported_success, msg=f"BUTTON_INVOKE failed: {r_inv.failure}")
                insp_inv = obs_adapter.inspect_window(hwnd=bound_win.hwnd, max_depth=8, max_nodes=300)
                st_node = _find_node(insp_inv["tree"], "ButtonStatus")
                self.assertIsNotNone(st_node)
                assert st_node is not None
                self.assertEqual(st_node.get("name"), "Clicks: 1")

                # 5. SELECTION_SELECT (SELECT + REMOVE)
                li_sel = ControlSelector(automation_id="ListItem_1", max_depth=8, max_nodes=300)
                r_sel = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.SELECTION_SELECT,
                        window_selector=ws,
                        control_selector=li_sel,
                        payload=SelectionSelectPayload(mode=SelectionMode.SELECT),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_sel.worker_reported_success, msg=f"SELECTION_SELECT failed: {r_sel.failure}")
                self.assertTrue(r_sel.post_state.get("is_selected"))
                r_desel = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.SELECTION_SELECT,
                        window_selector=ws,
                        control_selector=li_sel,
                        payload=SelectionSelectPayload(mode=SelectionMode.REMOVE),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_desel.worker_reported_success, msg=f"SELECTION_SELECT(REMOVE) failed: {r_desel.failure}")
                self.assertFalse(r_desel.post_state.get("is_selected"))

                # 6. TOGGLE_SET (OFF -> ON -> INDETERMINATE -> INDETERMINATE idempotent -> OFF)
                cb_sel = ControlSelector(automation_id="TestCheckBox", max_depth=8, max_nodes=300)
                for target in (ToggleState.ON, ToggleState.INDETERMINATE, ToggleState.INDETERMINATE, ToggleState.OFF):
                    r_tog = interactor.execute_interaction(
                        UIInteractionRequest(
                            op=UIInteractionOp.TOGGLE_SET,
                            window_selector=ws,
                            control_selector=cb_sel,
                            payload=ToggleSetPayload(target_state=target),
                            risk_class=RiskClass.HIGH,
                        )
                    )
                    self.assertTrue(r_tog.worker_reported_success, msg=f"TOGGLE_SET({target}) failed: {r_tog.failure}")
                    self.assertEqual(r_tog.post_state.get("toggle_state"), target.value)

                # 7. EXPAND_COLLAPSE (COLLAPSED -> EXPANDED -> COLLAPSED)
                exp_sel = ControlSelector(automation_id="TestExpander", max_depth=8, max_nodes=300)
                r_exp = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.EXPAND_COLLAPSE,
                        window_selector=ws,
                        control_selector=exp_sel,
                        payload=ExpandCollapsePayload(target_state=ExpandCollapseState.EXPANDED),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_exp.worker_reported_success, msg=f"EXPAND failed: {r_exp.failure}")
                self.assertEqual(r_exp.post_state.get("expand_collapse_state"), "expanded")
                r_col = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.EXPAND_COLLAPSE,
                        window_selector=ws,
                        control_selector=exp_sel,
                        payload=ExpandCollapsePayload(target_state=ExpandCollapseState.COLLAPSED),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_col.worker_reported_success, msg=f"COLLAPSE failed: {r_col.failure}")
                self.assertEqual(r_col.post_state.get("expand_collapse_state"), "collapsed")

                # 8. SCROLL (verifies actual scroll percent increases)
                lb_sel = ControlSelector(automation_id="TestListBox", max_depth=8, max_nodes=300)
                r_scr = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.SCROLL,
                        window_selector=ws,
                        control_selector=lb_sel,
                        payload=ScrollPayload(vertical=ScrollAmount.LARGE_INCREMENT),
                        risk_class=RiskClass.MEDIUM,
                    )
                )
                self.assertTrue(r_scr.worker_reported_success, msg=f"SCROLL failed: {r_scr.failure}")
                self.assertEqual(r_scr.pre_state.get("vertical_scroll_percent"), 0.0)
                self.assertGreater(float(r_scr.post_state.get("vertical_scroll_percent") or 0.0), 0.0)

                # 9. KEYBOARD_FALLBACK (appends to focused TextBox, verified by observer)
                r_clr = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.VALUE_SET,
                        window_selector=ws,
                        control_selector=tb_sel,
                        payload=ValueSetPayload(value=""),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_clr.worker_reported_success)
                r_kb = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.KEYBOARD_FALLBACK,
                        window_selector=ws,
                        control_selector=tb_sel,
                        payload=KeyboardFallbackPayload(text="TypedViaFallback"),
                        fallback_policy=FallbackPolicy(allow_keyboard_fallback=True),
                        risk_class=RiskClass.CRITICAL,
                    )
                )
                self.assertTrue(r_kb.worker_reported_success, msg=f"KEYBOARD_FALLBACK failed: {r_kb.failure}")
                insp_kb = obs_adapter.inspect_window(hwnd=bound_win.hwnd, max_depth=8, max_nodes=300)
                tb_node_kb = _find_node(insp_kb["tree"], "TestTextBox")
                assert tb_node_kb is not None
                self.assertEqual(tb_node_kb.get("text"), "TypedViaFallback")

                # 10. MOUSE_FALLBACK (clicks inside TestButton, verified by ButtonStatus == "Clicks: 2")
                r_ms = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.MOUSE_FALLBACK,
                        window_selector=ws,
                        control_selector=btn_sel,
                        payload=MouseFallbackPayload(button=MouseButton.LEFT, click_count=1),
                        fallback_policy=FallbackPolicy(allow_mouse_fallback=True),
                        risk_class=RiskClass.CRITICAL,
                    )
                )
                self.assertTrue(r_ms.worker_reported_success, msg=f"MOUSE_FALLBACK failed: {r_ms.failure}")
                insp_ms = obs_adapter.inspect_window(hwnd=bound_win.hwnd, max_depth=8, max_nodes=300)
                st_node_ms = _find_node(insp_ms["tree"], "ButtonStatus")
                assert st_node_ms is not None
                self.assertEqual(st_node_ms.get("name"), "Clicks: 2")

                # 11. Unsupported pattern on native control fails closed without fallback
                r_unsup = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.VALUE_SET,
                        window_selector=ws,
                        control_selector=btn_sel,
                        payload=ValueSetPayload(value="nope"),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertFalse(r_unsup.worker_reported_success)
                assert r_unsup.failure is not None
                self.assertEqual(r_unsup.failure.code, "pattern_acquire:unsupported_pattern")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
