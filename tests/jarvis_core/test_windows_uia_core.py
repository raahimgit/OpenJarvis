"""Focused unit tests for shared read-only WindowsUiaCore COM/UIA infrastructure."""

from __future__ import annotations

import ctypes
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.windows_uia_core import (
    COINIT_MULTITHREADED,
    RPC_E_CHANGED_MODE,
    S_OK,
    UIA_TEXT_PATTERN_ID,
    UIA_VALUE_PATTERN_ID,
    WindowMeta,
    WindowsUiaCore,
    _read_process_metadata,
)
from jarvis_core.adapters.windows_uia_native import NativeWindowsUiaBackend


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


class _FakeComEnv:
    def __init__(self, *, coinit_hr: int = S_OK, cocreate_hr: int = S_OK) -> None:
        self.coinit_hr = coinit_hr
        self.cocreate_hr = cocreate_hr
        self.coinit_calls: list[tuple[object, int]] = []
        self.couninit_count = 0
        self.freed_bstrs: list[int] = []
        self.released_ptrs: list[int] = []
        self._allocs: list[ctypes.Array] = []

        outer = self

        class _Ole32:
            def CoInitializeEx(self, res, model):
                outer.coinit_calls.append((res, int(model)))
                return outer.coinit_hr

            def CoUninitialize(self):
                outer.couninit_count += 1

            def CoCreateInstance(self, clsid, unk, ctx, iid, out_ptr):
                if outer.cocreate_hr < 0:
                    return outer.cocreate_hr
                ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x1000
                return S_OK

        class _OleAut32:
            def SysFreeString(self, ptr):
                if ptr:
                    outer.freed_bstrs.append(int(ptr))

        class _User32:
            IsWindowVisible = lambda *a: 1
            IsWindowEnabled = lambda *a: 1
            GetWindowTextLengthW = lambda *a: 0
            GetWindowTextW = lambda *a: 0
            GetClassNameW = lambda *a: 0
            GetWindowThreadProcessId = lambda *a: 0
            EnumWindows = lambda *a: 1

        self.ole32 = _wrap(_Ole32())
        self.oleaut32 = _wrap(_OleAut32())
        self.user32 = _wrap(_User32())

    def alloc_bstr_ptr(self, text: str) -> int:
        buf = ctypes.create_unicode_buffer(text)
        self._allocs.append(buf)
        return int(ctypes.cast(buf, ctypes.c_void_p).value or 0)


class TestWindowsUiaCore(unittest.TestCase):
    def test_process_creation_timestamp_uses_utc_z_form(self) -> None:
        class _Process:
            def name(self):
                return "notepad.exe"

            def create_time(self):
                return 1_797_532_225.914335

            def exe(self):
                return r"C:\Windows\System32\notepad.exe"

        with patch("jarvis_core.adapters.windows_uia_core.psutil.Process", return_value=_Process()):
            name, created, executable = _read_process_metadata(1234)

        self.assertEqual(name, "notepad.exe")
        self.assertEqual(created, "2026-12-17T18:30:25.914335Z")
        self.assertNotIn("+00:00", created or "")
        self.assertEqual(executable, r"C:\Windows\System32\notepad.exe")

    def test_read_only_boundary_enforced(self) -> None:
        for forbidden in (
            "execute",
            "invoke",
            "set_value",
            "set_focus",
            "send_input",
            "click",
            "type_text",
            "post_message",
        ):
            self.assertFalse(hasattr(WindowsUiaCore, forbidden))
        env = _FakeComEnv()
        core = WindowsUiaCore(
            user32=env.user32, ole32=env.ole32, oleaut32=env.oleaut32
        )
        self.assertFalse(hasattr(core.oleaut32, "SysAllocString"))

    def test_com_session_mta_lifecycle_changed_mode_and_error_cleanup(self) -> None:
        released: list[int] = []

        def fake_vtable(ptr, idx, restype, argtypes, *args):
            if idx == 2:
                released.append(int(ptr))
                return 0
            return 0

        # 1. Normal S_OK -> CoUninitialize + Release even on inner exception
        env1 = _FakeComEnv(coinit_hr=S_OK)
        core1 = WindowsUiaCore(
            user32=env1.user32,
            ole32=env1.ole32,
            oleaut32=env1.oleaut32,
            vtable_caller=fake_vtable,
        )
        with self.assertRaises(RuntimeError):
            with core1.com_session() as uia:
                self.assertEqual(uia, 0x1000)
                raise RuntimeError("boom")
        self.assertEqual(env1.coinit_calls, [(None, COINIT_MULTITHREADED)])
        self.assertEqual(env1.couninit_count, 1)
        self.assertEqual(released, [0x1000])

        # 2. RPC_E_CHANGED_MODE -> no CoUninitialize, still releases uia_ptr
        released.clear()
        env2 = _FakeComEnv(coinit_hr=RPC_E_CHANGED_MODE)
        core2 = WindowsUiaCore(
            user32=env2.user32,
            ole32=env2.ole32,
            oleaut32=env2.oleaut32,
            vtable_caller=fake_vtable,
        )
        with core2.com_session() as uia:
            self.assertEqual(uia, 0x1000)
        self.assertEqual(env2.couninit_count, 0)
        self.assertEqual(released, [0x1000])

        # 3. CoCreateInstance failure -> CoUninitialize called, nothing leaked
        env3 = _FakeComEnv(coinit_hr=S_OK, cocreate_hr=-2147467259)
        core3 = WindowsUiaCore(
            user32=env3.user32,
            ole32=env3.ole32,
            oleaut32=env3.oleaut32,
            vtable_caller=fake_vtable,
        )
        with self.assertRaises(RuntimeError):
            with core3.com_session():
                pass
        self.assertEqual(env3.couninit_count, 1)

    def test_properties_patterns_redaction_and_bounded_tree_walk(self) -> None:
        env = _FakeComEnv()
        released: list[int] = []
        bstr_name = env.alloc_bstr_ptr("SecretField")
        bstr_val = env.alloc_bstr_ptr("top-secret-password")

        def fake_vtable(ptr, idx, restype, argtypes, *args):
            if idx == 2:
                released.append(int(ptr))
                return 0
            if idx == 21:  # ControlType
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 50004
                return 0
            if idx == 23:  # Name
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = bstr_name
                return 0
            if idx == 35:  # IsPassword
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int32)).contents.value = 1 if ptr == 0x200 else 0
                return 0
            if idx == 16:  # GetCurrentPattern
                pat_id, out_p = args
                if pat_id == UIA_VALUE_PATTERN_ID:
                    ctypes.cast(out_p, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x900
                    return 0
                if pat_id == UIA_TEXT_PATTERN_ID:
                    return -1
                return -1
            if idx == 4 and ptr == 0x900:  # ValuePattern::get_CurrentValue
                ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = bstr_val
                return 0
            if idx == 4 and ptr == 0x500:  # Walker::GetFirstChildElement
                parent_elem, out_c = args
                if parent_elem == 0x100:
                    ctypes.cast(out_c, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x200
                    return 0
                if parent_elem == 0x200:
                    return -2147467259  # child access error
                return 0
            if idx == 6 and ptr == 0x500:  # Walker::GetNextSiblingElement
                return 0
            return 0

        core = WindowsUiaCore(
            user32=env.user32,
            ole32=env.ole32,
            oleaut32=env.oleaut32,
            vtable_caller=fake_vtable,
        )
        # Verify password redaction & ValuePattern release
        pats, txt = core.read_patterns_and_text(0x200, is_password=True)
        self.assertEqual(pats, ["ValuePattern"])
        self.assertIsNone(txt)
        self.assertIn(0x900, released)

        # Verify bounded tree walk + child access partial reason + release
        partial: list[str] = []
        counter = [0]
        tree = core.walk_uia_tree(
            walker_ptr=0x500,
            elem_ptr=0x100,
            depth=0,
            max_depth=3,
            max_nodes=10,
            deadline=time.monotonic() + 5.0,
            counter=counter,
            partial_reasons=partial,
        )
        assert tree is not None
        self.assertEqual(tree["control_type"], "Edit")
        self.assertEqual(counter[0], 2)
        self.assertIn("partial_child_access_error", partial)
        self.assertIn(0x200, released)
        self.assertTrue(len(env.freed_bstrs) >= 2)

        # Verify max_nodes bound
        partial2: list[str] = []
        tree2 = core.walk_uia_tree(
            walker_ptr=0x500,
            elem_ptr=0x100,
            depth=0,
            max_depth=3,
            max_nodes=1,
            deadline=time.monotonic() + 5.0,
            counter=[0],
            partial_reasons=partial2,
        )
        assert tree2 is not None
        self.assertEqual(tree2["children"], [])
        self.assertIn("max_nodes_reached", partial2)

    def test_native_backend_delegates_and_handles_missing_and_ambiguous_windows(self) -> None:
        env = _FakeComEnv()
        core = WindowsUiaCore(
            user32=env.user32, ole32=env.ole32, oleaut32=env.oleaut32
        )
        backend = NativeWindowsUiaBackend(core=core)

        w1 = WindowMeta(10, 100, "app.exe", "App 1", "AppCls", True, True)
        w2 = WindowMeta(20, 200, "app.exe", "App 2", "AppCls", True, True)

        with patch.object(core, "enum_win32_windows", return_value=([w1, w2], [])):
            res_miss = backend.inspect_window(title_contains="Nope")
            self.assertEqual(res_miss["error_code"], "target_not_found")

            res_amb = backend.inspect_window(title_contains="App")
            self.assertEqual(res_amb["error_code"], "target_ambiguous")


if __name__ == "__main__":
    unittest.main()
