"""Phase 2 prototype tests: CreateRestrictedToken + CreateProcessAsUserW + UIA/WPF."""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


def _foreground_snapshot() -> dict[str, object]:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = ctypes.c_void_p
    user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
    hwnd = user32.GetForegroundWindow()
    pid = ctypes.c_uint32(0)
    if hwnd:
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return {"hwnd": hex(int(hwnd)) if hwnd else None, "pid": int(pid.value) if hwnd else None}

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.workers.protocol import IPC_PROTOCOL_VERSION, WorkerExecuteRequest
from jarvis_core.workers.windows_restricted_token import (
    DISABLE_MAX_PRIVILEGE,
    SAFE_JOB_UI_RESTRICTIONS,
    WIN_RESTRICTED_CODE_SID,
    WRITE_RESTRICTED,
    RestrictedTokenConfig,
    build_restricted_token_flags,
    create_restricted_primary_token,
    spawn_restricted_worker_prototype,
)


class _Stub:
    def __init__(self, fn) -> None:
        self._fn = fn
        self.argtypes = None
        self.restype = None

    def __call__(self, *args, **kwargs):
        return self._fn(*args, **kwargs)


class TestWindowsRestrictedTokenPrototypeUnit(unittest.TestCase):
    def test_flags_and_create_restricted_token_mocked(self) -> None:
        cfg_wr = RestrictedTokenConfig(disable_max_privilege=True, write_restricted=True)
        self.assertEqual(build_restricted_token_flags(cfg_wr), DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED)
        cfg_full = RestrictedTokenConfig(disable_max_privilege=True, write_restricted=False)
        self.assertEqual(build_restricted_token_flags(cfg_full), DISABLE_MAX_PRIVILEGE)

        closed: list[int] = []
        seen_flags: list[int] = []
        seen_sid_types: list[int] = []

        class _K32:
            GetCurrentProcess = _Stub(lambda: 0x11)
            CloseHandle = _Stub(lambda h: closed.append(int(h)) or 1)

        class _Adv:
            def OpenProcessToken(self, proc, desired, out_ptr):
                ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x22
                return 1

            def CreateWellKnownSid(self, sid_type, dom, buf, sz_ptr):
                seen_sid_types.append(int(sid_type))
                return 1

            def CreateRestrictedToken(self, tok, flags, dc, ds, pc, pd, rc, rs, out_ptr):
                seen_flags.append(int(flags))
                ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x33
                return 1

        adv = _Adv()
        adv.OpenProcessToken = _Stub(adv.OpenProcessToken)  # type: ignore[method-assign]
        adv.CreateWellKnownSid = _Stub(adv.CreateWellKnownSid)  # type: ignore[method-assign]
        adv.CreateRestrictedToken = _Stub(adv.CreateRestrictedToken)  # type: ignore[method-assign]

        tok = create_restricted_primary_token(cfg=cfg_wr, kernel32=_K32(), advapi32=adv)
        self.assertEqual(tok, 0x33)
        self.assertEqual(seen_sid_types, [WIN_RESTRICTED_CODE_SID])
        self.assertEqual(seen_flags, [DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED])
        self.assertEqual(closed, [0x22])


@unittest.skipUnless(sys.platform == "win32", "Native Windows Phase 2 restricted-token prototype tests")
class TestWindowsRestrictedTokenPrototypeNative(unittest.TestCase):
    def test_write_restricted_empirical_behavior_and_python_dll_init_blocker(self) -> None:
        cfg = RestrictedTokenConfig(
            disable_max_privilege=True,
            write_restricted=True,
            use_restricted_sid=True,
            active_process_limit=1,
            restrict_child_processes=False,
            ui_restrictions_mask=None,
        )
        cmd_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
        win_ini = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "win.ini")

        # 1) Minimal console binary (cmd.exe) can read a system file without S-1-5-12 ACE under WRITE_RESTRICTED
        h_read = spawn_restricted_worker_prototype(
            [cmd_exe, "/c", "type", win_ini],
            worker_id="w-p2-wr-read",
            attempt_id="a-p2-wr-read",
            cfg=cfg,
        )
        try:
            out_r, err_r, rc_r = h_read.communicate_bounded(b"", timeout_seconds=10.0, max_stdout_bytes=8192)
        finally:
            h_read.terminate_tree()
        self.assertEqual(rc_r, 0, msg=f"err={err_r.decode('utf-8', errors='replace')!r}")
        self.assertGreater(len(out_r), 0)

        # 2) Writes to a disposable user-owned file are denied and file content remains intact
        with tempfile.TemporaryDirectory() as tmpdir:
            ro_file = Path(tmpdir) / "disposable_secret.txt"
            ro_file.write_text("dummy-disposable-content", encoding="utf-8")
            h_write = spawn_restricted_worker_prototype(
                [cmd_exe, "/c", f"echo tampered>{ro_file}"],
                worker_id="w-p2-wr-write",
                attempt_id="a-p2-wr-write",
                cfg=cfg,
            )
            try:
                _, _, rc_w = h_write.communicate_bounded(b"", timeout_seconds=10.0, max_stdout_bytes=4096)
            finally:
                h_write.terminate_tree()
            self.assertNotEqual(rc_w, 0)
            self.assertEqual(ro_file.read_text(encoding="utf-8"), "dummy-disposable-content")

        # 3) Empirical OS blocker: Python runtime under WRITE_RESTRICTED + S-1-5-12
        # fails at DLL initialization with STATUS_DLL_INIT_FAILED (0xC0000142) on Windows 11.
        cfg_py = RestrictedTokenConfig(
            disable_max_privilege=True,
            write_restricted=True,
            use_restricted_sid=True,
            active_process_limit=1,
            restrict_child_processes=True,
            ui_restrictions_mask=SAFE_JOB_UI_RESTRICTIONS,
        )
        h_py = spawn_restricted_worker_prototype(
            [sys.executable, "-c", "print('ok')"],
            worker_id="w-p2-wr-py",
            attempt_id="a-p2-wr-py",
            cfg=cfg_py,
        )
        try:
            _, _, rc_py = h_py.communicate_bounded(b"", timeout_seconds=10.0, max_stdout_bytes=4096)
        finally:
            h_py.terminate_tree()
        self.assertEqual(rc_py, 0xC0000142)

    def test_full_restricting_sid_without_write_restricted_empirical_behavior(self) -> None:
        cfg_full = RestrictedTokenConfig(
            disable_max_privilege=True,
            write_restricted=False,
            use_restricted_sid=True,
            active_process_limit=1,
            restrict_child_processes=True,
            ui_restrictions_mask=SAFE_JOB_UI_RESTRICTIONS,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            ro_file = Path(tmpdir) / "disposable_ungranted.txt"
            ro_file.write_text("dummy", encoding="utf-8")
            probe = "import sys; from pathlib import Path; print(Path(sys.argv[1]).read_text())"
            h = spawn_restricted_worker_prototype(
                [sys.executable, "-c", probe, str(ro_file)],
                worker_id="w-p2-full",
                attempt_id="a-p2-full",
                cfg=cfg_full,
            )
            try:
                out, err, rc = h.communicate_bounded(b"", timeout_seconds=10.0, max_stdout_bytes=8192)
            finally:
                h.terminate_tree()

            # Without WRITE_RESTRICTED, S-1-5-12 is required on BOTH Python/repo reads AND file reads;
            # on a standard user-owned Python/repo tree without S-1-5-12 ACEs, Python fails to init or read.
            self.assertNotEqual(rc, 0, msg=f"Unexpectedly succeeded: out={out!r} err={err!r}")

    def test_disable_max_privilege_and_safe_ui_limits_worker_uia_wpf_and_sendinput(self) -> None:
        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis P4.6B Phase2 WPF {token}"
        ps_script = f"""
Add-Type -AssemblyName PresentationFramework
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="{win_title}" Width="400" Height="160" WindowStartupLocation="CenterScreen">
  <StackPanel Margin="10">
    <TextBox x:Name="TestTextBox" AutomationProperties.AutomationId="TestTextBox" Height="28"/>
  </StackPanel>
</Window>
"@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$null = $win.ShowDialog()
"""
        cfg = RestrictedTokenConfig(
            disable_max_privilege=True,
            write_restricted=False,
            use_restricted_sid=False,
            active_process_limit=1,
            restrict_child_processes=True,
            ui_restrictions_mask=SAFE_JOB_UI_RESTRICTIONS,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            ps_path = Path(tmpdir) / "wpf_p2.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
                stdin=subprocess.DEVNULL,
            )
            try:
                obs = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
                target_hwnd = None
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    for w in obs.enumerate_windows(timeout_ms=2000).get("windows") or []:
                        if w.get("process_id") == proc.pid and w.get("title") == win_title:
                            target_hwnd = str(w["hwnd"])
                            break
                    if target_hwnd is not None:
                        break
                    time.sleep(0.15)
                assert target_hwnd is not None

                def _run_ui(op: str, args: dict, wid: str) -> dict:
                    req = WorkerExecuteRequest(
                        protocol_version=IPC_PROTOCOL_VERSION,
                        worker_id=wid,
                        attempt_id=f"att-{wid}",
                        task_id="t-p2",
                        action_id=f"act-{wid}",
                        operation=op,
                        target_id="tgt-p2",
                        adapter_namespace="windows.ui",
                        semantic_locator={"window_selector": {"hwnd": target_hwnd, "process_id": proc.pid}},
                        arguments=args,
                        timeout_ms=5000,
                        attempt_number=1,
                        trace_id="tr-p2",
                    )
                    h = spawn_restricted_worker_prototype(
                        [sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                        worker_id=wid,
                        attempt_id=f"att-{wid}",
                        cfg=cfg,
                    )
                    try:
                        out, err, rc = h.communicate_bounded(
                            req.to_json_line(), timeout_seconds=8.0, max_stdout_bytes=65536
                        )
                    finally:
                        h.terminate_tree()
                    self.assertEqual(rc, 0, msg=f"op={op} err={err.decode('utf-8', errors='replace')}")
                    return json.loads(out.decode("utf-8").strip())

                foreground_before = _foreground_snapshot()
                activation_started = time.monotonic()
                r_act = _run_ui(
                    "ui.window_activate",
                    {"window_selector": {"hwnd": target_hwnd, "process_id": proc.pid}, "payload": {}},
                    "w-act",
                )
                activation_elapsed_ms = max(
                    0, int((time.monotonic() - activation_started) * 1000)
                )
                foreground_after = _foreground_snapshot()
                if not r_act["adapter_reported_success"]:
                    failure = r_act.get("failure") or {}
                    self.assertEqual(
                        failure.get("code"), "window_activate:foreground_activation_denied", msg=r_act
                    )
                    self.assertIn(
                        "SetForegroundWindow returned FALSE",
                        str(failure.get("message", "")),
                        msg=r_act,
                    )
                    user32 = ctypes.WinDLL("user32", use_last_error=True)
                    user32.IsWindow.argtypes = [ctypes.c_void_p]
                    user32.IsWindow.restype = ctypes.c_int32
                    user32.GetWindowThreadProcessId.argtypes = [
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_uint32),
                    ]
                    user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
                    target_hwnd_int = ctypes.c_void_p(int(target_hwnd, 0))
                    self.assertTrue(user32.IsWindow(target_hwnd_int), msg=r_act)
                    target_pid = ctypes.c_uint32(0)
                    user32.GetWindowThreadProcessId(target_hwnd_int, ctypes.byref(target_pid))
                    self.assertEqual(int(target_pid.value), proc.pid, msg=r_act)
                    self.skipTest(
                        "Windows denied SetForegroundWindow for a still-valid restricted-worker target; "
                        "activation was not reported as successful. "
                        f"diagnostics={{'target_hwnd': {target_hwnd!r}, 'target_pid': {proc.pid}, "
                        f"'foreground_before': {foreground_before!r}, "
                        f"'foreground_after': {foreground_after!r}, 'api_return': 0, "
                        f"'target_foreground_after': "
                        f"{foreground_after['hwnd'] == hex(int(target_hwnd, 0)) and foreground_after['pid'] == proc.pid}, "
                        f"'worker_duration_ms': {r_act.get('duration_ms')!r}, "
                        f"'parent_elapsed_ms': {activation_elapsed_ms}, 'retry_after_api_false': False}}"
                    )

                r_val = _run_ui(
                    "ui.value_set",
                    {
                        "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                        "control_selector": {"automation_id": "TestTextBox"},
                        "payload": {"value": "Phase2UIA"},
                    },
                    "w-val",
                )
                self.assertTrue(r_val["adapter_reported_success"], msg=r_val)

                r_kb = _run_ui(
                    "ui.keyboard_fallback",
                    {
                        "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                        "control_selector": {"automation_id": "TestTextBox"},
                        "payload": {"text": "_KB"},
                        "fallback_policy": {"allow_keyboard_fallback": True},
                        "risk_class": "critical",
                    },
                    "w-kb",
                )
                self.assertTrue(r_kb["adapter_reported_success"], msg=r_kb)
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
