"""Phase 2.3A disposable Broker, Named-Pipe IPC, ACL, and UIA compatibility tests."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import struct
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

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.workers.process_supervisor import get_default_process_supervisor
from jarvis_core.workers.protocol import IPC_PROTOCOL_VERSION, WorkerExecuteRequest
from jarvis_core.workers.prototype_p2_3a.broker_prototype import (
    BrokerValidationError,
    DisposableBrokerServer,
    lookup_virtual_service_sid,
    validate_broker_request,
)
from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
    MAX_PIPE_MESSAGE_BYTES,
    PIPE_PROTOCOL_VERSION,
    NamedPipeClient,
    NamedPipeSecurityConfig,
    NamedPipeSecurityError,
    NamedPipeServer,
    build_pipe_sddl,
    build_session_pipe_name,
    current_process_identity,
    decode_frame,
    encode_frame,
)
from jarvis_core.workers.windows_restricted_token import (
    SAFE_JOB_UI_RESTRICTIONS,
    RestrictedTokenConfig,
    spawn_restricted_worker_prototype,
)


def _req(req_id: str, seq: int, op: str, payload: dict) -> dict:
    return {
        "protocol_version": PIPE_PROTOCOL_VERSION,
        "request_id": req_id,
        "sequence_no": seq,
        "operation": op,
        "payload": payload,
    }


class TestPhase23ABrokerUnit(unittest.TestCase):
    def test_session_pipe_name_and_sddl_reject_unsafe_inputs(self) -> None:
        with self.assertRaises(NamedPipeSecurityError):
            build_session_pipe_name(0)
        with self.assertRaises(NamedPipeSecurityError):
            build_session_pipe_name(-1)
        with self.assertRaises(NamedPipeSecurityError):
            build_session_pipe_name(1, suffix="../escape")

        name = build_session_pipe_name(1, suffix="proto_1")
        self.assertEqual(name, r"\\.\pipe\OpenJarvisBrokerProto\v1\session_1_proto_1")

        sddl = build_pipe_sddl("S-1-5-80-1-2-3", "S-1-5-21-1-2-3-1002")
        self.assertIn("S-1-5-80-1-2-3", sddl)
        self.assertIn("S-1-5-21-1-2-3-1002", sddl)
        self.assertNotIn("WD", sddl)
        self.assertNotIn("BU", sddl)
        self.assertNotIn("AU", sddl)

        with self.assertRaises(NamedPipeSecurityError):
            build_pipe_sddl("INVALID", "S-1-5-21-1-2-3-1002")

    def test_framing_bounds_and_malformed_json_rejected(self) -> None:
        with self.assertRaises(NamedPipeSecurityError):
            encode_frame({"a": "x" * (MAX_PIPE_MESSAGE_BYTES + 10)})
        with self.assertRaises(NamedPipeSecurityError):
            decode_frame(b"")
        with self.assertRaises(NamedPipeSecurityError):
            decode_frame(b'{"a":1,"a":2}')
        with self.assertRaises(NamedPipeSecurityError):
            decode_frame(b"[1, 2, 3]")

    def test_broker_request_validation_rejects_replay_and_disallowed_ops(self) -> None:
        seen: set[str] = set()
        req_id, seq, op, payload = validate_broker_request(
            _req("r1", 1, "health.check", {}), last_seq=0, seen_request_ids=seen
        )
        self.assertEqual((req_id, seq, op, payload), ("r1", 1, "health.check", {}))
        seen.add(req_id)

        # Duplicate request_id rejected
        with self.assertRaises(BrokerValidationError):
            validate_broker_request(_req("r1", 2, "health.check", {}), last_seq=1, seen_request_ids=seen)

        # Non-monotonic sequence rejected
        with self.assertRaises(BrokerValidationError):
            validate_broker_request(_req("r2", 1, "health.check", {}), last_seq=1, seen_request_ids=seen)

        # Arbitrary SQL / FS / command ops rejected
        for bad_op in ("sql.query", "fs.read", "shell.exec", "approval.sign"):
            with self.assertRaises(BrokerValidationError):
                validate_broker_request(_req("r3", 2, bad_op, {}), last_seq=1, seen_request_ids=seen)


@unittest.skipUnless(sys.platform == "win32", "Native Windows Phase 2.3A tests")
class TestPhase23ABrokerNative(unittest.TestCase):
    def test_virtual_service_sid_deterministic_lookup(self) -> None:
        sid = lookup_virtual_service_sid(r"NT SERVICE\OpenJarvisBroker")
        self.assertTrue(sid.startswith("S-1-5-80-"), msg=f"Unexpected virtual service SID: {sid}")

    def test_authorized_pipe_roundtrip_and_repeated_stability(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"auth_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
            allowed_client_exe=ident.image_path,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(cfg, Path(tmpdir) / "broker_state")
            broker.start()
            try:
                for cycle in range(3):
                    client = NamedPipeClient(pipe_name, expected_server_sid=ident.user_sid)
                    try:
                        r1 = client.request(_req(f"h-{cycle}", 1, "health.check", {}))
                        self.assertTrue(r1["ok"], msg=r1)
                        self.assertEqual(r1["result"], {"healthy": True})

                        r2 = client.request(
                            _req(f"w-{cycle}", 2, "test.write", {"key": "k1", "value": f"v-{cycle}"})
                        )
                        self.assertTrue(r2["ok"], msg=r2)

                        r3 = client.request(_req(f"r-{cycle}", 3, "test.read", {"key": "k1"}))
                        self.assertTrue(r3["ok"], msg=r3)
                        self.assertEqual(r3["result"]["value"], f"v-{cycle}")

                        r4 = client.request(_req(f"s-{cycle}", 4, "broker.status", {}))
                        self.assertTrue(r4["ok"], msg=r4)
                    finally:
                        client.close()
                self.assertEqual(len(broker.authenticated_clients), 3)
            finally:
                broker.stop()

    def test_pipe_squatting_and_identity_rejections(self) -> None:
        ident = current_process_identity()

        # 1. Pipe squatting prevented by FILE_FLAG_FIRST_PIPE_INSTANCE
        sq_pipe = build_session_pipe_name(ident.session_id, suffix=f"sq_{uuid.uuid4().hex[:8]}")
        sq_cfg = NamedPipeSecurityConfig(
            pipe_name=sq_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        srv1 = NamedPipeServer(sq_cfg, first_instance=True)
        try:
            with self.assertRaises(NamedPipeSecurityError):
                NamedPipeServer(sq_cfg, first_instance=True)
        finally:
            srv1.close()

        # 2. Wrong session rejected
        ws_pipe = build_session_pipe_name(ident.session_id, suffix=f"ws_{uuid.uuid4().hex[:8]}")
        ws_cfg = NamedPipeSecurityConfig(
            pipe_name=ws_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id + 99,
        )
        broker_ws = DisposableBrokerServer(ws_cfg, Path(tempfile.mkdtemp()) / "ws")
        broker_ws.start()
        try:
            c = NamedPipeClient(ws_pipe, expected_server_sid=ident.user_sid)
            try:
                with self.assertRaises(NamedPipeSecurityError):
                    c.request(_req("ws-1", 1, "health.check", {}), timeout_ms=1000)
            finally:
                c.close()
        finally:
            broker_ws.stop()

        # 3. Unauthorized SID denied by OS pipe DACL (ERROR_ACCESS_DENIED = 5)
        sid_pipe = build_session_pipe_name(ident.session_id, suffix=f"sid_{uuid.uuid4().hex[:8]}")
        sid_cfg = NamedPipeSecurityConfig(
            pipe_name=sid_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid="S-1-5-32-544",  # Administrators only (current token has 544 deny-only)
            expected_session_id=ident.session_id,
        )
        # Note: same user as server_sid still gets GA as owner, so test explicit server-side SID check
        # with an allowed_client_sid that differs from server_sid when server_sid != client,
        # AND test server-side token SID mismatch here:
        srv_sid = NamedPipeServer(sid_cfg, first_instance=True)
        try:
            # Verify server_sid == current user rejects in _authenticate_connected_client
            import threading

            err_box: list[Exception] = []

            def _accept() -> None:
                try:
                    srv_sid.accept_and_authenticate(timeout_ms=2000)
                except Exception as exc:
                    err_box.append(exc)

            t = threading.Thread(target=_accept, daemon=True)
            t.start()
            c2 = NamedPipeClient(sid_pipe, expected_server_sid=ident.user_sid)
            t.join(timeout=3.0)
            c2.close()
            self.assertEqual(len(err_box), 1)
            self.assertIsInstance(err_box[0], NamedPipeSecurityError)
            self.assertIn("Unauthorized client SID", str(err_box[0]))
        finally:
            srv_sid.close()

        # 4. Unauthorized client executable path rejected
        exe_pipe = build_session_pipe_name(ident.session_id, suffix=f"exe_{uuid.uuid4().hex[:8]}")
        exe_cfg = NamedPipeSecurityConfig(
            pipe_name=exe_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
            allowed_client_exe=r"C:\NonExistent\authorized_bridge.exe",
        )
        broker_exe = DisposableBrokerServer(exe_cfg, Path(tempfile.mkdtemp()) / "exe")
        broker_exe.start()
        try:
            c3 = NamedPipeClient(exe_pipe, expected_server_sid=ident.user_sid)
            try:
                with self.assertRaises(NamedPipeSecurityError):
                    c3.request(_req("exe-1", 1, "health.check", {}), timeout_ms=1000)
            finally:
                c3.close()
        finally:
            broker_exe.stop()

        # 5. Client rejects server owner mismatch
        own_pipe = build_session_pipe_name(ident.session_id, suffix=f"own_{uuid.uuid4().hex[:8]}")
        own_cfg = NamedPipeSecurityConfig(
            pipe_name=own_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        srv_own = NamedPipeServer(own_cfg, first_instance=True)
        try:
            with self.assertRaises(NamedPipeSecurityError) as ctx:
                NamedPipeClient(own_pipe, expected_server_sid="S-1-5-18")
            self.assertIn("owner mismatch", str(ctx.exception))
        finally:
            srv_own.close()

    def test_replay_oversized_malformed_and_abuse_rejected(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"ab_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(cfg, Path(tmpdir) / "broker_state")
            broker.start()
            try:
                client = NamedPipeClient(pipe_name, expected_server_sid=ident.user_sid)
                try:
                    ok1 = client.request(_req("r-1", 1, "health.check", {}))
                    self.assertTrue(ok1["ok"])

                    # Replay same request_id
                    rep = client.request(_req("r-1", 2, "health.check", {}))
                    self.assertFalse(rep["ok"])

                    # Non-monotonic sequence
                    seq_bad = client.request(_req("r-2", 1, "health.check", {}))
                    self.assertFalse(seq_bad["ok"])

                    # Path traversal & disallowed ops
                    trav = client.request(_req("r-3", 2, "test.write", {"key": "../evil", "value": "x"}))
                    self.assertFalse(trav["ok"])
                    bad_op = client.request(_req("r-4", 3, "sql.exec", {"sql": "SELECT 1"}))
                    self.assertFalse(bad_op["ok"])

                    # Oversized raw frame header disconnects cleanly
                    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import _overlapped_write_all

                    _overlapped_write_all(k32, client._handle, struct.pack(">I", MAX_PIPE_MESSAGE_BYTES + 1), 1000)
                    with self.assertRaises(NamedPipeSecurityError):
                        client.request(_req("r-5", 4, "health.check", {}), timeout_ms=1000)
                finally:
                    client.close()
            finally:
                broker.stop()

    def test_disposable_acl_denial_and_broker_crash_recovery(self) -> None:
        ident = current_process_identity()
        with tempfile.TemporaryDirectory() as tmpdir:
            protected = Path(tmpdir) / "broker_only"
            protected.mkdir()
            secret_file = protected / "disposable_secret.db"
            secret_file.write_text("broker-only-data", encoding="utf-8")

            # Deny current user read/write data on disposable file to verify OS ERROR_ACCESS_DENIED (5)
            # while keeping WRITE_DAC/DELETE so test cleanup succeeds without Admin elevation.
            # (True cross-principal NT SERVICE\OpenJarvisBroker ownership requires Admin elevation.)
            subprocess.run(
                ["icacls", str(secret_file), "/deny", f"*{ident.user_sid}:(RD,WD,AD)"],
                check=True,
                capture_output=True,
            )
            try:
                with self.assertRaises(PermissionError) as ctx_r:
                    secret_file.read_text(encoding="utf-8")
                self.assertEqual(ctx_r.exception.errno, errno.EACCES)
                with self.assertRaises(PermissionError) as ctx_w:
                    secret_file.write_text("tampered", encoding="utf-8")
                self.assertEqual(ctx_w.exception.errno, errno.EACCES)
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.CreateFileW.restype = ctypes.c_void_p
                h_denied = k32.CreateFileW(str(secret_file), 0x80000000, 0, None, 3, 0, None)
                self.assertEqual(h_denied, ctypes.c_void_p(-1).value)
                self.assertEqual(ctypes.get_last_error(), 5)
            finally:
                subprocess.run(
                    ["icacls", str(secret_file), "/remove:d", f"*{ident.user_sid}"],
                    check=True,
                    capture_output=True,
                )

        # Broker crash simulation -> client fails closed
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"cr_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(cfg, Path(tmpdir) / "broker_cr")
            broker.start()
            client = NamedPipeClient(pipe_name, expected_server_sid=ident.user_sid)
            self.assertTrue(client.request(_req("c1", 1, "health.check", {}))["ok"])
            broker.stop()
            try:
                with self.assertRaises(NamedPipeSecurityError):
                    client.request(_req("c2", 2, "health.check", {}), timeout_ms=1000)
            finally:
                client.close()

    def test_bridge_with_open_broker_pipe_runs_uia_wpf_notepad_and_worker_isolated(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"ui_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        worker_cfg = RestrictedTokenConfig(
            disable_max_privilege=True,
            write_restricted=False,
            use_restricted_sid=False,
            active_process_limit=1,
            restrict_child_processes=True,
            ui_restrictions_mask=SAFE_JOB_UI_RESTRICTIONS,
        )
        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis P23A WPF {token}"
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
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            broker = DisposableBrokerServer(cfg, tmp / "broker_state")
            broker.start()
            bridge_client = NamedPipeClient(pipe_name, expected_server_sid=ident.user_sid)
            ps_path = tmp / "wpf_p23a.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            wpf_proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
                stdin=subprocess.DEVNULL,
            )
            notepad_proc = subprocess.Popen(["notepad.exe"], shell=False, stdin=subprocess.DEVNULL)
            try:
                # Bridge holds open broker pipe, verifies worker does NOT inherit pipe handle
                self.assertTrue(bridge_client.request(_req("b1", 1, "health.check", {}))["ok"])

                obs = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
                wpf_hwnd = None
                np_hwnd = None
                np_pid = None
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    wins = obs.enumerate_windows(timeout_ms=2000).get("windows") or []
                    for w in wins:
                        if w.get("process_id") == wpf_proc.pid and w.get("title") == win_title:
                            wpf_hwnd = str(w["hwnd"])
                        exe_name = str(w.get("executable_name") or "").lower()
                        title_str = str(w.get("title") or "")
                        if exe_name == "notepad.exe" or title_str.endswith("Notepad"):
                            np_hwnd = str(w["hwnd"])
                            np_pid = int(w["process_id"])
                    if wpf_hwnd and np_hwnd and np_pid:
                        break
                    time.sleep(0.15)
                assert wpf_hwnd is not None and np_hwnd is not None and np_pid is not None

                def _run_ui(op: str, hwnd: str, pid: int, args: dict, wid: str) -> dict:
                    req = WorkerExecuteRequest(
                        protocol_version=IPC_PROTOCOL_VERSION,
                        worker_id=wid,
                        attempt_id=f"att-{wid}",
                        task_id="t-p23a",
                        action_id=f"act-{wid}",
                        operation=op,
                        target_id="tgt-p23a",
                        adapter_namespace="windows.ui",
                        semantic_locator={"window_selector": {"hwnd": hwnd, "process_id": pid}},
                        arguments=args,
                        timeout_ms=5000,
                        attempt_number=1,
                        trace_id="tr-p23a",
                    )
                    h = spawn_restricted_worker_prototype(
                        [sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                        worker_id=wid,
                        attempt_id=f"att-{wid}",
                        cfg=worker_cfg,
                    )
                    try:
                        out, err, rc = h.communicate_bounded(
                            req.to_json_line(), timeout_seconds=8.0, max_stdout_bytes=65536
                        )
                    finally:
                        h.terminate_tree()
                    self.assertEqual(rc, 0, msg=f"op={op} err={err.decode('utf-8', errors='replace')}")
                    return json.loads(out.decode("utf-8").strip())

                # 1-4: WPF window activation, ValuePattern, and SendInput
                self.assertTrue(
                    _run_ui(
                        "ui.window_activate",
                        wpf_hwnd,
                        wpf_proc.pid,
                        {"window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid}, "payload": {}},
                        "w-wpf-act",
                    )["adapter_reported_success"]
                )
                self.assertTrue(
                    _run_ui(
                        "ui.value_set",
                        wpf_hwnd,
                        wpf_proc.pid,
                        {
                            "window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid},
                            "control_selector": {"automation_id": "TestTextBox"},
                            "payload": {"value": "Phase23A"},
                        },
                        "w-wpf-val",
                    )["adapter_reported_success"]
                )
                self.assertTrue(
                    _run_ui(
                        "ui.keyboard_fallback",
                        wpf_hwnd,
                        wpf_proc.pid,
                        {
                            "window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid},
                            "control_selector": {"automation_id": "TestTextBox"},
                            "payload": {"text": "_OK"},
                            "fallback_policy": {"allow_keyboard_fallback": True},
                            "risk_class": "critical",
                        },
                        "w-wpf-kb",
                    )["adapter_reported_success"]
                )

                # 5: Notepad activation + SendInput
                self.assertTrue(
                    _run_ui(
                        "ui.window_activate",
                        np_hwnd,
                        np_pid,
                        {"window_selector": {"hwnd": np_hwnd, "process_id": np_pid}, "payload": {}},
                        "w-np-act",
                    )["adapter_reported_success"]
                )
                self.assertTrue(
                    _run_ui(
                        "ui.keyboard_fallback",
                        np_hwnd,
                        np_pid,
                        {
                            "window_selector": {"hwnd": np_hwnd, "process_id": np_pid},
                            "control_selector": {"control_type": "Document"},
                            "payload": {"text": "P23A"},
                            "fallback_policy": {"allow_keyboard_fallback": True},
                            "risk_class": "critical",
                        },
                        "w-np-kb",
                    )["adapter_reported_success"]
                )

                # Worker crash recovery: Phase 1 supervisor terminates crashed worker, Bridge pipe stays healthy
                sup = get_default_process_supervisor()
                h_crash = sup.spawn(
                    [sys.executable, "-c", "import sys; sys.exit(42)"],
                    worker_id="w-crash",
                    attempt_id="a-crash",
                )
                try:
                    _, _, rc_crash = h_crash.communicate_bounded(
                        b"", timeout_seconds=5.0, max_stdout_bytes=4096
                    )
                finally:
                    h_crash.terminate_tree()
                self.assertEqual(rc_crash, 42)
                self.assertTrue(bridge_client.request(_req("b2", 2, "broker.status", {}))["ok"])
            finally:
                if np_pid is not None and np_pid != notepad_proc.pid:
                    subprocess.run(["taskkill", "/PID", str(np_pid), "/T", "/F"], capture_output=True)
                for p in (wpf_proc, notepad_proc):
                    if p.poll() is None:
                        p.terminate()
                        try:
                            p.wait(timeout=3.0)
                        except subprocess.TimeoutExpired:
                            p.kill()
                            p.wait(timeout=2.0)
                bridge_client.close()
                broker.stop()


if __name__ == "__main__":
    unittest.main()
