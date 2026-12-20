"""Tests for Jarvis M8.1 — V2 Worker IPC Integration."""

from __future__ import annotations

import json
import os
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
from jarvis_core.adapters.windows_uia_interactor import ResolvedWindowIdentity
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import FailureCategory, RiskClass, utc_now_iso
from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.ui_interaction import UIInteractionOp, UIInteractionResult
from jarvis_core.workers.protocol import (
    IPC_PROTOCOL_VERSION,
    WorkerExecuteRequest,
    WorkerProtocolError,
)
from jarvis_core.workers.supervisor import (
    AdapterCrashOrTimeoutError,
    SupervisedWorkerExecutor,
    resolve_windows_ui_target,
)
from jarvis_core.workers.windows_ui_worker import (
    dispatch_worker_request,
    execute_worker_request,
)


def _valid_token_json(
    *,
    hwnd: str = "0x1234",
    pid: int = 4242,
    created: str = "2026-12-15T10:00:00Z",
    exe: str = "notepad.exe",
    cls: str = "Notepad",
    title: str = "Untitled - Notepad",
) -> str:
    return json.dumps(
        {
            "version": "1.0",
            "window": {
                "hwnd": hwnd,
                "process_id": pid,
                "process_created_at_utc": created,
                "executable_name": exe,
                "executable_path": f"C:\\Windows\\{exe}",
                "class_name": cls,
                "title": title,
                "resolved_at_utc": "2026-12-15T10:00:01Z",
            },
            "control": None,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _v2_ipc_req(**overrides) -> WorkerExecuteRequest:
    base = dict(
        protocol_version=IPC_PROTOCOL_VERSION,
        worker_id="wrk-m81",
        attempt_id="att-m81",
        task_id="task-m81",
        action_id="act-m81",
        operation="ui.window_activate",
        target_id="tgt-m81",
        adapter_namespace="windows.ui",
        semantic_locator={
            "window_selector": {
                "title_exact": "Untitled - Notepad",
                "require_visible": True,
                "require_enabled": True,
            }
        },
        arguments={"payload": {"require_visible": True}},
        timeout_ms=5000,
        attempt_number=1,
        trace_id="tr-m81",
        native_handle_token=_valid_token_json(),
        digest_scheme=JCS_V2_SCHEME,
        target_freshness_ttl_ms=5000,
    )
    base.update(overrides)
    return WorkerExecuteRequest(**base)


class _FakeV2Interactor:
    def __init__(self, live: ResolvedWindowIdentity | None = None) -> None:
        self.live = live or ResolvedWindowIdentity(
            hwnd="0x1234",
            process_id=4242,
            process_created_at_utc="2026-12-15T10:00:00Z",
            executable_name="notepad.exe",
            executable_path="C:\\Windows\\notepad.exe",
            title="Untitled - Notepad",
            class_name="Notepad",
            is_visible=True,
            is_enabled=True,
            resolved_at_utc="2026-12-15T10:00:02Z",
        )
        self.executed_requests = []

    def resolve_window(self, selector, *, timeout_ms: int = 4000) -> ResolvedWindowIdentity:
        return self.live

    def execute_interaction(self, ui_req):
        self.executed_requests.append(ui_req)
        return UIInteractionResult(
            op=UIInteractionOp.WINDOW_ACTIVATE,
            worker_reported_success=True,
            stage="complete",
            method_used="uia_set_foreground",
            bound_window=self.live,
            bound_control=None,
            pre_state={"is_foreground": False},
            post_state={"is_foreground": True},
            elapsed_ms=3,
        )


class TestM81WorkerProtocolAndSecurity(unittest.TestCase):
    def test_v1_request_remains_functional_and_cannot_invoke_v2_only(self) -> None:
        v1_req = WorkerExecuteRequest(
            protocol_version=IPC_PROTOCOL_VERSION,
            worker_id="wrk-v1",
            attempt_id="att-v1",
            task_id="t-v1",
            action_id="a-v1",
            operation="ui.window_activate",
            target_id="tgt-v1",
            adapter_namespace="windows.ui",
            semantic_locator={"window_selector": {"hwnd": "0x100"}},
            arguments={"window_selector": {"hwnd": "0x100"}, "payload": {}},
            timeout_ms=3000,
            attempt_number=1,
            trace_id="tr-v1",
        )
        parsed = WorkerExecuteRequest.from_json_bytes(v1_req.to_json_line())
        self.assertIsNone(parsed.digest_scheme)
        with patch(
            "jarvis_core.workers.windows_ui_worker.execute_v2_window_activate"
        ) as v2_mock, patch(
            "jarvis_core.workers.windows_ui_worker.execute_worker_request",
            return_value={"adapter_reported_success": True, "path": "v1"},
        ) as v1_mock:
            res = dispatch_worker_request(parsed)
        v1_mock.assert_called_once()
        v2_mock.assert_not_called()
        self.assertEqual(res["path"], "v1")

    def test_v2_request_roundtrips_and_reaches_v2_dispatch(self) -> None:
        req = _v2_ipc_req()
        parsed = WorkerExecuteRequest.from_json_bytes(req.to_json_line())
        self.assertEqual(parsed.digest_scheme, JCS_V2_SCHEME)
        self.assertEqual(parsed.target_freshness_ttl_ms, 5000)
        fake = _FakeV2Interactor()
        res = dispatch_worker_request(parsed, interactor=fake)
        self.assertTrue(res["adapter_reported_success"])
        self.assertEqual(len(fake.executed_requests), 1)

    def test_protocol_rejects_missing_unknown_conflicting_scheme_invalid_op_and_extra_fields(
        self,
    ) -> None:
        base_payload = json.loads(_v2_ipc_req().to_json_line().decode("utf-8"))

        # Missing scheme when V2 freshness TTL is supplied
        no_scheme = dict(base_payload)
        no_scheme.pop("digest_scheme")
        with self.assertRaises(WorkerProtocolError):
            WorkerExecuteRequest.from_json_bytes(json.dumps(no_scheme).encode("utf-8"))

        # Unknown scheme
        bad_scheme = dict(base_payload, digest_scheme="jcs_v3")
        with self.assertRaises(WorkerProtocolError):
            WorkerExecuteRequest.from_json_bytes(json.dumps(bad_scheme).encode("utf-8"))

        # Invalid V2 operation
        bad_op = dict(base_payload, operation="ui.value_set")
        with self.assertRaises(WorkerProtocolError):
            WorkerExecuteRequest.from_json_bytes(json.dumps(bad_op).encode("utf-8"))

        # Extra unsupported field
        extra = dict(base_payload, unexpected_field="evil")
        with self.assertRaises(WorkerProtocolError):
            WorkerExecuteRequest.from_json_bytes(json.dumps(extra).encode("utf-8"))

        # Conflicting/missing native_handle_token
        no_tok = dict(base_payload, native_handle_token=None)
        with self.assertRaises(WorkerProtocolError):
            WorkerExecuteRequest.from_json_bytes(json.dumps(no_tok).encode("utf-8"))

    def test_v2_cannot_downgrade_to_v1_and_identity_mismatches_fail_closed(self) -> None:
        v2_req = _v2_ipc_req()
        # Direct V1 entry point rejects V2 requests
        downgrade_res = execute_worker_request(v2_req, interactor=_FakeV2Interactor())
        self.assertFalse(downgrade_res["adapter_reported_success"])
        self.assertEqual(downgrade_res["failure"]["code"], "v2_downgrade_rejected")

        # Missing scheme in dispatch_worker_request with V2 TTL fails closed
        missing_scheme_req = _v2_ipc_req(digest_scheme=None)
        res_ms = dispatch_worker_request(missing_scheme_req, interactor=_FakeV2Interactor())
        self.assertFalse(res_ms["adapter_reported_success"])
        self.assertEqual(res_ms["failure"]["code"], "missing_digest_scheme")

        # Malformed target identity token
        bad_tok_req = _v2_ipc_req(native_handle_token="{not-json")
        res_bt = dispatch_worker_request(bad_tok_req, interactor=_FakeV2Interactor())
        self.assertFalse(res_bt["adapter_reported_success"])
        self.assertEqual(res_bt["failure"]["code"], "invalid_preflight_token")

        # Target replacement (HWND), wrong created_at, wrong executable, wrong class
        for field_name, bad_val in (
            ("hwnd", "0x9999"),
            ("process_created_at_utc", "2025-01-01T00:00:00Z"),
            ("executable_name", "evil.exe"),
            ("class_name", "FakeClass"),
        ):
            live_bad = ResolvedWindowIdentity(
                hwnd=bad_val if field_name == "hwnd" else "0x1234",
                process_id=4242,
                process_created_at_utc=(
                    bad_val if field_name == "process_created_at_utc" else "2026-12-15T10:00:00Z"
                ),
                executable_name=bad_val if field_name == "executable_name" else "notepad.exe",
                executable_path="C:\\Windows\\notepad.exe",
                title="Untitled - Notepad",
                class_name=bad_val if field_name == "class_name" else "Notepad",
                is_visible=True,
                is_enabled=True,
                resolved_at_utc="2026-12-15T10:00:02Z",
            )
            res = dispatch_worker_request(v2_req, interactor=_FakeV2Interactor(live_bad))
            self.assertFalse(res["adapter_reported_success"], msg=f"field={field_name}")
            self.assertEqual(res["failure"]["code"], "bound_identity_mismatch")

        # Expired freshness TTL
        ticks = iter([10.0, 10.0, 16.0, 16.1])
        res_ttl = dispatch_worker_request(
            v2_req, interactor=_FakeV2Interactor(), clock=lambda: next(ticks)
        )
        self.assertFalse(res_ttl["adapter_reported_success"])
        self.assertEqual(res_ttl["failure"]["code"], "target_freshness_expired")

    def test_from_action_and_attempt_builds_v2_ipc_request(self) -> None:
        from dataclasses import replace

        target = TargetIdentity(
            target_id="tgt-1",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={
                "window_selector": {
                    "title_exact": "Untitled - Notepad",
                    "require_visible": True,
                    "require_enabled": True,
                }
            },
            freshness_ttl_ms=4000,
        )
        act = ActionRecord(
            action_id="a-1",
            task_id="t-m81-act",
            sequence_index=0,
            operation="ui.window_activate",
            operation_version="1.0",
            target=target,
            arguments={"payload": {"require_visible": True}},
            risk_class=RiskClass.MEDIUM,
            idempotency=IdempotencyClass.NON_IDEMPOTENT,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="ui.window_foreground",
                    predicate_version="1.0",
                    target_id="tgt-1",
                    parameters={"expected": True},
                    version="1.0",
                ),
            ),
            timeout_ms=5000,
            max_attempts=1,
            digest_scheme=JCS_V2_SCHEME,
            target_freshness_ttl_ms=4000,
            trace_id="tr-1",
        )
        # Without native_handle_token, building V2 IPC fails closed
        att = AttemptRecord(
            attempt_id="att-1",
            action_id=act.action_id,
            task_id=act.task_id,
            attempt_number=1,
            state=AttemptState.RUNNING,
            permission_decision_id="dec-1",
            started_at_utc=utc_now_iso(),
        )
        with self.assertRaises(WorkerProtocolError):
            WorkerExecuteRequest.from_action_and_attempt(
                worker_id="wrk-1", action=act, attempt=att
            )
        # With native_handle_token, V2 IPC fields populate
        act_bound = replace(
            act,
            target=replace(act.target, native_handle_token=_valid_token_json()),
        )
        req = WorkerExecuteRequest.from_action_and_attempt(
            worker_id="wrk-1", action=act_bound, attempt=att
        )
        self.assertEqual(req.digest_scheme, JCS_V2_SCHEME)
        self.assertEqual(req.target_freshness_ttl_ms, 4000)

        # Modifying a digest-bound field while retaining the original digest fails closed
        with self.assertRaisesRegex(ValueError, "v2_action_digest mismatch"):
            replace(act, timeout_ms=10)

        # Constructing a fresh ActionRecord with a shorter timeout succeeds with a new digest
        fresh_short_act = ActionRecord(
            action_id="a-1-short",
            task_id=act.task_id,
            sequence_index=0,
            operation="ui.window_activate",
            operation_version="1.0",
            target=act_bound.target,
            arguments={"payload": {"require_visible": True}},
            risk_class=RiskClass.MEDIUM,
            idempotency=IdempotencyClass.NON_IDEMPOTENT,
            expected_effects=act.expected_effects,
            timeout_ms=10,
            max_attempts=1,
            digest_scheme=JCS_V2_SCHEME,
            target_freshness_ttl_ms=4000,
            trace_id="tr-1",
        )
        self.assertNotEqual(fresh_short_act.v2_action_digest, act.v2_action_digest)


class TestM81SupervisedWorkerSubprocess(unittest.TestCase):
    def test_supervised_worker_rejects_v2_malformed_ipc_with_nonzero_exit(self) -> None:
        exe = SupervisedWorkerExecutor(
            worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
            require_tree_containment=False,
        )
        env_patch = {"PYTHONPATH": str(SRC_ROOT)}
        bad_act = ActionRecord(
            action_id="a-bad",
            task_id="t-bad",
            sequence_index=0,
            operation="ui.window_activate",
            operation_version="1.0",
            target=TargetIdentity(
                target_id="tgt-bad",
                adapter_namespace="windows.ui",
                strategy=LocatorStrategy.WINDOW_IDENTITY,
                semantic_locator={
                    "window_selector": {
                        "title_exact": "Missing",
                        "require_visible": True,
                        "require_enabled": True,
                    }
                },
                native_handle_token=_valid_token_json(),
                freshness_ttl_ms=3000,
            ),
            arguments={"payload": {"require_visible": True}},
            risk_class=RiskClass.MEDIUM,
            idempotency=IdempotencyClass.NON_IDEMPOTENT,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-bad",
                    predicate_id="ui.window_foreground",
                    predicate_version="1.0",
                    target_id="tgt-bad",
                    parameters={"expected": True},
                    version="1.0",
                ),
            ),
            timeout_ms=4000,
            max_attempts=1,
            digest_scheme=JCS_V2_SCHEME,
            target_freshness_ttl_ms=3000,
            trace_id="tr-bad",
        )
        att = AttemptRecord(
            attempt_id="att-bad",
            action_id="a-bad",
            task_id="t-bad",
            attempt_number=1,
            state=AttemptState.RUNNING,
            permission_decision_id="dec-bad",
            started_at_utc=utc_now_iso(),
        )
        with patch.dict(os.environ, env_patch):
            proc = subprocess.run(
                [sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                input=b'{"protocol_version":"1.0","worker_id":"w","attempt_id":"a","task_id":"t","action_id":"act","operation":"ui.window_activate","target_freshness_ttl_ms":1000}\n',
                capture_output=True,
                timeout=5.0,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn(b"Invalid worker IPC request", proc.stderr)
            try:
                if sys.platform == "win32":
                    res = exe.execute(bad_act, att)
                    self.assertFalse(res.adapter_reported_success)
                else:
                    with self.assertRaises(AdapterCrashOrTimeoutError):
                        exe.execute(bad_act, att)
            finally:
                exe.shutdown_all()


class TestWindowMetaV2Serialization(unittest.TestCase):
    def _v2_action(self) -> ActionRecord:
        return ActionRecord(
            action_id="a-wm",
            task_id="t-wm",
            sequence_index=0,
            operation="ui.window_activate",
            operation_version="1.0",
            target=TargetIdentity(
                target_id="tgt-wm",
                adapter_namespace="windows.ui",
                strategy=LocatorStrategy.WINDOW_IDENTITY,
                semantic_locator={
                    "window_selector": {
                        "title_exact": "Untitled - Notepad",
                        "require_visible": True,
                        "require_enabled": True,
                    }
                },
                native_handle_token=_valid_token_json(),
            ),
            arguments={"payload": {"require_visible": True}},
            risk_class=RiskClass.MEDIUM,
            idempotency=IdempotencyClass.NON_IDEMPOTENT,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-wm",
                    predicate_id="ui.window_foreground",
                    predicate_version="1.0",
                    target_id="tgt-wm",
                    parameters={"expected": True},
                    version="1.0",
                ),
            ),
            timeout_ms=5000,
            max_attempts=1,
            digest_scheme=JCS_V2_SCHEME,
            target_freshness_ttl_ms=5000,
            trace_id="tr-wm",
        )

    def test_window_meta_to_dict_preserves_v1_and_v2_fields_and_passes_observer(self) -> None:
        from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
        from jarvis_core.adapters.windows_uia_core import WindowMeta

        meta = WindowMeta(
            hwnd=0x1234,
            process_id=4242,
            process_name="notepad.exe",
            title="Untitled - Notepad",
            class_name="Notepad",
            is_visible=True,
            is_enabled=True,
            process_created_at_utc="2026-12-15T10:00:00Z",
            executable_path="C:\\Windows\\notepad.exe",
        )
        d = meta.to_dict()
        # Existing V1 fields preserved
        self.assertEqual(d["hwnd"], "0x1234")
        self.assertEqual(d["process_id"], 4242)
        self.assertEqual(d["process_name"], "notepad.exe")
        self.assertEqual(d["title"], "Untitled - Notepad")
        self.assertEqual(d["class_name"], "Notepad")
        self.assertTrue(d["is_visible"])
        self.assertTrue(d["is_enabled"])
        # V2 identity fields present
        self.assertEqual(d["executable_name"], "notepad.exe")
        self.assertEqual(d["executable_path"], "C:\\Windows\\notepad.exe")
        self.assertEqual(d["process_created_at_utc"], "2026-12-15T10:00:00Z")

        obs = WindowsObserverAdapter(
            evidence_store=InMemoryEvidenceStore(),
        )
        selected = dict(d, is_foreground=True)
        raw: dict = {"status": "ok", "selected_window": selected}
        obs._verify_v2_observed_identity(
            action=self._v2_action(),
            raw=raw,
            selected=selected,
            foreground_hwnd=0x1234,
        )
        self.assertNotIn("error_code", raw)
        self.assertTrue(selected["is_foreground"])

    def test_window_meta_missing_or_mismatched_identity_fails_closed(self) -> None:
        from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
        from jarvis_core.adapters.windows_uia_core import WindowMeta

        obs = WindowsObserverAdapter(
            evidence_store=InMemoryEvidenceStore(),
        )
        act = self._v2_action()

        # Missing creation timestamp & executable_name are never fabricated
        missing_meta = WindowMeta(
            hwnd=0x1234,
            process_id=4242,
            process_name="",
            title="Untitled - Notepad",
            class_name="Notepad",
            is_visible=True,
            is_enabled=True,
            process_created_at_utc=None,
            executable_path=None,
        )
        missing_d = missing_meta.to_dict()
        self.assertIsNone(missing_d["process_created_at_utc"])
        self.assertEqual(missing_d["executable_name"], "")
        selected_missing = dict(missing_d, is_foreground=True)
        raw_missing: dict = {"status": "ok", "selected_window": selected_missing}
        obs._verify_v2_observed_identity(
            action=act, raw=raw_missing, selected=selected_missing, foreground_hwnd=0x1234
        )
        self.assertEqual(raw_missing.get("error_code"), "observer_identity_mismatch")
        self.assertFalse(selected_missing["is_foreground"])

        # Mismatched creation timestamp rejected
        bad_ts = WindowMeta(
            hwnd=0x1234,
            process_id=4242,
            process_name="notepad.exe",
            title="Untitled - Notepad",
            class_name="Notepad",
            is_visible=True,
            is_enabled=True,
            process_created_at_utc="2025-01-01T00:00:00Z",
            executable_path="C:\\Windows\\notepad.exe",
        ).to_dict()
        selected_ts = dict(bad_ts, is_foreground=True)
        raw_ts: dict = {"status": "ok", "selected_window": selected_ts}
        obs._verify_v2_observed_identity(
            action=act, raw=raw_ts, selected=selected_ts, foreground_hwnd=0x1234
        )
        self.assertEqual(raw_ts.get("error_code"), "observer_identity_mismatch")
        self.assertFalse(selected_ts["is_foreground"])

        # Mismatched executable_name rejected
        bad_exe = WindowMeta(
            hwnd=0x1234,
            process_id=4242,
            process_name="evil.exe",
            title="Untitled - Notepad",
            class_name="Notepad",
            is_visible=True,
            is_enabled=True,
            process_created_at_utc="2026-12-15T10:00:00Z",
            executable_path="C:\\Windows\\evil.exe",
        ).to_dict()
        selected_exe = dict(bad_exe, is_foreground=True)
        raw_exe: dict = {"status": "ok", "selected_window": selected_exe}
        obs._verify_v2_observed_identity(
            action=act, raw=raw_exe, selected=selected_exe, foreground_hwnd=0x1234
        )
        self.assertEqual(raw_exe.get("error_code"), "observer_identity_mismatch")
        self.assertFalse(selected_exe["is_foreground"])


@unittest.skipUnless(sys.platform == "win32", "Native Windows V2 worker IPC integration")
class TestM81NativeWindowsV2WorkerIntegration(unittest.TestCase):
    def test_real_supervised_worker_executes_v2_against_wpf_and_observer_verifies(self) -> None:
        from jarvis_core.adapters.windows_observer import WindowsObserverAdapter

        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis M81 V2 WPF {token}"
        ps_script = f"""
Add-Type -AssemblyName PresentationFramework
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Title="{win_title}" Width="360" Height="140" WindowStartupLocation="CenterScreen">
  <Grid/>
</Window>
"@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$null = $win.ShowDialog()
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            ps_path = Path(tmpdir) / "m81_wpf.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            wpf_proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
                stdin=subprocess.DEVNULL,
            )
            obs = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
            old_pp = os.environ.get("PYTHONPATH")
            os.environ["PYTHONPATH"] = str(SRC_ROOT)
            exe = SupervisedWorkerExecutor(
                worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                require_tree_containment=True,
            )
            try:
                deadline = time.monotonic() + 12.0
                wpf_hwnd = None
                while time.monotonic() < deadline:
                    for w in obs.enumerate_windows(timeout_ms=2000).get("windows") or []:
                        if w.get("process_id") == wpf_proc.pid and w.get("title") == win_title:
                            wpf_hwnd = str(w["hwnd"])
                            break
                    if wpf_hwnd:
                        break
                    time.sleep(0.15)
                self.assertIsNotNone(wpf_hwnd, "Timed out waiting for M81 WPF window")

                from dataclasses import replace

                raw_target = TargetIdentity(
                    target_id="tgt-m81-wpf",
                    adapter_namespace="windows.ui",
                    strategy=LocatorStrategy.WINDOW_IDENTITY,
                    semantic_locator={
                        "window_selector": {
                            "title_exact": win_title,
                            "require_visible": True,
                            "require_enabled": True,
                        }
                    },
                    freshness_ttl_ms=5000,
                )
                resolved_target = resolve_windows_ui_target(raw_target)
                act = ActionRecord(
                    action_id="a-m81",
                    task_id="t-m81-native",
                    sequence_index=0,
                    operation="ui.window_activate",
                    operation_version="1.0",
                    target=resolved_target,
                    arguments={"payload": {"require_visible": True}},
                    risk_class=RiskClass.MEDIUM,
                    idempotency=IdempotencyClass.NON_IDEMPOTENT,
                    expected_effects=(
                        ExpectedEffect(
                            effect_id="eff-m81",
                            predicate_id="ui.window_foreground",
                            predicate_version="1.0",
                            target_id="tgt-m81-wpf",
                            parameters={"expected": True},
                            version="1.0",
                        ),
                    ),
                    timeout_ms=8000,
                    max_attempts=1,
                    digest_scheme=JCS_V2_SCHEME,
                    target_freshness_ttl_ms=5000,
                    trace_id="tr-m81",
                )
                att = AttemptRecord(
                    attempt_id="att-m81-native",
                    action_id=act.action_id,
                    task_id=act.task_id,
                    attempt_number=1,
                    state=AttemptState.RUNNING,
                    permission_decision_id="dec-m81-native",
                    started_at_utc=utc_now_iso(),
                )
                res = exe.execute(act, att)
                if not res.adapter_reported_success:
                    self.assertIsNotNone(res.failure)
                    self.assertEqual(res.failure.code, "window_activate:foreground_activation_denied")
                    observed = obs.observe(
                        task_id=act.task_id,
                        action=act,
                        attempt_id=att.attempt_id,
                        trace_id=act.trace_id,
                    )
                    self.assertFalse(observed.structured_state["is_foreground"])
                else:
                    observed = obs.observe(
                        task_id=act.task_id,
                        action=act,
                        attempt_id=att.attempt_id,
                        trace_id=act.trace_id,
                    )
                    diag_msg = (
                        f"failure={observed.failure} "
                        f"state={observed.structured_state} "
                        f"selected={observed.structured_state.get('selected_window')} "
                        f"expected_token={act.target.native_handle_token} "
                        f"worker_result={res}"
                    )
                    self.assertIsNone(observed.failure, msg=diag_msg)
                    self.assertTrue(observed.structured_state["is_foreground"], msg=diag_msg)

                # Timeout must never produce false success (fresh valid ActionRecord with shorter timeout)
                timed_out_act = ActionRecord(
                    action_id="a-m81-timeout",
                    task_id="t-m81-native",
                    sequence_index=0,
                    operation="ui.window_activate",
                    operation_version="1.0",
                    target=resolved_target,
                    arguments={"payload": {"require_visible": True}},
                    risk_class=RiskClass.MEDIUM,
                    idempotency=IdempotencyClass.NON_IDEMPOTENT,
                    expected_effects=(
                        ExpectedEffect(
                            effect_id="eff-m81-timeout",
                            predicate_id="ui.window_foreground",
                            predicate_version="1.0",
                            target_id="tgt-m81-wpf",
                            parameters={"expected": True},
                            version="1.0",
                        ),
                    ),
                    timeout_ms=10,
                    max_attempts=1,
                    digest_scheme=JCS_V2_SCHEME,
                    target_freshness_ttl_ms=5000,
                    trace_id="tr-m81-timeout",
                )
                timed_out_att = AttemptRecord(
                    attempt_id="att-m81-timeout",
                    action_id=timed_out_act.action_id,
                    task_id=timed_out_act.task_id,
                    attempt_number=1,
                    state=AttemptState.RUNNING,
                    permission_decision_id="dec-m81-timeout",
                    started_at_utc=utc_now_iso(),
                )
                with self.assertRaises(AdapterCrashOrTimeoutError):
                    exe.execute(timed_out_act, timed_out_att)
            finally:
                exe.shutdown_all()
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp
                if wpf_proc.poll() is None:
                    wpf_proc.terminate()
                    try:
                        wpf_proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        wpf_proc.kill()
                        wpf_proc.wait(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
