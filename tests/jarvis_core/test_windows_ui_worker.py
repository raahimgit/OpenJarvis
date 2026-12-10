"""Tests for P4 Step 4: Isolated Windows UI Worker & Coordinator Integration."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import (
    InMemoryApprovalProvider,
    InMemoryEvidenceStore,
    InMemorySigningKeyProvider,
    InMemoryTaskStateStore,
)
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.audit.outbox import InMemoryAuditOutbox
from jarvis_core.contracts.action import (
    ActionRecord,
    ActionState,
    ExpectedEffect,
    IdempotencyClass,
)
from jarvis_core.contracts.common import (
    EvidenceSourceTrust,
    FailureCategory,
    RiskClass,
    utc_now_iso,
)
from jarvis_core.contracts.permission import ApprovalOutcome
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.contracts.ui_interaction import (
    ControlSelector,
    ResolvedControlIdentity,
    ResolvedWindowIdentity,
    UIInteractionOp,
    UIInteractionRequest,
    UIInteractionResult,
    WindowSelector,
)
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine, sign_decision
from jarvis_core.persistence.sqlite_store import SqliteApprovalProvider, SqliteJarvisStore
from jarvis_core.security.dpapi_keys import WindowsDpapiSigningKeyProvider
from jarvis_core.workers.protocol import (
    IPC_PROTOCOL_VERSION,
    MAX_IPC_MESSAGE_BYTES,
    WorkerExecuteRequest,
    parse_worker_response,
)
from jarvis_core.workers.supervisor import (
    SupervisedWorkerExecutor,
    resolve_windows_ui_target,
)
from jarvis_core.workers.windows_ui_worker import (
    WORKER_ADAPTER_ID,
    build_ui_interaction_request,
    execute_worker_request,
)

KEY_1 = b"windows-ui-worker-test-key-32byt"


def _future_iso(seconds: int = 90) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _past_iso(seconds: int = 30) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


class _RecordingInteractor:
    def __init__(self, *, succeed: bool = True) -> None:
        self.requests: List[UIInteractionRequest] = []
        self.succeed = succeed

    def execute_interaction(self, req: UIInteractionRequest) -> UIInteractionResult:
        self.requests.append(req)
        win = ResolvedWindowIdentity(
            hwnd="0x1234",
            process_id=100,
            process_created_at_utc=None,
            executable_name="app.exe",
            executable_path=None,
            title="App",
            class_name="Window",
            is_visible=True,
            is_enabled=True,
            resolved_at_utc=utc_now_iso(),
        )
        ctrl = (
            ResolvedControlIdentity(
                window=win,
                control_type="Button",
                automation_id="ctrl-1",
                name="Ctrl",
                class_name="Button",
                tree_path=(0,),
                ancestors=(),
                supported_patterns=(),
                bounding_rect=(0, 0, 50, 20),
                resolved_at_utc=utc_now_iso(),
            )
            if req.control_selector is not None
            else None
        )
        return UIInteractionResult(
            op=req.op,
            worker_reported_success=self.succeed,
            stage="complete" if self.succeed else "exec",
            method_used=f"mock_{req.op.value}",
            bound_window=win,
            bound_control=ctrl,
            elapsed_ms=2,
        )


class _IndependentMockObserver:
    observer_id = "independent.ui.observer:1.0"
    observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

    def __init__(self, evidence_store: Any, *, observed_value: Optional[str]) -> None:
        self._store = evidence_store
        self.observed_value = observed_value
        self.calls = 0

    def observe(
        self,
        *,
        task_id: str,
        action: ActionRecord,
        attempt_id: Optional[str] = None,
        preflight_check_id: Optional[str] = None,
        trace_id: str,
    ) -> ObservationRecord:
        self.calls += 1
        state: Dict[str, Any] = {}
        if self.observed_value is not None:
            state["control_value"] = self.observed_value
        ref = self._store.put(
            json.dumps(state).encode("utf-8"),
            media_type="application/json",
            source_identity=self.observer_id,
            source_trust=self.observer_trust,
        )
        return ObservationRecord(
            observation_id=f"obs-{action.action_id}-{attempt_id or preflight_check_id}-{self.calls}",
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task_id,
            target_id=action.target.target_id,
            observer_id=self.observer_id,
            observer_trust=self.observer_trust,
            method=ObservationMethod.DIRECT_STATE_QUERY,
            is_direct=True,
            completeness=ObservationCompleteness.COMPLETE,
            observed_at_utc=utc_now_iso(),
            freshness_ms=1,
            structured_state=state,
            evidence_refs=(ref,),
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
        )


def _make_req(
    operation: str,
    arguments: Dict[str, Any],
    *,
    timeout_ms: int = 4000,
) -> WorkerExecuteRequest:
    return WorkerExecuteRequest(
        protocol_version=IPC_PROTOCOL_VERSION,
        worker_id="wrk-test",
        attempt_id="att-test",
        task_id="task-test",
        action_id="act-test",
        operation=operation,
        target_id="tgt-ui",
        adapter_namespace="windows.ui",
        semantic_locator={"window_selector": {"title_exact": "App"}},
        arguments=arguments,
        timeout_ms=timeout_ms,
        attempt_number=1,
        trace_id="trace-test",
    )


class TestWindowsUIWorkerUnit(unittest.TestCase):
    def test_all_ten_operation_dispatch_paths(self) -> None:
        ws = {"title_exact": "App"}
        cs = {"automation_id": "ctrl-1"}
        cases = [
            ("ui.window_activate", {"window_selector": ws, "payload": {}}, UIInteractionOp.WINDOW_ACTIVATE),
            ("ui.control_focus", {"window_selector": ws, "control_selector": cs, "payload": {}}, UIInteractionOp.CONTROL_FOCUS),
            ("ui.value_set", {"window_selector": ws, "control_selector": cs, "payload": {"value": "abc"}}, UIInteractionOp.VALUE_SET),
            ("ui.button_invoke", {"window_selector": ws, "control_selector": cs, "payload": {}}, UIInteractionOp.BUTTON_INVOKE),
            ("ui.selection_select", {"window_selector": ws, "control_selector": cs, "payload": {"mode": "add"}}, UIInteractionOp.SELECTION_SELECT),
            ("ui.toggle_set", {"window_selector": ws, "control_selector": cs, "payload": {"target_state": "indeterminate"}}, UIInteractionOp.TOGGLE_SET),
            ("ui.expand_collapse", {"window_selector": ws, "control_selector": cs, "payload": {"target_state": "expanded"}}, UIInteractionOp.EXPAND_COLLAPSE),
            ("ui.scroll", {"window_selector": ws, "control_selector": cs, "payload": {"vertical": "large_increment"}}, UIInteractionOp.SCROLL),
            (
                "ui.keyboard_fallback",
                {
                    "window_selector": ws,
                    "control_selector": cs,
                    "payload": {"text": "hi"},
                    "fallback_policy": {"allow_keyboard_fallback": True},
                    "risk_class": "critical",
                },
                UIInteractionOp.KEYBOARD_FALLBACK,
            ),
            (
                "ui.mouse_fallback",
                {
                    "window_selector": ws,
                    "control_selector": cs,
                    "payload": {"button": "left", "click_count": 1},
                    "fallback_policy": {"allow_mouse_fallback": True},
                    "risk_class": "critical",
                },
                UIInteractionOp.MOUSE_FALLBACK,
            ),
        ]
        interactor = _RecordingInteractor(succeed=True)
        for op_name, args, expected_op in cases:
            resp = execute_worker_request(_make_req(op_name, args), interactor=interactor)
            self.assertTrue(resp["adapter_reported_success"], msg=f"Failed {op_name}: {resp}")
            self.assertEqual(resp["adapter_id"], WORKER_ADAPTER_ID)
            self.assertEqual(interactor.requests[-1].op, expected_op)
        self.assertEqual(len(interactor.requests), 10)

    def test_unknown_operation_invalid_payload_and_oversized_ipc_rejected(self) -> None:
        interactor = _RecordingInteractor()

        # Unknown operation
        r_unk = execute_worker_request(
            _make_req("shell.exec", {"window_selector": {"title_exact": "App"}}),
            interactor=interactor,
        )
        self.assertFalse(r_unk["adapter_reported_success"])
        self.assertEqual(r_unk["failure"]["category"], FailureCategory.POLICY_DENIAL.value)
        self.assertEqual(r_unk["failure"]["code"], "unsupported_operation")

        # Bare non-canonical operation rejected (only ui.* allowed)
        r_bare = execute_worker_request(
            _make_req("value_set", {"window_selector": {"title_exact": "App"}, "control_selector": {"automation_id": "c"}, "payload": {"value": "x"}}),
            interactor=interactor,
        )
        self.assertFalse(r_bare["adapter_reported_success"])
        self.assertEqual(r_bare["failure"]["code"], "unsupported_operation")

        # Conflicting window_selector between arguments and semantic_locator rejected
        r_conf = execute_worker_request(
            _make_req(
                "ui.window_activate",
                {"window_selector": {"title_exact": "OtherApp"}, "payload": {}},
            ),
            interactor=interactor,
        )
        self.assertFalse(r_conf["adapter_reported_success"])
        self.assertEqual(r_conf["failure"]["category"], FailureCategory.POLICY_DENIAL.value)
        self.assertEqual(r_conf["failure"]["code"], "selector_conflict")

        # Invalid payload (missing required 'value')
        r_bad = execute_worker_request(
            _make_req(
                "ui.value_set",
                {"window_selector": {"title_exact": "App"}, "control_selector": {"automation_id": "c"}, "payload": {}},
            ),
            interactor=interactor,
        )
        self.assertFalse(r_bad["adapter_reported_success"])
        self.assertEqual(r_bad["failure"]["code"], "invalid_payload")

        # Risk downgrade rejected
        r_risk = execute_worker_request(
            _make_req(
                "ui.value_set",
                {
                    "window_selector": {"title_exact": "App"},
                    "control_selector": {"automation_id": "c"},
                    "payload": {"value": "x"},
                    "risk_class": "low",
                },
            ),
            interactor=interactor,
        )
        self.assertFalse(r_risk["adapter_reported_success"])
        self.assertEqual(r_risk["failure"]["category"], FailureCategory.POLICY_DENIAL.value)

        # Unauthorized keyboard fallback rejected
        r_fb = execute_worker_request(
            _make_req(
                "ui.keyboard_fallback",
                {"window_selector": {"title_exact": "App"}, "control_selector": {"automation_id": "c"}, "payload": {"text": "x"}},
            ),
            interactor=interactor,
        )
        self.assertFalse(r_fb["adapter_reported_success"])
        self.assertEqual(r_fb["failure"]["category"], FailureCategory.POLICY_DENIAL.value)
        self.assertEqual(len(interactor.requests), 0)

        # Oversized & malformed IPC rejected by worker entrypoint
        oversized = b"{" + (b" " * (MAX_IPC_MESSAGE_BYTES + 10)) + b"}"
        proc_over = subprocess.run(
            [sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
            input=oversized,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(proc_over.returncode, 0)

        proc_mal = subprocess.run(
            [sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
            input=b"{not-json",
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(proc_mal.returncode, 0)

        # Oversized response rejected by parse_worker_response
        dummy_action = ActionRecord(
            action_id="a1",
            task_id="t1",
            sequence_index=0,
            operation="ui.value_set",
            target=TargetIdentity(target_id="tg1", adapter_namespace="windows.ui", strategy=LocatorStrategy.WINDOW_IDENTITY),
            risk_class=RiskClass.HIGH,
            idempotency=IdempotencyClass.NON_IDEMPOTENT,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="ui.control_value_equals",
                    predicate_version="1.0",
                    target_id="tg1",
                    parameters={"expected_value": "x"},
                ),
            ),
        )
        with self.assertRaises(Exception):
            parse_worker_response(
                b"x" * (MAX_IPC_MESSAGE_BYTES + 1),
                expected_worker_id="w1",
                expected_attempt_id="att1",
                action=dummy_action,
            )

    def test_no_sqlite_dpapi_or_shell_imports_in_worker(self) -> None:
        worker_path = SRC_ROOT / "jarvis_core" / "workers" / "windows_ui_worker.py"
        tree = ast.parse(worker_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        forbidden_prefixes = ("sqlite3", "subprocess", "jarvis_core.persistence", "jarvis_core.security")
        for mod in imported:
            for pref in forbidden_prefixes:
                self.assertFalse(mod.startswith(pref), msg=f"Forbidden import in worker: {mod}")

    def test_preflight_resolution_preserves_digest_and_worker_revalidates_token(self) -> None:
        win_id = ResolvedWindowIdentity(
            hwnd="0x100",
            process_id=4242,
            process_created_at_utc="2026-01-01T00:00:00+00:00",
            executable_name="app.exe",
            executable_path="C:\\app.exe",
            title="App",
            class_name="Window",
            is_visible=True,
            is_enabled=True,
            resolved_at_utc=utc_now_iso(),
        )
        ctrl_id = ResolvedControlIdentity(
            window=win_id,
            control_type="Edit",
            automation_id="tb-1",
            name="",
            class_name="TextBox",
            tree_path=(0, 1),
            ancestors=(),
            supported_patterns=("ValuePattern",),
            bounding_rect=(10, 10, 110, 40),
            resolved_at_utc=utc_now_iso(),
        )

        class _FakePreflightInteractor:
            def resolve_window(self, ws, *, timeout_ms=4000):
                return win_id

            def resolve_control(self, w, cs, *, timeout_ms=4000):
                return ctrl_id

        base_target = TargetIdentity(
            target_id="tgt-1",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={
                "window_selector": {"title_exact": "App"},
                "control_selector": {"automation_id": "tb-1"},
            },
        )
        before_digest = base_target.canonical_digest()
        resolved = resolve_windows_ui_target(base_target, interactor=_FakePreflightInteractor())
        self.assertEqual(resolved.canonical_digest(), before_digest)
        self.assertEqual(resolved.generation, 1)
        self.assertIsNotNone(resolved.native_handle_token)

        req = WorkerExecuteRequest(
            protocol_version=IPC_PROTOCOL_VERSION,
            worker_id="wrk-pf",
            attempt_id="att-pf",
            task_id="task-pf",
            action_id="act-pf",
            operation="ui.value_set",
            target_id=resolved.target_id,
            adapter_namespace=resolved.adapter_namespace,
            semantic_locator=dict(resolved.semantic_locator),
            arguments={
                "window_selector": {"title_exact": "App"},
                "control_selector": {"automation_id": "tb-1"},
                "payload": {"value": "ok"},
            },
            timeout_ms=4000,
            attempt_number=1,
            trace_id="tr-pf",
            native_handle_token=resolved.native_handle_token,
        )
        ui_req = build_ui_interaction_request(req)
        assert ui_req.expected_window is not None
        assert ui_req.expected_control is not None
        self.assertEqual(ui_req.expected_window.hwnd, "0x100")
        self.assertEqual(ui_req.expected_control.tree_path, (0, 1))

        # Malformed preflight token is rejected
        bad_req = replace(req, native_handle_token="{not-valid-json")
        r_bad = execute_worker_request(bad_req, interactor=_RecordingInteractor())
        self.assertFalse(r_bad["adapter_reported_success"])
        self.assertEqual(r_bad["failure"]["code"], "invalid_preflight_token")


class TestWindowsUIWorkerCoordinatorIntegration(unittest.TestCase):
    def _build_coord(self, *, worker_cmd: list[str], observed_value: Optional[str]):
        kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        ev = InMemoryEvidenceStore()
        st = InMemoryTaskStateStore()
        au = InMemoryAuditOutbox()
        ap = InMemoryApprovalProvider(key_provider=kp)
        pol = ApprovalPolicyEngine(key_provider=kp)
        exec_ = SupervisedWorkerExecutor(
            worker_cmd=worker_cmd,
            preflight_ui_resolution=False,
        )
        obs = _IndependentMockObserver(ev, observed_value=observed_value)
        coord = JarvisCoordinator(
            executor=exec_,
            observer=obs,
            approval_provider=ap,
            evidence_store=ev,
            state_store=st,
            audit_outbox=au,
            policy_engine=pol,
        )
        return coord, kp, ap, exec_, obs

    def _ui_action(
        self,
        *,
        task_id: str,
        action_id: str = "act-ui-1",
        value: str = "ExpectedText",
        timeout_ms: int = 4000,
    ) -> ActionRecord:
        target = TargetIdentity(
            target_id="tgt-ui",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={"window_selector": {"title_exact": "App"}},
        )
        return ActionRecord(
            action_id=action_id,
            task_id=task_id,
            sequence_index=0,
            operation="ui.value_set",
            target=target,
            risk_class=RiskClass.HIGH,
            idempotency=IdempotencyClass.NON_IDEMPOTENT,
            arguments={
                "window_selector": {"title_exact": "App"},
                "control_selector": {"automation_id": "TestTextBox"},
                "payload": {"value": value},
                "risk_class": "high",
            },
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="ui.control_value_equals",
                    predicate_version="1.0",
                    target_id=target.target_id,
                    parameters={"expected_value": value},
                ),
            ),
            timeout_ms=timeout_ms,
        )

    @unittest.skipUnless(sys.platform == "win32", "Native Windows coordinator/UIA integration test")
    def test_authorized_window_activation_of_current_foreground_is_independently_verified(self) -> None:
        from jarvis_core.adapters.windows_uia_core import WindowsUiaCore

        core = WindowsUiaCore()
        foreground_hwnd = core.user32.GetForegroundWindow()
        self.assertTrue(foreground_hwnd, "No Windows foreground HWND is available")
        foreground_hwnd = int(foreground_hwnd)
        windows, _ = core.enum_win32_windows(deadline=time.monotonic() + 4)
        target_window = next((w for w in windows if w.hwnd == foreground_hwnd), None)
        self.assertIsNotNone(target_window, "Foreground HWND did not resolve to a visible window")
        assert target_window is not None

        signing_key = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        evidence = InMemoryEvidenceStore()
        state = InMemoryTaskStateStore()
        approvals = InMemoryApprovalProvider(key_provider=signing_key)
        executor = SupervisedWorkerExecutor(
            worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
            require_tree_containment=True,
        )
        observer = WindowsObserverAdapter(evidence_store=evidence)
        coordinator = JarvisCoordinator(
            executor=executor,
            observer=observer,
            approval_provider=approvals,
            evidence_store=evidence,
            state_store=state,
            audit_outbox=InMemoryAuditOutbox(),
            policy_engine=ApprovalPolicyEngine(key_provider=signing_key),
        )
        target = TargetIdentity(
            target_id="foreground-window",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={
                "hwnd": hex(foreground_hwnd),
                "process_id": target_window.process_id,
                "window_selector": {"hwnd": hex(foreground_hwnd)},
            },
        )
        effect = ExpectedEffect(
            effect_id="foreground-effect",
            predicate_id="ui.window_foreground",
            predicate_version="1.0",
            target_id=target.target_id,
            parameters={"expected": True},
        )
        action = ActionRecord(
            action_id="activate-current-foreground",
            task_id="activate-current-foreground-task",
            sequence_index=0,
            operation="ui.window_activate",
            target=target,
            risk_class=RiskClass.MEDIUM,
            idempotency=IdempotencyClass.IDEMPOTENT,
            arguments={
                "window_selector": {"hwnd": hex(foreground_hwnd)},
                "payload": {},
            },
            expected_effects=(effect,),
            timeout_ms=6000,
        )
        task = coordinator.propose_task(
            task_id=action.task_id,
            correlation_id="foreground-activation-correlation",
            trace_id="foreground-activation-trace",
            goal_summary="Activate the currently foreground window",
            initiated_by="native-test",
            actions=[action],
        )
        action, decision, _ = coordinator.authorize_action(
            task=task,
            action=action,
            reason="Native window activation regression",
            expires_at_utc=_future_iso(),
        )
        self.assertIsNotNone(decision, "Coordinator did not authorize the medium-risk action")
        assert decision is not None
        result, attempt = coordinator.execute_action(task=task, action=action, decision=decision)
        self.assertEqual(result.state, ActionState.VERIFIED, msg=f"action={result}")
        self.assertIsNotNone(attempt.verification_id)
        verification = state.get_verification(attempt.verification_id)
        self.assertIsNotNone(verification)
        assert verification is not None
        self.assertTrue(verification.independent_observer_verified)
        self.assertEqual(verification.outcome.value, "verified")
        exit_status = executor.get_exit_status(attempt.attempt_id)
        self.assertIsNotNone(exit_status)
        assert exit_status is not None
        self.assertTrue(exit_status.tree_contained)
        self.assertTrue(exit_status.tree_terminated)

    def test_independent_verification_worker_success_not_trusted_when_effect_absent(self) -> None:
        # Worker script reports adapter_reported_success=True, but observer sees wrong value
        script = (
            "import json, sys; "
            "req=json.loads(sys.stdin.buffer.read().decode()); "
            "print(json.dumps({'protocol_version':'1.0','worker_id':req['worker_id'],'attempt_id':req['attempt_id'],"
            "'execution_result_id':'e1','adapter_id':'windows.uia.interactor:1.0','adapter_reported_success':True,"
            "'reported_effects':[{'description':'ok','claimed_success':True,'raw_adapter_code':'mock'}],"
            "'started_at_utc':'2026-01-01T00:00:00Z','ended_at_utc':'2026-01-01T00:00:01Z','duration_ms':1,'failure':None}))"
        )
        coord, _, _, _, _ = self._build_coord(
            worker_cmd=[sys.executable, "-c", script],
            observed_value="WRONG_VALUE",
        )
        act = self._ui_action(task_id="t-mismatch")
        task = coord.propose_task(
            task_id="t-mismatch",
            correlation_id="c-mismatch",
            trace_id="tr-mismatch",
            goal_summary="UI mismatch",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act_res, _ = coord.execute_action(task=task, action=act, decision=dec)
        self.assertEqual(act_res.state, ActionState.FAILED)

    def test_approval_denial_expired_replay_and_plan_tampering(self) -> None:
        coord, kp, ap, _, _ = self._build_coord(
            worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
            observed_value="ExpectedText",
        )
        # 1. Denied
        a1 = self._ui_action(task_id="t-denied", action_id="a1")
        t1 = coord.propose_task(
            task_id="t-denied",
            correlation_id="c-1",
            trace_id="tr-1",
            goal_summary="Denied",
            initiated_by="u",
            actions=[a1],
        )
        a1, dec1_ok, _ = coord.authorize_action(
            task=t1, action=a1, reason="r", expires_at_utc=_future_iso()
        )
        assert dec1_ok is not None
        dec1 = sign_decision(
            replace(dec1_ok, outcome=ApprovalOutcome.DENIED), KEY_1
        )
        r1, _ = coord.execute_action(task=t1, action=a1, decision=dec1)
        self.assertNotEqual(r1.state, ActionState.VERIFIED)

        # 2. Expired
        a2 = self._ui_action(task_id="t-exp", action_id="a2")
        t2 = coord.propose_task(
            task_id="t-exp",
            correlation_id="c-2",
            trace_id="tr-2",
            goal_summary="Expired",
            initiated_by="u",
            actions=[a2],
        )
        a2, dec2_ok, _ = coord.authorize_action(
            task=t2, action=a2, reason="r", expires_at_utc=_future_iso()
        )
        assert dec2_ok is not None
        dec2 = sign_decision(replace(dec2_ok, expires_at_utc=_past_iso()), KEY_1)
        r2, _ = coord.execute_action(task=t2, action=a2, decision=dec2)
        self.assertEqual(r2.state, ActionState.FAILED)

        # 3. Tampered payload / fallback_policy after approval
        a3 = self._ui_action(task_id="t-tamp", action_id="a3", value="Original")
        t3 = coord.propose_task(
            task_id="t-tamp",
            correlation_id="c-3",
            trace_id="tr-3",
            goal_summary="Tampered",
            initiated_by="u",
            actions=[a3],
        )
        a3, dec3, _ = coord.authorize_action(
            task=t3, action=a3, reason="r", expires_at_utc=_future_iso()
        )
        assert dec3 is not None
        a3_tampered = replace(
            a3,
            arguments={
                **dict(a3.arguments),
                "payload": {"value": "Tampered"},
                "fallback_policy": {"allow_keyboard_fallback": True},
            },
            arguments_digest="",
        )
        r3, _ = coord.execute_action(task=t3, action=a3_tampered, decision=dec3)
        self.assertNotEqual(r3.state, ActionState.VERIFIED)

        # 4. Replay of consumed approval rejected
        a4 = self._ui_action(task_id="t-rep", action_id="a4")
        t4 = coord.propose_task(
            task_id="t-rep",
            correlation_id="c-4",
            trace_id="tr-4",
            goal_summary="Replay",
            initiated_by="u",
            actions=[a4],
        )
        a4, dec4, _ = coord.authorize_action(
            task=t4, action=a4, reason="r", expires_at_utc=_future_iso()
        )
        assert dec4 is not None
        coord.execute_action(task=t4, action=a4, decision=dec4)
        a4_replay = replace(a4, action_id="a4-replay")
        r4, _ = coord.execute_action(task=t4, action=a4_replay, decision=dec4)
        self.assertNotEqual(r4.state, ActionState.VERIFIED)

    def test_worker_timeout_and_crash_reconciliation(self) -> None:
        # 1. Timeout -> terminates worker & reconciles via observer
        sleep_cmd = [sys.executable, "-c", "import sys, time; sys.stdin.read(1); time.sleep(10)"]
        coord_t, _, _, exec_t, _ = self._build_coord(
            worker_cmd=sleep_cmd,
            observed_value=None,
        )
        a_to = self._ui_action(task_id="t-to", action_id="a-to", timeout_ms=120)
        t_to = coord_t.propose_task(
            task_id="t-to",
            correlation_id="c-to",
            trace_id="tr-to",
            goal_summary="Timeout",
            initiated_by="u",
            actions=[a_to],
        )
        a_to, dec_to, _ = coord_t.authorize_action(
            task=t_to, action=a_to, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_to is not None
        res_to, att_to = coord_t.execute_action(task=t_to, action=a_to, decision=dec_to)
        self.assertEqual(res_to.state, ActionState.RECONCILIATION_REQUIRED)
        st = exec_t.get_exit_status(att_to.attempt_id)
        assert st is not None
        self.assertTrue(st.timed_out)
        self.assertTrue(st.terminated)
        self.assertTrue(st.tree_terminated)

        # 2. Crash after side effect -> observer reconciles to VERIFIED
        crash_cmd = [sys.executable, "-c", "import sys; sys.exit(42)"]
        coord_c, _, _, _, _ = self._build_coord(
            worker_cmd=crash_cmd,
            observed_value="ExpectedText",
        )
        a_cr = self._ui_action(task_id="t-cr", action_id="a-cr")
        t_cr = coord_c.propose_task(
            task_id="t-cr",
            correlation_id="c-cr",
            trace_id="tr-cr",
            goal_summary="CrashReconcile",
            initiated_by="u",
            actions=[a_cr],
        )
        a_cr, dec_cr, _ = coord_c.authorize_action(
            task=t_cr, action=a_cr, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_cr is not None
        res_cr, att_cr = coord_c.execute_action(task=t_cr, action=a_cr, decision=dec_cr)
        self.assertEqual(res_cr.state, ActionState.RECONCILIATION_REQUIRED)
        reconciled, _ = coord_c.reconcile_attempt(task=t_cr, action=res_cr, attempt=att_cr)
        self.assertEqual(reconciled.state, ActionState.VERIFIED)


@unittest.skipUnless(sys.platform == "win32", "Native Windows isolated UI worker integration tests")
class TestWindowsUIWorkerNative(unittest.TestCase):
    def test_native_supervised_ui_worker_job_object_and_independent_observer(self) -> None:
        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis P4 Step 4 Worker {token}"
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

        class _NativeWpfObserver:
            observer_id = "windows.uia.observer:1.0"
            observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

            def __init__(self, evidence_store: Any, *, hwnd: str) -> None:
                self._obs = WindowsObserverAdapter(evidence_store=evidence_store)
                self._hwnd = hwnd

            def observe(
                self,
                *,
                task_id: str,
                action: ActionRecord,
                attempt_id: Optional[str] = None,
                preflight_check_id: Optional[str] = None,
                trace_id: str,
            ) -> ObservationRecord:
                insp = self._obs.inspect_window(hwnd=self._hwnd, max_depth=8, max_nodes=300)

                def _find(node: Any) -> Optional[str]:
                    if not isinstance(node, dict):
                        return None
                    if node.get("automation_id") == "TestTextBox":
                        txt = node.get("text")
                        return str(txt) if txt is not None else ""
                    for ch in node.get("children") or []:
                        found = _find(ch)
                        if found is not None:
                            return found
                    return None

                val = _find(insp.get("tree"))
                state: Dict[str, Any] = {}
                if val is not None:
                    state["control_value"] = val
                return ObservationRecord(
                    observation_id=f"obs-{action.action_id}-{attempt_id or preflight_check_id}",
                    attempt_id=attempt_id,
                    action_id=action.action_id,
                    task_id=task_id,
                    target_id=action.target.target_id,
                    observer_id=self.observer_id,
                    observer_trust=self.observer_trust,
                    method=ObservationMethod.DIRECT_STATE_QUERY,
                    is_direct=True,
                    completeness=ObservationCompleteness.COMPLETE,
                    observed_at_utc=utc_now_iso(),
                    freshness_ms=1,
                    structured_state=state,
                    evidence_refs=(),
                    preflight_check_id=preflight_check_id,
                    trace_id=trace_id,
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            ps_path = tmp / "wpf_worker_win.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
            )
            store = SqliteJarvisStore(tmp / "jarvis.db")
            try:
                ev = InMemoryEvidenceStore()
                obs_probe = WindowsObserverAdapter(evidence_store=ev)
                target_hwnd: Optional[str] = None
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    enum = obs_probe.enumerate_windows(timeout_ms=2000)
                    for w in enum.get("windows") or []:
                        if w.get("process_id") == proc.pid and w.get("title") == win_title:
                            target_hwnd = str(w["hwnd"])
                            break
                    if target_hwnd is not None:
                        break
                    time.sleep(0.15)
                assert target_hwnd is not None, "Timed out waiting for WPF test window"

                kp = WindowsDpapiSigningKeyProvider(keyring_path=tmp / "dpapi.json")
                ap = SqliteApprovalProvider(store, key_provider=kp)
                pol = ApprovalPolicyEngine(key_provider=kp)
                au = InMemoryAuditOutbox()
                exec_ = SupervisedWorkerExecutor(
                    worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                    require_tree_containment=True,
                )
                coord = JarvisCoordinator(
                    executor=exec_,
                    observer=_NativeWpfObserver(ev, hwnd=target_hwnd),
                    approval_provider=ap,
                    evidence_store=ev,
                    state_store=store,
                    audit_outbox=au,
                    policy_engine=pol,
                )

                act = ActionRecord(
                    action_id="act-native-ui-1",
                    task_id="t-native-ui",
                    sequence_index=0,
                    operation="ui.value_set",
                    target=TargetIdentity(
                        target_id="tgt-wpf-tb",
                        adapter_namespace="windows.ui",
                        strategy=LocatorStrategy.WINDOW_IDENTITY,
                        semantic_locator={"window_selector": {"hwnd": target_hwnd, "process_id": proc.pid}},
                    ),
                    risk_class=RiskClass.HIGH,
                    idempotency=IdempotencyClass.NON_IDEMPOTENT,
                    arguments={
                        "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                        "control_selector": {"automation_id": "TestTextBox", "max_depth": 8, "max_nodes": 300},
                        "payload": {"value": "WorkerP4Step4"},
                        "risk_class": "high",
                    },
                    expected_effects=(
                        ExpectedEffect(
                            effect_id="eff-native-1",
                            predicate_id="ui.control_value_equals",
                            predicate_version="1.0",
                            target_id="tgt-wpf-tb",
                            parameters={"expected_value": "WorkerP4Step4"},
                        ),
                    ),
                    timeout_ms=6000,
                )
                task = coord.propose_task(
                    task_id="t-native-ui",
                    correlation_id="c-native-ui",
                    trace_id="tr-native-ui",
                    goal_summary="Native P4 Step 4 UI Worker",
                    initiated_by="u",
                    actions=[act],
                )
                act, dec, _ = coord.authorize_action(
                    task=task, action=act, reason="native test", expires_at_utc=_future_iso()
                )
                assert dec is not None
                res, att = coord.execute_action(task=task, action=act, decision=dec)
                self.assertEqual(res.state, ActionState.VERIFIED, msg=f"action={res}")
                exit_st = exec_.get_exit_status(att.attempt_id)
                assert exit_st is not None
                self.assertTrue(exit_st.tree_contained)
                self.assertTrue(exit_st.tree_terminated)
            finally:
                store.close()
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)

    def test_native_multi_action_plan_runs_in_order_with_independent_uia_verification(self) -> None:
        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis Multi Action {token}"
        ps_script = f'''
Add-Type -AssemblyName PresentationFramework
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="{win_title}" Width="420" Height="190" WindowStartupLocation="CenterScreen">
  <StackPanel Margin="10">
    <TextBox x:Name="FirstBox" AutomationProperties.AutomationId="FirstBox" Height="28"/>
    <TextBox x:Name="SecondBox" AutomationProperties.AutomationId="SecondBox" Height="28"/>
  </StackPanel>
</Window>
"@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$null = $win.ShowDialog()
'''

        class _NativeMultiObserver:
            observer_id = "windows.uia.observer:1.0"
            observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

            def __init__(self, evidence_store: Any, hwnd: str) -> None:
                self._observer = WindowsObserverAdapter(evidence_store=evidence_store)
                self._hwnd = hwnd

            def observe(self, *, task_id, action, attempt_id=None, preflight_check_id=None, trace_id):
                tree = self._observer.inspect_window(
                    hwnd=self._hwnd, max_depth=8, max_nodes=300
                ).get("tree")
                automation_id = action.arguments["control_selector"]["automation_id"]

                def find(node):
                    if not isinstance(node, dict):
                        return None
                    if node.get("automation_id") == automation_id:
                        value = node.get("text")
                        return "" if value is None else str(value)
                    for child in node.get("children") or []:
                        value = find(child)
                        if value is not None:
                            return value
                    return None

                value = find(tree)
                state = {} if value is None else {"control_value": value}
                return ObservationRecord(
                    observation_id=f"obs-{action.action_id}-{attempt_id or preflight_check_id}",
                    attempt_id=attempt_id,
                    action_id=action.action_id,
                    task_id=task_id,
                    target_id=action.target.target_id,
                    observer_id=self.observer_id,
                    observer_trust=self.observer_trust,
                    method=ObservationMethod.DIRECT_STATE_QUERY,
                    is_direct=True,
                    completeness=ObservationCompleteness.COMPLETE,
                    observed_at_utc=utc_now_iso(),
                    freshness_ms=1,
                    structured_state=state,
                    evidence_refs=(),
                    preflight_check_id=preflight_check_id,
                    trace_id=trace_id,
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            ps_path = Path(tmpdir) / "multi_action_window.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
            )
            try:
                evidence = InMemoryEvidenceStore()
                probe = WindowsObserverAdapter(evidence_store=evidence)
                hwnd = None
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    for window in probe.enumerate_windows(timeout_ms=2000).get("windows") or []:
                        if window.get("process_id") == proc.pid and window.get("title") == win_title:
                            hwnd = str(window["hwnd"])
                            break
                    if hwnd:
                        break
                    time.sleep(0.15)
                self.assertIsNotNone(hwnd, "Timed out waiting for the isolated WPF test window")
                assert hwnd is not None

                signing_key = InMemorySigningKeyProvider(KEY_1, key_id="multi-native")
                approvals = InMemoryApprovalProvider(key_provider=signing_key)
                executor = SupervisedWorkerExecutor(
                    worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                    require_tree_containment=True,
                )
                coordinator = JarvisCoordinator(
                    executor=executor,
                    observer=_NativeMultiObserver(evidence, hwnd),
                    approval_provider=approvals,
                    evidence_store=evidence,
                    state_store=InMemoryTaskStateStore(),
                    audit_outbox=InMemoryAuditOutbox(),
                    policy_engine=ApprovalPolicyEngine(key_provider=signing_key),
                )

                def make_action(action_id, seq, automation_id, value, dependencies=()):
                    target = TargetIdentity(
                        target_id=f"target-{action_id}",
                        adapter_namespace="windows.ui",
                        strategy=LocatorStrategy.WINDOW_IDENTITY,
                        semantic_locator={"window_selector": {"hwnd": hwnd, "process_id": proc.pid}},
                    )
                    return ActionRecord(
                        action_id=action_id,
                        task_id="native-multi-task",
                        sequence_index=seq,
                        depends_on=dependencies,
                        operation="ui.value_set",
                        target=target,
                        risk_class=RiskClass.HIGH,
                        idempotency=IdempotencyClass.NON_IDEMPOTENT,
                        arguments={
                            "window_selector": {"hwnd": hwnd, "process_id": proc.pid},
                            "control_selector": {"automation_id": automation_id, "max_depth": 8, "max_nodes": 300},
                            "payload": {"value": value},
                            "risk_class": "high",
                        },
                        expected_effects=(ExpectedEffect(
                            effect_id=f"effect-{action_id}",
                            predicate_id="ui.control_value_equals",
                            predicate_version="1.0",
                            target_id=target.target_id,
                            parameters={"expected_value": value},
                        ),),
                        timeout_ms=6000,
                    )

                actions = (
                    make_action("native-first", 0, "FirstBox", "Phase2-First"),
                    make_action("native-second", 1, "SecondBox", "Phase2-Second", ("native-first",)),
                )
                task = coordinator.propose_task(
                    task_id="native-multi-task",
                    correlation_id="native-multi-correlation",
                    trace_id="native-multi-trace",
                    goal_summary="Set two uniquely selected controls in order",
                    initiated_by="native-test-user",
                    actions=actions,
                )
                task, decisions, failure = coordinator.authorize_task(
                    task=task,
                    reason="Native multi-action integration test",
                    expires_at_utc=_future_iso(),
                )
                self.assertIsNone(failure)
                task, final_actions, attempts = coordinator.execute_task(
                    task=task, decisions=decisions
                )
                self.assertEqual(task.state, TaskState.VERIFIED)
                self.assertEqual([item.state for item in final_actions], [ActionState.VERIFIED] * 2)
                self.assertEqual([item.action_id for item in attempts], ["native-first", "native-second"])
                for attempt in attempts:
                    exit_status = executor.get_exit_status(attempt.attempt_id)
                    self.assertIsNotNone(exit_status)
                    self.assertTrue(exit_status.tree_contained)
                    self.assertTrue(exit_status.tree_terminated)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)

    def test_native_preflight_missing_ambiguous_identity_changes_and_reconcile_restart(self) -> None:
        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis P4.5 Preflight {token}"
        ps_script = f"""
Add-Type -AssemblyName PresentationFramework
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="{win_title}" Width="400" Height="180" WindowStartupLocation="CenterScreen">
  <StackPanel Margin="10">
    <TextBox x:Name="TestTextBox" AutomationProperties.AutomationId="TestTextBox" Height="28"/>
    <Button x:Name="DupBtn1" Content="DupBtn" Height="26"/>
    <Button x:Name="DupBtn2" Content="DupBtn" Height="26"/>
  </StackPanel>
</Window>
"@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$null = $win.ShowDialog()
"""

        class _StaticObserver:
            observer_id = "windows.uia.observer:1.0"
            observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

            def __init__(self, value: str) -> None:
                self.value = value

            def observe(self, *, task_id, action, attempt_id=None, preflight_check_id=None, trace_id):
                return ObservationRecord(
                    observation_id=f"obs-{action.action_id}-{attempt_id or preflight_check_id}",
                    attempt_id=attempt_id,
                    action_id=action.action_id,
                    task_id=task_id,
                    target_id=action.target.target_id,
                    observer_id=self.observer_id,
                    observer_trust=self.observer_trust,
                    method=ObservationMethod.DIRECT_STATE_QUERY,
                    is_direct=True,
                    completeness=ObservationCompleteness.COMPLETE,
                    observed_at_utc=utc_now_iso(),
                    freshness_ms=1,
                    structured_state={"control_value": self.value},
                    evidence_refs=(),
                    preflight_check_id=preflight_check_id,
                    trace_id=trace_id,
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            ps_path = tmp / "wpf_p45.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
                stdin=subprocess.DEVNULL,
            )
            db_path = tmp / "jarvis_p45.db"
            store = SqliteJarvisStore(db_path)
            try:
                ev = InMemoryEvidenceStore()
                obs_probe = WindowsObserverAdapter(evidence_store=ev)
                target_hwnd: Optional[str] = None
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    enum = obs_probe.enumerate_windows(timeout_ms=2000)
                    for w in enum.get("windows") or []:
                        if w.get("process_id") == proc.pid and w.get("title") == win_title:
                            target_hwnd = str(w["hwnd"])
                            break
                    if target_hwnd is not None:
                        break
                    time.sleep(0.15)
                assert target_hwnd is not None

                kp = WindowsDpapiSigningKeyProvider(keyring_path=tmp / "dpapi_p45.json")
                ap = SqliteApprovalProvider(store, key_provider=kp)
                pol = ApprovalPolicyEngine(key_provider=kp)
                au = InMemoryAuditOutbox()
                exec_ = SupervisedWorkerExecutor(
                    worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                    require_tree_containment=True,
                    preflight_ui_resolution=True,
                )
                coord = JarvisCoordinator(
                    executor=exec_,
                    observer=_StaticObserver("P45OK"),
                    approval_provider=ap,
                    evidence_store=ev,
                    state_store=store,
                    audit_outbox=au,
                    policy_engine=pol,
                )

                # 2. Missing window -> fails at preflight BEFORE consuming approval
                a_mw = ActionRecord(
                    action_id="a-mw",
                    task_id="t-mw",
                    sequence_index=0,
                    operation="ui.window_activate",
                    target=TargetIdentity(
                        target_id="t-mw",
                        adapter_namespace="windows.ui",
                        strategy=LocatorStrategy.WINDOW_IDENTITY,
                        semantic_locator={"window_selector": {"title_exact": f"Missing-{token}"}},
                    ),
                    risk_class=RiskClass.MEDIUM,
                    idempotency=IdempotencyClass.IDEMPOTENT,
                    arguments={"window_selector": {"title_exact": f"Missing-{token}"}, "payload": {}},
                    expected_effects=(),
                    timeout_ms=4000,
                    max_attempts=1,
                )
                t_mw = coord.propose_task(task_id="t-mw", correlation_id="cmw", trace_id="trmw", goal_summary="mw", initiated_by="u", actions=[a_mw])
                a_mw, dec_mw, _ = coord.authorize_action(task=t_mw, action=a_mw, reason="r", expires_at_utc=_future_iso())
                assert dec_mw is not None
                res_mw, _ = coord.execute_action(task=t_mw, action=a_mw, decision=dec_mw)
                self.assertEqual(res_mw.state, ActionState.FAILED)
                gs_mw = ap.get_grant_state(dec_mw.permission_decision_id)
                assert gs_mw is not None
                self.assertEqual(gs_mw.uses_remaining, 1)

                # 3. Missing control -> fails at preflight BEFORE consuming approval
                a_mc = ActionRecord(
                    action_id="a-mc",
                    task_id="t-mc",
                    sequence_index=0,
                    operation="ui.value_set",
                    target=TargetIdentity(
                        target_id="t-mc",
                        adapter_namespace="windows.ui",
                        strategy=LocatorStrategy.WINDOW_IDENTITY,
                        semantic_locator={
                            "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                            "control_selector": {"automation_id": "NoSuchCtrl"},
                        },
                    ),
                    risk_class=RiskClass.HIGH,
                    idempotency=IdempotencyClass.NON_IDEMPOTENT,
                    arguments={
                        "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                        "control_selector": {"automation_id": "NoSuchCtrl"},
                        "payload": {"value": "x"},
                    },
                    expected_effects=(),
                    timeout_ms=4000,
                    max_attempts=1,
                )
                t_mc = coord.propose_task(task_id="t-mc", correlation_id="cmc", trace_id="trmc", goal_summary="mc", initiated_by="u", actions=[a_mc])
                a_mc, dec_mc, _ = coord.authorize_action(task=t_mc, action=a_mc, reason="r", expires_at_utc=_future_iso())
                assert dec_mc is not None
                res_mc, _ = coord.execute_action(task=t_mc, action=a_mc, decision=dec_mc)
                self.assertEqual(res_mc.state, ActionState.FAILED)
                gs_mc = ap.get_grant_state(dec_mc.permission_decision_id)
                assert gs_mc is not None
                self.assertEqual(gs_mc.uses_remaining, 1)

                # 4. Ambiguous control -> fails at preflight BEFORE consuming approval
                a_ac = ActionRecord(
                    action_id="a-ac",
                    task_id="t-ac",
                    sequence_index=0,
                    operation="ui.button_invoke",
                    target=TargetIdentity(
                        target_id="t-ac",
                        adapter_namespace="windows.ui",
                        strategy=LocatorStrategy.WINDOW_IDENTITY,
                        semantic_locator={
                            "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                            "control_selector": {"name": "DupBtn"},
                        },
                    ),
                    risk_class=RiskClass.HIGH,
                    idempotency=IdempotencyClass.NON_IDEMPOTENT,
                    arguments={
                        "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                        "control_selector": {"name": "DupBtn"},
                        "payload": {},
                    },
                    expected_effects=(),
                    timeout_ms=4000,
                    max_attempts=1,
                )
                t_ac = coord.propose_task(task_id="t-ac", correlation_id="cac", trace_id="trac", goal_summary="ac", initiated_by="u", actions=[a_ac])
                a_ac, dec_ac, _ = coord.authorize_action(task=t_ac, action=a_ac, reason="r", expires_at_utc=_future_iso())
                assert dec_ac is not None
                res_ac, _ = coord.execute_action(task=t_ac, action=a_ac, decision=dec_ac)
                self.assertEqual(res_ac.state, ActionState.FAILED)
                gs_ac = ap.get_grant_state(dec_ac.permission_decision_id)
                assert gs_ac is not None
                self.assertEqual(gs_ac.uses_remaining, 1)

                # 5, 6, 7. Post-approval revalidation rejects changed window/PID/control in live worker
                from jarvis_core.adapters.windows_uia_interactor import WindowsUIInteractor
                live_win = WindowsUIInteractor().resolve_window(WindowSelector(hwnd=target_hwnd, process_id=proc.pid))
                live_ctrl = WindowsUIInteractor().resolve_control(live_win, ControlSelector(automation_id="TestTextBox"))
                changed_win_token = json.dumps({
                    "version": "1.0",
                    "window": {
                        "hwnd": "0xDEAD",
                        "process_id": proc.pid + 9999,
                        "process_created_at_utc": "1999-01-01T00:00:00+00:00",
                        "executable_name": live_win.executable_name,
                        "class_name": live_win.class_name,
                    },
                    "control": None,
                })
                r_wchg = execute_worker_request(
                    WorkerExecuteRequest(
                        protocol_version=IPC_PROTOCOL_VERSION,
                        worker_id="w-chg",
                        attempt_id="a-chg",
                        task_id="t-chg",
                        action_id="act-chg",
                        operation="ui.value_set",
                        target_id="tg",
                        adapter_namespace="windows.ui",
                        semantic_locator={"window_selector": {"hwnd": target_hwnd, "process_id": proc.pid}},
                        arguments={
                            "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                            "control_selector": {"automation_id": "TestTextBox"},
                            "payload": {"value": "nope"},
                        },
                        timeout_ms=4000,
                        attempt_number=1,
                        trace_id="tr",
                        native_handle_token=changed_win_token,
                    )
                )
                self.assertFalse(r_wchg["adapter_reported_success"])
                self.assertEqual(r_wchg["failure"]["code"], "preflight_revalidate:window_identity_changed")

                changed_ctrl_token = json.dumps({
                    "version": "1.0",
                    "window": {
                        "hwnd": live_win.hwnd,
                        "process_id": live_win.process_id,
                        "process_created_at_utc": live_win.process_created_at_utc,
                        "executable_name": live_win.executable_name,
                        "class_name": live_win.class_name,
                    },
                    "control": {
                        "control_type": live_ctrl.control_type,
                        "automation_id": live_ctrl.automation_id,
                        "class_name": live_ctrl.class_name,
                        "tree_path": [99, 99],
                        "ancestors": [],
                    },
                })
                r_cchg = execute_worker_request(
                    WorkerExecuteRequest(
                        protocol_version=IPC_PROTOCOL_VERSION,
                        worker_id="w-cchg",
                        attempt_id="a-cchg",
                        task_id="t-cchg",
                        action_id="act-cchg",
                        operation="ui.value_set",
                        target_id="tg",
                        adapter_namespace="windows.ui",
                        semantic_locator={"window_selector": {"hwnd": target_hwnd, "process_id": proc.pid}},
                        arguments={
                            "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                            "control_selector": {"automation_id": "TestTextBox"},
                            "payload": {"value": "nope"},
                        },
                        timeout_ms=4000,
                        attempt_number=1,
                        trace_id="tr",
                        native_handle_token=changed_ctrl_token,
                    )
                )
                self.assertFalse(r_cchg["adapter_reported_success"])
                self.assertEqual(r_cchg["failure"]["code"], "preflight_revalidate:control_identity_changed")

                # 9 & 10. Worker crash after approval consumption -> coordinator restart -> reconciliation
                crash_exec = SupervisedWorkerExecutor(
                    worker_cmd=[sys.executable, "-c", "import sys; sys.exit(7)"],
                    target_resolver=lambda t: resolve_windows_ui_target(t),
                )
                coord_crash = JarvisCoordinator(
                    executor=crash_exec,
                    observer=_StaticObserver("P45OK"),
                    approval_provider=ap,
                    evidence_store=ev,
                    state_store=store,
                    audit_outbox=au,
                    policy_engine=pol,
                )
                a_rec = ActionRecord(
                    action_id="a-rec",
                    task_id="t-rec",
                    sequence_index=0,
                    operation="ui.value_set",
                    target=TargetIdentity(
                        target_id="t-rec-tb",
                        adapter_namespace="windows.ui",
                        strategy=LocatorStrategy.WINDOW_IDENTITY,
                        semantic_locator={
                            "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                            "control_selector": {"automation_id": "TestTextBox"},
                        },
                    ),
                    risk_class=RiskClass.HIGH,
                    idempotency=IdempotencyClass.NON_IDEMPOTENT,
                    arguments={
                        "window_selector": {"hwnd": target_hwnd, "process_id": proc.pid},
                        "control_selector": {"automation_id": "TestTextBox"},
                        "payload": {"value": "P45OK"},
                    },
                    expected_effects=(
                        ExpectedEffect(
                            effect_id="eff-rec",
                            predicate_id="ui.control_value_equals",
                            predicate_version="1.0",
                            target_id="t-rec-tb",
                            parameters={"expected_value": "P45OK"},
                        ),
                    ),
                    timeout_ms=4000,
                    max_attempts=1,
                )
                t_rec = coord_crash.propose_task(task_id="t-rec", correlation_id="crec", trace_id="trrec", goal_summary="rec", initiated_by="u", actions=[a_rec])
                a_rec, dec_rec, _ = coord_crash.authorize_action(task=t_rec, action=a_rec, reason="r", expires_at_utc=_future_iso())
                assert dec_rec is not None
                res_crash, att_crash = coord_crash.execute_action(task=t_rec, action=a_rec, decision=dec_rec)
                self.assertEqual(res_crash.state, ActionState.RECONCILIATION_REQUIRED)

                # Simulate coordinator restart over the same SqliteJarvisStore
                store.close()
                store2 = SqliteJarvisStore(db_path)
                try:
                    ap2 = SqliteApprovalProvider(store2, key_provider=kp)
                    coord2 = JarvisCoordinator(
                        executor=exec_,
                        observer=_StaticObserver("P45OK"),
                        approval_provider=ap2,
                        evidence_store=ev,
                        state_store=store2,
                        audit_outbox=au,
                        policy_engine=pol,
                    )
                    reconciled_act, _ = coord2.reconcile_attempt(
                        task=t_rec, action=res_crash, attempt=att_crash
                    )
                    self.assertEqual(reconciled_act.state, ActionState.VERIFIED)
                finally:
                    store2.close()
                    store = SqliteJarvisStore(db_path)
            finally:
                store.close()
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
