"""Tests for M8.3 — Native Windows UI Interaction Expansion & Independent Verification."""

from __future__ import annotations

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
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
from jarvis_core.contracts.common import FailureCategory, RiskClass, utc_now_iso
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.ui_interaction import (
    ControlSelector,
    ToggleSetPayload,
    ToggleState,
    UIInteractionOp,
    UIInteractionRequest,
    ValueSetPayload,
    WindowSelector,
)
from jarvis_core.contracts.verification import VerificationOutcome
from jarvis_core.lifecycle.predicates import TrustedPredicateRegistry


def _obs_with_state(state: dict) -> ObservationRecord:
    return ObservationRecord(
        observation_id="obs-m83",
        attempt_id="att-m83",
        action_id="a-m83",
        task_id="t-m83",
        target_id="tgt-m83",
        observer_id="obs.win",
        observer_trust=WindowsObserverAdapter.observer_trust,
        method=ObservationMethod.DIRECT_STATE_QUERY,
        is_direct=True,
        completeness=ObservationCompleteness.COMPLETE,
        observed_at_utc=utc_now_iso(),
        freshness_ms=1,
        structured_state=state,
        evidence_refs=(),
        trace_id="tr-m83",
    )


class TestM83IndependentVerificationPredicates(unittest.TestCase):
    def setUp(self) -> None:
        self.reg = TrustedPredicateRegistry()
        self.store = InMemoryEvidenceStore()

    def _eval(self, pred_id: str, params: dict, state: dict) -> VerificationOutcome:
        ver = self.reg.evaluate_effects(
            verification_id="ver-m83",
            attempt_id="att-m83",
            action_id="a-m83",
            task_id="t-m83",
            adapter_id="supervised.worker:1.0",
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id=pred_id,
                    predicate_version="1.0",
                    target_id="tgt-m83",
                    parameters=params,
                    version="1.0",
                ),
            ),
            observations=(_obs_with_state(state),),
            evidence_store=self.store,
            trace_id="tr-m83",
        )
        return ver.outcome

    def test_control_predicates_verify_match_reject_mismatch_and_fail_closed_when_missing(
        self,
    ) -> None:
        cases = [
            ("ui.control_exists", {"expected": True}, {"control_exists": True}, {"control_exists": False}),
            ("ui.control_toggle_state", {"expected_state": "on"}, {"toggle_state": "on"}, {"toggle_state": "off"}),
            ("ui.control_selected", {"expected": True}, {"is_selected": True}, {"is_selected": False}),
            ("ui.control_expand_state", {"expected_state": "expanded"}, {"expand_collapse_state": "expanded"}, {"expand_collapse_state": "collapsed"}),
            ("ui.control_scroll_position", {"axis": "vertical", "expected_pct": 50.0}, {"v_scroll_pct": 50.0}, {"v_scroll_pct": 0.0}),
            ("ui.control_value_equals", {"expected_value": "hello"}, {"control_value": "hello"}, {"control_value": "other"}),
        ]
        for pred_id, params, ok_state, bad_state in cases:
            with self.subTest(pred_id=pred_id):
                self.assertEqual(self._eval(pred_id, params, ok_state), VerificationOutcome.VERIFIED)
                self.assertEqual(self._eval(pred_id, params, bad_state), VerificationOutcome.FAILED)
                self.assertEqual(self._eval(pred_id, params, {}), VerificationOutcome.UNVERIFIED)

    def test_observer_extracts_nested_control_selector_state_and_rejects_ambiguity(self) -> None:
        obs = WindowsObserverAdapter(evidence_store=self.store)
        action = ActionRecord(
            action_id="a-obs-m83",
            task_id="t-obs-m83",
            sequence_index=0,
            operation="ui.toggle_set",
            target=TargetIdentity(
                target_id="tgt-chk",
                adapter_namespace="windows.ui",
                strategy=LocatorStrategy.WINDOW_IDENTITY,
                semantic_locator={
                    "window_selector": {"title_contains": "Sample"},
                    "control_selector": {"automation_id": "OptCheck", "control_type": "CheckBox"},
                },
            ),
            risk_class=RiskClass.MEDIUM,
        )
        unique_raw = {
            "status": "ok",
            "completeness": "complete",
            "observed_at_utc": utc_now_iso(),
            "selected_window": {"hwnd": "0x100", "is_foreground": True},
            "tree": {
                "automation_id": "Root",
                "control_type": "Window",
                "children": [
                    {
                        "automation_id": "OptCheck",
                        "control_type": "CheckBox",
                        "name": "Option",
                        "toggle_state": "on",
                        "is_selected": True,
                        "text": "Option",
                    }
                ],
            },
        }
        with patch.object(obs, "inspect_window", return_value=unique_raw):
            rec = obs.observe(task_id="t-obs-m83", action=action, attempt_id="att-1", trace_id="tr-1")
        self.assertTrue(rec.structured_state["control_exists"])
        self.assertEqual(rec.structured_state["toggle_state"], "on")
        self.assertTrue(rec.structured_state["is_selected"])

        # Ambiguous tree with two matching controls fails closed (control_exists=False)
        ambig_raw = {
            "status": "ok",
            "completeness": "complete",
            "observed_at_utc": utc_now_iso(),
            "selected_window": {"hwnd": "0x100", "is_foreground": True},
            "tree": {
                "automation_id": "Root",
                "control_type": "Window",
                "children": [
                    {"automation_id": "OptCheck", "control_type": "CheckBox", "toggle_state": "on"},
                    {"automation_id": "OptCheck", "control_type": "CheckBox", "toggle_state": "off"},
                ],
            },
        }
        with patch.object(obs, "inspect_window", return_value=ambig_raw):
            rec_ambig = obs.observe(task_id="t-obs-m83", action=action, attempt_id="att-2", trace_id="tr-2")
        self.assertFalse(rec_ambig.structured_state["control_exists"])
        self.assertNotIn("toggle_state", rec_ambig.structured_state)


@unittest.skipUnless(sys.platform == "win32", "Native Windows M8.3 UIA expansion integration")
class TestM83NativeWindowsControlIntegration(unittest.TestCase):
    def test_native_wpf_value_and_toggle_with_independent_observation(self) -> None:
        from jarvis_core.adapters.windows_uia_interactor import WindowsUIInteractor

        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis M83 WPF {token}"
        ps_script = f"""
Add-Type -AssemblyName PresentationFramework
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Title="{win_title}" Width="380" Height="180" WindowStartupLocation="CenterScreen">
  <StackPanel Margin="10">
    <TextBox AutomationProperties.AutomationId="M83Input" Height="28"/>
    <CheckBox AutomationProperties.AutomationId="M83Check" Content="Enable" Margin="0,8,0,0"/>
    <ListBox Height="45" SelectedIndex="0">
      <ListBoxItem AutomationProperties.AutomationId="M83Selected">Selected</ListBoxItem>
      <ListBoxItem AutomationProperties.AutomationId="M83Unselected">Unselected</ListBoxItem>
    </ListBox>
    <TreeView Height="45">
      <TreeViewItem AutomationProperties.AutomationId="M83Expanded" Header="Branch" IsExpanded="True">
        <TreeViewItem Header="Child"/>
      </TreeViewItem>
    </TreeView>
    <ScrollViewer AutomationProperties.AutomationId="M83Scroll" Height="45" VerticalScrollBarVisibility="Visible">
      <StackPanel>
        <TextBlock Text="Row 1"/><TextBlock Text="Row 2"/><TextBlock Text="Row 3"/>
        <TextBlock Text="Row 4"/><TextBlock Text="Row 5"/><TextBlock Text="Row 6"/>
      </StackPanel>
    </ScrollViewer>
    <TextBox AutomationProperties.AutomationId="M83Ambiguous"/>
    <TextBox AutomationProperties.AutomationId="M83Ambiguous"/>
  </StackPanel>
</Window>
"@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$null = $win.ShowDialog()
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            ps_path = Path(tmpdir) / "m83_wpf.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
                stdin=subprocess.DEVNULL,
            )
            obs = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
            try:
                deadline = time.monotonic() + 12.0
                hwnd = None
                while time.monotonic() < deadline:
                    for w in obs.enumerate_windows(timeout_ms=2000).get("windows") or []:
                        if w.get("process_id") == proc.pid and w.get("title") == win_title:
                            hwnd = str(w["hwnd"])
                            break
                    if hwnd:
                        break
                    time.sleep(0.15)
                self.assertIsNotNone(hwnd)

                interactor = WindowsUIInteractor()
                r_val = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.VALUE_SET,
                        window_selector=WindowSelector(hwnd=hwnd, process_id=proc.pid),
                        control_selector=ControlSelector(automation_id="M83Input"),
                        payload=ValueSetPayload(value="M83Verified"),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_val.worker_reported_success, msg=f"fail={r_val.failure}")

                r_tog = interactor.execute_interaction(
                    UIInteractionRequest(
                        op=UIInteractionOp.TOGGLE_SET,
                        window_selector=WindowSelector(hwnd=hwnd, process_id=proc.pid),
                        control_selector=ControlSelector(automation_id="M83Check"),
                        payload=ToggleSetPayload(target_state=ToggleState.ON),
                        risk_class=RiskClass.HIGH,
                    )
                )
                self.assertTrue(r_tog.worker_reported_success, msg=f"fail={r_tog.failure}")

                def observe_control(automation_id: str, action_id: str) -> ObservationRecord:
                    act = ActionRecord(
                        action_id=action_id,
                        task_id="t-m83-obs",
                        sequence_index=0,
                        operation="ui.value_set",
                        target=TargetIdentity(
                            target_id=f"tgt-{automation_id}",
                            adapter_namespace="windows.ui",
                            strategy=LocatorStrategy.WINDOW_IDENTITY,
                            semantic_locator={
                                "hwnd": hwnd,
                                "process_id": proc.pid,
                                "automation_id": automation_id,
                            },
                        ),
                        risk_class=RiskClass.HIGH,
                    )
                    return obs.observe(
                        task_id="t-m83-obs",
                        action=act,
                        attempt_id=f"att-{action_id}",
                        trace_id="tr-m83",
                    )

                def verify_observation(
                    observed: ObservationRecord,
                    *,
                    predicate_id: str,
                    parameters: dict,
                    action_id: str,
                ) -> VerificationOutcome:
                    verification = TrustedPredicateRegistry().evaluate_effects(
                        verification_id=f"ver-{action_id}",
                        attempt_id=observed.attempt_id,
                        action_id=action_id,
                        task_id=observed.task_id,
                        adapter_id="windows.uia.interactor:1.0",
                        expected_effects=(
                            ExpectedEffect(
                                effect_id=f"eff-{action_id}",
                                predicate_id=predicate_id,
                                predicate_version="1.0",
                                target_id=observed.target_id,
                                parameters=parameters,
                            ),
                        ),
                        observations=(observed,),
                        evidence_store=obs._evidence_store,
                        trace_id=observed.trace_id,
                    )
                    return verification.outcome

                observed_value = observe_control("M83Input", "a-m83-value")
                self.assertTrue(observed_value.structured_state.get("control_exists"))
                self.assertEqual(observed_value.structured_state.get("control_value"), "M83Verified")
                self.assertEqual(
                    verify_observation(
                        observed_value,
                        predicate_id="ui.control_exists",
                        parameters={"expected": True},
                        action_id="a-m83-exists",
                    ),
                    VerificationOutcome.VERIFIED,
                )
                self.assertEqual(
                    verify_observation(
                        observed_value,
                        predicate_id="ui.control_value_equals",
                        parameters={"expected_value": "M83Verified"},
                        action_id="a-m83-value",
                    ),
                    VerificationOutcome.VERIFIED,
                )

                observed_toggle = observe_control("M83Check", "a-m83-toggle")
                self.assertTrue(observed_toggle.structured_state.get("control_exists"))
                self.assertEqual(observed_toggle.structured_state.get("toggle_state"), "on")
                self.assertEqual(
                    verify_observation(
                        observed_toggle,
                        predicate_id="ui.control_toggle_state",
                        parameters={"expected_state": "on"},
                        action_id="a-m83-toggle",
                    ),
                    VerificationOutcome.VERIFIED,
                )

                native_predicate_cases = (
                    ("M83Selected", "ui.control_selected", {"expected": True}, "is_selected", True),
                    (
                        "M83Expanded",
                        "ui.control_expand_state",
                        {"expected_state": "expanded"},
                        "expand_collapse_state",
                        "expanded",
                    ),
                    (
                        "M83Scroll",
                        "ui.control_scroll_position",
                        {"axis": "vertical", "expected_pct": 0.0},
                        "v_scroll_pct",
                        0.0,
                    ),
                )
                for index, (automation_id, predicate_id, params, state_key, expected_state) in enumerate(
                    native_predicate_cases
                ):
                    with self.subTest(native_predicate=predicate_id):
                        actual_observation = observe_control(automation_id, f"a-native-{index}")
                        self.assertTrue(actual_observation.structured_state.get("control_exists"))
                        self.assertEqual(actual_observation.structured_state.get(state_key), expected_state)
                        self.assertEqual(
                            verify_observation(
                                actual_observation,
                                predicate_id=predicate_id,
                                parameters=params,
                                action_id=f"a-native-{index}",
                            ),
                            VerificationOutcome.VERIFIED,
                        )

                for automation_id, failure_category in (
                    ("M83Missing", FailureCategory.TARGET_NOT_FOUND),
                    ("M83Ambiguous", FailureCategory.TARGET_AMBIGUOUS),
                ):
                    with self.subTest(selector=automation_id):
                        failed_resolution = interactor.execute_interaction(
                            UIInteractionRequest(
                                op=UIInteractionOp.VALUE_SET,
                                window_selector=WindowSelector(hwnd=hwnd, process_id=proc.pid),
                                control_selector=ControlSelector(automation_id=automation_id),
                                payload=ValueSetPayload(value="must-not-be-set"),
                                risk_class=RiskClass.HIGH,
                            )
                        )
                        self.assertFalse(failed_resolution.worker_reported_success)
                        self.assertIsNotNone(failed_resolution.failure)
                        self.assertEqual(failed_resolution.failure.category, failure_category)

                        observed_invalid = observe_control(automation_id, f"a-{automation_id}")
                        self.assertFalse(observed_invalid.structured_state.get("control_exists"))
                        self.assertEqual(
                            verify_observation(
                                observed_invalid,
                                predicate_id="ui.control_exists",
                                parameters={"expected": True},
                                action_id=f"a-{automation_id}",
                            ),
                            VerificationOutcome.FAILED,
                        )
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
