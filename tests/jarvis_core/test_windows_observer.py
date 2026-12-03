"""Unit, contract, and optional Windows Notepad integration tests for WindowsObserverAdapter."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, Sequence

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect
from jarvis_core.contracts.common import (
    EvidenceSourceTrust,
    FailureCategory,
    RiskClass,
)
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.verification import VerificationOutcome
from jarvis_core.lifecycle.predicates import TrustedPredicateRegistry


def _make_action(locator: Dict[str, Any]) -> ActionRecord:
    target = TargetIdentity(
        target_id="tgt-win-1",
        adapter_namespace="windows.uia",
        strategy=LocatorStrategy.WINDOW_IDENTITY,
        semantic_locator=locator,
    )
    return ActionRecord(
        action_id="act-win-1",
        task_id="task-win-1",
        sequence_index=0,
        operation="ui.observe",
        target=target,
        risk_class=RiskClass.LOW,
        expected_effects=(
            ExpectedEffect(
                effect_id="eff-win-1",
                predicate_id="ui.window_exists",
                predicate_version="1.0",
                target_id=target.target_id,
                parameters={"expected": True},
            ),
        ),
        trace_id="trace-win-1",
    )


class TestWindowsObserverUnitAndContract(unittest.TestCase):
    def test_contract_exposes_no_mutating_methods(self) -> None:
        store = InMemoryEvidenceStore()
        adapter = WindowsObserverAdapter(evidence_store=store)
        self.assertEqual(adapter.observer_trust, EvidenceSourceTrust.INDEPENDENT_TRUSTED)
        for forbidden in (
            "execute",
            "invoke",
            "click",
            "type_text",
            "send_keys",
            "set_value",
            "close_window",
            "kill_process",
            "run_command",
            "shell",
        ):
            self.assertFalse(
                hasattr(adapter, forbidden),
                f"Observation-only adapter must not expose mutating method '{forbidden}'",
            )

    def test_enumerate_and_inspect_mapping_with_redaction_and_evidence(self) -> None:
        store = InMemoryEvidenceStore()
        payload = {
            "status": "ok",
            "completeness": "complete",
            "observed_at_utc": "2026-12-03T18:00:00+00:00",
            "observer_id": "windows.uia.native:1.0",
            "selected_window": {
                "hwnd": "0x1234",
                "process_id": 4242,
                "process_name": "notepad",
                "title": "Untitled - Notepad",
                "class_name": "Notepad",
                "automation_id": "",
                "is_enabled": True,
            },
            "tree": {
                "name": "Untitled - Notepad",
                "automation_id": "",
                "control_type": "ControlType.Window",
                "class_name": "Notepad",
                "is_enabled": True,
                "is_password": False,
                "patterns": ["WindowPatternIdentifiers.Pattern"],
                "text": None,
                "redacted": False,
                "children": [
                    {
                        "name": "Text Editor",
                        "automation_id": "15",
                        "control_type": "ControlType.Document",
                        "class_name": "Edit",
                        "is_enabled": True,
                        "is_password": False,
                        "patterns": ["TextPatternIdentifiers.Pattern"],
                        "text": "Hello Notepad sk-1234567890abcdef123456",
                        "redacted": False,
                        "children": [],
                    }
                ],
            },
            "node_count": 2,
            "redacted_count": 0,
            "partial_reasons": [],
        }

        def fake_runner(_args: Sequence[str], _timeout: float) -> str:
            return json.dumps(payload)

        adapter = WindowsObserverAdapter(evidence_store=store, runner=fake_runner)
        action = _make_action({"title_contains": "Notepad", "automation_id": "15"})
        obs = adapter.observe(
            task_id="task-win-1",
            action=action,
            attempt_id="att-1",
            trace_id="trace-win-1",
        )
        self.assertEqual(obs.completeness, ObservationCompleteness.COMPLETE)
        self.assertEqual(obs.method, ObservationMethod.DIRECT_STATE_QUERY)
        self.assertTrue(obs.is_direct)
        self.assertTrue(obs.structured_state["window_exists"])
        self.assertEqual(obs.structured_state["control_value"], "Hello Notepad [REDACTED]")
        self.assertEqual(len(obs.evidence_refs), 1)
        stored = json.loads(store.get(obs.evidence_refs[0]).decode("utf-8"))
        self.assertEqual(stored["selected_window"]["process_name"], "notepad")

        # Verify against TrustedPredicateRegistry
        reg = TrustedPredicateRegistry()
        ver = reg.evaluate_effects(
            verification_id="ver-win-1",
            attempt_id="att-1",
            action_id=action.action_id,
            task_id=action.task_id,
            adapter_id="fake.executor:1.0",
            expected_effects=action.expected_effects,
            observations=(obs,),
            evidence_store=store,
            trace_id="trace-win-1",
        )
        self.assertEqual(ver.outcome, VerificationOutcome.VERIFIED)

    def test_partial_tree_and_missing_properties_handled_without_fabrication(self) -> None:
        store = InMemoryEvidenceStore()
        payload = {
            "status": "ok",
            "completeness": "partial",
            "observed_at_utc": "2026-12-03T18:00:00+00:00",
            "observer_id": "windows.uia.native:1.0",
            "selected_window": {
                "hwnd": "0x99",
                "process_id": 100,
                "process_name": "",
                "title": "App",
                "class_name": "",
                "automation_id": "",
                "is_enabled": True,
            },
            "tree": None,
            "node_count": 1,
            "redacted_count": 0,
            "partial_reasons": ["access_denied_child_element"],
        }
        adapter = WindowsObserverAdapter(
            evidence_store=store, runner=lambda _a, _t: json.dumps(payload)
        )
        obs = adapter.observe(
            task_id="t",
            action=_make_action({"hwnd": "0x99"}),
            trace_id="tr",
        )
        self.assertEqual(obs.completeness, ObservationCompleteness.PARTIAL)
        self.assertEqual(
            obs.structured_state["partial_reasons"], ("access_denied_child_element",)
        )
        self.assertNotIn("control_value", obs.structured_state)

    def test_stale_element_inaccessible_window_and_timeout(self) -> None:
        store = InMemoryEvidenceStore()
        for code, expected_cat in (
            ("target_stale", FailureCategory.TARGET_STALE),
            ("target_not_found", FailureCategory.TARGET_NOT_FOUND),
            ("target_ambiguous", FailureCategory.TARGET_AMBIGUOUS),
            ("access_denied", FailureCategory.OBSERVATION_FAILURE),
        ):
            payload = {
                "status": "error",
                "completeness": "unavailable",
                "observed_at_utc": "2026-12-03T18:00:00+00:00",
                "error_code": code,
                "error_message": f"Simulated {code}",
            }
            adapter = WindowsObserverAdapter(
                evidence_store=store, runner=lambda _a, _t, p=payload: json.dumps(p)
            )
            obs = adapter.observe(
                task_id="t",
                action=_make_action({"title_contains": "Missing"}),
                trace_id="tr",
            )
            self.assertEqual(obs.completeness, ObservationCompleteness.UNAVAILABLE)
            self.assertEqual(obs.evidence_refs, ())
            assert obs.failure is not None
            self.assertEqual(obs.failure.category, expected_cat)

        # Timeout handling
        def timeout_runner(_a: Sequence[str], _t: float) -> str:
            raise subprocess.TimeoutExpired(cmd="JarvisWinObserver.exe", timeout=1.0)

        adapter_to = WindowsObserverAdapter(evidence_store=store, runner=timeout_runner)
        obs_to = adapter_to.observe(
            task_id="t", action=_make_action({"mode": "enumerate"}), trace_id="tr"
        )
        self.assertEqual(obs_to.completeness, ObservationCompleteness.UNAVAILABLE)
        assert obs_to.failure is not None
        self.assertEqual(obs_to.failure.code, "timeout")


@unittest.skipUnless(
    os.environ.get("JARVIS_WIN_OBSERVER_EXE"),
    "Set JARVIS_WIN_OBSERVER_EXE to compiled JarvisWinObserver.exe for live Windows Notepad integration test",
)
class TestWindowsNotepadIntegration(unittest.TestCase):
    def test_live_notepad_observation(self) -> None:
        exe_path = os.environ["JARVIS_WIN_OBSERVER_EXE"]
        store = InMemoryEvidenceStore()
        adapter = WindowsObserverAdapter(evidence_store=store, helper_exe_path=exe_path)
        enum_res = adapter.enumerate_windows()
        self.assertIn(enum_res.get("completeness"), {"complete", "partial"})
        action = _make_action({"process_name": "notepad", "max_depth": 3})
        obs = adapter.observe(
            task_id="task-notepad-live",
            action=action,
            trace_id="trace-notepad-live",
        )
        self.assertIn(
            obs.completeness,
            {
                ObservationCompleteness.COMPLETE,
                ObservationCompleteness.PARTIAL,
                ObservationCompleteness.UNAVAILABLE,
            },
        )
        if obs.completeness != ObservationCompleteness.UNAVAILABLE:
            self.assertTrue(obs.structured_state.get("window_exists"))
            self.assertEqual(len(obs.evidence_refs), 1)


if __name__ == "__main__":
    unittest.main()
