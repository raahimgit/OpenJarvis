"""Unit, contract, and optional Windows Notepad integration tests for WindowsObserverAdapter."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Mapping, Sequence

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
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
    def test_v2_filesystem_observation_independently_hashes_bound_file(self) -> None:
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "note.txt"
            content = b"Jarvis independent observation"
            output.write_bytes(content)
            parent = root.stat()
            digest = f"sha256:{hashlib.sha256(content).hexdigest()}"
            identity = {
                "identity_type": "filesystem_path", "path": str(output),
                "allowed_root": str(root),
                "parent_identity": {"device": int(parent.st_dev), "inode": int(parent.st_ino)},
            }
            target = TargetIdentity(
                target_id="file-observe", adapter_namespace="windows.filesystem",
                strategy=LocatorStrategy.FILESYSTEM_PATH,
                semantic_locator={"path": str(output), "allowed_root": str(root)},
                native_handle_token=json.dumps({"filesystem_path": identity}),
                freshness_ttl_ms=60000,
            )
            action = ActionRecord(
                action_id="action-observe", task_id="task-observe", sequence_index=0,
                operation="notepad.create_and_save", operation_version="1.0", target=target,
                arguments={"payload": {"output_path": str(output), "allowed_root": str(root), "text": content.decode(), "content_sha256": digest}},
                risk_class=RiskClass.HIGH, idempotency=IdempotencyClass.NON_IDEMPOTENT,
                externally_consequential=True,
                expected_effects=(ExpectedEffect(
                    effect_id="file-hash", predicate_id="fs.content_sha256_equals",
                    predicate_version="1.0", target_id=target.target_id,
                    parameters={"sha256": digest},
                ),),
                timeout_ms=60000, max_attempts=1, target_freshness_ttl_ms=60000,
                digest_scheme=JCS_V2_SCHEME,
            )
            store = InMemoryEvidenceStore()
            observer = WindowsObserverAdapter(evidence_store=store)
            observation = observer.observe(
                task_id=action.task_id, action=action, attempt_id="attempt-1", trace_id="trace-1"
            )
            self.assertEqual(observation.completeness, ObservationCompleteness.COMPLETE)
            self.assertEqual(observation.structured_state["content_sha256"], digest)
            self.assertTrue(observation.structured_state["file_exists"])
            self.assertEqual(len(observation.evidence_refs), 1)

            output.write_bytes(b"replaced")
            mismatch = observer.observe(
                task_id=action.task_id, action=action, attempt_id="attempt-2", trace_id="trace-2"
            )
            self.assertNotEqual(mismatch.structured_state["content_sha256"], digest)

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

    def test_window_activation_outcome_uses_independent_foreground_observation(self) -> None:
        store = InMemoryEvidenceStore()
        payload = {
            "status": "ok",
            "completeness": "complete",
            "observed_at_utc": "2026-12-10T00:00:00+00:00",
            "selected_window": {
                "hwnd": "0x100",
                "process_id": 4242,
                "process_name": "app.exe",
                "title": "App",
            },
        }
        action = _make_action({"hwnd": "0x100"})
        effect = ExpectedEffect(
            effect_id="eff-foreground",
            predicate_id="ui.window_foreground",
            predicate_version="1.0",
            target_id=action.target.target_id,
            parameters={"expected": True},
        )
        action = replace(
            action,
            operation="ui.window_activate",
            expected_effects=(effect,),
        )
        adapter = WindowsObserverAdapter(
            evidence_store=store,
            runner=lambda _args, _timeout: json.dumps(payload),
            foreground_window_reader=lambda: 0x100,
        )
        observation = adapter.observe(
            task_id=action.task_id,
            action=action,
            attempt_id="att-foreground",
            trace_id=action.trace_id,
        )
        self.assertTrue(observation.structured_state["is_foreground"])
        verification = TrustedPredicateRegistry().evaluate_effects(
            verification_id="ver-foreground",
            attempt_id="att-foreground",
            action_id=action.action_id,
            task_id=action.task_id,
            adapter_id="windows.uia.interactor:1.0",
            expected_effects=action.expected_effects,
            observations=(observation,),
            evidence_store=store,
            trace_id=action.trace_id,
        )
        self.assertEqual(verification.outcome, VerificationOutcome.VERIFIED)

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


class TestNativeUiaBackendContractAndMocked(unittest.TestCase):
    """Platform-independent tests for native_backend wiring, malformed data, and COM cleanup."""

    def test_native_backend_read_only_boundary_and_malformed_data(self) -> None:
        from jarvis_core.adapters.windows_uia_native import NativeWindowsUiaBackend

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
            self.assertFalse(hasattr(NativeWindowsUiaBackend, forbidden))

        class _MalformedBackend:
            def enumerate_windows(self, *, timeout_ms: int):
                return "not-a-dict"

            def inspect_window(self, **kwargs):
                raise RuntimeError("COM failure")

        store = InMemoryEvidenceStore()
        adapter = WindowsObserverAdapter(
            evidence_store=store, native_backend=_MalformedBackend()  # type: ignore[arg-type]
        )
        obs_enum = adapter.observe(
            task_id="t1", action=_make_action({"mode": "enumerate"}), trace_id="tr1"
        )
        self.assertEqual(obs_enum.completeness, ObservationCompleteness.UNAVAILABLE)
        assert obs_enum.failure is not None
        self.assertEqual(obs_enum.failure.code, "observer_error")

        obs_insp = adapter.observe(
            task_id="t2", action=_make_action({"title_contains": "App"}), trace_id="tr2"
        )
        self.assertEqual(obs_insp.completeness, ObservationCompleteness.UNAVAILABLE)
        assert obs_insp.failure is not None
        self.assertEqual(obs_insp.failure.code, "observer_error")

    def test_native_backend_enumeration_content_view_and_depth_limits(self) -> None:
        calls: list[dict[str, Any]] = []

        class _MockNativeBackend:
            def enumerate_windows(self, *, timeout_ms: int):
                return {
                    "status": "ok",
                    "completeness": "complete",
                    "observed_at_utc": "2026-12-06T00:00:00+00:00",
                    "observer_id": "windows.uia.com_native:1.0",
                    "windows": [
                        {
                            "hwnd": "0x100",
                            "process_id": 1234,
                            "process_name": "notepad.exe",
                            "title": "Untitled - Notepad",
                            "class_name": "Notepad",
                            "is_visible": True,
                            "is_enabled": True,
                        }
                    ],
                    "node_count": 1,
                    "redacted_count": 0,
                    "partial_reasons": [],
                }

            def inspect_window(self, **kwargs):
                calls.append(kwargs)
                return {
                    "status": "ok",
                    "completeness": "partial",
                    "observed_at_utc": "2026-12-06T00:00:00+00:00",
                    "observer_id": "windows.uia.com_native:1.0",
                    "selected_window": {
                        "hwnd": "0x100",
                        "process_id": 1234,
                        "process_name": "notepad.exe",
                        "title": "Untitled - Notepad",
                        "class_name": "Notepad",
                        "is_visible": True,
                        "is_enabled": True,
                    },
                    "tree": {
                        "name": "Untitled - Notepad",
                        "automation_id": "",
                        "control_type": "Window",
                        "patterns": ["WindowPattern"],
                        "text": None,
                        "children": [],
                    },
                    "node_count": 1,
                    "redacted_count": 0,
                    "partial_reasons": ["timeout_during_tree_walk"],
                }

        store = InMemoryEvidenceStore()
        adapter = WindowsObserverAdapter(
            evidence_store=store, native_backend=_MockNativeBackend()
        )
        enum_res = adapter.enumerate_windows(timeout_ms=1000)
        self.assertEqual(enum_res["completeness"], "complete")
        self.assertEqual(enum_res["windows"][0]["process_name"], "notepad.exe")

        insp_res = adapter.inspect_window(
            process_id=1234, view="content", max_depth=2, max_nodes=50, timeout_ms=1500
        )
        self.assertEqual(insp_res["completeness"], "partial")
        self.assertEqual(calls[0]["view"], "content")
        self.assertEqual(calls[0]["max_depth"], 2)
        self.assertEqual(calls[0]["max_nodes"], 50)


@unittest.skipUnless(sys.platform == "win32", "Native Windows COM UIA desktop tests")
class TestWindowsNativeComUiaIntegration(unittest.TestCase):
    """Live Windows desktop enumeration and Notepad UIA inspection (strictly read-only)."""

    def test_native_windows_enumerate_and_inspect_notepad(self) -> None:
        import ctypes
        import time

        store = InMemoryEvidenceStore()
        adapter = WindowsObserverAdapter(evidence_store=store)

        # 1. Enumerate real desktop windows & snapshot pre-existing Notepad HWNDs
        enum_res = adapter.enumerate_windows(timeout_ms=5000)
        self.assertEqual(enum_res.get("status"), "ok")
        self.assertGreater(len(enum_res.get("windows") or []), 0)
        before_hwnds = {
            str(w.get("hwnd"))
            for w in (enum_res.get("windows") or [])
            if "notepad" in str(w.get("process_name", "")).lower()
            or "notepad" in str(w.get("title", "")).lower()
        }

        # 2. Launch a temporary Notepad instance and inspect only the newly created HWND
        proc = subprocess.Popen(["notepad.exe"], shell=False)
        selected = None
        try:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                cur_enum = adapter.enumerate_windows(timeout_ms=3000)
                new_matches = [
                    w
                    for w in (cur_enum.get("windows") or [])
                    if str(w.get("hwnd")) not in before_hwnds
                    and (
                        w.get("process_id") == proc.pid
                        or (
                            "notepad" in str(w.get("process_name", "")).lower()
                            and "notepad" in str(w.get("title", "")).lower()
                        )
                    )
                ]
                if len(new_matches) == 1:
                    selected = new_matches[0]
                    break
                time.sleep(0.2)

            assert selected is not None, "Timed out waiting for unique new Notepad window"
            self.assertIn("notepad", str(selected["process_name"]).lower())

            # 3. Inspect Notepad window and controls via observe()
            action = _make_action(
                {
                    "hwnd": selected["hwnd"],
                    "max_depth": 4,
                    "max_nodes": 100,
                }
            )
            obs = adapter.observe(
                task_id="task-win-native-notepad",
                action=action,
                trace_id="trace-win-native-notepad",
            )
            self.assertIn(
                obs.completeness,
                {ObservationCompleteness.COMPLETE, ObservationCompleteness.PARTIAL},
            )
            self.assertTrue(obs.structured_state.get("window_exists"))
            tree = obs.structured_state.get("tree")
            self.assertIsInstance(tree, Mapping)
            assert tree is not None
            self.assertEqual(tree["control_type"], "Window")
            self.assertGreaterEqual(obs.structured_state.get("node_count", 0), 1)
            self.assertEqual(len(obs.evidence_refs), 1)
        finally:
            # Close ONLY the test-created HWND via WM_CLOSE (never TerminateProcess on shared Win11 host)
            if selected is not None and selected.get("hwnd"):
                hwnd_int = int(str(selected["hwnd"]), 0)
                user32 = ctypes.WinDLL("user32", use_last_error=True)
                user32.PostMessageW.argtypes = [
                    ctypes.c_void_p,
                    ctypes.c_uint32,
                    ctypes.c_size_t,
                    ctypes.c_ssize_t,
                ]
                user32.PostMessageW.restype = ctypes.c_int32
                user32.IsWindow.argtypes = [ctypes.c_void_p]
                user32.IsWindow.restype = ctypes.c_int32
                user32.PostMessageW(hwnd_int, 0x0010, 0, 0)  # WM_CLOSE
                close_deadline = time.monotonic() + 3.0
                while time.monotonic() < close_deadline and user32.IsWindow(hwnd_int):
                    time.sleep(0.1)
            if proc.poll() is None:
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass


if __name__ == "__main__":
    unittest.main()
