"""Tests for P3 first controlled Windows desktop mutation (Notepad create & save)."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional, Set

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import (
    InMemoryApprovalProvider,
    InMemoryEvidenceStore,
    InMemorySigningKeyProvider,
    InMemoryTaskStateStore,
)
from jarvis_core.audit.outbox import InMemoryAuditOutbox
from jarvis_core.adapters.windows_notepad_mutator import (
    NotepadMutationError,
    WindowsNotepadMutator,
    validate_safe_output_path,
)
from jarvis_core.contracts.action import (
    ActionRecord,
    ActionState,
    ExpectedEffect,
    IdempotencyClass,
)
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import (
    EvidenceSourceTrust,
    FailureCategory,
    RiskClass,
    utc_now_iso,
)
from jarvis_core.contracts.execution import ExecutionResult
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.sqlite_store import SqliteApprovalProvider, SqliteJarvisStore
from jarvis_core.security.dpapi_keys import WindowsDpapiSigningKeyProvider
from jarvis_core.workers.supervisor import SupervisedWorkerExecutor

KEY_1 = b"notepad-mutation-test-key-32byte"


def _future_iso(seconds: int = 90) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


class IndependentFilesystemObserver:
    """Independent read-only filesystem observer (separate from Notepad mutator)."""

    observer_id = "independent.fs.observer:1.0"
    observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

    def __init__(self, evidence_store: Any) -> None:
        self._store = evidence_store

    def observe(
        self,
        *,
        task_id: str,
        action: ActionRecord,
        attempt_id: Optional[str] = None,
        preflight_check_id: Optional[str] = None,
        trace_id: str,
    ) -> ObservationRecord:
        out_path = Path(str(action.arguments.get("output_path", "")))
        exists = out_path.exists() and out_path.is_file()
        state: dict[str, object] = {"file_exists": exists}
        refs = ()
        if exists:
            data = out_path.read_bytes()
            state["content_sha256"] = f"sha256:{hashlib.sha256(data).hexdigest()}"
            refs = (
                self._store.put(
                    data,
                    media_type="text/plain",
                    source_identity=self.observer_id,
                    source_trust=self.observer_trust,
                ),
            )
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
            evidence_refs=refs,
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
        )


class _FakeNotepadDriver:
    def __init__(
        self,
        *,
        mode: str = "success",
        text_to_write: str = "",
        write_wrong_content: bool = False,
    ) -> None:
        self.mode = mode
        self.text_to_write = text_to_write
        self.write_wrong_content = write_wrong_content
        self.closed_hwnds: list[int] = []

    def snapshot_notepad_hwnds(self) -> Set[int]:
        return {1001}

    def launch_notepad(self) -> Optional[int]:
        return 5555

    def wait_for_unique_new_window(self, before_hwnds: Set[int], *, timeout_s: float) -> int:
        if self.mode == "missing_window":
            raise NotepadMutationError(
                stage="window_bind",
                code="target_not_found",
                message="Timed out waiting for unique new Notepad window",
                category=FailureCategory.TARGET_NOT_FOUND,
            )
        if self.mode == "ambiguous_window":
            raise NotepadMutationError(
                stage="window_bind",
                code="target_ambiguous",
                message="Ambiguous Notepad launch",
                category=FailureCategory.TARGET_AMBIGUOUS,
            )
        return 2002

    def enter_text_and_verify(self, hwnd: int, text: str, *, timeout_s: float) -> str:
        if self.mode == "unsupported_pattern":
            raise NotepadMutationError(
                stage="text_entry",
                code="focus_verification_failed",
                message="Foreground window mismatch",
            )
        return "controlled_send_input"

    def save_to_path(self, hwnd: int, output_path: Path, *, timeout_s: float) -> None:
        if self.mode == "save_timeout":
            raise NotepadMutationError(
                stage="save_dialog",
                code="save_dialog_timeout",
                message="Timed out waiting for Save dialog",
            )
        if self.mode == "skip_file_write":
            return
        content = "WRONG CONTENT" if self.write_wrong_content else self.text_to_write
        output_path.write_text(content, encoding="utf-8")

    def close_window(self, hwnd: int, *, timeout_s: float) -> bool:
        self.closed_hwnds.append(hwnd)
        return True


class _MutatorExecutorAdapter:
    adapter_id = WindowsNotepadMutator.adapter_id
    adapter_namespace = "windows.notepad"

    def __init__(self, mutator: WindowsNotepadMutator) -> None:
        self._mutator = mutator

    def resolve_target(self, target: TargetIdentity) -> TargetIdentity:
        return replace(
            target,
            generation=target.generation + 1,
            resolved_at_utc=utc_now_iso(),
        )

    def execute(self, action: ActionRecord, attempt: AttemptRecord) -> ExecutionResult:
        return self._mutator.create_and_save(
            attempt_id=attempt.attempt_id,
            action_id=action.action_id,
            task_id=action.task_id,
            trace_id=action.trace_id,
            output_path=str(action.arguments["output_path"]),
            allowed_root=str(action.arguments["allowed_root"]),
            text=str(action.arguments["text"]),
            timeout_ms=action.timeout_ms,
        )

    def cancel(self, attempt_id: str) -> bool:
        return False


class TestNotepadMutationUnitAndNegative(unittest.TestCase):
    """Platform-independent unit and negative tests for controlled Notepad mutation."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.allowed_root = self.tmp / "out"
        self.allowed_root.mkdir()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _run_coord(
        self,
        *,
        driver: _FakeNotepadDriver,
        out_path: Path,
        text: str = "Hello Jarvis P3",
    ):
        kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        ev = InMemoryEvidenceStore()
        st = InMemoryTaskStateStore()
        au = InMemoryAuditOutbox()
        ap = InMemoryApprovalProvider(key_provider=kp)
        pol = ApprovalPolicyEngine(key_provider=kp)
        coord = JarvisCoordinator(
            executor=_MutatorExecutorAdapter(WindowsNotepadMutator(driver=driver)),
            observer=IndependentFilesystemObserver(ev),
            approval_provider=ap,
            evidence_store=ev,
            state_store=st,
            audit_outbox=au,
            policy_engine=pol,
        )
        expected_sha = f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"
        target = TargetIdentity(
            target_id="tgt-notepad",
            adapter_namespace="windows.notepad",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": str(out_path)},
        )
        act = ActionRecord(
            action_id="a-np",
            task_id="t-np",
            sequence_index=0,
            operation="notepad.create_and_save",
            target=target,
            arguments={
                "output_path": str(out_path),
                "allowed_root": str(self.allowed_root),
                "text": text,
            },
            risk_class=RiskClass.HIGH,
            idempotency=IdempotencyClass.NON_IDEMPOTENT,
            timeout_ms=5000,
            max_attempts=1,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="fs.content_sha256_equals",
                    predicate_version="1.0",
                    target_id=target.target_id,
                    parameters={"sha256": expected_sha},
                ),
            ),
            trace_id="tr-np",
        )
        t = coord.propose_task(
            task_id="t-np",
            correlation_id="c-np",
            trace_id="tr-np",
            goal_summary="Notepad P3",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        return coord.execute_action(task=t, action=act, decision=dec)

    def test_happy_path_and_independent_verification(self) -> None:
        out = self.allowed_root / "note.txt"
        driver = _FakeNotepadDriver(mode="success", text_to_write="Hello Jarvis P3")
        act_res, att_res = self._run_coord(driver=driver, out_path=out)
        self.assertEqual(act_res.state, ActionState.VERIFIED)
        self.assertEqual(att_res.state, AttemptState.REPORTED_SUCCESS)
        self.assertEqual(out.read_text(encoding="utf-8"), "Hello Jarvis P3")
        self.assertEqual(driver.closed_hwnds, [2002])

    def test_negative_missing_ambiguous_pattern_timeout_and_mismatch(self) -> None:
        for mode in (
            "missing_window",
            "ambiguous_window",
            "unsupported_pattern",
            "save_timeout",
            "skip_file_write",
        ):
            out = self.allowed_root / f"{mode}.txt"
            act_res, _ = self._run_coord(
                driver=_FakeNotepadDriver(mode=mode, text_to_write="Hello"),
                out_path=out,
                text="Hello",
            )
            self.assertEqual(act_res.state, ActionState.FAILED, msg=f"mode={mode}")

        # Wrong file content even when driver claims success -> independent observer catches mismatch
        out_bad = self.allowed_root / "wrong.txt"
        act_bad, _ = self._run_coord(
            driver=_FakeNotepadDriver(mode="success", write_wrong_content=True),
            out_path=out_bad,
            text="Expected",
        )
        self.assertEqual(act_bad.state, ActionState.FAILED)

    def test_path_validation_rejects_traversal_symlinks_and_existing_files(self) -> None:
        existing = self.allowed_root / "already.txt"
        existing.write_text("keep-me", encoding="utf-8")
        with self.assertRaises(NotepadMutationError) as ctx:
            validate_safe_output_path(existing, self.allowed_root)
        self.assertEqual(ctx.exception.code, "destination_already_exists")
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep-me")

        with self.assertRaises(NotepadMutationError) as ctx_trav:
            validate_safe_output_path(self.allowed_root / ".." / "escape.txt", self.allowed_root)
        self.assertEqual(ctx_trav.exception.code, "path_traversal_rejected")

        outside = self.tmp / "outside.txt"
        with self.assertRaises(NotepadMutationError) as ctx_out:
            validate_safe_output_path(outside, self.allowed_root)
        self.assertEqual(ctx_out.exception.code, "path_outside_allowed_root")

        # Symlink escape check (skip if OS/privileges forbid creating symlinks)
        link_dir = self.allowed_root / "linkdir"
        try:
            os.symlink(self.tmp, link_dir, target_is_directory=True)
        except (OSError, NotImplementedError):
            pass
        else:
            with self.assertRaises(NotepadMutationError) as ctx_sym:
                validate_safe_output_path(link_dir / "esc.txt", self.allowed_root)
            self.assertIn(
                ctx_sym.exception.code,
                {"symlink_or_reparse_rejected", "path_outside_allowed_root"},
            )

    def test_worker_timeout_terminates_via_supervised_worker_executor(self) -> None:
        old_pp = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = str(SRC_ROOT)
        try:
            exe = SupervisedWorkerExecutor(
                worker_cmd=[
                    sys.executable,
                    "-c",
                    "import sys, time; sys.stdin.read(1); time.sleep(10)",
                ]
            )
            kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
            ev = InMemoryEvidenceStore()
            st = InMemoryTaskStateStore()
            au = InMemoryAuditOutbox()
            ap = InMemoryApprovalProvider(key_provider=kp)
            coord = JarvisCoordinator(
                executor=exe,
                observer=IndependentFilesystemObserver(ev),
                approval_provider=ap,
                evidence_store=ev,
                state_store=st,
                audit_outbox=au,
                policy_engine=ApprovalPolicyEngine(key_provider=kp),
            )
            out = self.allowed_root / "to.txt"
            target = TargetIdentity(
                target_id="tgt-to",
                adapter_namespace="worker",
                strategy=LocatorStrategy.FILESYSTEM_PATH,
                semantic_locator={"path": str(out)},
            )
            act = ActionRecord(
                action_id="a-to",
                task_id="t-to",
                sequence_index=0,
                operation="notepad.create_and_save",
                target=target,
                arguments={"output_path": str(out), "allowed_root": str(self.allowed_root)},
                risk_class=RiskClass.LOW,
                idempotency=IdempotencyClass.IDEMPOTENT,
                timeout_ms=200,
                max_attempts=1,
                expected_effects=(),
                trace_id="tr-to",
            )
            t = coord.propose_task(
                task_id="t-to",
                correlation_id="c-to",
                trace_id="tr-to",
                goal_summary="Timeout",
                initiated_by="u",
                actions=[act],
            )
            act, dec, _ = coord.authorize_action(
                task=t, action=act, reason="r", expires_at_utc=_future_iso()
            )
            assert dec is not None
            act_res, att_res = coord.execute_action(task=t, action=act, decision=dec)
            self.assertEqual(act_res.state, ActionState.RECONCILIATION_REQUIRED)
            self.assertEqual(att_res.state, AttemptState.RECONCILIATION_REQUIRED)
            exe.shutdown_all()
        finally:
            if old_pp is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = old_pp


@unittest.skipUnless(sys.platform == "win32", "Native Windows controlled Notepad mutation test")
class TestWindowsNotepadMutationNative(unittest.TestCase):
    """End-to-end Windows 11 Notepad mutation via Coordinator + DPAPI + Job Object + UIA."""

    def test_live_controlled_notepad_create_save_and_verify(self) -> None:
        from jarvis_core.adapters.windows_notepad_mutator import _Win32NotepadDriver

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            out_dir = tmp / "notepad_out"
            out_dir.mkdir()
            preexisting = out_dir / "existing.txt"
            preexisting.write_text("DO_NOT_TOUCH", encoding="utf-8")
            pre_mtime = preexisting.stat().st_mtime_ns

            target_file = out_dir / f"jarvis_p3_{uuid.uuid4().hex[:12]}.txt"
            payload_text = "Jarvis Core P3 controlled Notepad proof"
            expected_sha = f"sha256:{hashlib.sha256(payload_text.encode('utf-8')).hexdigest()}"

            driver = _Win32NotepadDriver()
            before_hwnds = driver.snapshot_notepad_hwnds()

            kp = WindowsDpapiSigningKeyProvider(
                tmp / "keys" / "jarvis.keyring", initial_key_id="p3-k1"
            )
            store = SqliteJarvisStore(tmp / "jarvis.db")
            exe = SupervisedWorkerExecutor(
                worker_cmd=[
                    sys.executable,
                    "-m",
                    "jarvis_core.workers.windows_notepad_worker",
                ],
                require_tree_containment=True,
            )
            old_pp = os.environ.get("PYTHONPATH")
            os.environ["PYTHONPATH"] = str(SRC_ROOT)
            try:
                coord = JarvisCoordinator(
                    executor=exe,
                    observer=IndependentFilesystemObserver(store),
                    approval_provider=SqliteApprovalProvider(store, key_provider=kp),
                    evidence_store=store,
                    state_store=store,
                    audit_outbox=store,
                    policy_engine=ApprovalPolicyEngine(key_provider=kp),
                )
                target = TargetIdentity(
                    target_id="tgt-notepad-live",
                    adapter_namespace="worker",
                    strategy=LocatorStrategy.FILESYSTEM_PATH,
                    semantic_locator={"path": str(target_file)},
                )
                act = ActionRecord(
                    action_id="a-np-live",
                    task_id="t-np-live",
                    sequence_index=0,
                    operation="notepad.create_and_save",
                    target=target,
                    arguments={
                        "output_path": str(target_file),
                        "allowed_root": str(out_dir),
                        "text": payload_text,
                    },
                    risk_class=RiskClass.HIGH,
                    idempotency=IdempotencyClass.NON_IDEMPOTENT,
                    timeout_ms=15000,
                    max_attempts=1,
                    expected_effects=(
                        ExpectedEffect(
                            effect_id="eff-np-1",
                            predicate_id="fs.content_sha256_equals",
                            predicate_version="1.0",
                            target_id=target.target_id,
                            parameters={"sha256": expected_sha},
                        ),
                    ),
                    trace_id="tr-np-live",
                )
                t = coord.propose_task(
                    task_id="t-np-live",
                    correlation_id="c-np-live",
                    trace_id="tr-np-live",
                    goal_summary="Controlled Notepad create & save",
                    initiated_by="u",
                    actions=[act],
                )
                act, dec, _ = coord.authorize_action(
                    task=t, action=act, reason="p3", expires_at_utc=_future_iso()
                )
                assert dec is not None
                act_res, att_res = coord.execute_action(task=t, action=act, decision=dec)
                self.assertEqual(
                    act_res.state,
                    ActionState.VERIFIED,
                    msg=f"failure={att_res.failure}",
                )
                self.assertEqual(att_res.state, AttemptState.REPORTED_SUCCESS)

                # Independent verification on disk
                self.assertTrue(target_file.exists())
                self.assertEqual(target_file.read_text(encoding="utf-8"), payload_text)
                self.assertEqual(preexisting.read_text(encoding="utf-8"), "DO_NOT_TOUCH")
                self.assertEqual(preexisting.stat().st_mtime_ns, pre_mtime)
                self.assertEqual(driver.snapshot_notepad_hwnds(), before_hwnds)
            finally:
                exe.shutdown_all()
                store.close()
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp


if __name__ == "__main__":
    unittest.main()
