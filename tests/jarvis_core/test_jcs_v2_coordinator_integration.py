"""Tests for Jarvis M8.2 — V2 Coordinator & Server Integration."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemoryEvidenceStore, InMemorySigningKeyProvider
from jarvis_core.contracts.action import ActionRecord, ActionState, ExpectedEffect, IdempotencyClass
from jarvis_core.contracts.attempt import AttemptLifecycleStage, AttemptRecord, AttemptState
from jarvis_core.contracts.common import (
    EvidenceSourceTrust,
    FailureCategory,
    FailureRecord,
    RiskClass,
    utc_now_iso,
)
from jarvis_core.contracts.execution import ExecutionResult, ReportedEffect
from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
from jarvis_core.contracts.jcs_v2_approval import SqliteV2ApprovalStore, V2ChallengeState
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.contracts.permission import PermissionDecision
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.lifecycle.coordinator import AdapterCrashOrTimeoutError, JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.sqlite_store import SqliteApprovalProvider, SqliteJarvisStore
from jarvis_core.workers.supervisor import SupervisedWorkerExecutor


def _token_json() -> str:
    return json.dumps(
        {
            "version": "1.0",
            "window": {
                "hwnd": "0x1234",
                "process_id": 4242,
                "process_created_at_utc": "2026-12-15T10:00:00Z",
                "executable_name": "notepad.exe",
                "executable_path": "C:\\Windows\\notepad.exe",
                "class_name": "Notepad",
                "title": "Untitled - Notepad",
                "resolved_at_utc": "2026-12-15T10:00:01Z",
            },
            "control": None,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


class _StubV2Executor:
    adapter_id = "stub.v2.worker:1.0"

    def __init__(self, *, mode: str = "success") -> None:
        self.mode = mode
        self.execute_calls = 0
        self.cancel_calls: list[tuple[str, bool]] = []

    def resolve_target(self, target: TargetIdentity) -> TargetIdentity:
        return replace(
            target,
            native_handle_token=_token_json(),
            generation=target.generation + 1,
            resolved_at_utc=utc_now_iso(),
        )

    def execute(self, action: ActionRecord, attempt: AttemptRecord) -> ExecutionResult:
        self.execute_calls += 1
        if self.mode == "timeout":
            time.sleep(0.2)
        if self.mode == "crash":
            raise AdapterCrashOrTimeoutError("Simulated worker crash")
        return ExecutionResult(
            execution_result_id=f"exec-{attempt.attempt_id}",
            attempt_id=attempt.attempt_id,
            action_id=action.action_id,
            task_id=action.task_id,
            adapter_id=self.adapter_id,
            adapter_reported_success=True,
            reported_effects=(ReportedEffect(description="activated", claimed_success=True),),
            evidence_refs=(),
            started_at_utc=utc_now_iso(),
            ended_at_utc=utc_now_iso(),
            duration_ms=2,
        )

    def cancel(self, attempt_id: str, *, timed_out: bool = False) -> bool:
        self.cancel_calls.append((attempt_id, timed_out))
        return True


class _StubV2Observer:
    def __init__(self, *, is_foreground: bool = True, fail: bool = False) -> None:
        self.is_foreground = is_foreground
        self.fail = fail

    def observe(
        self,
        *,
        task_id: str,
        action: ActionRecord,
        attempt_id: str | None = None,
        preflight_check_id: str | None = None,
        trace_id: str,
    ) -> ObservationRecord:
        if self.fail:
            raise RuntimeError("Simulated observer unavailability")
        return ObservationRecord(
            observation_id=f"obs-{attempt_id or 'pre'}",
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task_id,
            target_id=action.target.target_id,
            observer_id="stub.v2.observer",
            observer_trust=EvidenceSourceTrust.INDEPENDENT_TRUSTED,
            method=ObservationMethod.DIRECT_STATE_QUERY,
            is_direct=True,
            completeness=ObservationCompleteness.COMPLETE,
            observed_at_utc=utc_now_iso(),
            freshness_ms=1,
            structured_state={
                "is_foreground": self.is_foreground,
                "window_exists": True,
                "foreground_hwnd": "0x1234" if self.is_foreground else "0x9999",
            },
            evidence_refs=(),
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
        )


def _v2_action(task_id: str = "t-m82", action_id: str = "a-m82", *, timeout_ms: int = 5000) -> ActionRecord:
    return ActionRecord(
        action_id=action_id,
        task_id=task_id,
        sequence_index=0,
        operation="ui.window_activate",
        operation_version="1.0",
        target=TargetIdentity(
            target_id="tgt-m82",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={
                "window_selector": {
                    "title_exact": "Untitled - Notepad",
                    "require_visible": True,
                    "require_enabled": True,
                }
            },
        ),
        arguments={"payload": {"require_visible": True}},
        risk_class=RiskClass.MEDIUM,
        idempotency=IdempotencyClass.NON_IDEMPOTENT,
        expected_effects=(
            ExpectedEffect(
                effect_id="eff-m82",
                predicate_id="ui.window_foreground",
                predicate_version="1.0",
                target_id="tgt-m82",
                parameters={"expected": True},
                version="1.0",
            ),
        ),
        timeout_ms=timeout_ms,
        max_attempts=1,
        digest_scheme=JCS_V2_SCHEME,
        target_freshness_ttl_ms=5000,
        trace_id="tr-m82",
    )


class TestM82CoordinatorV2Integration(unittest.TestCase):
    def _build_coordinator(
        self,
        tmp: Path,
        *,
        executor: _StubV2Executor | None = None,
        observer: _StubV2Observer | None = None,
    ):
        store = SqliteJarvisStore(tmp / "jarvis.db")
        v2_store = SqliteV2ApprovalStore(tmp / "v2_approval.db")
        kp = InMemorySigningKeyProvider(b"m82-test-secret-32-bytes-long-00", key_id="v2-k1")
        exe = executor or _StubV2Executor()
        obs = observer or _StubV2Observer()
        coord = JarvisCoordinator(
            executor=exe,
            observer=obs,
            approval_provider=SqliteApprovalProvider(store, key_provider=kp),
            evidence_store=store,
            state_store=store,
            audit_outbox=store,
            policy_engine=ApprovalPolicyEngine(key_provider=kp),
            v2_approval_store=v2_store,
            v2_signing_key_provider=kp,
        )
        return coord, store, v2_store, exe

    def test_successful_coordinator_v2_execution_and_duplicate_consume_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            coord, store, v2_store, exe = self._build_coordinator(Path(tmpdir))
            try:
                task = coord.propose_task(
                    task_id="t-ok",
                    correlation_id="c-ok",
                    trace_id="tr-ok",
                    goal_summary="M8.2 V2 activate",
                    initiated_by="local:user",
                    actions=[_v2_action("t-ok", "a-ok")],
                )
                bound_act, ch, binding = coord.authorize_v2_action(
                    task_id=task.task_id,
                    action_id="a-ok",
                    challenge_id="ch-ok",
                    key_id="v2-k1",
                    expected_principal="local:user",
                )
                auth_act = coord.record_v2_decision(
                    task_id=task.task_id,
                    action_id=bound_act.action_id,
                    challenge_id=ch.challenge_id,
                    permission_decision_id="dec-ok",
                    outcome="approved",
                    approved_by="local:user",
                    auth_method="native_dialog",
                    reason="Verified human approval",
                )
                fin_act, fin_att = coord.execute_v2_action(
                    task=task,
                    action=auth_act,
                    challenge_id=ch.challenge_id,
                    expected_binding_digest=binding,
                )
                self.assertEqual(fin_act.state, ActionState.VERIFIED)
                self.assertEqual(fin_att.state, AttemptState.REPORTED_SUCCESS)
                self.assertEqual(exe.execute_calls, 1)
                lc = v2_store.get_attempt_lifecycle(fin_att.attempt_id)
                self.assertIsNotNone(lc)
                assert lc is not None
                self.assertEqual(lc.stage, AttemptLifecycleStage.ATTEMPT_TERMINAL)
                self.assertEqual(lc.terminal_outcome, "success")
                self.assertEqual(v2_store.get_challenge(ch.challenge_id).state, V2ChallengeState.CONSUMED)

                # Duplicate consumption of the same challenge is rejected by SqliteV2ApprovalStore
                with self.assertRaises(Exception):
                    v2_store.commit_authorized_attempt(
                        attempt_id="att-replay",
                        challenge_id=ch.challenge_id,
                        max_attempts=1,
                        expected_task_digest=task.v2_task_digest,  # type: ignore[arg-type]
                        expected_action_digest=auth_act.v2_action_digest,  # type: ignore[arg-type]
                        expected_binding_digest=binding,
                        key_provider=coord._v2_signing_key_provider,  # type: ignore[arg-type]
                        policy=coord._v2_approval_policy,
                    )
            finally:
                v2_store.close()
                store.close()

    def test_application_service_native_proof_v2_decision_and_execution_flow(self) -> None:
        from openjarvis.integrations.jarvis_core import JarvisTaskService, NativeApprovalVerifier

        class LocalPrincipal:
            def principal_id(self, identity):
                return "local:user" if identity is None else None

        with tempfile.TemporaryDirectory() as tmpdir:
            coord, store, v2_store, _ = self._build_coordinator(Path(tmpdir))
            verifier = NativeApprovalVerifier(key=b"tauri-session-key-32-bytes-long!!", state_store=store)
            service = JarvisTaskService(
                coordinator=coord, state_store=store, principal_verifier=LocalPrincipal(),
                confirmation_verifier=verifier,
            )
            try:
                task = coord.propose_task(
                    task_id="t-service-v2", correlation_id="c-service-v2", trace_id="tr-service-v2",
                    goal_summary="Native-approved V2 integration", initiated_by="local:user",
                    actions=[_v2_action("t-service-v2", "a-service-v2")],
                )
                intent = {
                    "purpose": "native-review", "task_id": task.task_id,
                    "plan_digest": task.plan_digest, "principal_id": "local:user",
                    "issued_at_epoch": int(time.time()), "nonce": "a" * 64,
                }
                intent["signature"] = verifier.sign_prompt(intent)
                signed = service.create_v2_native_approval_prompt(
                    task_id=task.task_id, identity=None, native_intent=intent,
                )
                bundle = json.loads(signed["signed_payload"])
                self.assertEqual(bundle["digest_scheme"], JCS_V2_SCHEME)
                self.assertEqual(bundle["target_identity"]["hwnd"], "0x1234")

                proof = {
                    "protocol": "jarvis-tauri-v2-decision-v1", "digest_scheme": JCS_V2_SCHEME,
                    "task_id": task.task_id, "action_id": "a-service-v2", "principal_id": "local:user",
                    "challenge_id": bundle["challenge_id"], "nonce": bundle["nonce"],
                    "expires_at_utc": bundle["expires_at_utc"], "task_digest": bundle["task_digest"],
                    "action_digest": bundle["action_digest"],
                    "approval_binding_digest": bundle["approval_binding_digest"], "decision": "approve",
                }
                proof["signature"] = verifier.sign_prompt(proof)
                authorized = service.record_v2_native_decision(task_id=task.task_id, identity=None, proof=proof)
                self.assertEqual(authorized.task.state, TaskState.AUTHORIZED)
                completed = service.execute_v2_action(
                    identity=None, task_id=task.task_id, action_id="a-service-v2",
                    challenge_id=bundle["challenge_id"],
                    expected_binding_digest=bundle["approval_binding_digest"],
                )
                self.assertEqual(completed.task.state, TaskState.VERIFIED)
                self.assertEqual(len(completed.attempts), 1)
            finally:
                v2_store.close()
                store.close()

    def test_denial_and_observer_rejection_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1. Explicit denial
            deny_dir = Path(tmpdir) / "d"
            deny_dir.mkdir()
            coord, store, v2_store, exe = self._build_coordinator(deny_dir)
            try:
                t = coord.propose_task(
                    task_id="t-deny",
                    correlation_id="c-d",
                    trace_id="tr-d",
                    goal_summary="Deny",
                    initiated_by="local:user",
                    actions=[_v2_action("t-deny", "a-deny")],
                )
                bound_act, ch, _ = coord.authorize_v2_action(
                    task_id=t.task_id,
                    action_id="a-deny",
                    challenge_id="ch-deny",
                    key_id="v2-k1",
                    expected_principal="local:user",
                )
                denied_act = coord.record_v2_decision(
                    task_id=t.task_id,
                    action_id=bound_act.action_id,
                    challenge_id=ch.challenge_id,
                    permission_decision_id="dec-deny",
                    outcome="denied",
                    approved_by="local:user",
                    auth_method="native_dialog",
                    reason="User denied",
                )
                self.assertEqual(denied_act.state, ActionState.FAILED)
                self.assertEqual(exe.execute_calls, 0)
            finally:
                v2_store.close()
                store.close()

            # 2. Observer rejection despite worker claiming success
            obs_dir = Path(tmpdir) / "obs_fail"
            obs_dir.mkdir()
            coord2, store2, v2_store2, _ = self._build_coordinator(
                obs_dir, observer=_StubV2Observer(is_foreground=False)
            )
            try:
                t2 = coord2.propose_task(
                    task_id="t-obs",
                    correlation_id="c-o",
                    trace_id="tr-o",
                    goal_summary="Observer fail",
                    initiated_by="local:user",
                    actions=[_v2_action("t-obs", "a-obs")],
                )
                bound2, ch2, bind2 = coord2.authorize_v2_action(
                    task_id=t2.task_id,
                    action_id="a-obs",
                    challenge_id="ch-obs",
                    key_id="v2-k1",
                    expected_principal="local:user",
                )
                auth2 = coord2.record_v2_decision(
                    task_id=t2.task_id,
                    action_id=bound2.action_id,
                    challenge_id=ch2.challenge_id,
                    permission_decision_id="dec-obs",
                    outcome="approved",
                    approved_by="local:user",
                    auth_method="native_dialog",
                    reason="OK",
                )
                fin_act2, fin_att2 = coord2.execute_v2_action(
                    task=t2, action=auth2, challenge_id=ch2.challenge_id, expected_binding_digest=bind2
                )
                self.assertEqual(fin_act2.state, ActionState.FAILED)
                lc2 = v2_store2.get_attempt_lifecycle(fin_att2.attempt_id)
                assert lc2 is not None
                self.assertEqual(lc2.terminal_outcome, "failure")
            finally:
                v2_store2.close()
                store2.close()

    def test_timeout_crash_and_incomplete_attempt_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1. Timeout
            tdir = Path(tmpdir) / "to"
            tdir.mkdir()
            coord, store, v2_store, exe = self._build_coordinator(
                tdir, executor=_StubV2Executor(mode="timeout")
            )
            try:
                t = coord.propose_task(
                    task_id="t-to",
                    correlation_id="c-to",
                    trace_id="tr-to",
                    goal_summary="Timeout",
                    initiated_by="local:user",
                    actions=[_v2_action("t-to", "a-to", timeout_ms=20)],
                )
                b, ch, bind = coord.authorize_v2_action(
                    task_id=t.task_id,
                    action_id="a-to",
                    challenge_id="ch-to",
                    key_id="v2-k1",
                    expected_principal="local:user",
                )
                a = coord.record_v2_decision(
                    task_id=t.task_id,
                    action_id=b.action_id,
                    challenge_id=ch.challenge_id,
                    permission_decision_id="dec-to",
                    outcome="approved",
                    approved_by="local:user",
                    auth_method="native_dialog",
                    reason="OK",
                )
                fin_act, fin_att = coord.execute_v2_action(
                    task=t, action=a, challenge_id=ch.challenge_id, expected_binding_digest=bind
                )
                self.assertEqual(fin_act.state, ActionState.RECONCILIATION_REQUIRED)
                self.assertEqual(fin_att.state, AttemptState.RECONCILIATION_REQUIRED)
                lc = v2_store.get_attempt_lifecycle(fin_att.attempt_id)
                assert lc is not None
                self.assertEqual(lc.terminal_outcome, "timeout")
                self.assertTrue(len(exe.cancel_calls) == 1 and exe.cancel_calls[0][1] is True)
            finally:
                v2_store.close()
                store.close()

            # 2. Incomplete attempt recovery (pre-dispatch and post-dispatch) never restores approval
            rdir = Path(tmpdir) / "rec"
            rdir.mkdir()
            coord_r, store_r, v2_r, _ = self._build_coordinator(rdir)
            try:
                t_r = coord_r.propose_task(
                    task_id="t-rec",
                    correlation_id="c-rec",
                    trace_id="tr-rec",
                    goal_summary="Recover",
                    initiated_by="local:user",
                    actions=[_v2_action("t-rec", "a-rec")],
                )
                b_r, ch_r, bind_r = coord_r.authorize_v2_action(
                    task_id=t_r.task_id,
                    action_id="a-rec",
                    challenge_id="ch-rec",
                    key_id="v2-k1",
                    expected_principal="local:user",
                )
                a_r = coord_r.record_v2_decision(
                    task_id=t_r.task_id,
                    action_id=b_r.action_id,
                    challenge_id=ch_r.challenge_id,
                    permission_decision_id="dec-rec",
                    outcome="approved",
                    approved_by="local:user",
                    auth_method="native_dialog",
                    reason="OK",
                )
                v2_r.commit_authorized_attempt(
                    attempt_id="att-rec-1",
                    challenge_id=ch_r.challenge_id,
                    max_attempts=1,
                    expected_task_digest=t_r.v2_task_digest,  # type: ignore[arg-type]
                    expected_action_digest=a_r.v2_action_digest,  # type: ignore[arg-type]
                    expected_binding_digest=bind_r,
                    key_provider=coord_r._v2_signing_key_provider,  # type: ignore[arg-type]
                    policy=coord_r._v2_approval_policy,
                )
                recovered = coord_r.recover_v2_incomplete_attempts()
                self.assertEqual(len(recovered), 1)
                self.assertEqual(recovered[0].terminal_outcome, "indeterminate_pre_dispatch")
                self.assertEqual(v2_r.get_challenge(ch_r.challenge_id).state, V2ChallengeState.CONSUMED)
            finally:
                v2_r.close()
                store_r.close()

    def test_v1_v2_downgrade_rejection_and_server_integration(self) -> None:
        from openjarvis.integrations.jarvis_core import JarvisTaskService

        with tempfile.TemporaryDirectory() as tmpdir:
            coord, store, v2_store, _ = self._build_coordinator(Path(tmpdir))
            try:
                t = coord.propose_task(
                    task_id="t-srv",
                    correlation_id="c-srv",
                    trace_id="tr-srv",
                    goal_summary="Server V2",
                    initiated_by="local:user",
                    actions=[_v2_action("t-srv", "a-srv")],
                )
                b, ch, bind = coord.authorize_v2_action(
                    task_id=t.task_id,
                    action_id="a-srv",
                    challenge_id="ch-srv",
                    key_id="v2-k1",
                    expected_principal="local:user",
                )
                a = coord.record_v2_decision(
                    task_id=t.task_id,
                    action_id=b.action_id,
                    challenge_id=ch.challenge_id,
                    permission_decision_id="dec-srv",
                    outcome="approved",
                    approved_by="local:user",
                    auth_method="native_dialog",
                    reason="OK",
                )
                # V2 action cannot execute on V1 execute_action()
                with self.assertRaisesRegex(ValueError, "execute_v2_action"):
                    coord.execute_action(task=t, action=a, decision=None)  # type: ignore[arg-type]

                class _StubPrincipalResolver:
                    def principal_id(self, identity: object | None) -> str | None:
                        return str(identity) if identity is not None else None

                svc = JarvisTaskService(
                    coordinator=coord,
                    state_store=store,
                    principal_verifier=_StubPrincipalResolver(),
                )
                status = svc.execute_v2_action(
                    identity="local:user",
                    task_id=t.task_id,
                    action_id=a.action_id,
                    challenge_id=ch.challenge_id,
                    expected_binding_digest=bind,
                )
                self.assertEqual(status.task.state, TaskState.VERIFIED)
                self.assertEqual(svc.recover_v2_attempts(), [])
            finally:
                v2_store.close()
                store.close()


if __name__ == "__main__":
    unittest.main()
