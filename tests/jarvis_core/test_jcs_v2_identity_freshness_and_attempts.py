"""Milestones 6 & 7 tests: trusted V2 identity, observer verification, worker freshness, and 3-state attempts."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemoryEvidenceStore, InMemorySigningKeyProvider
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.adapters.windows_uia_interactor import UIInteractionError
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
from jarvis_core.contracts.attempt import AttemptLifecycleStage
from jarvis_core.contracts.common import FailureCategory, RiskClass
from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME, V2DigestEnvelope
from jarvis_core.contracts.jcs_v2_approval import (
    V2_CHALLENGE_VERSION,
    V2_HMAC_DECISION_VERSION,
    SqliteV2ApprovalStore,
    V2ApprovalChallenge,
    V2ApprovalDecisionPayload,
    V2ApprovalError,
    V2ApprovalLifetimePolicy,
    V2ChallengeState,
    build_v2_approval_binding_from_target,
    generate_v2_challenge_nonce,
    sign_v2_decision,
    utc_rfc3339,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.ui_interaction import (
    ResolvedWindowIdentity,
    UIInteractionOp,
    UIInteractionResult,
)
from jarvis_core.lifecycle.coordinator import TargetResolutionError
from jarvis_core.workers.protocol import IPC_PROTOCOL_VERSION, WorkerExecuteRequest
from jarvis_core.workers.supervisor import SupervisedWorkerExecutor, resolve_windows_ui_target
from jarvis_core.workers.windows_ui_worker import execute_v2_window_activate

_T0 = datetime(2026, 12, 14, 18, 0, 0, tzinfo=timezone.utc)


def _win(
    *,
    hwnd: str = "0x1a2b",
    pid: int = 1234,
    created: str | None = "2026-12-14T17:59:00.123456Z",
    exe: str = "notepad.exe",
    cls: str = "Notepad",
) -> ResolvedWindowIdentity:
    return ResolvedWindowIdentity(
        hwnd=hwnd,
        process_id=pid,
        process_created_at_utc=created,
        executable_name=exe,
        executable_path=rf"C:\Windows\System32\{exe}",
        title="Untitled - Notepad",
        class_name=cls,
        is_visible=True,
        is_enabled=True,
        resolved_at_utc="2026-12-14T18:00:00Z",
    )


class _StubInteractor:
    def __init__(self, win: ResolvedWindowIdentity | None = None, *, fail_resolve: bool = False) -> None:
        self._win = win or _win()
        self._fail_resolve = fail_resolve

    def resolve_window(self, ws: Any, timeout_ms: int = 4000) -> ResolvedWindowIdentity:
        if self._fail_resolve:
            raise UIInteractionError(
                stage="window_resolve",
                code="target_not_found",
                message="Window missing",
                category=FailureCategory.TARGET_NOT_FOUND,
            )
        return self._win

    def execute_interaction(self, req: Any) -> UIInteractionResult:
        return UIInteractionResult(
            op=UIInteractionOp.WINDOW_ACTIVATE,
            stage="window_activate",
            method_used="win32_set_foreground_window",
            worker_reported_success=True,
            elapsed_ms=2,
            bound_window=self._win,
        )


def _v2_target(token: str | None = None) -> TargetIdentity:
    return TargetIdentity(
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
        native_handle_token=token,
        version="1.0",
    )


def _v2_req() -> WorkerExecuteRequest:
    return WorkerExecuteRequest(
        protocol_version=IPC_PROTOCOL_VERSION,
        worker_id="wrk-1",
        attempt_id="att-1",
        task_id="task-1",
        action_id="act-1",
        operation="ui.window_activate",
        target_id="tgt-1",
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
        trace_id="tr-1",
    )


class _FakeClock:
    def __init__(self, step_s: float = 0.0) -> None:
        self.now = 100.0
        self.step_s = step_s
        self.calls = 0

    def __call__(self) -> float:
        self.calls += 1
        # Advance after resolution timestamp (call 2) so TTL check sees elapsed
        if self.calls >= 3:
            self.now += self.step_s
        return self.now


class TestMilestone6IdentityObserverAndFreshness(unittest.TestCase):
    def test_trusted_resolver_and_approval_binding_require_all_five_fields(self) -> None:
        resolved = resolve_windows_ui_target(_v2_target(), interactor=_StubInteractor(_win()))
        self.assertIsNotNone(resolved.native_handle_token)
        binding, env = build_v2_approval_binding_from_target(
            task_id="task-1",
            action_id="act-1",
            task_digest=V2DigestEnvelope(JCS_V2_SCHEME, "task", "sha256:" + ("a" * 64)),
            action_digest=V2DigestEnvelope(JCS_V2_SCHEME, "action", "sha256:" + ("b" * 64)),
            native_handle_token=resolved.native_handle_token,
        )
        self.assertEqual(env.digest_domain, "approval_binding")
        self.assertEqual(binding["authorized_target_identity"]["hwnd"], "0x1a2b")

        # Missing process_created_at_utc fails closed
        with self.assertRaises(TargetResolutionError):
            resolve_windows_ui_target(_v2_target(), interactor=_StubInteractor(_win(created=None)))

        # Synthetic supervisor resolution forbidden for V2 targets
        sup_exec = SupervisedWorkerExecutor(
            worker_cmd=[sys.executable, "-c", "pass"],
            preflight_ui_resolution=False,
        )
        with self.assertRaises(TargetResolutionError):
            sup_exec.resolve_target(_v2_target())

    def test_worker_revalidates_identity_and_enforces_monotonic_freshness_ttl(self) -> None:
        resolved = resolve_windows_ui_target(_v2_target(), interactor=_StubInteractor(_win()))
        tok = resolved.native_handle_token
        assert tok is not None

        # 1. Exact match within TTL succeeds
        ok = execute_v2_window_activate(
            _v2_req(),
            native_handle_token=tok,
            target_freshness_ttl_ms=5000,
            interactor=_StubInteractor(_win()),
            clock=_FakeClock(step_s=0.001),
        )
        self.assertTrue(ok["adapter_reported_success"], msg=ok)

        # 2. Boundary TTL (exact 5.0ms <= 5ms) passes; expired (6.0ms > 5ms) fails closed
        boundary_ok = execute_v2_window_activate(
            _v2_req(),
            native_handle_token=tok,
            target_freshness_ttl_ms=5,
            interactor=_StubInteractor(_win()),
            clock=_FakeClock(step_s=0.005),
        )
        self.assertTrue(boundary_ok["adapter_reported_success"], msg=boundary_ok)

        expired = execute_v2_window_activate(
            _v2_req(),
            native_handle_token=tok,
            target_freshness_ttl_ms=5,
            interactor=_StubInteractor(_win()),
            clock=_FakeClock(step_s=0.006),
        )
        self.assertFalse(expired["adapter_reported_success"])
        self.assertEqual(expired["failure"]["code"], "target_freshness_expired")

        # 3. Target replacement / mismatch on any field fails closed
        for bad_win in (
            _win(hwnd="0x9999"),
            _win(pid=9999),
            _win(created="2026-12-14T18:00:01Z"),
            _win(exe="evil.exe"),
            _win(cls="WrongClass"),
        ):
            res = execute_v2_window_activate(
                _v2_req(),
                native_handle_token=tok,
                target_freshness_ttl_ms=5000,
                interactor=_StubInteractor(bad_win),
            )
            self.assertFalse(res["adapter_reported_success"])
            self.assertEqual(res["failure"]["code"], "bound_identity_mismatch")

        # 4. Resolver failure fails closed
        res_nf = execute_v2_window_activate(
            _v2_req(),
            native_handle_token=tok,
            target_freshness_ttl_ms=5000,
            interactor=_StubInteractor(fail_resolve=True),
        )
        self.assertFalse(res_nf["adapter_reported_success"])
        self.assertEqual(res_nf["failure"]["code"], "target_not_found")

    def test_independent_observer_verifies_full_tuple_target_id_and_foreground_hwnd(self) -> None:
        resolved = resolve_windows_ui_target(_v2_target(), interactor=_StubInteractor(_win()))
        act = ActionRecord(
            action_id="act-1",
            task_id="task-1",
            sequence_index=0,
            operation="ui.window_activate",
            operation_version="1.0",
            target=resolved,
            arguments={"payload": {"require_visible": True}},
            risk_class=RiskClass.LOW,
            idempotency=IdempotencyClass.IDEMPOTENT,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="ui.window_foreground",
                    predicate_version="1.0",
                    target_id="tgt-1",
                    parameters={"expected": True},
                    required=True,
                    version="1.0",
                ),
            ),
            timeout_ms=5000,
            max_attempts=1,
            target_freshness_ttl_ms=5000,
            version="1.0",
            digest_scheme=JCS_V2_SCHEME,
        )

        def _make_obs(selected_win: dict, fg_hwnd: int) -> WindowsObserverAdapter:
            def _runner(_args: Any, _to: float) -> str:
                return json.dumps(
                    {
                        "status": "ok",
                        "completeness": "complete",
                        "observed_at_utc": "2026-12-14T18:00:01Z",
                        "selected_window": selected_win,
                    }
                )

            return WindowsObserverAdapter(
                evidence_store=InMemoryEvidenceStore(),
                runner=_runner,
                foreground_window_reader=lambda: fg_hwnd,
            )

        # Matching tuple + matching foreground HWND -> is_foreground True
        obs_ok = _make_obs(
            {
                "hwnd": "0x1a2b",
                "process_id": 1234,
                "process_created_at_utc": "2026-12-14T17:59:00.123456Z",
                "executable_name": "Notepad.exe",  # case-insensitive match
                "class_name": "Notepad",
            },
            0x1A2B,
        ).observe(task_id="task-1", action=act, attempt_id="att-1", trace_id="tr-1")
        self.assertTrue(obs_ok.structured_state["selected_window"]["is_foreground"])

        # Another window is foreground (even if selected_window claimed is_foreground=True) -> False
        obs_wrong_fg = _make_obs(
            {
                "hwnd": "0x1a2b",
                "process_id": 1234,
                "process_created_at_utc": "2026-12-14T17:59:00.123456Z",
                "executable_name": "notepad.exe",
                "class_name": "Notepad",
                "is_foreground": True,
            },
            0x9999,
        ).observe(task_id="task-1", action=act, attempt_id="att-1", trace_id="tr-1")
        self.assertFalse(obs_wrong_fg.structured_state["selected_window"]["is_foreground"])

        # Wrong target_id in expected_effects -> rejected
        act_bad_tid = ActionRecord(
            **{
                **{f: getattr(act, f) for f in act.__dataclass_fields__},  # type: ignore[attr-defined]
                "expected_effects": (replace(act.expected_effects[0], target_id="wrong-tgt"),),
                "v2_expected_effects_digest": None,
                "v2_action_digest": None,
            }
        )
        obs_bad_tid = _make_obs(
            {
                "hwnd": "0x1a2b",
                "process_id": 1234,
                "process_created_at_utc": "2026-12-14T17:59:00.123456Z",
                "executable_name": "notepad.exe",
                "class_name": "Notepad",
            },
            0x1A2B,
        ).observe(task_id="task-1", action=act_bad_tid, attempt_id="att-1", trace_id="tr-1")
        self.assertFalse(obs_bad_tid.structured_state["selected_window"]["is_foreground"])


class TestMilestone7AttemptAccountingAndRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = V2ApprovalLifetimePolicy()
        self.kp = InMemorySigningKeyProvider(b"test-v2-hmac-secret-key-32-bytes", key_id="k-v2-1")
        self.t_dig = V2DigestEnvelope(JCS_V2_SCHEME, "task", "sha256:" + ("a" * 64))
        self.a_dig = V2DigestEnvelope(JCS_V2_SCHEME, "action", "sha256:" + ("b" * 64))
        self.b_dig = V2DigestEnvelope(JCS_V2_SCHEME, "approval_binding", "sha256:" + ("c" * 64))

    def _approve(self, store: SqliteV2ApprovalStore, cid: str) -> V2ApprovalChallenge:
        ch = V2ApprovalChallenge(
            challenge_version=V2_CHALLENGE_VERSION,
            challenge_id=cid,
            proposal_id="prop-1",
            task_id="task-1",
            action_id="act-1",
            task_digest=self.t_dig,
            action_digest=self.a_dig,
            approval_binding_digest=self.b_dig,
            principal_id="S-1-5-21-1-2-3-1002",
            nonce=generate_v2_challenge_nonce(),
            created_at_utc=utc_rfc3339(_T0),
            expires_at_utc=utc_rfc3339(_T0 + timedelta(seconds=120)),
            state=V2ChallengeState.PENDING,
        )
        store.create_challenge(ch, policy=self.policy)
        dec = V2ApprovalDecisionPayload(
            decision_version=V2_HMAC_DECISION_VERSION,
            permission_decision_id=f"pd-{cid}",
            permission_request_id=f"pr-{cid}",
            challenge_id=cid,
            challenge_nonce=ch.nonce,
            task_id=ch.task_id,
            action_id=ch.action_id,
            outcome="approved",
            approval_binding_digest=ch.approval_binding_digest.digest,
            approving_principal=ch.principal_id,
            principal_authenticated=True,
            approval_method="native_dialog",
            decided_at_utc=utc_rfc3339(_T0 + timedelta(seconds=5)),
            expires_at_utc=ch.expires_at_utc,
            one_time=True,
            max_uses=1,
            reauth_verified=True,
            key_id="k-v2-1",
        )
        _, sig = sign_v2_decision(dec, key_provider=self.kp)
        store.record_decision(
            payload=dec,
            signature=sig,
            key_provider=self.kp,
            policy=self.policy,
            now_utc=_T0 + timedelta(seconds=10),
        )
        return ch

    def test_crashes_at_every_transition_and_idempotent_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "att.db"
            store = SqliteV2ApprovalStore(db)
            try:
                ch1 = self._approve(store, "ch-1")

                # 1. Crash before AUTHORIZED_ATTEMPT_COMMITTED -> rolls back, challenge remains APPROVED
                with self.assertRaises(V2ApprovalError):
                    store.commit_authorized_attempt(
                        attempt_id="att-1",
                        challenge_id=ch1.challenge_id,
                        max_attempts=2,
                        expected_task_digest=self.t_dig,
                        expected_action_digest=self.a_dig,
                        expected_binding_digest=self.b_dig,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=15),
                        _fail_before_commit=True,
                    )
                self.assertEqual(store.get_challenge("ch-1").state, V2ChallengeState.APPROVED)  # type: ignore[union-attr]
                self.assertIsNone(store.get_attempt_lifecycle("att-1"))

                # 2. Commit AUTHORIZED_ATTEMPT_COMMITTED, then crash before WORKER_DISPATCHED commit
                rec1 = store.commit_authorized_attempt(
                    attempt_id="att-1",
                    challenge_id=ch1.challenge_id,
                    max_attempts=2,
                    expected_task_digest=self.t_dig,
                    expected_action_digest=self.a_dig,
                    expected_binding_digest=self.b_dig,
                    key_provider=self.kp,
                    policy=self.policy,
                    now_utc=_T0 + timedelta(seconds=16),
                )
                self.assertEqual(rec1.stage, AttemptLifecycleStage.AUTHORIZED_ATTEMPT_COMMITTED)
                with self.assertRaises(V2ApprovalError):
                    store.mark_worker_dispatched("att-1", worker_pid=5555, _fail_before_commit=True)

                # Restart & recover -> indeterminate_pre_dispatch, consumed approval NOT restored
                store.close()
                store2 = SqliteV2ApprovalStore(db)
                try:
                    recov = store2.recover_incomplete_attempts(now_utc=_T0 + timedelta(seconds=20))
                    self.assertEqual(len(recov), 1)
                    self.assertEqual(recov[0].stage, AttemptLifecycleStage.ATTEMPT_TERMINAL)
                    self.assertEqual(recov[0].terminal_outcome, "indeterminate_pre_dispatch")
                    self.assertEqual(store2.get_challenge("ch-1").state, V2ChallengeState.CONSUMED)  # type: ignore[union-attr]
                    # Idempotent second recovery
                    self.assertEqual(store2.recover_incomplete_attempts(), [])

                    # Retry requires fresh approval (reusing ch-1 rejected)
                    with self.assertRaises(V2ApprovalError):
                        store2.commit_authorized_attempt(
                            attempt_id="att-retry-bad",
                            challenge_id="ch-1",
                            max_attempts=2,
                            expected_task_digest=self.t_dig,
                            expected_action_digest=self.a_dig,
                            expected_binding_digest=self.b_dig,
                            key_provider=self.kp,
                            policy=self.policy,
                            now_utc=_T0 + timedelta(seconds=22),
                        )

                    # Fresh approval ch-2 allows attempt 2 -> WORKER_DISPATCHED -> crash -> indeterminate_post_dispatch
                    ch2 = self._approve(store2, "ch-2")
                    store2.commit_authorized_attempt(
                        attempt_id="att-2",
                        challenge_id=ch2.challenge_id,
                        max_attempts=2,
                        expected_task_digest=self.t_dig,
                        expected_action_digest=self.a_dig,
                        expected_binding_digest=self.b_dig,
                        key_provider=self.kp,
                        policy=self.policy,
                        now_utc=_T0 + timedelta(seconds=23),
                    )
                    d_rec = store2.mark_worker_dispatched("att-2", worker_pid=7777)
                    self.assertEqual(d_rec.stage, AttemptLifecycleStage.WORKER_DISPATCHED)

                    with self.assertRaises(V2ApprovalError):
                        store2.mark_attempt_terminal(
                            "att-2", terminal_outcome="success", _fail_before_commit=True
                        )
                    recov2 = store2.recover_incomplete_attempts(now_utc=_T0 + timedelta(seconds=25))
                    self.assertEqual(len(recov2), 1)
                    self.assertEqual(recov2[0].terminal_outcome, "indeterminate_post_dispatch")

                    # max_attempts=2 exhausted -> even a 3rd fresh approval cannot start att-3
                    ch3 = self._approve(store2, "ch-3")
                    with self.assertRaises(V2ApprovalError):
                        store2.commit_authorized_attempt(
                            attempt_id="att-3",
                            challenge_id=ch3.challenge_id,
                            max_attempts=2,
                            expected_task_digest=self.t_dig,
                            expected_action_digest=self.a_dig,
                            expected_binding_digest=self.b_dig,
                            key_provider=self.kp,
                            policy=self.policy,
                            now_utc=_T0 + timedelta(seconds=26),
                        )
                finally:
                    store2.close()
            except Exception:
                store.close()
                raise

    def test_concurrent_authorization_consumption_only_one_attempt_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SqliteV2ApprovalStore(Path(tmpdir) / "race.db")
            try:
                ch = self._approve(store, "ch-race")
                winners: list[str] = []
                errors: list[Exception] = []
                lock = threading.Lock()

                def _race(i: int) -> None:
                    try:
                        store.commit_authorized_attempt(
                            attempt_id=f"att-r-{i}",
                            challenge_id=ch.challenge_id,
                            max_attempts=3,
                            expected_task_digest=self.t_dig,
                            expected_action_digest=self.a_dig,
                            expected_binding_digest=self.b_dig,
                            key_provider=self.kp,
                            policy=self.policy,
                            now_utc=_T0 + timedelta(seconds=15),
                        )
                        with lock:
                            winners.append(f"att-r-{i}")
                    except V2ApprovalError as exc:
                        with lock:
                            errors.append(exc)

                threads = [threading.Thread(target=_race, args=(i,)) for i in range(6)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5.0)
                self.assertEqual(len(winners), 1)
                self.assertEqual(len(errors), 5)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
