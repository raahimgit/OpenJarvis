"""Regression tests for execution timeout, recovery isolation, managed HMAC keys, and risk limits."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import (
    FakeDesktopAdapter,
    FakeIndependentObserver,
    FakeWorldState,
    InMemoryApprovalProvider,
    InMemoryEvidenceStore,
    InMemorySigningKeyProvider,
    InMemoryTaskStateStore,
)
from jarvis_core.audit.outbox import AuditPersistenceError, InMemoryAuditOutbox
from jarvis_core.contracts.action import (
    ActionRecord,
    ActionState,
    ExpectedEffect,
    IdempotencyClass,
)
from jarvis_core.contracts.common import FailureCategory, RiskClass
from jarvis_core.contracts.permission import PermissionDecision
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine, sign_decision
from jarvis_core.lifecycle.recovery import StaleReconciliationError
from jarvis_core.persistence.sqlite_store import (
    SqliteApprovalProvider,
    SqliteJarvisStore,
)

KEY_1 = b"jarvis-core-key-1-secret-32bytes"
KEY_2 = b"jarvis-core-key-2-secret-32bytes"


def _future_iso(seconds: int = 60) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _make_action(
    *,
    task_id: str = "t-1",
    action_id: str = "a-1",
    path: str = "/tmp/hardening.txt",
    timeout_ms: int = 5000,
    risk: RiskClass = RiskClass.HIGH,
    idempotency: IdempotencyClass = IdempotencyClass.NON_IDEMPOTENT,
    max_attempts: int = 2,
) -> ActionRecord:
    content = "hardened"
    digest = f"sha256:{hashlib.sha256(content.encode('utf-8')).hexdigest()}"
    target = TargetIdentity(
        target_id=f"tgt-{action_id}",
        adapter_namespace="fake",
        strategy=LocatorStrategy.FILESYSTEM_PATH,
        semantic_locator={"path": path},
    )
    return ActionRecord(
        action_id=action_id,
        task_id=task_id,
        sequence_index=0,
        operation="fs.write",
        target=target,
        arguments={"content": content},
        risk_class=risk,
        idempotency=idempotency,
        timeout_ms=timeout_ms,
        max_attempts=max_attempts,
        expected_effects=(
            ExpectedEffect(
                effect_id="eff-1",
                predicate_id="fs.content_sha256_equals",
                predicate_version="1.0",
                target_id=target.target_id,
                parameters={"sha256": digest},
            ),
        ),
        trace_id=f"trace-{task_id}",
    )


class TestExecutionTimeoutHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.world = FakeWorldState()
        self.ev = InMemoryEvidenceStore()
        self.st = InMemoryTaskStateStore()
        self.outbox = InMemoryAuditOutbox()
        self.adapter = FakeDesktopAdapter(self.world)
        self.observer = FakeIndependentObserver(self.world, self.ev)
        self.key_provider = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        self.approval_provider = InMemoryApprovalProvider(key_provider=self.key_provider)
        self.policy = ApprovalPolicyEngine(key_provider=self.key_provider)
        self.coord = JarvisCoordinator(
            executor=self.adapter,
            observer=self.observer,
            approval_provider=self.approval_provider,
            evidence_store=self.ev,
            state_store=self.st,
            audit_outbox=self.outbox,
            policy_engine=self.policy,
        )

    def test_completes_before_timeout(self) -> None:
        self.adapter.simulate_delay_seconds = 0.01
        act = _make_action(timeout_ms=1000)
        task = self.coord.propose_task(
            task_id="t-1",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Fast",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act, _ = self.coord.execute_action(task=task, action=act, decision=dec)
        self.assertEqual(act.state, ActionState.VERIFIED)

    def test_timeout_late_completion_blocks_duplicate_and_reconciles(self) -> None:
        gate = threading.Event()
        late_done = threading.Event()
        self.adapter.execution_gate = gate
        self.adapter.apply_before_delay = True
        self.adapter.late_completion_event = late_done
        self.adapter.allow_cancel = False

        act = _make_action(
            timeout_ms=50,
            idempotency=IdempotencyClass.IDEMPOTENT,  # Even IDEMPOTENT must block while unresolved!
            max_attempts=3,
        )
        task = self.coord.propose_task(
            task_id="t-1",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Timeout",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act_to, att_to = self.coord.execute_action(task=task, action=act, decision=dec)

        self.assertEqual(act_to.state, ActionState.RECONCILIATION_REQUIRED)
        self.assertEqual(att_to.state.value, "reconciliation_required")
        self.assertIsNotNone(att_to.cancellation_requested_at_utc)
        assert att_to.failure is not None
        self.assertEqual(att_to.failure.code, "execution_timeout")
        self.assertFalse(att_to.failure.details["cancellation_confirmed"])

        # Duplicate execution blocked while attempt is RECONCILIATION_REQUIRED
        act_auth_again = replace(act_to, state=ActionState.AUTHORIZED)
        with self.assertRaises(ValueError):
            self.coord.execute_action(task=task, action=act_auth_again, decision=dec)

        # Reconcile -> effect was applied before delay -> VERIFIED
        act_rec, _ = self.coord.reconcile_attempt(
            task=task, action=act_to, attempt=att_to
        )
        self.assertEqual(act_rec.state, ActionState.VERIFIED)

        # Unblock late worker thread and verify reconciled state is NOT overwritten
        gate.set()
        self.assertTrue(late_done.wait(timeout=2.0))
        self.assertEqual(self.st.get_action("a-1").state, ActionState.VERIFIED)  # type: ignore[union-attr]
        self.assertEqual(self.st.get_attempt(att_to.attempt_id).state.value, "reported_success")  # type: ignore[union-attr]


class TestRecoveryTransactionIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "recovery_iso.db"
        self.store = SqliteJarvisStore(self.db_path)
        self.world = FakeWorldState()
        self.adapter = FakeDesktopAdapter(self.world)
        self.key_provider = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        self.provider = SqliteApprovalProvider(self.store, key_provider=self.key_provider)
        self.policy = ApprovalPolicyEngine(key_provider=self.key_provider)

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def test_observer_runs_outside_sqlite_write_lock_and_rejects_stale_state(self) -> None:
        obs_started = threading.Event()
        allow_obs_finish = threading.Event()
        observed_in_tx: list[bool] = []
        base_observer = FakeIndependentObserver(self.world, self.store)  # type: ignore[arg-type]

        class BlockingObserver:
            observer_id = base_observer.observer_id
            observer_trust = base_observer.observer_trust

            def __init__(self, store_ref: SqliteJarvisStore) -> None:
                self._store = store_ref

            def observe(self, **kwargs):
                observed_in_tx.append(self._store._conn.in_transaction or self._store._tx_depth > 0)
                obs_started.set()
                allow_obs_finish.wait(timeout=3.0)
                return base_observer.observe(**kwargs)

        coord = JarvisCoordinator(
            executor=self.adapter,
            observer=BlockingObserver(self.store),  # type: ignore[arg-type]
            approval_provider=self.provider,
            evidence_store=self.store,
            state_store=self.store,
            audit_outbox=self.store,
            policy_engine=self.policy,
        )
        self.adapter.crash_after_apply = True
        act = _make_action(task_id="t-iso", action_id="a-iso")
        task = coord.propose_task(
            task_id="t-iso",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Iso",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act, att = coord.execute_action(task=task, action=act, decision=dec)

        # Case 1: Another writer commits an unrelated task while observer is blocked
        def concurrent_writer() -> None:
            self.assertTrue(obs_started.wait(timeout=2.0))
            coord.propose_task(
                task_id="t-other",
                correlation_id="c2",
                trace_id="tr2",
                goal_summary="Other",
                initiated_by="u",
                actions=[_make_action(task_id="t-other", action_id="a-other")],
            )
            allow_obs_finish.set()

        th = threading.Thread(target=concurrent_writer)
        th.start()
        act_rec, _ = coord.reconcile_attempt(task=task, action=act, attempt=att)
        th.join()
        self.assertEqual(observed_in_tx, [False])
        self.assertEqual(act_rec.state, ActionState.VERIFIED)
        self.assertIsNotNone(self.store.get_task("t-other"))

        # Case 2: State changes during observation -> StaleReconciliationError & nothing saved
        obs_started.clear()
        allow_obs_finish.clear()
        act2 = _make_action(task_id="t-stale-rec", action_id="a-stale-rec")
        t2 = coord.propose_task(
            task_id="t-stale-rec",
            correlation_id="c3",
            trace_id="tr3",
            goal_summary="Stale rec",
            initiated_by="u",
            actions=[act2],
        )
        act2, dec2, _ = coord.authorize_action(
            task=t2, action=act2, reason="r", expires_at_utc=_future_iso()
        )
        assert dec2 is not None
        act2, att2 = coord.execute_action(task=t2, action=act2, decision=dec2)

        def mutate_during_obs() -> None:
            self.assertTrue(obs_started.wait(timeout=2.0))
            with self.store.transaction():
                self.store.save_action(replace(act2, state=ActionState.FAILED))
            allow_obs_finish.set()

        th2 = threading.Thread(target=mutate_during_obs)
        th2.start()
        with self.assertRaises(StaleReconciliationError):
            coord.reconcile_attempt(task=t2, action=act2, attempt=att2)
        th2.join()
        self.assertEqual(self.store.get_action("a-stale-rec").state, ActionState.FAILED)  # type: ignore[union-attr]

    def test_reconcile_audit_failure_rolls_back_atomically(self) -> None:
        base_observer = FakeIndependentObserver(self.world, self.store)  # type: ignore[arg-type]
        coord = JarvisCoordinator(
            executor=self.adapter,
            observer=base_observer,
            approval_provider=self.provider,
            evidence_store=self.store,
            state_store=self.store,
            audit_outbox=self.store,
            policy_engine=self.policy,
        )
        self.adapter.crash_after_apply = True
        act = _make_action(task_id="t-rec-rb", action_id="a-rec-rb")
        t = coord.propose_task(
            task_id="t-rec-rb",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Rec RB",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act, att = coord.execute_action(task=t, action=act, decision=dec)

        self.store.fail_on_audit_append = True
        with self.assertRaises(AuditPersistenceError):
            coord.reconcile_attempt(task=t, action=act, attempt=att)
        self.store.fail_on_audit_append = False
        self.assertEqual(
            self.store.get_action("a-rec-rb").state,  # type: ignore[union-attr]
            ActionState.RECONCILIATION_REQUIRED,
        )


class TestManagedHmacKeyLifecycleAndRiskLimits(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "keys.db"
        self.world = FakeWorldState()
        self.adapter = FakeDesktopAdapter(self.world)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_key_rotation_restart_missing_mismatched_revoked_and_no_plaintext(self) -> None:
        kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        store1 = SqliteJarvisStore(self.db_path)
        prov1 = SqliteApprovalProvider(store1, key_provider=kp)
        obs1 = FakeIndependentObserver(self.world, store1)  # type: ignore[arg-type]
        pol1 = ApprovalPolicyEngine(key_provider=kp)
        coord1 = JarvisCoordinator(
            executor=self.adapter,
            observer=obs1,
            approval_provider=prov1,
            evidence_store=store1,
            state_store=store1,
            audit_outbox=store1,
            policy_engine=pol1,
        )
        act = _make_action(task_id="t-key", action_id="a-key")
        t = coord1.propose_task(
            task_id="t-key",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Keys",
            initiated_by="u",
            actions=[act],
        )
        act_auth, dec1, _ = coord1.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec1 is not None
        self.assertEqual(dec1.key_id, "k1")

        # Verify no plaintext secret is stored in SQLite permission_decisions
        raw_row = store1._conn.execute(
            "SELECT payload_json FROM permission_decisions WHERE permission_decision_id = ?",
            (dec1.permission_decision_id,),
        ).fetchone()[0]
        self.assertNotIn(KEY_1.decode("utf-8"), raw_row)
        store1.close()

        # Rotate key (k1 -> retired, k2 -> active) and reopen DB
        kp.rotate_key(KEY_2, new_key_id="k2")
        store2 = SqliteJarvisStore(self.db_path)
        try:
            prov2 = SqliteApprovalProvider(store2, key_provider=kp)
            pol2 = ApprovalPolicyEngine(key_provider=kp)
            coord2 = JarvisCoordinator(
                executor=self.adapter,
                observer=FakeIndependentObserver(self.world, store2),  # type: ignore[arg-type]
                approval_provider=prov2,
                evidence_store=store2,
                state_store=store2,
                audit_outbox=store2,
                policy_engine=pol2,
            )
            # Old k1 decision still verifies via historical retired key
            dec1_db = store2.get_permission_decision(dec1.permission_decision_id)
            assert dec1_db is not None
            self.assertIsNone(pol2.validate_decision(action=act_auth, decision=dec1_db))

            # New approval uses active key k2
            act_b = _make_action(task_id="t-k2", action_id="a-k2")
            t_b = coord2.propose_task(
                task_id="t-k2",
                correlation_id="c2",
                trace_id="tr2",
                goal_summary="K2",
                initiated_by="u",
                actions=[act_b],
            )
            _, dec2, _ = coord2.authorize_action(
                task=t_b, action=act_b, reason="r2", expires_at_utc=_future_iso()
            )
            assert dec2 is not None
            self.assertEqual(dec2.key_id, "k2")

            # Revoked key fails closed
            kp.revoke_key("k1")
            err_rev = pol2.validate_decision(action=act_auth, decision=dec1_db)
            assert err_rev is not None
            self.assertEqual(err_rev.category, FailureCategory.APPROVAL_REVOKED)

            # Missing key fails closed
            kp_missing = InMemorySigningKeyProvider(KEY_2, key_id="k2")
            err_miss = ApprovalPolicyEngine(key_provider=kp_missing).validate_decision(
                action=act_auth, decision=dec1_db
            )
            assert err_miss is not None
            self.assertEqual(err_miss.category, FailureCategory.APPROVAL_INVALID_SIGNATURE)

            # Mismatched secret for k1 fails closed
            kp_wrong = InMemorySigningKeyProvider(b"wrong-secret-key-32-bytes-long!!", key_id="k1")
            err_wrong = ApprovalPolicyEngine(key_provider=kp_wrong).validate_decision(
                action=act_auth, decision=dec1_db
            )
            assert err_wrong is not None
            self.assertEqual(err_wrong.category, FailureCategory.APPROVAL_INVALID_SIGNATURE)

            # Corrupted / raising key-provider response fails closed without leaking secret
            class BrokenKeyProvider:
                def get_active_signing_key(self):
                    raise RuntimeError("vault offline")

                def get_verification_key(self, key_id: str):
                    return "not-a-key-material"

            err_corr = ApprovalPolicyEngine(key_provider=BrokenKeyProvider()).validate_decision(  # type: ignore[arg-type]
                action=act_auth, decision=dec1_db
            )
            assert err_corr is not None
            self.assertEqual(err_corr.code, "missing_or_corrupted_verification_key")
        finally:
            store2.close()

    def test_risk_specific_ttl_max_uses_and_missing_config_limits(self) -> None:
        kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        pol = ApprovalPolicyEngine(key_provider=kp)
        act_high = _make_action(risk=RiskClass.HIGH)

        # 1. TTL within HIGH limit (<= 120s) succeeds
        req_ok = pol.build_request(
            permission_request_id="r1",
            action=act_high,
            reason="ok",
            expires_at_utc=_future_iso(90),
        )
        self.assertTrue(req_ok.scope.one_time)

        # 2. TTL exceeding HIGH limit (> 120s) rejected at build_request & validate_decision
        with self.assertRaises(ValueError):
            pol.build_request(
                permission_request_id="r2",
                action=act_high,
                reason="too long",
                expires_at_utc=_future_iso(600),
            )

        dec_too_long = sign_decision(
            PermissionDecision(
                permission_decision_id="pdec-long",
                permission_request_id="r2",
                task_id=act_high.task_id,
                action_id=act_high.action_id,
                outcome=req_ok.scope.one_time and __import__("jarvis_core.contracts.permission", fromlist=["ApprovalOutcome"]).ApprovalOutcome.APPROVED,
                bound_plan_digest=act_high.compute_plan_digest(),
                approving_principal="user:local",
                principal_authenticated=True,
                approval_method=__import__("jarvis_core.contracts.permission", fromlist=["ApprovalMethod"]).ApprovalMethod.INTERACTIVE_USER,
                decided_at_utc=_future_iso(0),
                expires_at_utc=_future_iso(600),
                one_time=True,
                max_uses=1,
                key_id="k1",
            ),
            KEY_1,
            key_id="k1",
        )
        err_ttl = pol.validate_decision(action=act_high, decision=dec_too_long)
        assert err_ttl is not None
        self.assertEqual(err_ttl.code, "ttl_exceeds_risk_limit")

        # 3. max_uses > 1 rejected for HIGH
        with self.assertRaises(ValueError):
            pol.build_request(
                permission_request_id="r3",
                action=act_high,
                reason="multi",
                expires_at_utc=_future_iso(60),
                requested_max_uses=2,
            )

        # 4. Missing risk configuration fails closed
        pol_empty = ApprovalPolicyEngine(key_provider=kp, risk_limits={})
        dec_valid = InMemoryApprovalProvider(key_provider=kp).request_approval(req_ok)
        err_miss = pol_empty.validate_decision(action=act_high, decision=dec_valid)
        assert err_miss is not None
        self.assertEqual(err_miss.code, "missing_risk_configuration")


if __name__ == "__main__":
    unittest.main()
