"""Tests for durable SQLite authorization grants, decisions, and evidence persistence."""

from __future__ import annotations

import hashlib
import sqlite3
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
)
from jarvis_core.audit.outbox import AuditPersistenceError
from jarvis_core.contracts.action import ActionRecord, ActionState, ExpectedEffect
from jarvis_core.contracts.common import (
    EvidenceSourceTrust,
    FailureCategory,
    FailureRecord,
    RiskClass,
    SensitivityClass,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.contracts.verification import VerificationOutcome
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine, sign_decision
from jarvis_core.lifecycle.predicates import TrustedPredicateRegistry
from jarvis_core.persistence.sqlite_store import (
    SqliteApprovalProvider,
    SqliteJarvisStore,
    StatePersistenceError,
)

SIGNING_KEY = b"jarvis-core-durable-auth-key-32b"


def _future_iso(seconds: int = 120) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _past_iso(seconds: int = 10) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


def _make_action(*, task_id: str, action_id: str, path: str = "/tmp/dur.txt") -> ActionRecord:
    content = "durable payload"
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
        risk_class=RiskClass.HIGH,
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


class TestSqliteAuthAndEvidencePersistence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "jarvis_durable.db"
        self.world = FakeWorldState()
        self.adapter = FakeDesktopAdapter(self.world)
        self.policy_engine = ApprovalPolicyEngine(SIGNING_KEY)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _open_stack(self) -> tuple[SqliteJarvisStore, SqliteApprovalProvider, JarvisCoordinator]:
        store = SqliteJarvisStore(self.db_path)
        provider = SqliteApprovalProvider(store, signing_key=SIGNING_KEY)
        observer = FakeIndependentObserver(self.world, store)  # type: ignore[arg-type]
        coord = JarvisCoordinator(
            executor=self.adapter,
            observer=observer,
            approval_provider=provider,
            evidence_store=store,
            state_store=store,
            audit_outbox=store,
            policy_engine=self.policy_engine,
        )
        return store, provider, coord

    def test_approval_issuance_consumption_and_reuse_prevention_across_reopen(self) -> None:
        store, provider, coord = self._open_stack()
        act = _make_action(task_id="t-1", action_id="a-1")
        task = coord.propose_task(
            task_id="t-1",
            correlation_id="c1",
            trace_id="tr1",
            goal_summary="Durable auth",
            initiated_by="u",
            actions=[act],
        )
        act_auth, dec, err = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        self.assertIsNone(err)
        assert dec is not None
        store.close()

        # Reopen 1: issued decision & grant survive restart
        store2, provider2, coord2 = self._open_stack()
        try:
            dec_db = store2.get_permission_decision(dec.permission_decision_id)
            assert dec_db is not None
            self.assertEqual(dec_db.hmac_signature, dec.hmac_signature)
            g_db = provider2.get_grant_state(dec.permission_decision_id)
            assert g_db is not None
            self.assertEqual(g_db.uses_remaining, 1)

            act_stored = store2.get_action("a-1")
            task_stored = store2.get_task("t-1")
            assert act_stored is not None and task_stored is not None
            act_done, att_done = coord2.execute_action(
                task=task_stored, action=act_stored, decision=dec_db
            )
            self.assertEqual(act_done.state, ActionState.VERIFIED)
            self.assertEqual(coord2.aggregate_task_state(task_stored).state, TaskState.VERIFIED)
        finally:
            store2.close()

        # Reopen 2: consumed approval cannot be reused after restart
        store3, provider3, coord3 = self._open_stack()
        try:
            g3 = provider3.get_grant_state(dec.permission_decision_id)
            assert g3 is not None
            self.assertEqual(g3.uses_remaining, 0)
            self.assertEqual(g3.consumed_attempt_ids, (att_done.attempt_id,))

            act_replayed = replace(
                store3.get_action("a-1"),  # type: ignore[arg-type]
                state=ActionState.AUTHORIZED,
                max_attempts=2,
            )
            task3 = store3.get_task("t-1")
            assert task3 is not None
            act_blk, att_blk = coord3.execute_action(
                task=task3, action=act_replayed, decision=dec
            )
            self.assertEqual(act_blk.state, ActionState.FAILED)
            assert att_blk.failure is not None
            self.assertEqual(att_blk.failure.category, FailureCategory.APPROVAL_ALREADY_CONSUMED)
        finally:
            store3.close()

    def test_revocation_and_expiry_persist_across_reopen(self) -> None:
        # 1. Revocation persists across reopen
        store, provider, coord = self._open_stack()
        act = _make_action(task_id="t-rev", action_id="a-rev")
        task = coord.propose_task(
            task_id="t-rev",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Revoke",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        provider.revoke(dec.permission_decision_id, reason="user_cancelled")
        store.close()

        store2, provider2, coord2 = self._open_stack()
        try:
            g2 = provider2.get_grant_state(dec.permission_decision_id)
            assert g2 is not None
            self.assertIsNotNone(g2.revoked_at_utc)
            self.assertEqual(g2.revocation_reason, "user_cancelled")
            act2 = store2.get_action("a-rev")
            t2 = store2.get_task("t-rev")
            assert act2 is not None and t2 is not None
            act_res, att_res = coord2.execute_action(task=t2, action=act2, decision=dec)
            self.assertEqual(act_res.state, ActionState.FAILED)
            assert att_res.failure is not None
            self.assertEqual(att_res.failure.category, FailureCategory.APPROVAL_REVOKED)
        finally:
            store2.close()

        # 2. Expiry persists across reopen
        store3, _, coord3 = self._open_stack()
        try:
            act_e = _make_action(task_id="t-exp", action_id="a-exp")
            t_e = coord3.propose_task(
                task_id="t-exp",
                correlation_id="c",
                trace_id="tr",
                goal_summary="Exp",
                initiated_by="u",
                actions=[act_e],
            )
            req = self.policy_engine.build_request(
                permission_request_id="preq-exp",
                action=act_e,
                reason="r",
                expires_at_utc=_past_iso(5),
            )
            dec_e = sign_decision(
                replace(
                    SqliteApprovalProvider(store3, signing_key=SIGNING_KEY).request_approval(req),
                    expires_at_utc=_past_iso(5),
                ),
                SIGNING_KEY,
            )
            # Store expired decision & grant directly, then reopen
            from jarvis_core.contracts.permission import PermissionGrantState

            dec_e2 = replace(dec_e, permission_decision_id="pdec-expired-db")
            dec_e2 = sign_decision(dec_e2, SIGNING_KEY)
            store3.save_permission_decision(
                dec_e2,
                PermissionGrantState(
                    permission_decision_id=dec_e2.permission_decision_id,
                    uses_remaining=1,
                ),
            )
            store3.save_action(
                replace(
                    act_e,
                    state=ActionState.AUTHORIZED,
                    active_permission_decision_id=dec_e2.permission_decision_id,
                )
            )
        finally:
            store3.close()

        store4, _, coord4 = self._open_stack()
        try:
            act4 = store4.get_action("a-exp")
            t4 = store4.get_task("t-exp")
            dec4 = store4.get_permission_decision("pdec-expired-db")
            assert act4 is not None and t4 is not None and dec4 is not None
            act_res, att_res = coord4.execute_action(task=t4, action=act4, decision=dec4)
            self.assertEqual(act_res.state, ActionState.FAILED)
            assert att_res.failure is not None
            self.assertEqual(att_res.failure.category, FailureCategory.APPROVAL_EXPIRED)
        finally:
            store4.close()

    def test_superseded_decision_rejected_across_reopen(self) -> None:
        store, _, coord = self._open_stack()
        act = _make_action(task_id="t-sup", action_id="a-sup")
        task = coord.propose_task(
            task_id="t-sup",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Sup",
            initiated_by="u",
            actions=[act],
        )
        act1, dec1, _ = coord.authorize_action(
            task=task, action=act, reason="r1", expires_at_utc=_future_iso()
        )
        assert dec1 is not None
        coord._fail_before_consume(
            task=task,
            action=act1,
            decision=dec1,
            failure=FailureRecord(
                category=FailureCategory.TARGET_STALE,
                code="stale",
                message="stale",
                retryable=True,
                requires_reconciliation=False,
            ),
            event_type="action_pre_execution_rejected",
        )
        store.close()

        # Reopen and reauthorize with dec2
        store2, _, coord2 = self._open_stack()
        try:
            act_p = store2.get_action("a-sup")
            t_p = store2.get_task("t-sup")
            assert act_p is not None and t_p is not None
            self.assertIsNone(act_p.active_permission_decision_id)
            act2, dec2, _ = coord2.authorize_action(
                task=t_p, action=act_p, reason="r2", expires_at_utc=_future_iso()
            )
            assert dec2 is not None
        finally:
            store2.close()

        # Reopen again: dec1 must fail, dec2 must succeed
        store3, _, coord3 = self._open_stack()
        try:
            act3 = store3.get_action("a-sup")
            t3 = store3.get_task("t-sup")
            assert act3 is not None and t3 is not None
            act_stale, att_stale = coord3.execute_action(task=t3, action=act3, decision=dec1)
            self.assertEqual(act_stale.state, ActionState.AUTHORIZED)
            assert att_stale.failure is not None
            self.assertEqual(att_stale.failure.code, "superseded_or_inactive_decision")

            act_ok, _ = coord3.execute_action(task=t3, action=act_stale, decision=dec2)
            self.assertEqual(act_ok.state, ActionState.VERIFIED)
        finally:
            store3.close()

    def test_missing_or_corrupted_grant_state_fails_closed(self) -> None:
        store, _, coord = self._open_stack()
        act = _make_action(task_id="t-cor", action_id="a-cor")
        task = coord.propose_task(
            task_id="t-cor",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Corrupt",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        # Corrupt grant payload_json directly in SQLite
        with store.transaction():
            store._conn.execute(
                "UPDATE permission_grants SET payload_json = ? WHERE permission_decision_id = ?",
                ("{corrupted", dec.permission_decision_id),
            )
        act_res, att_res = coord.execute_action(task=task, action=act, decision=dec)
        self.assertEqual(act_res.state, ActionState.FAILED)
        assert att_res.failure is not None
        self.assertEqual(att_res.failure.code, "corrupted_grant_state")
        store.close()

    def test_evidence_storage_reopen_and_hash_mismatch_rejection(self) -> None:
        store = SqliteJarvisStore(self.db_path)
        ref = store.put(
            b'{"hello":"world"}',
            media_type="application/json",
            source_identity="windows.uia.observer:1.0",
            source_trust=EvidenceSourceTrust.INDEPENDENT_TRUSTED,
            sensitivity=SensitivityClass.INTERNAL,
        )
        store.close()

        # Reopen and retrieve exact bytes
        store2 = SqliteJarvisStore(self.db_path)
        try:
            ref2 = store2.get_evidence_ref(ref.evidence_id)
            self.assertEqual(ref2, ref)
            self.assertEqual(store2.get(ref), b'{"hello":"world"}')

            # Tamper blob bytes directly in SQLite -> rejected on read
            with store2.transaction():
                store2._conn.execute(
                    "UPDATE evidence_blobs SET payload_blob = ? WHERE evidence_id = ?",
                    (sqlite3.Binary(b'{"hello":"EVIL!"}'), ref.evidence_id),
                )
            with self.assertRaises(ValueError):
                store2.get(ref)
        finally:
            store2.close()

    def test_failed_transaction_rolls_back_auth_evidence_and_audit(self) -> None:
        store, provider, coord = self._open_stack()
        act = _make_action(task_id="t-rb", action_id="a-rb")
        task = coord.propose_task(
            task_id="t-rb",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Rollback",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None

        # Fail audit during execute_action step 12 (shared with consume_atomically!)
        store.fail_on_audit_append = True
        with self.assertRaises(AuditPersistenceError):
            coord.execute_action(task=task, action=act, decision=dec)
        store.fail_on_audit_append = False
        g_after = provider.get_grant_state(dec.permission_decision_id)
        assert g_after is not None
        self.assertEqual(g_after.uses_remaining, 1)
        store.close()

        store2, provider2, _ = self._open_stack()
        try:
            with self.assertRaises(AuditPersistenceError):
                with store2.transaction():
                    store2.put(
                        b"temp-evidence",
                        media_type="text/plain",
                        source_identity="obs",
                        source_trust=EvidenceSourceTrust.INDEPENDENT_TRUSTED,
                    )
                    provider2.consume_atomically(
                        dec, attempt_id="att-rb-1", now_utc=_future_iso(-1)
                    )
                    store2.fail_on_audit_append = True
                    from jarvis_core.audit.events import JarvisLifecycleEvent

                    store2.append(
                        JarvisLifecycleEvent(
                            event_id="evt-rb",
                            event_type="attempt_started",
                            task_id="t-rb",
                            trace_id="tr",
                            correlation_id="c",
                            timestamp_utc=_future_iso(),
                        )
                    )
            store2.fail_on_audit_append = False
            # Grant must still have uses_remaining == 1, evidence_blobs empty, no evt-rb
            g = provider2.get_grant_state(dec.permission_decision_id)
            assert g is not None
            self.assertEqual(g.uses_remaining, 1)
            self.assertEqual(g.consumed_attempt_ids, ())
            cnt = store2._conn.execute("SELECT COUNT(*) FROM evidence_blobs").fetchone()[0]
            self.assertEqual(cnt, 0)
            self.assertNotIn(
                "evt-rb", [e.event_id for e in store2.list_events("t-rb")]
            )
        finally:
            store2.close()

    def test_concurrent_approval_consumption_only_one_succeeds(self) -> None:
        store, provider, coord = self._open_stack()
        act = _make_action(task_id="t-conc", action_id="a-conc")
        task = coord.propose_task(
            task_id="t-conc",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Conc",
            initiated_by="u",
            actions=[act],
        )
        _, dec, _ = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None

        successes: list[str] = []
        failures: list[BaseException] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            try:
                provider.consume_atomically(
                    dec, attempt_id=f"att-c-{idx}", now_utc=_future_iso(-1)
                )
                with lock:
                    successes.append(f"att-c-{idx}")
            except Exception as exc:
                with lock:
                    failures.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), 5)
        g = provider.get_grant_state(dec.permission_decision_id)
        assert g is not None
        self.assertEqual(g.uses_remaining, 0)
        self.assertEqual(len(g.consumed_attempt_ids), 1)
        store.close()


if __name__ == "__main__":
    unittest.main()
