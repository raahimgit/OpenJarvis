"""Tests for SqliteJarvisStore atomic state + audit transactions and crash/reopen recovery."""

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
    InMemoryApprovalProvider,
    InMemoryEvidenceStore,
    InMemoryTaskStateStore,
)
from jarvis_core.audit.events import JarvisLifecycleEvent
from jarvis_core.audit.outbox import AuditPersistenceError, InMemoryAuditOutbox
from jarvis_core.contracts.action import ActionRecord, ActionState, ExpectedEffect
from jarvis_core.contracts.common import RiskClass
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.sqlite_store import SqliteJarvisStore, StatePersistenceError

SIGNING_KEY = b"jarvis-core-sqlite-test-key-32b!"


def _future_iso(seconds: int = 120) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _make_action(*, task_id: str, action_id: str, path: str = "/tmp/sq.txt") -> ActionRecord:
    content = "hello sqlite"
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


class TestSqliteTransactionalPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "jarvis_core.db"
        self.store = SqliteJarvisStore(self.db_path)
        self.world = FakeWorldState()
        self.evidence_store = InMemoryEvidenceStore()
        self.adapter = FakeDesktopAdapter(self.world)
        self.observer = FakeIndependentObserver(self.world, self.evidence_store)
        self.approval_provider = InMemoryApprovalProvider(signing_key=SIGNING_KEY)
        self.policy_engine = ApprovalPolicyEngine(SIGNING_KEY)

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def _coordinator(self, store: SqliteJarvisStore | None = None) -> JarvisCoordinator:
        s = store or self.store
        return JarvisCoordinator(
            executor=self.adapter,
            observer=self.observer,
            approval_provider=self.approval_provider,
            evidence_store=self.evidence_store,
            state_store=s,
            audit_outbox=s,
            policy_engine=self.policy_engine,
        )

    def test_explicit_denial_is_durable_distinct_from_cancellation(self) -> None:
        coord = self._coordinator()
        proposed = coord.propose_task(
            task_id="task-denied",
            correlation_id="corr-denied",
            trace_id="trace-denied",
            goal_summary="denial outcome",
            initiated_by="sid-user",
            actions=(_make_action(task_id="task-denied", action_id="action-denied"),),
        )
        denied = coord.deny_task(
            task=proposed,
            principal_id="sid-user",
            proposal_id="proposal:task-denied",
            plan_digest=proposed.plan_digest,
            challenge_id="challenge-denied",
        )
        self.assertEqual(denied.state, TaskState.DENIED)
        self.assertEqual(self.store.get_task("task-denied").state, TaskState.DENIED)
        self.assertEqual(
            [event.event_type for event in self.store.list_events("task-denied")],
            ["task_proposed", "task_denied"],
        )

        cancellable = coord.propose_task(
            task_id="task-cancelled",
            correlation_id="corr-cancelled",
            trace_id="trace-cancelled",
            goal_summary="cancellation outcome",
            initiated_by="sid-user",
            actions=(_make_action(task_id="task-cancelled", action_id="action-cancelled"),),
        )
        cancelled = coord.cancel_task(cancellable)
        self.assertEqual(cancelled.state, TaskState.CANCELLED)
        self.assertEqual(
            [event.event_type for event in self.store.list_events("task-cancelled")],
            ["task_proposed", "task_cancelled"],
        )

    def test_multi_action_plan_digest_and_dependencies_survive_reopen(self) -> None:
        coord = self._coordinator()
        first = _make_action(task_id="persist-multi", action_id="persist-a1")
        second = replace(
            _make_action(task_id="persist-multi", action_id="persist-a2", path="/tmp/sq2.txt"),
            sequence_index=1,
            depends_on=("persist-a1",),
        )
        task = coord.propose_task(
            task_id="persist-multi",
            correlation_id="c-persist-multi",
            trace_id="tr-persist-multi",
            goal_summary="Persist complete ordered plan",
            initiated_by="u",
            actions=(first, second),
        )
        self.assertTrue(task.plan_digest)
        self.store.close()
        reopened = SqliteJarvisStore(self.db_path)
        try:
            persisted_task = reopened.get_task("persist-multi")
            persisted_actions = reopened.list_actions("persist-multi")
            assert persisted_task is not None
            self.assertEqual(persisted_task.plan_digest, task.plan_digest)
            self.assertEqual([action.sequence_index for action in persisted_actions], [0, 1])
            self.assertEqual(persisted_actions[1].depends_on, ("persist-a1",))
            self.assertTrue(all(action.task_plan_digest == task.plan_digest for action in persisted_actions))
            reopened_coord = self._coordinator(reopened)
            task, decisions, failure = reopened_coord.authorize_task(
                task=persisted_task,
                reason="persisted plan approval",
                expires_at_utc=_future_iso(),
            )
            self.assertIsNone(failure)
            self.assertEqual(set(decisions), {"persist-a1", "persist-a2"})
        finally:
            reopened.close()

    def test_state_write_failure_rolls_back_audit_and_state(self) -> None:
        coord = self._coordinator()
        act = _make_action(task_id="t-state-fail", action_id="a-1")
        self.store.fail_on_save_action = True
        with self.assertRaises(StatePersistenceError):
            coord.propose_task(
                task_id="t-state-fail",
                correlation_id="c1",
                trace_id="tr1",
                goal_summary="State fail",
                initiated_by="u",
                actions=[act],
            )
        self.store.fail_on_save_action = False
        self.store.close()

        reopened = SqliteJarvisStore(self.db_path)
        try:
            self.assertIsNone(reopened.get_task("t-state-fail"))
            self.assertIsNone(reopened.get_action("a-1"))
            self.assertEqual(reopened.list_events("t-state-fail"), [])
        finally:
            reopened.close()

    def test_audit_write_failure_rolls_back_state_on_reopen(self) -> None:
        coord = self._coordinator()
        act = _make_action(task_id="t-aud-fail", action_id="a-1")
        task = coord.propose_task(
            task_id="t-aud-fail",
            correlation_id="c1",
            trace_id="tr1",
            goal_summary="Audit fail",
            initiated_by="u",
            actions=[act],
        )
        # Now fail audit during authorize_action
        self.store.fail_on_audit_append = True
        with self.assertRaises(AuditPersistenceError):
            coord.authorize_action(
                task=task, action=act, reason="r", expires_at_utc=_future_iso()
            )
        self.store.fail_on_audit_append = False
        self.store.close()

        reopened = SqliteJarvisStore(self.db_path)
        try:
            persisted_task = reopened.get_task("t-aud-fail")
            assert persisted_task is not None
            self.assertEqual(persisted_task.state, TaskState.PROPOSED)
            persisted_act = reopened.get_action("a-1")
            assert persisted_act is not None
            self.assertEqual(persisted_act.state, ActionState.PROPOSED)
            events = reopened.list_events("t-aud-fail")
            self.assertEqual([e.event_type for e in events], ["task_proposed"])
        finally:
            reopened.close()

    def test_commit_failure_rolls_back_entire_transaction(self) -> None:
        coord = self._coordinator()
        act = _make_action(task_id="t-commit-fail", action_id="a-1")
        self.store.fail_on_commit = True
        with self.assertRaises(StatePersistenceError):
            coord.propose_task(
                task_id="t-commit-fail",
                correlation_id="c1",
                trace_id="tr1",
                goal_summary="Commit fail",
                initiated_by="u",
                actions=[act],
            )
        self.store.fail_on_commit = False
        self.store.close()

        reopened = SqliteJarvisStore(self.db_path)
        try:
            self.assertIsNone(reopened.get_task("t-commit-fail"))
            self.assertEqual(reopened.list_events("t-commit-fail"), [])
        finally:
            reopened.close()

    def test_interruption_before_commit_rolls_back(self) -> None:
        act = _make_action(task_id="t-int", action_id="a-int")
        coord = self._coordinator()
        task = coord.propose_task(
            task_id="t-int",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Interrupt",
            initiated_by="u",
            actions=[act],
        )
        with self.assertRaises(RuntimeError):
            with self.store.transaction():
                self.store.save_task(
                    coord._transition_task(task, TaskState.AUTHORIZED)
                )
                self.store.append(
                    JarvisLifecycleEvent(
                        event_id="evt-interrupted",
                        event_type="task_authorized",
                        task_id="t-int",
                        trace_id="tr",
                        correlation_id="c",
                        timestamp_utc=_future_iso(),
                    )
                )
                raise RuntimeError("Simulated process interruption before commit")

        self.store.close()
        reopened = SqliteJarvisStore(self.db_path)
        try:
            t_db = reopened.get_task("t-int")
            assert t_db is not None
            self.assertEqual(t_db.state, TaskState.PROPOSED)
            self.assertEqual(
                [e.event_type for e in reopened.list_events("t-int")],
                ["task_proposed"],
            )
        finally:
            reopened.close()

    def test_duplicate_event_insertion_rejected_and_rolls_back(self) -> None:
        evt = JarvisLifecycleEvent(
            event_id="evt-dup-1",
            event_type="task_proposed",
            task_id="t-dup",
            trace_id="tr",
            correlation_id="c",
            timestamp_utc=_future_iso(),
        )
        self.store.append(evt)
        with self.assertRaises(AuditPersistenceError):
            with self.store.transaction():
                self.store.save_task(
                    self._coordinator().propose_task(
                        task_id="t-dup",
                        correlation_id="c",
                        trace_id="tr",
                        goal_summary="Dup",
                        initiated_by="u",
                        actions=[_make_action(task_id="t-dup", action_id="a-dup")],
                    )
                )
                self.store.append(evt)
        self.assertIsNone(self.store.get_task("t-dup"))

    def test_retry_after_rolled_back_transaction_and_reopen_after_commit(self) -> None:
        coord = self._coordinator()
        act = _make_action(task_id="t-retry", action_id="a-retry")
        self.store.fail_on_audit_append = True
        with self.assertRaises(AuditPersistenceError):
            coord.propose_task(
                task_id="t-retry",
                correlation_id="c",
                trace_id="tr",
                goal_summary="Retry",
                initiated_by="u",
                actions=[act],
            )
        # Retry succeeds cleanly once fault clears
        self.store.fail_on_audit_append = False
        task = coord.propose_task(
            task_id="t-retry",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Retry",
            initiated_by="u",
            actions=[act],
        )
        act, dec, err = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        self.assertIsNone(err)
        assert dec is not None
        act, att = coord.execute_action(task=task, action=act, decision=dec)
        self.assertEqual(act.state, ActionState.VERIFIED)
        final_task = coord.aggregate_task_state(task)
        self.assertEqual(final_task.state, TaskState.VERIFIED)
        self.store.close()

        # Reopen and verify full round-trip durability
        reopened = SqliteJarvisStore(self.db_path)
        try:
            t_db = reopened.get_task("t-retry")
            assert t_db is not None
            self.assertEqual(t_db.state, TaskState.VERIFIED)
            a_db = reopened.get_action("a-retry")
            assert a_db is not None
            self.assertEqual(a_db.state, ActionState.VERIFIED)
            att_db = reopened.get_attempt(att.attempt_id)
            assert att_db is not None
            self.assertEqual(att_db.verification_id, att.verification_id)
            assert att.verification_id is not None
            self.assertIsNotNone(reopened.get_verification(att.verification_id))
            events = [e.event_type for e in reopened.list_events("t-retry")]
            self.assertEqual(
                events,
                [
                    "task_proposed",
                    "action_authorized",
                    "attempt_started",
                    "action_verified",
                    "task_aggregated_verified",
                ],
            )
        finally:
            reopened.close()

    def test_concurrent_transactions_preserve_ordering_and_integrity(self) -> None:
        errors: list[BaseException] = []

        def worker(idx: int) -> None:
            try:
                coord = self._coordinator()
                tid = f"t-conc-{idx}"
                aid = f"a-conc-{idx}"
                act = _make_action(task_id=tid, action_id=aid, path=f"/tmp/c_{idx}.txt")
                task = coord.propose_task(
                    task_id=tid,
                    correlation_id=f"c-{idx}",
                    trace_id=f"tr-{idx}",
                    goal_summary=f"Concurrent {idx}",
                    initiated_by="u",
                    actions=[act],
                )
                act, dec, _ = coord.authorize_action(
                    task=task, action=act, reason="r", expires_at_utc=_future_iso()
                )
                assert dec is not None
                coord.execute_action(task=task, action=act, decision=dec)
                coord.aggregate_task_state(task)
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        self.assertEqual(errors, [])
        for i in range(6):
            t_db = self.store.get_task(f"t-conc-{i}")
            assert t_db is not None
            self.assertEqual(t_db.state, TaskState.VERIFIED)
            self.assertEqual(len(self.store.list_events(f"t-conc-{i}")), 5)

    def test_realistic_commit_error_rolls_back_and_allows_subsequent_tx(self) -> None:
        coord = self._coordinator()
        act = _make_action(task_id="t-real-commit", action_id="a-rc")
        self.store.commit_error_override = sqlite3.OperationalError("disk I/O error")
        with self.assertRaises(StatePersistenceError) as ctx:
            coord.propose_task(
                task_id="t-real-commit",
                correlation_id="c1",
                trace_id="tr1",
                goal_summary="Commit error",
                initiated_by="u",
                actions=[act],
            )
        self.assertIsInstance(ctx.exception.__cause__, sqlite3.OperationalError)
        self.assertFalse(self.store._conn.in_transaction)
        self.assertEqual(self.store._tx_depth, 0)

        # Clear transient commit error -> subsequent transaction on same store succeeds
        self.store.commit_error_override = None
        act2 = _make_action(task_id="t-after-commit-err", action_id="a-ok")
        t2 = coord.propose_task(
            task_id="t-after-commit-err",
            correlation_id="c2",
            trace_id="tr2",
            goal_summary="After error",
            initiated_by="u",
            actions=[act2],
        )
        self.assertEqual(t2.state, TaskState.PROPOSED)
        self.store.close()

        reopened = SqliteJarvisStore(self.db_path)
        try:
            self.assertIsNone(reopened.get_task("t-real-commit"))
            self.assertEqual(reopened.list_events("t-real-commit"), [])
            self.assertIsNotNone(reopened.get_task("t-after-commit-err"))
            self.assertEqual(len(reopened.list_events("t-after-commit-err")), 1)
        finally:
            reopened.close()

    def test_rollback_failure_marks_connection_unhealthy_until_reopen(self) -> None:
        coord = self._coordinator()
        act = _make_action(task_id="t-rb-fail", action_id="a-rb")
        self.store.fail_on_commit = True
        self.store.fail_on_rollback = True
        with self.assertRaises(StatePersistenceError):
            coord.propose_task(
                task_id="t-rb-fail",
                correlation_id="c1",
                trace_id="tr1",
                goal_summary="Rollback fail",
                initiated_by="u",
                actions=[act],
            )
        self.store.fail_on_commit = False
        self.store.fail_on_rollback = False

        # Subsequent operation must not silently continue in an abandoned transaction
        with self.assertRaises(StatePersistenceError):
            coord.propose_task(
                task_id="t-subsequent",
                correlation_id="c2",
                trace_id="tr2",
                goal_summary="Blocked",
                initiated_by="u",
                actions=[_make_action(task_id="t-subsequent", action_id="a-sub")],
            )
        self.store.close()

        # Reopening DB recovers cleanly with no partial state persisted
        reopened = SqliteJarvisStore(self.db_path)
        try:
            self.assertIsNone(reopened.get_task("t-rb-fail"))
            self.assertIsNone(reopened.get_task("t-subsequent"))
            self.assertEqual(reopened.list_events("t-rb-fail"), [])
            t_rec = self._coordinator(reopened).propose_task(
                task_id="t-recovered",
                correlation_id="c3",
                trace_id="tr3",
                goal_summary="Recovered",
                initiated_by="u",
                actions=[_make_action(task_id="t-recovered", action_id="a-rec")],
            )
            self.assertEqual(t_rec.state, TaskState.PROPOSED)
        finally:
            reopened.close()

    def test_in_memory_transaction_rollback_and_nested_rollback(self) -> None:
        mem_store = InMemoryTaskStateStore()
        outbox = InMemoryAuditOutbox()
        coord = JarvisCoordinator(
            executor=self.adapter,
            observer=self.observer,
            approval_provider=self.approval_provider,
            evidence_store=self.evidence_store,
            state_store=mem_store,
            audit_outbox=outbox,
            policy_engine=self.policy_engine,
        )
        act = _make_action(task_id="t-mem", action_id="a-mem")
        outbox.fail_on_append = True
        with self.assertRaises(AuditPersistenceError):
            coord.propose_task(
                task_id="t-mem",
                correlation_id="c",
                trace_id="tr",
                goal_summary="Mem rollback",
                initiated_by="u",
                actions=[act],
            )
        # InMemoryTaskStateStore must NOT leak partial task or action mutations
        self.assertIsNone(mem_store.get_task("t-mem"))
        self.assertIsNone(mem_store.get_action("a-mem"))

        # Nested in-memory transaction rollback: inner failure rolls back inner writes only
        outbox.fail_on_append = False
        task = coord.propose_task(
            task_id="t-mem",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Nested",
            initiated_by="u",
            actions=[act],
        )
        with mem_store.transaction():
            mem_store.save_task(coord._transition_task(task, TaskState.AUTHORIZED))
            try:
                with mem_store.transaction():
                    mem_store.save_action(
                        ActionRecord(
                            action_id="a-inner-only",
                            task_id="t-mem",
                            sequence_index=1,
                            operation="fs.write",
                            target=act.target,
                        )
                    )
                    raise RuntimeError("inner failure")
            except RuntimeError:
                pass
            self.assertIsNone(mem_store.get_action("a-inner-only"))
            self.assertEqual(mem_store.get_task("t-mem").state, TaskState.AUTHORIZED)  # type: ignore[union-attr]

        # Outer failure rolls back both outer and inner mutations
        with self.assertRaises(RuntimeError):
            with mem_store.transaction():
                mem_store.save_task(
                    coord._transition_task(mem_store.get_task("t-mem"), TaskState.EXECUTING)  # type: ignore[arg-type]
                )
                with mem_store.transaction():
                    mem_store.save_action(
                        ActionRecord(
                            action_id="a-outer-inner",
                            task_id="t-mem",
                            sequence_index=2,
                            operation="fs.write",
                            target=act.target,
                        )
                    )
                raise RuntimeError("outer failure")
        self.assertEqual(mem_store.get_task("t-mem").state, TaskState.AUTHORIZED)  # type: ignore[union-attr]
        self.assertIsNone(mem_store.get_action("a-outer-inner"))


if __name__ == "__main__":
    unittest.main()
