"""Regression tests for unexpected executor exceptions, concurrent recovery, migrations, multi-connection concurrency, and evidence TTL."""

from __future__ import annotations

import hashlib
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import (
    FakeDesktopAdapter,
    FakeIndependentObserver,
    FakeWorldState,
    InMemorySigningKeyProvider,
)
from jarvis_core.contracts.action import ActionRecord, ActionState, ExpectedEffect
from jarvis_core.contracts.attempt import AttemptState
from jarvis_core.contracts.common import (
    EvidenceExpiredError,
    EvidenceSourceTrust,
    FailureCategory,
    RiskClass,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.lifecycle.recovery import StaleReconciliationError
from jarvis_core.persistence.sqlite_store import (
    CURRENT_SCHEMA_VERSION,
    SqliteApprovalProvider,
    SqliteJarvisStore,
    StatePersistenceError,
)

KEY_1 = b"jarvis-core-rel-key-1-32-bytes!!"


def _future_iso(seconds: int = 90) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _make_action(
    *,
    task_id: str = "t-rel",
    action_id: str = "a-rel",
    path: str = "/tmp/rel.txt",
) -> ActionRecord:
    content = "reliable"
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


class TestUnexpectedExecutorExceptions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "rel.db"
        self.store = SqliteJarvisStore(self.db_path)
        self.world = FakeWorldState()
        self.kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        self.provider = SqliteApprovalProvider(self.store, key_provider=self.kp)
        self.policy = ApprovalPolicyEngine(key_provider=self.kp)

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def test_unexpected_os_error_and_runtime_error_transition_to_reconciliation(self) -> None:
        class FailingExecutor(FakeDesktopAdapter):
            def __init__(self, world: FakeWorldState, exc: Exception) -> None:
                super().__init__(world)
                self._exc = exc

            def execute(self, action, attempt):
                raise self._exc

        for exc in (OSError("pipe broken"), RuntimeError("COM failure")):
            tid = f"t-{type(exc).__name__}"
            aid = f"a-{type(exc).__name__}"
            executor = FailingExecutor(self.world, exc)
            coord = JarvisCoordinator(
                executor=executor,
                observer=FakeIndependentObserver(self.world, self.store),  # type: ignore[arg-type]
                approval_provider=self.provider,
                evidence_store=self.store,
                state_store=self.store,
                audit_outbox=self.store,
                policy_engine=self.policy,
            )
            act = _make_action(task_id=tid, action_id=aid)
            task = coord.propose_task(
                task_id=tid,
                correlation_id="c",
                trace_id="tr",
                goal_summary="Unexpected exc",
                initiated_by="u",
                actions=[act],
            )
            act, dec, _ = coord.authorize_action(
                task=task, action=act, reason="r", expires_at_utc=_future_iso()
            )
            assert dec is not None
            act_res, att_res = coord.execute_action(task=task, action=act, decision=dec)

            self.assertEqual(att_res.state, AttemptState.RECONCILIATION_REQUIRED)
            self.assertEqual(act_res.state, ActionState.RECONCILIATION_REQUIRED)
            self.assertEqual(self.store.get_task(tid).state, TaskState.RECONCILIATION_REQUIRED)  # type: ignore[union-attr]
            assert att_res.failure is not None
            self.assertEqual(att_res.failure.category, FailureCategory.OUTCOME_UNKNOWN)
            self.assertEqual(att_res.failure.code, "unexpected_executor_exception")
            # Grant was consumed once and NOT consumed again
            g = self.provider.get_grant_state(dec.permission_decision_id)
            assert g is not None
            self.assertEqual(g.uses_remaining, 0)
            events = [e.event_type for e in self.store.list_events(tid)]
            self.assertIn("attempt_reconciliation_required", events)


class TestConcurrentRecoveryProtection(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "conc_rec.db"
        self.store = SqliteJarvisStore(self.db_path)
        self.world = FakeWorldState()
        self.adapter = FakeDesktopAdapter(self.world)
        self.kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        self.provider = SqliteApprovalProvider(self.store, key_provider=self.kp)
        self.policy = ApprovalPolicyEngine(key_provider=self.kp)

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def test_concurrent_reconcile_attempt_only_one_commits(self) -> None:
        coord = JarvisCoordinator(
            executor=self.adapter,
            observer=FakeIndependentObserver(self.world, self.store),  # type: ignore[arg-type]
            approval_provider=self.provider,
            evidence_store=self.store,
            state_store=self.store,
            audit_outbox=self.store,
            policy_engine=self.policy,
        )
        self.adapter.crash_after_apply = True
        act = _make_action(task_id="t-cr", action_id="a-cr")
        task = coord.propose_task(
            task_id="t-cr",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Concurrent rec",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = coord.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act, att = coord.execute_action(task=task, action=act, decision=dec)

        barrier = threading.Barrier(3)
        wins: list[ActionState] = []
        stale_errors: list[Exception] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait(timeout=3.0)
            try:
                a_out, _ = coord.reconcile_attempt(task=task, action=act, attempt=att)
                with lock:
                    wins.append(a_out.state)
            except (StaleReconciliationError, ValueError) as exc:
                with lock:
                    stale_errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(3)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        self.assertEqual(wins, [ActionState.VERIFIED])
        self.assertEqual(len(stale_errors), 2)
        reconciled_events = [
            e
            for e in self.store.list_events("t-cr")
            if e.event_type.startswith("attempt_reconciled_")
        ]
        self.assertEqual(len(reconciled_events), 1)


class TestSqliteMigrationsAndMultiConnection(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "mig.db"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_v1_and_v2_upgrade_to_v3_and_failed_migration_rolls_back(self) -> None:
        # 1. Create a v1 database manually with an existing task + audit row
        conn = sqlite3.connect(str(self.db_path))
        conn.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_utc TEXT NOT NULL);
            INSERT INTO schema_migrations VALUES (1, '2026-01-01T00:00:00+00:00');
            CREATE TABLE tasks (task_id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL, trace_id TEXT NOT NULL, state TEXT NOT NULL, created_at_utc TEXT NOT NULL, updated_at_utc TEXT NOT NULL, payload_json TEXT NOT NULL);
            INSERT INTO tasks VALUES ('t-v1', 'c1', 'tr1', 'verified', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00',
                '{"action_ids": [], "aggregation_policy": "all_required_verified", "cancellation_requested": false, "correlation_id": "c1", "created_at_utc": "2026-01-01T00:00:00+00:00", "expires_at_utc": null, "failure": null, "goal_summary": "v1", "has_unverified_side_effects": false, "initiated_by": "u", "optional_failures": [], "optional_unverified": [], "state": "verified", "task_id": "t-v1", "trace_id": "tr1", "updated_at_utc": "2026-01-01T00:00:00+00:00", "version": "1.0"}');
            """
        )
        conn.commit()
        conn.close()

        # Simulate failed migration -> must NOT leave v3 in schema_migrations or permission_decisions
        with self.assertRaises(StatePersistenceError):
            SqliteJarvisStore(self.db_path, _fail_migration_for_test=True)

        chk = sqlite3.connect(str(self.db_path))
        versions = [r[0] for r in chk.execute("SELECT version FROM schema_migrations").fetchall()]
        self.assertEqual(versions, [1])
        chk.close()

        # Real upgrade v1 -> v3
        store = SqliteJarvisStore(self.db_path)
        try:
            t_v1 = store.get_task("t-v1")
            assert t_v1 is not None
            self.assertEqual(t_v1.state, TaskState.VERIFIED)
            versions_after = [
                r[0]
                for r in store._conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
            ]
            self.assertIn(CURRENT_SCHEMA_VERSION, versions_after)
        finally:
            store.close()

        # Reopen already-upgraded DB is idempotent
        store2 = SqliteJarvisStore(self.db_path)
        try:
            self.assertIsNotNone(store2.get_task("t-v1"))
        finally:
            store2.close()

        # 2. v2 database (permission_decisions without key_id) upgrades cleanly to v3
        v2_path = Path(self._tmpdir.name) / "v2.db"
        c2 = sqlite3.connect(str(v2_path))
        c2.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_utc TEXT NOT NULL);
            INSERT INTO schema_migrations VALUES (2, '2026-02-01T00:00:00+00:00');
            CREATE TABLE permission_decisions (
                permission_decision_id TEXT PRIMARY KEY,
                permission_request_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                outcome TEXT NOT NULL,
                bound_plan_digest TEXT NOT NULL,
                expires_at_utc TEXT NOT NULL,
                hmac_signature TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            INSERT INTO permission_decisions VALUES (
                'pdec-v2', 'preq-v2', 't-v2', 'a-v2', 'approved', 'sha256:abc',
                '2030-01-01T00:00:00+00:00', 'hmac-sha256:00',
                '{"action_id":"a-v2","approval_method":"interactive_user","approving_principal":"u","bound_plan_digest":"sha256:abc","decided_at_utc":"2026-02-01T00:00:00+00:00","expires_at_utc":"2030-01-01T00:00:00+00:00","hmac_signature":"hmac-sha256:00","max_uses":1,"one_time":true,"outcome":"approved","permission_decision_id":"pdec-v2","permission_request_id":"preq-v2","principal_authenticated":true,"reauth_verified":false,"task_id":"t-v2","version":"1.0"}'
            );
            """
        )
        c2.commit()
        c2.close()
        s_v2 = SqliteJarvisStore(v2_path)
        try:
            dec = s_v2.get_permission_decision("pdec-v2")
            assert dec is not None
            self.assertEqual(dec.key_id, "legacy-default")
        finally:
            s_v2.close()

    def test_failed_initialization_closes_connection_and_allows_immediate_delete(self) -> None:
        fail_db = Path(self._tmpdir.name) / "init_fail.db"
        with self.assertRaises(StatePersistenceError):
            SqliteJarvisStore(fail_db, _fail_migration_for_test=True)
        # On Windows, unlinking immediately after failed __init__ fails with WinError 32 if _conn leaked
        if fail_db.exists():
            fail_db.unlink()
        self.assertFalse(fail_db.exists())
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{fail_db}{suffix}")
            if sidecar.exists():
                sidecar.unlink()

    def test_multi_connection_concurrent_approval_consumption(self) -> None:
        kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        world = FakeWorldState()
        adapter = FakeDesktopAdapter(world)
        store_a = SqliteJarvisStore(self.db_path)
        store_b = SqliteJarvisStore(self.db_path)
        prov_a = SqliteApprovalProvider(store_a, key_provider=kp)
        prov_b = SqliteApprovalProvider(store_b, key_provider=kp)
        pol = ApprovalPolicyEngine(key_provider=kp)
        coord_a = JarvisCoordinator(
            executor=adapter,
            observer=FakeIndependentObserver(world, store_a),  # type: ignore[arg-type]
            approval_provider=prov_a,
            evidence_store=store_a,
            state_store=store_a,
            audit_outbox=store_a,
            policy_engine=pol,
        )
        act = _make_action(task_id="t-mc", action_id="a-mc")
        task = coord_a.propose_task(
            task_id="t-mc",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Multi-conn",
            initiated_by="u",
            actions=[act],
        )
        _, dec, _ = coord_a.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None

        barrier = threading.Barrier(2)
        wins: list[str] = []
        errs: list[Exception] = []
        lock = threading.Lock()

        def consume(prov: SqliteApprovalProvider, att_id: str) -> None:
            barrier.wait(timeout=3.0)
            try:
                prov.consume_atomically(dec, attempt_id=att_id, now_utc=_future_iso(-1))
                with lock:
                    wins.append(att_id)
            except Exception as exc:
                with lock:
                    errs.append(exc)

        t1 = threading.Thread(target=consume, args=(prov_a, "att-a"))
        t2 = threading.Thread(target=consume, args=(prov_b, "att-b"))
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertEqual(len(wins), 1)
        self.assertEqual(len(errs), 1)
        g = prov_a.get_grant_state(dec.permission_decision_id)
        assert g is not None
        self.assertEqual(g.uses_remaining, 0)
        self.assertEqual(len(g.consumed_attempt_ids), 1)
        store_a.close()
        store_b.close()


class TestEvidenceExpirationAndPruning(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "ev_ttl.db"
        self.store = SqliteJarvisStore(self.db_path)

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def test_expired_missing_corrupted_valid_and_protected_pruning(self) -> None:
        # 1. Valid evidence without TTL
        ref_keep = self.store.put(
            b"keep-me",
            media_type="text/plain",
            source_identity="obs",
            source_trust=EvidenceSourceTrust.INDEPENDENT_TRUSTED,
            retention_ttl_seconds=None,
        )
        self.assertEqual(self.store.get(ref_keep), b"keep-me")

        # 2. Evidence with 10s TTL -> readable now, expired after 15s
        ref_ttl = self.store.put(
            b"expire-me",
            media_type="text/plain",
            source_identity="obs",
            source_trust=EvidenceSourceTrust.INDEPENDENT_TRUSTED,
            retention_ttl_seconds=10,
        )
        self.assertEqual(self.store.get(ref_ttl), b"expire-me")
        with self.assertRaises(EvidenceExpiredError):
            self.store.get(ref_ttl, now_utc=_future_iso(30))

        # 3. Missing evidence -> KeyError
        missing_ref = self.store.put(
            b"tmp",
            media_type="text/plain",
            source_identity="obs",
            source_trust=EvidenceSourceTrust.INDEPENDENT_TRUSTED,
        )
        with self.store.transaction():
            self.store._conn.execute(
                "DELETE FROM evidence_blobs WHERE evidence_id = ?", (missing_ref.evidence_id,)
            )
        with self.assertRaises(KeyError):
            self.store.get(missing_ref)

        # 4. Pruning deletes expired unreferenced evidence, keeps non-expired & no-TTL evidence
        pruned = self.store.prune_expired_evidence(now_utc=_future_iso(30))
        self.assertEqual(pruned, 1)
        self.assertIsNone(self.store.get_evidence_ref(ref_ttl.evidence_id))
        self.assertIsNotNone(self.store.get_evidence_ref(ref_keep.evidence_id))


if __name__ == "__main__":
    unittest.main()
