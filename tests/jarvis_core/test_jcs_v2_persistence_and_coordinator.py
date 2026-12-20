"""Milestone 4 tests: V2 contract integration, versioned SQLite persistence, migration, and coordinator."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import threading
import unittest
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
)
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
from jarvis_core.contracts.common import RiskClass
from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME, JcsV2SchemaError
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskRecord
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.sqlite_store import SqliteJarvisStore, StatePersistenceError


def _v2_target(target_id: str = "tgt-v2", freshness_ttl_ms: int = 5000) -> TargetIdentity:
    return TargetIdentity(
        target_id=target_id,
        adapter_namespace="windows.ui",
        strategy=LocatorStrategy.WINDOW_IDENTITY,
        semantic_locator={
            "window_selector": {
                "title_exact": "Untitled - Notepad",
                "require_visible": True,
                "require_enabled": True,
            }
        },
        version="1.0",
        freshness_ttl_ms=freshness_ttl_ms,
    )


def _v2_action(
    *,
    task_id: str = "task-v2",
    action_id: str = "act-v2",
    seq: int = 0,
    depends_on: tuple[str, ...] = (),
    operation: str = "ui.window_activate",
    predicate_id: str = "ui.window_foreground",
    ttl_ms: int = 5000,
) -> ActionRecord:
    return ActionRecord(
        action_id=action_id,
        task_id=task_id,
        sequence_index=seq,
        depends_on=depends_on,
        operation=operation,
        operation_version="1.0",
        target=_v2_target(freshness_ttl_ms=ttl_ms),
        arguments={"payload": {"require_visible": True}},
        risk_class=RiskClass.LOW,
        idempotency=IdempotencyClass.IDEMPOTENT,
        required=True,
        externally_consequential=False,
        preconditions=(),
        expected_effects=(
            ExpectedEffect(
                effect_id="eff-v2",
                predicate_id=predicate_id,
                predicate_version="1.0",
                target_id="tgt-v2",
                parameters={"expected": True},
                required=True,
                version="1.0",
            ),
        ),
        timeout_ms=5000,
        max_attempts=1,
        target_freshness_ttl_ms=ttl_ms,
        version="1.0",
        digest_scheme=JCS_V2_SCHEME,
    )


def _v1_action(task_id: str = "task-v1", action_id: str = "act-v1") -> ActionRecord:
    return ActionRecord(
        action_id=action_id,
        task_id=task_id,
        sequence_index=0,
        operation="ui.value_set",
        target=TargetIdentity(
            target_id="tgt-v1",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={"title_contains": "Notepad"},
        ),
        arguments={"value": "hello"},
        risk_class=RiskClass.LOW,
        idempotency=IdempotencyClass.IDEMPOTENT,
        timeout_ms=5000,
        max_attempts=1,
    )


def _make_coord(store: SqliteJarvisStore) -> JarvisCoordinator:
    world = FakeWorldState()
    ev = InMemoryEvidenceStore()
    return JarvisCoordinator(
        executor=FakeDesktopAdapter(world),
        observer=FakeIndependentObserver(world, ev),
        approval_provider=InMemoryApprovalProvider(signing_key=b"test-signing-key-32bytes-minimum!"),
        evidence_store=ev,
        state_store=store,
        audit_outbox=store,
        policy_engine=ApprovalPolicyEngine(signing_key=b"test-signing-key-32bytes-minimum!"),
    )


class TestJcsV2PersistenceAndCoordinator(unittest.TestCase):
    def test_v1_read_write_compatibility_and_v2_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SqliteJarvisStore(Path(tmpdir) / "state.db")
            try:
                # V1 roundtrip
                a1 = _v1_action()
                t1 = TaskRecord(
                    task_id="task-v1",
                    correlation_id="c1",
                    trace_id="tr1",
                    goal_summary="v1",
                    initiated_by="u",
                    action_ids=("act-v1",),
                    plan_digest="v1-plan-digest",
                    created_at_utc="2026-12-14T00:00:00Z",
                    updated_at_utc="2026-12-14T00:00:00Z",
                )
                store.save_task(t1)
                store.save_action(a1)
                loaded_t1 = store.get_task("task-v1")
                loaded_a1 = store.get_action("act-v1")
                assert loaded_t1 is not None and loaded_a1 is not None
                self.assertIsNone(loaded_t1.digest_scheme)
                self.assertIsNone(loaded_a1.digest_scheme)
                self.assertEqual(loaded_t1.plan_digest, "v1-plan-digest")

                # V2 coordinator propose + persistence roundtrip
                coord = _make_coord(store)
                a2 = _v2_action()
                t2 = coord.propose_task(
                    task_id="task-v2",
                    correlation_id="c2",
                    trace_id="tr2",
                    goal_summary="v2 activate",
                    initiated_by="u",
                    actions=[a2],
                )
                self.assertEqual(t2.digest_scheme, JCS_V2_SCHEME)
                self.assertIsNotNone(t2.v2_task_digest)
                loaded_t2 = store.get_task("task-v2")
                loaded_a2 = store.get_action("act-v2")
                assert loaded_t2 is not None and loaded_a2 is not None
                self.assertEqual(loaded_t2.v2_task_digest, t2.v2_task_digest)
                self.assertEqual(loaded_a2.v2_action_digest, a2.v2_action_digest)
                self.assertEqual(loaded_a2.task_plan_digest, t2.plan_digest)
                coord._validate_task_plan(loaded_t2, [loaded_a2])
            finally:
                store.close()

    def test_v2_malformed_and_unregistered_rejected(self) -> None:
        with self.assertRaises((JcsV2SchemaError, ValueError)):
            _v2_action(operation="ui.value_set")
        with self.assertRaises((JcsV2SchemaError, ValueError)):
            _v2_action(predicate_id="fs.exists")
        with self.assertRaises((JcsV2SchemaError, ValueError)):
            _v2_action(ttl_ms=0)
        with self.assertRaises(ValueError):
            ActionRecord(
                action_id="bad",
                task_id="t",
                sequence_index=0,
                operation="ui.window_activate",
                target=_v2_target(),
                target_freshness_ttl_ms=5000,
                digest_scheme=None,
            )

    def test_unmigrated_null_provenance_fails_closed_and_migration_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy.db"
            store = SqliteJarvisStore(db_path)
            a1 = _v1_action()
            t1 = TaskRecord(
                task_id="task-v1",
                correlation_id="c1",
                trace_id="tr1",
                goal_summary="v1",
                initiated_by="u",
                action_ids=("act-v1",),
                plan_digest="legacy-digest-123",
                created_at_utc="2026-12-14T00:00:00Z",
                updated_at_utc="2026-12-14T00:00:00Z",
            )
            store.save_task(t1)
            store.save_action(a1)
            store.close()

            # Simulate pre-migration legacy rows with NULL schema_provenance
            raw_conn = sqlite3.connect(str(db_path))
            raw_conn.execute("UPDATE tasks SET schema_provenance = NULL")
            raw_conn.execute("UPDATE actions SET schema_provenance = NULL")
            orig_task_json = raw_conn.execute(
                "SELECT payload_json FROM tasks WHERE task_id = 'task-v1'"
            ).fetchone()[0]
            raw_conn.commit()
            raw_conn.close()

            store2 = SqliteJarvisStore(db_path)
            try:
                # Never infer V1 from missing metadata
                with self.assertRaises(StatePersistenceError):
                    store2.get_task("task-v1")
                with self.assertRaises(StatePersistenceError):
                    store2.get_action("act-v1")

                # Interrupted migration rolls back atomically
                with self.assertRaises(StatePersistenceError):
                    store2.migrate_legacy_v1_provenance(_fail_after_tasks=True)
                with self.assertRaises(StatePersistenceError):
                    store2.get_task("task-v1")

                # Restart / retry migration succeeds and preserves original V1 payload bytes
                res1 = store2.migrate_legacy_v1_provenance()
                self.assertEqual(res1, {"tasks_migrated": 1, "actions_migrated": 1, "already_completed": 0})

                # Idempotent second run
                res2 = store2.migrate_legacy_v1_provenance()
                self.assertEqual(res2, {"tasks_migrated": 0, "actions_migrated": 0, "already_completed": 1})

                loaded = store2.get_task("task-v1")
                assert loaded is not None
                self.assertEqual(loaded.plan_digest, "legacy-digest-123")
                after_task_json = store2._conn.execute(
                    "SELECT payload_json FROM tasks WHERE task_id = 'task-v1'"
                ).fetchone()[0]
                self.assertEqual(after_task_json, orig_task_json)
            finally:
                store2.close()

    def test_conflicting_provenance_and_digest_tampering_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "tamper.db"
            store = SqliteJarvisStore(db_path)
            try:
                coord = _make_coord(store)
                a2 = _v2_action()
                t2 = coord.propose_task(
                    task_id="task-v2",
                    correlation_id="c2",
                    trace_id="tr2",
                    goal_summary="v2",
                    initiated_by="u",
                    actions=[a2],
                )
            finally:
                store.close()

            # 1. Tamper action payload_json in SQLite -> V2 load fails integrity check
            conn = sqlite3.connect(str(db_path))
            row = conn.execute("SELECT payload_json FROM actions WHERE action_id = 'act-v2'").fetchone()
            tampered_act = json.loads(row[0])
            tampered_act["timeout_ms"] = 9999
            conn.execute(
                "UPDATE actions SET payload_json = ? WHERE action_id = 'act-v2'",
                (json.dumps(tampered_act),),
            )
            conn.commit()
            conn.close()

            store2 = SqliteJarvisStore(db_path)
            try:
                with self.assertRaises(StatePersistenceError):
                    store2.get_action("act-v2")
            finally:
                store2.close()

            # 2. Conflicting schema_provenance
            conn = sqlite3.connect(str(db_path))
            conn.execute("UPDATE tasks SET schema_provenance = 'v1_legacy_provenance' WHERE task_id = 'task-v2'")
            conn.commit()
            conn.close()
            store3 = SqliteJarvisStore(db_path)
            try:
                with self.assertRaises(StatePersistenceError):
                    store3.get_task("task-v2")
            finally:
                store3.close()

            # 3. Coordinator rejects mixed V1 + V2 actions
            store4 = SqliteJarvisStore(Path(tmpdir) / "mixed.db")
            try:
                coord4 = _make_coord(store4)
                with self.assertRaises(ValueError):
                    coord4.propose_task(
                        task_id="task-mix",
                        correlation_id="cm",
                        trace_id="trm",
                        goal_summary="mix",
                        initiated_by="u",
                        actions=[_v1_action(task_id="task-mix", action_id="a1"), _v2_action(task_id="task-mix", action_id="a2", seq=1)],
                    )
                # Tampered task_plan_digest on V2 action rejected by _validate_task_plan
                with self.assertRaises(ValueError):
                    coord4._validate_task_plan(
                        t2,
                        [
                            ActionRecord(
                                **{
                                    **{f: getattr(a2, f) for f in a2.__dataclass_fields__},  # type: ignore[attr-defined]
                                    "task_plan_digest": "sha256:" + ("0" * 64),
                                }
                            )
                        ],
                    )
            finally:
                store4.close()

    def test_concurrent_migration_access_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "conc.db"
            store = SqliteJarvisStore(db_path)
            store.save_task(
                TaskRecord(
                    task_id="task-c",
                    correlation_id="cc",
                    trace_id="tc",
                    goal_summary="v1",
                    initiated_by="u",
                    action_ids=(),
                    plan_digest="d",
                    created_at_utc="2026-12-14T00:00:00Z",
                    updated_at_utc="2026-12-14T00:00:00Z",
                )
            )
            store._conn.execute("UPDATE tasks SET schema_provenance = NULL")
            errors: list[Exception] = []

            def _run() -> None:
                try:
                    store.migrate_legacy_v1_provenance()
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_run) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
            try:
                self.assertEqual(errors, [])
                self.assertIsNotNone(store.get_task("task-c"))
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
