"""Comprehensive tests for Jarvis Core Foundation v1 contracts, lifecycle, and fake adapter."""

from __future__ import annotations

import hashlib
import math
import sys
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
from jarvis_core.audit.outbox import AuditPersistenceError, InMemoryAuditOutbox
from jarvis_core.contracts.action import (
    ActionRecord,
    ActionState,
    ExpectedEffect,
    IdempotencyClass,
)
from jarvis_core.contracts.attempt import AttemptState
from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    EvidenceSourceTrust,
    FailureCategory,
    RiskClass,
)
from jarvis_core.contracts.execution import ExecutionResult
from jarvis_core.contracts.permission import ApprovalMethod, ApprovalOutcome
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.lifecycle.state_machine import (
    InvalidTransitionError,
    validate_attempt_transition,
)

SIGNING_KEY = b"jarvis-core-test-signing-key-32b"


def _future_iso(seconds: int = 120) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _past_iso(seconds: int = 10) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


class TestSchemaTightening(unittest.TestCase):
    def test_nested_dicts_are_deeply_immutable_and_json_validated(self) -> None:
        target = TargetIdentity(
            target_id="tgt-1",
            adapter_namespace="fake",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": "/tmp/a.txt", "meta": {"k": [1, 2]}},
        )
        with self.assertRaises(TypeError):
            target.semantic_locator["path"] = "/tmp/evil.txt"  # type: ignore[index]
        with self.assertRaises(TypeError):
            target.semantic_locator["meta"]["k"] = [99]  # type: ignore[index]

        with self.assertRaises(TypeError):
            TargetIdentity(
                target_id="tgt-bad",
                adapter_namespace="fake",
                strategy=LocatorStrategy.FILESYSTEM_PATH,
                semantic_locator={"bad": object()},
            )

        with self.assertRaises(ValueError):
            TargetIdentity(
                target_id="tgt-nan",
                adapter_namespace="fake",
                strategy=LocatorStrategy.FILESYSTEM_PATH,
                semantic_locator={"bad": math.nan},
            )

    def test_universal_schema_version_and_shell_forbidden(self) -> None:
        target = TargetIdentity(
            target_id="tgt-1",
            adapter_namespace="fake",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": "/tmp/a.txt"},
        )
        self.assertEqual(target.version, SCHEMA_VERSION)
        with self.assertRaises(ValueError):
            ActionRecord(
                action_id="act-1",
                task_id="task-1",
                sequence_index=0,
                operation="shell.exec",
                target=target,
            )

    def test_execution_result_rejects_independent_trust_claim(self) -> None:
        store = InMemoryEvidenceStore()
        ref = store.put(
            b"fake",
            media_type="text/plain",
            source_identity="fake.desktop:1.0",
            source_trust=EvidenceSourceTrust.INDEPENDENT_TRUSTED,
        )
        with self.assertRaises(ValueError):
            ExecutionResult(
                execution_result_id="exec-1",
                attempt_id="att-1",
                action_id="act-1",
                task_id="task-1",
                adapter_id="fake.desktop:1.0",
                adapter_reported_success=True,
                evidence_refs=(ref,),
            )


class TestCoordinatorAndVerification(unittest.TestCase):
    def setUp(self) -> None:
        self.world = FakeWorldState()
        self.evidence_store = InMemoryEvidenceStore()
        self.state_store = InMemoryTaskStateStore()
        self.audit_outbox = InMemoryAuditOutbox()
        self.adapter = FakeDesktopAdapter(self.world)
        self.observer = FakeIndependentObserver(self.world, self.evidence_store)
        self.approval_provider = InMemoryApprovalProvider(signing_key=SIGNING_KEY)
        self.policy_engine = ApprovalPolicyEngine(SIGNING_KEY)
        self.coordinator = JarvisCoordinator(
            executor=self.adapter,
            observer=self.observer,
            approval_provider=self.approval_provider,
            evidence_store=self.evidence_store,
            state_store=self.state_store,
            audit_outbox=self.audit_outbox,
            policy_engine=self.policy_engine,
        )

    def _make_fs_write_action(
        self,
        *,
        action_id: str = "act-1",
        task_id: str = "task-1",
        seq: int = 0,
        path: str = "/tmp/hello.txt",
        content: str = "hello world",
        depends_on: tuple[str, ...] = (),
        required: bool = True,
        externally_consequential: bool = True,
        risk: RiskClass = RiskClass.HIGH,
        idempotency: IdempotencyClass = IdempotencyClass.NON_IDEMPOTENT,
    ) -> ActionRecord:
        expected_hash = f"sha256:{hashlib.sha256(content.encode('utf-8')).hexdigest()}"
        target = TargetIdentity(
            target_id=f"tgt-{action_id}",
            adapter_namespace="fake",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": path},
        )
        return ActionRecord(
            action_id=action_id,
            task_id=task_id,
            sequence_index=seq,
            operation="fs.write",
            target=target,
            arguments={"content": content},
            depends_on=depends_on,
            risk_class=risk,
            idempotency=idempotency,
            required=required,
            externally_consequential=externally_consequential,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="fs.content_sha256_equals",
                    predicate_version="1.0",
                    target_id=target.target_id,
                    parameters={"sha256": expected_hash},
                ),
            ),
            trace_id="trace-1",
        )

    def test_happy_path_verified_by_independent_observer(self) -> None:
        act = self._make_fs_write_action()
        task = self.coordinator.propose_task(
            task_id="task-1",
            correlation_id="corr-1",
            trace_id="trace-1",
            goal_summary="Write hello.txt",
            initiated_by="user:local",
            actions=[act],
        )
        act, decision, err = self.coordinator.authorize_action(
            task=task, action=act, reason="Save file", expires_at_utc=_future_iso()
        )
        self.assertIsNone(err)
        assert decision is not None
        act, attempt = self.coordinator.execute_action(
            task=task, action=act, decision=decision
        )
        self.assertEqual(act.state, ActionState.VERIFIED)
        self.assertEqual(attempt.state, AttemptState.REPORTED_SUCCESS)
        task = self.coordinator.aggregate_task_state(task)
        self.assertEqual(task.state, TaskState.VERIFIED)

    def test_adapter_fabricates_success_effect_absent_never_verified(self) -> None:
        self.adapter.fabricate_success = True
        act = self._make_fs_write_action()
        task = self.coordinator.propose_task(
            task_id="task-1",
            correlation_id="corr-1",
            trace_id="trace-1",
            goal_summary="Write hello.txt",
            initiated_by="user:local",
            actions=[act],
        )
        act, decision, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="Save file", expires_at_utc=_future_iso()
        )
        assert decision is not None
        act, _ = self.coordinator.execute_action(task=task, action=act, decision=decision)
        self.assertEqual(act.state, ActionState.FAILED)
        task = self.coordinator.aggregate_task_state(task)
        self.assertEqual(task.state, TaskState.FAILED)

    def test_observer_same_id_as_adapter_rejected_as_untrusted(self) -> None:
        self.observer.spoof_as_adapter_id = self.adapter.adapter_id
        act = self._make_fs_write_action()
        task = self.coordinator.propose_task(
            task_id="task-1",
            correlation_id="corr-1",
            trace_id="trace-1",
            goal_summary="Write hello.txt",
            initiated_by="user:local",
            actions=[act],
        )
        act, decision, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="Save file", expires_at_utc=_future_iso()
        )
        assert decision is not None
        act, _ = self.coordinator.execute_action(task=task, action=act, decision=decision)
        self.assertEqual(act.state, ActionState.UNVERIFIED)

    def test_outcome_unknown_enters_reconciliation_before_verified_or_unverified(self) -> None:
        self.adapter.crash_after_apply = True
        act = self._make_fs_write_action()
        task = self.coordinator.propose_task(
            task_id="task-1",
            correlation_id="corr-1",
            trace_id="trace-1",
            goal_summary="Crash after save",
            initiated_by="user:local",
            actions=[act],
        )
        act, decision, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="Save file", expires_at_utc=_future_iso()
        )
        assert decision is not None
        act, attempt = self.coordinator.execute_action(
            task=task, action=act, decision=decision
        )
        # Must NOT immediately be UNVERIFIED
        self.assertEqual(attempt.state, AttemptState.RECONCILIATION_REQUIRED)
        self.assertEqual(act.state, ActionState.RECONCILIATION_REQUIRED)
        task = self.coordinator.aggregate_task_state(task)
        self.assertEqual(task.state, TaskState.RECONCILIATION_REQUIRED)

        # Retry of NON_IDEMPOTENT action blocked until reconciled
        with self.assertRaises(ValueError):
            self.coordinator.execute_action(task=task, action=act, decision=decision)

        # Reconcile via independent observer -> proves file WAS saved -> VERIFIED!
        act, attempt = self.coordinator.reconcile_attempt(
            task=task, action=act, attempt=attempt
        )
        self.assertEqual(act.state, ActionState.VERIFIED)
        task = self.coordinator.aggregate_task_state(task)
        self.assertEqual(task.state, TaskState.VERIFIED)

    def test_outcome_unknown_reconciliation_unavailable_becomes_unverified(self) -> None:
        self.adapter.crash_before_apply = True
        self.observer.unavailable = True
        act = self._make_fs_write_action()
        task = self.coordinator.propose_task(
            task_id="task-1",
            correlation_id="corr-1",
            trace_id="trace-1",
            goal_summary="Crash + unavailable observer",
            initiated_by="user:local",
            actions=[act],
        )
        act, decision, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="Save file", expires_at_utc=_future_iso()
        )
        assert decision is not None
        act, attempt = self.coordinator.execute_action(
            task=task, action=act, decision=decision
        )
        self.assertEqual(act.state, ActionState.RECONCILIATION_REQUIRED)
        act, attempt = self.coordinator.reconcile_attempt(
            task=task, action=act, attempt=attempt
        )
        self.assertEqual(act.state, ActionState.UNVERIFIED)
        task = self.coordinator.aggregate_task_state(task)
        self.assertEqual(task.state, TaskState.UNVERIFIED)

    def test_tampered_hmac_and_scope_mismatch_and_atomic_one_time_consume(self) -> None:
        act = self._make_fs_write_action()
        task = self.coordinator.propose_task(
            task_id="task-1",
            correlation_id="corr-1",
            trace_id="trace-1",
            goal_summary="Security checks",
            initiated_by="user:local",
            actions=[act],
        )
        act, decision, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="Save", expires_at_utc=_future_iso()
        )
        assert decision is not None

        # Tampered HMAC
        forged = replace(decision, hmac_signature="hmac-sha256:0000")
        err = self.policy_engine.validate_decision(action=act, decision=forged)
        self.assertIsNotNone(err)
        assert err is not None
        self.assertEqual(err.category, FailureCategory.APPROVAL_INVALID_SIGNATURE)

        # Scope tampering (mutated arguments after approval)
        mutated_act = replace(act, arguments={"content": "evil"}, arguments_digest="")
        err2 = self.policy_engine.validate_decision(action=mutated_act, decision=decision)
        self.assertIsNotNone(err2)
        assert err2 is not None
        self.assertEqual(err2.category, FailureCategory.SCOPE_MISMATCH)

        # Atomic one-time consumption: second consume fails
        self.approval_provider.consume_atomically(
            decision, attempt_id="att-1", now_utc=_past_iso(0)
        )
        with self.assertRaises(RuntimeError):
            self.approval_provider.consume_atomically(
                decision, attempt_id="att-2", now_utc=_past_iso(0)
            )

    def test_unknown_risk_fails_closed_and_critical_requires_os_reauth(self) -> None:
        act_unknown = self._make_fs_write_action(risk=RiskClass.UNKNOWN)
        task = self.coordinator.propose_task(
            task_id="task-1",
            correlation_id="corr-1",
            trace_id="trace-1",
            goal_summary="Unknown risk",
            initiated_by="user:local",
            actions=[act_unknown],
        )
        act_unknown, _, err = self.coordinator.authorize_action(
            task=task, action=act_unknown, reason="Test", expires_at_utc=_future_iso()
        )
        self.assertIsNotNone(err)
        self.assertEqual(act_unknown.state, ActionState.FAILED)

        act_crit = self._make_fs_write_action(action_id="act-2", risk=RiskClass.CRITICAL)
        task2 = self.coordinator.propose_task(
            task_id="task-2",
            correlation_id="corr-2",
            trace_id="trace-2",
            goal_summary="Critical without OS reauth",
            initiated_by="user:local",
            actions=[act_crit],
        )
        act_crit, _, err2 = self.coordinator.authorize_action(
            task=task2, action=act_crit, reason="Test", expires_at_utc=_future_iso()
        )
        self.assertIsNotNone(err2)
        assert err2 is not None
        self.assertEqual(err2.code, "critical_requires_os_reauth")

    def test_task_aggregation_edge_cases(self) -> None:
        # 1. Zero actions -> FAILED (INVALID_TASK)
        empty_task = self.coordinator.propose_task(
            task_id="task-empty",
            correlation_id="c",
            trace_id="t",
            goal_summary="Empty",
            initiated_by="u",
            actions=[],
        )
        self.assertEqual(empty_task.state, TaskState.FAILED)

        # 2. Dependency failure cascades
        act1 = self._make_fs_write_action(action_id="a1", task_id="task-dep", seq=0)
        act2 = self._make_fs_write_action(
            action_id="a2", task_id="task-dep", seq=1, depends_on=("a1",)
        )
        self.adapter.fabricate_success = True
        t_dep = self.coordinator.propose_task(
            task_id="task-dep",
            correlation_id="c2",
            trace_id="t2",
            goal_summary="Dep test",
            initiated_by="u",
            actions=[act1, act2],
        )
        act1, dec1, _ = self.coordinator.authorize_action(
            task=t_dep, action=act1, reason="r", expires_at_utc=_future_iso()
        )
        assert dec1 is not None
        act1, _ = self.coordinator.execute_action(task=t_dep, action=act1, decision=dec1)
        self.assertEqual(act1.state, ActionState.FAILED)
        act2, _, dep_err = self.coordinator.authorize_action(
            task=t_dep, action=act2, reason="r", expires_at_utc=_future_iso()
        )
        self.assertIsNotNone(dep_err)
        assert dep_err is not None
        self.assertEqual(dep_err.category, FailureCategory.DEPENDENCY_FAILED)
        self.assertEqual(act2.state, ActionState.FAILED)

        # 3. Optional action with externally_consequential=True & UNVERIFIED -> Task UNVERIFIED + flag
        self.adapter.fabricate_success = False
        self.observer.unavailable = True
        opt_act = self._make_fs_write_action(
            action_id="opt-1",
            task_id="task-opt",
            seq=0,
            required=False,
            externally_consequential=True,
        )
        t_opt = self.coordinator.propose_task(
            task_id="task-opt",
            correlation_id="c3",
            trace_id="t3",
            goal_summary="Optional consequential",
            initiated_by="u",
            actions=[opt_act],
        )
        opt_act, dec_opt, _ = self.coordinator.authorize_action(
            task=t_opt, action=opt_act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_opt is not None
        self.coordinator.execute_action(task=t_opt, action=opt_act, decision=dec_opt)
        t_opt = self.coordinator.aggregate_task_state(t_opt)
        self.assertEqual(t_opt.state, TaskState.UNVERIFIED)
        self.assertTrue(t_opt.has_unverified_side_effects)

    def test_audit_persistence_failure_blocks_reporting_success(self) -> None:
        self.audit_outbox.fail_on_append = True
        act = self._make_fs_write_action()
        with self.assertRaises(AuditPersistenceError):
            self.coordinator.propose_task(
                task_id="task-audit-fail",
                correlation_id="c",
                trace_id="t",
                goal_summary="Audit fail",
                initiated_by="u",
                actions=[act],
            )

    def test_illegal_attempt_transition_rejected(self) -> None:
        with self.assertRaises(InvalidTransitionError):
            validate_attempt_transition(
                AttemptState.OUTCOME_UNKNOWN, AttemptState.REPORTED_SUCCESS
            )


if __name__ == "__main__":
    unittest.main()
