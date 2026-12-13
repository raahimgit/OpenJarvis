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
    Precondition,
)
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    EvidenceSourceTrust,
    FailureCategory,
    FailureRecord,
    RiskClass,
)
from jarvis_core.contracts.execution import ExecutionResult
from jarvis_core.contracts.permission import ApprovalMethod, ApprovalOutcome
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.contracts.verification import VerificationOutcome, VerificationPhase
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.lifecycle.state_machine import (
    InvalidTransitionError,
    validate_attempt_transition,
    validate_task_transition,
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
        persisted_action = self.coordinator._state_store.get_action(act.action_id)
        self.assertIsNotNone(persisted_action)
        self.assertEqual(persisted_action.task_plan_digest, task.plan_digest)
        self.coordinator._validate_task_plan(task, [persisted_action])
        # A previously persisted one-action record may predate task digest
        # propagation; it remains readable, but conflicting digests do not.
        with self.assertRaisesRegex(ValueError, "missing its immutable plan digest"):
            self.coordinator._validate_task_plan(replace(task, plan_digest=""), [persisted_action])
        with self.assertRaisesRegex(ValueError, "Task plan changed after proposal"):
            self.coordinator._validate_task_plan(
                replace(task, plan_digest="sha256:wrong"), [persisted_action]
            )
        self.coordinator._validate_task_plan(
            task, [replace(persisted_action, task_plan_digest="")]
        )
        with self.assertRaisesRegex(ValueError, "different immutable task plan"):
            self.coordinator._validate_task_plan(
                task, [replace(persisted_action, task_plan_digest="sha256:wrong")]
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
            task=task2, action=act_crit, reason="Test", expires_at_utc=_future_iso(60)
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

    def test_illegal_task_transition_rejected_and_valid_progression_recorded(self) -> None:
        with self.assertRaises(InvalidTransitionError):
            validate_task_transition(TaskState.PROPOSED, TaskState.VERIFIED)

        act = self._make_fs_write_action(task_id="task-prog")
        task = self.coordinator.propose_task(
            task_id="task-prog",
            correlation_id="c",
            trace_id="t",
            goal_summary="Progression",
            initiated_by="u",
            actions=[act],
        )
        self.assertEqual(self.state_store.get_task("task-prog").state, TaskState.PROPOSED)  # type: ignore[union-attr]
        act, dec, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        self.assertEqual(self.state_store.get_task("task-prog").state, TaskState.AUTHORIZED)  # type: ignore[union-attr]
        assert dec is not None
        self.coordinator.execute_action(task=task, action=act, decision=dec)
        self.assertEqual(self.state_store.get_task("task-prog").state, TaskState.OBSERVING)  # type: ignore[union-attr]
        final_task = self.coordinator.aggregate_task_state(task)
        self.assertEqual(final_task.state, TaskState.VERIFIED)

    def test_unverified_dependency_blocked_at_authorize_and_changed_dep_blocked_at_execute(self) -> None:
        act1 = self._make_fs_write_action(action_id="d1", task_id="task-d", seq=0)
        act2 = self._make_fs_write_action(
            action_id="d2", task_id="task-d", seq=1, depends_on=("d1",)
        )
        t = self.coordinator.propose_task(
            task_id="task-d",
            correlation_id="c",
            trace_id="t",
            goal_summary="Deps",
            initiated_by="u",
            actions=[act1, act2],
        )
        # d1 is still PROPOSED -> authorizing d2 must fail
        act2_blocked, _, err = self.coordinator.authorize_action(
            task=t, action=act2, reason="r", expires_at_utc=_future_iso()
        )
        self.assertIsNotNone(err)
        assert err is not None
        self.assertEqual(err.category, FailureCategory.DEPENDENCY_FAILED)
        self.assertEqual(act2_blocked.state, ActionState.FAILED)

        # Now test dependency changing between authorization and execution
        act1_b = self._make_fs_write_action(action_id="d1b", task_id="task-d2", seq=0)
        act2_b = self._make_fs_write_action(
            action_id="d2b", task_id="task-d2", seq=1, depends_on=("d1b",)
        )
        t2 = self.coordinator.propose_task(
            task_id="task-d2",
            correlation_id="c2",
            trace_id="t2",
            goal_summary="Dep change",
            initiated_by="u",
            actions=[act1_b, act2_b],
        )
        act1_b, dec1_b, _ = self.coordinator.authorize_action(
            task=t2, action=act1_b, reason="r", expires_at_utc=_future_iso()
        )
        assert dec1_b is not None
        act1_b, _ = self.coordinator.execute_action(task=t2, action=act1_b, decision=dec1_b)
        self.assertEqual(act1_b.state, ActionState.VERIFIED)

        act2_b, dec2_b, err2 = self.coordinator.authorize_action(
            task=t2, action=act2_b, reason="r", expires_at_utc=_future_iso()
        )
        self.assertIsNone(err2)
        assert dec2_b is not None

        # Simulate dependency invalidation before execution
        self.state_store.save_action(replace(act1_b, state=ActionState.UNVERIFIED))
        act2_b, att2_b = self.coordinator.execute_action(
            task=t2, action=act2_b, decision=dec2_b
        )
        self.assertEqual(act2_b.state, ActionState.FAILED)
        assert att2_b.failure is not None
        self.assertEqual(att2_b.failure.category, FailureCategory.DEPENDENCY_FAILED)
        # Approval must NOT be consumed
        grant = self.approval_provider.get_grant_state(dec2_b.permission_decision_id)
        assert grant is not None
        self.assertEqual(grant.uses_remaining, 1)

    def test_precondition_failure_blocks_execution_without_consuming_approval(self) -> None:
        base = self._make_fs_write_action(action_id="pre-1", task_id="task-pre")
        pre = Precondition(
            predicate_id="fs.file_exists",
            predicate_version="1.0",
            target_id=base.target.target_id,
            parameters={"expected": True},
        )
        act = replace(base, preconditions=(pre,))
        t = self.coordinator.propose_task(
            task_id="task-pre",
            correlation_id="c",
            trace_id="t",
            goal_summary="Precondition",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coordinator.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        # File does not exist in world -> precondition fails
        act, att = self.coordinator.execute_action(task=t, action=act, decision=dec)
        self.assertEqual(act.state, ActionState.FAILED)
        assert att.failure is not None
        self.assertEqual(att.failure.category, FailureCategory.PRECONDITION_FAILED)
        grant = self.approval_provider.get_grant_state(dec.permission_decision_id)
        assert grant is not None
        self.assertEqual(grant.uses_remaining, 1)

    def test_expired_task_and_stale_target_do_not_consume_approval(self) -> None:
        # 1. Expired task at authorize
        act_exp = self._make_fs_write_action(action_id="exp-1", task_id="task-exp")
        t_exp = self.coordinator.propose_task(
            task_id="task-exp",
            correlation_id="c",
            trace_id="t",
            goal_summary="Expired",
            initiated_by="u",
            actions=[act_exp],
            expires_at_utc=_past_iso(),
        )
        act_exp, _, err = self.coordinator.authorize_action(
            task=t_exp, action=act_exp, reason="r", expires_at_utc=_future_iso()
        )
        self.assertIsNotNone(err)
        assert err is not None
        self.assertEqual(err.code, "task_expired")

        # 2. Stale target at execute
        self.adapter.return_stale_timestamp = True
        act_stale = self._make_fs_write_action(action_id="st-1", task_id="task-stale")
        t_stale = self.coordinator.propose_task(
            task_id="task-stale",
            correlation_id="c",
            trace_id="t",
            goal_summary="Stale",
            initiated_by="u",
            actions=[act_stale],
        )
        act_stale, dec_stale, _ = self.coordinator.authorize_action(
            task=t_stale, action=act_stale, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_stale is not None
        act_stale, att_stale = self.coordinator.execute_action(
            task=t_stale, action=act_stale, decision=dec_stale
        )
        self.assertEqual(act_stale.state, ActionState.FAILED)
        assert att_stale.failure is not None
        self.assertEqual(att_stale.failure.category, FailureCategory.TARGET_STALE)
        grant = self.approval_provider.get_grant_state(dec_stale.permission_decision_id)
        assert grant is not None
        self.assertEqual(grant.uses_remaining, 1)

    def test_cancellation_before_and_during_execution(self) -> None:
        # 1. Cancel before execution -> approval not consumed
        act1 = self._make_fs_write_action(action_id="c-1", task_id="task-c1")
        t1 = self.coordinator.propose_task(
            task_id="task-c1",
            correlation_id="c",
            trace_id="t",
            goal_summary="Cancel before exec",
            initiated_by="u",
            actions=[act1],
        )
        act1, dec1, _ = self.coordinator.authorize_action(
            task=t1, action=act1, reason="r", expires_at_utc=_future_iso()
        )
        assert dec1 is not None
        t1 = self.coordinator.cancel_task(t1)
        self.assertEqual(t1.state, TaskState.CANCELLED)
        self.assertEqual(self.state_store.get_action("c-1").state, ActionState.CANCELLED)  # type: ignore[union-attr]
        grant = self.approval_provider.get_grant_state(dec1.permission_decision_id)
        assert grant is not None
        self.assertEqual(grant.uses_remaining, 1)

        # 2. Cancel during RUNNING execution when adapter cannot confirm stop -> RECONCILIATION_REQUIRED
        act2 = self._make_fs_write_action(action_id="c-2", task_id="task-c2")
        t2 = self.coordinator.propose_task(
            task_id="task-c2",
            correlation_id="c2",
            trace_id="t2",
            goal_summary="Cancel while running",
            initiated_by="u",
            actions=[act2],
        )
        act2, dec2, _ = self.coordinator.authorize_action(
            task=t2, action=act2, reason="r", expires_at_utc=_future_iso()
        )
        assert dec2 is not None
        att_running = AttemptRecord(
            attempt_id="att-running-1",
            action_id=act2.action_id,
            task_id=t2.task_id,
            attempt_number=1,
            permission_decision_id=dec2.permission_decision_id,
            state=AttemptState.RUNNING,
        )
        self.state_store.save_attempt(att_running)
        self.state_store.save_action(
            replace(act2, state=ActionState.EXECUTING, attempt_ids=("att-running-1",))
        )
        self.state_store.save_task(replace(t2, state=TaskState.EXECUTING))
        self.adapter.allow_cancel = False
        t2_cancelled = self.coordinator.cancel_task(t2)
        self.assertEqual(t2_cancelled.state, TaskState.RECONCILIATION_REQUIRED)
        self.assertEqual(
            self.state_store.get_action("c-2").state,  # type: ignore[union-attr]
            ActionState.RECONCILIATION_REQUIRED,
        )
        self.assertEqual(
            self.state_store.get_attempt("att-running-1").state,  # type: ignore[union-attr]
            AttemptState.RECONCILIATION_REQUIRED,
        )

    def test_max_attempts_and_invalid_action_state_do_not_consume_approval(self) -> None:
        # 1. Invalid action state (PROPOSED) must not consume approval
        act_prop = self._make_fs_write_action(action_id="inv-1", task_id="task-inv")
        t_inv = self.coordinator.propose_task(
            task_id="task-inv",
            correlation_id="c",
            trace_id="t",
            goal_summary="Invalid state",
            initiated_by="u",
            actions=[act_prop],
        )
        req = self.policy_engine.build_request(
            permission_request_id="preq-inv",
            action=act_prop,
            reason="r",
            expires_at_utc=_future_iso(),
        )
        dec_inv = self.approval_provider.request_approval(req)
        with self.assertRaises(InvalidTransitionError):
            self.coordinator.execute_action(task=t_inv, action=act_prop, decision=dec_inv)
        grant = self.approval_provider.get_grant_state(dec_inv.permission_decision_id)
        assert grant is not None
        self.assertEqual(grant.uses_remaining, 1)

        # 2. Max attempts exceeded
        act_max = replace(
            self._make_fs_write_action(action_id="max-1", task_id="task-max"),
            max_attempts=1,
            attempt_ids=("att-prev",),
        )
        t_max = self.coordinator.propose_task(
            task_id="task-max",
            correlation_id="c",
            trace_id="t",
            goal_summary="Max attempts",
            initiated_by="u",
            actions=[act_max],
        )
        act_max, dec_max, _ = self.coordinator.authorize_action(
            task=t_max, action=act_max, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_max is not None
        act_max, att_max = self.coordinator.execute_action(
            task=t_max, action=act_max, decision=dec_max
        )
        self.assertEqual(act_max.state, ActionState.FAILED)
        assert att_max.failure is not None
        self.assertEqual(att_max.failure.code, "max_attempts_exceeded")
        grant2 = self.approval_provider.get_grant_state(dec_max.permission_decision_id)
        assert grant2 is not None
        self.assertEqual(grant2.uses_remaining, 1)

    def test_attempt_linkage_rejection_vs_cancellation_and_retry_budget(self) -> None:
        # 1. Pre-execution rejection -> AttemptState.REJECTED, linked via rejected_attempt_ids,
        # does NOT consume max_attempts execution budget.
        base = self._make_fs_write_action(action_id="lnk-1", task_id="task-lnk")
        pre = Precondition(
            predicate_id="fs.file_exists",
            predicate_version="1.0",
            target_id=base.target.target_id,
            parameters={"expected": True},
        )
        act = replace(base, preconditions=(pre,), max_attempts=1)
        t = self.coordinator.propose_task(
            task_id="task-lnk",
            correlation_id="c",
            trace_id="t",
            goal_summary="Linkage & budget",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coordinator.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act, att_rej = self.coordinator.execute_action(task=t, action=act, decision=dec)
        self.assertEqual(att_rej.state, AttemptState.REJECTED)
        self.assertIn(att_rej.attempt_id, act.rejected_attempt_ids)
        self.assertIn(att_rej.attempt_id, act.all_attempt_ids)
        self.assertEqual(act.attempt_ids, ())  # Execution budget untouched
        persisted_attempts = self.state_store.list_attempts(act.action_id)
        self.assertEqual({a.attempt_id for a in persisted_attempts}, set(act.all_attempt_ids))

        # 2. Genuine cancellation before execution -> AttemptState.CANCELLED (not REJECTED)
        act_c = self._make_fs_write_action(action_id="lnk-c", task_id="task-lnk-c")
        t_c = self.coordinator.propose_task(
            task_id="task-lnk-c",
            correlation_id="c",
            trace_id="t",
            goal_summary="Cancel vs reject",
            initiated_by="u",
            actions=[act_c],
        )
        act_c, dec_c, _ = self.coordinator.authorize_action(
            task=t_c, action=act_c, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_c is not None
        self.state_store.save_task(replace(t_c, cancellation_requested=True))
        act_c, att_can = self.coordinator.execute_action(task=t_c, action=act_c, decision=dec_c)
        self.assertEqual(att_can.state, AttemptState.CANCELLED)
        self.assertEqual(act_c.state, ActionState.CANCELLED)
        self.assertIn(att_can.attempt_id, act_c.rejected_attempt_ids)

    def test_retryable_vs_terminal_pre_execution_rejection_lifecycle(self) -> None:
        # Retryable rejection transitions AUTHORIZED -> PROPOSED (can be reauthorized)
        act = self._make_fs_write_action(action_id="ret-1", task_id="task-ret")
        t = self.coordinator.propose_task(
            task_id="task-ret",
            correlation_id="c",
            trace_id="t",
            goal_summary="Retryable vs terminal",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coordinator.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        retryable_fail = FailureRecord(
            category=FailureCategory.TARGET_STALE,
            code="transient_stale",
            message="Transiently stale",
            retryable=True,
            requires_reconciliation=False,
        )
        act_prop, att_rej = self.coordinator._fail_before_consume(
            task=t,
            action=act,
            decision=dec,
            failure=retryable_fail,
            event_type="action_pre_execution_rejected",
        )
        self.assertEqual(att_rej.state, AttemptState.REJECTED)
        self.assertEqual(act_prop.state, ActionState.PROPOSED)
        self.assertEqual(act_prop.attempt_ids, ())
        # Re-authorization succeeds from PROPOSED and actual execution counts toward max_attempts=1
        act_reauth, dec2, err2 = self.coordinator.authorize_action(
            task=t, action=act_prop, reason="retry", expires_at_utc=_future_iso()
        )
        self.assertIsNone(err2)
        assert dec2 is not None
        act_exec, att_exec = self.coordinator.execute_action(
            task=t, action=act_reauth, decision=dec2
        )
        self.assertEqual(act_exec.state, ActionState.VERIFIED)
        self.assertEqual(len(act_exec.attempt_ids), 1)
        self.assertEqual(att_exec.attempt_number, 1)

        # Terminal rejection (retryable=False) transitions AUTHORIZED -> FAILED (cannot reauthorize)
        act2 = self._make_fs_write_action(action_id="term-1", task_id="task-term")
        t2 = self.coordinator.propose_task(
            task_id="task-term",
            correlation_id="c2",
            trace_id="t2",
            goal_summary="Terminal",
            initiated_by="u",
            actions=[act2],
        )
        act2, dec_t, _ = self.coordinator.authorize_action(
            task=t2, action=act2, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_t is not None
        terminal_fail = FailureRecord(
            category=FailureCategory.POLICY_DENIAL,
            code="terminal_policy",
            message="Denied",
            retryable=False,
            requires_reconciliation=False,
        )
        act2_failed, _ = self.coordinator._fail_before_consume(
            task=t2,
            action=act2,
            decision=dec_t,
            failure=terminal_fail,
            event_type="action_pre_execution_rejected",
        )
        self.assertEqual(act2_failed.state, ActionState.FAILED)
        with self.assertRaises(InvalidTransitionError):
            self.coordinator.authorize_action(
                task=t2, action=act2_failed, reason="retry", expires_at_utc=_future_iso()
            )

    def test_precondition_verification_ids_persistence_and_audit_traceability(self) -> None:
        # 1. Failed precondition -> VerificationRecord persisted & audited with unique ID
        base_fail = self._make_fs_write_action(
            action_id="pre-a1", task_id="task-pre-trace", path="/tmp/pre_trace.txt"
        )
        pre_fail = Precondition(
            predicate_id="fs.file_exists",
            predicate_version="1.0",
            target_id=base_fail.target.target_id,
            parameters={"expected": True},
        )
        act_fail = replace(base_fail, preconditions=(pre_fail,))
        t_fail = self.coordinator.propose_task(
            task_id="task-pre-trace",
            correlation_id="c-pre",
            trace_id="trace-pre",
            goal_summary="Precondition fail trace",
            initiated_by="u",
            actions=[act_fail],
        )
        act_fail, dec_fail, _ = self.coordinator.authorize_action(
            task=t_fail, action=act_fail, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_fail is not None
        act_fail, att_fail = self.coordinator.execute_action(
            task=t_fail, action=act_fail, decision=dec_fail
        )
        self.assertIsNotNone(att_fail.verification_id)
        assert att_fail.verification_id is not None
        ver_fail = self.state_store.get_verification(att_fail.verification_id)
        assert ver_fail is not None
        self.assertEqual(ver_fail.outcome, VerificationOutcome.FAILED)
        self.assertEqual(ver_fail.phase, VerificationPhase.PRECONDITION)
        self.assertIsNone(ver_fail.attempt_id)
        self.assertEqual(ver_fail.action_id, "pre-a1")
        self.assertEqual(ver_fail.task_id, "task-pre-trace")
        self.assertIsNotNone(ver_fail.preflight_check_id)
        obs_fail = self.state_store.get_observation(ver_fail.observation_ids[0])
        assert obs_fail is not None
        self.assertIsNone(obs_fail.attempt_id)
        self.assertEqual(obs_fail.preflight_check_id, ver_fail.preflight_check_id)

        fail_events = [
            e
            for e in self.audit_outbox.list_events("task-pre-trace")
            if e.event_type == "precondition_failed"
        ]
        self.assertEqual(len(fail_events), 1)
        self.assertEqual(fail_events[0].payload["verification_id"], ver_fail.verification_id)

        # 2. Passing precondition -> VerificationRecord persisted & audited with distinct ID
        self.world.files["/tmp/pre_ok.txt"] = b"initial"
        base_ok = self._make_fs_write_action(
            action_id="pre-a2", task_id="task-pre-ok", path="/tmp/pre_ok.txt"
        )
        pre_ok = Precondition(
            predicate_id="fs.file_exists",
            predicate_version="1.0",
            target_id=base_ok.target.target_id,
            parameters={"expected": True},
        )
        act_ok = replace(base_ok, preconditions=(pre_ok,))
        t_ok = self.coordinator.propose_task(
            task_id="task-pre-ok",
            correlation_id="c-ok",
            trace_id="trace-ok",
            goal_summary="Precondition pass trace",
            initiated_by="u",
            actions=[act_ok],
        )
        act_ok, dec_ok, _ = self.coordinator.authorize_action(
            task=t_ok, action=act_ok, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_ok is not None
        act_ok, _ = self.coordinator.execute_action(
            task=t_ok, action=act_ok, decision=dec_ok
        )
        self.assertEqual(act_ok.state, ActionState.VERIFIED)
        pass_events = [
            e
            for e in self.audit_outbox.list_events("task-pre-ok")
            if e.event_type == "precondition_passed"
        ]
        self.assertEqual(len(pass_events), 1)
        pass_ver_id = str(pass_events[0].payload["verification_id"])
        self.assertNotEqual(pass_ver_id, ver_fail.verification_id)
        ver_pass = self.state_store.get_verification(pass_ver_id)
        assert ver_pass is not None
        self.assertEqual(ver_pass.outcome, VerificationOutcome.VERIFIED)
        self.assertEqual(ver_pass.phase, VerificationPhase.PRECONDITION)
        self.assertIsNone(ver_pass.attempt_id)
        self.assertEqual(ver_pass.action_id, "pre-a2")
        self.assertEqual(ver_pass.task_id, "task-pre-ok")

    def test_superseded_decision_rejected_and_current_decision_remains_usable(self) -> None:
        act = self._make_fs_write_action(action_id="sup-1", task_id="task-sup")
        task = self.coordinator.propose_task(
            task_id="task-sup",
            correlation_id="c-sup",
            trace_id="trace-sup",
            goal_summary="Supersession",
            initiated_by="u",
            actions=[act],
        )
        act1, dec1, err1 = self.coordinator.authorize_action(
            task=task, action=act, reason="r1", expires_at_utc=_future_iso()
        )
        self.assertIsNone(err1)
        assert dec1 is not None
        self.assertEqual(act1.active_permission_decision_id, dec1.permission_decision_id)

        # Trigger retryable pre-execution rejection -> AUTHORIZED -> PROPOSED, active cleared & dec1 revoked
        retryable_fail = FailureRecord(
            category=FailureCategory.TARGET_STALE,
            code="transient_stale",
            message="Transiently stale",
            retryable=True,
            requires_reconciliation=False,
        )
        act_prop, att_rej1 = self.coordinator._fail_before_consume(
            task=task,
            action=act1,
            decision=dec1,
            failure=retryable_fail,
            event_type="action_pre_execution_rejected",
        )
        self.assertEqual(act_prop.state, ActionState.PROPOSED)
        self.assertIsNone(act_prop.active_permission_decision_id)
        self.assertEqual(att_rej1.state, AttemptState.REJECTED)
        g1 = self.approval_provider.get_grant_state(dec1.permission_decision_id)
        assert g1 is not None
        self.assertIsNotNone(g1.revoked_at_utc)

        # Reauthorize with dec2
        act2, dec2, err2 = self.coordinator.authorize_action(
            task=task, action=act_prop, reason="r2", expires_at_utc=_future_iso()
        )
        self.assertIsNone(err2)
        assert dec2 is not None
        self.assertNotEqual(dec1.permission_decision_id, dec2.permission_decision_id)
        self.assertEqual(act2.active_permission_decision_id, dec2.permission_decision_id)

        # Submit stale dec1 while dec2 is active -> rejected, dec2 NOT consumed, act2 stays AUTHORIZED
        act_after_stale, att_stale = self.coordinator.execute_action(
            task=task, action=act2, decision=dec1
        )
        self.assertEqual(act_after_stale.state, ActionState.AUTHORIZED)
        self.assertEqual(
            act_after_stale.active_permission_decision_id, dec2.permission_decision_id
        )
        self.assertEqual(att_stale.state, AttemptState.REJECTED)
        self.assertEqual(att_stale.permission_decision_id, dec1.permission_decision_id)
        assert att_stale.failure is not None
        self.assertEqual(att_stale.failure.code, "superseded_or_inactive_decision")
        self.assertEqual(act_after_stale.attempt_ids, ())
        g2 = self.approval_provider.get_grant_state(dec2.permission_decision_id)
        assert g2 is not None
        self.assertEqual(g2.uses_remaining, 1)

        # Audit attribution: blocked event records dec1
        blocked_evts = [
            e
            for e in self.audit_outbox.list_events("task-sup")
            if e.event_type == "action_execution_blocked"
        ]
        self.assertEqual(len(blocked_evts), 1)
        self.assertEqual(
            blocked_evts[0].payload["permission_decision_id"], dec1.permission_decision_id
        )

        # Current dec2 remains usable and executes cleanly
        act_final, att_ok = self.coordinator.execute_action(
            task=task, action=act_after_stale, decision=dec2
        )
        self.assertEqual(act_final.state, ActionState.VERIFIED)
        self.assertEqual(att_ok.permission_decision_id, dec2.permission_decision_id)
        started_evts = [
            e
            for e in self.audit_outbox.list_events("task-sup")
            if e.event_type == "attempt_started"
        ]
        self.assertEqual(len(started_evts), 1)
        self.assertEqual(
            started_evts[0].payload["permission_decision_id"], dec2.permission_decision_id
        )

    def test_consumed_approval_cannot_be_reused(self) -> None:
        act = replace(
            self._make_fs_write_action(action_id="cons-1", task_id="task-cons"),
            idempotency=IdempotencyClass.IDEMPOTENT,
            max_attempts=2,
        )
        task = self.coordinator.propose_task(
            task_id="task-cons",
            correlation_id="c",
            trace_id="t",
            goal_summary="Consumed reuse",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act_done, _ = self.coordinator.execute_action(task=task, action=act, decision=dec)
        self.assertEqual(act_done.state, ActionState.VERIFIED)

        # Even if an action is forced back to AUTHORIZED with the same decision ID, consumed grant is rejected
        act_replayed = replace(act_done, state=ActionState.AUTHORIZED)
        act_blocked, att_blocked = self.coordinator.execute_action(
            task=task, action=act_replayed, decision=dec
        )
        self.assertEqual(act_blocked.state, ActionState.FAILED)
        self.assertEqual(att_blocked.state, AttemptState.REJECTED)
        assert att_blocked.failure is not None
        self.assertEqual(att_blocked.failure.category, FailureCategory.APPROVAL_ALREADY_CONSUMED)

    def test_revoked_approval_fails_closed_before_target_or_consumption(self) -> None:
        # Configure adapter to raise TARGET_STALE if resolve_target were called
        self.adapter.stale_target = True
        act = self._make_fs_write_action(action_id="rev-1", task_id="task-rev")
        task = self.coordinator.propose_task(
            task_id="task-rev",
            correlation_id="c",
            trace_id="t",
            goal_summary="Revoked",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coordinator.authorize_action(
            task=task, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        self.approval_provider.revoke(dec.permission_decision_id, reason="user_revoked")
        act_res, att_res = self.coordinator.execute_action(task=task, action=act, decision=dec)
        self.assertEqual(act_res.state, ActionState.FAILED)
        self.assertEqual(att_res.state, AttemptState.REJECTED)
        assert att_res.failure is not None
        self.assertEqual(att_res.failure.category, FailureCategory.APPROVAL_REVOKED)

    def test_expired_and_denied_approvals_rejected(self) -> None:
        # 1. Denied approval cannot authorize execution
        self.approval_provider.auto_outcome = ApprovalOutcome.DENIED
        act_den = self._make_fs_write_action(action_id="den-1", task_id="task-den")
        t_den = self.coordinator.propose_task(
            task_id="task-den",
            correlation_id="c",
            trace_id="t",
            goal_summary="Denied",
            initiated_by="u",
            actions=[act_den],
        )
        act_den, dec_den, err_den = self.coordinator.authorize_action(
            task=t_den, action=act_den, reason="r", expires_at_utc=_future_iso()
        )
        self.assertEqual(act_den.state, ActionState.FAILED)
        self.assertIsNotNone(err_den)
        assert err_den is not None
        self.assertEqual(err_den.category, FailureCategory.POLICY_DENIAL)

        # 2. Expired approval rejected at execute_action
        self.approval_provider.auto_outcome = ApprovalOutcome.APPROVED
        act_exp = self._make_fs_write_action(action_id="exp-dec-1", task_id="task-exp-dec")
        t_exp = self.coordinator.propose_task(
            task_id="task-exp-dec",
            correlation_id="c",
            trace_id="t",
            goal_summary="Expired decision",
            initiated_by="u",
            actions=[act_exp],
        )
        act_exp, dec_exp, err_auth = self.coordinator.authorize_action(
            task=t_exp, action=act_exp, reason="r", expires_at_utc=_future_iso(120)
        )
        self.assertIsNone(err_auth)
        assert dec_exp is not None
        # Re-sign an expired copy? Instead, test with an expired decision directly stored as active:
        from jarvis_core.lifecycle.policy import sign_decision

        expired_dec = sign_decision(
            replace(dec_exp, expires_at_utc=_past_iso(5)), SIGNING_KEY
        )
        act_exp_active = replace(
            act_exp, active_permission_decision_id=expired_dec.permission_decision_id
        )
        act_exp_res, att_exp_res = self.coordinator.execute_action(
            task=t_exp, action=act_exp_active, decision=expired_dec
        )
        self.assertEqual(act_exp_res.state, ActionState.FAILED)
        assert att_exp_res.failure is not None
        self.assertEqual(att_exp_res.failure.category, FailureCategory.APPROVAL_EXPIRED)

    def test_cross_action_decision_reuse_rejected_without_consumption(self) -> None:
        a1 = self._make_fs_write_action(action_id="xa-1", task_id="task-xa", seq=0)
        a2 = self._make_fs_write_action(action_id="xa-2", task_id="task-xa", seq=1)
        task = self.coordinator.propose_task(
            task_id="task-xa",
            correlation_id="c",
            trace_id="t",
            goal_summary="Cross action",
            initiated_by="u",
            actions=[a1, a2],
        )
        a1, dec1, _ = self.coordinator.authorize_action(
            task=task, action=a1, reason="r1", expires_at_utc=_future_iso()
        )
        a2, dec2, _ = self.coordinator.authorize_action(
            task=task, action=a2, reason="r2", expires_at_utc=_future_iso()
        )
        assert dec1 is not None and dec2 is not None

        a2_res, att_res = self.coordinator.execute_action(task=task, action=a2, decision=dec1)
        self.assertEqual(a2_res.state, ActionState.AUTHORIZED)
        self.assertEqual(att_res.state, AttemptState.REJECTED)
        assert att_res.failure is not None
        self.assertEqual(att_res.failure.code, "superseded_or_inactive_decision")
        g1 = self.approval_provider.get_grant_state(dec1.permission_decision_id)
        g2 = self.approval_provider.get_grant_state(dec2.permission_decision_id)
        assert g1 is not None and g2 is not None
        self.assertEqual(g1.uses_remaining, 1)
        self.assertEqual(g2.uses_remaining, 1)

    def test_cancellation_clears_and_revokes_authorized_decision_without_affecting_others(self) -> None:
        a_cancel = self._make_fs_write_action(action_id="ca-1", task_id="task-ca")
        t_cancel = self.coordinator.propose_task(
            task_id="task-ca",
            correlation_id="c1",
            trace_id="t1",
            goal_summary="Cancel auth",
            initiated_by="u",
            actions=[a_cancel],
        )
        a_other = self._make_fs_write_action(action_id="ca-other", task_id="task-other")
        t_other = self.coordinator.propose_task(
            task_id="task-other",
            correlation_id="c2",
            trace_id="t2",
            goal_summary="Other task",
            initiated_by="u",
            actions=[a_other],
        )
        a_cancel, dec_cancel, _ = self.coordinator.authorize_action(
            task=t_cancel, action=a_cancel, reason="r", expires_at_utc=_future_iso()
        )
        a_other, dec_other, _ = self.coordinator.authorize_action(
            task=t_other, action=a_other, reason="r", expires_at_utc=_future_iso()
        )
        assert dec_cancel is not None and dec_other is not None

        t_cancel = self.coordinator.cancel_task(t_cancel)
        self.assertEqual(t_cancel.state, TaskState.CANCELLED)
        a_cancel_stored = self.state_store.get_action("ca-1")
        assert a_cancel_stored is not None
        self.assertEqual(a_cancel_stored.state, ActionState.CANCELLED)
        self.assertIsNone(a_cancel_stored.active_permission_decision_id)

        g_cancel = self.approval_provider.get_grant_state(dec_cancel.permission_decision_id)
        g_other = self.approval_provider.get_grant_state(dec_other.permission_decision_id)
        assert g_cancel is not None and g_other is not None
        self.assertIsNotNone(g_cancel.revoked_at_utc)
        self.assertIsNone(g_other.revoked_at_utc)
        self.assertEqual(g_other.uses_remaining, 1)

        with self.assertRaises(InvalidTransitionError):
            self.coordinator.execute_action(
                task=t_cancel, action=a_cancel_stored, decision=dec_cancel
            )

    def _propose_multi(self, task_id: str, actions: tuple[ActionRecord, ...]):
        return self.coordinator.propose_task(
            task_id=task_id,
            correlation_id="multi-corr",
            trace_id="multi-trace",
            goal_summary="Bounded multi-action test",
            initiated_by="user:local",
            actions=actions,
        )

    def test_multi_action_authorizes_complete_plan_then_verifies_in_order(self) -> None:
        actions = (
            self._make_fs_write_action(action_id="multi-1", task_id="multi", seq=0),
            self._make_fs_write_action(
                action_id="multi-2", task_id="multi", seq=1,
                path="/tmp/multi-2.txt", content="second", depends_on=("multi-1",),
            ),
            self._make_fs_write_action(
                action_id="multi-3", task_id="multi", seq=2,
                path="/tmp/multi-3.txt", content="third", depends_on=("multi-2",),
            ),
        )
        task = self._propose_multi("multi", actions)
        persisted_actions = tuple(self.state_store.list_actions(task.task_id))
        self.assertTrue(
            all(action.task_plan_digest == task.plan_digest for action in persisted_actions)
        )
        self.coordinator._validate_task_plan(task, persisted_actions)
        with self.assertRaisesRegex(ValueError, "complete task plan"):
            self.coordinator._validate_task_plan(
                task,
                (replace(persisted_actions[0], task_plan_digest=""), *persisted_actions[1:]),
            )
        with self.assertRaisesRegex(ValueError, "different immutable task plan"):
            self.coordinator._validate_task_plan(
                task,
                (
                    replace(persisted_actions[0], task_plan_digest="sha256:wrong"),
                    *persisted_actions[1:],
                ),
            )
        task, decisions, failure = self.coordinator.authorize_task(
            task=task, reason="approved complete plan", expires_at_utc=_future_iso()
        )
        self.assertIsNone(failure)
        self.assertEqual(set(decisions), {action.action_id for action in actions})
        task, final_actions, attempts = self.coordinator.execute_task(
            task=task, decisions=decisions
        )
        self.assertEqual(task.state, TaskState.VERIFIED)
        self.assertEqual([action.sequence_index for action in final_actions], [0, 1, 2])
        self.assertTrue(all(action.state == ActionState.VERIFIED for action in final_actions))
        self.assertEqual(len(attempts), 3)

    def test_two_independent_actions_execute_as_one_authorized_request(self) -> None:
        actions = (
            self._make_fs_write_action(action_id="ind-1", task_id="ind", seq=0),
            self._make_fs_write_action(
                action_id="ind-2", task_id="ind", seq=1,
                path="/tmp/ind-2.txt", content="independent",
            ),
        )
        task = self._propose_multi("ind", actions)
        task, decisions, failure = self.coordinator.authorize_task(
            task=task, reason="approved complete plan", expires_at_utc=_future_iso()
        )
        self.assertIsNone(failure)
        task, final_actions, attempts = self.coordinator.execute_task(
            task=task, decisions=decisions
        )
        self.assertEqual(task.state, TaskState.VERIFIED)
        self.assertEqual([action.action_id for action in final_actions], ["ind-1", "ind-2"])
        self.assertEqual(len(attempts), 2)

    def test_multi_action_rejects_missing_or_forward_dependency(self) -> None:
        actions = (
            self._make_fs_write_action(
                action_id="bad-dep-1", task_id="bad-dep", seq=0,
                depends_on=("bad-dep-2",),
            ),
            self._make_fs_write_action(
                action_id="bad-dep-2", task_id="bad-dep", seq=1,
                path="/tmp/bad-dep-2.txt",
            ),
        )
        with self.assertRaisesRegex(ValueError, "must precede"):
            self._propose_multi("bad-dep", actions)

    def test_multi_action_denial_prevents_any_execution_and_revokes_prior_grants(self) -> None:
        actions = (
            self._make_fs_write_action(action_id="deny-1", task_id="deny", seq=0),
            self._make_fs_write_action(
                action_id="deny-2", task_id="deny", seq=1,
                path="/tmp/deny-2.txt", depends_on=("deny-1",),
            ),
        )
        task = self._propose_multi("deny", actions)
        provider = self.approval_provider
        original_request = provider.request_approval
        request_count = 0

        def deny_second(request):
            nonlocal request_count
            request_count += 1
            if request_count == 2:
                provider.auto_outcome = ApprovalOutcome.DENIED
            return original_request(request)

        provider.request_approval = deny_second
        task, decisions, failure = self.coordinator.authorize_task(
            task=task, reason="approval", expires_at_utc=_future_iso()
        )
        self.assertIsNotNone(failure)
        self.assertEqual(task.state, TaskState.FAILED)
        self.assertEqual(set(decisions), {"deny-1"})
        denied_actions = self.state_store.list_actions("deny")
        self.assertEqual(
            [action.state for action in denied_actions],
            [ActionState.CANCELLED, ActionState.FAILED],
        )
        grant = self.approval_provider.get_grant_state(decisions["deny-1"].permission_decision_id)
        assert grant is not None
        self.assertIsNotNone(grant.revoked_at_utc)
        self.assertEqual(self.adapter.world.files, {})

    def test_multi_action_duplicate_execution_is_rejected_without_repeating_effects(self) -> None:
        actions = (
            self._make_fs_write_action(action_id="dup-1", task_id="dup", seq=0),
            self._make_fs_write_action(
                action_id="dup-2", task_id="dup", seq=1,
                path="/tmp/dup-2.txt", depends_on=("dup-1",),
            ),
        )
        task = self._propose_multi("dup", actions)
        task, decisions, failure = self.coordinator.authorize_task(
            task=task, reason="approval", expires_at_utc=_future_iso()
        )
        self.assertIsNone(failure)
        task, _, attempts = self.coordinator.execute_task(task=task, decisions=decisions)
        self.assertEqual(task.state, TaskState.VERIFIED)
        with self.assertRaises(ValueError):
            self.coordinator.execute_task(task=task, decisions=decisions)
        self.assertEqual(len(attempts), 2)
        stored_actions = self.state_store.list_actions("dup")
        self.assertEqual(sum(len(action.attempt_ids) for action in stored_actions), 2)

    def test_multi_action_verification_failure_stops_and_cancels_later_actions(self) -> None:
        actions = (
            self._make_fs_write_action(action_id="vf-1", task_id="vf", seq=0),
            self._make_fs_write_action(
                action_id="vf-2", task_id="vf", seq=1,
                path="/tmp/vf-2.txt", content="missing", depends_on=("vf-1",),
            ),
            self._make_fs_write_action(
                action_id="vf-3", task_id="vf", seq=2,
                path="/tmp/vf-3.txt", content="never", depends_on=("vf-2",),
            ),
        )
        task = self._propose_multi("vf", actions)
        task, decisions, failure = self.coordinator.authorize_task(
            task=task, reason="approval", expires_at_utc=_future_iso()
        )
        self.assertIsNone(failure)
        original_execute = self.adapter.execute

        def omit_second_effect(action, attempt):
            if action.action_id == "vf-2":
                return ExecutionResult(
                    execution_result_id="fabricated-vf-2", attempt_id=attempt.attempt_id,
                    success=True, details={},
                )
            return original_execute(action, attempt)

        self.adapter.execute = omit_second_effect
        task, final_actions, attempts = self.coordinator.execute_task(
            task=task, decisions=decisions
        )
        self.assertEqual(final_actions[0].state, ActionState.VERIFIED)
        self.assertEqual(final_actions[1].state, ActionState.RECONCILIATION_REQUIRED)
        self.assertEqual(final_actions[2].state, ActionState.CANCELLED)
        self.assertEqual(task.state, TaskState.RECONCILIATION_REQUIRED)
        self.assertEqual(len(attempts), 2)
        self.assertNotIn("/tmp/vf-3.txt", self.adapter.world.files)


if __name__ == "__main__":
    unittest.main()
