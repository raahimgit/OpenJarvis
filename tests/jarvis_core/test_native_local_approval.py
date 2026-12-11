"""Durable, one-time proof validation for the native desktop approval boundary."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path

import pytest

from jarvis_core.contracts.native_approval import (
    ApprovalChallengeState,
    NativeApprovalChallenge,
)
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect
from jarvis_core.contracts.common import RiskClass
from jarvis_core.adapters.fake import (
    FakeDesktopAdapter,
    FakeIndependentObserver,
    FakeWorldState,
    InMemoryEvidenceStore,
    InMemorySigningKeyProvider,
)
from jarvis_core.contracts.permission import ApprovalOutcome, ApprovalScope, PermissionRequest
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskRecord
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.native_approval_provider import NativeChallengeApprovalProvider
from jarvis_core.persistence.sqlite_store import SqliteJarvisStore
from openjarvis.integrations.jarvis_core import (
    ApprovalIdentityError,
    JarvisTaskService,
    NativeApprovalVerifier,
    windows_process_principal_id,
)


KEY = bytes(range(32))


def _challenge(*, expires: str | None = None) -> NativeApprovalChallenge:
    now = datetime.now(timezone.utc)
    return NativeApprovalChallenge(
        challenge_id="challenge-1",
        proposal_id="proposal:task-1",
        task_id="task-1",
        plan_digest="sha256:plan-a",
        principal_id="S-1-5-21-test",
        nonce="one-time-random-value",
        created_at_utc=now.isoformat(),
        expires_at_utc=expires or "2099-01-01T00:00:00+00:00",
    )


def _proof(verifier: NativeApprovalVerifier, decision="approve", **overrides):
    proof = {
        "challenge_id": "challenge-1",
        "proposal_id": "proposal:task-1",
        "task_id": "task-1",
        "plan_digest": "sha256:plan-a",
        "principal_id": "S-1-5-21-test",
        "nonce": "one-time-random-value",
        "expires_at_utc": "2099-01-01T00:00:00+00:00",
        "decision": decision,
    }
    proof.update(overrides)
    proof["signature"] = verifier.sign_prompt(proof)
    return proof


@pytest.fixture
def approval_db(tmp_path: Path):
    path = tmp_path / "approval.db"
    store = SqliteJarvisStore(path)
    store.save_task(TaskRecord(
        task_id="task-1", correlation_id="corr", trace_id="trace",
        goal_summary="test", initiated_by="S-1-5-21-test",
        action_ids=("action-1",),
        plan_digest="sha256:plan-a",
    ))
    target = TargetIdentity(
        target_id="target-1", adapter_namespace="fake",
        strategy=LocatorStrategy.FILESYSTEM_PATH,
        semantic_locator={"path": "/tmp/approval-test.txt"},
    )
    store.save_action(ActionRecord(
        action_id="action-1", task_id="task-1", sequence_index=0,
        operation="fs.write", target=target, arguments={"content": "approved"},
        risk_class=RiskClass.HIGH, trace_id="trace",
        task_plan_digest="sha256:plan-a",
    ))
    store.create_native_approval_challenge(_challenge())
    yield path, store, NativeApprovalVerifier(key=KEY, state_store=store)
    store.close()


def test_native_proof_consumes_exact_principal_plan_challenge_once(approval_db):
    _, store, verifier = approval_db
    proof = _proof(verifier)
    assert verifier.verify(
        identity=proof, task_id="task-1", plan_digest="sha256:plan-a",
        intent="approve", confirmation=proof,
    )
    assert store.get_native_approval_challenge("challenge-1").state == ApprovalChallengeState.APPROVED
    assert not verifier.verify(
        identity=proof, task_id="task-1", plan_digest="sha256:plan-a",
        intent="approve", confirmation=proof,
    )


def test_new_approval_request_supersedes_previous_challenge(approval_db):
    _, store, _ = approval_db
    old = store.get_native_approval_challenge("challenge-1")
    replacement = NativeApprovalChallenge(
        challenge_id="challenge-2", proposal_id=old.proposal_id,
        task_id=old.task_id, plan_digest=old.plan_digest,
        principal_id=old.principal_id, nonce="second-random-value",
        created_at_utc=datetime.now(timezone.utc).isoformat(),
        expires_at_utc=old.expires_at_utc,
    )
    store.create_native_approval_challenge(replacement)
    assert store.get_native_approval_challenge(old.challenge_id).state == ApprovalChallengeState.SUPERSEDED
    assert store.get_native_approval_challenge(replacement.challenge_id).state == ApprovalChallengeState.PENDING


def test_coordinator_provider_grants_only_after_matching_native_approval(approval_db):
    _, store, _ = approval_db
    provider = NativeChallengeApprovalProvider(
        state_store=store,
        key_provider=InMemorySigningKeyProvider(b"native-approval-provider-test-key"),
    )
    action_plan_digest = store.get_action("action-1").compute_plan_digest()
    request = PermissionRequest(
        permission_request_id="request-1", task_id="task-1", action_id="action-1",
        trace_id="trace", risk_class=RiskClass.HIGH,
        scope=ApprovalScope(
            task_id="task-1", action_id="action-1", operation="fs.write",
            target_digest="target-digest", arguments_digest="args-digest",
            expected_effects_digest="effects-digest", plan_digest=action_plan_digest,
        ),
        reason="explicit user approval", requested_at_utc=datetime.now(timezone.utc).isoformat(),
        expires_at_utc="2099-01-01T00:00:00+00:00",
    )
    with pytest.raises(PermissionError):
        provider.request_approval(request)
    challenge = store.get_native_approval_challenge("challenge-1")
    assert store.consume_native_approval_challenge(
        challenge_id=challenge.challenge_id, proposal_id=challenge.proposal_id,
        task_id=challenge.task_id, plan_digest=challenge.plan_digest,
        principal_id=challenge.principal_id, nonce=challenge.nonce,
        expires_at_utc=challenge.expires_at_utc, decision="approve",
        now_utc=datetime.now(timezone.utc).isoformat(),
    )
    decision = provider.request_approval(request)
    assert decision.outcome == ApprovalOutcome.APPROVED
    assert decision.approving_principal == "S-1-5-21-test"
    assert decision.principal_authenticated
    assert decision.bound_plan_digest == action_plan_digest


def test_native_prompt_signs_the_complete_persisted_plan(approval_db):
    _, store, verifier = approval_db

    class CoordinatorPlanReader:
        def get_task_plan(self, task_id):
            return store.get_task(task_id), tuple(store.list_actions(task_id))

    class CurrentWindowsPrincipal:
        def principal_id(self, _identity):
            return "S-1-5-21-test"

    service = JarvisTaskService(
        coordinator=CoordinatorPlanReader(),
        state_store=store,
        principal_verifier=CurrentWindowsPrincipal(),
        confirmation_verifier=verifier,
    )
    prompt = service.create_native_approval_prompt(task_id="task-1")
    bundle = json.loads(prompt["signed_payload"])
    assert bundle["task_id"] == "task-1"
    assert bundle["proposal_id"] == "proposal:task-1"
    assert bundle["plan_digest"] == "sha256:plan-a"
    assert bundle["principal_id"] == "S-1-5-21-test"
    assert bundle["plan"]["goal_summary"] == "test"
    shown_action = bundle["plan"]["actions"][0]
    assert shown_action["target"]["semantic_locator"] == {"path": "/tmp/approval-test.txt"}
    assert shown_action["arguments"] == {"content": "approved"}
    assert verifier.sign_prompt(bundle) == prompt["signature"]
    challenge = store.get_native_approval_challenge(bundle["challenge_id"])
    assert challenge.plan_digest == bundle["plan_digest"]
    assert challenge.principal_id == bundle["principal_id"]


def test_valid_native_approval_is_required_before_coordinator_worker_and_verification(tmp_path):
    principal = "S-1-5-21-integration"
    key = bytes(range(32))
    store = SqliteJarvisStore(tmp_path / "coordinator.db")
    world = FakeWorldState()
    executor = FakeDesktopAdapter(world)
    executions = []
    execute = executor.execute

    def counted_execute(action, attempt):
        executions.append(action.action_id)
        return execute(action, attempt)

    executor.execute = counted_execute
    evidence = InMemoryEvidenceStore()
    observer = FakeIndependentObserver(world, evidence)
    keys = InMemorySigningKeyProvider(key)
    provider_errors = []
    provider = NativeChallengeApprovalProvider(state_store=store, key_provider=keys)
    original_request_approval = provider.request_approval

    def capture_provider_error(request):
        try:
            return original_request_approval(request)
        except Exception as exc:
            provider_errors.append(str(exc))
            raise

    provider.request_approval = capture_provider_error
    coordinator = JarvisCoordinator(
        executor=executor,
        observer=observer,
        approval_provider=provider,
        evidence_store=evidence,
        state_store=store,
        audit_outbox=store,
        policy_engine=ApprovalPolicyEngine(key_provider=keys),
    )
    verifier = NativeApprovalVerifier(key=key, state_store=store)

    class Principal:
        def principal_id(self, _identity):
            return principal

    service = JarvisTaskService(
        coordinator=coordinator, state_store=store,
        principal_verifier=Principal(), confirmation_verifier=verifier,
    )
    task_id = "native-e2e-task"
    text_content = "approved through native dialog"
    target = TargetIdentity(
        target_id="native-e2e-target", adapter_namespace="fake",
        strategy=LocatorStrategy.FILESYSTEM_PATH,
        semantic_locator={"path": str(tmp_path / "desktop-result.txt")},
    )
    action = ActionRecord(
        action_id="native-e2e-action", task_id=task_id, sequence_index=0,
        operation="fs.write", target=target, arguments={"content": text_content},
        risk_class=RiskClass.HIGH, trace_id="native-e2e-trace",
        expected_effects=(ExpectedEffect(
            effect_id="native-e2e-effect",
            predicate_id="fs.content_sha256_equals",
            predicate_version="1.0",
            target_id=target.target_id,
            parameters={"sha256": f"sha256:{hashlib.sha256(text_content.encode()).hexdigest()}"},
        ),),
    )
    try:
        proposed = service.propose(
            identity=None, task_id=task_id, correlation_id="native-e2e-correlation",
            trace_id="native-e2e-trace", goal_summary="Write the approved test file",
            actions=(action,),
        )
        assert proposed.plan_digest
        assert executions == []
        with pytest.raises(ApprovalIdentityError):
            service.approve(
                identity=None, task_id=task_id, confirmation=None,
                reason="no proof", expires_at_utc="2099-01-01T00:00:00+00:00",
            )
        assert executions == []

        prompt = service.create_native_approval_prompt(task_id=task_id)
        bundle = json.loads(prompt["signed_payload"])
        proof = {
            key: bundle[key]
            for key in (
                "challenge_id", "proposal_id", "task_id", "plan_digest",
                "principal_id", "nonce", "expires_at_utc",
            )
        }
        proof["decision"] = "approve"
        proof["signature"] = verifier.sign_prompt(proof)
        assert executions == []
        outcome = service.approve(
            identity=proof, task_id=task_id, confirmation=proof,
            reason="Approved in native confirmation", expires_at_utc=proof["expires_at_utc"],
        )
        assert outcome.task.state.value == "verified", (outcome.task.failure, provider_errors)
        assert executions == [action.action_id]
        assert outcome.task.state.value == "verified"
        assert world.files[str(tmp_path / "desktop-result.txt")] == text_content.encode()
        verified_action = outcome.actions[0]
        assert verified_action.state.value == "verified"
    finally:
        store.close()


@pytest.mark.parametrize("overrides,task_id,digest,intent", [
    ({"principal_id": "S-1-5-21-other"}, "task-1", "sha256:plan-a", "approve"),
    ({}, "task-other", "sha256:plan-a", "approve"),
    ({"plan_digest": "sha256:plan-b"}, "task-1", "sha256:plan-b", "approve"),
    ({}, "task-1", "sha256:plan-a", "deny"),
])
def test_mismatched_principal_task_plan_or_intent_fails_closed(
    approval_db, overrides, task_id, digest, intent
):
    _, store, verifier = approval_db
    proof = _proof(verifier, **overrides)
    assert not verifier.verify(
        identity=proof, task_id=task_id, plan_digest=digest,
        intent=intent, confirmation=proof,
    )
    assert store.get_native_approval_challenge("challenge-1").state == ApprovalChallengeState.PENDING


def test_expired_proof_is_persistently_expired(approval_db):
    _, store, verifier = approval_db
    proof = _proof(verifier)
    expired = (datetime.now(timezone.utc) - timedelta(seconds=2)).isoformat()
    with store.transaction():
        store._conn.execute(
            "UPDATE native_approval_challenges SET expires_at_utc = ? WHERE challenge_id = ?",
            (expired, "challenge-1"),
        )
    proof["expires_at_utc"] = expired
    proof["signature"] = verifier.sign_prompt({k: v for k, v in proof.items() if k != "signature"})
    assert not verifier.verify(
        identity=proof, task_id="task-1", plan_digest="sha256:plan-a",
        intent="approve", confirmation=proof,
    )
    assert store.get_native_approval_challenge("challenge-1").state == ApprovalChallengeState.EXPIRED


@pytest.mark.parametrize("decision,state", [
    ("deny", ApprovalChallengeState.DENIED),
    ("cancel", ApprovalChallengeState.CANCELLED),
])
def test_deny_and_cancel_are_distinct_persisted_decisions(tmp_path, decision, state):
    store = SqliteJarvisStore(tmp_path / f"{decision}.db")
    try:
        store.save_task(TaskRecord(
            task_id="task-1", correlation_id="corr", trace_id="trace",
            goal_summary="test", initiated_by="S-1-5-21-test",
            plan_digest="sha256:plan-a",
        ))
        challenge = _challenge()
        store.create_native_approval_challenge(challenge)
        assert store.consume_native_approval_challenge(
            challenge_id=challenge.challenge_id, proposal_id=challenge.proposal_id,
            task_id=challenge.task_id, plan_digest=challenge.plan_digest,
            principal_id=challenge.principal_id, nonce=challenge.nonce,
            expires_at_utc=challenge.expires_at_utc,
            decision=decision, now_utc=datetime.now(timezone.utc).isoformat(),
        )
        assert store.get_native_approval_challenge(challenge.challenge_id).state == state
        store.close()
        reopened = SqliteJarvisStore(tmp_path / f"{decision}.db")
        try:
            assert reopened.get_native_approval_challenge(challenge.challenge_id).state == state
        finally:
            reopened.close()
    finally:
        try:
            store.close()
        except Exception:
            pass


def test_missing_confirmation_fails_closed(approval_db):
    _, _, verifier = approval_db
    assert not verifier.verify(
        identity=None, task_id="task-1", plan_digest="sha256:plan-a",
        intent="approve", confirmation=None,
    )


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows process token")
def test_native_windows_process_token_returns_local_sid():
    sid = windows_process_principal_id()
    assert sid.startswith("S-1-")

