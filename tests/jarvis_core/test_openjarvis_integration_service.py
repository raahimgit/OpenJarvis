from __future__ import annotations

from dataclasses import dataclass, replace
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from jarvis_core.contracts.permission import ApprovalMethod, ApprovalOutcome
from jarvis_core.contracts.task import TaskRecord, TaskState
from openjarvis.integrations.jarvis_core import ApprovalIdentityError, JarvisTaskService


@dataclass
class Identity:
    user_id: str


class PrincipalVerifier:
    def principal_id(self, identity):
        return identity.user_id if isinstance(identity, Identity) else None


class ConfirmationVerifier:
    def verify(self, *, identity, task_id, plan_digest, intent, confirmation):
        return confirmation == (identity.user_id, task_id, plan_digest, intent)


class StateStore:
    def __init__(self, task=None):
        self.task = task

    def get_task(self, task_id):
        return self.task if self.task and self.task.task_id == task_id else None

    def list_tasks(self):
        return (self.task,) if self.task else ()

    def list_actions(self, task_id):
        return ()

    def list_attempts(self, action_id):
        return ()


class FakeCoordinator:
    def __init__(self, task=None, principal="user-1"):
        self.calls = []
        self.task = task
        self.principal = principal

    def propose_task(self, **kwargs):
        self.calls.append(("propose", kwargs))
        self.task = TaskRecord(
            task_id=kwargs["task_id"],
            correlation_id=kwargs["correlation_id"],
            trace_id=kwargs["trace_id"],
            goal_summary=kwargs["goal_summary"],
            initiated_by=kwargs["initiated_by"],
            action_ids=("action-1",),
            plan_digest="digest-1",
        )
        return self.task

    def authorize_task(self, **kwargs):
        self.calls.append(("authorize", kwargs))
        task = replace(kwargs["task"], state=TaskState.AUTHORIZED)
        decision = SimpleNamespace(
            task_id=task.task_id,
            outcome=ApprovalOutcome.APPROVED,
            approving_principal=self.principal,
            principal_authenticated=True,
            approval_method=ApprovalMethod.INTERACTIVE_USER,
            bound_plan_digest=task.plan_digest,
        )
        return task, {"action-1": decision}, None

    def execute_task(self, **kwargs):
        self.calls.append(("execute", kwargs))
        return replace(kwargs["task"], state=TaskState.VERIFIED), (), ()

    def cancel_task(self, task):
        self.calls.append(("cancel", task))
        return replace(task, state=TaskState.CANCELLED)


def _task():
    return TaskRecord(
        task_id="task-1",
        correlation_id="corr-1",
        trace_id="trace-1",
        goal_summary="task",
        initiated_by="user-1",
        action_ids=("action-1",),
        plan_digest="digest-1",
    )


def _service(coordinator, *, principal_verifier=None, confirmation_verifier=None):
    return JarvisTaskService(
        coordinator=coordinator,
        state_store=StateStore(coordinator.task),
        principal_verifier=principal_verifier,
        confirmation_verifier=confirmation_verifier,
    )


def test_proposal_delegates_without_authorizing_or_executing():
    coordinator = FakeCoordinator()
    service = _service(coordinator, principal_verifier=PrincipalVerifier())
    task = service.propose(
        identity=Identity("user-1"), task_id="task-1", correlation_id="corr-1",
        trace_id="trace-1", goal_summary="window activation", actions=(object(),),
    )
    assert task.initiated_by == "user-1"
    assert [name for name, _ in coordinator.calls] == ["propose"]


def test_v2_window_proposal_uses_only_the_registered_v2_contract():
    coordinator = FakeCoordinator()
    service = _service(coordinator, principal_verifier=PrincipalVerifier())
    service.propose_v2_window_activation(identity=Identity("user-1"), window_title="Notepad")
    _, payload = coordinator.calls[0]
    action = payload["actions"][0]
    assert action.digest_scheme == "jarvis-jcs-sha256-v2"
    assert action.operation == "ui.window_activate"
    assert action.target.semantic_locator == {
        "window_selector": {
            "title_exact": "Notepad",
            "require_visible": True,
            "require_enabled": True,
        }
    }
    assert action.target_freshness_ttl_ms == action.target.freshness_ttl_ms == 5000


def test_v1_approval_service_cannot_authorize_a_v2_task():
    v2_task = replace(_task(), digest_scheme="jarvis-jcs-sha256-v2")
    service = _service(
        FakeCoordinator(v2_task), principal_verifier=PrincipalVerifier(),
        confirmation_verifier=ConfirmationVerifier(),
    )
    with pytest.raises(ValueError, match="cannot authorize a V2"):
        service.approve(
            identity=Identity("user-1"), task_id=v2_task.task_id,
            confirmation={}, reason="test", expires_at_utc="2099-01-01T00:00:00Z",
        )


def test_v1_and_v2_task_lists_do_not_mix_schemes():
    v2_task = replace(_task(), digest_scheme="jarvis-jcs-sha256-v2")
    service = _service(FakeCoordinator(v2_task), principal_verifier=PrincipalVerifier())
    identity = Identity("user-1")
    assert service.list_pending(identity=identity) == ()
    assert service.list_owned(identity=identity) == ()
    assert len(service.list_pending_v2(identity=identity)) == 1
    assert len(service.list_owned_v2(identity=identity)) == 1


def test_pending_v2_tasks_are_ordered_newest_first_with_stable_ties():
    older = replace(
        _task(), task_id="task-older", digest_scheme="jarvis-jcs-sha256-v2",
        created_at_utc="2026-12-18T10:00:00Z", expires_at_utc="2099-01-01T00:00:00Z",
    )
    newer_b = replace(
        _task(), task_id="task-newer-b", digest_scheme="jarvis-jcs-sha256-v2",
        created_at_utc="2026-12-19T10:00:00+00:00", expires_at_utc="2099-01-01T00:00:00Z",
    )
    newer_a = replace(newer_b, task_id="task-newer-a")

    class MultiTaskStore(StateStore):
        def list_tasks(self):
            # Deliberately model the persistence layer's oldest-first order.
            return (older, newer_b, newer_a)

    coordinator = FakeCoordinator()
    service = JarvisTaskService(
        coordinator=coordinator,
        state_store=MultiTaskStore(),
        principal_verifier=PrincipalVerifier(),
    )
    result = service.list_pending_v2(identity=Identity("user-1"))
    expected = [
        "task-newer-a", "task-newer-b", "task-older"
    ]
    assert [status.task.task_id for status in result] == expected
    # The main task panel uses the owned-task endpoint, not only the pending
    # review queue, and must keep new proposals visible above stale records.
    owned = service.list_owned_v2(identity=Identity("user-1"))
    assert [status.task.task_id for status in owned] == expected


def test_missing_or_invalid_identity_fails_before_coordinator_call():
    coordinator = FakeCoordinator()
    service = _service(coordinator)
    with pytest.raises(ApprovalIdentityError):
        service.propose(
            identity=None, task_id="task-1", correlation_id="c", trace_id="t",
            goal_summary="x", actions=(),
        )
    assert coordinator.calls == []


def test_confirmation_is_required_before_authorization_or_execution():
    coordinator = FakeCoordinator(_task())
    service = _service(
        coordinator, principal_verifier=PrincipalVerifier(),
        confirmation_verifier=ConfirmationVerifier(),
    )
    with pytest.raises(ApprovalIdentityError):
        service.approve(
            identity=Identity("user-1"), task_id="task-1", confirmation=None,
            reason="user approved", expires_at_utc="2099-01-01T00:00:00+00:00",
        )
    assert coordinator.calls == []


def test_approval_requires_plan_bound_confirmation_and_matching_core_decision():
    coordinator = FakeCoordinator(_task())
    service = _service(
        coordinator, principal_verifier=PrincipalVerifier(),
        confirmation_verifier=ConfirmationVerifier(),
    )
    result = service.approve(
        identity=Identity("user-1"), task_id="task-1",
        confirmation=("user-1", "task-1", "digest-1", "approve"),
        reason="user approved", expires_at_utc="2099-01-01T00:00:00+00:00",
    )
    assert result.task.state == TaskState.VERIFIED
    assert [name for name, _ in coordinator.calls] == ["authorize", "execute"]


def test_wrong_coordinator_principal_is_cancelled_without_execution():
    coordinator = FakeCoordinator(_task(), principal="user:local-owner")
    service = _service(
        coordinator, principal_verifier=PrincipalVerifier(),
        confirmation_verifier=ConfirmationVerifier(),
    )
    with pytest.raises(ApprovalIdentityError):
        service.approve(
            identity=Identity("user-1"), task_id="task-1",
            confirmation=("user-1", "task-1", "digest-1", "approve"),
            reason="user approved", expires_at_utc="2099-01-01T00:00:00+00:00",
        )
    assert [name for name, _ in coordinator.calls] == ["authorize", "cancel"]


def test_an_authenticated_user_cannot_read_another_principals_task():
    coordinator = FakeCoordinator(_task())
    service = _service(coordinator, principal_verifier=PrincipalVerifier())
    with pytest.raises(ApprovalIdentityError):
        service.get_status(identity=Identity("user-2"), task_id="task-1")


def test_platform_neutral_import_does_not_import_windows_adapters():
    source_root = Path(__file__).resolve().parents[2] / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(source_root)
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, openjarvis.integrations.jarvis_core; "
            "assert 'jarvis_core.adapters.windows_observer' not in sys.modules; "
            "assert 'jarvis_core.adapters.windows_uia_interactor' not in sys.modules",
        ],
        env=env,
        check=True,
    )
