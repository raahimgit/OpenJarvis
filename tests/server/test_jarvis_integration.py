from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, fields
from datetime import date, datetime, timezone
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI, HTTPException

from openjarvis.integrations.jarvis_core import JarvisTaskService
from openjarvis.server.app import create_app
from openjarvis.server.routes import get_jarvis_task_context
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
from jarvis_core.contracts.common import RiskClass
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskRecord
from openjarvis.integrations.jarvis_core import TaskStatus


class FakeCoordinator:
    pass


class StateStore:
    pass


class PrincipalVerifier:
    def principal_id(self, identity):
        return None


def test_create_app_constructs_service_from_injected_coordinator_dependencies():
    coordinator = FakeCoordinator()
    store = StateStore()
    app = create_app(
        object(), "test-model", jarvis_coordinator=coordinator,
        jarvis_state_store=store, jarvis_principal_verifier=PrincipalVerifier(),
    )
    assert isinstance(app.state.jarvis_task_service, JarvisTaskService)
    assert app.state.jarvis_task_service._coordinator is coordinator


def test_composed_application_registers_task_list_and_returns_empty_list(monkeypatch):
    pytest.importorskip("httpx")
    from httpx import ASGITransport, AsyncClient

    monkeypatch.setenv("OPENJARVIS_TAURI_INSTANCE_ID", "test-desktop-instance")
    app = create_app(object(), "test-model", jarvis_task_service=LocalTaskService())
    schema = app.openapi()
    assert schema["info"]["title"] == "OpenJarvis API"
    assert "/v1/desktop/tasks" in schema["paths"]

    async def request_tasks():
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            return await client.get("/v1/desktop/tasks")

    response = asyncio.run(request_tasks())
    assert response.status_code == 200
    assert response.json() == []
    assert response.headers["x-openjarvis-desktop-task-api"] == "1"
    assert response.headers["x-openjarvis-desktop-instance"] == "test-desktop-instance"

    monkeypatch.delenv("OPENJARVIS_TAURI_INSTANCE_ID")
    unowned_response = asyncio.run(request_tasks())
    assert unowned_response.status_code == 200
    assert "x-openjarvis-desktop-instance" not in unowned_response.headers


def test_composed_application_reports_missing_task_service_as_503_not_404():
    pytest.importorskip("httpx")
    from httpx import ASGITransport, AsyncClient

    app = FastAPI()
    app.state.jarvis_task_service = None
    from openjarvis.server.routes import router

    app.include_router(router)

    async def request_tasks():
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            return await client.get("/v1/desktop/tasks")

    response = asyncio.run(request_tasks())
    assert response.status_code == 503
    assert "integration is not configured" in response.json()["detail"]


def test_shared_api_key_does_not_supply_approval_identity():
    app = FastAPI()
    app.state.jarvis_task_service = object()
    request = SimpleNamespace(app=app, state=SimpleNamespace())
    with pytest.raises(Exception, match="Authenticated approval identity required"):
        get_jarvis_task_context(request)


class LocalTaskService:
    def __init__(self):
        self.proposed = None
        self.challenge_requests = []

    def require_local_principal(self):
        return None

    def propose(self, **kwargs):
        self.proposed = kwargs
        return type("Task", (), {"task_id": kwargs["task_id"]})()

    def list_pending(self, **kwargs):
        return ()

    def list_owned(self, **kwargs):
        return ()

    def get_status(self, **kwargs):
        return {"task": {"task_id": kwargs["task_id"], "state": "proposed"}, "actions": []}

    def create_native_approval_prompt(self, **kwargs):
        self.challenge_requests.append(kwargs)
        raise PermissionError("valid native selection proof required")


class RequestStub:
    def __init__(self, service, body):
        self.app = SimpleNamespace(state=SimpleNamespace(jarvis_task_service=service))
        self.body_value = body

    async def json(self):
        if isinstance(self.body_value, Exception):
            raise self.body_value
        return self.body_value


class RawRequestStub(RequestStub):
    async def body(self):
        return self.raw_body


class ImmutableTaskResponseService:
    def __init__(self):
        self.proposal_persisted = False
        task_id = "task-immutable"
        action_id = "action-immutable"
        self.task = TaskRecord(
            task_id=task_id,
            correlation_id="corr-immutable",
            trace_id="trace-immutable",
            goal_summary="Activate the exact Notes window",
            initiated_by="principal-test",
            action_ids=(action_id,),
            plan_digest="sha256:immutable-plan",
        )
        self.action = ActionRecord(
            action_id=action_id,
            task_id=task_id,
            sequence_index=0,
            operation="ui.window_activate",
            task_plan_digest="sha256:immutable-plan",
            target=TargetIdentity(
                target_id="target-immutable",
                adapter_namespace="windows.ui",
                strategy=LocatorStrategy.WINDOW_IDENTITY,
                semantic_locator={"window_selector": {"title_exact": "Notes", "nested": {"ids": [1, 2]}}},
            ),
            arguments={"window_selector": {"title_exact": "Notes"}},
            risk_class=RiskClass.MEDIUM,
            idempotency=IdempotencyClass.IDEMPOTENT,
            expected_effects=(ExpectedEffect(
                effect_id="effect-immutable",
                predicate_id="ui.window_foreground",
                predicate_version="1.0",
                target_id="target-immutable",
                parameters={"expected": True, "details": {"title": "Notes"}},
            ),),
        )
        self.status = TaskStatus(self.task, (self.action,), ())

    def require_local_principal(self):
        return None

    def propose(self, **_kwargs):
        self.proposal_persisted = True
        return self.task

    def get_status(self, **_kwargs):
        if not self.proposal_persisted:
            raise AssertionError("proposal status requested before persistence")
        return self.status

    def list_owned(self, **_kwargs):
        return (self.status,)

    def list_pending(self, **_kwargs):
        return (self.status,)


def test_task_response_routes_preserve_nested_immutable_plan_fields():
    service = ImmutableTaskResponseService()
    request = RequestStub(service, {"window_title": "Notes"})
    from openjarvis.server.routes import (
        get_desktop_task,
        list_desktop_tasks,
        list_pending_desktop_tasks,
        propose_desktop_task,
    )

    proposal = asyncio.run(propose_desktop_task(request))
    owned = asyncio.run(list_desktop_tasks(request, SimpleNamespace(headers={})))
    pending = asyncio.run(list_pending_desktop_tasks(request))
    status = asyncio.run(get_desktop_task("task-immutable", request))

    for response in (proposal, owned[0], pending[0], status):
        assert response["task"]["task_id"] == "task-immutable"
        assert response["task"]["plan_digest"] == "sha256:immutable-plan"
        assert response["actions"][0]["task_id"] == "task-immutable"
        assert response["actions"][0]["task_plan_digest"] == "sha256:immutable-plan"
        assert response["actions"][0]["target"]["semantic_locator"] == {
            "window_selector": {"title_exact": "Notes", "nested": {"ids": [1, 2]}}
        }
        assert response["actions"][0]["arguments"] == {
            "window_selector": {"title_exact": "Notes"}
        }
        assert response["actions"][0]["expected_effects"][0]["parameters"] == {
            "expected": True,
            "details": {"title": "Notes"},
        }
        assert response["actions"][0]["risk_class"] == "medium"
        assert response["actions"][0]["state"] == "proposed"


def test_authenticated_fastapi_task_routes_serialize_persisted_nonempty_task(tmp_path):
    pytest.importorskip("httpx")
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from jarvis_core.adapters.fake import (
        FakeDesktopAdapter,
        FakeIndependentObserver,
        FakeWorldState,
        InMemoryApprovalProvider,
        InMemoryEvidenceStore,
    )
    from jarvis_core.lifecycle.coordinator import JarvisCoordinator
    from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
    from jarvis_core.persistence.sqlite_store import SqliteJarvisStore
    from openjarvis.integrations.jarvis_core import JarvisTaskService
    from openjarvis.server.auth_middleware import AuthMiddleware
    from openjarvis.server.routes import router

    world = FakeWorldState()
    evidence_store = InMemoryEvidenceStore()
    state_store = SqliteJarvisStore(tmp_path / "task-api.sqlite3")
    audit_outbox = state_store
    coordinator = JarvisCoordinator(
        executor=FakeDesktopAdapter(world),
        observer=FakeIndependentObserver(world, evidence_store),
        approval_provider=InMemoryApprovalProvider(signing_key=b"test-only-signing-key-32-bytes"),
        evidence_store=evidence_store,
        state_store=state_store,
        audit_outbox=audit_outbox,
        policy_engine=ApprovalPolicyEngine(b"test-only-signing-key-32-bytes"),
    )

    class LocalPrincipalVerifier:
        def principal_id(self, identity):
            return "principal-test" if identity is None else None

    service = JarvisTaskService(
        coordinator=coordinator,
        state_store=state_store,
        principal_verifier=LocalPrincipalVerifier(),
    )
    app = FastAPI()
    app.state.jarvis_task_service = service
    app.include_router(router)
    app.add_middleware(AuthMiddleware, api_key="test-only-api-key")
    headers = {"Authorization": "Bearer test-only-api-key"}

    async def exercise_routes():
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            proposal = await client.post(
                "/v1/desktop/tasks",
                json={"window_title": "Notes"},
                headers=headers,
            )
            owned = await client.get("/v1/desktop/tasks", headers=headers)
            pending = await client.get(
                "/v1/desktop/tasks/pending", headers=headers
            )
            task_id = proposal.json()["task"]["task_id"]
            status = await client.get(
                f"/v1/desktop/tasks/{task_id}/status", headers=headers
            )
            unauthorized = await client.get("/v1/desktop/tasks")
            return proposal, owned, pending, status, unauthorized, task_id

    try:
        proposal, owned, pending, status, unauthorized, task_id = asyncio.run(exercise_routes())
        assert proposal.status_code == 201
        proposal_payload = proposal.json()
        persisted_task = state_store.get_task(task_id)
        persisted_actions = state_store.list_actions(task_id)
        persisted_events = state_store.list_events(task_id)
        assert persisted_task is not None
        assert persisted_task.plan_digest == proposal_payload["task"]["plan_digest"]
        assert len(persisted_actions) == 1
        assert persisted_actions[0].task_plan_digest == persisted_task.plan_digest
        assert [event.event_type for event in persisted_events] == ["task_proposed"]
    finally:
        state_store.close()

    assert proposal.status_code == 201
    assert owned.status_code == pending.status_code == status.status_code == 200
    assert unauthorized.status_code == 401
    responses = (
        proposal_payload,
        owned.json()[0],
        pending.json()[0],
        status.json(),
    )
    for response in responses:
        assert set(response) == {"task", "actions", "attempts"}
        assert set(response["task"]) == {field.name for field in fields(persisted_task)}
        assert set(response["actions"][0]) == {
            field.name for field in fields(persisted_actions[0])
        }
        assert response["task"]["task_id"] == task_id
        assert response["task"]["plan_digest"] == persisted_task.plan_digest
        assert response["actions"][0]["task_plan_digest"] == persisted_task.plan_digest
        assert response["actions"][0]["target"]["semantic_locator"] == {
            "window_selector": {
                "title_exact": "Notes",
                "title_contains": "Notes",
                "require_visible": True,
                "require_enabled": True,
            },
            "title_contains": "Notes",
        }
        assert response["actions"][0]["arguments"] == {
            "window_selector": {
                "title_exact": "Notes",
                "title_contains": "Notes",
                "require_visible": True,
                "require_enabled": True,
            },
            "payload": {},
        }
        assert response["actions"][0]["expected_effects"][0]["parameters"] == {"expected": True}


def test_task_response_serializer_formats_dates_and_rejects_unknown_values():
    from openjarvis.server.routes import _serialize_task_response

    @dataclass(frozen=True)
    class TemporalPayload:
        created_at: datetime
        due_date: date
        nested: object

    nested = {"values": ("one", {"two": True})}
    payload = TemporalPayload(
        created_at=datetime(2026, 12, 13, 12, 30, tzinfo=timezone.utc),
        due_date=date(2026, 12, 14),
        nested=nested,
    )
    encoded = _serialize_task_response(payload)
    assert encoded == {
        "created_at": "2026-12-13T12:30:00+00:00",
        "due_date": "2026-12-14",
        "nested": {"values": ["one", {"two": True}]},
    }
    assert nested == {"values": ("one", {"two": True})}
    with pytest.raises(TypeError, match="Unsupported Jarvis task response value"):
        _serialize_task_response(object())
    with pytest.raises(TypeError, match="mapping keys must be strings"):
        _serialize_task_response({1: "invalid JSON key"})


def test_task_proposal_is_a_single_allowlisted_window_activation():
    service = LocalTaskService()
    from openjarvis.server.routes import propose_desktop_task

    response = asyncio.run(
        propose_desktop_task(
            RequestStub(service, {"window_title": "Project Alpha - Notepad"})
        )
    )
    action = service.proposed["actions"][0]
    assert action.operation == "ui.window_activate"
    assert action.target.semantic_locator["window_selector"]["title_exact"] == "Project Alpha - Notepad"
    assert action.expected_effects[0].predicate_id == "ui.window_foreground"
    assert response["task"]["state"] == "proposed"


@pytest.mark.parametrize("body", [
    {"window_title": ""},
    {"window_title": "  title"},
    {"window_title": "title", "operation": "shell.exec"},
    {"window_title": "bad\ntitle"},
])
def test_task_proposal_rejects_invalid_or_arbitrary_dispatch(body):
    service = LocalTaskService()
    from openjarvis.server.routes import propose_desktop_task

    with pytest.raises(HTTPException) as error:
        asyncio.run(propose_desktop_task(RequestStub(service, body)))
    assert error.value.status_code == 400
    assert service.proposed is None


@pytest.mark.parametrize("raw", [
    b'{"window_title":"one","window_title":"two"}',
    b'{"window_title":"one","extra":true}',
    b'{"window_title":"one"} trailing',
])
def test_v2_proposal_rejects_duplicate_and_non_exact_raw_json(raw):
    from openjarvis.server.routes import propose_v2_desktop_task
    service = LocalTaskService()
    request = RawRequestStub(service, {})
    request.raw_body = raw
    with pytest.raises(HTTPException) as error:
        asyncio.run(propose_v2_desktop_task(request))
    assert error.value.status_code == 400
    assert service.proposed is None


def test_v2_proposal_delegates_to_the_dedicated_v2_service_path():
    from openjarvis.server.routes import propose_v2_desktop_task

    class V2Service:
        called = None

        def require_local_principal(self):
            return None

        def propose_v2_window_activation(self, **kwargs):
            self.called = kwargs
            return SimpleNamespace(task_id="task-v2")

        def get_status(self, **kwargs):
            return {"task": {"task_id": kwargs["task_id"], "digest_scheme": "jarvis-jcs-sha256-v2"}}

    service = V2Service()
    request = RawRequestStub(service, {})
    request.raw_body = b'{"window_title":"Notepad"}'
    response = asyncio.run(propose_v2_desktop_task(request))
    assert service.called == {"identity": None, "window_title": "Notepad"}
    assert response["task"]["digest_scheme"] == "jarvis-jcs-sha256-v2"


def test_chat_task_interpretation_creates_only_a_single_supported_activation():
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    class V2Service:
        proposed = None

        def require_local_principal(self):
            return None

        def propose_v2_window_activation(self, **kwargs):
            self.proposed = kwargs
            return SimpleNamespace(task_id="task-chat")

        def get_status(self, **kwargs):
            return {"task": {"task_id": kwargs["task_id"], "state": "proposed"}, "actions": []}

    service = V2Service()
    request = RawRequestStub(service, {})
    request.raw_body = b'{"instruction":"Please activate the window titled \\"Untitled - Notepad\\"."}'
    result = asyncio.run(interpret_v2_desktop_instruction(request))
    assert result["status"] == "proposal_created"
    assert service.proposed == {"identity": None, "window_title": "Untitled - Notepad"}
    assert result["task"]["task"]["task_id"] == "task-chat"


def test_chat_uses_configured_model_and_creates_bounded_notepad_v2_plan(monkeypatch):
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    async def inline_to_thread(func, *args, **kwargs):
        # This route unit test verifies interpretation and proposal semantics.
        # The uv-managed test Python does not complete asyncio.to_thread runner
        # teardown reliably, so this fixture avoids testing executor mechanics.
        return func(*args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", inline_to_thread)

    class Planner:
        def generate(self, messages, **kwargs):
            assert kwargs["temperature"] == 0.0
            return {"content": json.dumps({
                "kind": "notepad_create_save", "filename": "session-note.txt",
                "text": "OpenJarvis real workflow acceptance",
                "steps": ["open_notepad", "enter_text", "save_document", "verify_saved_file"],
            })}

    class V2Service:
        proposed = None
        def require_local_principal(self):
            return None
        def propose_v2_notepad_create_save(self, **kwargs):
            self.proposed = kwargs
            return SimpleNamespace(task_id="task-notepad")
        def get_status(self, **kwargs):
            return {"task": {"task_id": kwargs["task_id"], "state": "proposed", "digest_scheme": "jarvis-jcs-sha256-v2"}, "actions": []}

    service = V2Service()
    request = RawRequestStub(service, {})
    request.app.state.engine = Planner()
    request.app.state.model = "configured-local-model"
    request.raw_body = json.dumps({"instruction": "Open Notepad, write the acceptance phrase, save as session-note.txt in Documents and verify it"}).encode()
    result = asyncio.run(interpret_v2_desktop_instruction(request))
    assert result["status"] == "proposal_created"
    assert service.proposed == {"identity": None, "text": "OpenJarvis real workflow acceptance", "filename": "session-note.txt"}
    assert "Review the complete plan" in result["message"]


def test_chat_accepts_explicit_documents_creation_and_preserves_requested_content(monkeypatch):
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    async def inline_to_thread(func, *args, **kwargs):
        return func(*args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", inline_to_thread)
    requested_text = "Jarvis successfully executed and independently verified this task."
    instruction = (
        "Create a text document named JarvisAcceptance.txt in my Documents folder "
        f"containing: {requested_text}"
    )

    class Planner:
        def generate(self, *_args, **_kwargs):
            return {"content": json.dumps({
                "kind": "notepad_create_save",
                "filename": "JarvisAcceptance.txt",
                "text": requested_text,
                "steps": ["open_notepad", "enter_text", "save_document", "verify_saved_file"],
            })}

    class V2Service:
        proposed = None

        def require_local_principal(self):
            return None

        def propose_v2_notepad_create_save(self, **kwargs):
            self.proposed = kwargs
            return SimpleNamespace(task_id="task-acceptance")

        def get_status(self, **kwargs):
            return {"task": {"task_id": kwargs["task_id"], "state": "proposed"}, "actions": []}

    service = V2Service()
    request = RawRequestStub(service, {})
    request.app.state.engine = Planner()
    request.app.state.model = "configured-local-model"
    request.raw_body = json.dumps({"instruction": instruction}).encode()

    result = asyncio.run(interpret_v2_desktop_instruction(request))

    assert result["status"] == "proposal_created"
    assert service.proposed == {
        "identity": None,
        "text": requested_text,
        "filename": "JarvisAcceptance.txt",
    }


@pytest.mark.parametrize(
    ("planned_filename", "planned_text"),
    [
        ("Different.txt", "requested text"),
        ("Requested.txt", "model-invented text"),
    ],
)
def test_chat_rejects_notepad_plan_values_that_conflict_with_explicit_request(
    monkeypatch, planned_filename, planned_text
):
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    async def inline_to_thread(func, *args, **kwargs):
        return func(*args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", inline_to_thread)

    class Planner:
        def generate(self, *_args, **_kwargs):
            return {"content": json.dumps({
                "kind": "notepad_create_save",
                "filename": planned_filename,
                "text": planned_text,
                "steps": ["open_notepad", "enter_text", "save_document", "verify_saved_file"],
            })}

    class V2Service:
        proposed = False

        def require_local_principal(self):
            return None

        def propose_v2_notepad_create_save(self, **_kwargs):
            self.proposed = True

    instruction = "Create Requested.txt in Documents containing: requested text"
    service = V2Service()
    request = RawRequestStub(service, {})
    request.app.state.engine = Planner()
    request.app.state.model = "configured-local-model"
    request.raw_body = json.dumps({"instruction": instruction}).encode()

    result = asyncio.run(interpret_v2_desktop_instruction(request))

    assert result["status"] == "unsupported_desktop_task"
    assert service.proposed is False


def test_chat_deterministically_plans_explicit_documents_txt_without_llm():
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    requested_text = "Jarvis successfully executed and independently verified this task."
    instruction = (
        "Create a text document named JarvisAcceptance.txt in my Documents folder "
        f"containing: {requested_text}"
    )

    class FailingPlanner:
        def generate(self, *_args, **_kwargs):
            raise AssertionError("Deterministic Documents .txt request must not rely on the LLM")

    class V2Service:
        proposed = None

        def require_local_principal(self):
            return None

        def propose_v2_notepad_create_save(self, **kwargs):
            self.proposed = kwargs
            return SimpleNamespace(task_id="task-det-doc")

        def get_status(self, **kwargs):
            return {"task": {"task_id": kwargs["task_id"], "state": "proposed", "digest_scheme": "jarvis-jcs-sha256-v2"}, "actions": []}

    service = V2Service()
    request = RawRequestStub(service, {})
    request.app.state.engine = FailingPlanner()
    request.app.state.model = "qwen3.5:2b"
    request.raw_body = json.dumps({"instruction": instruction}).encode()

    result = asyncio.run(interpret_v2_desktop_instruction(request))

    assert result["status"] == "proposal_created"
    assert service.proposed == {
        "identity": None,
        "text": requested_text,
        "filename": "JarvisAcceptance.txt",
    }


def test_cancel_v2_desktop_proposal_rejects_non_proposed_and_cancels_proposed():
    from openjarvis.server.routes import cancel_v2_desktop_proposal

    class V2Service:
        def __init__(self, state: str):
            self.state = state
            self.cancelled_id = None

        def require_local_principal(self):
            return None

        def cancel_v2_proposal(self, *, identity, task_id):
            if self.state != "proposed":
                raise ValueError(f"Only a pending PROPOSED V2 task can be cancelled (state={self.state})")
            self.cancelled_id = task_id
            return {"task": {"task_id": task_id, "state": "cancelled"}, "actions": []}

    ok_svc = V2Service("proposed")
    ok_res = asyncio.run(cancel_v2_desktop_proposal("task-stale-1", RawRequestStub(ok_svc, {})))
    assert ok_svc.cancelled_id == "task-stale-1"
    assert ok_res["task"]["state"] == "cancelled"

    bad_svc = V2Service("verified")
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(cancel_v2_desktop_proposal("task-done-1", RawRequestStub(bad_svc, {})))
    assert exc_info.value.status_code == 409


def test_chat_rejects_incomplete_model_plan_without_proposing(monkeypatch):
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    async def inline_to_thread(func, *args, **kwargs):
        return func(*args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", inline_to_thread)

    class Planner:
        def generate(self, messages, **kwargs):
            return {"content": json.dumps({"kind": "notepad_create_save", "filename": "bad.txt", "text": "x", "steps": ["open_notepad"]})}

    class V2Service:
        def __init__(self): self.called = False
        def require_local_principal(self): return None
        def propose_v2_notepad_create_save(self, **kwargs): self.called = True

    service = V2Service()
    request = RawRequestStub(service, {})
    request.app.state.engine = Planner()
    request.app.state.model = "configured-local-model"
    request.raw_body = json.dumps({"instruction": "Open Notepad and save a file"}).encode()
    result = asyncio.run(interpret_v2_desktop_instruction(request))
    assert result["status"] == "unsupported_desktop_task"
    assert service.called is False


@pytest.mark.parametrize(
    "instruction",
    [
        "Open Notepad, write hi, and close it",
        "Open Notepad and write hi",
    ],
)
def test_chat_does_not_turn_explicit_unsupported_desktop_action_into_conversation(
    instruction, monkeypatch
):
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    async def inline_to_thread(func, *args, **kwargs):
        return func(*args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", inline_to_thread)

    class Planner:
        def generate(self, *_args, **_kwargs):
            return {"content": json.dumps({"kind": "conversation"})}

    class V2Service:
        proposed = False

        def require_local_principal(self):
            return None

        def propose_v2_window_activation(self, **_kwargs):
            self.proposed = True

        def propose_v2_notepad_create_save(self, **_kwargs):
            self.proposed = True

    service = V2Service()
    request = RawRequestStub(service, {})
    request.app.state.engine = Planner()
    request.app.state.model = "configured-local-model"
    request.raw_body = json.dumps({"instruction": instruction}).encode()

    result = asyncio.run(interpret_v2_desktop_instruction(request))

    assert result["status"] == "unsupported_desktop_task"
    assert "not supported" in result["message"]
    assert "not executed" in result["message"]
    assert service.proposed is False


def test_chat_does_not_infer_window_activation_target_from_other_action(monkeypatch):
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    async def inline_to_thread(func, *args, **kwargs):
        return func(*args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", inline_to_thread)

    class Planner:
        def generate(self, *_args, **_kwargs):
            return {"content": json.dumps({"kind": "activate_window", "title": "Notepad"})}

    class V2Service:
        proposed = None

        def require_local_principal(self):
            return None

        def propose_v2_window_activation(self, **kwargs):
            self.proposed = kwargs

    service = V2Service()
    request = RawRequestStub(service, {})
    request.app.state.engine = Planner()
    request.app.state.model = "configured-local-model"
    request.raw_body = json.dumps({"instruction": "Open Notepad, write hi, and close it"}).encode()

    result = asyncio.run(interpret_v2_desktop_instruction(request))

    assert result["status"] == "unsupported_desktop_task"
    assert service.proposed is None


@pytest.mark.parametrize(
    ("instruction", "expected_status"),
    [
        ("Open Notepad, write a note, and save it", "unsupported_desktop_task"),
        ("What is a good filename for a note?", "not_a_desktop_task"),
        ('Activate the window titled "Notes", then save a file', "unsupported_desktop_task"),
    ],
)
def test_chat_task_interpretation_never_partially_proposes_unregistered_steps(
    instruction, expected_status
):
    from openjarvis.server.routes import interpret_v2_desktop_instruction

    class V2Service:
        proposed = None

        def require_local_principal(self):
            return None

        def propose_v2_window_activation(self, **kwargs):
            self.proposed = kwargs
            return SimpleNamespace(task_id="task-chat")

    service = V2Service()
    request = RawRequestStub(service, {})
    request.raw_body = __import__("json").dumps({"instruction": instruction}).encode()
    result = asyncio.run(interpret_v2_desktop_instruction(request))
    assert result["status"] == expected_status
    assert service.proposed is None
    if expected_status == "unsupported_desktop_task":
        assert "Nothing was executed or partially proposed" in result["message"]


def test_only_scoped_v2_action_execution_endpoint_exists():
    from openjarvis.server.routes import router

    execution_routes = [route.path for route in router.routes
                       if "POST" in route.methods and route.path.endswith("/execute")]
    assert execution_routes == ["/v2/desktop/tasks/{task_id}/actions/{action_id}/execute"]
    assert not any(path.startswith("/v1/") for path in execution_routes)


def test_every_desktop_task_route_uses_the_configured_server_auth_policy():
    """Protect proposal, retrieval, challenge, and decision at HTTP middleware."""
    pytest.importorskip("httpx")
    from httpx import ASGITransport, AsyncClient
    from openjarvis.server.auth_middleware import AuthMiddleware
    from openjarvis.server.routes import router

    cases = [
        ("GET", "/v1/desktop/tasks/pending", None, 200),
        ("GET", "/v1/desktop/tasks", None, 200),
        ("GET", "/v1/desktop/tasks/task-1", None, 200),
        ("GET", "/v1/desktop/tasks/task-1/status", None, 200),
        ("POST", "/v2/desktop/tasks/interpret", {"instruction": "What is a task plan?"}, 200),
        ("POST", "/v1/desktop/tasks", {"window_title": "Notepad"}, 201),
        ("POST", "/v1/desktop/tasks/task-1/approval-challenge", {}, 403),
        (
            "POST",
            "/v1/desktop/tasks/task-1/approval-decision",
            {"task_id": "wrong-task", "decision": "approve"},
            400,
        ),
    ]
    task_routes = [route for route in router.routes
                   if route.path.startswith(("/v1/desktop/tasks", "/v2/desktop/tasks"))]
    assert task_routes
    assert all(AuthMiddleware._requires_auth(route.path) for route in task_routes)

    def make_app(api_key: str):
        app = FastAPI()
        app.state.jarvis_task_service = LocalTaskService()
        app.include_router(router)
        if api_key:
            app.add_middleware(AuthMiddleware, api_key=api_key)
        return app

    async def exercise(app, *, headers, expected_codes):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            results = []
            for (method, path, body, _), expected in zip(cases, expected_codes):
                response = await client.request(method, path, json=body, headers=headers)
                results.append(response.status_code)
                assert response.status_code == expected, (method, path, response.text)
            return results

    protected = make_app("server-secret")
    asyncio.run(exercise(protected, headers={}, expected_codes=[401] * len(cases)))
    asyncio.run(
        exercise(
            protected,
            headers={"Authorization": "Bearer invalid"},
            expected_codes=[401] * len(cases),
        )
    )
    asyncio.run(
        exercise(
            protected,
            headers={"Authorization": "Bearer server-secret"},
            expected_codes=[expected for _, _, _, expected in cases],
        )
    )
    asyncio.run(
        exercise(
            make_app(""),
            headers={},
            expected_codes=[expected for _, _, _, expected in cases],
        )
    )
    async def unauthenticated_v2():
        async with AsyncClient(transport=ASGITransport(app=protected), base_url="http://test") as client:
            for method, path in [
                ("GET", "/v2/desktop/tasks/pending"),
                ("GET", "/v2/desktop/tasks"),
                ("POST", "/v2/desktop/tasks/task-1/approval-challenge"),
                ("POST", "/v2/desktop/tasks/task-1/approval-decision"),
                ("POST", "/v2/desktop/tasks/task-1/actions/action-1/execute"),
            ]:
                assert (await client.request(method, path, json={})).status_code == 401
    asyncio.run(unauthenticated_v2())


def test_webview_cannot_request_approval_challenge_without_native_intent():
    service = LocalTaskService()
    from openjarvis.server.routes import create_desktop_approval_challenge

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            create_desktop_approval_challenge(
                "task-1", RequestStub(service, ValueError("body missing"))
            )
        )
    assert error.value.status_code == 400
    assert service.challenge_requests == []

    with pytest.raises(HTTPException) as error:
        asyncio.run(create_desktop_approval_challenge("task-1", RequestStub(service, {})))
    assert error.value.status_code == 403
    assert len(service.challenge_requests) == 1


@pytest.mark.parametrize(
    ("category", "expected_detail"),
    [
        ("TARGET_NOT_FOUND", "target_not_found"),
        ("TARGET_STALE", "target_stale"),
        ("TARGET_AMBIGUOUS", "target_ambiguous"),
    ],
)
def test_v2_target_resolution_rejection_is_a_conflict_not_internal_error(
    category, expected_detail
):
    from jarvis_core.contracts.common import FailureCategory
    from jarvis_core.lifecycle.coordinator import TargetResolutionError
    from openjarvis.server.routes import create_v2_desktop_approval_challenge

    class V2Service:
        challenge_requests = 0

        def require_local_principal(self):
            return None

        def create_v2_native_approval_prompt(self, **kwargs):
            self.challenge_requests += 1
            raise TargetResolutionError(
                getattr(FailureCategory, category), "The authorized window no longer matches"
            )

    service = V2Service()
    request = RawRequestStub(service, {})
    request.raw_body = b'{"purpose":"native-review"}'
    with pytest.raises(HTTPException) as error:
        asyncio.run(create_v2_desktop_approval_challenge("task-1", request))
    assert error.value.status_code == 409
    assert expected_detail in error.value.detail
    assert "authorized window no longer matches" in error.value.detail
    assert service.challenge_requests == 1


def test_native_decision_signer_is_not_registered_for_webview_ipc():
    from pathlib import Path

    source = (Path(__file__).parents[2] / "frontend/src-tauri/src/lib.rs").read_text()
    signer = source.index("async fn confirm_desktop_task_native")
    assert source[:signer].rstrip().splitlines()[-1].strip() != "#[tauri::command]"
    invoke_handler = source.split(
        ".invoke_handler(tauri::generate_handler![", 1
    )[1].split("])", 1)[0]
    assert "confirm_desktop_task_native" not in invoke_handler


def test_native_api_key_loader_is_not_registered_for_webview_ipc():
    from pathlib import Path

    source = (Path(__file__).parents[2] / "frontend/src-tauri/src/lib.rs").read_text()
    loader = source.index("fn configured_server_api_key")
    assert source[:loader].rstrip().splitlines()[-1].strip() != "#[tauri::command]"
    invoke_handler = source.split(
        ".invoke_handler(tauri::generate_handler![", 1
    )[1].split("])\n", 1)[0]
    assert "configured_server_api_key" not in invoke_handler
    assert "apply_server_auth" not in invoke_handler
