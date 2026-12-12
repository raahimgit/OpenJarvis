from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI, HTTPException

from openjarvis.integrations.jarvis_core import JarvisTaskService
from openjarvis.server.app import create_app
from openjarvis.server.routes import get_jarvis_task_context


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

    def get_status(self, **kwargs):
        return {"task": {"task_id": kwargs["task_id"], "state": "proposed"}, "actions": []}

    def create_native_approval_prompt(self, **kwargs):
        self.challenge_requests.append(kwargs)
        raise PermissionError("valid native selection proof required")


class RequestStub:
    def __init__(self, service, body):
        self.app = SimpleNamespace(state=SimpleNamespace(jarvis_task_service=service))
        self.body = body

    async def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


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


def test_no_general_desktop_execution_endpoint_exists():
    from openjarvis.server.routes import router

    assert not any(
        "POST" in route.methods and route.path.endswith("/execute")
        for route in router.routes
    )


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


def test_native_decision_signer_is_not_registered_for_webview_ipc():
    from pathlib import Path

    source = (Path(__file__).parents[2] / "frontend/src-tauri/src/lib.rs").read_text()
    signer = source.index("async fn confirm_desktop_task_native")
    assert source[:signer].rstrip().splitlines()[-1].strip() != "#[tauri::command]"
    invoke_handler = source.split(
        ".invoke_handler(tauri::generate_handler![", 1
    )[1].split("])", 1)[0]
    assert "confirm_desktop_task_native" not in invoke_handler
