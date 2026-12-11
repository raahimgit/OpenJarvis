from __future__ import annotations

from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")
from fastapi import FastAPI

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
