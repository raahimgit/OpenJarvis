"""Route handlers for the OpenAI-compatible API server."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import threading
import uuid
import weakref
from dataclasses import fields, is_dataclass, replace
from datetime import date, datetime
from enum import Enum
from typing import Any, Mapping

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import StreamingResponse

from jarvis_core.lifecycle.coordinator import TargetResolutionError
from openjarvis.core.paths import get_config_dir
from openjarvis.core.types import Message, Role, ToolCall
from openjarvis.server.model_capabilities import is_embed_only_model
from openjarvis.server.models import (
    ChatCompletionChunk,
    ChatCompletionRequest,
    ChatCompletionResponse,
    Choice,
    ChoiceMessage,
    ComplexityInfo,
    DeltaMessage,
    ModelListResponse,
    ModelObject,
    StreamChoice,
    UsageInfo,
)

router = APIRouter()
DESKTOP_TASK_API_VERSION = "1"


_EXACT_WINDOW_ACTIVATION_PATTERNS = (
    re.compile(
        r"^(?:please\s+)?(?:activate|focus|show|switch\s+to|bring\s+to\s+front)\s+"
        r"(?:the\s+)?(?:existing\s+)?window\s+(?:titled|named)\s+"
        r"(?P<quote>[\"“])(?P<title>.+?)(?:[\"”])(?:[.!])?$",
        re.IGNORECASE,
    ),
    re.compile(
        r"^(?:please\s+)?(?:activate|focus|show|switch\s+to)\s+"
        r"(?P<quote>[\"“])(?P<title>.+?)(?:[\"”])(?:[.!])?$",
        re.IGNORECASE,
    ),
)
_DESKTOP_ACTION_LEAD = re.compile(
    r"^(?:(?:please|can\s+you|could\s+you)\s+)?"
    r"(?:open|launch|start|write|save|create|edit|click|type|press|activate|focus|"
    r"switch|close|delete|move|send|submit|bring)\b",
    re.IGNORECASE,
)


_DETERMINISTIC_NOTEPAD_DOC_PATTERN = re.compile(
    r"^(?:please\s+)?(?:create|make|write)\s+"
    r"(?:a\s+)?(?:new\s+)?(?:text\s+)?(?:document|file|note)\s+"
    r"(?:named|called)\s+[\"']?(?P<filename>[A-Za-z0-9][A-Za-z0-9._ -]{0,230}\.txt)[\"']?\s+"
    r"in\s+(?:my\s+)?documents(?:\s+folder)?\s+"
    r"containing\s*:\s*(?P<text>.+?)\s*$",
    re.IGNORECASE | re.DOTALL,
)
_UNSUPPORTED_DOC_SIDE_EFFECTS = re.compile(
    r"\b(?:close|exit|quit|email|upload|send|share|delete|remove|overwrite)\b",
    re.IGNORECASE,
)


def _parse_deterministic_notepad_create_save(instruction: str) -> dict[str, Any] | None:
    """Parse an unambiguous Documents .txt create-and-save request without an LLM."""
    text = instruction.strip()
    match = _DETERMINISTIC_NOTEPAD_DOC_PATTERN.fullmatch(text)
    if not match:
        return None
    filename = match.group("filename").strip()
    body_text = match.group("text").strip()
    if not filename or not body_text:
        return None
    if "/" in filename or "\\" in filename or ".." in filename:
        return None
    if _UNSUPPORTED_DOC_SIDE_EFFECTS.search(text.split(":", 1)[0]):
        return None
    return {
        "kind": "notepad_create_save",
        "filename": filename,
        "text": body_text,
        "steps": ["open_notepad", "enter_text", "save_document", "verify_saved_file"],
    }


def _classify_desktop_instruction(instruction: str) -> tuple[str, str | None]:
    """Recognize only one exact-title activation; never extract a partial plan."""
    text = instruction.strip()
    for pattern in _EXACT_WINDOW_ACTIVATION_PATTERNS:
        match = pattern.fullmatch(text)
        if match:
            title = match.group("title")
            if title.strip() and title == title.strip():
                return "activate_window", title
    if _DESKTOP_ACTION_LEAD.match(text):
        return "unsupported_desktop_task", None
    return "not_a_desktop_task", None


@router.post("/v2/desktop/tasks/interpret")
async def interpret_v2_desktop_instruction(request: Request):
    """Plan a desktop request without letting the model erase explicit action intent."""
    body = _v2_object(await _v2_body(request), {"instruction"}, label="Desktop instruction")
    instruction = body["instruction"]
    if not isinstance(instruction, str) or not instruction.strip() or len(instruction) > 4096:
        raise HTTPException(status_code=400, detail="instruction must be 1 to 4096 characters")
    kind, title = _classify_desktop_instruction(instruction)
    deterministic_kind = kind
    explicit_action_intent = _DESKTOP_ACTION_LEAD.match(instruction.strip()) is not None
    notepad_plan: dict[str, Any] | None = _parse_deterministic_notepad_create_save(instruction)
    if notepad_plan is not None:
        kind = "notepad_create_save"
        deterministic_kind = "notepad_create_save"
    engine = getattr(request.app.state, "engine", None)
    model = getattr(request.app.state, "model", "")
    # Exact window activation and unambiguous Documents .txt create-and-save
    # requests are completely specified by the user's instruction. Do not ask
    # a small local model to rewrite or misclassify them. Other action requests
    # may use the model to produce a bounded registered plan, but a
    # "conversation" classification cannot erase an explicit action request and
    # an inferred activation title is never valid.
    if engine is not None and model and deterministic_kind not in {"activate_window", "notepad_create_save"}:
        system = Message(
            role=Role.SYSTEM,
            content=(
                "Classify the user's request as one of: conversation, activate_window, "
                "notepad_create_save, unsupported. Return only one JSON object. "
                "For activate_window use exactly {kind,title}. For notepad_create_save use exactly "
                "{kind,filename,text,steps}, where filename and text must preserve the user's exact "
                "requested values and steps must be the complete ordered list "
                "[open_notepad, enter_text, save_document, verify_saved_file]. The only supported "
                "document destination is a new .txt file directly in the user's Documents folder. "
                "Do not omit requested steps. If the request requires anything else, classify it "
                "unsupported. Never claim execution or approval. For conversation return {kind}."
            ),
        )
        user = Message(role=Role.USER, content=instruction)
        try:
            planned = await asyncio.to_thread(
                engine.generate, [system, user], model=model, temperature=0.0, max_tokens=512
            )
            content = planned.get("content") if isinstance(planned, Mapping) else None
            from jarvis_core.contracts.jcs_v2 import parse_v2_json_bytes
            parsed_plan = parse_v2_json_bytes(str(content or "").strip().encode("utf-8"))
            if not isinstance(parsed_plan, Mapping) or not isinstance(parsed_plan.get("kind"), str):
                raise ValueError("Planner response did not match the required JSON schema")
            planned_kind = parsed_plan["kind"]
            if planned_kind == "activate_window":
                if deterministic_kind == "activate_window":
                    kind = deterministic_kind
                else:
                    kind = "unsupported_desktop_task"
            elif planned_kind == "notepad_create_save" and set(parsed_plan) == {"kind", "filename", "text", "steps"}:
                # This operation persists a new file in Documents; the user
                # may express that as either "save as" or "create a document
                # in Documents". The model cannot invent a filename or
                # override text explicitly supplied after "containing:".
                requested_save = re.search(r"\b(save|saved|saving)\b", instruction, re.IGNORECASE)
                requested_txt_name = re.search(
                    r"\b(?:named|called|as)\s+[\"']?([A-Za-z0-9][A-Za-z0-9._ -]{0,230}\.txt)\b",
                    instruction,
                    re.IGNORECASE,
                )
                requested_create = re.search(
                    r"\b(create|make|write)\b", instruction, re.IGNORECASE
                )
                requested_documents = re.search(
                    r"\bdocuments?\b", instruction, re.IGNORECASE
                )
                requested_close = re.search(
                    r"\b(close|exit|quit)\b", instruction, re.IGNORECASE
                )
                requested_content = re.search(
                    r"\bcontaining\s*:\s*(.+?)\s*[\"']?\s*$",
                    instruction,
                    re.IGNORECASE | re.DOTALL,
                )
                plan_matches_request = (
                    requested_txt_name is not None
                    and parsed_plan["filename"] == requested_txt_name.group(1).strip()
                    and (
                        requested_content is None
                        or parsed_plan["text"] == requested_content.group(1).strip()
                    )
                )
                requested_persistence = requested_save or (requested_create and requested_documents)
                if (
                    explicit_action_intent
                    and requested_persistence
                    and requested_txt_name
                    and not requested_close
                    and plan_matches_request
                ):
                    notepad_plan = dict(parsed_plan)
                    kind = planned_kind
                else:
                    kind = "unsupported_desktop_task"
            elif planned_kind == "conversation" and set(parsed_plan) == {"kind"}:
                kind = "unsupported_desktop_task" if explicit_action_intent else "not_a_desktop_task"
            elif planned_kind == "unsupported" and set(parsed_plan) == {"kind"}:
                kind = "unsupported_desktop_task"
            else:
                kind = "unsupported_desktop_task"
        except Exception as exc:
            logging.getLogger("openjarvis.server").warning("Task interpretation failed closed: %s", exc)
            return {
                "status": "unsupported_desktop_task",
                "message": "I could not safely turn that request into a supported task plan. Nothing was proposed or executed.",
            }
    if kind == "not_a_desktop_task":
        return {"status": kind}
    if kind == "conversation":
        return {"status": "not_a_desktop_task"}
    if kind == "unsupported_desktop_task":
        return {
            "status": kind,
            "message": (
                "I recognized this as a desktop action, but it is not supported by the currently registered and verified operations. "
                "Available operations are exact-title window activation and the reviewed Notepad create-and-save workflow. "
                "Nothing was executed or partially proposed; this request was not executed and no task was proposed."
            ),
        }

    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Native desktop task service is unavailable")
    identity = _local_jarvis_identity(service)
    try:
        if kind == "notepad_create_save":
            if not isinstance(notepad_plan, dict) or not isinstance(notepad_plan.get("steps"), list) or not all(isinstance(step, str) for step in notepad_plan["steps"]):
                raise ValueError("The interpreted plan is incomplete")
            if notepad_plan["steps"] != ["open_notepad", "enter_text", "save_document", "verify_saved_file"]:
                return {"status": "unsupported_desktop_task", "message": "The request needs steps outside the reviewed Notepad workflow. Nothing was proposed or executed."}
            task = service.propose_v2_notepad_create_save(identity=identity, text=notepad_plan["text"], filename=notepad_plan["filename"])
            message = f"I prepared a plan to open Notepad, enter the requested text, save {notepad_plan['filename']} in Documents, and independently verify the saved file. Review the complete plan before approving."
        else:
            if not isinstance(title, str):
                return {"status": "unsupported_desktop_task", "message": "The interpreted window target is incomplete. Nothing was proposed."}
            task = service.propose_v2_window_activation(identity=identity, window_title=title)
            message = f"I prepared one action: activate the existing window titled {title!r}."
        return {
            "status": "proposal_created",
            "task": _serialize_task_response(
                service.get_status(identity=identity, task_id=task.task_id)
            ),
            "message": message,
        }
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        from openjarvis.integrations.jarvis_core import PendingTaskLimitError

        raise HTTPException(
            status_code=429 if isinstance(exc, PendingTaskLimitError) else 400,
            detail=str(exc),
        ) from exc
    except (OSError, RuntimeError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"The Windows Documents target is unavailable; no task was proposed: {exc}",
        ) from exc


async def _v2_body(request: Request) -> Any:
    from jarvis_core.contracts.jcs_v2 import parse_v2_json_bytes
    try:
        return parse_v2_json_bytes(await request.body())
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid strict V2 JSON: {exc}") from exc


def _v2_object(value: Any, keys: set[str], *, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise HTTPException(status_code=400, detail=f"{label} must contain exactly: {', '.join(sorted(keys))}")
    return value


@router.post("/v2/desktop/tasks", status_code=201)
async def propose_v2_desktop_task(request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    body = _v2_object(await _v2_body(request), {"window_title"}, label="V2 proposal")
    identity = _local_jarvis_identity(service)
    try:
        task = service.propose_v2_window_activation(identity=identity, window_title=body["window_title"])
        return _serialize_task_response(service.get_status(identity=identity, task_id=task.task_id))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        from openjarvis.integrations.jarvis_core import PendingTaskLimitError
        raise HTTPException(status_code=429 if isinstance(exc, PendingTaskLimitError) else 400, detail=str(exc)) from exc


@router.get("/v2/desktop/tasks/pending")
async def list_pending_v2_desktop_tasks(request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    return _serialize_task_response(service.list_pending_v2(identity=identity))


@router.get("/v2/desktop/tasks")
async def list_v2_desktop_tasks(request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    return _serialize_task_response(service.list_owned_v2(identity=identity))


@router.post("/v2/desktop/tasks/{task_id}/cancel")
async def cancel_v2_desktop_proposal(task_id: str, request: Request):
    """Cancel an unapproved pending V2 proposal so stale items leave the queue."""
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    try:
        return _serialize_task_response(service.cancel_v2_proposal(identity=identity, task_id=task_id))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/v2/desktop/tasks/{task_id}")
@router.get("/v2/desktop/tasks/{task_id}/status")
async def get_v2_desktop_task(task_id: str, request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    try:
        result = service.get_status(identity=identity, task_id=task_id)
        if result.task.digest_scheme != "jarvis-jcs-sha256-v2":
            raise KeyError(task_id)
        return _serialize_task_response(result)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Unknown V2 task") from exc


@router.post("/v2/desktop/tasks/{task_id}/approval-challenge")
async def create_v2_desktop_approval_challenge(task_id: str, request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    try:
        return service.create_v2_native_approval_prompt(
            task_id=task_id, identity=identity, native_intent=await _v2_body(request))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except TargetResolutionError as exc:
        # A stale, missing, or ambiguous native target is a rejected review
        # precondition, not an internal server error. No approval challenge is
        # created when resolution fails in authorize_v2_action.
        raise HTTPException(
            status_code=409,
            detail=f"Target resolution failed ({exc.category.value}): {exc}",
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/v2/desktop/tasks/{task_id}/approval-challenges/{challenge_id}")
async def get_v2_desktop_approval_challenge(task_id: str, challenge_id: str, request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    try:
        return _serialize_task_response(service.get_v2_challenge(
            identity=_local_jarvis_identity(service), task_id=task_id, challenge_id=challenge_id))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/v2/desktop/tasks/{task_id}/approval-decision")
async def submit_v2_desktop_approval_decision(task_id: str, request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    body = await _v2_body(request)
    identity = _local_jarvis_identity(service)
    try:
        result = service.record_v2_native_decision(task_id=task_id, identity=identity, proof=body)
        return _serialize_task_response(result)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/v2/desktop/tasks/{task_id}/actions/{action_id}/execute")
async def execute_v2_desktop_action(task_id: str, action_id: str, request: Request):
    from jarvis_core.contracts.jcs_v2 import validate_v2_digest_envelope
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    body = _v2_object(await _v2_body(request), {"challenge_id", "approval_binding_digest"}, label="V2 execution")
    try:
        if not isinstance(body["challenge_id"], str) or not body["challenge_id"].strip():
            raise ValueError("challenge_id must be a non-empty string")
        envelope = validate_v2_digest_envelope(body["approval_binding_digest"], expected_domain="approval_binding")
        result = service.execute_v2_action(
            identity=_local_jarvis_identity(service), task_id=task_id, action_id=action_id,
            challenge_id=body["challenge_id"], expected_binding_digest=envelope)
        return _serialize_task_response(result)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _local_jarvis_identity(service: Any) -> object:
    """Resolve the local runtime principal from its OS identity, never API credentials."""
    resolver = getattr(service, "require_local_principal", None)
    if resolver is None:
        raise HTTPException(status_code=503, detail="Trusted task principal is unavailable")
    try:
        resolver()
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="Trusted local task principal unavailable") from exc
    return None


def _serialize_task_response(value: Any) -> Any:
    """Convert immutable Jarvis Core records to JSON without dataclasses.asdict.

    ``asdict`` deep-copies values and cannot copy the MappingProxyType instances
    used to freeze approval-relevant plan data. This explicit conversion keeps
    every dataclass field and mapping entry intact while producing JSON arrays,
    objects, and enum values for the existing API contract.
    """
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _serialize_task_response(getattr(value, field.name))
            for field in fields(value)
        }
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Mapping):
        serialized = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("Jarvis task response mapping keys must be strings")
            serialized[key] = _serialize_task_response(item)
        return serialized
    if isinstance(value, (tuple, list)):
        return [_serialize_task_response(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"Unsupported Jarvis task response value: {type(value).__name__}")


@router.post("/v1/desktop/tasks", status_code=201)
async def propose_desktop_task(request: Request):
    """Create a narrow, explicit window-activation proposal; this never executes it."""
    from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
    from jarvis_core.contracts.common import RiskClass
    from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity

    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid desktop task body") from exc
    if not isinstance(body, dict) or set(body) != {"window_title"}:
        raise HTTPException(status_code=400, detail="Only window_title is accepted")
    title = body["window_title"]
    if (
        not isinstance(title, str) or not title or title != title.strip()
        or len(title) > 256 or any(ord(ch) < 32 or ord(ch) == 127 for ch in title)
    ):
        raise HTTPException(status_code=400, detail="window_title must be an exact title of 1 to 256 printable characters")
    identity = _local_jarvis_identity(service)
    task_id = f"task-{uuid.uuid4().hex}"
    action_id = f"action-{uuid.uuid4().hex}"
    trace_id = uuid.uuid4().hex
    selector = {"title_exact": title, "title_contains": title, "require_visible": True, "require_enabled": True}
    action = ActionRecord(
        action_id=action_id,
        task_id=task_id,
        sequence_index=0,
        operation="ui.window_activate",
        target=TargetIdentity(
            target_id=f"window-title:{action_id}",
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={"window_selector": selector, "title_contains": title},
        ),
        arguments={"window_selector": selector, "payload": {}},
        risk_class=RiskClass.MEDIUM,
        idempotency=IdempotencyClass.IDEMPOTENT,
        externally_consequential=True,
        expected_effects=(ExpectedEffect(
            effect_id=f"foreground:{action_id}",
            predicate_id="ui.window_foreground",
            predicate_version="1.0",
            target_id=f"window-title:{action_id}",
            parameters={"expected": True},
            required=True,
        ),),
        trace_id=trace_id,
    )
    try:
        task = service.propose(
            identity=identity,
            task_id=task_id,
            correlation_id=uuid.uuid4().hex,
            trace_id=trace_id,
            goal_summary=f"Activate the window titled {title!r}",
            actions=(action,),
        )
        return _serialize_task_response(service.get_status(identity=identity, task_id=task.task_id))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="Trusted local task principal unavailable") from exc
    except ValueError as exc:
        from openjarvis.integrations.jarvis_core import PendingTaskLimitError

        if isinstance(exc, PendingTaskLimitError):
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        raise


@router.get("/v1/desktop/tasks/pending")
async def list_pending_desktop_tasks(request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    try:
        return _serialize_task_response(service.list_pending(identity=identity))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="Trusted local task principal unavailable") from exc


@router.get("/v1/desktop/tasks")
async def list_desktop_tasks(request: Request, response: Response):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    try:
        response.headers["X-OpenJarvis-Desktop-Task-API"] = DESKTOP_TASK_API_VERSION
        instance_id = os.environ.get("OPENJARVIS_TAURI_INSTANCE_ID")
        if instance_id:
            # Accidental startup-race marker only; this does not authenticate
            # the server or defend against another process running as this user.
            response.headers["X-OpenJarvis-Desktop-Instance"] = instance_id
        return _serialize_task_response(service.list_owned(identity=identity))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="Trusted local task principal unavailable") from exc


@router.get("/v1/desktop/tasks/{task_id}")
@router.get("/v1/desktop/tasks/{task_id}/status")
async def get_desktop_task(task_id: str, request: Request):
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = _local_jarvis_identity(service)
    try:
        return _serialize_task_response(service.get_status(identity=identity, task_id=task_id))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail="Task is not owned by this local principal") from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Unknown Jarvis Core task") from exc


def get_jarvis_task_context(request: Request) -> tuple[Any, object]:
    """Resolve the injected service and trusted request principal.

    The shared API bearer credential is not an identity. An authentication
    integration must attach a separately verified principal to request.state.
    This dependency is available to future task routes; chat/tool handlers do
    not invoke it or execute Jarvis Core actions.
    """
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    identity = getattr(request.state, "jarvis_approval_identity", None)
    if identity is None:
        raise HTTPException(status_code=401, detail="Authenticated approval identity required")
    return service, identity


@router.post("/v1/desktop/tasks/{task_id}/approval-challenge")
async def create_desktop_approval_challenge(task_id: str, request: Request):
    """Create a challenge only for a fresh native selection of the exact plan."""
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    try:
        native_intent = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Native selection proof is required") from exc
    try:
        identity = _local_jarvis_identity(service)
        return service.create_native_approval_prompt(
            task_id=task_id, identity=identity, native_intent=native_intent
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/v1/desktop/tasks/{task_id}/approval-decision")
async def submit_desktop_approval_decision(task_id: str, request: Request):
    """Consume a one-time HMAC proof issued by the native Tauri confirmation command."""
    service = getattr(request.app.state, "jarvis_task_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Jarvis Core integration is not configured")
    try:
        proof = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid approval proof body") from exc
    if not isinstance(proof, dict) or proof.get("task_id") != task_id:
        raise HTTPException(status_code=400, detail="Approval proof task mismatch")
    try:
        if proof.get("decision") == "approve":
            result = service.approve(
                identity=proof,
                task_id=task_id,
                confirmation=proof,
                reason="Approved in the native OpenJarvis dialog",
                expires_at_utc=proof.get("expires_at_utc", ""),
            )
        elif proof.get("decision") == "deny":
            result = service.deny(
                identity=proof, task_id=task_id, confirmation=proof
            )
        elif proof.get("decision") == "cancel":
            result = service.cancel(
                identity=proof, task_id=task_id, confirmation=proof
            )
        else:
            raise HTTPException(status_code=400, detail="Unsupported approval decision")
        return jsonable_encoder(result)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _to_messages(chat_messages) -> list[Message]:
    """Convert Pydantic ChatMessage objects to core Message objects."""
    messages = []
    for m in chat_messages:
        role = Role(m.role) if m.role in {r.value for r in Role} else Role.USER
        messages.append(
            Message(
                role=role,
                content=m.content or "",
                name=m.name,
                tool_calls=[
                    ToolCall(
                        id=tool_call.get("id", ""),
                        name=tool_call.get("function", {}).get("name", ""),
                        arguments=tool_call.get("function", {}).get("arguments", "{}"),
                    )
                    for tool_call in (m.tool_calls or [])
                ]
                or None,
                tool_call_id=m.tool_call_id,
            )
        )
    return messages


def _ensure_identity_prompt(messages: list[Message], app_config) -> list[Message]:
    """Return one leading system message, adding identity when needed.

    The desktop UI's chat backend posts only user/assistant turns to
    ``/v1/chat/completions`` (see ``frontend/.../Chat/InputArea.tsx``), so
    nothing grounds the model's identity. Without a system prompt the model
    answers from its training identity (e.g. "I'm Claude", "I am Qwen"),
    which is what #540 reported. The CLI paths inject this via
    ``SystemPromptBuilder`` / ``BaseAgent``; the engine-direct server paths
    did not. This mirrors the agent fallback in ``agents/_stubs.py``.

    If any caller-supplied message already carries a system role, the caller
    has supplied their own grounding and we do not add the server identity.
    All system messages are still folded into one leading entry because some
    chat templates reject multiple or mid-history system roles. Internally
    tagged memory context does not count as caller grounding.

    Resolution of the identity text: the config comes from ``app.state`` when
    wired, otherwise ``load_config()``; the prompt itself is assembled by
    ``SystemPromptBuilder`` from ``agent.default_system_prompt`` plus the
    persona files (SOUL.md/MEMORY.md/USER.md), matching
    ``_build_managed_system_prompt`` in ``agent_manager_routes.py``. Config
    resolution is wrapped so a broken/missing config degrades to "no
    injection" rather than crashing the endpoint, but the failure is logged
    (per REVIEW.md — never silently swallow).
    """

    def _is_caller_system_prompt(m: Message) -> bool:
        return m.role == Role.SYSTEM and not m.metadata.get("memory_context")

    system_messages = [message for message in messages if message.role == Role.SYSTEM]
    caller_supplied_system = any(
        _is_caller_system_prompt(message) for message in system_messages
    )
    identity_already_applied = any(
        message.metadata.get("openjarvis_identity_prompt")
        for message in system_messages
    )

    prompt = ""
    if not caller_supplied_system and not identity_already_applied:
        try:
            cfg = app_config
            if cfg is None:
                from openjarvis.core.config import load_config

                cfg = load_config()

            from openjarvis.prompt.builder import SystemPromptBuilder

            builder = SystemPromptBuilder(
                agent_template=cfg.agent.default_system_prompt or "",
                memory_files_config=getattr(cfg, "memory_files", None),
                system_prompt_config=getattr(cfg, "system_prompt", None),
            )
            prompt = builder.build()
        except Exception:
            logging.getLogger("openjarvis.server").debug(
                "Identity system prompt resolution failed; "
                "serving request without identity grounding",
                exc_info=True,
            )

    system_parts = []
    if prompt:
        system_parts.append(prompt)
    system_parts.extend(message.text for message in system_messages if message.text)
    non_system_messages = [
        message for message in messages if message.role != Role.SYSTEM
    ]

    if not system_parts:
        return non_system_messages

    if system_messages:
        first_system = system_messages[0]
        metadata = dict(first_system.metadata)
        if prompt:
            # Preserve the first system message's metadata while tagging the
            # server-built identity so BaseAgent does not build it a second
            # time if this normalized conversation later reaches agent code.
            metadata["openjarvis_identity_prompt"] = True
        combined_system = replace(
            first_system,
            content="\n\n".join(system_parts),
            metadata=metadata,
        )
    else:
        combined_system = Message(
            role=Role.SYSTEM,
            content=prompt,
            metadata={"openjarvis_identity_prompt": True},
        )

    return [combined_system, *non_system_messages]


@router.post("/v1/chat/completions")
async def chat_completions(request_body: ChatCompletionRequest, request: Request):
    """Handle chat completion requests (streaming and non-streaming)."""
    engine = request.app.state.engine
    agent = getattr(request.app.state, "agent", None)
    model = request_body.model
    use_server_agent = (
        agent is not None
        and not request_body.tools
        and (not request_body.stream or bool(getattr(agent, "_tools", None)))
    )

    # Inject memory context into messages before dispatching
    config = getattr(request.app.state, "config", None)
    memory_backend = getattr(request.app.state, "memory_backend", None)
    if (
        config is not None
        and config.agent.context_from_memory
        and request_body.messages
    ):
        try:
            from openjarvis.tools.storage.context import ContextConfig, inject_context

            memory_service = getattr(request.app.state, "memory_service", None)
            facts = memory_service.list_facts() if memory_service is not None else []

            # Extract query from the last user message
            query_text = ""
            for m in reversed(request_body.messages):
                if m.role == "user" and m.content:
                    query_text = m.content
                    break

            if query_text:
                messages = _to_messages(request_body.messages)
                # Direct engine paths need the server identity folded into
                # memory here so adapters receive one leading system message.
                # Agent paths build that same identity in BaseAgent; injecting
                # it at both layers duplicates the prompt around memory.
                if not use_server_agent:
                    messages = _ensure_identity_prompt(messages, config)
                ctx_cfg = ContextConfig(
                    top_k=config.memory.context_top_k,
                    min_score=config.memory.context_min_score,
                    max_context_tokens=config.memory.context_max_tokens,
                )
                enriched = inject_context(
                    query_text,
                    messages,
                    memory_backend,
                    config=ctx_cfg,
                    facts=facts,
                )
                # Rebuild after identity/context merging so downstream engine
                # adapters always receive exactly one system message.
                from openjarvis.server.models import ChatMessage

                new_msgs = []
                for msg in enriched:
                    new_msgs.append(
                        ChatMessage(
                            role=msg.role.value,
                            content=msg.content,
                            name=msg.name,
                            tool_calls=[
                                {
                                    "id": tool_call.id,
                                    "type": "function",
                                    "function": {
                                        "name": tool_call.name,
                                        "arguments": tool_call.arguments,
                                    },
                                }
                                for tool_call in (msg.tool_calls or [])
                            ]
                            or None,
                            tool_call_id=getattr(msg, "tool_call_id", None),
                        )
                    )
                request_body.messages = new_msgs
        except Exception:
            logging.getLogger("openjarvis.server").debug(
                "Memory context injection failed",
                exc_info=True,
            )

    # Run complexity analysis on the last user message
    complexity_info = None
    query_text_for_complexity = ""
    for m in reversed(request_body.messages):
        if m.role == "user" and m.content:
            query_text_for_complexity = m.content
            break
    if query_text_for_complexity:
        try:
            from openjarvis.learning.routing.complexity import (
                adjust_tokens_for_model,
                score_complexity,
            )

            cr = score_complexity(query_text_for_complexity)
            suggested = adjust_tokens_for_model(
                cr.suggested_max_tokens,
                model,
            )
            complexity_info = ComplexityInfo(
                score=cr.score,
                tier=cr.tier,
                suggested_max_tokens=suggested,
            )
            # Bump max_tokens when complexity suggests more than what
            # the client requested — never reduce below the request value.
            if suggested > request_body.max_tokens:
                request_body.max_tokens = suggested
        except Exception:
            logging.getLogger("openjarvis.server").debug(
                "Complexity analysis failed",
                exc_info=True,
            )

    if request_body.stream:
        # When the client passes `tools`, stream the model's raw
        # OpenAI-compat function-calling decision directly from the engine
        # (bypassing the agent) — the streaming mirror of the non-streaming
        # #454 fix. Routing client-supplied tools through a server-side agent
        # would execute the agent's different tool set and drop the raw tool
        # call the caller expects (#414).
        #
        # Without client-supplied tools, keep streaming requests on the
        # configured server agent so its server-side tool loop is available
        # to the desktop UI and other stream:true clients (#735). Fall back to
        # direct token streaming when no tool-bearing agent is configured.
        if request_body.tools:
            return await _handle_stream_tools(
                engine,
                model,
                request_body,
                complexity_info,
                app_config=config,
                bus=getattr(request.app.state, "bus", None),
                memory_service=getattr(request.app.state, "memory_service", None),
            )
        if use_server_agent:
            return await _handle_agent_stream(
                agent,
                model,
                request_body,
                complexity_info,
                trace_store=getattr(request.app.state, "trace_store", None),
                bus=getattr(request.app.state, "bus", None),
                memory_service=getattr(request.app.state, "memory_service", None),
            )
        return await _handle_stream(
            engine,
            model,
            request_body,
            complexity_info,
            trace_store=getattr(request.app.state, "trace_store", None),
            app_config=config,
            bus=getattr(request.app.state, "bus", None),
            memory_service=getattr(request.app.state, "memory_service", None),
        )

    # Non-streaming: use agent if available, otherwise direct engine call.
    #
    # EXCEPTION: when the client explicitly passed `tools`, they're asking
    # for raw OpenAI-compat function-calling — return the model's
    # tool_call decision verbatim. Routing through `_handle_agent` would
    # call `agent.run(input_text)`, which IGNORES `request_body.tools`,
    # runs the agent's own internal tool loop with its own (different)
    # tool spec, and returns only `result.content` — so the model's
    # tool_calls vanish and the user sees a generic acknowledgement
    # (e.g. "Understood. If you have another request...") that the
    # agent's re-prompted LLM produced. See #414.
    #
    # If a future caller needs agent orchestration WITH client-supplied
    # tools (e.g. injecting MCP tools through this endpoint and wanting
    # the agent to execute them), add an explicit opt-in header rather
    # than removing this guard — silent re-routing is what produced #414.
    # ``_handle_agent`` (sync ``agent.run()``) and ``_handle_direct`` (sync
    # ``engine.generate()``) both make blocking upstream calls; run them in a
    # worker thread so a slow/wedged non-streaming request can't stall the
    # event loop and every other concurrent request with it.
    if use_server_agent:
        response = await asyncio.to_thread(
            _handle_agent,
            agent,
            model,
            request_body,
            complexity_info,
            trace_store=getattr(request.app.state, "trace_store", None),
            bus=getattr(request.app.state, "bus", None),
        )
    else:
        bus = getattr(request.app.state, "bus", None)
        response = await asyncio.to_thread(
            _handle_direct,
            engine,
            model,
            request_body,
            bus=bus,
            complexity_info=complexity_info,
            app_config=config,
        )

    # Hand the completed exchange to the background memory service.
    _remember_exchange(
        getattr(request.app.state, "memory_service", None),
        query_text_for_complexity,
        response,
        bus=getattr(request.app.state, "bus", None),
        source="server.chat",
    )
    return response


def _response_content(response) -> str:
    """Extract assistant text from an OpenAI-compatible response object."""
    content = ""
    choices = getattr(response, "choices", None)
    if choices:
        content = getattr(choices[0].message, "content", "") or ""
    return content


def _record_completed_exchange(
    memory_service,
    user_text: str,
    assistant_text: str,
    *,
    bus=None,
    source: str = "server.chat",
) -> None:
    """Publish or submit a completed exchange without blocking a reply."""
    if not user_text:
        return
    try:
        if bus is not None:
            from openjarvis.memory import publish_completed_exchange

            publish_completed_exchange(
                bus,
                user_text,
                assistant_text,
                source=source,
            )
        elif memory_service is not None:
            memory_service.submit(user_text, assistant_text)
    except Exception:  # noqa: BLE001 — memory is best-effort, never fail a reply
        logging.getLogger("openjarvis.server").debug(
            "Memory submit failed",
            exc_info=True,
        )


def _remember_exchange(
    memory_service,
    user_text: str,
    response,
    *,
    bus=None,
    source: str = "server.chat",
) -> None:
    """Record a completed non-streaming exchange."""
    _record_completed_exchange(
        memory_service,
        user_text,
        _response_content(response),
        bus=bus,
        source=source,
    )


def _engine_key_for_model(engine: Any, model: str) -> str | None:
    """Resolve the engine that advertised *model* through wrapper layers."""
    from openjarvis.engine.multi import MultiEngine
    from openjarvis.security.guardrails import GuardrailsEngine
    from openjarvis.telemetry.instrumented_engine import InstrumentedEngine

    current = engine
    while current is not None:
        if isinstance(current, MultiEngine):
            return current.engine_key_for(model)
        if isinstance(current, InstrumentedEngine):
            current = current._inner
            continue
        if isinstance(current, GuardrailsEngine):
            current = current._engine
            continue
        engine_id = getattr(current, "engine_id", None)
        return engine_id if isinstance(engine_id, str) else None
    return None


def _local_engine_advertises(
    engine: Any, model: str, *, known_models: set[str] | None = None
) -> bool:
    """Whether a non-cloud engine behind *engine* lists *model* verbatim.

    Local OpenAI-compatible servers such as LM Studio advertise
    ``publisher/model`` IDs (e.g. ``qwen/qwen3-4b-2507``) that look like
    OpenRouter IDs to :func:`~openjarvis.server.cloud_router.is_cloud_model`.
    When a local engine lists the exact ID, it owns the model.
    """
    from openjarvis.engine.multi import MultiEngine
    from openjarvis.security.guardrails import GuardrailsEngine
    from openjarvis.telemetry.instrumented_engine import InstrumentedEngine

    current = engine
    mapped_owner = False
    while True:
        if isinstance(current, InstrumentedEngine):
            current = current._inner
        elif isinstance(current, GuardrailsEngine):
            current = current._engine
        elif isinstance(current, MultiEngine):
            key = current.engine_key_for(model)
            current = next((eng for k, eng in current._engines if k == key), None)
            if current is None:
                return False
            mapped_owner = True
        else:
            break
    if getattr(current, "is_cloud", False) is True:
        return False
    if mapped_owner:
        return True
    if known_models is not None:
        return model in known_models
    try:
        return model in current.list_models()
    except Exception:
        logging.getLogger("openjarvis.server").debug(
            "Local model discovery failed; keeping ambiguous provider IDs local"
        )
        return "/" in model


def _uses_direct_cloud_router(engine: Any, model: str) -> bool:
    """Whether *model* should bypass the configured engine for direct cloud."""
    from openjarvis.server.cloud_router import get_provider, is_cloud_model

    if not is_cloud_model(model):
        return False
    engine_key = _engine_key_for_model(engine, model)
    if engine_key == "litellm":
        return False
    if engine_key == "nim":
        # Bare org/model IDs belong to the configured NIM backend. Explicit
        # cloud-provider namespaces and native cloud IDs retain their route.
        # Do not make a blocking model-list HTTP request on every chat turn.
        provider = get_provider(model)
        return "/" not in model or model.startswith(f"{provider}/")
    provider = get_provider(model)
    if model.startswith(f"{provider}/"):
        return True
    return not _local_engine_advertises(engine, model)


def _handle_direct(
    engine,
    model: str,
    req: ChatCompletionRequest,
    bus=None,
    complexity_info=None,
    app_config=None,
) -> ChatCompletionResponse:
    """Direct engine call without agent."""
    messages = _to_messages(req.messages)
    messages = _ensure_identity_prompt(messages, app_config)
    kwargs: dict[str, Any] = {}
    if req.tools:
        kwargs["tools"] = req.tools
    if bus:
        from openjarvis.telemetry.instrumented_engine import InstrumentedEngine
        from openjarvis.telemetry.wrapper import instrumented_generate

        # `app.state.engine` may already be an InstrumentedEngine (the
        # common case when telemetry is wired in). If we then wrap it
        # with `instrumented_generate`, BOTH layers fire a
        # TELEMETRY_RECORD per call:
        #
        #   - InstrumentedEngine.generate() publishes a FULL record
        #     (energy_joules, GPU stats, token_counting_version, ...).
        #   - instrumented_generate() publishes a BARE record (timing +
        #     tokens only; no energy meter, no version stamp).
        #
        # The doubled count was the dominant driver of the bimodal
        # Wh/token distribution on the public leaderboard.
        #
        # The fix below is NOT "unwrap and call instrumented_generate":
        # that would have replaced "doubled records" with "every
        # request emits only a bare record with no energy / no version",
        # which the leaderboard's `current_methodology_only=True` filter
        # would then drop entirely. Instead, when the engine is already
        # an InstrumentedEngine, skip the wrapper and call `generate`
        # directly — InstrumentedEngine publishes the full per-record
        # event itself with energy + version intact. Only fall back to
        # the lightweight wrapper for engines that aren't already
        # instrumented.
        if isinstance(engine, InstrumentedEngine):
            result = engine.generate(
                messages,
                model=model,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                **kwargs,
            )
        else:
            result = instrumented_generate(
                engine,
                messages,
                model=model,
                bus=bus,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                **kwargs,
            )
    else:
        result = engine.generate(
            messages,
            model=model,
            temperature=req.temperature,
            max_tokens=req.max_tokens,
            **kwargs,
        )
    content = result.get("content", "")
    usage = result.get("usage", {})

    choice_msg = ChoiceMessage(role="assistant", content=content)
    # Include tool calls if present
    tool_calls = result.get("tool_calls")
    if tool_calls:
        choice_msg.tool_calls = [
            {
                "id": tc.get("id", ""),
                "type": "function",
                "function": {
                    "name": tc.get("name", ""),
                    "arguments": tc.get("arguments", "{}"),
                },
            }
            for tc in tool_calls
        ]

    return ChatCompletionResponse(
        model=model,
        choices=[
            Choice(
                message=choice_msg,
                finish_reason=result.get("finish_reason", "stop"),
            )
        ],
        usage=UsageInfo(
            prompt_tokens=usage.get("prompt_tokens", 0),
            completion_tokens=usage.get("completion_tokens", 0),
            total_tokens=usage.get("total_tokens", 0),
        ),
        complexity=complexity_info,
    )


# _handle_agent runs on a worker thread (via asyncio.to_thread) for both
# the streaming and non-streaming routes, so concurrent requests against
# the same shared agent execute on real OS threads and can genuinely
# interleave. A lock per agent *instance* serializes the
# override-run-restore critical section below so one request's temporary
# `model` override can never be read as another's "original" value (#759).
# Key by object identity rather than by the agent itself: custom agents may be
# unhashable or may not support weak references.  The values are weak so this
# registry retains neither the agent nor an idle lock.  A caller keeps the lock
# alive from lookup through the full override/run/restore critical section.
_agent_model_locks: "weakref.WeakValueDictionary[int, threading.Lock]" = (
    weakref.WeakValueDictionary()
)
_agent_model_locks_guard = threading.Lock()


def _get_agent_model_lock(agent: Any) -> threading.Lock:
    """Return the lock serializing model overrides for *agent*, creating it
    on first use. One lock per agent instance, not global, so unrelated
    agents don't serialize against each other."""
    agent_id = id(agent)
    with _agent_model_locks_guard:
        lock = _agent_model_locks.get(agent_id)
        if lock is None:
            lock = threading.Lock()
            _agent_model_locks[agent_id] = lock
        return lock


def _handle_agent(
    agent,
    model: str,
    req: ChatCompletionRequest,
    complexity_info=None,
    *,
    trace_store=None,
    bus=None,
) -> ChatCompletionResponse:
    """Run through agent.

    When *trace_store* is set, the agent run is wrapped in a
    ``TraceCollector`` (mirroring ``system/orchestrator.py``) so every
    completion records a ``Trace`` to ``traces.db``. Previously this endpoint
    called ``agent.run()`` raw, so the server never produced traces:
    ``traces.db`` stayed empty and spec_search's cold-start gate
    (``check_readiness``, min 20 traces) could never open.
    """
    from openjarvis.agents._stubs import AgentContext

    # Build context from prior messages
    ctx = AgentContext()
    if len(req.messages) > 1:
        prior = _to_messages(req.messages[:-1])
        for m in prior:
            ctx.conversation.add(m)

    # Last message is the input
    input_text = req.messages[-1].content if req.messages else ""

    # Override agent model for this request if the caller specified one.
    # Locked for the full override-run-restore cycle (#759): only the
    # override/restore lines racing wouldn't be enough, since agent.run()
    # itself reads self._model throughout the call.
    with _get_agent_model_lock(agent):
        original_model = agent._model
        if model:
            agent._model = model
        try:
            if trace_store is not None:
                from openjarvis.traces.collector import TraceCollector

                collector = TraceCollector(agent, store=trace_store, bus=bus)
                result = collector.run(input_text, context=ctx)
            else:
                result = agent.run(input_text, context=ctx)
        finally:
            agent._model = original_model

    usage = UsageInfo(
        prompt_tokens=result.metadata.get("prompt_tokens", 0),
        completion_tokens=result.metadata.get("completion_tokens", 0),
        total_tokens=result.metadata.get("total_tokens", 0),
    )

    # Include audio metadata if the agent produced audio (e.g. morning digest)
    audio_meta = None
    audio_path = result.metadata.get("audio_path", "")
    if audio_path:
        from pathlib import Path

        from openjarvis.server.models import AudioMeta

        if Path(audio_path).exists():
            audio_meta = AudioMeta(url="/api/digest/audio")

    return ChatCompletionResponse(
        model=model,
        choices=[
            Choice(
                message=ChoiceMessage(
                    role="assistant",
                    content=result.content,
                    audio=audio_meta,
                ),
                finish_reason="stop",
            )
        ],
        usage=usage,
        complexity=complexity_info,
    )


async def _handle_agent_stream(
    agent,
    model: str,
    req: ChatCompletionRequest,
    complexity_info=None,
    *,
    trace_store=None,
    bus=None,
    memory_service=None,
):
    """Run the configured agent and return its result as an SSE response.

    Agents own the tool-execution loop, which is synchronous today.  Run that
    loop in a worker thread and stream its final answer once complete.  This
    keeps ``stream:true`` clients (including the desktop UI) on the same agent
    and configured toolkit as non-streaming requests instead of bypassing the
    agent and silently dropping server-side tools.

    Requests that explicitly supply OpenAI ``tools`` continue to use
    ``_handle_stream_tools`` so their raw tool-call deltas are preserved.
    """
    chunk_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
    query_text = ""
    for message in reversed(req.messages):
        if message.role == "user" and message.content:
            query_text = message.content
            break

    async def generate():
        first_chunk = ChatCompletionChunk(
            id=chunk_id,
            model=model,
            choices=[StreamChoice(delta=DeltaMessage(role="assistant"))],
        )
        yield f"data: {first_chunk.model_dump_json()}\n\n"

        try:
            response = await asyncio.to_thread(
                _handle_agent,
                agent,
                model,
                req,
                complexity_info,
                trace_store=trace_store,
                bus=bus,
            )
        except Exception as exc:
            logging.getLogger("openjarvis.server").error(
                "Agent stream error: %s",
                exc,
                exc_info=True,
            )
            error_chunk = ChatCompletionChunk(
                id=chunk_id,
                model=model,
                choices=[
                    StreamChoice(
                        delta=DeltaMessage(
                            content=f"Sorry, an error occurred: {exc}",
                        ),
                        finish_reason="stop",
                    )
                ],
            )
            yield f"data: {error_chunk.model_dump_json()}\n\n"
            yield "data: [DONE]\n\n"
            return

        content = _response_content(response)
        if content:
            content_chunk = ChatCompletionChunk(
                id=chunk_id,
                model=model,
                choices=[StreamChoice(delta=DeltaMessage(content=content))],
            )
            yield f"data: {content_chunk.model_dump_json()}\n\n"

        import json as _json

        finish_chunk = ChatCompletionChunk(
            id=chunk_id,
            model=model,
            choices=[
                StreamChoice(delta=DeltaMessage(), finish_reason="stop"),
            ],
        )
        finish_data = _json.loads(finish_chunk.model_dump_json())
        finish_data["usage"] = response.usage.model_dump()
        if complexity_info is not None:
            finish_data["complexity"] = complexity_info.model_dump()
        # ``_handle_agent`` already decided whether THIS run produced audio.
        # Streaming used to drop that, leaving clients no way to tell a digest
        # reply from any other, so the desktop UI asked /api/digest instead --
        # a global question that says a digest exists, not that this answer is
        # one. Carry the per-response answer here, like usage and complexity.
        audio_meta = response.choices[0].message.audio if response.choices else None
        if audio_meta is not None:
            finish_data["audio"] = audio_meta.model_dump()
        yield f"data: {_json.dumps(finish_data)}\n\n"

        _record_completed_exchange(
            memory_service,
            query_text,
            content,
            bus=bus,
            source="server.chat.stream",
        )
        yield "data: [DONE]\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


async def _handle_stream_tools(
    engine,
    model: str,
    req: ChatCompletionRequest,
    complexity_info=None,
    *,
    app_config=None,
    bus=None,
    memory_service=None,
):
    """Stream a raw OpenAI-compat function-calling response via SSE.

    Used when the client passes `tools` together with `stream:true`.  Sources
    tool_calls from ``engine.stream_full()`` (which forwards the tools to the
    backend and parses tool_calls out of the streamed response) and emits them
    as SSE deltas, bypassing the agent entirely.  This is the streaming mirror
    of the non-streaming ``_handle_direct`` tool path.

    Engines without a tool-aware ``stream_full`` override fall back to the
    base-class default (content tokens + a ``stop`` finish_reason, no
    tool_calls) — identical to the prior plain-stream behaviour, so this never
    regresses non-tool-capable engines.
    """
    messages = _to_messages(req.messages)
    messages = _ensure_identity_prompt(messages, app_config)
    chunk_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
    use_cloud = await asyncio.to_thread(_uses_direct_cloud_router, engine, model)
    telemetry_engine = (
        "cloud" if use_cloud else (_engine_key_for_model(engine, model) or "ollama")
    )
    query_text = ""
    for _m in reversed(req.messages):
        if _m.role == "user" and _m.content:
            query_text = _m.content
            break

    async def generate():
        full_content = ""
        # Send the role chunk first (OpenAI convention).
        first_chunk = ChatCompletionChunk(
            id=chunk_id,
            model=model,
            choices=[StreamChoice(delta=DeltaMessage(role="assistant"))],
        )
        yield f"data: {first_chunk.model_dump_json()}\n\n"

        finish_reason = "stop"
        try:
            async for sc in engine.stream_full(
                messages,
                model=model,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                tools=req.tools,
            ):
                if sc.content:
                    full_content += sc.content
                    content_chunk = ChatCompletionChunk(
                        id=chunk_id,
                        model=model,
                        choices=[StreamChoice(delta=DeltaMessage(content=sc.content))],
                    )
                    yield f"data: {content_chunk.model_dump_json()}\n\n"
                if sc.tool_calls:
                    tc_chunk = ChatCompletionChunk(
                        id=chunk_id,
                        model=model,
                        choices=[
                            StreamChoice(delta=DeltaMessage(tool_calls=sc.tool_calls))
                        ],
                    )
                    yield f"data: {tc_chunk.model_dump_json()}\n\n"
                if sc.finish_reason:
                    finish_reason = sc.finish_reason
        except Exception as exc:
            import logging

            logging.getLogger("openjarvis.server").error(
                "Tool stream error: %s",
                exc,
                exc_info=True,
            )
            error_chunk = ChatCompletionChunk(
                id=chunk_id,
                model=model,
                choices=[
                    StreamChoice(
                        delta=DeltaMessage(
                            content=f"\n\nError during generation: {exc}",
                        ),
                        finish_reason="stop",
                    )
                ],
            )
            yield f"data: {error_chunk.model_dump_json()}\n\n"
            yield "data: [DONE]\n\n"
            return

        import json as _json

        finish_data = ChatCompletionChunk(
            id=chunk_id,
            model=model,
            choices=[StreamChoice(delta=DeltaMessage(), finish_reason=finish_reason)],
        )
        finish_dict = _json.loads(finish_data.model_dump_json())
        # Tag the finish chunk with the engine label, matching _handle_stream
        # so UI/telemetry consumers see the same field on the tools path.
        finish_dict.setdefault("telemetry", {})
        finish_dict["telemetry"]["engine"] = telemetry_engine
        if complexity_info is not None:
            finish_dict["complexity"] = complexity_info.model_dump()
        yield f"data: {_json.dumps(finish_dict)}\n\n"
        if full_content:
            _record_completed_exchange(
                memory_service,
                query_text,
                full_content,
                bus=bus,
                source="server.chat.stream",
            )
        yield "data: [DONE]\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


async def _handle_stream(
    engine,
    model: str,
    req: ChatCompletionRequest,
    complexity_info=None,
    *,
    trace_store=None,
    app_config=None,
    bus=None,
    memory_service=None,
):
    """Stream response using SSE format.

    This no-agent fallback streams straight from the engine, bypassing the
    ``TraceCollector``. When *trace_store* is set we accumulate the streamed
    tokens and record a minimal ``Trace`` once the stream completes
    successfully.
    """
    import time

    from openjarvis.server.cloud_router import stream_cloud, stream_local

    messages = _to_messages(req.messages)
    messages = _ensure_identity_prompt(messages, app_config)
    chunk_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"

    # Last user message — recorded as the trace query.
    query_text = ""
    for _m in reversed(req.messages):
        if _m.role == "user" and _m.content:
            query_text = _m.content
            break

    # Route directly to the right backend — bypasses engine routing entirely
    # so broken MultiEngine state can never misdirect requests.
    use_cloud = await asyncio.to_thread(_uses_direct_cloud_router, engine, model)
    telemetry_engine = (
        "cloud" if use_cloud else (_engine_key_for_model(engine, model) or "ollama")
    )

    async def generate():
        started_at = time.time()
        full_content = ""
        # Start with the configured route, then correct it below if the
        # MultiEngine safety path deliberately bypasses that route.
        actual_telemetry_engine = telemetry_engine
        # Send role chunk first
        first_chunk = ChatCompletionChunk(
            id=chunk_id,
            model=model,
            choices=[
                StreamChoice(
                    delta=DeltaMessage(role="assistant"),
                )
            ],
        )
        yield f"data: {first_chunk.model_dump_json()}\n\n"

        try:
            # Cloud models → direct cloud API (reads keys from disk).
            # Local models → engine.stream() first so mock engines work in
            # tests.  Fall back to stream_local() only when the engine would
            # mis-route the request to a cloud backend (MultiEngine routing
            # confusion), which is detected by checking the routed engine's
            # is_cloud attribute.
            if use_cloud:
                token_iter = stream_cloud(
                    model, messages, req.temperature, req.max_tokens
                )
            else:
                # Use engine.stream() by default (preserves mock-engine
                # compatibility in tests).  Only fall back to stream_local()
                # when a real MultiEngine would mis-route the local model to a
                # cloud backend — detected via isinstance so mocks are not
                # accidentally matched.
                _use_local_fallback = False
                try:
                    from openjarvis.engine.multi import MultiEngine

                    _inner = getattr(engine, "_inner", engine)
                    if isinstance(_inner, MultiEngine):
                        _routed = _inner._engine_for(model)
                        if _routed is not None and getattr(_routed, "is_cloud", False):
                            _use_local_fallback = True
                except Exception:
                    pass
                if _use_local_fallback:
                    actual_telemetry_engine = "ollama"
                    token_iter = stream_local(
                        model, messages, req.temperature, req.max_tokens
                    )
                else:
                    token_iter = engine.stream(
                        messages,
                        model=model,
                        temperature=req.temperature,
                        max_tokens=req.max_tokens,
                    )
            async for token in token_iter:
                full_content += token
                chunk = ChatCompletionChunk(
                    id=chunk_id,
                    model=model,
                    choices=[
                        StreamChoice(
                            delta=DeltaMessage(content=token),
                        )
                    ],
                )
                yield f"data: {chunk.model_dump_json()}\n\n"
        except Exception as exc:
            # Surface errors as a content chunk so the frontend can
            # display them instead of silently failing.
            import logging

            logging.getLogger("openjarvis.server").error(
                "Stream error: %s",
                exc,
                exc_info=True,
            )
            error_chunk = ChatCompletionChunk(
                id=chunk_id,
                model=model,
                choices=[
                    StreamChoice(
                        delta=DeltaMessage(
                            content=f"\n\nError during generation: {exc}",
                        ),
                        finish_reason="stop",
                    )
                ],
            )
            yield f"data: {error_chunk.model_dump_json()}\n\n"
            yield "data: [DONE]\n\n"
            return

        # Record a trace for the completed stream (best-effort; never breaks
        # the response). Mirrors the agent path so streamed chats also
        # populate traces.db.
        if trace_store is not None and full_content:
            from openjarvis.traces.collector import record_response_trace

            record_response_trace(
                trace_store,
                query=query_text,
                result=full_content,
                model=model,
                engine=actual_telemetry_engine,
                started_at=started_at,
                ended_at=time.time(),
            )

        if full_content:
            _record_completed_exchange(
                memory_service,
                query_text,
                full_content,
                bus=bus,
                source="server.chat.stream",
            )

        # Send finish chunk with usage data if available
        import json as _json

        finish_data = ChatCompletionChunk(
            id=chunk_id,
            model=model,
            choices=[
                StreamChoice(
                    delta=DeltaMessage(),
                    finish_reason="stop",
                )
            ],
        )
        finish_dict = _json.loads(finish_data.model_dump_json())

        # Tag the finish chunk with the backend that actually yielded tokens,
        # including the explicit local fallback around a stale MultiEngine map.
        finish_dict.setdefault("telemetry", {})
        finish_dict["telemetry"]["engine"] = actual_telemetry_engine

        if complexity_info is not None:
            finish_dict["complexity"] = complexity_info.model_dump()

        yield f"data: {_json.dumps(finish_dict)}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


@router.get("/v1/models")
async def list_models(request: Request) -> ModelListResponse:
    """List selectable engine models for the installed-model picker.

    Direct cloud models live in the Cloud Models tab. Models advertised by a
    configured LiteLLM engine remain here because LiteLLM owns their routing
    and may use provider-qualified IDs that resemble OpenRouter IDs.
    """
    from openjarvis.server.cloud_router import is_cloud_model, list_local_models

    # Prefer engine.list_models() so mock engines work in tests.
    # Filter out direct-cloud model IDs that may appear via MultiEngine, but
    # retain provider-qualified IDs owned by configured engines like LiteLLM or NIM.
    # Fall back to direct Ollama query only when the engine returns nothing.
    engine = request.app.state.engine
    all_ids = await asyncio.to_thread(engine.list_models)
    known_models = set(all_ids)
    model_ids = [
        m
        for m in all_ids
        if not is_cloud_model(m)
        or _engine_key_for_model(engine, m) in ("litellm", "nim")
        or _local_engine_advertises(engine, m, known_models=known_models)
    ]
    if not model_ids:
        model_ids = await list_local_models()

    # Keep embed-only models out of the chat model picker. They still work for
    # memory/retrieval via the embedder path; putting them in /v1/models made
    # the UI auto-select nomic-embed-text and fail every generation with 400.
    model_ids = [m for m in model_ids if not is_embed_only_model(m)]

    # Put the server's configured model first. The web UI auto-selects
    # chatModels[0] when it has no stored preference, so without this the
    # picker lands on whatever the engine happens to list first (e.g. a 1B
    # model) instead of [intelligence] default_model.
    active_model = getattr(request.app.state, "model", "")
    if active_model and active_model in model_ids:
        model_ids = [active_model] + [m for m in model_ids if m != active_model]

    return ModelListResponse(
        data=[
            ModelObject(
                id=mid,
                owned_by=(
                    _engine_key_for_model(engine, mid)
                    if _engine_key_for_model(engine, mid) in ("litellm", "nim")
                    else "openjarvis"
                ),
            )
            for mid in model_ids
        ],
    )


@router.post("/v1/models/pull")
async def pull_model(request: Request):
    """Pull / download a model from the Ollama registry."""
    body = await request.json()
    model_name = body.get("model", "").strip()
    if not model_name:
        raise HTTPException(status_code=400, detail="'model' field is required")

    engine = request.app.state.engine
    engine_name = getattr(request.app.state, "engine_name", "")
    # Only Ollama supports pulling
    if engine_name != "ollama" and getattr(engine, "engine_id", "") != "ollama":
        raise HTTPException(
            status_code=501,
            detail="Model pulling is only supported with the Ollama engine",
        )

    import httpx as _httpx

    host = getattr(engine, "_host", "http://localhost:11434")
    try:
        async with _httpx.AsyncClient(base_url=host, timeout=600.0) as client:
            resp = await client.post(
                "/api/pull",
                json={"name": model_name, "stream": False},
            )
        resp.raise_for_status()
    except (_httpx.ConnectError, _httpx.TimeoutException) as exc:
        raise HTTPException(status_code=502, detail=f"Ollama unreachable: {exc}")
    except _httpx.HTTPStatusError as exc:
        raise HTTPException(
            status_code=exc.response.status_code,
            detail=f"Ollama error: {exc.response.text[:300]}",
        )

    return {"status": "ok", "model": model_name}


@router.delete("/v1/models/{model_name:path}")
async def delete_model(model_name: str, request: Request):
    """Delete a model from Ollama."""
    engine = request.app.state.engine
    engine_name = getattr(request.app.state, "engine_name", "")
    if engine_name != "ollama" and getattr(engine, "engine_id", "") != "ollama":
        raise HTTPException(status_code=501, detail="Only supported with Ollama engine")

    import httpx as _httpx

    host = getattr(engine, "_host", "http://localhost:11434")
    try:
        async with _httpx.AsyncClient(base_url=host, timeout=30.0) as client:
            resp = await client.request(
                "DELETE",
                "/api/delete",
                json={"name": model_name},
            )
        resp.raise_for_status()
    except (_httpx.ConnectError, _httpx.TimeoutException) as exc:
        raise HTTPException(status_code=502, detail=f"Ollama unreachable: {exc}")
    except _httpx.HTTPStatusError as exc:
        raise HTTPException(
            status_code=exc.response.status_code,
            detail=f"Ollama error: {exc.response.text[:300]}",
        )

    return {"status": "deleted", "model": model_name}


@router.post("/v1/cloud/reload")
async def reload_cloud_engine(request: Request):
    """Hot-reload cloud API keys and (re-)initialize the cloud engine.

    Called by the desktop app immediately after the user saves a cloud API
    key so that cloud models become available without a full app restart.
    """
    import os

    submitted_keys: dict[str, str] | None = None
    try:
        body = await request.json()
        raw_keys = body.get("keys") if isinstance(body, dict) else None
        if isinstance(raw_keys, dict):
            submitted_keys = {
                str(k): str(v)
                for k, v in raw_keys.items()
                if str(k).endswith("_API_KEY")
            }
    except Exception:
        submitted_keys = None

    if submitted_keys is not None:
        for key, value in submitted_keys.items():
            if value:
                os.environ[key] = value
            else:
                os.environ.pop(key, None)
    else:
        # Compatibility fallback for non-desktop/manual configurations.
        keys_path = get_config_dir() / "cloud-keys.env"
        if keys_path.exists():
            for raw_line in keys_path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    val = v.strip()
                    if (val.startswith('"') and val.endswith('"')) or (
                        val.startswith("'") and val.endswith("'")
                    ):
                        if len(val) >= 2:
                            val = val[1:-1]
                    os.environ[k.strip()] = val

    # Try to build a fresh CloudEngine.
    try:
        from openjarvis.engine.cloud import CloudEngine
        from openjarvis.engine.multi import MultiEngine

        cloud = CloudEngine()
        if not cloud.health():
            return {
                "status": "no_cloud",
                "message": "No cloud models available (check API keys)",
            }
    except Exception as exc:
        return {"status": "error", "message": str(exc)}

    # Locate the innermost engine, working through InstrumentedEngine layers.
    outer = request.app.state.engine
    inner = getattr(outer, "_inner", outer)

    if isinstance(inner, MultiEngine):
        # Replace or insert the cloud entry in the existing MultiEngine.
        new_engines = [(k, e) for k, e in inner._engines if k != "cloud"]
        new_engines.append(("cloud", cloud))
        inner._engines = new_engines
        inner._refresh_map()
    else:
        # Wrap the existing engine (which may be security-wrapped) with a new
        # MultiEngine that includes the cloud engine.
        engine_name = getattr(request.app.state, "engine_name", "local")
        new_multi = MultiEngine([(engine_name, inner), ("cloud", cloud)])
        if hasattr(outer, "_inner"):
            outer._inner = new_multi
        else:
            request.app.state.engine = new_multi
        request.app.state.engine_name = "multi"

    return {"status": "ok", "message": "Cloud engine reloaded"}


@router.get("/v1/savings")
async def savings(request: Request):
    """Return savings summary compared to cloud providers.

    Only includes telemetry from the current server session so that
    counters start at zero each time a new model + agent is launched.
    """
    from openjarvis.core.config import DEFAULT_CONFIG_DIR
    from openjarvis.server.savings import compute_savings, savings_to_dict
    from openjarvis.telemetry.aggregator import TelemetryAggregator

    db_path = DEFAULT_CONFIG_DIR / "telemetry.db"
    if not db_path.exists():
        empty = compute_savings(0, 0, 0)
        return savings_to_dict(empty)

    session_start = getattr(request.app.state, "session_start", None)

    agg = TelemetryAggregator(db_path)
    try:
        # current_methodology_only excludes pre-fix legacy rows from
        # the leaderboard's per-token efficiency numerator/denominator
        # — see the comment on _time_filter for the bimodal-Wh/token
        # background.
        summary = agg.summary(since=session_start, current_methodology_only=True)
        # Exclude cloud model tokens from savings — only local
        # inference counts toward cost savings.
        _cloud_prefixes = (
            "gpt-",
            "o1-",
            "o3-",
            "o4-",
            "claude-",
            "gemini-",
            "openrouter/",
        )
        local_models = [
            m
            for m in summary.per_model
            if not any(m.model_id.startswith(p) for p in _cloud_prefixes)
        ]
        result = compute_savings(
            prompt_tokens=sum(m.prompt_tokens for m in local_models),
            completion_tokens=sum(m.completion_tokens for m in local_models),
            total_calls=sum(m.call_count for m in local_models),
            session_start=session_start if session_start else 0.0,
            prompt_tokens_evaluated=sum(
                m.prompt_tokens_evaluated for m in local_models
            ),
        )
        return savings_to_dict(result)
    finally:
        agg.close()


@router.post("/v1/telemetry/reset")
async def reset_telemetry():
    """Clear all stored telemetry records.

    Useful after updating token-counting methodology — clears
    historical records that were computed under the old rules so
    that the savings dashboard and leaderboard submissions start
    fresh with corrected values.
    """
    from openjarvis.core.config import DEFAULT_CONFIG_DIR
    from openjarvis.telemetry.aggregator import TelemetryAggregator

    db_path = DEFAULT_CONFIG_DIR / "telemetry.db"
    if not db_path.exists():
        return {"status": "ok", "records_cleared": 0}

    agg = TelemetryAggregator(db_path)
    try:
        count = agg.clear()
    finally:
        agg.close()
    return {"status": "ok", "records_cleared": count}


@router.get("/v1/info")
async def server_info(request: Request):
    """Return server configuration: model, agent, engine."""
    agent = getattr(request.app.state, "agent", None)
    agent_id = getattr(agent, "agent_id", None) if agent else None
    # Fall back to configured agent name if agent didn't instantiate
    if agent_id is None:
        agent_id = getattr(request.app.state, "agent_name", None)
    return {
        "model": getattr(request.app.state, "model", ""),
        "agent": agent_id,
        "engine": getattr(request.app.state, "engine_name", ""),
    }


@router.get("/health")
async def health(request: Request):
    """Health check endpoint."""
    engine = request.app.state.engine
    healthy = engine.health()
    if not healthy:
        raise HTTPException(status_code=503, detail="Engine unhealthy")
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Channel endpoints
# ---------------------------------------------------------------------------


@router.get("/v1/channels")
async def list_channels(request: Request):
    """List available messaging channels."""
    bridge = getattr(request.app.state, "channel_bridge", None)
    if bridge is None:
        return {"channels": [], "message": "Channel bridge not configured"}
    channels = bridge.list_channels()
    return {"channels": channels, "status": bridge.status().value}


@router.post("/v1/channels/send")
async def channel_send(request: Request):
    """Send a message to a channel."""
    bridge = getattr(request.app.state, "channel_bridge", None)
    if bridge is None:
        raise HTTPException(status_code=503, detail="Channel bridge not configured")

    body = await request.json()
    channel_name = body.get("channel", "")
    content = body.get("content", "")
    conversation_id = body.get("conversation_id", "")

    if not channel_name or not content:
        raise HTTPException(
            status_code=400,
            detail="'channel' and 'content' are required",
        )

    ok = bridge.send(channel_name, content, conversation_id=conversation_id)
    if not ok:
        raise HTTPException(status_code=502, detail="Failed to send message")
    return {"status": "sent", "channel": channel_name}


@router.get("/v1/channels/status")
async def channel_status(request: Request):
    """Return channel bridge connection status."""
    bridge = getattr(request.app.state, "channel_bridge", None)
    if bridge is None:
        return {"status": "not_configured"}
    return {"status": bridge.status().value}


# ---------------------------------------------------------------------------
# Security scan endpoint
# ---------------------------------------------------------------------------


@router.get("/v1/security/scan")
async def security_scan():
    """Run a read-only security environment audit and return findings."""
    from openjarvis.cli.scan_cmd import PrivacyScanner

    scanner = PrivacyScanner()
    results = await asyncio.to_thread(scanner.run_all)
    return {
        "has_warnings": any(r.status == "warn" for r in results),
        "has_failures": any(r.status == "fail" for r in results),
        "findings": [
            {
                "name": r.name,
                "status": r.status,
                "message": r.message,
                "platform": r.platform,
            }
            for r in results
        ],
    }


__all__ = ["router"]
