"""Isolated worker process for bounded Windows UIA interaction (no DB/key/shell access)."""

from __future__ import annotations

import json
import sys
import time
from typing import Any, Dict, Mapping, Optional, Set, Tuple

from jarvis_core.adapters.windows_uia_interactor import WindowsUIInteractor
from jarvis_core.contracts.common import FailureCategory, RiskClass, utc_now_iso
from jarvis_core.contracts.ui_interaction import (
    ButtonInvokePayload,
    ControlAncestor,
    ControlFocusPayload,
    ControlSelector,
    ExpandCollapsePayload,
    ExpandCollapseState,
    FallbackPolicy,
    KeyboardFallbackPayload,
    MouseButton,
    MouseFallbackPayload,
    ResolvedControlIdentity,
    ResolvedWindowIdentity,
    ScrollAmount,
    ScrollPayload,
    SelectionMode,
    SelectionSelectPayload,
    ToggleSetPayload,
    ToggleState,
    UIAView,
    UIInteractionOp,
    UIInteractionRequest,
    ValueSetPayload,
    WindowActivatePayload,
    WindowSelector,
    minimum_risk_for_interaction,
)
from jarvis_core.workers.protocol import (
    IPC_PROTOCOL_VERSION,
    MAX_IPC_MESSAGE_BYTES,
    WorkerExecuteRequest,
    WorkerProtocolError,
)

WORKER_ADAPTER_ID = "windows.uia.interactor:1.0"

REGISTERED_UI_OPERATIONS: Dict[str, UIInteractionOp] = {
    f"ui.{op.value}": op for op in UIInteractionOp
}

_ALLOWED_ARG_KEYS: Set[str] = {
    "window_selector",
    "control_selector",
    "payload",
    "fallback_policy",
    "risk_class",
}

_WINDOW_SELECTOR_KEYS: Set[str] = {
    "hwnd",
    "process_id",
    "process_name",
    "executable_name",
    "title_exact",
    "title_contains",
    "class_name",
    "require_visible",
    "require_enabled",
}

_CONTROL_SELECTOR_KEYS: Set[str] = {
    "automation_id",
    "name",
    "name_contains",
    "control_type",
    "class_name",
    "tree_path",
    "ancestors",
    "view",
    "max_depth",
    "max_nodes",
}


class UIWorkerValidationError(ValueError):
    """Raised when a worker request fails strict typed contract validation."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        category: FailureCategory = FailureCategory.INVALID_TASK,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.category = category


def _reject_unknown_keys(
    mapping: Mapping[str, Any], allowed: Set[str], *, context: str
) -> None:
    extra = sorted(set(mapping.keys()) - allowed)
    if extra:
        raise UIWorkerValidationError(
            "unexpected_fields",
            f"Unexpected fields in {context}: {', '.join(extra)}",
        )


def _require_bool(val: Any, *, field_name: str) -> bool:
    if not isinstance(val, bool):
        raise UIWorkerValidationError(
            "invalid_field_type", f"'{field_name}' must be a boolean"
        )
    return val


def _require_int(val: Any, *, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise UIWorkerValidationError(
            "invalid_field_type", f"'{field_name}' must be an integer"
        )
    return val


def _parse_window_selector(raw: Any) -> WindowSelector:
    if not isinstance(raw, Mapping):
        raise UIWorkerValidationError(
            "invalid_window_selector", "window_selector must be a JSON object"
        )
    _reject_unknown_keys(raw, _WINDOW_SELECTOR_KEYS, context="window_selector")
    kwargs: Dict[str, Any] = dict(raw)
    if "process_id" in kwargs and kwargs["process_id"] is not None:
        kwargs["process_id"] = _require_int(
            kwargs["process_id"], field_name="window_selector.process_id"
        )
    for bkey in ("require_visible", "require_enabled"):
        if bkey in kwargs:
            kwargs[bkey] = _require_bool(
                kwargs[bkey], field_name=f"window_selector.{bkey}"
            )
    try:
        return WindowSelector(**kwargs)
    except (TypeError, ValueError) as exc:
        raise UIWorkerValidationError("invalid_window_selector", str(exc)) from exc


def _parse_control_selector(raw: Any) -> ControlSelector:
    if not isinstance(raw, Mapping):
        raise UIWorkerValidationError(
            "invalid_control_selector", "control_selector must be a JSON object"
        )
    _reject_unknown_keys(raw, _CONTROL_SELECTOR_KEYS, context="control_selector")
    kwargs: Dict[str, Any] = dict(raw)
    if "tree_path" in kwargs and kwargs["tree_path"] is not None:
        tp = kwargs["tree_path"]
        if not isinstance(tp, (list, tuple)):
            raise UIWorkerValidationError(
                "invalid_control_selector", "tree_path must be a list of integers"
            )
        kwargs["tree_path"] = tuple(
            _require_int(idx, field_name="control_selector.tree_path[]") for idx in tp
        )
    if "ancestors" in kwargs and kwargs["ancestors"] is not None:
        anc_raw = kwargs["ancestors"]
        if not isinstance(anc_raw, (list, tuple)):
            raise UIWorkerValidationError(
                "invalid_control_selector", "ancestors must be a list of objects"
            )
        anc_list = []
        for item in anc_raw:
            if not isinstance(item, Mapping):
                raise UIWorkerValidationError(
                    "invalid_control_selector", "each ancestor must be a JSON object"
                )
            _reject_unknown_keys(
                item,
                {"control_type", "automation_id", "name", "class_name"},
                context="control_selector.ancestors[]",
            )
            anc_list.append(ControlAncestor(**item))
        kwargs["ancestors"] = tuple(anc_list)
    if "view" in kwargs and kwargs["view"] is not None:
        kwargs["view"] = UIAView(str(kwargs["view"]))
    for ikey in ("max_depth", "max_nodes"):
        if ikey in kwargs:
            kwargs[ikey] = _require_int(
                kwargs[ikey], field_name=f"control_selector.{ikey}"
            )
    try:
        return ControlSelector(**kwargs)
    except (TypeError, ValueError) as exc:
        raise UIWorkerValidationError("invalid_control_selector", str(exc)) from exc


def _parse_fallback_policy(raw: Any) -> FallbackPolicy:
    if raw is None:
        return FallbackPolicy()
    if not isinstance(raw, Mapping):
        raise UIWorkerValidationError(
            "invalid_fallback_policy", "fallback_policy must be a JSON object"
        )
    _reject_unknown_keys(
        raw,
        {"allow_keyboard_fallback", "allow_mouse_fallback"},
        context="fallback_policy",
    )
    allow_kb = _require_bool(
        raw.get("allow_keyboard_fallback", False),
        field_name="fallback_policy.allow_keyboard_fallback",
    )
    allow_ms = _require_bool(
        raw.get("allow_mouse_fallback", False),
        field_name="fallback_policy.allow_mouse_fallback",
    )
    return FallbackPolicy(
        allow_keyboard_fallback=allow_kb, allow_mouse_fallback=allow_ms
    )


def _parse_payload(op: UIInteractionOp, raw: Any) -> Any:
    if raw is None:
        raw = {}
    if not isinstance(raw, Mapping):
        raise UIWorkerValidationError(
            "invalid_payload", "payload must be a JSON object"
        )
    try:
        if op == UIInteractionOp.WINDOW_ACTIVATE:
            _reject_unknown_keys(raw, {"require_visible"}, context="payload")
            kw = (
                {
                    "require_visible": _require_bool(
                        raw["require_visible"], field_name="payload.require_visible"
                    )
                }
                if "require_visible" in raw
                else {}
            )
            return WindowActivatePayload(**kw)
        if op == UIInteractionOp.CONTROL_FOCUS:
            _reject_unknown_keys(raw, {"require_enabled"}, context="payload")
            kw = (
                {
                    "require_enabled": _require_bool(
                        raw["require_enabled"], field_name="payload.require_enabled"
                    )
                }
                if "require_enabled" in raw
                else {}
            )
            return ControlFocusPayload(**kw)
        if op == UIInteractionOp.VALUE_SET:
            _reject_unknown_keys(raw, {"value"}, context="payload")
            if "value" not in raw:
                raise UIWorkerValidationError(
                    "invalid_payload", "VALUE_SET payload requires 'value'"
                )
            return ValueSetPayload(value=raw["value"])
        if op == UIInteractionOp.BUTTON_INVOKE:
            _reject_unknown_keys(raw, {"require_enabled"}, context="payload")
            kw = (
                {
                    "require_enabled": _require_bool(
                        raw["require_enabled"], field_name="payload.require_enabled"
                    )
                }
                if "require_enabled" in raw
                else {}
            )
            return ButtonInvokePayload(**kw)
        if op == UIInteractionOp.SELECTION_SELECT:
            _reject_unknown_keys(raw, {"mode"}, context="payload")
            mode = (
                SelectionMode(str(raw["mode"]))
                if "mode" in raw
                else SelectionMode.SELECT
            )
            return SelectionSelectPayload(mode=mode)
        if op == UIInteractionOp.TOGGLE_SET:
            _reject_unknown_keys(raw, {"target_state"}, context="payload")
            if "target_state" not in raw:
                raise UIWorkerValidationError(
                    "invalid_payload", "TOGGLE_SET payload requires 'target_state'"
                )
            return ToggleSetPayload(target_state=ToggleState(str(raw["target_state"])))
        if op == UIInteractionOp.EXPAND_COLLAPSE:
            _reject_unknown_keys(raw, {"target_state"}, context="payload")
            if "target_state" not in raw:
                raise UIWorkerValidationError(
                    "invalid_payload",
                    "EXPAND_COLLAPSE payload requires 'target_state'",
                )
            return ExpandCollapsePayload(
                target_state=ExpandCollapseState(str(raw["target_state"]))
            )
        if op == UIInteractionOp.SCROLL:
            _reject_unknown_keys(raw, {"horizontal", "vertical"}, context="payload")
            h_amt = (
                ScrollAmount(str(raw["horizontal"]))
                if "horizontal" in raw
                else ScrollAmount.NO_AMOUNT
            )
            v_amt = (
                ScrollAmount(str(raw["vertical"]))
                if "vertical" in raw
                else ScrollAmount.NO_AMOUNT
            )
            return ScrollPayload(horizontal=h_amt, vertical=v_amt)
        if op == UIInteractionOp.KEYBOARD_FALLBACK:
            _reject_unknown_keys(raw, {"text", "keys"}, context="payload")
            keys_raw = raw.get("keys", ())
            if not isinstance(keys_raw, (list, tuple)):
                raise UIWorkerValidationError(
                    "invalid_payload", "KeyboardFallbackPayload.keys must be a list"
                )
            return KeyboardFallbackPayload(
                text=raw.get("text"),
                keys=tuple(keys_raw),
            )
        if op == UIInteractionOp.MOUSE_FALLBACK:
            _reject_unknown_keys(
                raw,
                {"button", "click_count", "offset_x", "offset_y"},
                context="payload",
            )
            button = (
                MouseButton(str(raw["button"]))
                if "button" in raw
                else MouseButton.LEFT
            )
            click_count = _require_int(
                raw.get("click_count", 1), field_name="payload.click_count"
            )
            offset_x = _require_int(
                raw.get("offset_x", 0), field_name="payload.offset_x"
            )
            offset_y = _require_int(
                raw.get("offset_y", 0), field_name="payload.offset_y"
            )
            return MouseFallbackPayload(
                button=button,
                click_count=click_count,
                offset_x=offset_x,
                offset_y=offset_y,
            )
    except UIWorkerValidationError:
        raise
    except (TypeError, ValueError) as exc:
        raise UIWorkerValidationError("invalid_payload", str(exc)) from exc
    raise UIWorkerValidationError(
        "unsupported_operation",
        f"Unsupported UI operation: {op.value}",
        category=FailureCategory.POLICY_DENIAL,
    )


def _parse_preflight_token(
    token: Optional[str],
) -> Tuple[Optional[ResolvedWindowIdentity], Optional[ResolvedControlIdentity]]:
    if token is None:
        return None, None
    try:
        data = json.loads(token)
    except Exception as exc:
        raise UIWorkerValidationError(
            "invalid_preflight_token",
            f"Malformed native_handle_token JSON: {exc}",
            category=FailureCategory.TARGET_STALE,
        ) from exc
    if not isinstance(data, Mapping) or "window" not in data or not isinstance(data["window"], Mapping):
        raise UIWorkerValidationError(
            "invalid_preflight_token",
            "native_handle_token must contain a 'window' object",
            category=FailureCategory.TARGET_STALE,
        )
    w = data["window"]
    try:
        expected_win = ResolvedWindowIdentity(
            hwnd=str(w["hwnd"]),
            process_id=int(w["process_id"]),
            process_created_at_utc=w.get("process_created_at_utc"),
            executable_name=str(w.get("executable_name", "")),
            executable_path=w.get("executable_path"),
            title=str(w.get("title", "")),
            class_name=str(w.get("class_name", "")),
            is_visible=bool(w.get("is_visible", True)),
            is_enabled=bool(w.get("is_enabled", True)),
            resolved_at_utc=str(w.get("resolved_at_utc") or utc_now_iso()),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise UIWorkerValidationError(
            "invalid_preflight_token",
            f"Invalid preflight window identity: {exc}",
            category=FailureCategory.TARGET_STALE,
        ) from exc

    expected_ctrl: Optional[ResolvedControlIdentity] = None
    c = data.get("control")
    if c is not None:
        if not isinstance(c, Mapping):
            raise UIWorkerValidationError(
                "invalid_preflight_token",
                "native_handle_token 'control' must be an object or null",
                category=FailureCategory.TARGET_STALE,
            )
        try:
            ancs = tuple(
                ControlAncestor(
                    control_type=str(a["control_type"]),
                    automation_id=str(a.get("automation_id", "")),
                    name=str(a.get("name", "")),
                    class_name=str(a.get("class_name", "")),
                )
                for a in (c.get("ancestors") or ())
            )
            tp = tuple(int(i) for i in (c.get("tree_path") or ()))
            expected_ctrl = ResolvedControlIdentity(
                window=expected_win,
                control_type=str(c["control_type"]),
                automation_id=str(c.get("automation_id", "")),
                name=str(c.get("name", "")),
                class_name=str(c.get("class_name", "")),
                tree_path=tp,
                ancestors=ancs,
                supported_patterns=(),
                bounding_rect=None,
                resolved_at_utc=str(c.get("resolved_at_utc") or expected_win.resolved_at_utc),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise UIWorkerValidationError(
                "invalid_preflight_token",
                f"Invalid preflight control identity: {exc}",
                category=FailureCategory.TARGET_STALE,
            ) from exc

    return expected_win, expected_ctrl


def build_ui_interaction_request(req: WorkerExecuteRequest) -> UIInteractionRequest:
    """Validate *req* strictly and construct an immutable ``UIInteractionRequest``."""
    op = REGISTERED_UI_OPERATIONS.get(req.operation)
    if op is None:
        raise UIWorkerValidationError(
            "unsupported_operation",
            f"Unsupported operation: {req.operation}",
            category=FailureCategory.POLICY_DENIAL,
        )

    args = req.arguments
    if not isinstance(args, Mapping):
        raise UIWorkerValidationError(
            "invalid_arguments", "arguments must be a JSON object"
        )
    _reject_unknown_keys(args, _ALLOWED_ARG_KEYS, context="arguments")

    ws_arg = args.get("window_selector")
    ws_loc = req.semantic_locator.get("window_selector")
    if ws_arg is not None and ws_loc is not None:
        ws_parsed_arg = _parse_window_selector(ws_arg)
        ws_parsed_loc = _parse_window_selector(ws_loc)
        if ws_parsed_arg != ws_parsed_loc:
            raise UIWorkerValidationError(
                "selector_conflict",
                "Conflicting window_selector between arguments and semantic_locator",
                category=FailureCategory.POLICY_DENIAL,
            )
        window_selector = ws_parsed_arg
    else:
        window_selector = _parse_window_selector(ws_arg if ws_arg is not None else ws_loc)

    cs_arg = args.get("control_selector")
    cs_loc = req.semantic_locator.get("control_selector")
    if cs_arg is not None and cs_loc is not None:
        cs_parsed_arg = _parse_control_selector(cs_arg)
        cs_parsed_loc = _parse_control_selector(cs_loc)
        if cs_parsed_arg != cs_parsed_loc:
            raise UIWorkerValidationError(
                "selector_conflict",
                "Conflicting control_selector between arguments and semantic_locator",
                category=FailureCategory.POLICY_DENIAL,
            )
        control_selector = cs_parsed_arg
    else:
        cs_raw = cs_arg if cs_arg is not None else cs_loc
        control_selector = (
            _parse_control_selector(cs_raw) if cs_raw is not None else None
        )

    fallback_policy = _parse_fallback_policy(args.get("fallback_policy"))
    payload = _parse_payload(op, args.get("payload"))

    if "risk_class" in args:
        rc_raw = args["risk_class"]
        if not isinstance(rc_raw, str):
            raise UIWorkerValidationError(
                "invalid_risk_class", "risk_class must be a string"
            )
        try:
            risk_class = RiskClass(rc_raw)
        except ValueError as exc:
            raise UIWorkerValidationError(
                "invalid_risk_class", f"Unknown risk_class: {rc_raw!r}"
            ) from exc
    else:
        risk_class = minimum_risk_for_interaction(op, fallback_policy)

    expected_window, expected_control = _parse_preflight_token(req.native_handle_token)

    try:
        return UIInteractionRequest(
            op=op,
            window_selector=window_selector,
            control_selector=control_selector,
            payload=payload,
            fallback_policy=fallback_policy,
            risk_class=risk_class,
            timeout_ms=req.timeout_ms,
            expected_window=expected_window,
            expected_control=expected_control,
        )
    except ValueError as exc:
        code = "policy_denied" if "fallback" in str(exc).lower() or "risk" in str(exc).lower() else "invalid_request"
        cat = FailureCategory.POLICY_DENIAL if code == "policy_denied" else FailureCategory.INVALID_TASK
        raise UIWorkerValidationError(code, str(exc), category=cat) from exc


def _failure_response(
    req: WorkerExecuteRequest,
    *,
    started_at: str,
    duration_ms: int,
    category: FailureCategory,
    code: str,
    message: str,
    requires_reconciliation: bool = False,
) -> Dict[str, Any]:
    return {
        "protocol_version": IPC_PROTOCOL_VERSION,
        "worker_id": req.worker_id,
        "attempt_id": req.attempt_id,
        "execution_result_id": f"exec-{req.attempt_id}",
        "adapter_id": WORKER_ADAPTER_ID,
        "adapter_reported_success": False,
        "reported_effects": [],
        "started_at_utc": started_at,
        "ended_at_utc": utc_now_iso(),
        "duration_ms": max(0, duration_ms),
        "failure": {
            "category": category.value,
            "code": code,
            "message": message,
            "retryable": False,
            "requires_reconciliation": requires_reconciliation,
        },
    }


def execute_worker_request(
    req: WorkerExecuteRequest,
    *,
    interactor: Optional[Any] = None,
) -> Dict[str, Any]:
    """Validate and execute one V1 ``WorkerExecuteRequest`` via ``WindowsUIInteractor``."""
    started_at = utc_now_iso()
    t0 = time.perf_counter()

    if req.digest_scheme is not None or req.target_freshness_ttl_ms is not None:
        return _failure_response(
            req,
            started_at=started_at,
            duration_ms=int((time.perf_counter() - t0) * 1000),
            category=FailureCategory.POLICY_DENIAL,
            code="v2_downgrade_rejected",
            message="V2 request cannot execute on V1 worker path",
            requires_reconciliation=False,
        )

    try:
        ui_req = build_ui_interaction_request(req)
    except UIWorkerValidationError as exc:
        return _failure_response(
            req,
            started_at=started_at,
            duration_ms=int((time.perf_counter() - t0) * 1000),
            category=exc.category,
            code=exc.code,
            message=exc.message,
            requires_reconciliation=False,
        )

    active_interactor = interactor or WindowsUIInteractor()
    res = active_interactor.execute_interaction(ui_req)
    ended_at = utc_now_iso()

    failure_dict: Optional[Dict[str, Any]] = None
    if res.failure is not None:
        failure_dict = {
            "category": res.failure.category.value,
            "code": res.failure.code,
            "message": res.failure.message,
            "retryable": res.failure.retryable,
            "requires_reconciliation": res.failure.requires_reconciliation,
        }

    return {
        "protocol_version": IPC_PROTOCOL_VERSION,
        "worker_id": req.worker_id,
        "attempt_id": req.attempt_id,
        "execution_result_id": f"exec-{req.attempt_id}",
        "adapter_id": WORKER_ADAPTER_ID,
        "adapter_reported_success": res.worker_reported_success,
        "reported_effects": [
            {
                "description": (
                    f"ui:{res.op.value} stage={res.stage} method={res.method_used}"
                ),
                "claimed_success": res.worker_reported_success,
                "raw_adapter_code": res.method_used,
            }
        ],
        "started_at_utc": started_at,
        "ended_at_utc": ended_at,
        "duration_ms": res.elapsed_ms,
        "failure": failure_dict,
    }


def execute_v2_window_activate(
    req: WorkerExecuteRequest,
    *,
    native_handle_token: str,
    target_freshness_ttl_ms: int,
    interactor: Optional[Any] = None,
    clock: Any = time.monotonic,
) -> Dict[str, Any]:
    """V2 worker execution with fresh native resolution, full identity match, and monotonic TTL."""
    from jarvis_core.adapters.windows_uia_interactor import UIInteractionError
    from jarvis_core.contracts.common import unfreeze_json_value
    from jarvis_core.contracts.jcs_v2 import (
        JcsV2Error,
        MAX_FRESHNESS_TTL_MS,
        MIN_FRESHNESS_TTL_MS,
        validate_v2_arguments_payload,
        validate_v2_locator,
    )

    started_at = utc_now_iso()
    t0 = clock()

    def _fail(cat: FailureCategory, code: str, msg: str, *, recon: bool = False) -> Dict[str, Any]:
        return _failure_response(
            req,
            started_at=started_at,
            duration_ms=max(0, int((clock() - t0) * 1000)),
            category=cat,
            code=code,
            message=msg,
            requires_reconciliation=recon,
        )

    if (
        isinstance(target_freshness_ttl_ms, bool)
        or not isinstance(target_freshness_ttl_ms, int)
        or target_freshness_ttl_ms < MIN_FRESHNESS_TTL_MS
        or target_freshness_ttl_ms > MAX_FRESHNESS_TTL_MS
    ):
        return _fail(
            FailureCategory.TARGET_STALE,
            "invalid_freshness_ttl",
            f"target_freshness_ttl_ms={target_freshness_ttl_ms!r} out of [1, 60000]",
        )

    from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME

    if req.digest_scheme not in (None, JCS_V2_SCHEME):
        return _fail(
            FailureCategory.POLICY_DENIAL,
            "unsupported_digest_scheme",
            f"Unsupported digest_scheme {req.digest_scheme!r} for V2 worker execution",
        )

    if req.operation != "ui.window_activate":
        return _fail(
            FailureCategory.POLICY_DENIAL,
            "unregistered_v2_operation",
            f"Operation {req.operation!r} is not in V2 registry",
        )

    try:
        v2_ws = validate_v2_locator(unfreeze_json_value(req.semantic_locator))
        v2_args = validate_v2_arguments_payload(unfreeze_json_value(req.arguments))
    except JcsV2Error as exc:
        return _fail(FailureCategory.TARGET_NOT_FOUND, "v2_schema_invalid", str(exc))

    try:
        bound_win, bound_ctrl = _parse_preflight_token(native_handle_token)
    except UIWorkerValidationError as exc:
        return _fail(exc.category, exc.code, exc.message)

    if (
        bound_win is None
        or bound_ctrl is not None
        or not bound_win.hwnd
        or not bound_win.process_id
        or not bound_win.process_created_at_utc
        or not bound_win.executable_name
        or not bound_win.class_name
    ):
        return _fail(
            FailureCategory.TARGET_STALE,
            "incomplete_bound_identity",
            "V2 approval-bound identity missing required hwnd/pid/created_at/executable/class",
        )

    ws = WindowSelector(
        title_exact=v2_ws.title_exact,
        require_visible=v2_ws.require_visible and bool(v2_args["payload"]["require_visible"]),
        require_enabled=v2_ws.require_enabled,
    )
    active_interactor = interactor or WindowsUIInteractor()
    try:
        live_win = active_interactor.resolve_window(
            ws, timeout_ms=min(req.timeout_ms, target_freshness_ttl_ms)
        )
    except UIInteractionError as exc:
        return _fail(exc.category, exc.code, exc.message, recon=exc.requires_reconciliation)
    except Exception as exc:
        return _fail(FailureCategory.TARGET_NOT_FOUND, "resolver_failed", str(exc))

    # Start worker-local monotonic freshness clock immediately after final successful resolution
    resolved_mono = clock()

    if (
        not live_win.hwnd
        or not live_win.process_id
        or not live_win.process_created_at_utc
        or not live_win.executable_name
        or not live_win.class_name
    ):
        return _fail(
            FailureCategory.TARGET_STALE,
            "live_identity_incomplete",
            "Live native resolution missing required identity field",
        )

    if (
        int(live_win.hwnd, 0) != int(bound_win.hwnd, 0)
        or live_win.process_id != bound_win.process_id
        or live_win.process_created_at_utc != bound_win.process_created_at_utc
        or live_win.executable_name.lower() != bound_win.executable_name.lower()
        or live_win.class_name != bound_win.class_name
    ):
        return _fail(
            FailureCategory.TARGET_STALE,
            "bound_identity_mismatch",
            "Live window identity does not match approval-bound identity tuple",
        )

    elapsed_since_resolve_ms = (clock() - resolved_mono) * 1000.0
    if elapsed_since_resolve_ms > target_freshness_ttl_ms:
        return _fail(
            FailureCategory.TARGET_STALE,
            "target_freshness_expired",
            f"Worker freshness TTL exceeded ({elapsed_since_resolve_ms:.1f}ms > {target_freshness_ttl_ms}ms)",
        )

    ui_req = UIInteractionRequest(
        op=UIInteractionOp.WINDOW_ACTIVATE,
        window_selector=ws,
        control_selector=None,
        payload=WindowActivatePayload(),
        fallback_policy=FallbackPolicy(),
        risk_class=RiskClass.MEDIUM,
        timeout_ms=req.timeout_ms,
        expected_window=bound_win,
        expected_control=None,
    )
    res = active_interactor.execute_interaction(ui_req)
    ended_at = utc_now_iso()
    failure_dict: Optional[Dict[str, Any]] = None
    if res.failure is not None:
        failure_dict = {
            "category": res.failure.category.value,
            "code": res.failure.code,
            "message": res.failure.message,
            "retryable": res.failure.retryable,
            "requires_reconciliation": res.failure.requires_reconciliation,
        }
    return {
        "protocol_version": IPC_PROTOCOL_VERSION,
        "worker_id": req.worker_id,
        "attempt_id": req.attempt_id,
        "execution_result_id": f"exec-{req.attempt_id}",
        "adapter_id": WORKER_ADAPTER_ID,
        "adapter_reported_success": res.worker_reported_success,
        "reported_effects": [
            {
                "description": f"ui:{res.op.value} stage={res.stage} method={res.method_used}",
                "claimed_success": res.worker_reported_success,
                "raw_adapter_code": res.method_used,
            }
        ],
        "started_at_utc": started_at,
        "ended_at_utc": ended_at,
        "duration_ms": res.elapsed_ms,
        "failure": failure_dict,
    }


def dispatch_worker_request(
    req: WorkerExecuteRequest,
    *,
    interactor: Optional[Any] = None,
    clock: Any = time.monotonic,
) -> Dict[str, Any]:
    """Dispatch V1 or strictly validated JCS V2 requests without downgrade."""
    from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME

    if req.digest_scheme is None:
        if req.target_freshness_ttl_ms is not None:
            return _failure_response(
                req,
                started_at=utc_now_iso(),
                duration_ms=0,
                category=FailureCategory.POLICY_DENIAL,
                code="missing_digest_scheme",
                message="target_freshness_ttl_ms requires JCS_V2_SCHEME",
            )
        return execute_worker_request(req, interactor=interactor)
    if req.digest_scheme == JCS_V2_SCHEME:
        if not req.native_handle_token or req.target_freshness_ttl_ms is None:
            return _failure_response(
                req,
                started_at=utc_now_iso(),
                duration_ms=0,
                category=FailureCategory.TARGET_STALE,
                code="missing_v2_dispatch_fields",
                message="V2 dispatch requires native_handle_token and target_freshness_ttl_ms",
            )
        return execute_v2_window_activate(
            req,
            native_handle_token=req.native_handle_token,
            target_freshness_ttl_ms=req.target_freshness_ttl_ms,
            interactor=interactor,
            clock=clock,
        )
    return _failure_response(
        req,
        started_at=utc_now_iso(),
        duration_ms=0,
        category=FailureCategory.POLICY_DENIAL,
        code="unsupported_digest_scheme",
        message=f"Unsupported digest_scheme: {req.digest_scheme!r}",
    )


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_IPC_MESSAGE_BYTES + 1)
    try:
        req = WorkerExecuteRequest.from_json_bytes(raw)
    except WorkerProtocolError as exc:
        sys.stderr.write(f"Invalid worker IPC request: {exc}\n")
        sys.stderr.flush()
        return 2

    resp = dispatch_worker_request(req)
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
