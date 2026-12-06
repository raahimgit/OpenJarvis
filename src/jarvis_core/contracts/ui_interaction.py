"""Platform-independent immutable contracts for bounded Windows UI interaction.

Capability inventory:
- Discovery & verification (non-mutating, via WindowsInteractionPort / DesktopObserverPort):
  1. Window targeting and identity validation -> ResolvedWindowIdentity
  2. Control discovery and selector resolution -> ResolvedControlIdentity
  3. Pre-action and post-action observation -> UIControlStateSnapshot + DesktopObserverPort
  4. Bounded waits and timeout handling -> positive timeout_ms bounds
- Interaction operations (UIInteractionOp, 10 operations):
  5. WINDOW_ACTIVATE (WindowActivatePayload)
  6. CONTROL_FOCUS (ControlFocusPayload)
  7. VALUE_SET (ValueSetPayload)
  8. BUTTON_INVOKE (ButtonInvokePayload)
  9. SELECTION_SELECT (SelectionSelectPayload)
  10. TOGGLE_SET (ToggleSetPayload)
  11. EXPAND_COLLAPSE (ExpandCollapsePayload)
  12. SCROLL (ScrollPayload)
  13. KEYBOARD_FALLBACK (KeyboardFallbackPayload, explicit FallbackPolicy required)
  14. MOUSE_FALLBACK (MouseFallbackPayload, explicit FallbackPolicy required)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Dict, Mapping, Optional, Tuple, Type, Union

from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    FailureRecord,
    JsonValue,
    RiskClass,
    freeze_json_mapping,
)


class UIInteractionOp(str, Enum):
    """Explicit interaction primitives (excludes read-only window/control discovery)."""

    WINDOW_ACTIVATE = "window_activate"
    CONTROL_FOCUS = "control_focus"
    VALUE_SET = "value_set"
    BUTTON_INVOKE = "button_invoke"
    SELECTION_SELECT = "selection_select"
    TOGGLE_SET = "toggle_set"
    EXPAND_COLLAPSE = "expand_collapse"
    SCROLL = "scroll"
    KEYBOARD_FALLBACK = "keyboard_fallback"
    MOUSE_FALLBACK = "mouse_fallback"


class UIAView(str, Enum):
    CONTROL = "control"
    CONTENT = "content"


class SelectionMode(str, Enum):
    SELECT = "select"
    ADD = "add"
    REMOVE = "remove"


class ToggleState(str, Enum):
    OFF = "off"
    ON = "on"
    INDETERMINATE = "indeterminate"


class ExpandCollapseState(str, Enum):
    COLLAPSED = "collapsed"
    EXPANDED = "expanded"


class ScrollAmount(str, Enum):
    LARGE_DECREMENT = "large_decrement"
    SMALL_DECREMENT = "small_decrement"
    NO_AMOUNT = "no_amount"
    LARGE_INCREMENT = "large_increment"
    SMALL_INCREMENT = "small_increment"


class MouseButton(str, Enum):
    LEFT = "left"
    RIGHT = "right"


_RISK_ORDER: Dict[RiskClass, int] = {
    RiskClass.LOW: 1,
    RiskClass.MEDIUM: 2,
    RiskClass.HIGH: 3,
    RiskClass.CRITICAL: 4,
    RiskClass.UNKNOWN: 5,
}

MIN_RISK_FOR_OP: Dict[UIInteractionOp, RiskClass] = {
    UIInteractionOp.WINDOW_ACTIVATE: RiskClass.MEDIUM,
    UIInteractionOp.CONTROL_FOCUS: RiskClass.MEDIUM,
    UIInteractionOp.SCROLL: RiskClass.MEDIUM,
    UIInteractionOp.VALUE_SET: RiskClass.HIGH,
    UIInteractionOp.BUTTON_INVOKE: RiskClass.HIGH,
    UIInteractionOp.SELECTION_SELECT: RiskClass.HIGH,
    UIInteractionOp.TOGGLE_SET: RiskClass.HIGH,
    UIInteractionOp.EXPAND_COLLAPSE: RiskClass.HIGH,
    UIInteractionOp.KEYBOARD_FALLBACK: RiskClass.CRITICAL,
    UIInteractionOp.MOUSE_FALLBACK: RiskClass.CRITICAL,
}


@dataclass(frozen=True, slots=True)
class FallbackPolicy:
    """Explicit opt-in authorization for non-UIA input fallbacks (disabled by default)."""

    allow_keyboard_fallback: bool = False
    allow_mouse_fallback: bool = False


def minimum_risk_for_interaction(
    op: UIInteractionOp, fallback_policy: FallbackPolicy
) -> RiskClass:
    """Return the policy-enforced minimum RiskClass for *op* and *fallback_policy*."""
    base = MIN_RISK_FOR_OP[op]
    if fallback_policy.allow_keyboard_fallback or fallback_policy.allow_mouse_fallback:
        if _RISK_ORDER[base] < _RISK_ORDER[RiskClass.HIGH]:
            return RiskClass.HIGH
    return base


def validate_minimum_risk(
    op: UIInteractionOp,
    requested_risk: RiskClass,
    fallback_policy: FallbackPolicy,
) -> RiskClass:
    """Reject risk downgrades below the policy-enforced minimum for *op*."""
    if requested_risk == RiskClass.UNKNOWN:
        raise ValueError("RiskClass.UNKNOWN is not permitted for UI interaction requests")
    min_risk = minimum_risk_for_interaction(op, fallback_policy)
    if _RISK_ORDER[requested_risk] < _RISK_ORDER[min_risk]:
        raise ValueError(
            f"Requested risk '{requested_risk.value}' is below minimum required "
            f"'{min_risk.value}' for operation '{op.value}'"
        )
    return requested_risk


# ---------------------------------------------------------------------------
# Selectors & strengthened target identities
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WindowSelector:
    """Selector for uniquely identifying a top-level desktop window."""

    hwnd: Optional[str] = None
    process_id: Optional[int] = None
    process_name: Optional[str] = None
    executable_name: Optional[str] = None
    title_exact: Optional[str] = None
    title_contains: Optional[str] = None
    class_name: Optional[str] = None
    require_visible: bool = True
    require_enabled: bool = True

    def __post_init__(self) -> None:
        if self.process_id is not None and self.process_id <= 0:
            raise ValueError("process_id must be positive when specified")
        if not any(
            [
                self.hwnd,
                self.process_id is not None,
                self.process_name,
                self.executable_name,
                self.title_exact,
                self.title_contains,
                self.class_name,
            ]
        ):
            raise ValueError("WindowSelector must specify at least one identifying criterion")


@dataclass(frozen=True, slots=True)
class ControlAncestor:
    """Immutable identity of an ancestor element along a control's UIA path."""

    control_type: str
    automation_id: str = ""
    name: str = ""
    class_name: str = ""

    def __post_init__(self) -> None:
        if not self.control_type:
            raise ValueError("ControlAncestor.control_type must be non-empty")


@dataclass(frozen=True, slots=True)
class ControlSelector:
    """Selector for uniquely identifying a UIA control inside a bound window."""

    automation_id: Optional[str] = None
    name: Optional[str] = None
    name_contains: Optional[str] = None
    control_type: Optional[str] = None
    class_name: Optional[str] = None
    tree_path: Tuple[int, ...] = ()
    ancestors: Tuple[ControlAncestor, ...] = ()
    view: UIAView = UIAView.CONTROL
    max_depth: int = 8
    max_nodes: int = 500

    def __post_init__(self) -> None:
        if self.max_depth < 0 or self.max_depth > 32:
            raise ValueError("max_depth must be between 0 and 32")
        if self.max_nodes <= 0 or self.max_nodes > 5000:
            raise ValueError("max_nodes must be between 1 and 5000")
        if any(idx < 0 for idx in self.tree_path):
            raise ValueError("tree_path indices must be non-negative")
        if not any(
            [
                self.automation_id,
                self.name,
                self.name_contains,
                self.control_type,
                self.class_name,
                self.tree_path,
            ]
        ):
            raise ValueError("ControlSelector must specify at least one identifying criterion")


@dataclass(frozen=True, slots=True)
class ResolvedWindowIdentity:
    """Strengthened identity of a uniquely resolved desktop window."""

    hwnd: str
    process_id: int
    process_created_at_utc: Optional[str]
    executable_name: str
    executable_path: Optional[str]
    title: str
    class_name: str
    is_visible: bool
    is_enabled: bool
    resolved_at_utc: str
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.hwnd:
            raise ValueError("hwnd must be non-empty")
        if self.process_id <= 0:
            raise ValueError("process_id must be positive")
        if not self.resolved_at_utc:
            raise ValueError("resolved_at_utc must be non-empty")


@dataclass(frozen=True, slots=True)
class ResolvedControlIdentity:
    """Strengthened identity of a uniquely resolved UIA control."""

    window: ResolvedWindowIdentity
    control_type: str
    automation_id: str
    name: str
    class_name: str
    tree_path: Tuple[int, ...]
    ancestors: Tuple[ControlAncestor, ...]
    supported_patterns: Tuple[str, ...]
    bounding_rect: Optional[Tuple[int, int, int, int]]
    resolved_at_utc: str
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.control_type:
            raise ValueError("control_type must be non-empty")
        if not self.resolved_at_utc:
            raise ValueError("resolved_at_utc must be non-empty")
        if self.bounding_rect is not None and len(self.bounding_rect) != 4:
            raise ValueError("bounding_rect must be a 4-tuple (left, top, right, bottom)")


# ---------------------------------------------------------------------------
# Strongly typed, operation-specific interaction payloads
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WindowActivatePayload:
    require_visible: bool = True


@dataclass(frozen=True, slots=True)
class ControlFocusPayload:
    require_enabled: bool = True


@dataclass(frozen=True, slots=True)
class ValueSetPayload:
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise ValueError("ValueSetPayload.value must be a string")
        if len(self.value) > 65_536:
            raise ValueError("ValueSetPayload.value exceeds maximum length (65536)")


@dataclass(frozen=True, slots=True)
class ButtonInvokePayload:
    require_enabled: bool = True


@dataclass(frozen=True, slots=True)
class SelectionSelectPayload:
    mode: SelectionMode = SelectionMode.SELECT


@dataclass(frozen=True, slots=True)
class ToggleSetPayload:
    target_state: ToggleState


@dataclass(frozen=True, slots=True)
class ExpandCollapsePayload:
    target_state: ExpandCollapseState


@dataclass(frozen=True, slots=True)
class ScrollPayload:
    horizontal: ScrollAmount = ScrollAmount.NO_AMOUNT
    vertical: ScrollAmount = ScrollAmount.NO_AMOUNT

    def __post_init__(self) -> None:
        if (
            self.horizontal == ScrollAmount.NO_AMOUNT
            and self.vertical == ScrollAmount.NO_AMOUNT
        ):
            raise ValueError("ScrollPayload must specify non-zero horizontal or vertical scroll")


@dataclass(frozen=True, slots=True)
class KeyboardFallbackPayload:
    text: Optional[str] = None
    keys: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        has_text = isinstance(self.text, str) and len(self.text) > 0
        has_keys = len(self.keys) > 0
        if has_text == has_keys:
            raise ValueError(
                "KeyboardFallbackPayload must specify either non-empty text or non-empty keys (not both)"
            )
        if has_text and len(self.text or "") > 4096:
            raise ValueError("KeyboardFallbackPayload.text exceeds 4096 characters")
        if any(not isinstance(k, str) or not k.strip() for k in self.keys):
            raise ValueError("KeyboardFallbackPayload.keys must be non-empty strings")


@dataclass(frozen=True, slots=True)
class MouseFallbackPayload:
    button: MouseButton = MouseButton.LEFT
    click_count: int = 1
    offset_x: int = 0
    offset_y: int = 0

    def __post_init__(self) -> None:
        if self.click_count not in (1, 2):
            raise ValueError("MouseFallbackPayload.click_count must be 1 or 2")


InteractionPayload = Union[
    WindowActivatePayload,
    ControlFocusPayload,
    ValueSetPayload,
    ButtonInvokePayload,
    SelectionSelectPayload,
    ToggleSetPayload,
    ExpandCollapsePayload,
    ScrollPayload,
    KeyboardFallbackPayload,
    MouseFallbackPayload,
]

OP_PAYLOAD_TYPES: Dict[UIInteractionOp, Type[Any]] = {
    UIInteractionOp.WINDOW_ACTIVATE: WindowActivatePayload,
    UIInteractionOp.CONTROL_FOCUS: ControlFocusPayload,
    UIInteractionOp.VALUE_SET: ValueSetPayload,
    UIInteractionOp.BUTTON_INVOKE: ButtonInvokePayload,
    UIInteractionOp.SELECTION_SELECT: SelectionSelectPayload,
    UIInteractionOp.TOGGLE_SET: ToggleSetPayload,
    UIInteractionOp.EXPAND_COLLAPSE: ExpandCollapsePayload,
    UIInteractionOp.SCROLL: ScrollPayload,
    UIInteractionOp.KEYBOARD_FALLBACK: KeyboardFallbackPayload,
    UIInteractionOp.MOUSE_FALLBACK: MouseFallbackPayload,
}


# ---------------------------------------------------------------------------
# Interaction request & result contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UIInteractionRequest:
    """Authorized, bounded, strongly typed UI interaction request."""

    op: UIInteractionOp
    window_selector: WindowSelector
    payload: InteractionPayload
    risk_class: RiskClass
    control_selector: Optional[ControlSelector] = None
    fallback_policy: FallbackPolicy = field(default_factory=FallbackPolicy)
    timeout_ms: int = 4000
    expected_window: Optional[ResolvedWindowIdentity] = None
    expected_control: Optional[ResolvedControlIdentity] = None
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        expected_type = OP_PAYLOAD_TYPES[self.op]
        if type(self.payload) is not expected_type:
            raise ValueError(
                f"Operation '{self.op.value}' requires payload type "
                f"'{expected_type.__name__}', got '{type(self.payload).__name__}'"
            )
        if self.op != UIInteractionOp.WINDOW_ACTIVATE and self.control_selector is None:
            raise ValueError(
                f"Operation '{self.op.value}' requires a control_selector"
            )
        if (
            self.op == UIInteractionOp.KEYBOARD_FALLBACK
            and not self.fallback_policy.allow_keyboard_fallback
        ):
            raise ValueError(
                "KEYBOARD_FALLBACK requires fallback_policy.allow_keyboard_fallback=True"
            )
        if (
            self.op == UIInteractionOp.MOUSE_FALLBACK
            and not self.fallback_policy.allow_mouse_fallback
        ):
            raise ValueError(
                "MOUSE_FALLBACK requires fallback_policy.allow_mouse_fallback=True"
            )
        if self.timeout_ms <= 0 or self.timeout_ms > 60_000:
            raise ValueError("timeout_ms must be between 1 and 60000")
        validate_minimum_risk(self.op, self.risk_class, self.fallback_policy)


@dataclass(frozen=True, slots=True)
class UIInteractionResult:
    """Execution telemetry from a UI interaction worker (never independent proof)."""

    op: UIInteractionOp
    worker_reported_success: bool
    stage: str
    method_used: str
    bound_window: Optional[ResolvedWindowIdentity] = None
    bound_control: Optional[ResolvedControlIdentity] = None
    pre_state: Mapping[str, JsonValue] = field(default_factory=lambda: MappingProxyType({}))
    post_state: Mapping[str, JsonValue] = field(default_factory=lambda: MappingProxyType({}))
    elapsed_ms: int = 0
    failure: Optional[FailureRecord] = None
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.stage:
            raise ValueError("stage must be non-empty")
        if self.elapsed_ms < 0:
            raise ValueError("elapsed_ms must be non-negative")
        object.__setattr__(
            self,
            "pre_state",
            freeze_json_mapping(self.pre_state, path="$.pre_state"),
        )
        object.__setattr__(
            self,
            "post_state",
            freeze_json_mapping(self.post_state, path="$.post_state"),
        )
