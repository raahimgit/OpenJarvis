"""Contract validation and mocked port tests for P4 Step 1 UI interaction contracts."""

from __future__ import annotations

import dataclasses
import sys
import unittest
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.adapters.windows_uia_native import NativeWindowsUiaBackend
from jarvis_core.contracts.common import RiskClass
from jarvis_core.contracts.ui_interaction import (
    OP_PAYLOAD_TYPES,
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
    UIInteractionOp,
    UIInteractionRequest,
    UIInteractionResult,
    ValueSetPayload,
    WindowActivatePayload,
    WindowSelector,
    minimum_risk_for_interaction,
)
from jarvis_core.ports.ui_interaction import WindowsInteractionPort


class TestUIInteractionContracts(unittest.TestCase):
    def test_complete_inventory_and_payload_type_enforcement(self) -> None:
        self.assertEqual(set(OP_PAYLOAD_TYPES.keys()), set(UIInteractionOp))
        self.assertEqual(len(UIInteractionOp), 10)
        # WINDOW_BIND must not be a mutation op
        self.assertNotIn("window_bind", [op.value for op in UIInteractionOp])

        ws = WindowSelector(title_exact="Untitled - Notepad")
        cs = ControlSelector(automation_id="15", control_type="Document")

        # Valid requests for every operation
        valid_cases = [
            (UIInteractionOp.WINDOW_ACTIVATE, None, WindowActivatePayload(), FallbackPolicy(), RiskClass.MEDIUM),
            (UIInteractionOp.CONTROL_FOCUS, cs, ControlFocusPayload(), FallbackPolicy(), RiskClass.MEDIUM),
            (UIInteractionOp.SCROLL, cs, ScrollPayload(vertical=ScrollAmount.SMALL_INCREMENT), FallbackPolicy(), RiskClass.MEDIUM),
            (UIInteractionOp.VALUE_SET, cs, ValueSetPayload(value="hello"), FallbackPolicy(), RiskClass.HIGH),
            (UIInteractionOp.BUTTON_INVOKE, cs, ButtonInvokePayload(), FallbackPolicy(), RiskClass.HIGH),
            (UIInteractionOp.SELECTION_SELECT, cs, SelectionSelectPayload(mode=SelectionMode.SELECT), FallbackPolicy(), RiskClass.HIGH),
            (UIInteractionOp.TOGGLE_SET, cs, ToggleSetPayload(target_state=ToggleState.ON), FallbackPolicy(), RiskClass.HIGH),
            (UIInteractionOp.EXPAND_COLLAPSE, cs, ExpandCollapsePayload(target_state=ExpandCollapseState.EXPANDED), FallbackPolicy(), RiskClass.HIGH),
            (UIInteractionOp.KEYBOARD_FALLBACK, cs, KeyboardFallbackPayload(text="abc"), FallbackPolicy(allow_keyboard_fallback=True), RiskClass.CRITICAL),
            (UIInteractionOp.MOUSE_FALLBACK, cs, MouseFallbackPayload(button=MouseButton.LEFT, click_count=1), FallbackPolicy(allow_mouse_fallback=True), RiskClass.CRITICAL),
        ]
        for op, ctrl, payload, fb, risk in valid_cases:
            req = UIInteractionRequest(
                op=op,
                window_selector=ws,
                control_selector=ctrl,
                payload=payload,
                fallback_policy=fb,
                risk_class=risk,
            )
            self.assertEqual(req.op, op)

        # Mismatched payload rejected
        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.BUTTON_INVOKE,
                window_selector=ws,
                control_selector=cs,
                payload=ValueSetPayload(value="wrong"),
                risk_class=RiskClass.HIGH,
            )

        # Missing control_selector rejected for non-WINDOW_ACTIVATE ops
        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.CONTROL_FOCUS,
                window_selector=ws,
                control_selector=None,
                payload=ControlFocusPayload(),
                risk_class=RiskClass.MEDIUM,
            )

    def test_minimum_risk_cannot_be_downgraded(self) -> None:
        ws = WindowSelector(title_contains="Notepad")
        cs = ControlSelector(name="Save")

        # MEDIUM ops reject LOW / UNKNOWN
        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.WINDOW_ACTIVATE,
                window_selector=ws,
                payload=WindowActivatePayload(),
                risk_class=RiskClass.LOW,
            )
        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.CONTROL_FOCUS,
                window_selector=ws,
                control_selector=cs,
                payload=ControlFocusPayload(),
                risk_class=RiskClass.UNKNOWN,
            )

        # HIGH ops reject MEDIUM
        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.BUTTON_INVOKE,
                window_selector=ws,
                control_selector=cs,
                payload=ButtonInvokePayload(),
                risk_class=RiskClass.MEDIUM,
            )

        # CRITICAL fallback ops reject HIGH
        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.KEYBOARD_FALLBACK,
                window_selector=ws,
                control_selector=cs,
                payload=KeyboardFallbackPayload(text="x"),
                fallback_policy=FallbackPolicy(allow_keyboard_fallback=True),
                risk_class=RiskClass.HIGH,
            )

        # Enabling fallback on a MEDIUM op raises minimum risk to HIGH
        self.assertEqual(
            minimum_risk_for_interaction(
                UIInteractionOp.CONTROL_FOCUS,
                FallbackPolicy(allow_keyboard_fallback=True),
            ),
            RiskClass.HIGH,
        )

    def test_explicit_fallback_authorization_required(self) -> None:
        ws = WindowSelector(title_contains="Notepad")
        cs = ControlSelector(name="Editor")
        default_fb = FallbackPolicy()
        self.assertFalse(default_fb.allow_keyboard_fallback)
        self.assertFalse(default_fb.allow_mouse_fallback)

        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.KEYBOARD_FALLBACK,
                window_selector=ws,
                control_selector=cs,
                payload=KeyboardFallbackPayload(text="hi"),
                risk_class=RiskClass.CRITICAL,
            )
        with self.assertRaises(ValueError):
            UIInteractionRequest(
                op=UIInteractionOp.MOUSE_FALLBACK,
                window_selector=ws,
                control_selector=cs,
                payload=MouseFallbackPayload(),
                risk_class=RiskClass.CRITICAL,
            )

    def test_selector_and_payload_validation_bounds(self) -> None:
        with self.assertRaises(ValueError):
            WindowSelector()
        with self.assertRaises(ValueError):
            WindowSelector(process_id=0)
        with self.assertRaises(ValueError):
            ControlSelector()
        with self.assertRaises(ValueError):
            ControlSelector(name="Save", max_depth=99)
        with self.assertRaises(ValueError):
            ControlSelector(name="Save", max_nodes=0)
        with self.assertRaises(ValueError):
            ControlSelector(tree_path=(-1,))
        with self.assertRaises(ValueError):
            ScrollPayload()
        with self.assertRaises(ValueError):
            KeyboardFallbackPayload()
        with self.assertRaises(ValueError):
            KeyboardFallbackPayload(text="abc", keys=("Ctrl+S",))
        with self.assertRaises(ValueError):
            MouseFallbackPayload(click_count=3)

    def test_strengthened_identity_immutability_and_observer_separation(self) -> None:
        win = ResolvedWindowIdentity(
            hwnd="0x1234",
            process_id=4242,
            process_created_at_utc="2026-12-06T00:00:00+00:00",
            executable_name="notepad.exe",
            executable_path="C:\\Windows\\System32\\notepad.exe",
            title="Untitled - Notepad",
            class_name="Notepad",
            is_visible=True,
            is_enabled=True,
            resolved_at_utc="2026-12-06T00:00:01+00:00",
        )
        ctrl = ResolvedControlIdentity(
            window=win,
            control_type="Button",
            automation_id="1",
            name="Save",
            class_name="Button",
            tree_path=(0, 2, 1),
            ancestors=(ControlAncestor(control_type="Window", name="Save as"),),
            supported_patterns=("InvokePattern",),
            bounding_rect=(10, 20, 90, 50),
            resolved_at_utc="2026-12-06T00:00:01+00:00",
        )
        res = UIInteractionResult(
            op=UIInteractionOp.BUTTON_INVOKE,
            worker_reported_success=True,
            stage="complete",
            method_used="uia_invoke_pattern",
            bound_window=win,
            bound_control=ctrl,
            pre_state={"enabled": True},
            post_state={"dialog_closed": True},
            elapsed_ms=12,
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            res.worker_reported_success = False  # type: ignore[misc]
        with self.assertRaises(TypeError):
            res.post_state["dialog_closed"] = False  # type: ignore[index]

        # Read-only observers must not expose interaction/mutation methods
        obs = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
        for cls_or_inst in (obs, NativeWindowsUiaBackend):
            self.assertFalse(hasattr(cls_or_inst, "execute_interaction"))
            self.assertFalse(hasattr(cls_or_inst, "resolve_control"))

    def test_mocked_windows_interaction_port_separation(self) -> None:
        class _MockInteractor:
            def resolve_window(self, selector: WindowSelector, *, timeout_ms: int = 4000):
                return ResolvedWindowIdentity(
                    hwnd="0xabc",
                    process_id=900,
                    process_created_at_utc="2026-12-06T00:00:00+00:00",
                    executable_name="app.exe",
                    executable_path=None,
                    title=selector.title_exact or "App",
                    class_name="AppClass",
                    is_visible=True,
                    is_enabled=True,
                    resolved_at_utc="2026-12-06T00:00:01+00:00",
                )

            def resolve_control(
                self, window: ResolvedWindowIdentity, selector: ControlSelector, *, timeout_ms: int = 4000
            ):
                return ResolvedControlIdentity(
                    window=window,
                    control_type=selector.control_type or "Button",
                    automation_id=selector.automation_id or "",
                    name=selector.name or "",
                    class_name="Button",
                    tree_path=(0, 1),
                    ancestors=(ControlAncestor(control_type="Window", name=window.title),),
                    supported_patterns=("InvokePattern",),
                    bounding_rect=(0, 0, 100, 30),
                    resolved_at_utc="2026-12-06T00:00:01+00:00",
                )

            def execute_interaction(self, request: UIInteractionRequest):
                win = self.resolve_window(request.window_selector, timeout_ms=request.timeout_ms)
                assert request.control_selector is not None
                ctrl = self.resolve_control(win, request.control_selector, timeout_ms=request.timeout_ms)
                return UIInteractionResult(
                    op=request.op,
                    worker_reported_success=True,
                    stage="complete",
                    method_used="uia_invoke_pattern",
                    bound_window=win,
                    bound_control=ctrl,
                    elapsed_ms=5,
                )

        port: WindowsInteractionPort = _MockInteractor()
        win = port.resolve_window(WindowSelector(title_exact="App"))
        ctrl = port.resolve_control(win, ControlSelector(name="OK", control_type="Button"))
        self.assertEqual(ctrl.window.hwnd, "0xabc")
        out = port.execute_interaction(
            UIInteractionRequest(
                op=UIInteractionOp.BUTTON_INVOKE,
                window_selector=WindowSelector(title_exact="App"),
                control_selector=ControlSelector(name="OK", control_type="Button"),
                payload=ButtonInvokePayload(),
                risk_class=RiskClass.HIGH,
            )
        )
        self.assertTrue(out.worker_reported_success)
        self.assertEqual(out.method_used, "uia_invoke_pattern")


if __name__ == "__main__":
    unittest.main()
