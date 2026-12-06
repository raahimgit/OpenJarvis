"""Port interface for bounded, policy-gated Windows UI interaction."""

from __future__ import annotations

from typing import Protocol

from jarvis_core.contracts.ui_interaction import (
    ControlSelector,
    ResolvedControlIdentity,
    ResolvedWindowIdentity,
    UIInteractionRequest,
    UIInteractionResult,
    WindowSelector,
)


class WindowsInteractionPort(Protocol):
    """Platform-isolated port for window/control resolution and UI interaction.

    Discovery (resolve_window / resolve_control) is strictly separated from
    interaction execution (execute_interaction). Read-only DesktopObserverPort
    implementations must not implement this port.
    """

    def resolve_window(
        self, selector: WindowSelector, *, timeout_ms: int = 4000
    ) -> ResolvedWindowIdentity:
        """Uniquely resolve a top-level window or fail closed on missing/ambiguous targets."""
        ...

    def resolve_control(
        self,
        window: ResolvedWindowIdentity,
        selector: ControlSelector,
        *,
        timeout_ms: int = 4000,
    ) -> ResolvedControlIdentity:
        """Uniquely resolve a UIA control within *window* or fail closed."""
        ...

    def execute_interaction(
        self, request: UIInteractionRequest
    ) -> UIInteractionResult:
        """Execute one authorized UI interaction and return worker-reported telemetry."""
        ...
