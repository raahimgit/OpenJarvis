"""Platform adapter implementations (fake adapter for milestone 1)."""

from jarvis_core.adapters.fake import (
    FakeDesktopAdapter,
    FakeIndependentObserver,
    FakeWorldState,
    InMemoryApprovalProvider,
    InMemoryEvidenceStore,
    InMemoryTaskStateStore,
)

from jarvis_core.adapters.windows_observer import WindowsObserverAdapter

__all__ = [
    "FakeDesktopAdapter",
    "FakeIndependentObserver",
    "FakeWorldState",
    "InMemoryApprovalProvider",
    "InMemoryEvidenceStore",
    "InMemoryTaskStateStore",
    "WindowsObserverAdapter",
]
