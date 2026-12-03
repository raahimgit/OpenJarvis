"""Platform adapter implementations (fake adapter for milestone 1)."""

from jarvis_core.adapters.fake import (
    FakeDesktopAdapter,
    FakeIndependentObserver,
    FakeWorldState,
    InMemoryApprovalProvider,
    InMemoryEvidenceStore,
    InMemoryTaskStateStore,
)

__all__ = [
    "FakeDesktopAdapter",
    "FakeIndependentObserver",
    "FakeWorldState",
    "InMemoryApprovalProvider",
    "InMemoryEvidenceStore",
    "InMemoryTaskStateStore",
]
