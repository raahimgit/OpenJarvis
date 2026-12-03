"""Port interfaces for Jarvis Core."""

from jarvis_core.ports.executor import (
    ApprovalProviderPort,
    DesktopExecutorPort,
    DesktopObserverPort,
    EvidenceStorePort,
    TaskStateStorePort,
)

__all__ = [
    "ApprovalProviderPort",
    "DesktopExecutorPort",
    "DesktopObserverPort",
    "EvidenceStorePort",
    "TaskStateStorePort",
]
