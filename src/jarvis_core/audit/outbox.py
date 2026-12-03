"""Durable audit outbox — state changes must not report recorded if audit fails."""

from __future__ import annotations

from typing import List, Protocol

from jarvis_core.audit.events import JarvisLifecycleEvent


class AuditPersistenceError(RuntimeError):
    """Raised when durable audit persistence fails (fail-closed)."""


class AuditOutboxPort(Protocol):
    def append(self, event: JarvisLifecycleEvent) -> None:
        """Durably persist an audit event or raise AuditPersistenceError."""
        ...

    def list_events(self, task_id: str) -> List[JarvisLifecycleEvent]:
        """Return all persisted events for *task_id* in append order."""
        ...


class InMemoryAuditOutbox:
    """Append-only in-memory audit outbox with fault-injection hook for tests."""

    def __init__(self, *, fail_on_append: bool = False) -> None:
        self._events: List[JarvisLifecycleEvent] = []
        self.fail_on_append = fail_on_append

    def append(self, event: JarvisLifecycleEvent) -> None:
        if self.fail_on_append:
            raise AuditPersistenceError("Simulated durable audit persistence failure")
        self._events.append(event)

    def list_events(self, task_id: str) -> List[JarvisLifecycleEvent]:
        return [e for e in self._events if e.task_id == task_id]
