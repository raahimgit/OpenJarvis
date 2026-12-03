"""Target identity contract — portable semantic locators with freshness tracking."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping, Optional

from jarvis_core.contracts.common import (
    SCHEMA_VERSION,
    JsonValue,
    freeze_json_mapping,
    sha256_canonical,
)


class LocatorStrategy(str, Enum):
    SEMANTIC_PATH = "semantic_path"
    FILESYSTEM_PATH = "filesystem_path"
    WINDOW_IDENTITY = "window_identity"
    PROCESS_IDENTITY = "process_identity"


@dataclass(frozen=True, slots=True)
class TargetIdentity:
    target_id: str
    adapter_namespace: str
    strategy: LocatorStrategy
    semantic_locator: Mapping[str, JsonValue] = field(
        default_factory=lambda: MappingProxyType({})
    )
    native_handle_token: Optional[str] = None
    generation: int = 0
    resolved_at_utc: Optional[str] = None
    freshness_ttl_ms: int = 5000
    untrusted_label_hash: Optional[str] = None
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.target_id:
            raise ValueError("target_id must be non-empty")
        if not self.adapter_namespace:
            raise ValueError("adapter_namespace must be non-empty")
        if self.freshness_ttl_ms <= 0:
            raise ValueError("freshness_ttl_ms must be positive")
        object.__setattr__(
            self,
            "semantic_locator",
            freeze_json_mapping(self.semantic_locator, path="$.semantic_locator"),
        )

    def canonical_digest(self) -> str:
        """Compute portable digest excluding ephemeral native_handle_token."""
        return sha256_canonical(
            {
                "target_id": self.target_id,
                "adapter_namespace": self.adapter_namespace,
                "strategy": self.strategy.value,
                "semantic_locator": self.semantic_locator,
            }
        )
