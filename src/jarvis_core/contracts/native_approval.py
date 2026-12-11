"""Durable one-time challenges for native human approval."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from jarvis_core.contracts.common import SCHEMA_VERSION


class ApprovalChallengeState(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


@dataclass(frozen=True, slots=True)
class NativeApprovalChallenge:
    challenge_id: str
    proposal_id: str
    task_id: str
    plan_digest: str
    principal_id: str
    nonce: str
    created_at_utc: str
    expires_at_utc: str
    state: ApprovalChallengeState = ApprovalChallengeState.PENDING
    decision: str | None = None
    decided_at_utc: str | None = None
    version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not all((self.challenge_id, self.proposal_id, self.task_id, self.plan_digest,
                    self.principal_id, self.nonce, self.created_at_utc, self.expires_at_utc)):
            raise ValueError("Native approval challenge fields must be non-empty")
