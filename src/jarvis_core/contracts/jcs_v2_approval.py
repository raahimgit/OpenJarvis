"""Jarvis JCS V2 approval challenge, decision HMAC, and atomic SQLite store.

Implements JARVIS_JCS_V2.md §8 through dedicated V2 APIs without altering
historical V1 PermissionDecision, digest, or HMAC reconstruction.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, FrozenSet, Optional, Tuple, Union

from jarvis_core.contracts.jcs_v2 import (
    JcsV2SchemaError,
    V2DigestEnvelope,
    jcs_canonicalize,
    validate_v2_digest_envelope,
)
from jarvis_core.contracts.permission import KeyStatus
from jarvis_core.ports.executor import SigningKeyProviderPort

V2_CHALLENGE_VERSION = "jarvis-approval-challenge-v2"
V2_HMAC_DECISION_VERSION = "jarvis-approval-hmac-v2"
_HMAC_SIG_RE = re.compile(r"^hmac-sha256:[0-9a-f]{64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{43,}$")


class V2ApprovalError(ValueError):
    """Raised when a V2 approval challenge, decision, or HMAC fails validation."""


class V2ChallengeState(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    CONSUMED = "consumed"


_TERMINAL_CHALLENGE_STATES: FrozenSet[V2ChallengeState] = frozenset(
    {
        V2ChallengeState.DENIED,
        V2ChallengeState.EXPIRED,
        V2ChallengeState.CANCELLED,
        V2ChallengeState.CONSUMED,
    }
)


@dataclass(frozen=True, slots=True)
class V2ApprovalLifetimePolicy:
    min_ttl_seconds: int = 30
    max_ttl_seconds: int = 300
    default_ttl_seconds: int = 120
    allowed_approval_methods: FrozenSet[str] = frozenset({"native_dialog", "os_reauth"})

    def __post_init__(self) -> None:
        if self.min_ttl_seconds <= 0 or self.max_ttl_seconds < self.min_ttl_seconds:
            raise V2ApprovalError("Invalid challenge TTL policy bounds")
        if not (self.min_ttl_seconds <= self.default_ttl_seconds <= self.max_ttl_seconds):
            raise V2ApprovalError("default_ttl_seconds outside [min_ttl_seconds, max_ttl_seconds]")
        if not self.allowed_approval_methods:
            raise V2ApprovalError("allowed_approval_methods must not be empty")

    def validate_window(self, created_at_utc: str, expires_at_utc: str) -> None:
        c_dt = _parse_utc_rfc3339(created_at_utc, field="created_at_utc")
        e_dt = _parse_utc_rfc3339(expires_at_utc, field="expires_at_utc")
        delta = (e_dt - c_dt).total_seconds()
        if delta <= 0:
            raise V2ApprovalError("expires_at_utc must be after created_at_utc")
        if delta < self.min_ttl_seconds or delta > self.max_ttl_seconds:
            raise V2ApprovalError(
                f"Challenge lifetime {delta}s outside policy [{self.min_ttl_seconds}, {self.max_ttl_seconds}]"
            )


def _parse_utc_rfc3339(ts: str, *, field: str) -> datetime:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise V2ApprovalError(f"{field} must be UTC RFC 3339 ending in 'Z'")
    try:
        return datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError as exc:
        raise V2ApprovalError(f"Invalid {field}: {exc}") from exc


def utc_rfc3339(dt: Optional[datetime] = None) -> str:
    d = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def generate_v2_challenge_nonce() -> str:
    """Return >= 256-bit CSPRNG nonce encoded as unpadded base64url."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, slots=True)
class V2ApprovalChallenge:
    challenge_version: str
    challenge_id: str
    proposal_id: str
    task_id: str
    action_id: str
    task_digest: V2DigestEnvelope
    action_digest: V2DigestEnvelope
    approval_binding_digest: V2DigestEnvelope
    principal_id: str
    nonce: str
    created_at_utc: str
    expires_at_utc: str
    state: V2ChallengeState

    def __post_init__(self) -> None:
        if self.challenge_version != V2_CHALLENGE_VERSION:
            raise V2ApprovalError(f"Unsupported challenge_version: {self.challenge_version!r}")
        for name, val in (
            ("challenge_id", self.challenge_id),
            ("proposal_id", self.proposal_id),
            ("task_id", self.task_id),
            ("action_id", self.action_id),
            ("principal_id", self.principal_id),
        ):
            if not isinstance(val, str) or not val.strip():
                raise V2ApprovalError(f"{name} must be non-empty")
        if not isinstance(self.nonce, str) or not _NONCE_RE.match(self.nonce):
            raise V2ApprovalError("nonce must be >=256-bit unpadded base64url")
        if self.task_digest.digest_domain != "task":
            raise V2ApprovalError("task_digest domain must be 'task'")
        if self.action_digest.digest_domain != "action":
            raise V2ApprovalError("action_digest domain must be 'action'")
        if self.approval_binding_digest.digest_domain != "approval_binding":
            raise V2ApprovalError("approval_binding_digest domain must be 'approval_binding'")
        c_dt = _parse_utc_rfc3339(self.created_at_utc, field="created_at_utc")
        e_dt = _parse_utc_rfc3339(self.expires_at_utc, field="expires_at_utc")
        if e_dt <= c_dt:
            raise V2ApprovalError("Challenge expires_at_utc must be after created_at_utc")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "challenge_version": self.challenge_version,
            "challenge_id": self.challenge_id,
            "proposal_id": self.proposal_id,
            "task_id": self.task_id,
            "action_id": self.action_id,
            "task_digest": self.task_digest.to_dict(),
            "action_digest": self.action_digest.to_dict(),
            "approval_binding_digest": self.approval_binding_digest.to_dict(),
            "principal_id": self.principal_id,
            "nonce": self.nonce,
            "created_at_utc": self.created_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "state": self.state.value,
        }


@dataclass(frozen=True, slots=True)
class V2ApprovalDecisionPayload:
    decision_version: str
    permission_decision_id: str
    permission_request_id: str
    challenge_id: str
    challenge_nonce: str
    task_id: str
    action_id: str
    outcome: str
    approval_binding_digest: str
    approving_principal: str
    principal_authenticated: bool
    approval_method: str
    decided_at_utc: str
    expires_at_utc: str
    one_time: bool
    max_uses: int
    reauth_verified: bool
    key_id: str

    def __post_init__(self) -> None:
        if self.decision_version != V2_HMAC_DECISION_VERSION:
            raise V2ApprovalError(f"Unsupported decision_version: {self.decision_version!r}")
        if self.outcome not in {"approved", "denied"}:
            raise V2ApprovalError(f"Invalid V2 decision outcome: {self.outcome!r}")
        if self.one_time is not True or self.max_uses != 1:
            raise V2ApprovalError("V2 decision requires one_time=True and max_uses=1")
        if not isinstance(self.principal_authenticated, bool) or not self.principal_authenticated:
            raise V2ApprovalError("V2 decision requires principal_authenticated=True")
        if not isinstance(self.reauth_verified, bool):
            raise V2ApprovalError("reauth_verified must be boolean")
        for name, val in (
            ("permission_decision_id", self.permission_decision_id),
            ("permission_request_id", self.permission_request_id),
            ("challenge_id", self.challenge_id),
            ("challenge_nonce", self.challenge_nonce),
            ("task_id", self.task_id),
            ("action_id", self.action_id),
            ("approval_binding_digest", self.approval_binding_digest),
            ("approving_principal", self.approving_principal),
            ("approval_method", self.approval_method),
            ("key_id", self.key_id),
        ):
            if not isinstance(val, str) or not val.strip():
                raise V2ApprovalError(f"{name} must be non-empty")
        _parse_utc_rfc3339(self.decided_at_utc, field="decided_at_utc")
        _parse_utc_rfc3339(self.expires_at_utc, field="expires_at_utc")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision_version": self.decision_version,
            "permission_decision_id": self.permission_decision_id,
            "permission_request_id": self.permission_request_id,
            "challenge_id": self.challenge_id,
            "challenge_nonce": self.challenge_nonce,
            "task_id": self.task_id,
            "action_id": self.action_id,
            "outcome": self.outcome,
            "approval_binding_digest": self.approval_binding_digest,
            "approving_principal": self.approving_principal,
            "principal_authenticated": self.principal_authenticated,
            "approval_method": self.approval_method,
            "decided_at_utc": self.decided_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "one_time": self.one_time,
            "max_uses": self.max_uses,
            "reauth_verified": self.reauth_verified,
            "key_id": self.key_id,
        }


def compute_v2_decision_hmac(payload: V2ApprovalDecisionPayload, secret: bytes) -> str:
    if not secret:
        raise V2ApprovalError("Signing key secret must not be empty")
    canon = jcs_canonicalize(payload.to_dict())
    prefix = f"Jarvis\0{V2_HMAC_DECISION_VERSION}\0decision\0".encode("ascii")
    mac = hmac.new(secret, prefix + canon, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{mac}"


def sign_v2_decision(
    payload: V2ApprovalDecisionPayload,
    *,
    key_provider: SigningKeyProviderPort,
) -> Tuple[V2ApprovalDecisionPayload, str]:
    key = key_provider.get_active_signing_key()
    if key.status != KeyStatus.ACTIVE:
        raise V2ApprovalError(f"Active signing key {key.key_id!r} is not ACTIVE")
    if payload.key_id != key.key_id:
        raise V2ApprovalError("Payload key_id does not match active signing key")
    return payload, compute_v2_decision_hmac(payload, key.secret)


def verify_v2_decision(
    *,
    challenge: V2ApprovalChallenge,
    payload: V2ApprovalDecisionPayload,
    signature: str,
    key_provider: SigningKeyProviderPort,
    policy: V2ApprovalLifetimePolicy,
    now_utc: Optional[datetime] = None,
) -> None:
    if not isinstance(signature, str) or not _HMAC_SIG_RE.match(signature):
        raise V2ApprovalError("Malformed V2 HMAC signature")
    key = key_provider.get_verification_key(payload.key_id)
    if key is None or key.status == KeyStatus.REVOKED:
        raise V2ApprovalError(f"Unknown or revoked verification key_id: {payload.key_id!r}")
    expected_sig = compute_v2_decision_hmac(payload, key.secret)
    if not hmac.compare_digest(expected_sig.encode("ascii"), signature.encode("ascii")):
        raise V2ApprovalError("V2 decision HMAC signature mismatch")

    if payload.challenge_id != challenge.challenge_id:
        raise V2ApprovalError("Decision challenge_id mismatch")
    if payload.challenge_nonce != challenge.nonce:
        raise V2ApprovalError("Decision challenge_nonce mismatch")
    if payload.task_id != challenge.task_id or payload.action_id != challenge.action_id:
        raise V2ApprovalError("Decision task_id/action_id mismatch")
    if payload.approval_binding_digest != challenge.approval_binding_digest.digest:
        raise V2ApprovalError("Decision approval_binding_digest mismatch")
    if payload.approving_principal != challenge.principal_id:
        raise V2ApprovalError("Decision approving_principal does not match challenge principal")
    if payload.approval_method not in policy.allowed_approval_methods:
        raise V2ApprovalError(f"Disallowed approval_method: {payload.approval_method!r}")

    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if now >= _parse_utc_rfc3339(challenge.expires_at_utc, field="challenge.expires_at_utc"):
        raise V2ApprovalError("Challenge has expired")
    if now >= _parse_utc_rfc3339(payload.expires_at_utc, field="decision.expires_at_utc"):
        raise V2ApprovalError("Decision has expired")


_V2_APPROVAL_DDL = """
CREATE TABLE IF NOT EXISTS v2_approval_challenges (
    challenge_id TEXT PRIMARY KEY,
    nonce TEXT NOT NULL UNIQUE,
    task_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    state TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    consumed_attempt_id TEXT,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS v2_approval_decisions (
    permission_decision_id TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL UNIQUE REFERENCES v2_approval_challenges(challenge_id),
    outcome TEXT NOT NULL,
    hmac_signature TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
"""


class SqliteV2ApprovalStore:
    """Dedicated transactional SQLite store for V2 challenges and one-time decisions."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self._db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=30.0,
            isolation_level=None,
        )
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA synchronous = FULL")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in _V2_APPROVAL_DDL.split(";"):
                    if stmt.strip():
                        self._conn.execute(stmt)
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create_challenge(
        self,
        challenge: V2ApprovalChallenge,
        *,
        policy: V2ApprovalLifetimePolicy,
    ) -> None:
        if challenge.state != V2ChallengeState.PENDING:
            raise V2ApprovalError("New V2 challenge must start in PENDING state")
        policy.validate_window(challenge.created_at_utc, challenge.expires_at_utc)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO v2_approval_challenges
                    (challenge_id, nonce, task_id, action_id, principal_id, state, expires_at_utc, consumed_attempt_id, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        challenge.challenge_id,
                        challenge.nonce,
                        challenge.task_id,
                        challenge.action_id,
                        challenge.principal_id,
                        challenge.state.value,
                        challenge.expires_at_utc,
                        json.dumps(challenge.to_dict(), sort_keys=True),
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception as exc:
                self._conn.execute("ROLLBACK")
                raise V2ApprovalError(f"Failed to persist V2 challenge: {exc}") from exc

    def get_challenge(self, challenge_id: str) -> Optional[V2ApprovalChallenge]:
        with self._lock:
            row = self._conn.execute(
                "SELECT state, payload_json FROM v2_approval_challenges WHERE challenge_id = ?",
                (challenge_id,),
            ).fetchone()
            if row is None:
                return None
            d = json.loads(row[1])
            return V2ApprovalChallenge(
                challenge_version=d["challenge_version"],
                challenge_id=d["challenge_id"],
                proposal_id=d["proposal_id"],
                task_id=d["task_id"],
                action_id=d["action_id"],
                task_digest=validate_v2_digest_envelope(d["task_digest"], expected_domain="task"),
                action_digest=validate_v2_digest_envelope(d["action_digest"], expected_domain="action"),
                approval_binding_digest=validate_v2_digest_envelope(
                    d["approval_binding_digest"], expected_domain="approval_binding"
                ),
                principal_id=d["principal_id"],
                nonce=d["nonce"],
                created_at_utc=d["created_at_utc"],
                expires_at_utc=d["expires_at_utc"],
                state=V2ChallengeState(row[0]),
            )

    def record_decision(
        self,
        *,
        payload: V2ApprovalDecisionPayload,
        signature: str,
        key_provider: SigningKeyProviderPort,
        policy: V2ApprovalLifetimePolicy,
        now_utc: Optional[datetime] = None,
    ) -> V2ChallengeState:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                ch = self.get_challenge(payload.challenge_id)
                if ch is None:
                    raise V2ApprovalError("Unknown challenge_id")
                if ch.state != V2ChallengeState.PENDING:
                    raise V2ApprovalError(f"Challenge {ch.challenge_id!r} is not PENDING ({ch.state.value})")
                verify_v2_decision(
                    challenge=ch,
                    payload=payload,
                    signature=signature,
                    key_provider=key_provider,
                    policy=policy,
                    now_utc=now_utc,
                )
                new_state = (
                    V2ChallengeState.APPROVED
                    if payload.outcome == "approved"
                    else V2ChallengeState.DENIED
                )
                cur = self._conn.execute(
                    "UPDATE v2_approval_challenges SET state = ? WHERE challenge_id = ? AND state = 'pending'",
                    (new_state.value, ch.challenge_id),
                )
                if cur.rowcount != 1:
                    raise V2ApprovalError("Concurrent challenge state transition rejected")
                self._conn.execute(
                    """
                    INSERT INTO v2_approval_decisions
                    (permission_decision_id, challenge_id, outcome, hmac_signature, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        payload.permission_decision_id,
                        payload.challenge_id,
                        payload.outcome,
                        signature,
                        json.dumps(payload.to_dict(), sort_keys=True),
                    ),
                )
                self._conn.execute("COMMIT")
                return new_state
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def consume_approved_atomically(
        self,
        *,
        challenge_id: str,
        attempt_id: str,
        expected_task_digest: V2DigestEnvelope,
        expected_action_digest: V2DigestEnvelope,
        expected_binding_digest: V2DigestEnvelope,
        key_provider: SigningKeyProviderPort,
        policy: V2ApprovalLifetimePolicy,
        now_utc: Optional[datetime] = None,
        _fail_before_commit: bool = False,
    ) -> V2ApprovalChallenge:
        if not attempt_id or not attempt_id.strip():
            raise V2ApprovalError("attempt_id must be non-empty")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                ch = self.get_challenge(challenge_id)
                if ch is None:
                    raise V2ApprovalError("Unknown challenge_id")
                if ch.state != V2ChallengeState.APPROVED:
                    raise V2ApprovalError(f"Challenge {challenge_id!r} is not APPROVED ({ch.state.value})")
                if (
                    ch.task_digest != expected_task_digest
                    or ch.action_digest != expected_action_digest
                    or ch.approval_binding_digest != expected_binding_digest
                ):
                    raise V2ApprovalError("Challenge digest bindings do not match execution intent")
                row = self._conn.execute(
                    "SELECT hmac_signature, payload_json FROM v2_approval_decisions WHERE challenge_id = ?",
                    (challenge_id,),
                ).fetchone()
                if row is None:
                    raise V2ApprovalError("Missing decision record for approved challenge")
                d = json.loads(row[1])
                dec = V2ApprovalDecisionPayload(**d)
                if dec.outcome != "approved":
                    raise V2ApprovalError("Denied decision cannot be consumed")
                verify_v2_decision(
                    challenge=ch,
                    payload=dec,
                    signature=row[0],
                    key_provider=key_provider,
                    policy=policy,
                    now_utc=now_utc,
                )
                cur = self._conn.execute(
                    """
                    UPDATE v2_approval_challenges
                    SET state = 'consumed', consumed_attempt_id = ?
                    WHERE challenge_id = ? AND state = 'approved' AND consumed_attempt_id IS NULL
                    """,
                    (attempt_id, challenge_id),
                )
                if cur.rowcount != 1:
                    raise V2ApprovalError("Challenge already consumed or concurrently modified")
                if _fail_before_commit:
                    raise V2ApprovalError("Simulated DB interruption during consumption")
                self._conn.execute("COMMIT")
                return self.get_challenge(challenge_id)  # type: ignore[return-value]
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
