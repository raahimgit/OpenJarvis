"""Phase 2.3B Gate 1: durable broker session registry, replay protection, and audit log.

This module is a disposable Phase 2.3A/2.3B prototype component. It implements the
C1 contract from ``docs/security/P4.6B_PHASE_2_3B_READINESS_AUDIT.md``:

* strict, versioned request envelope (``session_id``, ``attempt_id``, UUID
  ``request_id``, ``sequence_no``, ``timestamp_utc``, ``operation``, ``payload``);
* session-bound, strictly contiguous sequence numbers and replay detection that
  survives reconnects and broker restarts (a bounded request-id set is
  defense-in-depth; the persisted ``last_seq`` rejects any duplicate or gap);
* explicit terminal semantics for replay/session/freshness violations;
* a durable, HMAC-chained audit log that is the source of truth for replay state.

The audit HMAC key lives next to the log inside the disposable prototype state
directory. That is tamper-*evident* within a single trust boundary, not tamper
*proof* against a principal that can read the key. Real key isolation is C4 and
is explicitly out of scope for Gate 1.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

BROKER_SCHEMA_VERSION = "2.0"
MAX_REQUEST_ID_LEN = 128
MAX_SESSION_TTL_SECONDS = 900
MAX_TIMESTAMP_SKEW_SECONDS = 300
MAX_SEEN_REQUEST_IDS_PER_SESSION = 4096
MAX_GLOBAL_SEEN_REQUEST_IDS = 16384
AUDIT_LOG_FILENAME = "audit_log.jsonl"
AUDIT_KEY_FILENAME = "audit_key.bin"
AUDIT_HEAD_FILENAME = "audit_head.json"
AUDIT_HEAD_VERSION = 1

REQUEST_ENVELOPE_KEYS = frozenset(
    {
        "protocol_version",
        "session_id",
        "attempt_id",
        "request_id",
        "sequence_no",
        "timestamp_utc",
        "operation",
        "payload",
    }
)


class BrokerValidationError(ValueError):
    """Raised when a broker request violates schema, replay, or freshness rules."""


class ReplayViolation(BrokerValidationError):
    """Raised on duplicate request ids or non-monotonic sequence numbers."""


class FreshnessViolation(BrokerValidationError):
    """Raised on stale/future or malformed request timestamps."""


class SessionViolation(BrokerValidationError):
    """Raised when a request is not bound to a valid, active session."""


class AuditPersistenceError(RuntimeError):
    """Raised when the durable audit log cannot be written or verified."""


# Security diagnostics must never become a log-injection vector or echo raw
# request/payload bytes. Control characters (including CR/LF) are escaped and
# ANSI escape sequences are removed before any value reaches a log, audit
# record, or client-visible error frame.
MAX_DIAGNOSTIC_LEN = 512
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_diagnostic(value: Any, *, max_len: int = MAX_DIAGNOSTIC_LEN) -> str:
    """Return a single-line, bounded, non-ANSI diagnostic string.

    None of the callers may treat the result as a secret-safe redaction of
    arbitrary data; instead, callers must not place secret-bearing values in
    messages in the first place. This helper only prevents log injection and
    unbounded/raw diagnostic echo.
    """
    text = value if isinstance(value, str) else str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", text)
    if len(text) > max_len:
        text = text[:max_len] + "...[truncated]"
    return text


def _nonce_verifier(nonce: str) -> str:
    """Return a non-reversible, constant-time-comparable verifier for a nonce.

    Session nonces are 128-bit random values, so a domain-separated SHA-256
    digest is safe to persist in the audit log and cannot be reversed into the
    bearer token. Raw nonces stay in memory only.
    """
    return hashlib.sha256(b"openjarvis-session-nonce:" + nonce.encode("utf-8")).hexdigest()


def utc_now_iso(now: Optional[datetime] = None) -> str:
    """Return an aware UTC timestamp in ISO-8601 form (``...+00:00``)."""
    dt = now if now is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        raise ValueError("utc_now_iso requires a timezone-aware datetime")
    return dt.astimezone(timezone.utc).isoformat()


def parse_utc_timestamp(
    value: Any,
    *,
    now: datetime,
    max_skew_seconds: int = MAX_TIMESTAMP_SKEW_SECONDS,
) -> datetime:
    """Validate an ISO-8601 UTC timestamp and enforce a bounded skew window."""
    if not isinstance(value, str) or not value.strip():
        raise FreshnessViolation("timestamp_utc must be a non-empty ISO-8601 string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise FreshnessViolation("timestamp_utc is not ISO-8601") from exc
    if parsed.tzinfo is None:
        raise FreshnessViolation("timestamp_utc must include a UTC offset")
    parsed_utc = parsed.astimezone(timezone.utc)
    if parsed_utc.utcoffset() != timedelta(0):
        raise FreshnessViolation("timestamp_utc must be UTC")
    if now.tzinfo is None:
        raise BrokerValidationError("internal: 'now' must be timezone-aware")
    delta = abs((now.astimezone(timezone.utc) - parsed_utc).total_seconds())
    if delta > max_skew_seconds:
        raise FreshnessViolation(
            f"timestamp_utc outside allowed skew ({delta:.0f}s > {max_skew_seconds}s)"
        )
    return parsed_utc


def parse_uuid(value: Any, *, field_name: str) -> str:
    """Validate a UUID string and return its canonical 32-hex-character form."""
    if not isinstance(value, str) or not value.strip():
        raise BrokerValidationError(f"{field_name} must be a non-empty UUID string")
    if len(value) > MAX_REQUEST_ID_LEN:
        raise BrokerValidationError(f"{field_name} exceeds {MAX_REQUEST_ID_LEN} characters")
    try:
        return uuid.UUID(value).hex
    except (ValueError, AttributeError, TypeError) as exc:
        raise BrokerValidationError(f"{field_name} is not a valid UUID") from exc


@dataclass(frozen=True, slots=True)
class ParsedRequest:
    protocol_version: str
    session_id: int
    attempt_id: str
    attempt_id_raw: str
    request_id: str
    request_id_raw: str
    sequence_no: int
    timestamp_utc: datetime
    operation: str
    payload: Dict[str, Any]


def validate_request_schema(
    req: Any,
    *,
    now: datetime,
    expected_protocol: str = BROKER_SCHEMA_VERSION,
    max_skew_seconds: int = MAX_TIMESTAMP_SKEW_SECONDS,
) -> ParsedRequest:
    """Strictly validate the request envelope; raise on any deviation."""
    if not isinstance(req, dict):
        raise BrokerValidationError("request must be a JSON object")
    keys = set(req.keys())
    if keys != REQUEST_ENVELOPE_KEYS:
        # Never echo untrusted extra key names: they may carry a secret. Only
        # the count and the (fixed) set of missing field names are safe.
        extra_count = len(keys - REQUEST_ENVELOPE_KEYS)
        missing = sorted(REQUEST_ENVELOPE_KEYS - keys)
        raise BrokerValidationError(
            f"Invalid request keys (unexpected={extra_count}, missing={missing})"
        )
    if req["protocol_version"] != expected_protocol:
        # Do not echo the untrusted value: a secret-bearing frame must never be
        # reproduced in an error or audit record.
        raise BrokerValidationError("Unsupported protocol_version")

    session_id = req["session_id"]
    if not isinstance(session_id, int) or isinstance(session_id, bool) or session_id <= 0:
        raise BrokerValidationError("session_id must be a positive integer")

    request_id_raw = req["request_id"]
    request_id = parse_uuid(request_id_raw, field_name="request_id")
    attempt_id_raw = req["attempt_id"]
    attempt_id = parse_uuid(attempt_id_raw, field_name="attempt_id")

    sequence_no = req["sequence_no"]
    if not isinstance(sequence_no, int) or isinstance(sequence_no, bool) or sequence_no <= 0:
        raise BrokerValidationError("sequence_no must be a positive integer")

    timestamp_utc = parse_utc_timestamp(
        req["timestamp_utc"], now=now, max_skew_seconds=max_skew_seconds
    )

    operation = req["operation"]
    if not isinstance(operation, str) or not operation:
        raise BrokerValidationError("operation must be a non-empty string")

    payload = req["payload"]
    if not isinstance(payload, dict):
        raise BrokerValidationError("payload must be a JSON object")

    return ParsedRequest(
        protocol_version=req["protocol_version"],
        session_id=session_id,
        attempt_id=attempt_id,
        attempt_id_raw=attempt_id_raw,
        request_id=request_id,
        request_id_raw=request_id_raw,
        sequence_no=sequence_no,
        timestamp_utc=timestamp_utc,
        operation=operation,
        payload=payload,
    )


def _iso_to_epoch(value: Any) -> float:
    if not isinstance(value, str) or not value:
        return 0.0
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _load_or_create_audit_key(path: Path) -> bytes:
    try:
        if path.exists():
            key = path.read_bytes()
            if len(key) < 32:
                raise AuditPersistenceError(
                    f"Audit key file {path} is shorter than 32 bytes"
                )
            return key
        key = os.urandom(32)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, key)
            os.fsync(fd)
        finally:
            os.close(fd)
        return key
    except OSError as exc:
        raise AuditPersistenceError(f"Cannot load or create audit key: {exc}") from exc


class AuditLog:
    """Append-only, HMAC-chained JSONL audit log.

    Every record is flushed and ``fsync``-ed before :meth:`append` returns. A
    failure raises :class:`AuditPersistenceError`; callers must fail closed and
    must not dispatch the associated operation.
    """

    def __init__(
        self,
        state_dir: Path,
        *,
        key: Optional[bytes] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self._dir = Path(state_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._path = self._dir / AUDIT_LOG_FILENAME
        self._head_path = self._dir / AUDIT_HEAD_FILENAME
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._lock = threading.RLock()
        self._key = bytes(key) if key is not None else _load_or_create_audit_key(
            self._dir / AUDIT_KEY_FILENAME
        )
        if len(self._key) < 32:
            raise AuditPersistenceError("Audit HMAC key must be at least 32 bytes")
        self._records: List[Dict[str, Any]] = []
        self._seq = 0
        self._last_hash = "0" * 64
        self._load_and_verify()
        # Persist the head even for an empty log so deleting the log (while the
        # head survives) is detected as truncation on the next startup.
        self._write_head()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def last_hash(self) -> str:
        return self._last_hash

    @property
    def record_count(self) -> int:
        return len(self._records)

    def records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(rec) for rec in self._records]

    def _canonical(self, record: Dict[str, Any]) -> bytes:
        return json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    def _compute_hash(self, record: Dict[str, Any]) -> str:
        return hmac.new(self._key, self._canonical(record), hashlib.sha256).hexdigest()

    def _fsync_dir(self) -> None:
        try:
            fd = os.open(str(self._dir), os.O_RDONLY)
        except OSError:
            # Windows cannot open a directory with os.open; best-effort there.
            return
        try:
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)

    def _read_head(self) -> Optional[Tuple[int, str]]:
        if not self._head_path.exists():
            return None
        try:
            obj = json.loads(self._head_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AuditPersistenceError(
                f"Cannot read audit head {self._head_path}: {exc}"
            ) from exc
        if not isinstance(obj, dict) or obj.get("version") != AUDIT_HEAD_VERSION:
            raise AuditPersistenceError("Audit head is malformed or has an unknown version")
        seq = obj.get("audit_seq")
        head_hash = obj.get("record_hash")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise AuditPersistenceError("Audit head has an invalid audit_seq")
        if (
            not isinstance(head_hash, str)
            or len(head_hash) != 64
            or any(ch not in "0123456789abcdef" for ch in head_hash.lower())
        ):
            raise AuditPersistenceError("Audit head has an invalid record_hash")
        return seq, head_hash.lower()

    def _write_head(self) -> None:
        payload = {
            "version": AUDIT_HEAD_VERSION,
            "audit_seq": self._seq,
            "record_hash": self._last_hash,
        }
        tmp = self._head_path.with_name(self._head_path.name + ".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(
                    json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
                )
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._head_path)
        except OSError as exc:
            raise AuditPersistenceError(f"Failed to persist audit head: {exc}") from exc
        self._fsync_dir()

    def _load_and_verify(self) -> None:
        head = self._read_head()
        if not self._path.exists():
            if head is not None and head[0] != 0:
                raise AuditPersistenceError(
                    f"Audit log {self._path} is missing but the head records "
                    f"{head[0]} entries (truncation/deletion detected)"
                )
            return
        try:
            raw = self._path.read_text(encoding="utf-8")
        except OSError as exc:
            raise AuditPersistenceError(f"Cannot read audit log {self._path}: {exc}") from exc
        for lineno, line in enumerate(raw.splitlines(), 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditPersistenceError(
                    f"Audit log line {lineno} is not valid JSON"
                ) from exc
            if not isinstance(record, dict):
                raise AuditPersistenceError(f"Audit log line {lineno} is not an object")
            stored_hash = record.pop("record_hash", None)
            prev_hash = record.get("prev_hash")
            if prev_hash != self._last_hash:
                raise AuditPersistenceError(
                    f"Audit chain break at line {lineno}: prev_hash mismatch"
                )
            expected = self._compute_hash(record)
            if not isinstance(stored_hash, str) or not hmac.compare_digest(
                expected, stored_hash
            ):
                raise AuditPersistenceError(f"Audit hash mismatch at line {lineno}")
            record["record_hash"] = stored_hash
            raw_seq = record.get("audit_seq", 0)
            if isinstance(raw_seq, bool):
                raise AuditPersistenceError(
                    f"Audit log line {lineno} has invalid audit_seq"
                )
            try:
                seq_val = int(raw_seq)
            except (TypeError, ValueError) as exc:
                raise AuditPersistenceError(
                    f"Audit log line {lineno} has invalid audit_seq"
                ) from exc
            if seq_val != self._seq + 1:
                raise AuditPersistenceError(
                    f"Audit log line {lineno} has non-contiguous audit_seq={seq_val} "
                    f"(expected {self._seq + 1})"
                )
            self._records.append(record)
            self._seq = seq_val
            self._last_hash = stored_hash
        if head is None:
            if self._seq > 0:
                raise AuditPersistenceError(
                    f"Audit log {self._path} has records but the head file is missing"
                )
            return
        if head[0] > self._seq:
            raise AuditPersistenceError(
                f"Audit log was truncated: head seq={head[0]} but log has {self._seq} entries"
            )
        if head[0] == self._seq and head[1] != self._last_hash:
            raise AuditPersistenceError("Audit head hash does not match the log tail")
        # head[0] < self._seq is the benign crash window: the record was fsynced
        # but the head update was not. The caller rewrites the head after load.

    def append(self, event: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        """Append one durable record; raise :class:`AuditPersistenceError` on failure."""
        with self._lock:
            now = self._now_fn()
            record: Dict[str, Any] = {
                "audit_seq": self._seq + 1,
                "event": event,
                "timestamp_utc": utc_now_iso(now),
                **fields,
                "prev_hash": self._last_hash,
            }
            record["record_hash"] = self._compute_hash(record)
            line = json.dumps(
                record, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
            try:
                with open(self._path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as exc:
                raise AuditPersistenceError(f"Failed to append audit record: {exc}") from exc
            self._records.append(record)
            self._seq += 1
            self._last_hash = record["record_hash"]
            self._write_head()
            return dict(record)


class SessionState:
    """Mutable per-session replay and binding state."""

    __slots__ = (
        "session_id",
        "user_sid",
        "logon_session_id",
        "nonce",
        "nonce_verifier",
        "last_seq",
        "seen_request_ids",
        "created_at",
        "last_seen",
        "last_pid",
        "terminated",
        "termination_reason",
    )

    def __init__(
        self,
        session_id: int,
        user_sid: str,
        logon_session_id: int,
        nonce: str,
    ) -> None:
        self.session_id = session_id
        self.user_sid = user_sid
        self.logon_session_id = logon_session_id
        # The raw nonce lives in memory only. After an audit rebuild we retain
        # just its non-reversible verifier until the bearer proves possession.
        self.nonce = nonce
        self.nonce_verifier = _nonce_verifier(nonce) if nonce else ""
        self.last_seq = 0
        self.seen_request_ids: "OrderedDict[str, None]" = OrderedDict()
        self.created_at = 0.0
        self.last_seen = 0.0
        self.last_pid = 0
        self.terminated = False
        self.termination_reason = ""


class SessionRegistry:
    """Per-session replay registry, reconstructed from the durable audit log."""

    def __init__(
        self,
        *,
        ttl_seconds: int = MAX_SESSION_TTL_SECONDS,
        max_seen_per_session: int = MAX_SEEN_REQUEST_IDS_PER_SESSION,
        max_global_seen: int = MAX_GLOBAL_SEEN_REQUEST_IDS,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._ttl = int(ttl_seconds)
        self._max_seen = int(max_seen_per_session)
        self._max_global = int(max_global_seen)
        self._sessions: Dict[int, SessionState] = {}
        self._global_seen: "OrderedDict[str, None]" = OrderedDict()
        self._lock = threading.RLock()

    def session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def get(self, session_id: int) -> Optional[SessionState]:
        with self._lock:
            return self._sessions.get(session_id)

    def _remember(self, state: SessionState, request_id: str) -> None:
        if request_id not in state.seen_request_ids:
            state.seen_request_ids[request_id] = None
            while len(state.seen_request_ids) > self._max_seen:
                state.seen_request_ids.popitem(last=False)
        if request_id not in self._global_seen:
            self._global_seen[request_id] = None
            while len(self._global_seen) > self._max_global:
                self._global_seen.popitem(last=False)

    def rebuild_from_audit(self, records: Iterable[Dict[str, Any]]) -> None:
        """Reconstruct replay/binding state from a verified audit log."""
        with self._lock:
            for rec in records:
                event = rec.get("event")
                session_id = rec.get("session_id")
                if not isinstance(session_id, int) or isinstance(session_id, bool):
                    continue
                if event == "session_registered":
                    verifier = rec.get("session_nonce_verifier")
                    if verifier is None:
                        # Legacy logs stored the raw nonce. Never keep that raw
                        # bearer in restored state; convert it to a verifier.
                        legacy_nonce = rec.get("session_nonce")
                        verifier = (
                            _nonce_verifier(legacy_nonce)
                            if isinstance(legacy_nonce, str) and legacy_nonce
                            else ""
                        )
                    if not isinstance(verifier, str) or not re.fullmatch(
                        r"[0-9a-f]{64}", verifier.lower()
                    ):
                        raise AuditPersistenceError(
                            f"session_registered for {session_id} has invalid session nonce verifier"
                        )
                    state = self._sessions.get(session_id)
                    if state is None:
                        state = SessionState(
                            session_id=session_id,
                            user_sid=str(rec.get("peer_sid") or ""),
                            logon_session_id=int(rec.get("logon_session_id") or 0),
                            nonce="",
                        )
                        state.created_at = _iso_to_epoch(rec.get("timestamp_utc"))
                        self._sessions[session_id] = state
                    state.user_sid = str(rec.get("peer_sid") or state.user_sid)
                    state.logon_session_id = int(
                        rec.get("logon_session_id") or state.logon_session_id
                    )
                    state.nonce_verifier = verifier.lower()
                    state.nonce = ""
                    # The registration itself consumes a sequence number. The
                    # record carries the post-commit value so a session that
                    # only registered can still resume after a restart.
                    reg_seq = rec.get("last_seq")
                    if reg_seq is not None:
                        if (
                            not isinstance(reg_seq, int)
                            or isinstance(reg_seq, bool)
                            or reg_seq < 0
                        ):
                            raise AuditPersistenceError(
                                f"session_registered for {session_id} has invalid last_seq"
                            )
                        if reg_seq > state.last_seq:
                            state.last_seq = reg_seq
                    reg_request_id = rec.get("request_id")
                    if reg_request_id is not None:
                        if not isinstance(reg_request_id, str) or not reg_request_id:
                            raise AuditPersistenceError(
                                f"session_registered for {session_id} has invalid request_id"
                            )
                        self._remember(state, reg_request_id)
                    state.last_seen = _iso_to_epoch(rec.get("timestamp_utc"))
                    state.terminated = False
                    state.termination_reason = ""
                elif event == "request_accepted":
                    state = self._sessions.get(session_id)
                    if state is None:
                        continue
                    request_id = rec.get("request_id")
                    sequence_no = rec.get("sequence_no")
                    if sequence_no is not None:
                        if (
                            not isinstance(sequence_no, int)
                            or isinstance(sequence_no, bool)
                            or sequence_no < 0
                        ):
                            raise AuditPersistenceError(
                                f"request_accepted for {session_id} has invalid sequence_no"
                            )
                        if sequence_no > state.last_seq:
                            state.last_seq = sequence_no
                    if request_id is not None:
                        if not isinstance(request_id, str) or not request_id:
                            raise AuditPersistenceError(
                                f"request_accepted for {session_id} has invalid request_id"
                            )
                        self._remember(state, request_id)
                    state.last_seen = _iso_to_epoch(rec.get("timestamp_utc"))
                elif event == "session_terminated":
                    state = self._sessions.get(session_id)
                    if state is not None:
                        state.terminated = True
                        state.termination_reason = str(rec.get("reason") or "")

    def register(
        self,
        *,
        session_id: int,
        peer_sid: str,
        logon_session_id: int,
        peer_pid: int,
        resume_nonce: Optional[str],
        now_epoch: float,
    ) -> Tuple[SessionState, bool]:
        """Create a new session or authorize a resume of an existing one.

        Returns ``(state, created)``. Raises :class:`SessionViolation` when the
        caller cannot safely resume (terminated, stale, wrong binding, bad nonce).
        """
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                nonce = uuid.uuid4().hex
                state = SessionState(
                    session_id=session_id,
                    user_sid=peer_sid,
                    logon_session_id=logon_session_id,
                    nonce=nonce,
                )
                state.nonce_verifier = _nonce_verifier(nonce)
                state.created_at = now_epoch
                state.last_seen = now_epoch
                state.last_pid = peer_pid
                self._sessions[session_id] = state
                return state, True
            if state.terminated:
                raise SessionViolation(
                    f"session {session_id} is terminated: {state.termination_reason or 'unknown'}"
                )
            if state.user_sid != peer_sid:
                raise SessionViolation("session user SID binding mismatch")
            if state.logon_session_id != logon_session_id:
                raise SessionViolation("session logon binding mismatch")
            if now_epoch - state.last_seen > self._ttl:
                state.terminated = True
                state.termination_reason = "stale"
                raise SessionViolation(f"session {session_id} expired")
            if resume_nonce is None:
                raise SessionViolation("invalid or missing resume nonce")
            # Compare a non-reversible verifier so the raw nonce never has to
            # be persisted. A rebuilt session has no raw nonce until a client
            # proves possession here.
            if not state.nonce_verifier or not hmac.compare_digest(
                _nonce_verifier(str(resume_nonce)), state.nonce_verifier
            ):
                raise SessionViolation("invalid or missing resume nonce")
            state.nonce = str(resume_nonce)
            state.last_seen = now_epoch
            state.last_pid = peer_pid
            return state, False

    def is_globally_seen(self, request_id: str) -> bool:
        with self._lock:
            return request_id in self._global_seen

    def commit_registration(
        self,
        *,
        session_id: int,
        request_id: str,
        sequence_no: int,
        now_epoch: float,
    ) -> None:
        """Consume a ``register_session`` request id and advance session sequence."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                raise SessionViolation(f"unknown session {session_id}")
            if sequence_no > state.last_seq:
                state.last_seq = sequence_no
            self._remember(state, request_id)
            state.last_seen = now_epoch

    def check_replay(
        self,
        *,
        session_id: int,
        request_id: str,
        sequence_no: int,
        now_epoch: float,
    ) -> SessionState:
        """Read-only replay/freshness check; raises without mutating state."""
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                raise SessionViolation(f"unknown session {session_id}")
            if state.terminated:
                raise SessionViolation(
                    f"session {session_id} is terminated: {state.termination_reason or 'unknown'}"
                )
            if now_epoch - state.last_seen > self._ttl:
                raise SessionViolation(f"session {session_id} expired")
            if request_id in state.seen_request_ids or request_id in self._global_seen:
                raise ReplayViolation("Replay detected: duplicate request id")
            expected = state.last_seq + 1
            if sequence_no != expected:
                raise ReplayViolation(
                    f"Invalid/non-contiguous sequence_no={sequence_no} "
                    f"(expected={expected}, last={state.last_seq})"
                )
            return state

    def commit(
        self,
        *,
        session_id: int,
        request_id: str,
        sequence_no: int,
        now_epoch: float,
        peer_pid: int,
    ) -> None:
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                raise SessionViolation(f"unknown session {session_id}")
            state.last_seq = sequence_no
            self._remember(state, request_id)
            state.last_seen = now_epoch
            state.last_pid = peer_pid

    def terminate(self, session_id: int, reason: str) -> bool:
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None or state.terminated:
                return False
            state.terminated = True
            state.termination_reason = reason
            return True

    def prune(self, now_epoch: float) -> None:
        with self._lock:
            for session_id, state in list(self._sessions.items()):
                idle = now_epoch - state.last_seen
                if state.terminated and idle > self._ttl:
                    del self._sessions[session_id]
                elif not state.terminated and idle > self._ttl:
                    state.terminated = True
                    state.termination_reason = "idle_expired"
