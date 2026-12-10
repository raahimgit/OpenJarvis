"""Disposable P4.6B Phase 2.3A/2.3B Broker prototype with strict allowlisted API.

Gate 1 (C1) additions:
* versioned request envelope with ``session_id``, ``attempt_id``, UUID
  ``request_id``, ``sequence_no``, and ``timestamp_utc``;
* a ``register_session`` handshake that binds a logical session to the
  authenticated pipe client (PID/SID/logon session) and issues a resume nonce;
* session-bound replay protection persisted through the durable audit log, so a
  reconnect cannot reset replay state;
* terminal disconnect on replay, session, freshness, or schema violations;
* a fail-closed durable audit log (see ``broker_session.py``).
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional, Tuple

from jarvis_core.workers.prototype_p2_3a.broker_session import (
    BROKER_SCHEMA_VERSION,
    MAX_REQUEST_ID_LEN,
    MAX_SESSION_TTL_SECONDS,
    MAX_TIMESTAMP_SKEW_SECONDS,
    AuditLog,
    AuditPersistenceError,
    BrokerValidationError,
    ParsedRequest,
    ReplayViolation,
    SessionRegistry,
    SessionViolation,
    sanitize_diagnostic,
    utc_now_iso,
    validate_request_schema,
)
from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
    NamedPipeSecurityConfig,
    NamedPipeSecurityError,
    NamedPipeServer,
    PipeClientIdentity,
)

REGISTER_SESSION_OP = "register_session"
BUSINESS_OPS = frozenset({"health.check", "broker.status", "test.write", "test.read"})
ALLOWED_BROKER_OPS = BUSINESS_OPS | {REGISTER_SESSION_OP}
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_VALUE_LEN = 4096
MAX_IN_MEMORY_EVENTS = 1024
KV_STATE_FILENAME = "kv_store.json"
MAX_KV_FILE_BYTES = 2 * 1024 * 1024
MAX_KV_ENTRIES = 1024


def _session_registered_record(
    state: Any,
    parsed: ParsedRequest,
    ident: PipeClientIdentity,
    *,
    resumed: bool,
    last_seq: int,
) -> Dict[str, Any]:
    """Build the durable registration record without leaking the bearer nonce.

    The raw ``session_nonce`` is returned to the authenticated client in the
    response frame, but only its non-reversible verifier is written to the
    audit log. A rebuilt session can still validate a resume by comparing the
    verifier of the client-supplied nonce.
    """
    return {
        "session_id": state.session_id,
        "request_id": parsed.request_id,
        "peer_pid": ident.pid,
        "peer_sid": ident.user_sid,
        "logon_session_id": ident.session_id,
        "session_nonce_verifier": state.nonce_verifier,
        "resumed": resumed,
        "last_seq": last_seq,
    }


__all__ = [
    "ALLOWED_BROKER_OPS",
    "BUSINESS_OPS",
    "REGISTER_SESSION_OP",
    "BrokerClientSession",
    "BrokerValidationError",
    "DisposableBrokerServer",
    "JsonKVStore",
    "KVStateError",
    "lookup_virtual_service_sid",
    "validate_request_schema",
]


class KVStateError(RuntimeError):
    """Raised when durable KV state is corrupt, unsafe, or cannot be written."""


def _kv_reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise KVStateError(f"duplicate key {key!r} in KV state")
        out[key] = value
    return out


class JsonKVStore:
    """Strict, durable JSON KV store that fails closed on corrupt state.

    Corrupt, truncated, oversized, or wrongly-shaped documents are never
    silently treated as empty: callers receive :class:`KVStateError` and the
    serve thread stays alive (C3).
    """

    def __init__(self, path: Path) -> None:
        self._path = Path(path)

    @property
    def path(self) -> Path:
        return self._path

    def _fsync_dir(self) -> None:
        try:
            fd = os.open(str(self._path.parent), os.O_RDONLY)
        except OSError:
            return
        try:
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            os.close(fd)

    def _load(self) -> Dict[str, str]:
        if not self._path.exists():
            return {}
        try:
            size = self._path.stat().st_size
        except OSError as exc:
            raise KVStateError(f"cannot stat KV state: {exc}") from exc
        if size > MAX_KV_FILE_BYTES:
            raise KVStateError(
                f"KV state is {size} bytes, exceeding the {MAX_KV_FILE_BYTES}-byte limit"
            )
        try:
            text = self._path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise KVStateError(f"cannot read KV state: {exc}") from exc
        if len(text.encode("utf-8")) > MAX_KV_FILE_BYTES:
            raise KVStateError("KV state exceeds the byte limit")
        try:
            data = json.loads(text, object_pairs_hook=_kv_reject_duplicate_keys)
        except KVStateError:
            raise
        except (json.JSONDecodeError, RecursionError) as exc:
            raise KVStateError(f"KV state is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise KVStateError("KV state must be a JSON object")
        if len(data) > MAX_KV_ENTRIES:
            raise KVStateError(
                f"KV state has {len(data)} entries, exceeding {MAX_KV_ENTRIES}"
            )
        for key, value in data.items():
            if not isinstance(key, str) or not _SAFE_KEY_RE.match(key):
                raise KVStateError(f"KV state has an invalid key: {key!r}")
            if not isinstance(value, str) or len(value) > MAX_VALUE_LEN:
                raise KVStateError(f"KV state has an invalid value for key {key!r}")
        return data

    def read(self, key: str) -> Tuple[bool, Optional[str]]:
        data = self._load()
        return key in data, data.get(key)

    def write(self, key: str, value: str) -> None:
        data = self._load()
        data[key] = value
        payload = json.dumps(data, sort_keys=True, separators=(",", ":"))
        if len(payload.encode("utf-8")) > MAX_KV_FILE_BYTES:
            raise KVStateError("KV state would exceed the byte limit")
        tmp = self._path.with_name(self._path.name + ".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._path)
        except OSError as exc:
            raise KVStateError(f"cannot persist KV state: {exc}") from exc
        self._fsync_dir()


def lookup_virtual_service_sid(service_name: str = r"NT SERVICE\OpenJarvisBroker") -> str:
    """Resolve the deterministic Windows Virtual Service Account SID without creating a service."""
    import subprocess

    short_name = service_name.split("\\", 1)[-1]
    res = subprocess.run(
        ["sc.exe", "showsid", short_name],
        capture_output=True,
        text=True,
        check=True,
        timeout=5.0,
    )
    for line in res.stdout.splitlines():
        if "SERVICE SID:" in line:
            return line.split("SERVICE SID:", 1)[1].strip()
    raise OSError(f"Could not parse SERVICE SID from sc.exe showsid output: {res.stdout!r}")


class BrokerClientSession:
    """Client-side C1 session helper: registration, monotonic sequence, timestamps."""

    def __init__(
        self,
        client: Any,
        *,
        session_id: int,
        bridge_capabilities: Optional[Dict[str, Any]] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        start_seq: int = 0,
    ) -> None:
        if not isinstance(session_id, int) or isinstance(session_id, bool) or session_id <= 0:
            raise ValueError("session_id must be a positive integer")
        if not isinstance(start_seq, int) or isinstance(start_seq, bool) or start_seq < 0:
            raise ValueError("start_seq must be a non-negative integer")
        self._client = client
        self.session_id = session_id
        self._capabilities = dict(bridge_capabilities or {})
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._seq = start_seq
        self.nonce: Optional[str] = None

    def _envelope(
        self,
        operation: str,
        payload: Dict[str, Any],
        *,
        request_id: Optional[str] = None,
        attempt_id: Optional[str] = None,
        sequence_no: Optional[int] = None,
        timestamp_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._seq += 1
        return {
            "protocol_version": BROKER_SCHEMA_VERSION,
            "session_id": self.session_id,
            "attempt_id": attempt_id or str(uuid.uuid4()),
            "request_id": request_id or str(uuid.uuid4()),
            "sequence_no": self._seq if sequence_no is None else sequence_no,
            "timestamp_utc": timestamp_utc or utc_now_iso(self._now_fn()),
            "operation": operation,
            "payload": payload,
        }

    def register(self, *, resume_nonce: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"bridge_capabilities": dict(self._capabilities)}
        if resume_nonce is not None:
            payload["resume_nonce"] = resume_nonce
        resp = self._client.request(self._envelope(REGISTER_SESSION_OP, payload))
        if resp.get("ok"):
            self.nonce = resp["result"]["session_nonce"]
        return resp

    def request(self, operation: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._client.request(self._envelope(operation, payload))

    def send_raw(self, envelope: Dict[str, Any]) -> Dict[str, Any]:
        """Send a caller-constructed envelope (adversarial tests)."""
        return self._client.request(envelope)


class DisposableBrokerServer:
    """In-process threaded disposable Broker over NamedPipeServer for Phase 2.3A tests."""

    def __init__(
        self,
        pipe_cfg: NamedPipeSecurityConfig,
        state_dir: Path,
        *,
        audit_key: Optional[bytes] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        session_ttl_seconds: int = MAX_SESSION_TTL_SECONDS,
        max_timestamp_skew_seconds: int = MAX_TIMESTAMP_SKEW_SECONDS,
    ) -> None:
        self.pipe_cfg = pipe_cfg
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._kv_path = self.state_dir / KV_STATE_FILENAME
        self._kv = JsonKVStore(self._kv_path)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._max_skew = max_timestamp_skew_seconds
        # Build/verify durable state before opening the pipe so a corrupt audit
        # log or missing key cannot leak a pipe instance or squat the name.
        self._audit = AuditLog(self.state_dir, key=audit_key, now_fn=self._now_fn)
        self._registry = SessionRegistry(ttl_seconds=session_ttl_seconds)
        self._registry.rebuild_from_audit(self._audit.records())
        self._server = NamedPipeServer(pipe_cfg, first_instance=True)
        self.authenticated_clients: Deque[PipeClientIdentity] = deque(
            maxlen=MAX_IN_MEMORY_EVENTS
        )
        self.rejected_events: Deque[str] = deque(maxlen=MAX_IN_MEMORY_EVENTS)
        self.handled_count = 0
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve_loop_guarded, daemon=True)
        self._thread.start()

    def _serve_loop_guarded(self) -> None:
        """Keep the broker thread alive and disconnect on unexpected per-connection errors."""
        while not self._stop.is_set():
            try:
                self._serve_loop()
            except Exception as exc:  # C2/C3: never let one connection kill the broker
                if not self._stop.is_set():
                    self._record_rejection(
                        f"serve_loop:{type(exc).__name__}:{exc}"
                    )
                try:
                    self._server.disconnect()
                except Exception:
                    pass

    def stop(self) -> None:
        self._stop.set()
        self._server.close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    # ------------------------------------------------------------------ helpers
    def _now_epoch(self) -> float:
        return self._now_fn().timestamp()

    def _record_rejection(self, message: str) -> None:
        with self._lock:
            self.rejected_events.append(sanitize_diagnostic(message))

    def _audit_failure(self, session_id: Optional[int], exc: Exception) -> None:
        detail = sanitize_diagnostic(f"{type(exc).__name__}: {exc}")
        self._record_rejection(f"audit_failure:{detail}")
        if session_id is not None:
            self._registry.terminate(session_id, "audit_failure")
        print(f"[broker] AUDIT FAILURE: {detail}", file=sys.stderr)

    def _safe_write(self, payload: Dict[str, Any]) -> bool:
        try:
            self._server.write_message(payload)
            return True
        except Exception:
            return False

    @staticmethod
    def _best_effort_request_id(source: Any) -> str:
        if isinstance(source, ParsedRequest):
            value = source.request_id_raw
        elif isinstance(source, dict):
            value = source.get("request_id")
        else:
            value = ""
        if not isinstance(value, str):
            return ""
        return sanitize_diagnostic(value, max_len=MAX_REQUEST_ID_LEN)

    def _safe_write_error(self, source: Any, error_code: str, message: str) -> None:
        self._safe_write(
            {
                "protocol_version": BROKER_SCHEMA_VERSION,
                "request_id": self._best_effort_request_id(source),
                "ok": False,
                "error": sanitize_diagnostic(message),
                "error_code": error_code,
            }
        )

    def _terminate_and_audit(self, session_id: Optional[int], reason: str) -> None:
        if session_id is None:
            return
        if self._registry.terminate(session_id, reason):
            try:
                self._audit.append(
                    "session_terminated",
                    {"session_id": session_id, "reason": reason},
                )
            except AuditPersistenceError as exc:
                self._audit_failure(session_id, exc)

    def _reject_and_terminate(
        self,
        ident: PipeClientIdentity,
        session_id: Optional[int],
        source: Any,
        exc: Exception,
        *,
        reason: str,
        terminate_session: bool = True,
    ) -> None:
        """Durably record a terminal violation, signal it, then close.

        A structured error frame is written so a conforming client learns the
        terminal error code. The server then waits a bounded interval for the
        client to close, discarding (never dispatching) anything it reads, and
        finally disconnects. If the client never reads or closes, the connection
        is still torn down within the bound.

        ``terminate_session=False`` is used for unauthenticated registration
        failures: the connection is closed, but an attacker cannot terminate an
        existing session by guessing its id and sending a bad resume.
        """
        detail = sanitize_diagnostic(exc)
        self._record_rejection(f"{reason}:{detail}")
        try:
            self._audit.append(
                "request_rejected",
                {
                    "session_id": session_id,
                    "request_id": self._best_effort_request_id(source),
                    "reason": detail,
                    "error_code": reason,
                    "terminal": True,
                    "session_terminated": terminate_session,
                    "peer_pid": ident.pid,
                    "peer_sid": ident.user_sid,
                    "logon_session_id": ident.session_id,
                },
            )
        except AuditPersistenceError as audit_exc:
            self._audit_failure(session_id, audit_exc)
        if terminate_session:
            self._terminate_and_audit(session_id, reason)
        self._safe_write_error(source, reason, detail)
        try:
            # Drain/discard any post-violation bytes; never parse-and-dispatch.
            self._server.read_message(timeout_ms=500)
        except Exception:
            pass
        self._server.disconnect()

    # ------------------------------------------------------------------ business ops
    def _handle_op(self, op: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if op == "health.check":
            if payload:
                raise BrokerValidationError("health.check takes an empty payload")
            return {"healthy": True}
        if op == "broker.status":
            if payload:
                raise BrokerValidationError("broker.status takes an empty payload")
            return {
                "handled_count": self.handled_count,
                "rejected_count": len(self.rejected_events),
                "state_dir_name": self.state_dir.name,
                "session_count": self._registry.session_count(),
                "audit_records": self._audit.record_count,
            }
        if op == "test.write":
            if set(payload.keys()) != {"key", "value"}:
                raise BrokerValidationError("test.write requires exactly {'key', 'value'}")
            key, val = payload["key"], payload["value"]
            if not isinstance(key, str) or not _SAFE_KEY_RE.match(key):
                raise BrokerValidationError("Invalid key (path traversal / unsafe chars rejected)")
            if not isinstance(val, str) or len(val) > MAX_VALUE_LEN:
                raise BrokerValidationError("Invalid value")
            self._kv.write(key, val)
            return {"written": True, "key": key}
        if op == "test.read":
            if set(payload.keys()) != {"key"}:
                raise BrokerValidationError("test.read requires exactly {'key'}")
            key = payload["key"]
            if not isinstance(key, str) or not _SAFE_KEY_RE.match(key):
                raise BrokerValidationError("Invalid key")
            found, value = self._kv.read(key)
            return {"found": found, "value": value}
        raise BrokerValidationError(f"Unsupported operation: {op!r}")

    def _dispatch(
        self, parsed: ParsedRequest
    ) -> Tuple[bool, Any, Optional[str], Optional[str]]:
        try:
            result = self._handle_op(parsed.operation, parsed.payload)
            return True, result, None, None
        except KVStateError as exc:
            # KV diagnostics contain keys/paths, never payload values.
            return False, None, "state_corruption", sanitize_diagnostic(exc)
        except BrokerValidationError as exc:
            # Validation messages are value-free by construction; sanitize
            # them anyway to stop untrusted key names becoming log injection.
            return False, None, "validation_error", sanitize_diagnostic(exc)
        except Exception as exc:  # C3 safety net: never kill the serve thread
            # Never serialize an arbitrary exception: it may embed a secret or
            # raw request contents. Keep only the type for diagnosability.
            return False, None, "internal_error", f"internal error ({type(exc).__name__})"

    # ------------------------------------------------------------------ registration
    def _handle_register(
        self, ident: PipeClientIdentity, parsed: ParsedRequest, now: datetime
    ) -> bool:
        payload = parsed.payload
        unknown = set(payload.keys()) - {"bridge_capabilities", "resume_nonce"}
        if unknown:
            self._reject_and_terminate(
                ident,
                parsed.session_id,
                parsed,
                # Do not echo the untrusted key names: they may carry a secret.
                BrokerValidationError(
                    f"register_session payload has {len(unknown)} unknown keys"
                ),
                reason="register_schema",
                terminate_session=False,
            )
            return False
        capabilities = payload.get("bridge_capabilities", {})
        if not isinstance(capabilities, dict):
            self._reject_and_terminate(
                ident,
                parsed.session_id,
                parsed,
                BrokerValidationError("bridge_capabilities must be a JSON object"),
                reason="register_schema",
                terminate_session=False,
            )
            return False
        resume_nonce = payload.get("resume_nonce")
        if resume_nonce is not None and (
            not isinstance(resume_nonce, str) or not resume_nonce
        ):
            self._reject_and_terminate(
                ident,
                parsed.session_id,
                parsed,
                BrokerValidationError("resume_nonce must be a non-empty string"),
                reason="register_schema",
                terminate_session=False,
            )
            return False

        if self._registry.is_globally_seen(parsed.request_id):
            self._reject_and_terminate(
                ident,
                parsed.session_id,
                parsed,
                ReplayViolation("Replay detected: duplicate request id"),
                reason="replay_violation",
                terminate_session=False,
            )
            return False
        existing = self._registry.get(parsed.session_id)
        if existing is None and parsed.sequence_no != 1:
            self._reject_and_terminate(
                ident,
                parsed.session_id,
                parsed,
                SessionViolation(
                    "new session registration must use sequence_no=1"
                ),
                reason="session_violation",
                terminate_session=False,
            )
            return False
        if existing is not None:
            try:
                self._registry.check_replay(
                    session_id=parsed.session_id,
                    request_id=parsed.request_id,
                    sequence_no=parsed.sequence_no,
                    now_epoch=now.timestamp(),
                )
            except (ReplayViolation, SessionViolation) as exc:
                self._reject_and_terminate(
                    ident,
                    parsed.session_id,
                    parsed,
                    exc,
                    reason="session_violation",
                    terminate_session=False,
                )
                return False

        try:
            state, created = self._registry.register(
                session_id=parsed.session_id,
                peer_sid=ident.user_sid,
                logon_session_id=ident.session_id,
                peer_pid=ident.pid,
                resume_nonce=resume_nonce,
                now_epoch=now.timestamp(),
            )
        except SessionViolation as exc:
            self._reject_and_terminate(
                ident,
                parsed.session_id,
                parsed,
                exc,
                reason="session_violation",
                terminate_session=False,
            )
            return False

        try:
            self._audit.append(
                "session_registered",
                _session_registered_record(
                    state,
                    parsed,
                    ident,
                    resumed=not created,
                    # Persist the *post-commit* sequence value. The registration
                    # consumes this sequence, so a session that only registered
                    # can resume correctly after a broker restart.
                    last_seq=parsed.sequence_no,
                ),
            )
        except AuditPersistenceError as exc:
            self._audit_failure(state.session_id, exc)
            return False

        self._registry.commit_registration(
            session_id=state.session_id,
            request_id=parsed.request_id,
            sequence_no=parsed.sequence_no,
            now_epoch=now.timestamp(),
        )
        self._safe_write(
            {
                "protocol_version": BROKER_SCHEMA_VERSION,
                "request_id": parsed.request_id_raw,
                "ok": True,
                "result": {
                    "session_id": state.session_id,
                    "session_nonce": state.nonce,
                    "resumed": not created,
                    "last_seq": state.last_seq,
                },
            }
        )
        return True

    # ------------------------------------------------------------------ serve loop
    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                ident = self._server.accept_and_authenticate(timeout_ms=250)
            except NamedPipeSecurityError as exc:
                if exc.winerr == 0x00000102:  # WAIT_TIMEOUT
                    self._registry.prune(self._now_epoch())
                    continue
                if not self._stop.is_set():
                    self._record_rejection(f"accept:{exc}")
                continue
            except Exception as exc:
                if not self._stop.is_set():
                    self._record_rejection(f"accept:{type(exc).__name__}:{exc}")
                continue

            with self._lock:
                self.authenticated_clients.append(ident)
            self._registry.prune(self._now_epoch())
            bound_session_id: Optional[int] = None
            rejected_frames = 0
            max_rejected = self.pipe_cfg.max_rejected_frames_per_connection
            frame_timeout_s = self.pipe_cfg.frame_timeout_ms / 1000.0

            while not self._stop.is_set():
                # C2: one absolute deadline covers waiting for, and receiving,
                # the complete header+body. A trickle cannot extend it.
                deadline = time.monotonic() + frame_timeout_s
                try:
                    raw_req = self._server.read_message(deadline=deadline)
                except NamedPipeSecurityError as exc:
                    if exc.winerr == 0x00000102:
                        if not self._stop.is_set():
                            self._record_rejection("frame_deadline_exceeded")
                        break
                    self._record_rejection(f"read_err:{exc}")
                    break
                if not isinstance(raw_req, dict):
                    self._record_rejection("read:non_object")
                    self._server.disconnect()
                    break

                now = self._now_fn()
                try:
                    parsed = validate_request_schema(
                        raw_req, now=now, max_skew_seconds=self._max_skew
                    )
                except BrokerValidationError as exc:
                    self._reject_and_terminate(
                        ident,
                        bound_session_id,
                        raw_req,
                        exc,
                        reason="schema_violation",
                    )
                    break

                if parsed.operation not in ALLOWED_BROKER_OPS:
                    self._reject_and_terminate(
                        ident,
                        bound_session_id,
                        parsed,
                        BrokerValidationError("Operation is not allowlisted"),
                        reason="operation_not_allowed",
                    )
                    break

                if parsed.operation == REGISTER_SESSION_OP:
                    if bound_session_id is not None:
                        self._reject_and_terminate(
                            ident,
                            bound_session_id,
                            parsed,
                            SessionViolation("connection is already registered"),
                            reason="session_violation",
                        )
                        break
                    if not self._handle_register(ident, parsed, now):
                        break
                    bound_session_id = parsed.session_id
                    continue

                if bound_session_id is None:
                    self._reject_and_terminate(
                        ident,
                        None,
                        parsed,
                        SessionViolation("register_session must precede business requests"),
                        reason="session_violation",
                    )
                    break
                if parsed.session_id != bound_session_id:
                    self._reject_and_terminate(
                        ident,
                        bound_session_id,
                        parsed,
                        SessionViolation(
                            f"request session_id={parsed.session_id} does not match bound session {bound_session_id}"
                        ),
                        reason="session_violation",
                    )
                    break

                try:
                    self._registry.check_replay(
                        session_id=parsed.session_id,
                        request_id=parsed.request_id,
                        sequence_no=parsed.sequence_no,
                        now_epoch=now.timestamp(),
                    )
                except (ReplayViolation, SessionViolation) as exc:
                    self._reject_and_terminate(
                        ident,
                        parsed.session_id,
                        parsed,
                        exc,
                        reason="replay_violation"
                        if isinstance(exc, ReplayViolation)
                        else "session_violation",
                    )
                    break

                if time.monotonic() > deadline:
                    self._reject_and_terminate(
                        ident,
                        parsed.session_id,
                        parsed,
                        BrokerValidationError(
                            "request processing deadline exceeded"
                        ),
                        reason="deadline_exceeded",
                    )
                    break

                # Durably record acceptance before dispatch. If this fails the
                # request is never executed (at-most-once).
                try:
                    self._audit.append(
                        "request_accepted",
                        {
                            "session_id": parsed.session_id,
                            "request_id": parsed.request_id,
                            "attempt_id": parsed.attempt_id,
                            "sequence_no": parsed.sequence_no,
                            "operation": parsed.operation,
                            "request_timestamp_utc": utc_now_iso(parsed.timestamp_utc),
                            "peer_pid": ident.pid,
                            "peer_sid": ident.user_sid,
                            "logon_session_id": ident.session_id,
                        },
                    )
                except AuditPersistenceError as exc:
                    self._audit_failure(parsed.session_id, exc)
                    break

                self._registry.commit(
                    session_id=parsed.session_id,
                    request_id=parsed.request_id,
                    sequence_no=parsed.sequence_no,
                    now_epoch=now.timestamp(),
                    peer_pid=ident.pid,
                )

                ok, result, error_code, error_message = self._dispatch(parsed)

                try:
                    self._audit.append(
                        "request_completed",
                        {
                            "session_id": parsed.session_id,
                            "request_id": parsed.request_id,
                            "ok": ok,
                            "error_code": error_code,
                        },
                    )
                except AuditPersistenceError as exc:
                    self._audit_failure(parsed.session_id, exc)
                    break

                if ok:
                    with self._lock:
                        self.handled_count += 1
                    if not self._safe_write(
                        {
                            "protocol_version": BROKER_SCHEMA_VERSION,
                            "request_id": parsed.request_id_raw,
                            "ok": True,
                            "result": result,
                        }
                    ):
                        break
                else:
                    if not self._safe_write(
                        {
                            "protocol_version": BROKER_SCHEMA_VERSION,
                            "request_id": parsed.request_id_raw,
                            "ok": False,
                            "error": error_message,
                            "error_code": error_code,
                        }
                    ):
                        break
                    if error_code in (
                        "validation_error",
                        "internal_error",
                        "state_corruption",
                    ):
                        rejected_frames += 1
                        if max_rejected and rejected_frames > max_rejected:
                            self._record_rejection(
                                "rate_limit:too many rejected frames"
                            )
                            self._terminate_and_audit(
                                parsed.session_id, "rate_limit"
                            )
                            break

            self._server.disconnect()
