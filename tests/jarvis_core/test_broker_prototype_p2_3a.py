"""Phase 2.3A/2.3B Gate 1 tests: broker C1 session/replay/audit and C5 server identity.

The native Windows class preserves the Phase 2.3A UIA compatibility test while
adapting the broker calls to the C1 session envelope. Linux-only unit tests cover
the session registry, durable audit chain, strict schema, and the C5 verification
helpers with fake Win32 APIs.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


def _foreground_snapshot() -> dict[str, object]:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = ctypes.c_void_p
    user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
    hwnd = user32.GetForegroundWindow()
    pid = ctypes.c_uint32(0)
    if hwnd:
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return {"hwnd": hex(int(hwnd)) if hwnd else None, "pid": int(pid.value) if hwnd else None}

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.workers.process_supervisor import get_default_process_supervisor
from jarvis_core.workers.protocol import IPC_PROTOCOL_VERSION, WorkerExecuteRequest
from jarvis_core.workers.prototype_p2_3a.broker_prototype import (
    BrokerClientSession,
    BrokerValidationError,
    DisposableBrokerServer,
    JsonKVStore,
    KVStateError,
    MAX_KV_FILE_BYTES,
    _session_registered_record,
    lookup_virtual_service_sid,
)
from jarvis_core.workers.prototype_p2_3a.broker_session import (
    BROKER_SCHEMA_VERSION,
    AuditLog,
    AuditPersistenceError,
    FreshnessViolation,
    ReplayViolation,
    SessionRegistry,
    SessionViolation,
    _nonce_verifier,
    sanitize_diagnostic,
    validate_request_schema,
)
from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
    MAX_JSON_NESTING_DEPTH,
    MAX_PIPE_MESSAGE_BYTES,
    NamedPipeClient,
    NamedPipeSecurityConfig,
    NamedPipeSecurityError,
    NamedPipeServer,
    PipeClientIdentity,
    _overlapped_read_exact,
    _sddl_broad_principal,
    _set_last_error,
    _verify_server_process_identity,
    build_pipe_sddl,
    build_session_pipe_name,
    current_process_identity,
    decode_frame,
    encode_frame,
    read_framed_message,
)
from jarvis_core.workers.windows_restricted_token import (
    SAFE_JOB_UI_RESTRICTIONS,
    RestrictedTokenConfig,
    spawn_restricted_worker_prototype,
)


def _envelope(
    session_id: int,
    operation: str,
    payload: dict,
    *,
    seq: int,
    request_id: str | None = None,
    attempt_id: str | None = None,
    timestamp_utc: str | None = None,
    protocol: str = BROKER_SCHEMA_VERSION,
) -> dict:
    return {
        "protocol_version": protocol,
        "session_id": session_id,
        "attempt_id": attempt_id if attempt_id is not None else str(uuid.uuid4()),
        "request_id": request_id if request_id is not None else str(uuid.uuid4()),
        "sequence_no": seq,
        "timestamp_utc": timestamp_utc
        if timestamp_utc is not None
        else datetime.now(timezone.utc).isoformat(),
        "operation": operation,
        "payload": payload,
    }


def _notepad_window_pids(windows: list[dict]) -> set[int]:
    """Return PIDs of Notepad windows in an observer enumeration snapshot."""
    pids: set[int] = set()
    for w in windows:
        exe_name = str(w.get("executable_name") or "").lower()
        title_str = str(w.get("title") or "")
        if exe_name == "notepad.exe" or title_str.endswith("Notepad"):
            pid = w.get("process_id")
            if pid is not None:
                pids.add(int(pid))
    return pids


def _client(pipe_name: str, ident: PipeClientIdentity) -> NamedPipeClient:
    return NamedPipeClient(
        pipe_name,
        expected_server_sid=ident.user_sid,
        expected_server_exe=ident.image_path,
    )


def _client_retry(
    pipe_name: str, ident: PipeClientIdentity, *, attempts: int = 40, delay: float = 0.05
) -> NamedPipeClient:
    """Connect after a teardown, tolerating the accept-loop re-arm race."""
    last: NamedPipeSecurityError | None = None
    for _ in range(attempts):
        try:
            return _client(pipe_name, ident)
        except NamedPipeSecurityError as exc:
            last = exc
            time.sleep(delay)
    assert last is not None
    raise last


class _FakeServerK32:
    """Minimal fake kernel32 for deterministic C5 server-process tests."""

    def __init__(
        self,
        *,
        lookup_ok: bool = True,
        pid: int = 1234,
        pid_after: int | None = None,
        open_ok: bool = True,
        exit_ok: bool = True,
        exit_code: int = 259,
        creation_time: int = 0x11223344,
        creation_after: int | None = None,
    ) -> None:
        self.lookup_ok = lookup_ok
        self.pid = pid
        self.pid_after = pid_after
        self.open_ok = open_ok
        self.exit_ok = exit_ok
        self.exit_code = exit_code
        self.creation_time = creation_time
        self.creation_after = creation_after
        self.closed: list[int] = []
        self._lookups = 0
        self._time_reads = 0

    def GetNamedPipeServerProcessId(self, handle, out) -> int:
        if not self.lookup_ok:
            return 0
        self._lookups += 1
        value = self.pid
        if self.pid_after is not None and self._lookups > 1:
            value = self.pid_after
        out._obj.value = value
        return 1

    def OpenProcess(self, access, inherit, pid) -> int:
        return 0xABC if self.open_ok else 0

    def GetExitCodeProcess(self, handle, out) -> int:
        if not self.exit_ok:
            return 0
        out._obj.value = self.exit_code
        return 1

    def GetProcessTimes(self, handle, creation, exited, kernel, user) -> int:
        self._time_reads += 1
        value = self.creation_time
        if self.creation_after is not None and self._time_reads > 1:
            value = self.creation_after
        creation._obj.dwLowDateTime = value & 0xFFFFFFFF
        creation._obj.dwHighDateTime = (value >> 32) & 0xFFFFFFFF
        return 1

    def CloseHandle(self, handle) -> int:
        self.closed.append(int(handle))
        return 1


class TestPhase23AUnit(unittest.TestCase):
    def test_notepad_pid_attribution_ignores_unrelated_windows(self) -> None:
        windows = [
            {"process_id": 1, "executable_name": "notepad.exe", "title": "a"},
            {"process_id": 2, "executable_name": "notepad.exe", "title": "b"},
            {"process_id": 3, "executable_name": "chrome.exe", "title": "x"},
            {"process_id": 4, "executable_name": "other.exe", "title": "Untitled - Notepad"},
            {"process_id": 5, "executable_name": "explorer.exe", "title": "Desktop"},
        ]
        self.assertEqual(_notepad_window_pids(windows), {1, 2, 4})

    def test_session_pipe_name_and_sddl_reject_unsafe_inputs(self) -> None:
        with self.assertRaises(NamedPipeSecurityError):
            build_session_pipe_name(0)
        with self.assertRaises(NamedPipeSecurityError):
            build_session_pipe_name(-1)
        with self.assertRaises(NamedPipeSecurityError):
            build_session_pipe_name(1, suffix="../escape")

        name = build_session_pipe_name(1, suffix="proto_1")
        self.assertEqual(name, r"\\.\pipe\OpenJarvisBrokerProto\v1\session_1_proto_1")

        sddl = build_pipe_sddl("S-1-5-80-1-2-3", "S-1-5-21-1-2-3-1002")
        self.assertIn("S-1-5-80-1-2-3", sddl)
        self.assertIn("S-1-5-21-1-2-3-1002", sddl)
        self.assertNotIn("WD", sddl)
        self.assertNotIn("BU", sddl)
        self.assertNotIn("AU", sddl)

        with self.assertRaises(NamedPipeSecurityError):
            build_pipe_sddl("INVALID", "S-1-5-21-1-2-3-1002")

    def test_broad_principal_sddl_rejected(self) -> None:
        broad = (
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-32-546",
            "S-1-5-7",
        )
        for sid in broad:
            with self.subTest(sid=sid):
                with self.assertRaises(NamedPipeSecurityError):
                    build_pipe_sddl("S-1-5-80-1-2-3", sid)
                with self.assertRaises(NamedPipeSecurityError):
                    build_pipe_sddl(sid, "S-1-5-21-1-2-3-1002")

        self.assertEqual(_sddl_broad_principal("D:P(A;;GA;;;WD)"), "WD")
        self.assertEqual(_sddl_broad_principal("D:P(A;;GA;;;S-1-1-0)"), "S-1-1-0")
        self.assertIsNone(
            _sddl_broad_principal("D:P(A;;GA;;;S-1-5-21-1-2-3-1002)")
        )

    def test_framing_bounds_and_malformed_json_rejected(self) -> None:
        with self.assertRaises(NamedPipeSecurityError):
            encode_frame({"a": "x" * (MAX_PIPE_MESSAGE_BYTES + 10)})
        with self.assertRaises(NamedPipeSecurityError):
            decode_frame(b"")
        with self.assertRaises(NamedPipeSecurityError):
            decode_frame(b'{"a":1,"a":2}')
        with self.assertRaises(NamedPipeSecurityError):
            decode_frame(b"[1, 2, 3]")

    # ---------------------------------------------------------------- C6/hygiene
    def test_sanitize_diagnostic_prevents_log_injection(self) -> None:
        raw = "op\n[FAKE ERROR] \x1b[31msecret-value\x1b[0m\tmore" + ("x" * 700)
        out = sanitize_diagnostic(raw)
        self.assertNotIn("\n", out)
        self.assertNotIn("\r", out)
        self.assertNotIn("\t", out)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x0a", out)
        self.assertTrue(out.endswith("...[truncated]"))
        self.assertLessEqual(len(out), 512 + len("...[truncated]"))

    def test_validation_errors_never_echo_untrusted_values(self) -> None:
        now = datetime.now(timezone.utc)
        secret = "TOP-SECRET-REQUEST-VALUE"
        bad = _envelope(
            7,
            "health.check",
            {},
            seq=1,
            request_id=secret,
            timestamp_utc=secret,
        )
        with self.assertRaises(BrokerValidationError) as ctx:
            validate_request_schema(bad, now=now)
        self.assertNotIn(secret, str(ctx.exception))

        extra = _envelope(7, "health.check", {}, seq=1)
        extra["secret_field"] = secret
        with self.assertRaises(BrokerValidationError) as ctx2:
            validate_request_schema(extra, now=now)
        self.assertNotIn(secret, str(ctx2.exception))
        self.assertLessEqual(len(str(ctx2.exception)), 256)

    def test_internal_error_response_does_not_serialize_exception(self) -> None:
        secret = "EXCEPTION-SECRET-VALUE"

        class _FakeBroker:
            def _handle_op(self, op: str, payload: dict) -> dict:
                raise RuntimeError(f"boom {secret}")

        ok, result, code, message = DisposableBrokerServer._dispatch(
            _FakeBroker(), SimpleNamespace(operation="test.read", payload={})
        )
        self.assertFalse(ok)
        self.assertIsNone(result)
        self.assertEqual(code, "internal_error")
        self.assertNotIn(secret, message)
        self.assertEqual(message, "internal error (RuntimeError)")

    def test_session_nonce_is_not_persisted_and_rebuild_can_resume(self) -> None:
        key = b"k" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            registry = SessionRegistry(ttl_seconds=60)
            state, created = registry.register(
                session_id=7,
                peer_sid="S-1-5-21-1",
                logon_session_id=1,
                peer_pid=100,
                resume_nonce=None,
                now_epoch=1000.0,
            )
            self.assertTrue(created)
            self.assertEqual(len(state.nonce_verifier), 64)
            self.assertNotEqual(state.nonce, state.nonce_verifier)
            self.assertEqual(state.nonce_verifier, _nonce_verifier(state.nonce))

            parsed = SimpleNamespace(request_id="aa" * 16, request_id_raw="aa" * 16)
            ident = SimpleNamespace(pid=100, user_sid="S-1-5-21-1", session_id=1)
            audit = AuditLog(Path(tmpdir), key=key)
            audit.append(
                "session_registered",
                _session_registered_record(
                    state, parsed, ident, resumed=False, last_seq=1
                ),
            )
            raw_audit = audit.path.read_text(encoding="utf-8")
            self.assertNotIn(state.nonce, raw_audit)
            self.assertIn("session_nonce_verifier", raw_audit)

            rebuilt = SessionRegistry(ttl_seconds=60)
            rebuilt.rebuild_from_audit(audit.records())
            restored = rebuilt.get(7)
            self.assertIsNotNone(restored)
            assert restored is not None
            self.assertEqual(restored.nonce, "")
            self.assertEqual(restored.nonce_verifier, state.nonce_verifier)

            with self.assertRaises(SessionViolation):
                rebuilt.register(
                    session_id=7,
                    peer_sid="S-1-5-21-1",
                    logon_session_id=1,
                    peer_pid=101,
                    resume_nonce="not-the-nonce",
                    now_epoch=1001.0,
                )
            resumed, created_again = rebuilt.register(
                session_id=7,
                peer_sid="S-1-5-21-1",
                logon_session_id=1,
                peer_pid=101,
                resume_nonce=state.nonce,
                now_epoch=1002.0,
            )
            self.assertFalse(created_again)
            self.assertEqual(resumed.nonce, state.nonce)
            self.assertEqual(resumed.nonce_verifier, state.nonce_verifier)

    # ---------------------------------------------------------------- C1 schema
    def test_request_schema_requires_every_field(self) -> None:
        now = datetime.now(timezone.utc)
        base = _envelope(7, "health.check", {}, seq=1)
        validate_request_schema(base, now=now)
        for field in (
            "protocol_version",
            "session_id",
            "attempt_id",
            "request_id",
            "sequence_no",
            "timestamp_utc",
            "operation",
            "payload",
        ):
            with self.subTest(missing=field):
                broken = dict(base)
                del broken[field]
                with self.assertRaises(BrokerValidationError):
                    validate_request_schema(broken, now=now)
        extra = dict(base)
        extra["unexpected"] = True
        with self.assertRaises(BrokerValidationError):
            validate_request_schema(extra, now=now)

    def test_request_schema_rejects_bad_identity_and_protocol(self) -> None:
        now = datetime.now(timezone.utc)
        cases = [
            {"protocol_version": "1.0"},
            {"session_id": 0},
            {"session_id": True},
            {"session_id": "7"},
            {"request_id": "not-a-uuid"},
            {"attempt_id": "not-a-uuid"},
            {"sequence_no": 0},
            {"sequence_no": -1},
            {"sequence_no": True},
            {"payload": []},
        ]
        for override in cases:
            with self.subTest(override=override):
                req = _envelope(7, "health.check", {}, seq=1)
                req.update(override)
                with self.assertRaises(BrokerValidationError):
                    validate_request_schema(req, now=now)

    def test_request_timestamp_skew_enforced(self) -> None:
        now = datetime.now(timezone.utc)
        for bad_ts in (
            (now - timedelta(hours=1)).isoformat(),
            (now + timedelta(hours=1)).isoformat(),
            now.replace(tzinfo=None).isoformat(),
            "not-a-timestamp",
            "",
        ):
            with self.subTest(ts=bad_ts):
                req = _envelope(7, "health.check", {}, seq=1, timestamp_utc=bad_ts)
                with self.assertRaises(FreshnessViolation):
                    validate_request_schema(req, now=now)

        # A ``Z`` suffix is accepted and normalized.
        z_req = _envelope(
            7,
            "health.check",
            {},
            seq=1,
            timestamp_utc=now.isoformat().replace("+00:00", "Z"),
        )
        validate_request_schema(z_req, now=now)

    # ---------------------------------------------------------------- C1 registry
    def test_session_registry_resume_and_binding(self) -> None:
        registry = SessionRegistry(ttl_seconds=60)
        state, created = registry.register(
            session_id=7,
            peer_sid="S-1-5-21-1-2-3-1001",
            logon_session_id=1,
            peer_pid=100,
            resume_nonce=None,
            now_epoch=1000.0,
        )
        self.assertTrue(created)
        self.assertEqual(len(state.nonce), 32)

        with self.assertRaises(SessionViolation):
            registry.register(
                session_id=7,
                peer_sid="S-1-5-21-1-2-3-1001",
                logon_session_id=1,
                peer_pid=101,
                resume_nonce=None,
                now_epoch=1001.0,
            )
        with self.assertRaises(SessionViolation):
            registry.register(
                session_id=7,
                peer_sid="S-1-5-21-1-2-3-9999",
                logon_session_id=1,
                peer_pid=101,
                resume_nonce=state.nonce,
                now_epoch=1001.0,
            )
        resumed, created2 = registry.register(
            session_id=7,
            peer_sid="S-1-5-21-1-2-3-1001",
            logon_session_id=1,
            peer_pid=101,
            resume_nonce=state.nonce,
            now_epoch=1002.0,
        )
        self.assertFalse(created2)
        self.assertEqual(resumed.nonce, state.nonce)

    def test_session_registry_replay_stale_and_terminated(self) -> None:
        registry = SessionRegistry(ttl_seconds=10)
        state, _ = registry.register(
            session_id=1,
            peer_sid="S-1",
            logon_session_id=1,
            peer_pid=10,
            resume_nonce=None,
            now_epoch=1000.0,
        )
        registry.commit(
            session_id=1,
            request_id="aa" * 16,
            sequence_no=2,
            now_epoch=1000.0,
            peer_pid=10,
        )
        with self.assertRaises(ReplayViolation):
            registry.check_replay(
                session_id=1, request_id="aa" * 16, sequence_no=3, now_epoch=1001.0
            )
        with self.assertRaises(ReplayViolation):
            registry.check_replay(
                session_id=1, request_id="bb" * 16, sequence_no=2, now_epoch=1001.0
            )
        # A sequence gap is rejected even with a fresh request id.
        with self.assertRaises(ReplayViolation):
            registry.check_replay(
                session_id=1, request_id="cc" * 16, sequence_no=4, now_epoch=1001.0
            )
        # Stale session cannot be used.
        with self.assertRaises(SessionViolation):
            registry.check_replay(
                session_id=1, request_id="dd" * 16, sequence_no=3, now_epoch=1011.0
            )
        registry.terminate(1, "test")
        with self.assertRaises(SessionViolation):
            registry.check_replay(
                session_id=1, request_id="ee" * 16, sequence_no=4, now_epoch=1002.0
            )

    def test_stale_session_cannot_resume_even_with_nonce(self) -> None:
        registry = SessionRegistry(ttl_seconds=10)
        state, _ = registry.register(
            session_id=3,
            peer_sid="S-1",
            logon_session_id=1,
            peer_pid=1,
            resume_nonce=None,
            now_epoch=1000.0,
        )
        with self.assertRaises(SessionViolation):
            registry.register(
                session_id=3,
                peer_sid="S-1",
                logon_session_id=1,
                peer_pid=2,
                resume_nonce=state.nonce,
                now_epoch=1011.0,
            )
        persisted = registry.get(3)
        self.assertIsNotNone(persisted)
        assert persisted is not None
        self.assertTrue(persisted.terminated)
        self.assertEqual(persisted.termination_reason, "stale")

    def test_global_replay_detected_across_sessions(self) -> None:
        registry = SessionRegistry(ttl_seconds=60)
        registry.register(
            session_id=1,
            peer_sid="S-1",
            logon_session_id=1,
            peer_pid=1,
            resume_nonce=None,
            now_epoch=1000.0,
        )
        registry.commit(
            session_id=1,
            request_id="aa" * 16,
            sequence_no=1,
            now_epoch=1000.0,
            peer_pid=1,
        )
        registry.register(
            session_id=2,
            peer_sid="S-1",
            logon_session_id=1,
            peer_pid=2,
            resume_nonce=None,
            now_epoch=1000.0,
        )
        with self.assertRaises(ReplayViolation):
            registry.check_replay(
                session_id=2, request_id="aa" * 16, sequence_no=1, now_epoch=1001.0
            )

    def test_replay_sets_are_bounded_and_sessions_prune(self) -> None:
        registry = SessionRegistry(
            ttl_seconds=10, max_seen_per_session=2, max_global_seen=3
        )
        registry.register(
            session_id=1,
            peer_sid="S-1",
            logon_session_id=1,
            peer_pid=1,
            resume_nonce=None,
            now_epoch=1000.0,
        )
        ids = [f"{i:032x}" for i in range(1, 5)]
        for i, rid in enumerate(ids, start=1):
            registry.commit(
                session_id=1,
                request_id=rid,
                sequence_no=i,
                now_epoch=1000.0 + i,
                peer_pid=1,
            )
        state = registry.get(1)
        self.assertIsNotNone(state)
        assert state is not None
        self.assertEqual(len(state.seen_request_ids), 2)
        self.assertNotIn(ids[0], state.seen_request_ids)
        self.assertNotIn(ids[1], state.seen_request_ids)
        self.assertIn(ids[2], state.seen_request_ids)
        self.assertIn(ids[3], state.seen_request_ids)
        # The global set is bounded as well (oldest evicted).
        self.assertFalse(registry.is_globally_seen(ids[0]))
        self.assertTrue(registry.is_globally_seen(ids[3]))

        # Idle sessions are terminated, then pruned on a later sweep.
        registry.prune(1015.0)
        self.assertTrue(state.terminated)
        self.assertEqual(state.termination_reason, "idle_expired")
        registry.prune(1015.0)
        self.assertIsNone(registry.get(1))

    # ---------------------------------------------------------------- C1 audit
    def test_audit_log_integrity_and_tamper_detection(self) -> None:
        key = b"k" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit = AuditLog(Path(tmpdir), key=key)
            audit.append("session_registered", {"session_id": 1})
            audit.append("request_accepted", {"session_id": 1, "request_id": "aa"})
            self.assertEqual(audit.record_count, 2)

            reloaded = AuditLog(Path(tmpdir), key=key)
            self.assertEqual(reloaded.record_count, 2)
            self.assertEqual(reloaded.last_hash, audit.last_hash)

            # Tamper with a field without recomputing the HMAC.
            lines = audit.path.read_text(encoding="utf-8").splitlines()
            record = json.loads(lines[0])
            record["session_id"] = 999
            lines[0] = json.dumps(record, sort_keys=True, separators=(",", ":"))
            audit.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(AuditPersistenceError):
                AuditLog(Path(tmpdir), key=key)

    def test_audit_reconstructs_replay_state(self) -> None:
        key = b"k" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit = AuditLog(Path(tmpdir), key=key)
            audit.append(
                "session_registered",
                {
                    "session_id": 7,
                    "peer_sid": "S-1-5-21-1",
                    "logon_session_id": 2,
                    "session_nonce": "abc123",
                    "resumed": False,
                    "last_seq": 0,
                },
            )
            audit.append(
                "request_accepted",
                {
                    "session_id": 7,
                    "request_id": "aa" * 16,
                    "sequence_no": 1,
                    "operation": "health.check",
                },
            )
            registry = SessionRegistry()
            registry.rebuild_from_audit(audit.records())
            state = registry.get(7)
            self.assertIsNotNone(state)
            assert state is not None
            self.assertEqual(state.last_seq, 1)
            self.assertIn("aa" * 16, state.seen_request_ids)
            with self.assertRaises(ReplayViolation):
                registry.check_replay(
                    session_id=7,
                    request_id="aa" * 16,
                    sequence_no=2,
                    now_epoch=time.time(),
                )

    def test_audit_log_rejects_non_contiguous_audit_seq(self) -> None:
        key = b"k" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit = AuditLog(Path(tmpdir), key=key)
            audit.append("session_registered", {"session_id": 1})
            audit.append("request_accepted", {"session_id": 1})
            lines = audit.path.read_text(encoding="utf-8").splitlines()
            record = json.loads(lines[-1])
            record.pop("record_hash")
            record["audit_seq"] = 99
            canonical = json.dumps(
                record, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            record["record_hash"] = hmac.new(
                key, canonical, hashlib.sha256
            ).hexdigest()
            lines[-1] = json.dumps(record, sort_keys=True, separators=(",", ":"))
            audit.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(AuditPersistenceError):
                AuditLog(Path(tmpdir), key=key)

    def test_audit_persistence_failure_is_raised(self) -> None:
        key = b"k" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit = AuditLog(Path(tmpdir), key=key)
            audit.append("session_registered", {"session_id": 1})
            os.remove(audit.path)
            os.mkdir(audit.path)
            with self.assertRaises(AuditPersistenceError):
                audit.append("request_accepted", {"session_id": 1})

    def test_audit_log_detects_truncation_reorder_and_deletion(self) -> None:
        key = b"k" * 32

        # Clean tail truncation at a record boundary.
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            audit = AuditLog(d, key=key)
            for i in range(3):
                audit.append(
                    "request_accepted",
                    {
                        "session_id": 1,
                        "request_id": f"{i:032x}",
                        "sequence_no": i + 1,
                    },
                )
            lines = audit.path.read_text(encoding="utf-8").splitlines()
            audit.path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            with self.assertRaises(AuditPersistenceError):
                AuditLog(d, key=key)

        # Reordering complete records.
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            audit = AuditLog(d, key=key)
            audit.append("session_registered", {"session_id": 1})
            audit.append("request_accepted", {"session_id": 1, "request_id": "aa" * 16})
            lines = audit.path.read_text(encoding="utf-8").splitlines()
            audit.path.write_text("\n".join([lines[1], lines[0]]) + "\n", encoding="utf-8")
            with self.assertRaises(AuditPersistenceError):
                AuditLog(d, key=key)

        # Full log deletion while the head survives.
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            audit = AuditLog(d, key=key)
            audit.append("session_registered", {"session_id": 1})
            audit.path.unlink()
            with self.assertRaises(AuditPersistenceError):
                AuditLog(d, key=key)

        # Deleting the head while records remain fails closed too.
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            audit = AuditLog(d, key=key)
            audit.append("session_registered", {"session_id": 1})
            (d / "audit_head.json").unlink()
            with self.assertRaises(AuditPersistenceError):
                AuditLog(d, key=key)

    def test_audit_rebuild_preserves_registration_sequence(self) -> None:
        key = b"k" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit = AuditLog(Path(tmpdir), key=key)
            audit.append(
                "session_registered",
                {
                    "session_id": 7,
                    "request_id": "11" * 16,
                    "peer_sid": "S-1-5-21-1",
                    "logon_session_id": 1,
                    "session_nonce": "n",
                    "resumed": False,
                    "last_seq": 1,
                },
            )
            registry = SessionRegistry(ttl_seconds=60)
            registry.rebuild_from_audit(audit.records())
            state = registry.get(7)
            self.assertIsNotNone(state)
            assert state is not None
            self.assertEqual(state.last_seq, 1)
            self.assertTrue(registry.is_globally_seen("11" * 16))
            with self.assertRaises(ReplayViolation):
                registry.check_replay(
                    session_id=7,
                    request_id="11" * 16,
                    sequence_no=2,
                    now_epoch=time.time(),
                )
            # A legitimate resume at the next sequence is accepted.
            registry.check_replay(
                session_id=7,
                request_id="22" * 16,
                sequence_no=2,
                now_epoch=time.time(),
            )

    def test_audit_rebuild_rejects_invalid_registration_sequence(self) -> None:
        key = b"k" * 32
        with tempfile.TemporaryDirectory() as tmpdir:
            audit = AuditLog(Path(tmpdir), key=key)
            audit.append(
                "session_registered",
                {"session_id": 9, "request_id": "33" * 16, "last_seq": "one"},
            )
            registry = SessionRegistry()
            with self.assertRaises(AuditPersistenceError):
                registry.rebuild_from_audit(audit.records())

    def test_decode_frame_rejects_deep_nesting_without_recursionerror(self) -> None:
        for depth in (MAX_JSON_NESTING_DEPTH + 1, 20_000):
            with self.subTest(depth=depth):
                body = b'{"a":' * depth + b"0" + b"}" * depth
                with self.assertRaises(NamedPipeSecurityError) as ctx:
                    decode_frame(body)
                self.assertIn("nesting", str(ctx.exception))

        ok = b'{"a":{"b":[1,2,{"c":3}]}}'
        self.assertEqual(decode_frame(ok)["a"]["b"][2]["c"], 3)

    def test_absolute_frame_deadline_is_not_extended_by_trickle(self) -> None:
        clock = {"now": 100.0}

        class _TrickleK32:
            def __init__(self) -> None:
                self.cancelled = 0

            def CreateEventW(self, *args):
                return 1

            def CloseHandle(self, handle):
                return 1

            def ReadFile(self, handle, buf, nbytes, got, ov):
                _set_last_error(997)  # ERROR_IO_PENDING
                return 0

            def WaitForSingleObject(self, event, ms):
                clock["now"] += ms / 1000.0
                return 0x00000102  # WAIT_TIMEOUT

            def CancelIoEx(self, handle, ov):
                self.cancelled += 1
                return 1

        fake = _TrickleK32()
        start = clock["now"]
        with patch(
            "jarvis_core.workers.prototype_p2_3a.named_pipe_ipc.time.monotonic",
            side_effect=lambda: clock["now"],
        ), patch(
            "jarvis_core.workers.prototype_p2_3a.named_pipe_ipc._last_error",
            return_value=997,
        ):
            with self.assertRaises(NamedPipeSecurityError) as ctx:
                _overlapped_read_exact(fake, 0x1, 100, timeout_ms=500)
        self.assertIn("deadline", str(ctx.exception))
        self.assertLessEqual(clock["now"] - start, 0.500001)
        self.assertEqual(fake.cancelled, 1)

    def test_frame_header_and_body_share_one_deadline(self) -> None:
        clock = {"now": 200.0}

        class _HeaderThenTrickleK32:
            def __init__(self) -> None:
                self.cancelled = 0

            def CreateEventW(self, *args):
                return 1

            def CloseHandle(self, handle):
                return 1

            def ReadFile(self, handle, buf, nbytes, got, ov):
                if nbytes == 4:
                    ctypes.memmove(buf, struct.pack(">I", 10), 4)
                    got._obj.value = 4
                    return 1
                _set_last_error(997)
                return 0

            def WaitForSingleObject(self, event, ms):
                clock["now"] += ms / 1000.0
                return 0x00000102

            def CancelIoEx(self, handle, ov):
                self.cancelled += 1
                return 1

        fake = _HeaderThenTrickleK32()
        start = clock["now"]
        with patch(
            "jarvis_core.workers.prototype_p2_3a.named_pipe_ipc.time.monotonic",
            side_effect=lambda: clock["now"],
        ), patch(
            "jarvis_core.workers.prototype_p2_3a.named_pipe_ipc._last_error",
            return_value=997,
        ):
            with self.assertRaises(NamedPipeSecurityError) as ctx:
                read_framed_message(fake, 0x1, max_bytes=1024, timeout_ms=300)
        self.assertIn("deadline", str(ctx.exception))
        self.assertLessEqual(clock["now"] - start, 0.300001)
        self.assertGreaterEqual(fake.cancelled, 1)

    def test_accept_and_authenticate_disconnects_on_auth_failure(self) -> None:
        cfg = NamedPipeSecurityConfig(
            pipe_name=r"\\.\pipe\openjarvis-fake",
            server_sid="S-1-5-21-1-2-3-1001",
            allowed_client_sid="S-1-5-21-1-2-3-1002",
            expected_session_id=1,
        )
        calls = {"disconnect": 0}

        class _K32:
            def CreateEventW(self, *args):
                return 1

            def CloseHandle(self, handle):
                return 1

            def ConnectNamedPipe(self, handle, ov):
                return 1  # already connected

            def DisconnectNamedPipe(self, handle):
                calls["disconnect"] += 1
                return 1

        server = NamedPipeServer.__new__(NamedPipeServer)
        server._k32 = _K32()
        server._a32 = object()
        server.cfg = cfg
        server._handle = 0x123
        with patch.object(
            NamedPipeServer,
            "_authenticate_connected_client",
            side_effect=NamedPipeSecurityError("simulated auth failure"),
        ):
            with self.assertRaises(NamedPipeSecurityError):
                server.accept_and_authenticate(timeout_ms=100)
        self.assertEqual(calls["disconnect"], 1)

    def test_security_config_validates_all_fields(self) -> None:
        good = dict(
            pipe_name=r"\\.\pipe\openjarvis-test",
            server_sid="S-1-5-21-1-2-3-1001",
            allowed_client_sid="S-1-5-21-1-2-3-1002",
            expected_session_id=1,
        )
        NamedPipeSecurityConfig(**good)
        bads = [
            {"pipe_name": ""},
            {"server_sid": "not-a-sid"},
            {"server_sid": "S-1-1-0"},
            {"allowed_client_sid": "S-1-5-11"},
            {"expected_session_id": 0},
            {"expected_session_id": True},
            {"max_message_bytes": 0},
            {"max_message_bytes": MAX_PIPE_MESSAGE_BYTES + 1},
            {"io_timeout_ms": 0},
            {"frame_timeout_ms": 0},
            {"max_json_nesting_depth": 0},
            {"max_json_nesting_depth": MAX_JSON_NESTING_DEPTH + 1},
            {"max_rejected_frames_per_connection": -1},
            {"allowed_client_exe": ""},
        ]
        for override in bads:
            with self.subTest(override=override):
                with self.assertRaises(NamedPipeSecurityError):
                    NamedPipeSecurityConfig(**{**good, **override})

    def test_kv_store_rejects_corrupt_state_and_persists(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "kv_store.json"
            kv = JsonKVStore(path)
            self.assertEqual(kv.read("k"), (False, None))
            kv.write("k", "v")
            self.assertEqual(kv.read("k"), (True, "v"))
            self.assertFalse(path.with_name(path.name + ".tmp").exists())

            for payload in (
                b"{",
                b'["x"]',
                b'{"k":1}',
                b'{"k":"v","k":"w"}',
                b"\xff\xfe",
            ):
                with self.subTest(payload=payload):
                    path.write_bytes(payload)
                    with self.assertRaises(KVStateError):
                        kv.read("k")
                    with self.assertRaises(KVStateError):
                        kv.write("k", "v")

            path.write_bytes(b"x" * (MAX_KV_FILE_BYTES + 1))
            with self.assertRaises(KVStateError):
                kv.read("k")

    def test_kv_store_write_failure_is_kvstateerror(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            kv = JsonKVStore(Path(tmpdir) / "kv_store.json")
            with patch(
                "jarvis_core.workers.prototype_p2_3a.broker_prototype.os.replace",
                side_effect=OSError("disk full"),
            ):
                with self.assertRaises(KVStateError):
                    kv.write("k", "v")

    def test_kv_error_diagnostics_do_not_echo_secret_values(self) -> None:
        secret = "SECRET-KV-PAYLOAD"
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "kv_store.json"
            kv = JsonKVStore(path)
            kv.write("k", secret)
            path.write_text('{"k":12345}', encoding="utf-8")
            with self.assertRaises(KVStateError) as ctx:
                kv.read("k")
            self.assertNotIn(secret, str(ctx.exception))
            self.assertNotIn("12345", str(ctx.exception))

    # ---------------------------------------------------------------- C5 client
    def test_client_requires_server_sid_and_exe(self) -> None:
        with self.assertRaises(NamedPipeSecurityError):
            NamedPipeClient(r"\\.\pipe\does-not-matter")
        with self.assertRaises(NamedPipeSecurityError):
            NamedPipeClient(
                r"\\.\pipe\does-not-matter",
                expected_server_sid="not-a-sid",
                expected_server_exe="x",
            )
        with self.assertRaises(NamedPipeSecurityError):
            NamedPipeClient(
                r"\\.\pipe\does-not-matter", expected_server_sid="S-1-5-18"
            )
        with self.assertRaises(NamedPipeSecurityError):
            NamedPipeClient(
                r"\\.\pipe\does-not-matter",
                expected_server_sid="S-1-5-18",
                expected_server_exe="",
            )
        for broad in ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-7"):
            with self.subTest(broad=broad):
                with self.assertRaises(NamedPipeSecurityError):
                    NamedPipeClient(
                        r"\\.\pipe\does-not-matter",
                        expected_server_sid=broad,
                        expected_server_exe=r"C:\broker\broker.exe",
                    )

    def test_server_process_identity_failures(self) -> None:
        good_ident = PipeClientIdentity(
            pid=1234,
            session_id=0,
            user_sid="S-1-5-21-1-2-3-1001",
            integrity_rid=0,
            image_path=r"C:\broker\broker.exe",
        )
        target = "jarvis_core.workers.prototype_p2_3a.named_pipe_ipc._inspect_process_identity"

        cases = [
            ("lookup failure", _FakeServerK32(lookup_ok=False), "GetNamedPipeServerProcessId", False),
            ("pid zero", _FakeServerK32(pid=0), "pid=0", False),
            ("open failure", _FakeServerK32(open_ok=False), "OpenProcess failed", False),
            ("exit query failure", _FakeServerK32(exit_ok=False), "GetExitCodeProcess", True),
            ("terminated", _FakeServerK32(exit_code=1), "terminated during verification", True),
        ]
        for label, fake, expected, opened in cases:
            with self.subTest(case=label):
                with patch(target, return_value=good_ident):
                    with self.assertRaises(NamedPipeSecurityError) as ctx:
                        _verify_server_process_identity(
                            fake,
                            object(),
                            0x123,
                            "S-1-5-21-1-2-3-1001",
                            r"C:\broker\broker.exe",
                        )
                self.assertIn(expected, str(ctx.exception))
                self.assertEqual(fake.closed, [0xABC] if opened else [])

        with self.subTest(case="sid mismatch"):
            fake = _FakeServerK32()
            with patch(target, return_value=good_ident):
                with self.assertRaises(NamedPipeSecurityError) as ctx:
                    _verify_server_process_identity(
                        fake,
                        object(),
                        0x123,
                        "S-1-5-18",
                        r"C:\broker\broker.exe",
                    )
            self.assertIn("SID mismatch", str(ctx.exception))
            self.assertEqual(fake.closed, [0xABC])

        with self.subTest(case="image mismatch"):
            fake = _FakeServerK32()
            with patch(target, return_value=good_ident):
                with self.assertRaises(NamedPipeSecurityError) as ctx:
                    _verify_server_process_identity(
                        fake,
                        object(),
                        0x123,
                        "S-1-5-21-1-2-3-1001",
                        r"C:\attacker\squatter.exe",
                    )
            self.assertIn("image mismatch", str(ctx.exception))
            self.assertEqual(fake.closed, [0xABC])

        with self.subTest(case="inspection exception"):
            fake = _FakeServerK32()
            with patch(target, side_effect=NamedPipeSecurityError("token query failed")):
                with self.assertRaises(NamedPipeSecurityError) as ctx:
                    _verify_server_process_identity(
                        fake,
                        object(),
                        0x123,
                        "S-1-5-21-1-2-3-1001",
                        r"C:\broker\broker.exe",
                    )
            self.assertIn("token query failed", str(ctx.exception))
            self.assertEqual(fake.closed, [0xABC])

        with self.subTest(case="pid reused during verification"):
            fake = _FakeServerK32(pid=1234, creation_after=0x55667788)
            with patch(target, return_value=good_ident):
                with self.assertRaises(NamedPipeSecurityError) as ctx:
                    _verify_server_process_identity(
                        fake,
                        object(),
                        0x123,
                        "S-1-5-21-1-2-3-1001",
                        r"C:\broker\broker.exe",
                    )
            self.assertIn("PID was reused", str(ctx.exception))
            self.assertEqual(fake.closed, [0xABC, 0xABC])

        with self.subTest(case="success"):
            fake = _FakeServerK32()
            with patch(target, return_value=good_ident):
                ident = _verify_server_process_identity(
                    fake,
                    object(),
                    0x123,
                    "S-1-5-21-1-2-3-1001",
                    r"C:\broker\broker.exe",
                )
            self.assertEqual(ident.image_path, r"C:\broker\broker.exe")
            self.assertEqual(fake.closed, [0xABC, 0xABC])


@unittest.skipUnless(sys.platform == "win32", "Native Windows Phase 2.3A/2.3B tests")
class TestPhase23ABrokerNative(unittest.TestCase):
    def test_virtual_service_sid_deterministic_lookup(self) -> None:
        sid = lookup_virtual_service_sid(r"NT SERVICE\OpenJarvisBroker")
        self.assertTrue(sid.startswith("S-1-5-80-"), msg=f"Unexpected virtual service SID: {sid}")

    def test_authorized_pipe_roundtrip_and_repeated_stability(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"auth_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
            allowed_client_exe=ident.image_path,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(
                cfg, Path(tmpdir) / "broker_state", audit_key=b"k" * 32
            )
            broker.start()
            try:
                for cycle in range(3):
                    client = _client(pipe_name, ident)
                    try:
                        session = BrokerClientSession(
                            client, session_id=ident.session_id + cycle
                        )
                        reg = session.register()
                        self.assertTrue(reg["ok"], msg=reg)
                        self.assertIn("session_nonce", reg["result"])

                        r1 = session.request("health.check", {})
                        self.assertTrue(r1["ok"], msg=r1)
                        self.assertEqual(r1["result"], {"healthy": True})

                        r2 = session.request(
                            "test.write", {"key": "k1", "value": f"v-{cycle}"}
                        )
                        self.assertTrue(r2["ok"], msg=r2)

                        r3 = session.request("test.read", {"key": "k1"})
                        self.assertTrue(r3["ok"], msg=r3)
                        self.assertEqual(r3["result"]["value"], f"v-{cycle}")

                        r4 = session.request("broker.status", {})
                        self.assertTrue(r4["ok"], msg=r4)
                    finally:
                        client.close()
                self.assertEqual(len(broker.authenticated_clients), 3)
            finally:
                broker.stop()

    def test_durable_audit_and_replay_survive_broker_restart(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"dur_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            state = Path(tmpdir) / "broker_state"
            key = b"k" * 32
            broker1 = DisposableBrokerServer(cfg, state, audit_key=key)
            broker1.start()
            client1 = _client(pipe_name, ident)
            session1 = BrokerClientSession(client1, session_id=ident.session_id)
            try:
                self.assertTrue(session1.register()["ok"])
                nonce = session1.nonce
                self.assertIsNotNone(nonce)
                rid = str(uuid.uuid4())
                r1 = client1.request(
                    session1._envelope(
                        "test.write", {"key": "k", "value": "v"}, request_id=rid
                    )
                )
                self.assertTrue(r1["ok"], msg=r1)
                last_seq = session1._seq
            finally:
                client1.close()
                broker1.stop()
            records_before = broker1._audit.record_count
            self.assertGreater(records_before, 0)

            broker2 = DisposableBrokerServer(cfg, state, audit_key=key)
            broker2.start()
            client2 = _client(pipe_name, ident)
            session2 = BrokerClientSession(
                client2, session_id=ident.session_id, start_seq=last_seq
            )
            try:
                reg2 = session2.register(resume_nonce=nonce)
                self.assertTrue(reg2["ok"], msg=reg2)
                self.assertTrue(reg2["result"]["resumed"])
                replay = session2._envelope("health.check", {}, request_id=rid)
                r2 = client2.request(replay)
                self.assertFalse(r2["ok"], msg=r2)
                self.assertEqual(r2["error_code"], "replay_violation")
                self.assertEqual(broker2.handled_count, 0)
                self.assertTrue(
                    any(
                        "replay_violation" in ev
                        for ev in list(broker2.rejected_events)
                    ),
                    msg=list(broker2.rejected_events),
                )
                self.assertGreaterEqual(broker2._audit.record_count, records_before)
            finally:
                client2.close()
                broker2.stop()

    def test_session_nonce_is_not_written_to_audit_log(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"hyg_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            state = Path(tmpdir) / "broker_state"
            broker = DisposableBrokerServer(cfg, state, audit_key=b"k" * 32)
            broker.start()
            client = _client(pipe_name, ident)
            try:
                session = BrokerClientSession(client, session_id=ident.session_id)
                resp = session.register()
                self.assertTrue(resp["ok"], msg=resp)
                nonce = session.nonce
                self.assertTrue(nonce)
            finally:
                client.close()
                broker.stop()
            raw = (state / "audit_log.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(nonce, raw)
            self.assertIn("session_nonce_verifier", raw)
            self.assertNotIn("session_nonce\":", raw)

    def test_rejection_diagnostics_do_not_leak_request_secrets(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"sec_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        secret = "LEAK-ME-NOT-" + uuid.uuid4().hex
        with tempfile.TemporaryDirectory() as tmpdir:
            state = Path(tmpdir) / "broker_state"
            broker = DisposableBrokerServer(cfg, state, audit_key=b"k" * 32)
            broker.start()
            client = _client(pipe_name, ident)
            try:
                session = BrokerClientSession(client, session_id=ident.session_id)
                self.assertTrue(session.register()["ok"])
                # Malformed operation name and an extra secret-bearing key must
                # never appear in audit records or in-memory diagnostics.
                bad = session._envelope("not.allowlisted", {})
                bad[secret] = secret
                resp = client.request(bad)
                self.assertFalse(resp["ok"])
                self.assertEqual(resp["error_code"], "schema_violation")
                self.assertNotIn(secret, str(resp))
            finally:
                client.close()
                broker.stop()
            raw = (state / "audit_log.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(secret, raw)
            for ev in list(broker.rejected_events):
                self.assertNotIn(secret, ev)

    def test_pipe_squatting_and_identity_rejections(self) -> None:
        ident = current_process_identity()

        # 1. Pipe squatting prevented by FILE_FLAG_FIRST_PIPE_INSTANCE
        sq_pipe = build_session_pipe_name(ident.session_id, suffix=f"sq_{uuid.uuid4().hex[:8]}")
        sq_cfg = NamedPipeSecurityConfig(
            pipe_name=sq_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        srv1 = NamedPipeServer(sq_cfg, first_instance=True)
        try:
            with self.assertRaises(NamedPipeSecurityError):
                NamedPipeServer(sq_cfg, first_instance=True)
        finally:
            srv1.close()

        # 2. Wrong session rejected
        ws_pipe = build_session_pipe_name(ident.session_id, suffix=f"ws_{uuid.uuid4().hex[:8]}")
        ws_cfg = NamedPipeSecurityConfig(
            pipe_name=ws_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id + 99,
        )
        broker_ws = DisposableBrokerServer(ws_cfg, Path(tempfile.mkdtemp()) / "ws")
        broker_ws.start()
        try:
            with self.assertRaises(NamedPipeSecurityError):
                c = _client(ws_pipe, ident)
                try:
                    c.request(
                        _envelope(ident.session_id, "health.check", {}, seq=1),
                        timeout_ms=1000,
                    )
                finally:
                    c.close()
        finally:
            broker_ws.stop()

        # 3. Unauthorized SID denied by the server-side token check
        sid_pipe = build_session_pipe_name(ident.session_id, suffix=f"sid_{uuid.uuid4().hex[:8]}")
        sid_cfg = NamedPipeSecurityConfig(
            pipe_name=sid_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid="S-1-5-32-544",
            expected_session_id=ident.session_id,
        )
        srv_sid = NamedPipeServer(sid_cfg, first_instance=True)
        try:
            import threading

            err_box: list[Exception] = []

            def _accept() -> None:
                try:
                    srv_sid.accept_and_authenticate(timeout_ms=2000)
                except Exception as exc:
                    err_box.append(exc)

            t = threading.Thread(target=_accept, daemon=True)
            t.start()
            c2 = None
            try:
                c2 = _client(sid_pipe, ident)
            except NamedPipeSecurityError:
                # Fail-closed at connect time is also acceptable; the server-side
                # rejection is asserted below.
                pass
            t.join(timeout=3.0)
            if c2 is not None:
                c2.close()
            self.assertEqual(len(err_box), 1)
            self.assertIsInstance(err_box[0], NamedPipeSecurityError)
            self.assertIn("Unauthorized client SID", str(err_box[0]))
        finally:
            srv_sid.close()

        # 4. Unauthorized client executable path rejected
        exe_pipe = build_session_pipe_name(ident.session_id, suffix=f"exe_{uuid.uuid4().hex[:8]}")
        exe_cfg = NamedPipeSecurityConfig(
            pipe_name=exe_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
            allowed_client_exe=r"C:\NonExistent\authorized_bridge.exe",
        )
        broker_exe = DisposableBrokerServer(exe_cfg, Path(tempfile.mkdtemp()) / "exe")
        broker_exe.start()
        try:
            with self.assertRaises(NamedPipeSecurityError):
                c3 = _client(exe_pipe, ident)
                try:
                    c3.request(
                        _envelope(ident.session_id, "health.check", {}, seq=1),
                        timeout_ms=1000,
                    )
                finally:
                    c3.close()
        finally:
            broker_exe.stop()

        # 5. Client rejects server owner mismatch
        own_pipe = build_session_pipe_name(ident.session_id, suffix=f"own_{uuid.uuid4().hex[:8]}")
        own_cfg = NamedPipeSecurityConfig(
            pipe_name=own_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        srv_own = NamedPipeServer(own_cfg, first_instance=True)
        try:
            with self.assertRaises(NamedPipeSecurityError) as ctx:
                NamedPipeClient(
                    own_pipe,
                    expected_server_sid="S-1-5-18",
                    expected_server_exe=ident.image_path,
                )
            self.assertIn("owner mismatch", str(ctx.exception))
        finally:
            srv_own.close()

        # 6. Client rejects server image mismatch
        img_pipe = build_session_pipe_name(ident.session_id, suffix=f"img_{uuid.uuid4().hex[:8]}")
        img_cfg = NamedPipeSecurityConfig(
            pipe_name=img_pipe,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        srv_img = NamedPipeServer(img_cfg, first_instance=True)
        try:
            with self.assertRaises(NamedPipeSecurityError) as ctx:
                NamedPipeClient(
                    img_pipe,
                    expected_server_sid=ident.user_sid,
                    expected_server_exe=r"C:\NonExistent\broker.exe",
                )
            self.assertIn("image mismatch", str(ctx.exception))
        finally:
            srv_img.close()

    def test_attacker_first_pipe_squatting_is_detected(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(
            ident.session_id, suffix=f"atk_{uuid.uuid4().hex[:8]}"
        )
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        script = (
            "import sys, time\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import "
            "NamedPipeServer, NamedPipeSecurityConfig\n"
            "cfg = NamedPipeSecurityConfig(pipe_name=sys.argv[2], "
            "server_sid=sys.argv[3], allowed_client_sid=sys.argv[4], "
            "expected_session_id=int(sys.argv[5]))\n"
            "srv = NamedPipeServer(cfg, first_instance=True)\n"
            "print('READY', flush=True)\n"
            "time.sleep(15)\n"
            "srv.close()\n"
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                script,
                str(SRC_ROOT),
                pipe_name,
                ident.user_sid,
                ident.user_sid,
                str(ident.session_id),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = proc.stdout.readline().strip() if proc.stdout else ""
            self.assertEqual(line, "READY", msg=f"squatter failed to start: {proc.stderr}")
            # The legitimate broker must fail closed rather than attach.
            with self.assertRaises(NamedPipeSecurityError):
                NamedPipeServer(cfg, first_instance=True)
            # The client must reject the squatter. In production the broker runs
            # under a distinct Virtual Service Account SID, so a user-level
            # squatter cannot satisfy the expected server identity even though
            # it runs as the same interactive user. (In this disposable
            # prototype both processes share python.exe, so the service SID,
            # not the image path, is the discriminator; see Gate 1 limitations.)
            with self.assertRaises(NamedPipeSecurityError) as ctx:
                NamedPipeClient(
                    pipe_name,
                    expected_server_sid="S-1-5-80-0-0-0-1",
                    expected_server_exe=ident.image_path,
                )
            self.assertIn("owner mismatch", str(ctx.exception))
        finally:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
                else:
                    proc.wait(timeout=1.0)
            finally:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        stream.close()

    def test_replay_and_abuse_rejected_terminally(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"ab_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(
                cfg, Path(tmpdir) / "broker_state", audit_key=b"k" * 32
            )
            broker.start()
            try:
                # Duplicate request_id terminates the session with a structured
                # replay error; the server durably records the rejection.
                client = _client(pipe_name, ident)
                session = BrokerClientSession(client, session_id=ident.session_id)
                try:
                    self.assertTrue(session.register()["ok"])
                    rid = str(uuid.uuid4())
                    first = client.request(
                        session._envelope("health.check", {}, request_id=rid)
                    )
                    self.assertTrue(first["ok"], msg=first)
                    replay = client.request(
                        session._envelope("health.check", {}, request_id=rid)
                    )
                    self.assertFalse(replay["ok"], msg=replay)
                    self.assertEqual(replay["error_code"], "replay_violation")
                    self.assertEqual(broker.handled_count, 1)
                    self.assertTrue(
                        any(
                            "replay_violation" in ev
                            for ev in list(broker.rejected_events)
                        ),
                        msg=list(broker.rejected_events),
                    )
                    with self.assertRaises(NamedPipeSecurityError):
                        client.request(session._envelope("health.check", {}))
                finally:
                    client.close()

                # Non-contiguous sequence terminates the session.
                client = _client(pipe_name, ident)
                session = BrokerClientSession(
                    client, session_id=ident.session_id + 1
                )
                try:
                    self.assertTrue(session.register()["ok"])
                    self.assertTrue(
                        client.request(
                            _envelope(ident.session_id + 1, "health.check", {}, seq=2)
                        )["ok"]
                    )
                    bad = client.request(
                        _envelope(ident.session_id + 1, "health.check", {}, seq=4)
                    )
                    self.assertFalse(bad["ok"], msg=bad)
                    self.assertEqual(bad["error_code"], "replay_violation")
                    self.assertTrue(
                        any(
                            "replay_violation" in ev
                            for ev in list(broker.rejected_events)
                        ),
                        msg=list(broker.rejected_events),
                    )
                finally:
                    client.close()

                # Business request before registration is rejected with a
                # structured session error, then the connection closes.
                client = _client(pipe_name, ident)
                try:
                    early = client.request(
                        _envelope(ident.session_id + 2, "health.check", {}, seq=1),
                        timeout_ms=2000,
                    )
                    self.assertFalse(early["ok"], msg=early)
                    self.assertEqual(early["error_code"], "session_violation")
                    with self.assertRaises(NamedPipeSecurityError):
                        client.request(
                            _envelope(ident.session_id + 2, "health.check", {}, seq=2),
                            timeout_ms=1000,
                        )
                finally:
                    client.close()

                # Oversized raw frame disconnects cleanly.
                client = _client(pipe_name, ident)
                session = BrokerClientSession(
                    client, session_id=ident.session_id + 3
                )
                try:
                    self.assertTrue(session.register()["ok"])
                    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
                        _overlapped_write_all,
                    )

                    _overlapped_write_all(
                        k32,
                        client._handle,
                        struct.pack(">I", MAX_PIPE_MESSAGE_BYTES + 1),
                        1000,
                    )
                    with self.assertRaises(NamedPipeSecurityError):
                        client.request(
                            session._envelope("health.check", {}), timeout_ms=1000
                        )
                finally:
                    client.close()

                # Payload validation error is non-terminal and audited.
                client = _client(pipe_name, ident)
                session = BrokerClientSession(
                    client, session_id=ident.session_id + 4
                )
                try:
                    self.assertTrue(session.register()["ok"])
                    trav = session.request(
                        "test.write", {"key": "../evil", "value": "x"}
                    )
                    self.assertFalse(trav["ok"], msg=trav)
                    self.assertEqual(trav["error_code"], "validation_error")
                    self.assertTrue(session.request("health.check", {})["ok"])
                finally:
                    client.close()
            finally:
                broker.stop()

    def test_audit_failure_fails_closed(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"aud_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(
                cfg, Path(tmpdir) / "broker_state", audit_key=b"k" * 32
            )
            broker.start()
            client = _client(pipe_name, ident)
            session = BrokerClientSession(client, session_id=ident.session_id)
            try:
                self.assertTrue(session.register()["ok"])

                def _boom(*args, **kwargs):
                    raise AuditPersistenceError("simulated disk failure")

                broker._audit.append = _boom  # type: ignore[assignment]
                with self.assertRaises(NamedPipeSecurityError):
                    session.request("health.check", {})
                self.assertEqual(broker.handled_count, 0)
            finally:
                client.close()
                broker.stop()

    def test_disposable_acl_denial_and_broker_crash_recovery(self) -> None:
        ident = current_process_identity()
        with tempfile.TemporaryDirectory() as tmpdir:
            protected = Path(tmpdir) / "broker_only"
            protected.mkdir()
            secret_file = protected / "disposable_secret.db"
            secret_file.write_text("broker-only-data", encoding="utf-8")

            subprocess.run(
                ["icacls", str(secret_file), "/deny", f"*{ident.user_sid}:(RD,WD,AD)"],
                check=True,
                capture_output=True,
            )
            try:
                with self.assertRaises(PermissionError) as ctx_r:
                    secret_file.read_text(encoding="utf-8")
                self.assertEqual(ctx_r.exception.errno, errno.EACCES)
                with self.assertRaises(PermissionError) as ctx_w:
                    secret_file.write_text("tampered", encoding="utf-8")
                self.assertEqual(ctx_w.exception.errno, errno.EACCES)
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.CreateFileW.restype = ctypes.c_void_p
                h_denied = k32.CreateFileW(str(secret_file), 0x80000000, 0, None, 3, 0, None)
                self.assertEqual(h_denied, ctypes.c_void_p(-1).value)
                self.assertEqual(ctypes.get_last_error(), 5)
            finally:
                subprocess.run(
                    ["icacls", str(secret_file), "/remove:d", f"*{ident.user_sid}"],
                    check=True,
                    capture_output=True,
                )

        # Broker crash simulation -> client fails closed
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"cr_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(
                cfg, Path(tmpdir) / "broker_cr", audit_key=b"k" * 32
            )
            broker.start()
            client = _client(pipe_name, ident)
            session = BrokerClientSession(client, session_id=ident.session_id)
            try:
                self.assertTrue(session.register()["ok"])
                self.assertTrue(session.request("health.check", {})["ok"])
                broker.stop()
                with self.assertRaises(NamedPipeSecurityError):
                    session.request("health.check", {})
            finally:
                client.close()

    def test_frame_deadline_tears_down_and_allows_reconnect(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(
            ident.session_id, suffix=f"dl_{uuid.uuid4().hex[:8]}"
        )
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
            frame_timeout_ms=700,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(
                cfg, Path(tmpdir) / "deadline", audit_key=b"k" * 32
            )
            broker.start()
            try:
                # 1. Idle authenticated connection is closed after the deadline.
                client = _client(pipe_name, ident)
                session = BrokerClientSession(client, session_id=ident.session_id)
                try:
                    self.assertTrue(session.register()["ok"])
                    time.sleep(1.2)  # > frame_timeout_ms
                    with self.assertRaises(NamedPipeSecurityError):
                        client.request(
                            session._envelope("health.check", {}), timeout_ms=1500
                        )
                finally:
                    client.close()
                self.assertTrue(
                    any("frame_deadline_exceeded" in ev for ev in broker.rejected_events),
                    msg=list(broker.rejected_events),
                )

                # 2. Partial header (2 of 4 bytes) also hits the same deadline.
                client2 = _client_retry(pipe_name, ident)
                session2 = BrokerClientSession(
                    client2, session_id=ident.session_id + 1
                )
                try:
                    self.assertTrue(session2.register()["ok"])
                    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
                        _overlapped_write_all,
                    )

                    _overlapped_write_all(k32, client2._handle, b"\x00\x00", 500)
                    time.sleep(1.2)
                    with self.assertRaises(NamedPipeSecurityError):
                        client2.request(
                            session2._envelope("health.check", {}), timeout_ms=1500
                        )
                finally:
                    client2.close()

                # 3. The broker is still usable after both teardowns.
                client3 = _client_retry(pipe_name, ident)
                session3 = BrokerClientSession(
                    client3, session_id=ident.session_id + 2
                )
                try:
                    self.assertTrue(session3.register()["ok"])
                    self.assertTrue(session3.request("health.check", {})["ok"])
                finally:
                    client3.close()
            finally:
                broker.stop()

    def test_corrupt_kv_isolation_keeps_serve_thread_alive(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(
            ident.session_id, suffix=f"kv_{uuid.uuid4().hex[:8]}"
        )
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
            frame_timeout_ms=5000,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            state = Path(tmpdir) / "kv"
            broker = DisposableBrokerServer(cfg, state, audit_key=b"k" * 32)
            broker.start()
            client = _client(pipe_name, ident)
            session = BrokerClientSession(client, session_id=ident.session_id)
            try:
                self.assertTrue(session.register()["ok"])

                # C3: corrupt the durable KV while the broker is live.
                (state / "kv_store.json").write_bytes(b'{"broken":')
                r = session.request("test.read", {"key": "k"})
                self.assertFalse(r["ok"], msg=r)
                self.assertEqual(r["error_code"], "state_corruption")
                w = session.request("test.write", {"key": "k", "value": "v"})
                self.assertFalse(w["ok"], msg=w)
                self.assertEqual(w["error_code"], "state_corruption")
                # The serve thread survives and still answers.
                self.assertTrue(session.request("health.check", {})["ok"])
                self.assertTrue(broker._thread is not None and broker._thread.is_alive())
            finally:
                client.close()
                broker.stop()

    def test_rejected_frame_cap_terminates_connection(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(
            ident.session_id, suffix=f"cap_{uuid.uuid4().hex[:8]}"
        )
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
            max_rejected_frames_per_connection=2,
            frame_timeout_ms=5000,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            broker = DisposableBrokerServer(
                cfg, Path(tmpdir) / "cap", audit_key=b"k" * 32
            )
            broker.start()
            client = _client(pipe_name, ident)
            session = BrokerClientSession(client, session_id=ident.session_id)
            try:
                self.assertTrue(session.register()["ok"])
                # Frames 1..max are answered; the over-cap frame may either be
                # answered then torn down, or torn down mid-read.
                for index in range(3):
                    try:
                        bad = session.request(
                            "test.write", {"key": "../bad", "value": "x"}
                        )
                    except NamedPipeSecurityError:
                        self.assertGreaterEqual(index, 2)
                        break
                    self.assertFalse(bad["ok"], msg=bad)
                    self.assertEqual(bad["error_code"], "validation_error")
                with self.assertRaises(NamedPipeSecurityError):
                    client.request(
                        session._envelope("health.check", {}), timeout_ms=1500
                    )
                self.assertTrue(
                    any("rate_limit" in ev for ev in broker.rejected_events),
                    msg=list(broker.rejected_events),
                )
            finally:
                client.close()
                broker.stop()

    def test_broker_pipe_handle_absent_from_restricted_worker(self) -> None:
        """C6: directly assert the restricted worker cannot see the broker pipe.

        A deliberately inheritable named-pipe handle (modelling the broker pipe)
        is visible to a normal child process, but must be absent from the
        restricted worker spawned with the HANDLE_LIST allowlist. This is a
        direct handle-table probe, not an inference from the SDDL/flag setup.
        """
        from ctypes import wintypes

        class _SecurityAttributes(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateNamedPipeW.restype = wintypes.HANDLE
        k32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.GetProcessHandleCount.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        k32.GetProcessHandleCount.restype = wintypes.BOOL
        k32.GetCurrentProcess.restype = wintypes.HANDLE

        def _handle_count() -> int:
            count = wintypes.DWORD(0)
            self.assertTrue(
                k32.GetProcessHandleCount(k32.GetCurrentProcess(), ctypes.byref(count))
            )
            return int(count.value)

        pipe_name = r"\\.\pipe\OpenJarvisBrokerProto\handle_test_" + uuid.uuid4().hex
        sa = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), None, 1)
        pipe_h = k32.CreateNamedPipeW(
            pipe_name, 0x3, 0x0, 1, 4096, 4096, 0, ctypes.byref(sa)
        )
        self.assertIsNotNone(pipe_h)
        self.assertNotIn(int(pipe_h), (0, -1))

        probe = "\n".join(
            [
                "import ctypes, json, subprocess, sys",
                "k32 = ctypes.WinDLL('kernel32', use_last_error=True)",
                "k32.GetNamedPipeInfo.argtypes = [ctypes.c_void_p] * 5",
                "k32.GetNamedPipeInfo.restype = ctypes.c_int32",
                "h = int(sys.argv[1])",
                "present = bool(k32.GetNamedPipeInfo(ctypes.c_void_p(h), None, None, None, None))",
                "blocked = False",
                "try:",
                "    subprocess.Popen([sys.executable, '-c', 'pass']).wait()",
                "except OSError:",
                "    blocked = True",
                "print(json.dumps({'pipe_present': present, 'child_blocked': blocked}))",
            ]
        )
        worker_cfg = RestrictedTokenConfig(
            disable_max_privilege=True,
            write_restricted=False,
            use_restricted_sid=False,
            active_process_limit=1,
            restrict_child_processes=True,
            ui_restrictions_mask=SAFE_JOB_UI_RESTRICTIONS,
        )
        baseline: int | None = None
        try:
            # Negative control: a normal child inherits the handle and can see it.
            proc = subprocess.Popen(
                [sys.executable, "-c", probe, str(int(pipe_h))],
                close_fds=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            out, err = proc.communicate(timeout=10.0)
            rc = proc.returncode
            self.assertEqual(rc, 0, msg=f"err={err!r}")
            control = json.loads(out.decode("utf-8").strip())
            self.assertTrue(control["pipe_present"], msg=control)
            self.assertFalse(control["child_blocked"], msg=control)

            # Restricted worker: the pipe is absent and child processes blocked.
            for idx in range(50):
                h = spawn_restricted_worker_prototype(
                    [sys.executable, "-c", probe, str(int(pipe_h))],
                    worker_id=f"w-handle-{idx}",
                    attempt_id=f"a-handle-{idx}",
                    cfg=worker_cfg,
                )
                try:
                    out, err, rc = h.communicate_bounded(
                        b"", timeout_seconds=10.0, max_stdout_bytes=8192
                    )
                finally:
                    h.terminate_tree()
                self.assertEqual(rc, 0, msg=f"iter={idx} err={err!r}")
                data = json.loads(out.decode("utf-8").strip())
                self.assertFalse(data["pipe_present"], msg=f"iter={idx}: {data}")
                self.assertTrue(data["child_blocked"], msg=f"iter={idx}: {data}")
                if idx == 4:
                    baseline = _handle_count()
            self.assertIsNotNone(baseline)
            self.assertLessEqual(
                _handle_count() - baseline, 4, msg="Potential broker handle leak"
            )
        finally:
            k32.CloseHandle(pipe_h)

    def test_bridge_with_open_broker_pipe_runs_uia_wpf_notepad_and_worker_isolated(self) -> None:
        ident = current_process_identity()
        pipe_name = build_session_pipe_name(ident.session_id, suffix=f"ui_{uuid.uuid4().hex[:8]}")
        cfg = NamedPipeSecurityConfig(
            pipe_name=pipe_name,
            server_sid=ident.user_sid,
            allowed_client_sid=ident.user_sid,
            expected_session_id=ident.session_id,
        )
        worker_cfg = RestrictedTokenConfig(
            disable_max_privilege=True,
            write_restricted=False,
            use_restricted_sid=False,
            active_process_limit=1,
            restrict_child_processes=True,
            ui_restrictions_mask=SAFE_JOB_UI_RESTRICTIONS,
        )
        token = uuid.uuid4().hex[:8]
        win_title = f"OpenJarvis P23A WPF {token}"
        ps_script = f"""
Add-Type -AssemblyName PresentationFramework
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="{win_title}" Width="400" Height="160" WindowStartupLocation="CenterScreen">
  <StackPanel Margin="10">
    <TextBox x:Name="TestTextBox" AutomationProperties.AutomationId="TestTextBox" Height="28"/>
  </StackPanel>
</Window>
"@
$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$null = $win.ShowDialog()
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            broker = DisposableBrokerServer(
                cfg, tmp / "broker_state", audit_key=b"k" * 32
            )
            broker.start()
            bridge_client = _client(pipe_name, ident)
            bridge_session = BrokerClientSession(
                bridge_client, session_id=ident.session_id
            )
            ps_path = tmp / "wpf_p23a.ps1"
            ps_path.write_text(ps_script, encoding="utf-8")
            wpf_proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File", str(ps_path)],
                shell=False,
                stdin=subprocess.DEVNULL,
            )
            obs = WindowsObserverAdapter(evidence_store=InMemoryEvidenceStore())
            pre_notepad_pids = _notepad_window_pids(
                obs.enumerate_windows(timeout_ms=2000).get("windows") or []
            )
            wpf_hwnd = None
            np_hwnd = None
            np_pid = None
            spawned_notepad_pids: set[int] = set()
            notepad_proc = subprocess.Popen(["notepad.exe"], shell=False, stdin=subprocess.DEVNULL)
            try:
                self.assertTrue(bridge_session.register()["ok"])
                self.assertTrue(bridge_session.request("health.check", {})["ok"])

                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    wins = obs.enumerate_windows(timeout_ms=2000).get("windows") or []
                    for w in wins:
                        if w.get("process_id") == wpf_proc.pid and w.get("title") == win_title:
                            wpf_hwnd = str(w["hwnd"])
                    new_np_pids = _notepad_window_pids(wins) - pre_notepad_pids
                    spawned_notepad_pids |= new_np_pids
                    candidate_pids = sorted(new_np_pids)
                    if notepad_proc.pid in new_np_pids:
                        candidate_pids.remove(notepad_proc.pid)
                        candidate_pids.insert(0, notepad_proc.pid)
                    for pid in candidate_pids:
                        matching = [
                            w for w in wins if w.get("process_id") == pid and w.get("hwnd")
                        ]
                        if matching:
                            np_pid = pid
                            np_hwnd = str(matching[0]["hwnd"])
                            break
                    if wpf_hwnd and np_hwnd and np_pid:
                        break
                    time.sleep(0.15)
                self.assertIsNotNone(wpf_hwnd, "Timed out waiting for the dedicated WPF window")
                self.assertIsNotNone(np_hwnd, "Timed out waiting for a newly launched Notepad window")
                self.assertIsNotNone(np_pid, "Timed out resolving the newly launched Notepad PID")

                def _run_ui(op: str, hwnd: str, pid: int, args: dict, wid: str) -> dict:
                    req = WorkerExecuteRequest(
                        protocol_version=IPC_PROTOCOL_VERSION,
                        worker_id=wid,
                        attempt_id=f"att-{wid}",
                        task_id="t-p23a",
                        action_id=f"act-{wid}",
                        operation=op,
                        target_id="tgt-p23a",
                        adapter_namespace="windows.ui",
                        semantic_locator={"window_selector": {"hwnd": hwnd, "process_id": pid}},
                        arguments=args,
                        timeout_ms=5000,
                        attempt_number=1,
                        trace_id="tr-p23a",
                    )
                    h = spawn_restricted_worker_prototype(
                        [sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
                        worker_id=wid,
                        attempt_id=f"att-{wid}",
                        cfg=worker_cfg,
                    )
                    try:
                        out, err, rc = h.communicate_bounded(
                            req.to_json_line(), timeout_seconds=8.0, max_stdout_bytes=65536
                        )
                    finally:
                        h.terminate_tree()
                    self.assertEqual(rc, 0, msg=f"op={op} err={err.decode('utf-8', errors='replace')}")
                    return json.loads(out.decode("utf-8").strip())

                activation_skip: dict[str, str] = {}

                def _assert_ui_ok(op: str, hwnd: str, pid: int, args: dict, wid: str) -> bool:
                    foreground_before = _foreground_snapshot() if op == "ui.window_activate" else None
                    started = time.monotonic()
                    resp = _run_ui(op, hwnd, pid, args, wid)
                    if resp.get("adapter_reported_success"):
                        return True
                    failure = resp.get("failure") or {}
                    if (
                        op == "ui.window_activate"
                        and failure.get("code") == "window_activate:foreground_activation_denied"
                        and "SetForegroundWindow returned FALSE" in str(failure.get("message", ""))
                    ):
                        user32 = ctypes.WinDLL("user32", use_last_error=True)
                        user32.IsWindow.argtypes = [ctypes.c_void_p]
                        user32.IsWindow.restype = ctypes.c_int32
                        user32.GetWindowThreadProcessId.argtypes = [
                            ctypes.c_void_p,
                            ctypes.POINTER(ctypes.c_uint32),
                        ]
                        user32.GetWindowThreadProcessId.restype = ctypes.c_uint32
                        target_pid = ctypes.c_uint32(0)
                        target_is_window = bool(user32.IsWindow(ctypes.c_void_p(int(hwnd, 0))))
                        if target_is_window:
                            user32.GetWindowThreadProcessId(
                                ctypes.c_void_p(int(hwnd, 0)), ctypes.byref(target_pid)
                            )
                        self.assertTrue(target_is_window, msg=f"Activation target HWND vanished: {hwnd}")
                        self.assertEqual(int(target_pid.value), pid, msg=f"Activation target PID changed: {hwnd}")
                        foreground_after = _foreground_snapshot()
                        elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
                        activation_skip["reason"] = (
                            "Windows denied SetForegroundWindow for a still-valid target; "
                            "activation was not reported as successful. "
                            f"diagnostics={{'target_hwnd': {hwnd!r}, 'target_pid': {pid}, "
                            f"'foreground_before': {foreground_before!r}, "
                            f"'foreground_after': {foreground_after!r}, 'api_return': 0, "
                            f"'target_foreground_after': "
                            f"{foreground_after['hwnd'] == hex(int(hwnd, 0)) and foreground_after['pid'] == pid}, "
                            f"'worker_duration_ms': {resp.get('duration_ms')!r}, "
                            f"'parent_elapsed_ms': {elapsed_ms}, 'retry_after_api_false': False}}"
                        )
                        return False
                    diag: dict = {}
                    try:
                        diag["foreground"] = _foreground_snapshot()
                        wins_snap = obs.enumerate_windows(timeout_ms=1500).get("windows") or []
                        diag["matching_windows"] = [
                            w
                            for w in wins_snap
                            if str(w.get("hwnd")) == hwnd or w.get("process_id") == pid
                        ]
                    except Exception as exc:
                        diag["observer_error"] = repr(exc)
                    self.fail(
                        f"UI op failed: wid={wid} op={op} target_hwnd={hwnd} target_pid={pid} "
                        f"resp={json.dumps(resp, default=str)} diag={json.dumps(diag, default=str)}"
                    )
                    return False

                if not _assert_ui_ok(
                    "ui.window_activate",
                    wpf_hwnd,
                    wpf_proc.pid,
                    {"window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid}, "payload": {}},
                    "w-wpf-act",
                ):
                    self.skipTest(activation_skip["reason"])
                _assert_ui_ok(
                    "ui.value_set",
                    wpf_hwnd,
                    wpf_proc.pid,
                    {
                        "window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid},
                        "control_selector": {"automation_id": "TestTextBox"},
                        "payload": {"value": "Phase23A"},
                    },
                    "w-wpf-val",
                )
                _assert_ui_ok(
                    "ui.keyboard_fallback",
                    wpf_hwnd,
                    wpf_proc.pid,
                    {
                        "window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid},
                        "control_selector": {"automation_id": "TestTextBox"},
                        "payload": {"text": "_OK"},
                        "fallback_policy": {"allow_keyboard_fallback": True},
                        "risk_class": "critical",
                    },
                    "w-wpf-kb",
                )
                if not _assert_ui_ok(
                    "ui.window_activate",
                    np_hwnd,
                    np_pid,
                    {"window_selector": {"hwnd": np_hwnd, "process_id": np_pid}, "payload": {}},
                    "w-np-act",
                ):
                    self.skipTest(activation_skip["reason"])
                _assert_ui_ok(
                    "ui.keyboard_fallback",
                    np_hwnd,
                    np_pid,
                    {
                        "window_selector": {"hwnd": np_hwnd, "process_id": np_pid},
                        "control_selector": {"control_type": "Document"},
                        "payload": {"text": "P23A"},
                        "fallback_policy": {"allow_keyboard_fallback": True},
                        "risk_class": "critical",
                    },
                    "w-np-kb",
                )

                sup = get_default_process_supervisor()
                h_crash = sup.spawn(
                    [sys.executable, "-c", "import sys; sys.exit(42)"],
                    worker_id="w-crash",
                    attempt_id="a-crash",
                )
                try:
                    _, _, rc_crash = h_crash.communicate_bounded(
                        b"", timeout_seconds=5.0, max_stdout_bytes=4096
                    )
                finally:
                    h_crash.terminate_tree()
                self.assertEqual(rc_crash, 42)
                self.assertTrue(bridge_session.request("broker.status", {})["ok"])
            finally:
                cleanup_pids = set(spawned_notepad_pids)
                if np_pid is not None:
                    cleanup_pids.add(np_pid)
                for pid in sorted(cleanup_pids):
                    subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
                for p in (wpf_proc, notepad_proc):
                    if p.poll() is None:
                        p.terminate()
                        try:
                            p.wait(timeout=3.0)
                        except subprocess.TimeoutExpired:
                            p.kill()
                            p.wait(timeout=2.0)
                bridge_client.close()
                broker.stop()


if __name__ == "__main__":
    unittest.main()
