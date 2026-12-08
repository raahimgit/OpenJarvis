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
from unittest.mock import patch

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import InMemoryEvidenceStore
from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
from jarvis_core.workers.process_supervisor import get_default_process_supervisor
from jarvis_core.workers.protocol import IPC_PROTOCOL_VERSION, WorkerExecuteRequest
from jarvis_core.workers.prototype_p2_3a.broker_prototype import (
    BrokerClientSession,
    BrokerValidationError,
    DisposableBrokerServer,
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
    validate_request_schema,
)
from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
    MAX_PIPE_MESSAGE_BYTES,
    NamedPipeClient,
    NamedPipeSecurityConfig,
    NamedPipeSecurityError,
    NamedPipeServer,
    PipeClientIdentity,
    _sddl_broad_principal,
    _verify_server_process_identity,
    build_pipe_sddl,
    build_session_pipe_name,
    current_process_identity,
    decode_frame,
    encode_frame,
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
    ) -> None:
        self.lookup_ok = lookup_ok
        self.pid = pid
        self.pid_after = pid_after
        self.open_ok = open_ok
        self.exit_ok = exit_ok
        self.exit_code = exit_code
        self.closed: list[int] = []
        self._lookups = 0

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

        with self.subTest(case="pid changed during verification"):
            fake = _FakeServerK32(pid=1234, pid_after=5678)
            with patch(target, return_value=good_ident):
                with self.assertRaises(NamedPipeSecurityError) as ctx:
                    _verify_server_process_identity(
                        fake,
                        object(),
                        0x123,
                        "S-1-5-21-1-2-3-1001",
                        r"C:\broker\broker.exe",
                    )
            self.assertIn("changed during identity verification", str(ctx.exception))
            self.assertEqual(fake.closed, [0xABC])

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
            self.assertEqual(fake.closed, [0xABC])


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
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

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

                self.assertTrue(
                    _run_ui(
                        "ui.window_activate",
                        wpf_hwnd,
                        wpf_proc.pid,
                        {"window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid}, "payload": {}},
                        "w-wpf-act",
                    )["adapter_reported_success"]
                )
                self.assertTrue(
                    _run_ui(
                        "ui.value_set",
                        wpf_hwnd,
                        wpf_proc.pid,
                        {
                            "window_selector": {"hwnd": wpf_hwnd, "process_id": wpf_proc.pid},
                            "control_selector": {"automation_id": "TestTextBox"},
                            "payload": {"value": "Phase23A"},
                        },
                        "w-wpf-val",
                    )["adapter_reported_success"]
                )
                self.assertTrue(
                    _run_ui(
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
                    )["adapter_reported_success"]
                )
                self.assertTrue(
                    _run_ui(
                        "ui.window_activate",
                        np_hwnd,
                        np_pid,
                        {"window_selector": {"hwnd": np_hwnd, "process_id": np_pid}, "payload": {}},
                        "w-np-act",
                    )["adapter_reported_success"]
                )
                self.assertTrue(
                    _run_ui(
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
                    )["adapter_reported_success"]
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
