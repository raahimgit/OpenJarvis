"""Tests for WindowsDpapiSigningKeyProvider (mocked cross-platform + native Windows DPAPI)."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import FakeDesktopAdapter, FakeIndependentObserver, FakeWorldState
from jarvis_core.contracts.action import ActionRecord, ExpectedEffect, IdempotencyClass
from jarvis_core.contracts.common import FailureCategory, RiskClass
from jarvis_core.contracts.permission import KeyStatus
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.sqlite_store import SqliteApprovalProvider, SqliteJarvisStore
from jarvis_core.security.dpapi_keys import (
    CRYPTPROTECT_UI_FORBIDDEN,
    DPAPI_KEYRING_ENTROPY,
    KEYRING_SCHEMA_VERSION,
    MAX_KEYRING_FILE_BYTES,
    WAIT_ABANDONED,
    WAIT_OBJECT_0,
    WAIT_TIMEOUT,
    DpapiKeyStoreError,
    WindowsDpapiSigningKeyProvider,
    _DATA_BLOB,
    _Win32DpapiBackend,
)

KEY_1 = b"dpapi-test-secret-key-1-32bytes!"
KEY_2 = b"dpapi-test-secret-key-2-32bytes!"


class _FakeDpapiBackend:
    """In-memory reversible backend simulating DPAPI protection and mutex states."""

    def __init__(self, *, fail_protect: bool = False, fail_unprotect: bool = False) -> None:
        self.fail_protect = fail_protect
        self.fail_unprotect = fail_unprotect
        self.mutex_calls: list[str] = []
        self.abandoned_next = False
        self.acl_paths: list[tuple[Path, bool]] = []

    def protect(self, plaintext, entropy: bytes) -> bytes:
        if self.fail_protect:
            raise DpapiKeyStoreError("Simulated CryptProtectData failure")
        return b"DPAPIv1:" + entropy + b":" + bytes(plaintext)

    def unprotect(self, ciphertext: bytes, entropy: bytes) -> bytearray:
        if self.fail_unprotect:
            raise DpapiKeyStoreError("Simulated CryptUnprotectData failure")
        prefix = b"DPAPIv1:" + entropy + b":"
        if not ciphertext.startswith(prefix):
            raise DpapiKeyStoreError("Invalid DPAPI ciphertext or entropy")
        return bytearray(ciphertext[len(prefix) :])

    @contextmanager
    def acquire_mutex(self, name: str, timeout_ms: int = 10_000):
        self.mutex_calls.append(name)
        ab = self.abandoned_next
        self.abandoned_next = False
        yield ab

    def apply_restrictive_acl(self, path: Path, *, is_dir: bool) -> None:
        self.acl_paths.append((path, is_dir))


class TestDpapiProviderMocked(unittest.TestCase):
    """Platform-independent tests for Win32 ctypes DPAPI, mutex, validation, and lifecycle."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.keyring_path = self.tmp / "keys" / "keyring.dpapi"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_win32_ctypes_dpapi_localfree_and_mutex_handling(self) -> None:
        """Verify CryptProtectData/UnprotectData, LocalFree on success/failure, and mutex states."""
        allocated_ptrs: list[int] = []
        freed_ptrs: list[int] = []
        keepalive_buffers: list[ctypes.Array] = []
        mutex_wait_rc = WAIT_OBJECT_0
        mutex_released = 0
        mutex_closed = 0
        protect_should_fail = False
        unprotect_should_fail = False
        flags_seen: list[int] = []

        class _FakeCrypt32:
            def CryptProtectData(self, p_in, desc, p_ent, res, prompt, flags, p_out):
                flags_seen.append(int(flags))
                in_b = ctypes.cast(p_in, ctypes.POINTER(_DATA_BLOB)).contents
                raw = ctypes.string_at(in_b.pbData, in_b.cbData)
                enc = b"ENC:" + raw
                buf = (ctypes.c_ubyte * len(enc)).from_buffer_copy(enc)
                keepalive_buffers.append(buf)
                ptr = ctypes.cast(buf, ctypes.c_void_p).value
                assert ptr is not None
                allocated_ptrs.append(ptr)
                out_b = ctypes.cast(p_out, ctypes.POINTER(_DATA_BLOB)).contents
                out_b.cbData = len(enc)
                out_b.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
                return 0 if protect_should_fail else 1

            def CryptUnprotectData(self, p_in, desc_out, p_ent, res, prompt, flags, p_out):
                in_b = ctypes.cast(p_in, ctypes.POINTER(_DATA_BLOB)).contents
                raw = ctypes.string_at(in_b.pbData, in_b.cbData)
                dec = raw[4:] if raw.startswith(b"ENC:") else b""
                if dec:
                    buf = (ctypes.c_ubyte * len(dec)).from_buffer_copy(dec)
                    keepalive_buffers.append(buf)
                    ptr = ctypes.cast(buf, ctypes.c_void_p).value
                    assert ptr is not None
                    allocated_ptrs.append(ptr)
                    out_b = ctypes.cast(p_out, ctypes.POINTER(_DATA_BLOB)).contents
                    out_b.cbData = len(dec)
                    out_b.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
                return 0 if unprotect_should_fail else 1

        class _FakeKernel32:
            def LocalFree(self, ptr):
                if ptr:
                    addr = ctypes.cast(ptr, ctypes.c_void_p).value
                    if addr is not None:
                        freed_ptrs.append(addr)
                return 0

            def CreateMutexW(self, sa, init_owner, name):
                return 0x00000123_80000099

            def WaitForSingleObject(self, handle, timeout_ms):
                return mutex_wait_rc

            def ReleaseMutex(self, handle):
                nonlocal mutex_released
                mutex_released += 1
                return 1

            def CloseHandle(self, handle):
                nonlocal mutex_closed
                mutex_closed += 1
                return 1

            def GetCurrentProcess(self):
                return 1

        class _FakeAdvapi32:
            OpenProcessToken = lambda *a: 1
            GetTokenInformation = lambda *a: 1
            ConvertSidToStringSidW = lambda *a: 1
            ConvertStringSecurityDescriptorToSecurityDescriptorW = lambda *a: 1
            SetFileSecurityW = lambda *a: 1

        class _ApiFunc:
            def __init__(self, fn) -> None:
                self._fn = fn
                self.argtypes = None
                self.restype = None

            def __call__(self, *args, **kwargs):
                return self._fn(*args, **kwargs)

        def _wrap_api(cls_or_inst):
            for attr in dir(cls_or_inst):
                if attr.startswith("_"):
                    continue
                val = getattr(cls_or_inst, attr)
                if callable(val):
                    setattr(cls_or_inst, attr, _ApiFunc(val))
            return cls_or_inst

        backend = _Win32DpapiBackend(
            crypt32=_wrap_api(_FakeCrypt32()),
            kernel32=_wrap_api(_FakeKernel32()),
            advapi32=_wrap_api(_FakeAdvapi32()),
        )

        # Success round-trip + LocalFree
        ct = backend.protect(b"hello-secret", DPAPI_KEYRING_ENTROPY)
        self.assertEqual(flags_seen, [CRYPTPROTECT_UI_FORBIDDEN])
        pt = backend.unprotect(ct, DPAPI_KEYRING_ENTROPY)
        self.assertEqual(bytes(pt), b"hello-secret")
        self.assertEqual(len(allocated_ptrs), 2)
        self.assertEqual(freed_ptrs, allocated_ptrs)

        # Failure paths still call LocalFree
        protect_should_fail = True
        with self.assertRaises(DpapiKeyStoreError):
            backend.protect(b"hello-secret", DPAPI_KEYRING_ENTROPY)
        self.assertEqual(len(freed_ptrs), 3)
        protect_should_fail = False

        unprotect_should_fail = True
        with self.assertRaises(DpapiKeyStoreError):
            backend.unprotect(ct, DPAPI_KEYRING_ENTROPY)
        self.assertEqual(len(freed_ptrs), 4)

        # Mutex WAIT_ABANDONED yields True and releases/closes
        mutex_wait_rc = WAIT_ABANDONED
        with backend.acquire_mutex("Local\\Test") as abandoned:
            self.assertTrue(abandoned)
        self.assertEqual(mutex_released, 1)
        self.assertEqual(mutex_closed, 1)

        # Mutex WAIT_TIMEOUT fails closed without calling ReleaseMutex, still closes handle
        mutex_wait_rc = WAIT_TIMEOUT
        with self.assertRaises(DpapiKeyStoreError):
            with backend.acquire_mutex("Local\\Test", timeout_ms=5):
                pass
        self.assertEqual(mutex_released, 1)
        self.assertEqual(mutex_closed, 2)

    def test_corrupted_and_inconsistent_keyring_payloads_fail_closed(self) -> None:
        backend = _FakeDpapiBackend()
        secret_b64 = base64.b64encode(KEY_1).decode("ascii")
        valid_entry = {
            "key_id": "k1",
            "status": "active",
            "created_at_utc": "2026-01-01T00:00:00+00:00",
            "version": "1.0",
            "secret_b64": secret_b64,
        }

        bad_jsons = [
            b"{not-json",
            b'{"schema_version": 1, "schema_version": 1, "active_key_id": "k1", "keys": []}',
            json.dumps({"schema_version": 2, "active_key_id": "k1", "keys": [valid_entry]}).encode(),
            json.dumps({"schema_version": True, "active_key_id": "k1", "keys": [valid_entry]}).encode(),
            json.dumps({"schema_version": 1, "active_key_id": "k1", "keys": []}).encode(),
            json.dumps(
                {"schema_version": 1, "active_key_id": "k1", "keys": [valid_entry, valid_entry]}
            ).encode(),
            json.dumps(
                {
                    "schema_version": 1,
                    "active_key_id": "k1",
                    "keys": [{**valid_entry, "secret_b64": "not!base64!"}],
                }
            ).encode(),
            json.dumps(
                {
                    "schema_version": 1,
                    "active_key_id": "k1",
                    "keys": [{**valid_entry, "secret_b64": base64.b64encode(b"short").decode()}],
                }
            ).encode(),
            json.dumps(
                {
                    "schema_version": 1,
                    "active_key_id": "k1",
                    "keys": [{**valid_entry, "created_at_utc": "2026-01-01T00:00:00"}],  # naive
                }
            ).encode(),
            json.dumps(
                {
                    "schema_version": 1,
                    "active_key_id": "k1",
                    "keys": [{**valid_entry, "status": "bogus"}],
                }
            ).encode(),
            json.dumps(
                {
                    "schema_version": 1,
                    "active_key_id": "missing",
                    "keys": [valid_entry],
                }
            ).encode(),
            json.dumps(
                {
                    "schema_version": 1,
                    "active_key_id": None,
                    "keys": [valid_entry],
                }
            ).encode(),
        ]

        self.keyring_path.parent.mkdir(parents=True, exist_ok=True)
        for bad in bad_jsons:
            self.keyring_path.write_bytes(backend.protect(bad, DPAPI_KEYRING_ENTROPY))
            with self.assertRaises(DpapiKeyStoreError, msg=f"Should reject {bad!r}"):
                WindowsDpapiSigningKeyProvider(
                    self.keyring_path, create_if_missing=False, backend=backend
                )

        # Oversized keyring file rejected
        self.keyring_path.write_bytes(b"x" * (MAX_KEYRING_FILE_BYTES + 1))
        with self.assertRaises(DpapiKeyStoreError):
            WindowsDpapiSigningKeyProvider(
                self.keyring_path, create_if_missing=False, backend=backend
            )

    def test_lifecycle_rotation_retirement_revocation_and_atomic_rollback(self) -> None:
        backend = _FakeDpapiBackend()
        kp = WindowsDpapiSigningKeyProvider(
            self.keyring_path,
            initial_key_id="k1",
            initial_secret=KEY_1,
            backend=backend,
        )
        # No plaintext secret or metadata on disk
        raw_disk = self.keyring_path.read_bytes()
        self.assertNotIn(KEY_1, raw_disk)
        self.assertNotIn(KEY_1.decode("utf-8"), repr(kp.get_active_signing_key()))

        # Rotate k1 -> k2
        k2 = kp.rotate_key(KEY_2, new_key_id="k2")
        self.assertEqual(k2.key_id, "k2")
        self.assertEqual(k2.status, KeyStatus.ACTIVE)
        k1_hist = kp.get_verification_key("k1")
        assert k1_hist is not None
        self.assertEqual(k1_hist.status, KeyStatus.RETIRED)

        # Duplicate key_id rejected
        with self.assertRaises(ValueError):
            kp.rotate_key(KEY_1, new_key_id="k1")

        # Simulated atomic-replace failure preserves k2 as active on disk
        with patch("jarvis_core.security.dpapi_keys.os.replace", side_effect=OSError("disk full")):
            with self.assertRaises(DpapiKeyStoreError):
                kp.rotate_key(b"dpapi-test-secret-key-3-32bytes!", new_key_id="k3")
        self.assertEqual(kp.get_active_signing_key().key_id, "k2")
        self.assertIsNone(kp.get_verification_key("k3"))

        # Revoke k1; cannot retire a revoked key
        kp.revoke_key("k1")
        k1_rev = kp.get_verification_key("k1")
        assert k1_rev is not None
        self.assertEqual(k1_rev.status, KeyStatus.REVOKED)
        with self.assertRaises(DpapiKeyStoreError):
            kp.retire_key("k1")

        # Revoking active k2 clears active_key_id without automatic promotion/replacement
        kp.revoke_key("k2")
        with self.assertRaises(DpapiKeyStoreError):
            kp.get_active_signing_key()

        # Unknown key rejected
        with self.assertRaises(KeyError):
            kp.revoke_key("does-not-exist")
        with self.assertRaises(KeyError):
            kp.retire_key("does-not-exist")


@unittest.skipUnless(sys.platform == "win32", "Native Windows DPAPI integration tests")
class TestWindowsDpapiNativeIntegration(unittest.TestCase):
    """Native Windows tests exercising real CryptProtectData/UnprotectData, ACLs, and mutex."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.keyring_path = self.tmp / "dpapi_keys" / "jarvis.keyring"
        self.db_path = self.tmp / "jarvis.db"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _make_action(self, task_id: str, action_id: str) -> ActionRecord:
        target = TargetIdentity(
            target_id=f"tgt-{action_id}",
            adapter_namespace="fake",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": "/tmp/dpapi.txt"},
        )
        return ActionRecord(
            action_id=action_id,
            task_id=task_id,
            sequence_index=0,
            operation="window.focus",
            target=target,
            arguments={},
            risk_class=RiskClass.HIGH,
            idempotency=IdempotencyClass.IDEMPOTENT,
            timeout_ms=3000,
            max_attempts=1,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="window.focused",
                    predicate_version="1.0",
                    target_id=target.target_id,
                    parameters={"focused": True},
                ),
            ),
            trace_id=f"tr-{task_id}",
        )

    def test_native_dpapi_roundtrip_restart_rotation_revocation_and_recovery(self) -> None:
        kp1 = WindowsDpapiSigningKeyProvider(
            self.keyring_path, initial_key_id="win-k1", initial_secret=KEY_1
        )
        # File on disk must contain neither plaintext secret nor plaintext metadata
        raw_blob = self.keyring_path.read_bytes()
        self.assertNotIn(KEY_1, raw_blob)
        self.assertNotIn(b"win-k1", raw_blob)
        self.assertNotIn(b"active_key_id", raw_blob)

        store1 = SqliteJarvisStore(self.db_path)
        try:
            world = FakeWorldState()
            coord1 = JarvisCoordinator(
                executor=FakeDesktopAdapter(world),
                observer=FakeIndependentObserver(world, store1),
                approval_provider=SqliteApprovalProvider(store1, key_provider=kp1),
                evidence_store=store1,
                state_store=store1,
                audit_outbox=store1,
                policy_engine=ApprovalPolicyEngine(key_provider=kp1),
            )
            act1 = self._make_action("t-dpapi-1", "a-dpapi-1")
            t1 = coord1.propose_task(
                task_id="t-dpapi-1",
                correlation_id="c1",
                trace_id="tr1",
                goal_summary="DPAPI 1",
                initiated_by="u",
                actions=[act1],
            )
            exp_iso = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()
            act1_auth, dec1, _ = coord1.authorize_action(
                task=t1, action=act1, reason="r1", expires_at_utc=exp_iso
            )
            assert dec1 is not None
            self.assertEqual(dec1.key_id, "win-k1")
        finally:
            store1.close()

        # Reopen fresh provider & store (simulating restart) and rotate to win-k2
        kp2 = WindowsDpapiSigningKeyProvider(self.keyring_path, create_if_missing=False)
        self.assertEqual(kp2.get_active_signing_key().key_id, "win-k1")
        kp2.rotate_key(KEY_2, new_key_id="win-k2")

        store2 = SqliteJarvisStore(self.db_path)
        try:
            pol2 = ApprovalPolicyEngine(key_provider=kp2)
            dec1_db = store2.get_permission_decision(dec1.permission_decision_id)
            assert dec1_db is not None
            # Historical win-k1 approval still verifies after rotation
            self.assertIsNone(pol2.validate_decision(action=act1_auth, decision=dec1_db))

            # Failed persistence during rotation preserves win-k2 intact
            with patch("jarvis_core.security.dpapi_keys.os.replace", side_effect=OSError("io")):
                with self.assertRaises(DpapiKeyStoreError):
                    kp2.rotate_key(new_key_id="win-k3")
            self.assertEqual(kp2.get_active_signing_key().key_id, "win-k2")

            # Revoke win-k1 -> historical approval fails with APPROVAL_REVOKED
            kp2.revoke_key("win-k1")
            err = pol2.validate_decision(action=act1_auth, decision=dec1_db)
            assert err is not None
            self.assertEqual(err.category, FailureCategory.APPROVAL_REVOKED)
        finally:
            store2.close()

        # Corrupted DPAPI blob fails closed
        corrupt_path = self.tmp / "corrupt.keyring"
        corrupt_path.write_bytes(raw_blob[:-4] + b"\x00\x00\x00\x00")
        with self.assertRaises(DpapiKeyStoreError):
            WindowsDpapiSigningKeyProvider(corrupt_path, create_if_missing=False)

    def test_native_dpapi_cross_process_mutex_coordination(self) -> None:
        WindowsDpapiSigningKeyProvider(
            self.keyring_path, initial_key_id="init-k", initial_secret=KEY_1
        )
        script = (
            "import sys; "
            "from jarvis_core.security.dpapi_keys import WindowsDpapiSigningKeyProvider; "
            "kp = WindowsDpapiSigningKeyProvider(sys.argv[1], create_if_missing=False); "
            "kp.rotate_key(new_key_id=sys.argv[2])"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_ROOT)
        p1 = subprocess.Popen(
            [sys.executable, "-c", script, str(self.keyring_path), "proc-k1"],
            env=env,
        )
        p2 = subprocess.Popen(
            [sys.executable, "-c", script, str(self.keyring_path), "proc-k2"],
            env=env,
        )
        self.assertEqual(p1.wait(timeout=15), 0)
        self.assertEqual(p2.wait(timeout=15), 0)

        kp_final = WindowsDpapiSigningKeyProvider(self.keyring_path, create_if_missing=False)
        self.assertIsNotNone(kp_final.get_verification_key("init-k"))
        self.assertIsNotNone(kp_final.get_verification_key("proc-k1"))
        self.assertIsNotNone(kp_final.get_verification_key("proc-k2"))


if __name__ == "__main__":
    unittest.main()
