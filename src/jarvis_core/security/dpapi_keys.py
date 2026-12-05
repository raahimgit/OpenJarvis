"""Windows DPAPI-backed SigningKeyProviderPort with full-keyring encryption and rotation.

Security & locking notes:
- The entire serialized keyring (schema version, active_key_id, key IDs, statuses,
  timestamps, versions, and secret material) is encrypted as a single user-scoped
  Windows DPAPI blob (CRYPTPROTECT_UI_FORBIDDEN; never CRYPTPROTECT_LOCAL_MACHINE).
- Application-specific optional entropy provides domain separation/versioning only
  and is not an independent security boundary.
- Cross-process coordination uses a deterministic Windows named mutex in the
  ``Local\\`` namespace, which scopes coordination to the same interactive Windows
  session (services or cross-session callers would require ``Global\\`` with
  appropriate privileges).
- Mutable ``bytearray`` buffers are zeroed on a best-effort basis in ``finally``
  blocks; immutable CPython ``bytes``/``str`` objects (e.g. ``SigningKeyMaterial.secret``)
  cannot be deterministically erased from process memory.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import json
import os
import secrets
import sys
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Protocol, Tuple, Union

from jarvis_core.contracts.common import SCHEMA_VERSION, utc_now_iso
from jarvis_core.contracts.permission import KeyStatus, SigningKeyMaterial

KEYRING_SCHEMA_VERSION = 1
MAX_KEYRING_FILE_BYTES = 1_048_576  # 1 MiB hard bound
DPAPI_KEYRING_ENTROPY = b"jarvis-core-dpapi-keyring-v1"

# Win32 constants
CRYPTPROTECT_UI_FORBIDDEN = 0x01
WAIT_OBJECT_0 = 0x00000000
WAIT_ABANDONED = 0x00000080
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF
MUTEX_TIMEOUT_MS = 10_000
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000


class DpapiKeyStoreError(RuntimeError):
    """Raised when DPAPI protection, locking, persistence, or validation fails."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", ctypes.c_uint32),
    ]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [
        ("User", _SID_AND_ATTRIBUTES),
    ]


class DpapiBackendPort(Protocol):
    """Abstraction over Win32 DPAPI, named mutex, and ACL operations for testability."""

    def protect(self, plaintext: Union[bytes, bytearray], entropy: bytes) -> bytes: ...
    def unprotect(self, ciphertext: bytes, entropy: bytes) -> bytearray: ...

    @contextmanager
    def acquire_mutex(self, name: str, timeout_ms: int = MUTEX_TIMEOUT_MS) -> Iterator[bool]:
        """Acquire cross-process mutex; yields True if WAIT_ABANDONED occurred."""
        ...

    def apply_restrictive_acl(self, path: Path, *, is_dir: bool) -> None: ...


def _configure_win32_apis(
    crypt32: Any, kernel32: Any, advapi32: Any
) -> Tuple[Any, Any, Any]:
    c_handle = ctypes.c_void_p
    c_bool = ctypes.c_int32
    c_dword = ctypes.c_uint32
    p_blob = ctypes.POINTER(_DATA_BLOB)

    crypt32.CryptProtectData.argtypes = [
        p_blob,
        ctypes.c_wchar_p,
        p_blob,
        ctypes.c_void_p,
        ctypes.c_void_p,
        c_dword,
        p_blob,
    ]
    crypt32.CryptProtectData.restype = c_bool

    crypt32.CryptUnprotectData.argtypes = [
        p_blob,
        ctypes.POINTER(ctypes.c_wchar_p),
        p_blob,
        ctypes.c_void_p,
        ctypes.c_void_p,
        c_dword,
        p_blob,
    ]
    crypt32.CryptUnprotectData.restype = c_bool

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = c_handle

    kernel32.WaitForSingleObject.argtypes = [c_handle, c_dword]
    kernel32.WaitForSingleObject.restype = c_dword

    kernel32.ReleaseMutex.argtypes = [c_handle]
    kernel32.ReleaseMutex.restype = c_bool

    kernel32.CloseHandle.argtypes = [c_handle]
    kernel32.CloseHandle.restype = c_bool

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = c_handle

    advapi32.OpenProcessToken.argtypes = [c_handle, c_dword, ctypes.POINTER(c_handle)]
    advapi32.OpenProcessToken.restype = c_bool

    advapi32.GetTokenInformation.argtypes = [
        c_handle,
        c_dword,
        ctypes.c_void_p,
        c_dword,
        ctypes.POINTER(c_dword),
    ]
    advapi32.GetTokenInformation.restype = c_bool

    advapi32.ConvertSidToStringSidW.argtypes = [
        c_void_p := ctypes.c_void_p,
        ctypes.POINTER(c_void_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = c_bool

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        c_dword,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(c_dword),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = c_bool

    advapi32.SetFileSecurityW.argtypes = [ctypes.c_wchar_p, c_dword, ctypes.c_void_p]
    advapi32.SetFileSecurityW.restype = c_bool

    return crypt32, kernel32, advapi32


def _last_win_error() -> int:
    fn = getattr(ctypes, "get_last_error", None)
    return int(fn()) if callable(fn) else 0


def _zero_bytearray(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _make_blob(data: Union[bytes, bytearray]) -> Tuple[_DATA_BLOB, Any]:
    if not data:
        return _DATA_BLOB(0, None), None
    raw_buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    ptr = ctypes.cast(raw_buf, ctypes.POINTER(ctypes.c_ubyte))
    return _DATA_BLOB(len(data), ptr), raw_buf


class _Win32DpapiBackend:
    """Native Windows DPAPI + named mutex + DACL backend."""

    def __init__(
        self,
        *,
        crypt32: Any = None,
        kernel32: Any = None,
        advapi32: Any = None,
    ) -> None:
        if crypt32 is None or kernel32 is None or advapi32 is None:
            if sys.platform != "win32":
                raise DpapiKeyStoreError(
                    "WindowsDpapiSigningKeyProvider requires Windows (win32)"
                )
            crypt32 = crypt32 or ctypes.WinDLL("crypt32", use_last_error=True)
            kernel32 = kernel32 or ctypes.WinDLL("kernel32", use_last_error=True)
            advapi32 = advapi32 or ctypes.WinDLL("advapi32", use_last_error=True)
        self._crypt32, self._kernel32, self._advapi32 = _configure_win32_apis(
            crypt32, kernel32, advapi32
        )

    def protect(self, plaintext: Union[bytes, bytearray], entropy: bytes) -> bytes:
        in_blob, in_buf = _make_blob(plaintext)
        ent_blob, ent_buf = _make_blob(entropy)
        out_blob = _DATA_BLOB()
        ok = self._crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        # Keep ctypes buffers alive through the call, then wipe input copy
        del ent_buf
        if in_buf is not None:
            ctypes.memset(in_buf, 0, len(in_buf))
            del in_buf
        if not ok:
            err = _last_win_error()
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)
            raise DpapiKeyStoreError(f"CryptProtectData failed (winerr={err})")
        try:
            if not out_blob.pbData or out_blob.cbData == 0:
                raise DpapiKeyStoreError("CryptProtectData returned empty output blob")
            return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
        finally:
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)

    def unprotect(self, ciphertext: bytes, entropy: bytes) -> bytearray:
        in_blob, _in_buf = _make_blob(ciphertext)
        ent_blob, _ent_buf = _make_blob(entropy)
        out_blob = _DATA_BLOB()
        ok = self._crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = _last_win_error()
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)
            raise DpapiKeyStoreError(f"CryptUnprotectData failed (winerr={err})")
        try:
            if not out_blob.pbData or out_blob.cbData == 0:
                raise DpapiKeyStoreError("CryptUnprotectData returned empty output blob")
            raw = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return bytearray(raw)
        finally:
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)

    @contextmanager
    def acquire_mutex(
        self, name: str, timeout_ms: int = MUTEX_TIMEOUT_MS
    ) -> Iterator[bool]:
        handle = self._kernel32.CreateMutexW(None, 0, name)
        if not handle:
            err = _last_win_error()
            raise DpapiKeyStoreError(f"CreateMutexW failed (winerr={err})")
        acquired = False
        try:
            wait_rc = self._kernel32.WaitForSingleObject(handle, timeout_ms)
            if wait_rc == WAIT_OBJECT_0:
                acquired = True
                yield False
            elif wait_rc == WAIT_ABANDONED:
                acquired = True
                yield True
            elif wait_rc == WAIT_TIMEOUT:
                raise DpapiKeyStoreError(
                    f"Timed out acquiring DPAPI keyring mutex after {timeout_ms}ms"
                )
            else:
                err = _last_win_error()
                raise DpapiKeyStoreError(
                    f"WaitForSingleObject failed on keyring mutex (rc={wait_rc}, winerr={err})"
                )
        finally:
            if acquired:
                self._kernel32.ReleaseMutex(handle)
            self._kernel32.CloseHandle(handle)

    def _current_user_sid_string(self) -> str:
        proc = self._kernel32.GetCurrentProcess()
        token = ctypes.c_void_p()
        if not self._advapi32.OpenProcessToken(proc, TOKEN_QUERY, ctypes.byref(token)):
            err = _last_win_error()
            raise DpapiKeyStoreError(f"OpenProcessToken failed (winerr={err})")
        try:
            needed = ctypes.c_uint32(0)
            self._advapi32.GetTokenInformation(
                token.value, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
            )
            if needed.value == 0:
                err = _last_win_error()
                raise DpapiKeyStoreError(f"GetTokenInformation sizing failed (winerr={err})")
            buf = (ctypes.c_ubyte * needed.value)()
            if not self._advapi32.GetTokenInformation(
                token.value, TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
            ):
                err = _last_win_error()
                raise DpapiKeyStoreError(f"GetTokenInformation failed (winerr={err})")
            tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
            sid_str_ptr = ctypes.c_void_p()
            if not self._advapi32.ConvertSidToStringSidW(
                tu.User.Sid, ctypes.byref(sid_str_ptr)
            ):
                err = _last_win_error()
                raise DpapiKeyStoreError(f"ConvertSidToStringSidW failed (winerr={err})")
            try:
                if not sid_str_ptr.value:
                    raise DpapiKeyStoreError("ConvertSidToStringSidW returned empty SID")
                return ctypes.wstring_at(sid_str_ptr.value)
            finally:
                if sid_str_ptr.value:
                    self._kernel32.LocalFree(sid_str_ptr.value)
        finally:
            self._kernel32.CloseHandle(token.value)

    def apply_restrictive_acl(self, path: Path, *, is_dir: bool) -> None:
        user_sid = self._current_user_sid_string()
        sddl = (
            f"D:P(A;OICI;GA;;;{user_sid})"
            if is_dir
            else f"D:P(A;;FA;;;{user_sid})"
        )
        sd_ptr = ctypes.c_void_p()
        sd_size = ctypes.c_uint32(0)
        if not self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(sd_ptr), ctypes.byref(sd_size)
        ):
            err = _last_win_error()
            raise DpapiKeyStoreError(
                f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed (winerr={err})"
            )
        try:
            sec_info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            if not self._advapi32.SetFileSecurityW(str(path), sec_info, sd_ptr.value):
                err = _last_win_error()
                raise DpapiKeyStoreError(f"SetFileSecurityW failed (winerr={err})")
        finally:
            if sd_ptr.value:
                self._kernel32.LocalFree(sd_ptr.value)


# ---------------------------------------------------------------------------
# Keyring serialization & strict validation
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _ValidatedKeyring:
    schema_version: int
    active_key_id: Optional[str]
    keys: Dict[str, SigningKeyMaterial]


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise DpapiKeyStoreError(f"Duplicate JSON key in keyring payload: {k!r}")
        obj[k] = v
    return obj


def _validate_iso_timestamp(ts: Any) -> str:
    if not isinstance(ts, str) or not ts.strip():
        raise DpapiKeyStoreError("Invalid or empty created_at_utc timestamp")
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError as exc:
        raise DpapiKeyStoreError(f"Invalid ISO-8601 timestamp in keyring: {exc}") from exc
    if dt.tzinfo is None:
        raise DpapiKeyStoreError("Keyring timestamp must include UTC/timezone offset")
    return ts


def _parse_and_validate_keyring(plaintext_buf: bytearray) -> _ValidatedKeyring:
    try:
        text = plaintext_buf.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DpapiKeyStoreError("Keyring payload is not valid UTF-8") from exc

    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except DpapiKeyStoreError:
        raise
    except Exception as exc:
        raise DpapiKeyStoreError(f"Malformed keyring JSON: {type(exc).__name__}") from exc
    finally:
        del text

    if not isinstance(data, dict):
        raise DpapiKeyStoreError("Keyring payload must be a JSON object")

    schema_ver = data.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != KEYRING_SCHEMA_VERSION:
        raise DpapiKeyStoreError(
            f"Unsupported keyring schema_version: {schema_ver!r}"
        )

    active_key_id = data.get("active_key_id")
    if active_key_id is not None and (
        not isinstance(active_key_id, str) or not active_key_id.strip()
    ):
        raise DpapiKeyStoreError("Invalid active_key_id in keyring")

    entries = data.get("keys")
    if not isinstance(entries, list) or not entries:
        raise DpapiKeyStoreError("Keyring 'keys' must be a non-empty list")

    keys: Dict[str, SigningKeyMaterial] = {}
    active_ids: List[str] = []

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise DpapiKeyStoreError(f"Keyring entry[{idx}] must be an object")
        kid = entry.get("key_id")
        if not isinstance(kid, str) or not kid.strip():
            raise DpapiKeyStoreError(f"Invalid key_id at keyring entry[{idx}]")
        if kid in keys:
            raise DpapiKeyStoreError(f"Duplicate key_id in keyring: {kid!r}")

        status_raw = entry.get("status")
        if not isinstance(status_raw, str):
            raise DpapiKeyStoreError(f"Invalid status type for key {kid!r}")
        try:
            status = KeyStatus(status_raw)
        except ValueError as exc:
            raise DpapiKeyStoreError(
                f"Invalid KeyStatus {status_raw!r} for key {kid!r}"
            ) from exc

        created_at_utc = _validate_iso_timestamp(entry.get("created_at_utc"))
        version = entry.get("version")
        if not isinstance(version, str) or not version.strip():
            raise DpapiKeyStoreError(f"Invalid version for key {kid!r}")

        secret_b64 = entry.get("secret_b64")
        if not isinstance(secret_b64, str) or not secret_b64:
            raise DpapiKeyStoreError(f"Missing secret_b64 for key {kid!r}")
        try:
            secret_bytes = base64.b64decode(secret_b64.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError) as exc:
            raise DpapiKeyStoreError(f"Malformed Base64 secret for key {kid!r}") from exc

        if len(secret_bytes) < 16:
            raise DpapiKeyStoreError(
                f"Signing key {kid!r} secret length ({len(secret_bytes)}) is below 16 bytes"
            )

        mat = SigningKeyMaterial(
            key_id=kid,
            secret=secret_bytes,
            status=status,
            created_at_utc=created_at_utc,
            version=version,
        )
        keys[kid] = mat
        if status == KeyStatus.ACTIVE:
            active_ids.append(kid)

    if len(active_ids) > 1:
        raise DpapiKeyStoreError("Keyring contains multiple ACTIVE keys")
    if active_key_id is None:
        if active_ids:
            raise DpapiKeyStoreError(
                "Keyring has ACTIVE key while active_key_id is null"
            )
    else:
        if active_key_id not in keys or keys[active_key_id].status != KeyStatus.ACTIVE:
            raise DpapiKeyStoreError(
                "Keyring active_key_id does not reference an ACTIVE key"
            )

    return _ValidatedKeyring(
        schema_version=KEYRING_SCHEMA_VERSION,
        active_key_id=active_key_id,
        keys=keys,
    )


def _serialize_keyring(keyring: _ValidatedKeyring) -> bytearray:
    payload = {
        "schema_version": keyring.schema_version,
        "active_key_id": keyring.active_key_id,
        "keys": [
            {
                "key_id": mat.key_id,
                "status": mat.status.value,
                "created_at_utc": mat.created_at_utc,
                "version": mat.version,
                "secret_b64": base64.b64encode(mat.secret).decode("ascii"),
            }
            for mat in keyring.keys.values()
        ],
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return bytearray(raw)


# ---------------------------------------------------------------------------
# Public provider
# ---------------------------------------------------------------------------


class WindowsDpapiSigningKeyProvider:
    """SigningKeyProviderPort backed by full-keyring user-scoped Windows DPAPI."""

    def __init__(
        self,
        keyring_path: Union[str, Path],
        *,
        create_if_missing: bool = True,
        initial_key_id: Optional[str] = None,
        initial_secret: Optional[bytes] = None,
        backend: Optional[DpapiBackendPort] = None,
        mutex_timeout_ms: int = MUTEX_TIMEOUT_MS,
    ) -> None:
        self._path = Path(keyring_path)
        self._lock = threading.RLock()
        self._backend: DpapiBackendPort = backend or _Win32DpapiBackend()
        self._mutex_timeout_ms = mutex_timeout_ms
        norm = os.path.normcase(os.path.abspath(str(self._path)))
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:32]
        self._mutex_name = f"Local\\JarvisCoreDpapiKeyring-{digest}"

        if initial_secret is not None and len(initial_secret) < 16:
            raise ValueError("initial_secret must be at least 16 bytes")

        with self._locked_session():
            if self._path.exists():
                self._load_and_validate_unlocked()
            elif create_if_missing:
                self._bootstrap_unlocked(
                    initial_key_id=initial_key_id,
                    initial_secret=initial_secret,
                )
            else:
                raise DpapiKeyStoreError(
                    f"DPAPI keyring file does not exist: {self._path}"
                )

    @contextmanager
    def _locked_session(self) -> Iterator[bool]:
        with self._lock:
            with self._backend.acquire_mutex(
                self._mutex_name, timeout_ms=self._mutex_timeout_ms
            ) as abandoned:
                yield abandoned

    def _load_and_validate_unlocked(self) -> _ValidatedKeyring:
        if not self._path.exists():
            raise DpapiKeyStoreError("DPAPI keyring file is missing")
        size = self._path.stat().st_size
        if size <= 0 or size > MAX_KEYRING_FILE_BYTES:
            raise DpapiKeyStoreError(
                f"DPAPI keyring file size ({size} bytes) is invalid or exceeds {MAX_KEYRING_FILE_BYTES}"
            )
        ciphertext = self._path.read_bytes()
        plaintext_buf = self._backend.unprotect(ciphertext, DPAPI_KEYRING_ENTROPY)
        try:
            return _parse_and_validate_keyring(plaintext_buf)
        finally:
            _zero_bytearray(plaintext_buf)

    def _persist_unlocked(self, keyring: _ValidatedKeyring) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._backend.apply_restrictive_acl(self._path.parent, is_dir=True)

        plaintext_buf = _serialize_keyring(keyring)
        try:
            if len(plaintext_buf) > MAX_KEYRING_FILE_BYTES:
                raise DpapiKeyStoreError("Serialized keyring exceeds MAX_KEYRING_FILE_BYTES")
            protected = self._backend.protect(plaintext_buf, DPAPI_KEYRING_ENTROPY)
        finally:
            _zero_bytearray(plaintext_buf)

        tmp_path = self._path.parent / f".{self._path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        try:
            with open(tmp_path, "wb") as f:
                f.write(protected)
                f.flush()
                os.fsync(f.fileno())
            self._backend.apply_restrictive_acl(tmp_path, is_dir=False)
            os.replace(tmp_path, self._path)
            self._backend.apply_restrictive_acl(self._path, is_dir=False)
        except Exception as exc:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except Exception:
                pass
            if isinstance(exc, DpapiKeyStoreError):
                raise
            raise DpapiKeyStoreError(
                f"Failed to persist DPAPI keyring atomically: {type(exc).__name__}"
            ) from exc

    def _bootstrap_unlocked(
        self,
        *,
        initial_key_id: Optional[str],
        initial_secret: Optional[bytes],
    ) -> None:
        kid = initial_key_id or f"dpapi-{uuid.uuid4().hex[:12]}"
        secret = initial_secret if initial_secret is not None else secrets.token_bytes(32)
        mat = SigningKeyMaterial(
            key_id=kid,
            secret=secret,
            status=KeyStatus.ACTIVE,
            created_at_utc=utc_now_iso(),
            version=SCHEMA_VERSION,
        )
        keyring = _ValidatedKeyring(
            schema_version=KEYRING_SCHEMA_VERSION,
            active_key_id=kid,
            keys={kid: mat},
        )
        self._persist_unlocked(keyring)

    def get_active_signing_key(self) -> SigningKeyMaterial:
        with self._locked_session():
            kr = self._load_and_validate_unlocked()
            if kr.active_key_id is None:
                raise DpapiKeyStoreError("No active signing key in DPAPI keyring")
            mat = kr.keys.get(kr.active_key_id)
            if mat is None or mat.status != KeyStatus.ACTIVE:
                raise DpapiKeyStoreError("Active signing key is missing or not ACTIVE")
            return mat

    def get_verification_key(self, key_id: str) -> Optional[SigningKeyMaterial]:
        if not isinstance(key_id, str) or not key_id:
            return None
        with self._locked_session():
            kr = self._load_and_validate_unlocked()
            return kr.keys.get(key_id)

    def rotate_key(
        self,
        new_secret: Optional[bytes] = None,
        *,
        new_key_id: Optional[str] = None,
    ) -> SigningKeyMaterial:
        secret = new_secret if new_secret is not None else secrets.token_bytes(32)
        if not isinstance(secret, bytes) or len(secret) < 16:
            raise ValueError("new_secret must be at least 16 bytes")
        kid = new_key_id or f"dpapi-{uuid.uuid4().hex[:12]}"
        with self._locked_session():
            kr = self._load_and_validate_unlocked()
            if kid in kr.keys:
                raise ValueError(f"Key '{kid}' already exists in DPAPI keyring")
            updated = dict(kr.keys)
            if kr.active_key_id is not None and kr.active_key_id in updated:
                old = updated[kr.active_key_id]
                if old.status == KeyStatus.ACTIVE:
                    updated[kr.active_key_id] = SigningKeyMaterial(
                        key_id=old.key_id,
                        secret=old.secret,
                        status=KeyStatus.RETIRED,
                        created_at_utc=old.created_at_utc,
                        version=old.version,
                    )
            new_mat = SigningKeyMaterial(
                key_id=kid,
                secret=secret,
                status=KeyStatus.ACTIVE,
                created_at_utc=utc_now_iso(),
                version=SCHEMA_VERSION,
            )
            updated[kid] = new_mat
            self._persist_unlocked(
                _ValidatedKeyring(
                    schema_version=KEYRING_SCHEMA_VERSION,
                    active_key_id=kid,
                    keys=updated,
                )
            )
            return new_mat

    def retire_key(self, key_id: str) -> None:
        with self._locked_session():
            kr = self._load_and_validate_unlocked()
            mat = kr.keys.get(key_id)
            if mat is None:
                raise KeyError(f"Unknown key_id: {key_id!r}")
            if mat.status == KeyStatus.REVOKED:
                raise DpapiKeyStoreError(
                    f"Cannot retire revoked key {key_id!r}"
                )
            updated = dict(kr.keys)
            updated[key_id] = SigningKeyMaterial(
                key_id=mat.key_id,
                secret=mat.secret,
                status=KeyStatus.RETIRED,
                created_at_utc=mat.created_at_utc,
                version=mat.version,
            )
            next_active = None if kr.active_key_id == key_id else kr.active_key_id
            self._persist_unlocked(
                _ValidatedKeyring(
                    schema_version=KEYRING_SCHEMA_VERSION,
                    active_key_id=next_active,
                    keys=updated,
                )
            )

    def revoke_key(self, key_id: str) -> None:
        with self._locked_session():
            kr = self._load_and_validate_unlocked()
            mat = kr.keys.get(key_id)
            if mat is None:
                raise KeyError(f"Unknown key_id: {key_id!r}")
            updated = dict(kr.keys)
            updated[key_id] = SigningKeyMaterial(
                key_id=mat.key_id,
                secret=mat.secret,
                status=KeyStatus.REVOKED,
                created_at_utc=mat.created_at_utc,
                version=mat.version,
            )
            next_active = None if kr.active_key_id == key_id else kr.active_key_id
            self._persist_unlocked(
                _ValidatedKeyring(
                    schema_version=KEYRING_SCHEMA_VERSION,
                    active_key_id=next_active,
                    keys=updated,
                )
            )
