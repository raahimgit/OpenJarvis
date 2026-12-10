"""Disposable Windows Named Pipe transport with explicit SDDL, token auth, and bounded framing."""

from __future__ import annotations

import ctypes
import json
import os
import re
import struct
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple, Union

PIPE_PROTOCOL_VERSION = "1.0"
MAX_PIPE_MESSAGE_BYTES = 1_048_576  # 1 MiB hard bound
MAX_JSON_NESTING_DEPTH = 64  # C3: reject pathological nesting before json.loads

# Win32 Named Pipe & Security constants
PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_OVERLAPPED = 0x40000000
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

ERROR_IO_PENDING = 997
ERROR_PIPE_CONNECTED = 535
ERROR_ACCESS_DENIED = 5
ERROR_PIPE_BUSY = 231
ERROR_BROKEN_PIPE = 109
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
TOKEN_INTEGRITY_LEVEL_CLASS = 25
SE_KERNEL_OBJECT = 6
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
STILL_ACTIVE = 259

_SID_RE = re.compile(r"^S-1-\d+(?:-\d+)+$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

# C5: principals that must never receive access through a broker pipe DACL.
# These are the canonical SID strings; the SDDL aliases are checked separately.
_BROAD_PRINCIPAL_SIDS = frozenset(
    {
        "S-1-1-0",        # Everyone
        "S-1-5-11",       # Authenticated Users
        "S-1-5-32-545",   # BUILTIN\Users
        "S-1-5-32-546",   # BUILTIN\Guests
        "S-1-5-7",        # Anonymous
        "S-1-5-4",        # INTERACTIVE
    }
)
_BROAD_PRINCIPAL_SDDL_ALIASES = ("WD", "AU", "BU", "BG", "AN", "AC")


def _last_error() -> int:
    """Return the last Win32 error, tolerating non-Windows hosts for unit tests."""
    getter = getattr(ctypes, "get_last_error", None)
    if getter is None:
        return 0
    return int(getter())


def _set_last_error(value: int) -> None:
    """Set the last Win32 error, tolerating non-Windows hosts for unit tests."""
    setter = getattr(ctypes, "set_last_error", None)
    if setter is not None:
        setter(value)


class NamedPipeSecurityError(RuntimeError):
    """Raised on pipe ACL, identity verification, framing, or timeout failure."""

    def __init__(self, message: str, *, winerr: Optional[int] = None) -> None:
        super().__init__(message)
        self.winerr = winerr


@dataclass(frozen=True, slots=True)
class PipeClientIdentity:
    pid: int
    session_id: int
    user_sid: str
    integrity_rid: int
    image_path: str


@dataclass(frozen=True, slots=True)
class NamedPipeSecurityConfig:
    pipe_name: str
    server_sid: str
    allowed_client_sid: str
    expected_session_id: int
    min_integrity_rid: int = 0x2000  # Medium IL
    allowed_client_exe: Optional[str] = None
    max_message_bytes: int = MAX_PIPE_MESSAGE_BYTES
    io_timeout_ms: int = 5000
    # C2: absolute deadline covering both waiting for the next frame and
    # receiving it in full (header + body). A slow/trickled client cannot extend
    # it, and an idle authenticated connection is closed once it expires.
    frame_timeout_ms: int = 30_000
    max_rejected_frames_per_connection: int = 20
    max_json_nesting_depth: int = MAX_JSON_NESTING_DEPTH

    def __post_init__(self) -> None:
        if not isinstance(self.pipe_name, str) or not self.pipe_name.strip():
            raise NamedPipeSecurityError("pipe_name must be a non-empty string")
        for label, sid in (
            ("server_sid", self.server_sid),
            ("allowed_client_sid", self.allowed_client_sid),
        ):
            if not isinstance(sid, str) or not _SID_RE.match(sid):
                raise NamedPipeSecurityError(f"{label} must be a valid SID string")
            if sid in _BROAD_PRINCIPAL_SIDS:
                raise NamedPipeSecurityError(f"{label} must not be a broad principal")
        if (
            not isinstance(self.expected_session_id, int)
            or isinstance(self.expected_session_id, bool)
            or self.expected_session_id <= 0
        ):
            raise NamedPipeSecurityError("expected_session_id must be a positive integer")
        if (
            not isinstance(self.min_integrity_rid, int)
            or isinstance(self.min_integrity_rid, bool)
            or self.min_integrity_rid < 0
        ):
            raise NamedPipeSecurityError("min_integrity_rid must be a non-negative integer")
        if (
            not isinstance(self.max_message_bytes, int)
            or isinstance(self.max_message_bytes, bool)
            or not 0 < self.max_message_bytes <= MAX_PIPE_MESSAGE_BYTES
        ):
            raise NamedPipeSecurityError(
                f"max_message_bytes must be in (0, {MAX_PIPE_MESSAGE_BYTES}]"
            )
        for label, value in (
            ("io_timeout_ms", self.io_timeout_ms),
            ("frame_timeout_ms", self.frame_timeout_ms),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise NamedPipeSecurityError(f"{label} must be a positive integer")
        if (
            not isinstance(self.max_rejected_frames_per_connection, int)
            or isinstance(self.max_rejected_frames_per_connection, bool)
            or self.max_rejected_frames_per_connection < 0
        ):
            raise NamedPipeSecurityError(
                "max_rejected_frames_per_connection must be a non-negative integer"
            )
        if (
            not isinstance(self.max_json_nesting_depth, int)
            or isinstance(self.max_json_nesting_depth, bool)
            or not 0 < self.max_json_nesting_depth <= MAX_JSON_NESTING_DEPTH
        ):
            raise NamedPipeSecurityError(
                f"max_json_nesting_depth must be in (0, {MAX_JSON_NESTING_DEPTH}]"
            )
        if self.allowed_client_exe is not None and (
            not isinstance(self.allowed_client_exe, str)
            or not self.allowed_client_exe.strip()
        ):
            raise NamedPipeSecurityError(
                "allowed_client_exe must be a non-empty path when provided"
            )


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", ctypes.c_void_p),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


def build_session_pipe_name(session_id: int, suffix: str = "default") -> str:
    if not isinstance(session_id, int) or session_id <= 0:
        raise NamedPipeSecurityError(
            f"Interactive session_id must be > 0 (Session 0 forbidden), got {session_id!r}"
        )
    if not _SAFE_NAME_RE.match(suffix):
        raise NamedPipeSecurityError(f"Unsafe pipe suffix: {suffix!r}")
    return rf"\\.\pipe\OpenJarvisBrokerProto\v1\session_{session_id}_{suffix}"


def build_pipe_sddl(server_sid: str, allowed_client_sid: str) -> str:
    if not _SID_RE.match(server_sid) or not _SID_RE.match(allowed_client_sid):
        raise NamedPipeSecurityError("Invalid SID format for pipe SDDL")
    for sid in (server_sid, allowed_client_sid):
        if sid in _BROAD_PRINCIPAL_SIDS:
            raise NamedPipeSecurityError(
                f"Refusing broad principal SID in pipe DACL: {sid}"
            )
    if server_sid == allowed_client_sid:
        return f"D:P(A;;GA;;;{server_sid})"
    return f"D:P(A;;GA;;;{server_sid})(A;;GRGW;;;{allowed_client_sid})"


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            # Do not echo the untrusted key; it may be part of a secret-bearing
            # frame and must not appear in an exception or diagnostic log.
            raise NamedPipeSecurityError("Duplicate JSON key rejected")
        out[k] = v
    return out


def encode_frame(payload: Dict[str, Any], *, max_bytes: int = MAX_PIPE_MESSAGE_BYTES) -> bytes:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) == 0 or len(raw) > max_bytes:
        raise NamedPipeSecurityError(f"Frame size {len(raw)} exceeds limit {max_bytes}")
    return struct.pack(">I", len(raw)) + raw


def _json_nesting_depth_exceeded(raw: bytes, max_depth: int) -> bool:
    """Return True if ``raw`` nests ``{``/``[`` deeper than ``max_depth``.

    This scanner runs before ``json.loads`` so a pathological frame cannot
    trigger ``RecursionError`` and kill the serve thread (C3/A12). It tracks
    JSON string state so braces inside string literals are ignored.
    """
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # double quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # { or [
            depth += 1
            if depth > max_depth:
                return True
        elif byte in (0x7D, 0x5D):  # } or ]
            depth -= 1
    return False


def decode_frame(
    raw: bytes,
    *,
    max_bytes: int = MAX_PIPE_MESSAGE_BYTES,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
) -> Dict[str, Any]:
    if len(raw) == 0 or len(raw) > max_bytes:
        raise NamedPipeSecurityError(f"Frame size {len(raw)} outside (0, {max_bytes}]")
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 1:
        raise NamedPipeSecurityError("max_depth must be a positive integer")
    if _json_nesting_depth_exceeded(raw, max_depth):
        raise NamedPipeSecurityError(
            f"JSON frame nesting exceeds maximum depth {max_depth}"
        )
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_dup_keys)
    except NamedPipeSecurityError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, MemoryError) as exc:
        raise NamedPipeSecurityError(f"Malformed JSON frame: {exc}") from exc
    if not isinstance(obj, dict):
        raise NamedPipeSecurityError("IPC frame must be a JSON object")
    return obj


def _win32_apis() -> Tuple[Any, Any]:
    if sys.platform != "win32":
        raise NamedPipeSecurityError("Named pipes require Windows")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    a32 = ctypes.WinDLL("advapi32", use_last_error=True)

    k32.GetCurrentProcess.argtypes = []
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    k32.GetCurrentProcessId.argtypes = []
    k32.GetCurrentProcessId.restype = wintypes.DWORD
    k32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    k32.ProcessIdToSessionId.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateEventW.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k32.CancelIoEx.restype = wintypes.BOOL
    k32.GetOverlappedResult.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    ]
    k32.GetOverlappedResult.restype = wintypes.BOOL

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
    k32.CreateNamedPipeW.restype = ctypes.c_void_p
    k32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k32.ConnectNamedPipe.restype = wintypes.BOOL
    k32.DisconnectNamedPipe.argtypes = [ctypes.c_void_p]
    k32.DisconnectNamedPipe.restype = wintypes.BOOL
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.ReadFile.restype = wintypes.BOOL
    k32.WriteFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.WriteFile.restype = wintypes.BOOL
    k32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
    k32.FlushFileBuffers.restype = wintypes.BOOL
    k32.GetNamedPipeClientProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
    k32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
    k32.GetNamedPipeClientSessionId.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
    k32.GetNamedPipeClientSessionId.restype = wintypes.BOOL
    k32.GetNamedPipeServerProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
    k32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
    k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.GetProcessTimes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
    ]
    k32.GetProcessTimes.restype = wintypes.BOOL
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    a32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    a32.OpenProcessToken.restype = wintypes.BOOL
    a32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    a32.GetTokenInformation.restype = wintypes.BOOL
    a32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    a32.ConvertSidToStringSidW.restype = wintypes.BOOL
    a32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    a32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    a32.GetSecurityInfo.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    a32.GetSecurityInfo.restype = wintypes.DWORD
    return k32, a32


def _sid_ptr_to_str(k32: Any, a32: Any, sid_ptr: int) -> str:
    str_ptr = ctypes.c_void_p()
    if not a32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
        raise NamedPipeSecurityError("ConvertSidToStringSidW failed", winerr=_last_error())
    try:
        return ctypes.wstring_at(str_ptr.value)
    finally:
        if str_ptr.value:
            k32.LocalFree(str_ptr.value)


def _inspect_process_identity(
    k32: Any,
    a32: Any,
    proc_handle: int,
    pid: int,
    session_id: int,
    *,
    require_integrity: bool = True,
) -> PipeClientIdentity:
    tok = ctypes.c_void_p()
    if not a32.OpenProcessToken(proc_handle, TOKEN_QUERY, ctypes.byref(tok)):
        raise NamedPipeSecurityError(
            f"OpenProcessToken failed for pid={pid}", winerr=_last_error()
        )
    try:
        # 1. TokenUser
        needed = wintypes.DWORD(0)
        a32.GetTokenInformation(tok.value, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
        buf_u = ctypes.create_string_buffer(needed.value)
        if not a32.GetTokenInformation(tok.value, TOKEN_USER_CLASS, buf_u, needed.value, ctypes.byref(needed)):
            raise NamedPipeSecurityError("GetTokenInformation(TokenUser) failed", winerr=_last_error())
        sa_u = _SID_AND_ATTRIBUTES.from_buffer(buf_u, 0)
        user_sid = _sid_ptr_to_str(k32, a32, sa_u.Sid)

        # 2. TokenIntegrityLevel (optional for server-identity verification)
        il_rid = 0
        if require_integrity:
            needed_il = wintypes.DWORD(0)
            a32.GetTokenInformation(tok.value, TOKEN_INTEGRITY_LEVEL_CLASS, None, 0, ctypes.byref(needed_il))
            buf_il = ctypes.create_string_buffer(needed_il.value)
            if not a32.GetTokenInformation(
                tok.value, TOKEN_INTEGRITY_LEVEL_CLASS, buf_il, needed_il.value, ctypes.byref(needed_il)
            ):
                raise NamedPipeSecurityError("GetTokenInformation(IL) failed", winerr=_last_error())
            sa_il = _SID_AND_ATTRIBUTES.from_buffer(buf_il, 0)
            il_str = _sid_ptr_to_str(k32, a32, sa_il.Sid)
            il_rid = int(il_str.rsplit("-", 1)[-1])

        # 3. Process image path
        img_len = wintypes.DWORD(1024)
        img_buf = ctypes.create_unicode_buffer(1024)
        if not k32.QueryFullProcessImageNameW(proc_handle, 0, img_buf, ctypes.byref(img_len)):
            raise NamedPipeSecurityError("QueryFullProcessImageNameW failed", winerr=_last_error())

        return PipeClientIdentity(
            pid=pid,
            session_id=session_id,
            user_sid=user_sid,
            integrity_rid=il_rid,
            image_path=img_buf.value,
        )
    finally:
        k32.CloseHandle(tok.value)


def current_process_identity() -> PipeClientIdentity:
    k32, a32 = _win32_apis()
    pid = int(k32.GetCurrentProcessId())
    sid = wintypes.DWORD(0)
    k32.ProcessIdToSessionId(pid, ctypes.byref(sid))
    return _inspect_process_identity(k32, a32, int(k32.GetCurrentProcess()), pid, int(sid.value))


class _Missing:
    """Sentinel used to make client identity arguments genuinely mandatory."""

    __slots__ = ()


_MISSING = _Missing()


def _validate_expected_server_sid(sid: Any) -> str:
    if sid is _MISSING or sid is None:
        raise NamedPipeSecurityError(
            "expected_server_sid is required; refusing to connect without server identity verification"
        )
    if not isinstance(sid, str) or not sid.strip():
        raise NamedPipeSecurityError("expected_server_sid must be a non-empty SID string")
    if not _SID_RE.match(sid):
        raise NamedPipeSecurityError(f"Malformed expected_server_sid: {sid!r}")
    if sid in _BROAD_PRINCIPAL_SIDS:
        raise NamedPipeSecurityError(
            f"Refusing broad principal as expected_server_sid: {sid}"
        )
    return sid


def _security_descriptor_to_sddl(k32: Any, a32: Any, sd_ptr: int) -> str:
    sddl_ptr = ctypes.c_void_p()
    sddl_len = wintypes.DWORD(0)
    if not a32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd_ptr,
        1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        ctypes.byref(sddl_ptr),
        ctypes.byref(sddl_len),
    ):
        raise NamedPipeSecurityError(
            "ConvertSecurityDescriptorToStringSecurityDescriptorW failed",
            winerr=_last_error(),
        )
    try:
        return ctypes.wstring_at(sddl_ptr.value)
    finally:
        if sddl_ptr.value:
            k32.LocalFree(sddl_ptr.value)


def _sddl_broad_principal(sddl: str) -> Optional[str]:
    """Return the first broad trustee found in an SDDL DACL, else ``None``."""
    for alias in _BROAD_PRINCIPAL_SDDL_ALIASES:
        if f";;;{alias})" in sddl:
            return alias
    for sid in _BROAD_PRINCIPAL_SIDS:
        if f";;;{sid})" in sddl:
            return sid
    return None


def _process_creation_time(k32: Any, proc_handle: int, pid: int) -> int:
    """Return a process creation timestamp (100 ns units) for PID-reuse checks."""
    creation = wintypes.FILETIME()
    exited = wintypes.FILETIME()
    kernel = wintypes.FILETIME()
    user = wintypes.FILETIME()
    if not k32.GetProcessTimes(
        proc_handle,
        ctypes.byref(creation),
        ctypes.byref(exited),
        ctypes.byref(kernel),
        ctypes.byref(user),
    ):
        raise NamedPipeSecurityError(
            f"GetProcessTimes failed for pid={pid}", winerr=_last_error()
        )
    return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)


def _verify_server_process_identity(
    k32: Any,
    a32: Any,
    pipe_handle: int,
    expected_sid: str,
    expected_exe: Optional[str],
) -> PipeClientIdentity:
    """Verify the pipe server's live process token and image, failing closed."""
    pid = wintypes.ULONG(0)
    if not k32.GetNamedPipeServerProcessId(pipe_handle, ctypes.byref(pid)):
        raise NamedPipeSecurityError(
            "GetNamedPipeServerProcessId failed", winerr=_last_error()
        )
    if int(pid.value) == 0:
        raise NamedPipeSecurityError("GetNamedPipeServerProcessId returned pid=0")

    proc_h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid.value))
    if not proc_h:
        raise NamedPipeSecurityError(
            f"OpenProcess failed for server pid={pid.value}",
            winerr=_last_error(),
        )
    try:
        exit_code = wintypes.DWORD(0)
        if not k32.GetExitCodeProcess(proc_h, ctypes.byref(exit_code)):
            raise NamedPipeSecurityError(
                "GetExitCodeProcess(server) failed", winerr=_last_error()
            )
        if exit_code.value != STILL_ACTIVE:
            raise NamedPipeSecurityError("Server process terminated during verification")
        creation_time = _process_creation_time(k32, int(proc_h), int(pid.value))
        ident = _inspect_process_identity(
            k32, a32, int(proc_h), int(pid.value), 0, require_integrity=False
        )
        if ident.user_sid != expected_sid:
            raise NamedPipeSecurityError(
                f"Server process SID mismatch: {ident.user_sid} != {expected_sid}"
            )
        if expected_exe is not None:
            if os.path.normcase(os.path.abspath(ident.image_path)) != os.path.normcase(
                os.path.abspath(expected_exe)
            ):
                raise NamedPipeSecurityError(
                    f"Server process image mismatch: {ident.image_path!r} != {expected_exe!r}"
                )
        # Re-open the PID after inspection and compare the kernel creation time.
        # A recycled PID denotes a different process object; fail closed. (A
        # second GetNamedPipeServerProcessId would not help: the pipe object
        # keeps reporting the original PID even after that process exits.)
        recheck_h = k32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid.value)
        )
        if not recheck_h:
            raise NamedPipeSecurityError(
                "Server process exited during identity verification",
                winerr=_last_error(),
            )
        try:
            creation_again = _process_creation_time(k32, int(recheck_h), int(pid.value))
        finally:
            k32.CloseHandle(recheck_h)
        if creation_again != creation_time:
            raise NamedPipeSecurityError(
                "Server PID was reused during identity verification"
            )
        return ident
    finally:
        k32.CloseHandle(proc_h)


def _wait_until_deadline(k32: Any, pipe_h: int, event: int, ov: Any, deadline: float, what: str) -> None:
    """Wait for an overlapped operation without ever extending the deadline."""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            k32.CancelIoEx(pipe_h, ctypes.byref(ov))
            raise NamedPipeSecurityError(
                f"Pipe {what} deadline exceeded", winerr=WAIT_TIMEOUT
            )
        slice_ms = max(1, min(1000, int(remaining * 1000)))
        wrc = k32.WaitForSingleObject(event, slice_ms)
        if wrc == WAIT_OBJECT_0:
            return
        if wrc != WAIT_TIMEOUT:
            k32.CancelIoEx(pipe_h, ctypes.byref(ov))
            raise NamedPipeSecurityError(
                f"WaitForSingleObject({what}) failed (wrc={wrc})",
                winerr=_last_error(),
            )
        # WAIT_TIMEOUT only ends the slice; the absolute deadline still applies.


def _overlapped_read_exact(
    k32: Any,
    pipe_h: int,
    nbytes: int,
    timeout_ms: int,
    *,
    deadline: Optional[float] = None,
) -> bytes:
    if deadline is None:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
    out = bytearray()
    while len(out) < nbytes:
        if deadline - time.monotonic() <= 0:
            raise NamedPipeSecurityError(
                "Pipe read deadline exceeded", winerr=WAIT_TIMEOUT
            )
        ev = k32.CreateEventW(None, True, False, None)
        if not ev:
            raise NamedPipeSecurityError("CreateEventW failed", winerr=_last_error())
        try:
            ov = _OVERLAPPED(hEvent=ev)
            chunk_len = nbytes - len(out)
            buf = ctypes.create_string_buffer(chunk_len)
            got = wintypes.DWORD(0)
            _set_last_error(0)
            ok = k32.ReadFile(pipe_h, buf, chunk_len, ctypes.byref(got), ctypes.byref(ov))
            err = _last_error()
            if not ok:
                if err != ERROR_IO_PENDING:
                    raise NamedPipeSecurityError(f"ReadFile failed (winerr={err})", winerr=err)
                _wait_until_deadline(k32, pipe_h, ev, ov, deadline, "read")
                if not k32.GetOverlappedResult(pipe_h, ctypes.byref(ov), ctypes.byref(got), False):
                    err2 = _last_error()
                    raise NamedPipeSecurityError(f"GetOverlappedResult(read) failed (winerr={err2})", winerr=err2)
            if got.value == 0:
                raise NamedPipeSecurityError("Pipe EOF before frame completed", winerr=ERROR_BROKEN_PIPE)
            out.extend(buf.raw[: got.value])
        finally:
            k32.CloseHandle(ev)
    return bytes(out)


def _overlapped_write_all(
    k32: Any,
    pipe_h: int,
    data: bytes,
    timeout_ms: int,
    *,
    deadline: Optional[float] = None,
) -> None:
    if deadline is None:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
    if deadline - time.monotonic() <= 0:
        raise NamedPipeSecurityError("Pipe write deadline exceeded", winerr=WAIT_TIMEOUT)
    ev = k32.CreateEventW(None, True, False, None)
    if not ev:
        raise NamedPipeSecurityError("CreateEventW failed", winerr=_last_error())
    try:
        ov = _OVERLAPPED(hEvent=ev)
        written = wintypes.DWORD(0)
        buf = ctypes.create_string_buffer(data, len(data))
        _set_last_error(0)
        ok = k32.WriteFile(pipe_h, buf, len(data), ctypes.byref(written), ctypes.byref(ov))
        err = _last_error()
        if not ok:
            if err != ERROR_IO_PENDING:
                raise NamedPipeSecurityError(f"WriteFile failed (winerr={err})", winerr=err)
            _wait_until_deadline(k32, pipe_h, ev, ov, deadline, "write")
            if not k32.GetOverlappedResult(pipe_h, ctypes.byref(ov), ctypes.byref(written), False):
                err2 = _last_error()
                raise NamedPipeSecurityError(f"GetOverlappedResult(write) failed (winerr={err2})", winerr=err2)
        if written.value != len(data):
            raise NamedPipeSecurityError("Incomplete pipe write")
    finally:
        k32.CloseHandle(ev)


def read_framed_message(
    k32: Any,
    pipe_h: int,
    *,
    max_bytes: int,
    timeout_ms: int,
    deadline: Optional[float] = None,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
) -> Dict[str, Any]:
    if deadline is None:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
    # Header and body share one absolute deadline: a slow trickle cannot reset it.
    hdr = _overlapped_read_exact(k32, pipe_h, 4, timeout_ms, deadline=deadline)
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > max_bytes:
        raise NamedPipeSecurityError(f"Rejected pipe frame length={length} (max={max_bytes})")
    body = _overlapped_read_exact(k32, pipe_h, length, timeout_ms, deadline=deadline)
    return decode_frame(body, max_bytes=max_bytes, max_depth=max_depth)


def write_framed_message(
    k32: Any,
    pipe_h: int,
    payload: Dict[str, Any],
    *,
    max_bytes: int,
    timeout_ms: int,
    deadline: Optional[float] = None,
) -> None:
    frame = encode_frame(payload, max_bytes=max_bytes)
    _overlapped_write_all(k32, pipe_h, frame, timeout_ms, deadline=deadline)


class NamedPipeServer:
    """Single-instance, SDDL-protected, client-authenticating Named Pipe server."""

    def __init__(self, cfg: NamedPipeSecurityConfig, *, first_instance: bool = True) -> None:
        self.cfg = cfg
        self._k32, self._a32 = _win32_apis()
        self._handle: Optional[int] = None
        self._create_pipe(first_instance=first_instance)

    def _create_pipe(self, *, first_instance: bool) -> None:
        sddl = build_pipe_sddl(self.cfg.server_sid, self.cfg.allowed_client_sid)
        sd_ptr = ctypes.c_void_p()
        sd_sz = wintypes.DWORD(0)
        if not self._a32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(sd_ptr), ctypes.byref(sd_sz)
        ):
            raise NamedPipeSecurityError("SDDL conversion failed", winerr=_last_error())
        try:
            sa = _SECURITY_ATTRIBUTES(
                nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
                lpSecurityDescriptor=sd_ptr.value,
                bInheritHandle=False,  # Never inherited by child processes
            )
            open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
            if first_instance:
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
            pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
            h = self._k32.CreateNamedPipeW(
                self.cfg.pipe_name,
                open_mode,
                pipe_mode,
                1,
                65536,
                65536,
                self.cfg.io_timeout_ms,
                ctypes.byref(sa),
            )
            if not h or h == INVALID_HANDLE_VALUE:
                err = _last_error()
                raise NamedPipeSecurityError(f"CreateNamedPipeW failed (winerr={err})", winerr=err)
            self._handle = int(h)
        finally:
            if sd_ptr.value:
                self._k32.LocalFree(sd_ptr.value)

    def accept_and_authenticate(self, *, timeout_ms: Optional[int] = None) -> PipeClientIdentity:
        assert self._handle is not None
        to = self.cfg.io_timeout_ms if timeout_ms is None else timeout_ms
        ev = self._k32.CreateEventW(None, True, False, None)
        if not ev:
            raise NamedPipeSecurityError("CreateEventW failed", winerr=_last_error())
        try:
            ov = _OVERLAPPED(hEvent=ev)
            _set_last_error(0)
            ok = self._k32.ConnectNamedPipe(self._handle, ctypes.byref(ov))
            err = _last_error()
            if not ok and err != ERROR_PIPE_CONNECTED:
                if err != ERROR_IO_PENDING:
                    raise NamedPipeSecurityError(f"ConnectNamedPipe failed (winerr={err})", winerr=err)
                deadline = time.monotonic() + (to / 1000.0)
                _wait_until_deadline(self._k32, self._handle, ev, ov, deadline, "accept")
        except Exception:
            self.disconnect()
            raise
        finally:
            self._k32.CloseHandle(ev)

        try:
            return self._authenticate_connected_client()
        except Exception:
            # C2: every authentication failure closes the instance so the serve
            # loop cannot re-authenticate the same still-connected client.
            self.disconnect()
            raise

    def _authenticate_connected_client(self) -> PipeClientIdentity:
        assert self._handle is not None
        try:
            pid = wintypes.ULONG(0)
            if not self._k32.GetNamedPipeClientProcessId(self._handle, ctypes.byref(pid)):
                raise NamedPipeSecurityError(
                    "GetNamedPipeClientProcessId failed", winerr=_last_error()
                )
            sess = wintypes.ULONG(0)
            if not self._k32.GetNamedPipeClientSessionId(self._handle, ctypes.byref(sess)):
                raise NamedPipeSecurityError(
                    "GetNamedPipeClientSessionId failed", winerr=_last_error()
                )
            # Open handle to client PID while pipe is connected, then verify token & session
            proc_h = self._k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid.value))
            if not proc_h:
                raise NamedPipeSecurityError(
                    f"OpenProcess failed for client pid={pid.value}", winerr=_last_error()
                )
            try:
                ident = _inspect_process_identity(self._k32, self._a32, int(proc_h), int(pid.value), int(sess.value))
            finally:
                self._k32.CloseHandle(proc_h)

            if ident.session_id <= 0 or ident.session_id != self.cfg.expected_session_id:
                raise NamedPipeSecurityError(
                    f"Unauthorized client session_id={ident.session_id} (expected {self.cfg.expected_session_id})"
                )
            if ident.user_sid != self.cfg.allowed_client_sid:
                raise NamedPipeSecurityError(
                    f"Unauthorized client SID={ident.user_sid} (expected {self.cfg.allowed_client_sid})"
                )
            if ident.integrity_rid < self.cfg.min_integrity_rid:
                raise NamedPipeSecurityError(
                    f"Client integrity {ident.integrity_rid} below minimum {self.cfg.min_integrity_rid}"
                )
            if self.cfg.allowed_client_exe is not None:
                if os.path.normcase(os.path.abspath(ident.image_path)) != os.path.normcase(
                    os.path.abspath(self.cfg.allowed_client_exe)
                ):
                    raise NamedPipeSecurityError(f"Unauthorized client executable: {ident.image_path!r}")
            return ident
        except Exception:
            self.disconnect()
            raise

    def read_message(
        self, *, timeout_ms: Optional[int] = None, deadline: Optional[float] = None
    ) -> Dict[str, Any]:
        assert self._handle is not None
        to = self.cfg.frame_timeout_ms if timeout_ms is None else timeout_ms
        if deadline is None:
            deadline = time.monotonic() + (to / 1000.0)
        return read_framed_message(
            self._k32,
            self._handle,
            max_bytes=self.cfg.max_message_bytes,
            timeout_ms=to,
            deadline=deadline,
            max_depth=self.cfg.max_json_nesting_depth,
        )

    def write_message(
        self,
        payload: Dict[str, Any],
        *,
        timeout_ms: Optional[int] = None,
        deadline: Optional[float] = None,
    ) -> None:
        assert self._handle is not None
        to = self.cfg.io_timeout_ms if timeout_ms is None else timeout_ms
        if deadline is None:
            deadline = time.monotonic() + (to / 1000.0)
        write_framed_message(
            self._k32,
            self._handle,
            payload,
            max_bytes=self.cfg.max_message_bytes,
            timeout_ms=to,
            deadline=deadline,
        )

    def disconnect(self) -> None:
        if self._handle is not None:
            self._k32.DisconnectNamedPipe(self._handle)

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._k32.DisconnectNamedPipe(self._handle)
            finally:
                self._k32.CloseHandle(self._handle)
                self._handle = None


class NamedPipeClient:
    """Client for the disposable Broker Named Pipe with mandatory server identity verification."""

    def __init__(
        self,
        pipe_name: str,
        *,
        expected_server_sid: Union[str, _Missing] = _MISSING,
        expected_server_exe: Union[str, _Missing] = _MISSING,
        max_message_bytes: int = MAX_PIPE_MESSAGE_BYTES,
        io_timeout_ms: int = 5000,
    ) -> None:
        # Validate identity requirements before touching any Win32 API so that
        # missing or malformed identity fails closed deterministically.
        validated_sid = _validate_expected_server_sid(expected_server_sid)
        if expected_server_exe is _MISSING or expected_server_exe is None:
            raise NamedPipeSecurityError(
                "expected_server_exe is required; refusing to connect without server image verification"
            )
        if not isinstance(expected_server_exe, str) or not expected_server_exe.strip():
            raise NamedPipeSecurityError("expected_server_exe must be a non-empty path")

        self._k32, self._a32 = _win32_apis()
        self._max_bytes = max_message_bytes
        self._timeout_ms = io_timeout_ms
        self._handle: Optional[int] = None

        sa = _SECURITY_ATTRIBUTES(
            nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
            lpSecurityDescriptor=None,
            bInheritHandle=False,  # Never inherited by child UI workers
        )
        flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
        h = self._k32.CreateFileW(
            pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            ctypes.byref(sa),
            OPEN_EXISTING,
            flags,
            None,
        )
        if not h or h == INVALID_HANDLE_VALUE:
            err = _last_error()
            raise NamedPipeSecurityError(f"CreateFileW(pipe) failed (winerr={err})", winerr=err)
        self._handle = int(h)
        try:
            self._verify_server_identity(validated_sid, expected_server_exe)
        except Exception:
            self.close()
            raise

    def _verify_server_identity(
        self, expected_server_sid: str, expected_server_exe: str
    ) -> None:
        assert self._handle is not None
        owner_ptr = ctypes.c_void_p()
        sd_ptr = ctypes.c_void_p()
        rc = self._a32.GetSecurityInfo(
            self._handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_ptr),
            None,
            None,
            None,
            ctypes.byref(sd_ptr),
        )
        if rc != 0:
            raise NamedPipeSecurityError(
                f"GetSecurityInfo(pipe) failed (winerr={rc})", winerr=rc
            )
        try:
            if not owner_ptr.value or not sd_ptr.value:
                raise NamedPipeSecurityError("Pipe security descriptor is missing owner/DACL")
            owner_sid = _sid_ptr_to_str(self._k32, self._a32, owner_ptr.value)
            if owner_sid != expected_server_sid:
                raise NamedPipeSecurityError(
                    f"Pipe server owner mismatch: {owner_sid} != {expected_server_sid}"
                )
            sddl = _security_descriptor_to_sddl(self._k32, self._a32, sd_ptr.value)
            if "D:" not in sddl or "NO_ACCESS_CONTROL" in sddl:
                raise NamedPipeSecurityError(
                    f"Pipe has a missing or NULL DACL: {sddl!r}"
                )
            broad = _sddl_broad_principal(sddl)
            if broad is not None:
                raise NamedPipeSecurityError(
                    f"Pipe DACL grants broad principal {broad!r}"
                )
        finally:
            if sd_ptr.value:
                self._k32.LocalFree(sd_ptr.value)
        _verify_server_process_identity(
            self._k32,
            self._a32,
            self._handle,
            expected_server_sid,
            expected_server_exe,
        )

    def request(self, payload: Dict[str, Any], *, timeout_ms: Optional[int] = None) -> Dict[str, Any]:
        assert self._handle is not None
        to = self._timeout_ms if timeout_ms is None else timeout_ms
        # One absolute deadline covers both the write and the complete response.
        deadline = time.monotonic() + (to / 1000.0)
        write_framed_message(
            self._k32,
            self._handle,
            payload,
            max_bytes=self._max_bytes,
            timeout_ms=to,
            deadline=deadline,
        )
        return read_framed_message(
            self._k32,
            self._handle,
            max_bytes=self._max_bytes,
            timeout_ms=to,
            deadline=deadline,
        )

    def close(self) -> None:
        if self._handle is not None:
            self._k32.CloseHandle(self._handle)
            self._handle = None
