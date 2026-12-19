"""Secure file and directory creation helpers.

All OpenJarvis data files under ``~/.openjarvis/`` should be created
through these helpers to ensure consistent, restrictive permissions.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

_TOKEN_QUERY = 0x0008
_TOKEN_USER_CLASS = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SDDL_REVISION_1 = 1
_ERROR_INSUFFICIENT_BUFFER = 122

_ACE_PATTERN = re.compile(r"\(([^)]*)\)")


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", ctypes.c_uint32),
    ]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [
        ("User", _SID_AND_ATTRIBUTES),
    ]


def _win32_libs() -> tuple[Any, Any]:
    """Load and configure kernel32/advapi32 with explicit signatures on Windows."""
    if sys.platform != "win32":
        raise RuntimeError("Windows ACL helpers are only available on win32")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]

    c_handle = ctypes.c_void_p
    c_bool = ctypes.c_int32
    c_dword = ctypes.c_uint32

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = c_handle

    kernel32.CloseHandle.argtypes = [c_handle]
    kernel32.CloseHandle.restype = c_bool

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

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
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = c_bool

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        c_dword,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(c_dword),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = c_bool

    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        c_dword,
        c_dword,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(c_dword),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = c_bool

    advapi32.SetFileSecurityW.argtypes = [ctypes.c_wchar_p, c_dword, ctypes.c_void_p]
    advapi32.SetFileSecurityW.restype = c_bool

    advapi32.GetFileSecurityW.argtypes = [
        ctypes.c_wchar_p,
        c_dword,
        ctypes.c_void_p,
        c_dword,
        ctypes.POINTER(c_dword),
    ]
    advapi32.GetFileSecurityW.restype = c_bool

    return kernel32, advapi32


def get_windows_current_user_sid() -> str:
    """Return the string SID of the current Windows process token user."""
    kernel32, advapi32 = _win32_libs()
    proc = kernel32.GetCurrentProcess()
    token = ctypes.c_void_p()
    if not advapi32.OpenProcessToken(proc, _TOKEN_QUERY, ctypes.byref(token)):
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise OSError(err, f"OpenProcessToken failed (winerr={err})")
    try:
        needed = ctypes.c_uint32(0)
        advapi32.GetTokenInformation(
            token.value, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
        )
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        if needed.value == 0 or (err and err != _ERROR_INSUFFICIENT_BUFFER):
            raise OSError(err, f"GetTokenInformation sizing failed (winerr={err})")
        buf = (ctypes.c_ubyte * needed.value)()
        if not advapi32.GetTokenInformation(
            token.value, _TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise OSError(err, f"GetTokenInformation failed (winerr={err})")
        tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        sid_ptr = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise OSError(err, f"ConvertSidToStringSidW failed (winerr={err})")
        try:
            if not sid_ptr.value:
                raise OSError("ConvertSidToStringSidW returned empty SID")
            return ctypes.wstring_at(sid_ptr.value)
        finally:
            if sid_ptr.value:
                kernel32.LocalFree(sid_ptr.value)
    finally:
        kernel32.CloseHandle(token.value)


def get_windows_security_descriptor_sddl(path: Path) -> str:
    """Return the owner + DACL SDDL string for *path* on Windows."""
    kernel32, advapi32 = _win32_libs()
    sec_info = _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION
    needed = ctypes.c_uint32(0)
    advapi32.GetFileSecurityW(str(path), sec_info, None, 0, ctypes.byref(needed))
    err = ctypes.get_last_error()  # type: ignore[attr-defined]
    if needed.value == 0 or (err and err != _ERROR_INSUFFICIENT_BUFFER):
        raise OSError(err, f"GetFileSecurityW sizing failed for {path} (winerr={err})")
    buf = (ctypes.c_ubyte * needed.value)()
    if not advapi32.GetFileSecurityW(str(path), sec_info, buf, needed.value, ctypes.byref(needed)):
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise OSError(err, f"GetFileSecurityW failed for {path} (winerr={err})")
    sddl_ptr = ctypes.c_void_p()
    sddl_len = ctypes.c_uint32(0)
    if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        buf,
        _SDDL_REVISION_1,
        sec_info,
        ctypes.byref(sddl_ptr),
        ctypes.byref(sddl_len),
    ):
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise OSError(
            err,
            f"ConvertSecurityDescriptorToStringSecurityDescriptorW failed (winerr={err})",
        )
    try:
        if not sddl_ptr.value:
            raise OSError("ConvertSecurityDescriptorToStringSecurityDescriptorW returned empty string")
        return ctypes.wstring_at(sddl_ptr.value)
    finally:
        if sddl_ptr.value:
            kernel32.LocalFree(sddl_ptr.value)


def parse_sddl_dacl(sddl: str) -> tuple[bool, list[tuple[str, str, str, str]]]:
    """Parse ``D:...`` section of an SDDL string into ``(is_protected, aces)``.

    Each ACE tuple is ``(ace_type, ace_flags, rights, trustee_sid)``.
    """
    d_idx = sddl.find("D:")
    if d_idx < 0:
        return False, []
    rest = sddl[d_idx + 2 :]
    s_idx = rest.find("S:")
    if s_idx >= 0:
        rest = rest[:s_idx]
    first_paren = rest.find("(")
    header = rest if first_paren < 0 else rest[:first_paren]
    is_protected = "P" in header
    aces: list[tuple[str, str, str, str]] = []
    for raw_ace in _ACE_PATTERN.findall(rest):
        parts = raw_ace.split(";")
        if len(parts) >= 6:
            aces.append((parts[0], parts[1], parts[2], parts[5]))
    return is_protected, aces


def apply_windows_owner_only_acl(path: Path, *, is_dir: bool) -> None:
    """Apply a protected DACL granting full access only to the current user SID."""
    kernel32, advapi32 = _win32_libs()
    user_sid = get_windows_current_user_sid()
    sddl = (
        f"D:P(A;OICI;GA;;;{user_sid})"
        if is_dir
        else f"D:P(A;;FA;;;{user_sid})"
    )
    sd_ptr = ctypes.c_void_p()
    sd_size = ctypes.c_uint32(0)
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), ctypes.byref(sd_size)
    ):
        err = ctypes.get_last_error()  # type: ignore[attr-defined]
        raise OSError(
            err,
            f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed (winerr={err})",
        )
    try:
        sec_info = _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION
        if not advapi32.SetFileSecurityW(str(path), sec_info, sd_ptr.value):
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            raise OSError(err, f"SetFileSecurityW failed for {path} (winerr={err})")
    finally:
        if sd_ptr.value:
            kernel32.LocalFree(sd_ptr.value)


def restrict_path_permissions(
    path: Path,
    *,
    mode: int,
    is_dir: bool = False,
) -> None:
    """Enforce restrictive owner-only permissions on POSIX and Windows."""
    if sys.platform == "win32":
        apply_windows_owner_only_acl(path, is_dir=is_dir)
    else:
        os.chmod(path, mode)


def secure_mkdir(path: Path, mode: int = 0o700) -> Path:
    """Create a directory with restrictive permissions.

    Creates parent directories as needed, then sets *mode* on the
    target directory (even if it already exists). On Windows, applies a
    protected owner-only DACL blocking parent ACL inheritance.
    """
    path.mkdir(parents=True, exist_ok=True)
    restrict_path_permissions(path, mode=mode, is_dir=True)
    return path


def secure_create(path: Path, mode: int = 0o600) -> Path:
    """Ensure a file exists with restrictive permissions.

    Creates the parent directory with ``0o700`` if needed, touches the
    file if it doesn't exist, and sets *mode* on it. On Windows, applies a
    protected owner-only DACL blocking parent ACL inheritance.
    """
    secure_mkdir(path.parent, mode=0o700)
    if not path.exists():
        path.touch()
    restrict_path_permissions(path, mode=mode, is_dir=False)
    return path


def secure_write_text(
    path: Path,
    content: str,
    *,
    mode: int = 0o600,
    encoding: str = "utf-8",
) -> Path:
    """Atomically replace *path* with owner-only text content.

    The temporary file is created in the destination directory so
    :func:`os.replace` remains atomic. Permissions (POSIX mode or Windows
    protected owner-only DACL) are restricted before secret bytes are
    written, then re-applied after replacement for platforms whose replace
    semantics preserve the destination's prior mode or ACL.
    """
    secure_mkdir(path.parent, mode=0o700)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    temporary_path = Path(temporary_name)
    fd_owned = True
    try:
        if sys.platform == "win32":
            apply_windows_owner_only_acl(temporary_path, is_dir=False)
        elif hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        handle = os.fdopen(fd, "w", encoding=encoding)
        fd_owned = False
        with handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        restrict_path_permissions(path, mode=mode, is_dir=False)
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        temporary_path.unlink(missing_ok=True)
        raise
    return path


def secure_write_json(path: Path, payload: Any, *, mode: int = 0o600) -> Path:
    """Atomically persist JSON with restrictive permissions."""
    return secure_write_text(
        path,
        json.dumps(payload, indent=2),
        mode=mode,
        encoding="utf-8",
    )
