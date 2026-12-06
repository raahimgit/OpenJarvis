"""Phase 2 prototype: Windows CreateRestrictedToken + CreateProcessAsUserW + safe UI limits.

Strictly isolated prototype module; does not modify P4.6B Phase 1 production paths
or real coordinator SQLite/DPAPI ACLs.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from jarvis_core.workers.process_supervisor import (
    CREATE_NEW_PROCESS_GROUP,
    CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT,
    DETACHED_PROCESS,
    EXTENDED_STARTUPINFO_PRESENT,
    HANDLE_FLAG_INHERIT,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
    STARTF_USESTDHANDLES,
    WorkerContainmentError,
    _JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    _PROCESS_INFORMATION,
    _STARTUPINFOEXW,
    _WindowsProcessHandle,
    _configure_kernel32,
    _create_configured_job_object,
    _encode_windows_env_block,
    build_restricted_windows_env,
    resolve_neutral_working_dir,
    validate_pythonpath_entries,
)

# Token & CreateRestrictedToken constants
TOKEN_ASSIGN_PRIMARY = 0x0001
TOKEN_DUPLICATE = 0x0002
TOKEN_QUERY = 0x0008
DISABLE_MAX_PRIVILEGE = 0x00000001
WRITE_RESTRICTED = 0x00000008
WIN_RESTRICTED_CODE_SID = 30  # Well-known S-1-5-12 (NT AUTHORITY\RESTRICTED)

# Job Object Basic UI Restrictions (Class 4) — explicitly excludes UILIMIT_HANDLES (0x1)
JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS = 4
JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008
JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010
JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040
JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080
SAFE_JOB_UI_RESTRICTIONS = (
    JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
)


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", ctypes.c_uint32),
    ]


class _JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
    _fields_ = [("UIRestrictionsClass", ctypes.c_uint32)]


@dataclass(frozen=True, slots=True)
class RestrictedTokenConfig:
    """Prototype configuration for CreateRestrictedToken + CreateProcessAsUserW."""

    disable_max_privilege: bool = True
    write_restricted: bool = True
    use_restricted_sid: bool = True
    active_process_limit: Optional[int] = 1
    restrict_child_processes: bool = True
    ui_restrictions_mask: Optional[int] = SAFE_JOB_UI_RESTRICTIONS


def _configure_advapi32(advapi32: Any) -> Any:
    c_handle = ctypes.c_void_p
    c_bool = ctypes.c_int32
    c_dword = ctypes.c_uint32
    specs = {
        "OpenProcessToken": ([c_handle, c_dword, ctypes.POINTER(c_handle)], c_bool),
        "CreateWellKnownSid": (
            [c_dword, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(c_dword)],
            c_bool,
        ),
        "CreateRestrictedToken": (
            [
                c_handle,
                c_dword,
                c_dword,
                ctypes.c_void_p,
                c_dword,
                ctypes.c_void_p,
                c_dword,
                ctypes.c_void_p,
                ctypes.POINTER(c_handle),
            ],
            c_bool,
        ),
        "CreateProcessAsUserW": (
            [
                c_handle,
                ctypes.c_wchar_p,
                ctypes.c_wchar_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                c_bool,
                c_dword,
                ctypes.c_void_p,
                ctypes.c_wchar_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ],
            c_bool,
        ),
    }
    for name, (argtypes, restype) in specs.items():
        fn = getattr(advapi32, name, None)
        if fn is not None:
            fn.argtypes = argtypes
            fn.restype = restype
    return advapi32


def build_restricted_token_flags(cfg: RestrictedTokenConfig) -> int:
    flags = 0
    if cfg.disable_max_privilege:
        flags |= DISABLE_MAX_PRIVILEGE
    if cfg.write_restricted:
        flags |= WRITE_RESTRICTED
    return flags


def create_restricted_primary_token(
    *,
    cfg: RestrictedTokenConfig,
    kernel32: Any,
    advapi32: Any,
) -> int:
    """Create a restricted primary token from the current process token."""
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    cur_token = ctypes.c_void_p()
    desired = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), desired, ctypes.byref(cur_token)
    ):
        raise WorkerContainmentError("OpenProcessToken failed")

    sid_buf = None
    restrict_arr = None
    restrict_count = 0
    new_token = ctypes.c_void_p()
    try:
        if cfg.use_restricted_sid:
            sid_size = ctypes.c_uint32(68)
            sid_buf = ctypes.create_string_buffer(sid_size.value)
            if not advapi32.CreateWellKnownSid(
                WIN_RESTRICTED_CODE_SID, None, sid_buf, ctypes.byref(sid_size)
            ):
                raise WorkerContainmentError("CreateWellKnownSid(RESTRICTED) failed")
            restrict_arr = (_SID_AND_ATTRIBUTES * 1)()
            restrict_arr[0].Sid = ctypes.cast(sid_buf, ctypes.c_void_p)
            restrict_arr[0].Attributes = 0
            restrict_count = 1

        flags = build_restricted_token_flags(cfg)
        ok = advapi32.CreateRestrictedToken(
            cur_token.value,
            flags,
            0,
            None,
            0,
            None,
            restrict_count,
            ctypes.byref(restrict_arr) if restrict_arr is not None else None,
            ctypes.byref(new_token),
        )
        if not ok or not new_token.value:
            raise WorkerContainmentError(
                f"CreateRestrictedToken(flags={flags:#x}) failed"
            )
        return int(new_token.value)
    finally:
        if cur_token.value:
            kernel32.CloseHandle(cur_token.value)


def spawn_restricted_worker_prototype(
    cmd: Sequence[str],
    *,
    worker_id: str,
    attempt_id: str,
    cfg: RestrictedTokenConfig,
    base_env: Optional[Mapping[str, str]] = None,
    neutral_cwd: Optional[Path | str] = None,
) -> _WindowsProcessHandle:
    """Spawn a worker under CreateRestrictedToken + CreateProcessAsUserW + Job Object."""
    if sys.platform != "win32":
        raise WorkerContainmentError("Restricted token prototype requires Windows")

    from jarvis_core.workers.process_supervisor import WindowsProcessSupervisor

    kernel32 = _configure_kernel32(ctypes.windll.kernel32)  # type: ignore[attr-defined]
    advapi32 = _configure_advapi32(ctypes.windll.advapi32)  # type: ignore[attr-defined]

    pkg_root = Path(__file__).resolve().parents[2]
    venv_site = Path(sys.prefix) / "Lib" / "site-packages"
    allowed_pp_roots = [p for p in (pkg_root, venv_site) if p.exists()]
    filtered_env = build_restricted_windows_env(
        base_env,
        require_core_vars=True,
        allowed_pythonpath_roots=allowed_pp_roots,
    )
    effective_cmd = list(cmd)
    if cfg.restrict_child_processes and effective_cmd and effective_cmd[0] == sys.executable:
        base_exe = getattr(sys, "_base_executable", None)
        if base_exe and base_exe != sys.executable and Path(base_exe).exists():
            effective_cmd[0] = base_exe
            extra_pp = [str(p) for p in (pkg_root, venv_site) if p.is_dir()]
            if extra_pp:
                cur_pp = filtered_env.get("PYTHONPATH", "")
                merged_pp = os.pathsep.join([*extra_pp, *([cur_pp] if cur_pp else [])])
                filtered_env["PYTHONPATH"] = validate_pythonpath_entries(
                    merged_pp, allowed_roots=allowed_pp_roots
                )

    exe0 = effective_cmd[0]
    app_name = exe0 if Path(exe0).is_absolute() else shutil.which(exe0, path=filtered_env.get("PATH"))
    if not app_name:
        raise WorkerContainmentError(f"Could not resolve executable: {exe0!r}")

    env_block = _encode_windows_env_block(filtered_env)
    worker_cwd = resolve_neutral_working_dir(neutral_cwd, env=base_env, require_system_root=True)

    job_handle = _create_configured_job_object(
        kernel32, active_process_limit=cfg.active_process_limit
    )
    if job_handle is None:
        raise WorkerContainmentError("Failed to create Job Object")

    if cfg.ui_restrictions_mask is not None:
        ui_info = _JOBOBJECT_BASIC_UI_RESTRICTIONS(UIRestrictionsClass=cfg.ui_restrictions_mask)
        if not kernel32.SetInformationJobObject(
            job_handle,
            JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
            ctypes.byref(ui_info),
            ctypes.sizeof(ui_info),
        ):
            kernel32.CloseHandle(job_handle)
            raise WorkerContainmentError("SetInformationJobObject(BASIC_UI_RESTRICTIONS) failed")

    token_handle = create_restricted_primary_token(cfg=cfg, kernel32=kernel32, advapi32=advapi32)
    sup_helper = WindowsProcessSupervisor(kernel32=kernel32)
    child_handles: list[int] = []
    stdin_stream = stdout_stream = stderr_stream = None
    proc_handle = thread_handle = None
    attr_buf = None
    attr_initialized = False

    try:
        _, child_in, stdin_stream = sup_helper._create_inheritable_pipe(child_reads=True)
        child_handles.append(child_in)
        _, child_out, stdout_stream = sup_helper._create_inheritable_pipe(child_reads=False)
        child_handles.append(child_out)
        _, child_err, stderr_stream = sup_helper._create_inheritable_pipe(child_reads=False)
        child_handles.append(child_err)

        attr_count = 2 if cfg.restrict_child_processes else 1
        attr_size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, attr_count, 0, ctypes.byref(attr_size))
        attr_buf = ctypes.create_string_buffer(attr_size.value)
        if not kernel32.InitializeProcThreadAttributeList(
            attr_buf, attr_count, 0, ctypes.byref(attr_size)
        ):
            raise WorkerContainmentError("InitializeProcThreadAttributeList failed")
        attr_initialized = True

        handle_arr = (ctypes.c_void_p * 3)(child_in, child_out, child_err)
        if not kernel32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            ctypes.byref(handle_arr),
            ctypes.sizeof(handle_arr),
            None,
            None,
        ):
            raise WorkerContainmentError("UpdateProcThreadAttribute(HANDLE_LIST) failed")

        child_policy_val = ctypes.c_uint32(PROCESS_CREATION_CHILD_PROCESS_RESTRICTED)
        if cfg.restrict_child_processes:
            if not kernel32.UpdateProcThreadAttribute(
                attr_buf,
                0,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                ctypes.byref(child_policy_val),
                ctypes.sizeof(child_policy_val),
                None,
                None,
            ):
                raise WorkerContainmentError("UpdateProcThreadAttribute(CHILD_PROCESS_POLICY) failed")

        si_ex = _STARTUPINFOEXW()
        si_ex.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
        si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        si_ex.StartupInfo.hStdInput = child_in
        si_ex.StartupInfo.hStdOutput = child_out
        si_ex.StartupInfo.hStdError = child_err
        si_ex.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)

        pi = _PROCESS_INFORMATION()
        cmdline_buf = ctypes.create_unicode_buffer(subprocess.list2cmdline(effective_cmd))
        console_flag = DETACHED_PROCESS if cfg.restrict_child_processes else 0
        flags = (
            CREATE_SUSPENDED
            | CREATE_NEW_PROCESS_GROUP
            | console_flag
            | CREATE_UNICODE_ENVIRONMENT
            | EXTENDED_STARTUPINFO_PRESENT
        )

        try:
            ok = advapi32.CreateProcessAsUserW(
                token_handle,
                app_name,
                cmdline_buf,
                None,
                None,
                1,
                flags,
                env_block,
                worker_cwd,
                ctypes.byref(si_ex),
                ctypes.byref(pi),
            )
        finally:
            if attr_initialized and attr_buf is not None:
                kernel32.DeleteProcThreadAttributeList(attr_buf)
                attr_initialized = False

        for ch in child_handles:
            kernel32.CloseHandle(ch)
        child_handles.clear()
        kernel32.CloseHandle(token_handle)
        token_handle = 0

        if not ok:
            raise WorkerContainmentError(
                f"CreateProcessAsUserW failed (err={ctypes.GetLastError()})"
            )

        proc_handle = int(pi.hProcess)
        thread_handle = int(pi.hThread)
        pid = int(pi.dwProcessId)

        if not kernel32.AssignProcessToJobObject(job_handle, proc_handle):
            kernel32.TerminateProcess(proc_handle, 1)
            raise WorkerContainmentError("AssignProcessToJobObject failed")

        if kernel32.ResumeThread(thread_handle) == 0xFFFFFFFF:
            kernel32.TerminateJobObject(job_handle, 1)
            kernel32.TerminateProcess(proc_handle, 1)
            raise WorkerContainmentError("ResumeThread failed")

        kernel32.CloseHandle(thread_handle)
        thread_handle = None

        return _WindowsProcessHandle(
            worker_id=worker_id,
            attempt_id=attempt_id,
            pid=pid,
            proc_handle=proc_handle,
            job_handle=job_handle,
            stdin_stream=stdin_stream,
            stdout_stream=stdout_stream,
            stderr_stream=stderr_stream,
            kernel32=kernel32,
        )
    except Exception:
        for ch in child_handles:
            kernel32.CloseHandle(ch)
        if token_handle:
            kernel32.CloseHandle(token_handle)
        for st in (stdin_stream, stdout_stream, stderr_stream):
            if st is not None:
                try:
                    st.close()
                except Exception:
                    pass
        if thread_handle is not None:
            kernel32.CloseHandle(thread_handle)
        if proc_handle is not None:
            kernel32.TerminateProcess(proc_handle, 1)
            kernel32.CloseHandle(proc_handle)
        kernel32.CloseHandle(job_handle)
        raise
