"""Platform-isolated process supervision with process-tree containment."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Callable, Dict, Mapping, Optional, Protocol, Sequence

from jarvis_core.workers.protocol import MAX_IPC_MESSAGE_BYTES

MAX_IPC_STDERR_BYTES = 65_536  # 64 KiB hard bound on worker stderr
PIPE_READ_CHUNK_BYTES = 8_192

# Win32 constants
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
CREATE_SUSPENDED = 0x00000004
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
STARTF_USESTDHANDLES = 0x00000100
HANDLE_FLAG_INHERIT = 0x00000001
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY = 0x0002000E
PROCESS_CREATION_CHILD_PROCESS_RESTRICTED = 0x01
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
STILL_ACTIVE = 259

ALLOWED_WINDOWS_WORKER_ENV_VARS: frozenset[str] = frozenset(
    {
        "APPDATA",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMSPEC",
        "LOCALAPPDATA",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "PATH",
        "PROCESSOR_ARCHITECTURE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PYTHONHOME",
        "PYTHONIOENCODING",
        "PYTHONNOUSERSITE",
        "PYTHONPATH",
        "PYTHONUTF8",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "VIRTUAL_ENV",
        "WINDIR",
    }
)

_WINDOWS_SPAWN_LOCK = threading.Lock()


class IpcLimitExceededError(RuntimeError):
    """Raised when a worker exceeds stdout or stderr byte limits."""


class WorkerContainmentError(RuntimeError):
    """Raised when fail-closed process-tree containment cannot be established."""


# ---------------------------------------------------------------------------
# Win32 ctypes structures & explicit signatures (safe on 64-bit Windows)
# ---------------------------------------------------------------------------


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int32),
    ]


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_uint32),
        ("dwY", ctypes.c_uint32),
        ("dwXSize", ctypes.c_uint32),
        ("dwYSize", ctypes.c_uint32),
        ("dwXCountChars", ctypes.c_uint32),
        ("dwYCountChars", ctypes.c_uint32),
        ("dwFillAttribute", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class _STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", _STARTUPINFOW),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_uint32),
        ("dwThreadId", ctypes.c_uint32),
    ]


def _configure_kernel32(kernel32: Any) -> Any:
    """Configure explicit 64-bit-safe argtypes and restype for every Win32 API used."""
    c_handle = ctypes.c_void_p
    c_bool = ctypes.c_int32
    c_dword = ctypes.c_uint32
    specs: dict[str, tuple[list[Any], Any]] = {
        "CreateJobObjectW": ([ctypes.c_void_p, ctypes.c_wchar_p], c_handle),
        "SetInformationJobObject": (
            [c_handle, c_dword, ctypes.c_void_p, c_dword],
            c_bool,
        ),
        "OpenProcess": ([c_dword, c_bool, c_dword], c_handle),
        "AssignProcessToJobObject": ([c_handle, c_handle], c_bool),
        "TerminateJobObject": ([c_handle, c_dword], c_bool),
        "TerminateProcess": ([c_handle, c_dword], c_bool),
        "CloseHandle": ([c_handle], c_bool),
        "ResumeThread": ([c_handle], c_dword),
        "WaitForSingleObject": ([c_handle, c_dword], c_dword),
        "GetExitCodeProcess": ([c_handle, ctypes.POINTER(c_dword)], c_bool),
        "CreateProcessW": (
            [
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
        "CreatePipe": (
            [
                ctypes.POINTER(c_handle),
                ctypes.POINTER(c_handle),
                ctypes.c_void_p,
                c_dword,
            ],
            c_bool,
        ),
        "SetHandleInformation": ([c_handle, c_dword, c_dword], c_bool),
        "InitializeProcThreadAttributeList": (
            [ctypes.c_void_p, c_dword, c_dword, ctypes.POINTER(ctypes.c_size_t)],
            c_bool,
        ),
        "UpdateProcThreadAttribute": (
            [
                ctypes.c_void_p,
                c_dword,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_void_p,
            ],
            c_bool,
        ),
        "DeleteProcThreadAttributeList": ([ctypes.c_void_p], None),
    }
    for name, (argtypes, restype) in specs.items():
        fn = getattr(kernel32, name, None)
        if fn is not None:
            fn.argtypes = argtypes
            fn.restype = restype
    return kernel32


# ---------------------------------------------------------------------------
# Public telemetry & port contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ProcessExitStatus:
    """Exit and containment telemetry for a supervised worker process."""

    worker_id: str
    attempt_id: str
    pid: int
    exit_code: Optional[int]
    timed_out: bool
    terminated: bool
    tree_contained: bool
    tree_terminated: bool
    containment_error: Optional[str] = None


class SupervisedProcessHandle(Protocol):
    """Handle to a running supervised worker process."""

    worker_id: str
    attempt_id: str
    pid: int
    tree_contained: bool

    def communicate_bounded(
        self,
        input_bytes: bytes,
        *,
        timeout_seconds: float,
        max_stdout_bytes: int,
        max_stderr_bytes: int = MAX_IPC_STDERR_BYTES,
    ) -> tuple[bytes, bytes, Optional[int]]:
        """Write *input_bytes* to stdin and read bounded stdout/stderr until exit or timeout."""
        ...

    def terminate_tree(self, *, grace_seconds: float = 0.25) -> ProcessExitStatus:
        """Gracefully terminate the worker (and contained descendants), then force-kill."""
        ...


class ProcessSupervisorPort(Protocol):
    """Platform-specific process launcher and tree-containment supervisor."""

    def spawn(
        self,
        cmd: Sequence[str],
        *,
        worker_id: str,
        attempt_id: str,
    ) -> SupervisedProcessHandle: ...


# ---------------------------------------------------------------------------
# Bounded concurrent pipe communication & idempotent stream cleanup
# ---------------------------------------------------------------------------


def _safe_close_stream(stream: Optional[IO[bytes]]) -> None:
    if stream is None:
        return
    try:
        if not stream.closed:
            stream.close()
    except Exception:
        pass


def _communicate_pipes_bounded(
    *,
    cmd_label: str,
    stdin_stream: Optional[IO[bytes]],
    stdout_stream: Optional[IO[bytes]],
    stderr_stream: Optional[IO[bytes]],
    input_bytes: bytes,
    timeout_seconds: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    wait_exit_fn: Callable[[float], Optional[int]],
    abort_fn: Callable[[], None],
    close_pipes_fn: Callable[[], None],
) -> tuple[bytes, bytes, Optional[int]]:
    """Read stdout & stderr concurrently with strict memory bounds and timeout."""
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    limit_lock = threading.Lock()
    limit_error: list[str] = []
    abort_event = threading.Event()
    stdout_done = threading.Event()
    stderr_done = threading.Event()

    def _write_stdin() -> None:
        try:
            if stdin_stream is not None and input_bytes:
                stdin_stream.write(input_bytes)
                stdin_stream.flush()
        except Exception:
            pass
        finally:
            _safe_close_stream(stdin_stream)

    def _read_bounded(
        stream: Optional[IO[bytes]],
        buf: bytearray,
        max_bytes: int,
        label: str,
        done_ev: threading.Event,
    ) -> None:
        try:
            if stream is None:
                return
            while not abort_event.is_set():
                chunk = stream.read(PIPE_READ_CHUNK_BYTES)
                if not chunk:
                    break
                remaining = (max_bytes + 1) - len(buf)
                if remaining > 0:
                    buf.extend(chunk[:remaining])
                if len(buf) > max_bytes:
                    with limit_lock:
                        if not limit_error:
                            limit_error.append(
                                f"Worker {label} exceeded limit of {max_bytes} bytes"
                            )
                    abort_event.set()
                    break
        except Exception:
            pass
        finally:
            done_ev.set()

    writer = threading.Thread(target=_write_stdin, daemon=True, name="jarvis-ipc-in")
    out_reader = threading.Thread(
        target=_read_bounded,
        args=(stdout_stream, stdout_buf, max_stdout_bytes, "stdout", stdout_done),
        daemon=True,
        name="jarvis-ipc-out",
    )
    err_reader = threading.Thread(
        target=_read_bounded,
        args=(stderr_stream, stderr_buf, max_stderr_bytes, "stderr", stderr_done),
        daemon=True,
        name="jarvis-ipc-err",
    )
    writer.start()
    out_reader.start()
    err_reader.start()

    deadline = time.monotonic() + max(0.01, timeout_seconds)
    while True:
        if abort_event.is_set():
            abort_fn()
            close_pipes_fn()
            writer.join(timeout=0.25)
            out_reader.join(timeout=0.25)
            err_reader.join(timeout=0.25)
            with limit_lock:
                msg = limit_error[0] if limit_error else "Worker IPC limit exceeded"
            raise IpcLimitExceededError(msg)

        if stdout_done.is_set() and stderr_done.is_set():
            break

        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0:
            abort_event.set()
            abort_fn()
            close_pipes_fn()
            writer.join(timeout=0.25)
            out_reader.join(timeout=0.25)
            err_reader.join(timeout=0.25)
            raise subprocess.TimeoutExpired(cmd=cmd_label, timeout=timeout_seconds)

        # Wait briefly so abort_event or reader completion wakes us promptly
        stdout_done.wait(timeout=min(0.02, remaining_s))

    remaining_s = max(0.01, deadline - time.monotonic())
    rc = wait_exit_fn(remaining_s)
    if rc is None:
        abort_event.set()
        abort_fn()
        close_pipes_fn()
        writer.join(timeout=0.25)
        out_reader.join(timeout=0.25)
        err_reader.join(timeout=0.25)
        raise subprocess.TimeoutExpired(cmd=cmd_label, timeout=timeout_seconds)

    writer.join(timeout=0.25)
    out_reader.join(timeout=0.25)
    err_reader.join(timeout=0.25)
    close_pipes_fn()
    return bytes(stdout_buf), bytes(stderr_buf), rc


# ---------------------------------------------------------------------------
# POSIX supervisor
# ---------------------------------------------------------------------------


class _PosixProcessHandle:
    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        *,
        worker_id: str,
        attempt_id: str,
        pgid: Optional[int],
    ) -> None:
        self._proc = proc
        self.worker_id = worker_id
        self.attempt_id = attempt_id
        self.pid = proc.pid
        self._pgid = pgid
        self.tree_contained = pgid is not None
        self._lock = threading.Lock()
        self._pipes_closed = False
        self._terminated = False
        self._tree_terminated = False

    def _close_pipes(self) -> None:
        with self._lock:
            if self._pipes_closed:
                return
            self._pipes_closed = True
        _safe_close_stream(self._proc.stdin)
        _safe_close_stream(self._proc.stdout)
        _safe_close_stream(self._proc.stderr)

    def _wait_exit(self, timeout_seconds: float) -> Optional[int]:
        try:
            return self._proc.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            return None

    def communicate_bounded(
        self,
        input_bytes: bytes,
        *,
        timeout_seconds: float,
        max_stdout_bytes: int,
        max_stderr_bytes: int = MAX_IPC_STDERR_BYTES,
    ) -> tuple[bytes, bytes, Optional[int]]:
        return _communicate_pipes_bounded(
            cmd_label=f"worker:{self.worker_id}",
            stdin_stream=self._proc.stdin,
            stdout_stream=self._proc.stdout,
            stderr_stream=self._proc.stderr,
            input_bytes=input_bytes,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            wait_exit_fn=self._wait_exit,
            abort_fn=lambda: self.terminate_tree(grace_seconds=0.1),
            close_pipes_fn=self._close_pipes,
        )

    def terminate_tree(self, *, grace_seconds: float = 0.25) -> ProcessExitStatus:
        with self._lock:
            if self._proc.poll() is None:
                self._terminated = True
                if self._pgid is not None:
                    try:
                        os.killpg(self._pgid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        self._proc.wait(timeout=grace_seconds)
                    except subprocess.TimeoutExpired:
                        pass
                    try:
                        os.killpg(self._pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        self._proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
                    self._tree_terminated = True
                else:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=grace_seconds)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
                        try:
                            self._proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            pass
        self._close_pipes()
        return ProcessExitStatus(
            worker_id=self.worker_id,
            attempt_id=self.attempt_id,
            pid=self.pid,
            exit_code=self._proc.poll(),
            timed_out=False,
            terminated=self._terminated,
            tree_contained=self.tree_contained,
            tree_terminated=self._tree_terminated,
        )

    def __del__(self) -> None:
        self._close_pipes()


class PosixProcessSupervisor:
    """POSIX process supervisor using setsid() process groups for tree containment."""

    def spawn(
        self,
        cmd: Sequence[str],
        *,
        worker_id: str,
        attempt_id: str,
    ) -> SupervisedProcessHandle:
        proc = subprocess.Popen(
            list(cmd),
            shell=False,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            pgid: Optional[int] = os.getpgid(proc.pid)
        except OSError:
            pgid = None
        return _PosixProcessHandle(
            proc, worker_id=worker_id, attempt_id=attempt_id, pgid=pgid
        )


# ---------------------------------------------------------------------------
# Windows supervisor (CREATE_SUSPENDED + Job Object + KILL_ON_JOB_CLOSE)
# ---------------------------------------------------------------------------


def build_deterministic_windows_path(
    source: Mapping[str, str],
    *,
    extra_dirs: Sequence[str] = (),
) -> str:
    """Build a deterministic, minimal Windows PATH without arbitrary user PATH entries."""
    upper = {k.upper(): v for k, v in source.items() if isinstance(v, str)}
    sys_root = upper.get("SYSTEMROOT") or upper.get("WINDIR") or ""
    candidates: list[str] = []
    if sys_root:
        candidates.extend(
            [
                str(Path(sys_root) / "System32"),
                sys_root,
                str(Path(sys_root) / "System32" / "Wbem"),
            ]
        )
    if sys.platform == "win32":
        for rt_dir in (
            str(Path(sys.executable).parent),
            str(Path(getattr(sys, "_base_executable", sys.executable)).parent),
            str(Path(sys.base_prefix)),
            str(Path(sys.base_prefix) / "DLLs"),
        ):
            if rt_dir and Path(rt_dir).is_dir():
                candidates.append(rt_dir)
    for d in extra_dirs:
        if d and Path(d).is_dir():
            candidates.append(d)

    seen: set[str] = set()
    result: list[str] = []
    for entry in candidates:
        norm = entry.rstrip("\\/").lower()
        if norm and norm not in seen:
            seen.add(norm)
            result.append(entry)
    return ";".join(result)


def validate_pythonpath_entries(
    raw_pythonpath: str,
    *,
    allowed_roots: Sequence[Path] = (),
) -> str:
    """Validate PYTHONPATH entries: absolute existing directories, no traversal."""
    if not raw_pythonpath:
        return ""
    if allowed_roots:
        roots_resolved = [r.resolve() for r in allowed_roots if r.exists()]
        if not roots_resolved:
            raise WorkerContainmentError(
                "No allowed PYTHONPATH roots exist (fail-closed)"
            )
    else:
        roots_resolved = []
    valid: list[str] = []
    seen: set[str] = set()
    for raw_entry in raw_pythonpath.split(os.pathsep):
        entry = raw_entry.strip()
        if not entry:
            continue
        p = Path(entry)
        if ".." in p.parts or not p.is_absolute() or not p.is_dir():
            raise WorkerContainmentError(
                f"Unsafe or non-existent PYTHONPATH entry rejected: {entry!r}"
            )
        if roots_resolved:
            p_res = p.resolve()
            if not any(p_res == r or r in p_res.parents for r in roots_resolved):
                raise WorkerContainmentError(
                    f"PYTHONPATH entry outside allowed runtime roots rejected: {entry!r}"
                )
        norm = str(p).lower()
        if norm not in seen:
            seen.add(norm)
            valid.append(str(p))
    return os.pathsep.join(valid)


def build_restricted_windows_env(
    base_env: Optional[Mapping[str, str]] = None,
    *,
    require_core_vars: bool = True,
    allowed_pythonpath_roots: Sequence[Path] = (),
) -> Dict[str, str]:
    """Filter environment variables to only those required by Python, COM/UIA, and worker IPC."""
    source = os.environ if base_env is None else base_env
    filtered: Dict[str, str] = {}
    for k, v in source.items():
        if k.upper() in ALLOWED_WINDOWS_WORKER_ENV_VARS and isinstance(v, str):
            filtered[k] = v
    if require_core_vars:
        upper_keys = {k.upper(): v for k, v in filtered.items()}
        if not (upper_keys.get("SYSTEMROOT") or upper_keys.get("WINDIR")):
            raise WorkerContainmentError(
                "Restricted worker environment missing required SYSTEMROOT/WINDIR"
            )
        if not upper_keys.get("PATH"):
            raise WorkerContainmentError(
                "Restricted worker environment missing required PATH"
            )

    # Replace arbitrary inherited PATH with deterministic system + Python runtime PATH
    if any(k.upper() == "PATH" for k in filtered):
        for k in [k for k in filtered if k.upper() == "PATH"]:
            del filtered[k]
        det_path = build_deterministic_windows_path(source)
        if det_path:
            filtered["PATH"] = det_path

    # Validate PYTHONPATH if present
    for k in [k for k in filtered if k.upper() == "PYTHONPATH"]:
        validated_pp = validate_pythonpath_entries(
            filtered[k], allowed_roots=allowed_pythonpath_roots
        )
        if validated_pp:
            filtered[k] = validated_pp
        else:
            del filtered[k]
    return filtered


def _encode_windows_env_block(env: Mapping[str, str]) -> ctypes.Array:
    entries = [f"{k}={v}" for k, v in sorted(env.items(), key=lambda kv: kv[0].upper())]
    block = "\0".join(entries) + "\0\0"
    return ctypes.create_unicode_buffer(block)


def resolve_neutral_working_dir(
    preferred: Optional[Path | str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    require_system_root: Optional[bool] = None,
) -> str:
    """Resolve and validate an existing neutral working directory (fail-closed on Windows)."""
    if preferred is not None:
        p = Path(preferred)
        if not p.exists() or not p.is_dir():
            raise WorkerContainmentError(
                f"Configured worker working directory does not exist: {preferred}"
            )
        return str(p)
    source = os.environ if env is None else env
    upper = {k.upper(): v for k, v in source.items() if isinstance(v, str)}
    sys_root = upper.get("SYSTEMROOT") or upper.get("WINDIR")
    if sys_root:
        p = Path(sys_root)
        if p.exists() and p.is_dir():
            return str(p)
    must_fail = sys.platform == "win32" if require_system_root is None else require_system_root
    if must_fail:
        raise WorkerContainmentError(
            "SystemRoot/WINDIR unavailable for neutral worker working directory (fail-closed)"
        )
    return str(Path(tempfile.gettempdir()))


def _create_configured_job_object(
    kernel32: Any,
    *,
    active_process_limit: Optional[int] = None,
) -> Optional[int]:
    """Create a Win32 Job Object with KILL_ON_JOB_CLOSE and optional ActiveProcessLimit."""
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if active_process_limit is not None:
        if active_process_limit < 1:
            kernel32.CloseHandle(job)
            raise WorkerContainmentError("active_process_limit must be >= 1")
        limit_flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        info.BasicLimitInformation.ActiveProcessLimit = int(active_process_limit)
    info.BasicLimitInformation.LimitFlags = limit_flags
    ok = kernel32.SetInformationJobObject(
        job,
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
        ctypes.byref(info),
        ctypes.sizeof(info),
    )
    if not ok:
        kernel32.CloseHandle(job)
        return None
    return int(job)


class _WindowsProcessHandle:
    """Windows process handle backed by a Win32 Job Object and bounded pipes."""

    def __init__(
        self,
        *,
        worker_id: str,
        attempt_id: str,
        pid: int,
        proc_handle: Optional[int],
        job_handle: Optional[int],
        stdin_stream: Optional[IO[bytes]],
        stdout_stream: Optional[IO[bytes]],
        stderr_stream: Optional[IO[bytes]],
        kernel32: Any,
        proc_wrapper: Optional[subprocess.Popen[bytes]] = None,
    ) -> None:
        self.worker_id = worker_id
        self.attempt_id = attempt_id
        self.pid = pid
        self._proc_handle = proc_handle
        self._job_handle = job_handle
        self._stdin = stdin_stream
        self._stdout = stdout_stream
        self._stderr = stderr_stream
        self._kernel32 = kernel32
        self._proc_wrapper = proc_wrapper
        self.tree_contained = job_handle is not None
        self._lock = threading.Lock()
        self._exit_code: Optional[int] = None
        self._closed = False
        self._terminated = False
        self._tree_terminated = False

    def _close_pipes(self) -> None:
        _safe_close_stream(self._stdin)
        _safe_close_stream(self._stdout)
        _safe_close_stream(self._stderr)
        self._stdin = None
        self._stdout = None
        self._stderr = None

    def _close_win32_handles(self) -> None:
        if self._kernel32 is None:
            self._job_handle = None
            self._proc_handle = None
            return
        if self._job_handle is not None:
            try:
                self._kernel32.CloseHandle(self._job_handle)
            except Exception:
                pass
            self._job_handle = None
        if self._proc_handle is not None:
            try:
                self._kernel32.CloseHandle(self._proc_handle)
            except Exception:
                pass
            self._proc_handle = None

    def _poll_exit_code(self) -> Optional[int]:
        if self._exit_code is not None:
            return self._exit_code
        if self._proc_wrapper is not None:
            rc = self._proc_wrapper.poll()
            if rc is not None:
                self._exit_code = rc
            return rc
        if self._kernel32 is None or self._proc_handle is None:
            return self._exit_code
        wait_rc = self._kernel32.WaitForSingleObject(self._proc_handle, 0)
        if wait_rc != WAIT_OBJECT_0:
            return None
        code = ctypes.c_uint32(0)
        if self._kernel32.GetExitCodeProcess(self._proc_handle, ctypes.byref(code)):
            if code.value != STILL_ACTIVE:
                self._exit_code = int(code.value)
                return self._exit_code
        return None

    def _wait_exit(self, timeout_seconds: float) -> Optional[int]:
        if self._proc_wrapper is not None:
            try:
                rc = self._proc_wrapper.wait(timeout=timeout_seconds)
                self._exit_code = rc
                return rc
            except subprocess.TimeoutExpired:
                return None
        if self._kernel32 is None or self._proc_handle is None:
            return self._exit_code
        timeout_ms = max(1, int(timeout_seconds * 1000))
        wait_rc = self._kernel32.WaitForSingleObject(self._proc_handle, timeout_ms)
        if wait_rc == WAIT_TIMEOUT:
            return None
        return self._poll_exit_code()

    def communicate_bounded(
        self,
        input_bytes: bytes,
        *,
        timeout_seconds: float,
        max_stdout_bytes: int,
        max_stderr_bytes: int = MAX_IPC_STDERR_BYTES,
    ) -> tuple[bytes, bytes, Optional[int]]:
        return _communicate_pipes_bounded(
            cmd_label=f"worker:{self.worker_id}",
            stdin_stream=self._stdin,
            stdout_stream=self._stdout,
            stderr_stream=self._stderr,
            input_bytes=input_bytes,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            wait_exit_fn=self._wait_exit,
            abort_fn=lambda: self.terminate_tree(grace_seconds=0.1),
            close_pipes_fn=self._close_pipes,
        )

    def terminate_tree(self, *, grace_seconds: float = 0.25) -> ProcessExitStatus:
        with self._lock:
            was_running = self._poll_exit_code() is None
            if was_running:
                self._terminated = True

            if self._job_handle is not None and self._kernel32 is not None:
                # Always terminate the Job Object regardless of whether the parent process already exited
                ok = self._kernel32.TerminateJobObject(self._job_handle, 1)
                if ok:
                    self._tree_terminated = True
                if self._proc_handle is not None:
                    self._wait_exit(2.0)
            elif was_running:
                if self._proc_wrapper is not None:
                    self._proc_wrapper.terminate()
                    if self._wait_exit(grace_seconds) is None:
                        self._proc_wrapper.kill()
                        self._wait_exit(2.0)
                elif self._proc_handle is not None and self._kernel32 is not None:
                    self._kernel32.TerminateProcess(self._proc_handle, 1)
                    self._wait_exit(2.0)

            exit_code = self._poll_exit_code()
            self._close_pipes()
            self._close_win32_handles()
            self._closed = True

        return ProcessExitStatus(
            worker_id=self.worker_id,
            attempt_id=self.attempt_id,
            pid=self.pid,
            exit_code=exit_code,
            timed_out=False,
            terminated=self._terminated,
            tree_contained=self.tree_contained,
            tree_terminated=self._tree_terminated,
        )

    def __del__(self) -> None:
        self._close_pipes()
        self._close_win32_handles()


class WindowsProcessSupervisor:
    """Windows process supervisor using CREATE_SUSPENDED, STARTUPINFOEXW, and Job Object containment."""

    def __init__(
        self,
        *,
        require_tree_containment: bool = True,
        kernel32: Any = None,
        active_process_limit: Optional[int] = None,
        restrict_child_processes: bool = False,
        neutral_cwd: Optional[Path | str] = None,
        base_env: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.require_tree_containment = require_tree_containment
        self.active_process_limit = active_process_limit
        self.restrict_child_processes = restrict_child_processes
        self.neutral_cwd = neutral_cwd
        self._base_env = base_env
        self._is_real_kernel32 = kernel32 is None and sys.platform == "win32"
        if kernel32 is None and sys.platform == "win32":
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        self._kernel32 = _configure_kernel32(kernel32) if kernel32 is not None else None

    def _create_inheritable_pipe(
        self, *, child_reads: bool
    ) -> tuple[int, int, IO[bytes]]:
        """Create a Win32 pipe with non-inheritable handles, then mark ONLY child_h inheritable."""
        assert self._kernel32 is not None

        sa = _SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = None
        sa.bInheritHandle = 0  # Non-inheritable by default to prevent parent-side leak races

        read_h = ctypes.c_void_p()
        write_h = ctypes.c_void_p()
        if not self._kernel32.CreatePipe(
            ctypes.byref(read_h), ctypes.byref(write_h), ctypes.byref(sa), 0
        ):
            raise WorkerContainmentError("Win32 CreatePipe failed")

        parent_h = write_h.value if child_reads else read_h.value
        child_h = read_h.value if child_reads else write_h.value
        if parent_h is None or child_h is None:
            if read_h.value:
                self._kernel32.CloseHandle(read_h.value)
            if write_h.value:
                self._kernel32.CloseHandle(write_h.value)
            raise WorkerContainmentError("Win32 CreatePipe returned null handle")

        # Enable inheritance ONLY on child_h and fail closed if SetHandleInformation fails
        if not self._kernel32.SetHandleInformation(
            child_h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT
        ):
            self._kernel32.CloseHandle(read_h.value)
            self._kernel32.CloseHandle(write_h.value)
            raise WorkerContainmentError(
                "SetHandleInformation(HANDLE_FLAG_INHERIT) failed on child pipe handle"
            )

        import msvcrt  # type: ignore[import-not-found]

        flags = os.O_WRONLY if child_reads else os.O_RDONLY
        fd: Optional[int] = None
        try:
            fd = msvcrt.open_osfhandle(parent_h, flags)
            stream = os.fdopen(fd, "wb" if child_reads else "rb", buffering=0)
        except Exception as exc:
            self._kernel32.CloseHandle(child_h)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            else:
                self._kernel32.CloseHandle(parent_h)
            raise WorkerContainmentError(f"Failed to wrap parent pipe handle: {exc}") from exc
        return int(parent_h), int(child_h), stream

    def spawn(
        self,
        cmd: Sequence[str],
        *,
        worker_id: str,
        attempt_id: str,
    ) -> SupervisedProcessHandle:
        if self._kernel32 is None:
            raise WorkerContainmentError(
                "WindowsProcessSupervisor requires Win32 kernel32"
            )

        # 1. Validate restricted environment, neutral CWD, and create Job Object
        require_core = sys.platform == "win32" or self._base_env is not None
        pkg_root = Path(__file__).resolve().parents[2]
        venv_site = Path(sys.prefix) / "Lib" / "site-packages"
        allowed_pp_roots = [p for p in (pkg_root, venv_site) if p.exists()]
        filtered_env = build_restricted_windows_env(
            self._base_env,
            require_core_vars=require_core,
            allowed_pythonpath_roots=allowed_pp_roots if self._is_real_kernel32 else (),
        )
        effective_cmd = list(cmd)
        if (
            sys.platform == "win32"
            and self.restrict_child_processes
            and effective_cmd
            and effective_cmd[0] == sys.executable
        ):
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

        app_name: Optional[str] = None
        if effective_cmd:
            exe0 = effective_cmd[0]
            if Path(exe0).is_absolute():
                app_name = exe0
            elif self._is_real_kernel32:
                resolved_exe = shutil.which(exe0, path=filtered_env.get("PATH"))
                if not resolved_exe:
                    raise WorkerContainmentError(
                        f"Could not resolve absolute executable path for worker: {exe0!r}"
                    )
                app_name = resolved_exe

        env_block = _encode_windows_env_block(filtered_env) if filtered_env else None
        worker_cwd = resolve_neutral_working_dir(
            self.neutral_cwd,
            env=self._base_env,
            require_system_root=self._is_real_kernel32 or (self._base_env is not None and sys.platform == "win32"),
        )

        job_handle = _create_configured_job_object(
            self._kernel32,
            active_process_limit=self.active_process_limit,
        )
        if job_handle is None and self.require_tree_containment:
            raise WorkerContainmentError(
                "Failed to create/configure Win32 Job Object (fail-closed)"
            )

        child_handles: list[int] = []
        stdin_stream: Optional[IO[bytes]] = None
        stdout_stream: Optional[IO[bytes]] = None
        stderr_stream: Optional[IO[bytes]] = None
        proc_handle: Optional[int] = None
        thread_handle: Optional[int] = None
        attr_buf: Optional[ctypes.Array] = None
        attr_initialized = False

        try:
            with _WINDOWS_SPAWN_LOCK:
                _, child_in, stdin_stream = self._create_inheritable_pipe(child_reads=True)
                child_handles.append(child_in)
                _, child_out, stdout_stream = self._create_inheritable_pipe(child_reads=False)
                child_handles.append(child_out)
                _, child_err, stderr_stream = self._create_inheritable_pipe(child_reads=False)
                child_handles.append(child_err)

                has_attr_api = (
                    getattr(self._kernel32, "InitializeProcThreadAttributeList", None) is not None
                    and getattr(self._kernel32, "UpdateProcThreadAttribute", None) is not None
                    and getattr(self._kernel32, "DeleteProcThreadAttributeList", None) is not None
                )
                if self._is_real_kernel32 and not has_attr_api:
                    raise WorkerContainmentError(
                        "ProcThreadAttributeList APIs unavailable on Windows (fail-closed)"
                    )

                pi = _PROCESS_INFORMATION()
                cmdline = subprocess.list2cmdline(effective_cmd)
                cmdline_buf = ctypes.create_unicode_buffer(cmdline)
                console_flag = DETACHED_PROCESS if self.restrict_child_processes else CREATE_NO_WINDOW
                flags = CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP | console_flag
                if env_block is not None:
                    flags |= CREATE_UNICODE_ENVIRONMENT

                if has_attr_api:
                    attr_count = 2 if self.restrict_child_processes else 1
                    attr_size = ctypes.c_size_t(0)
                    self._kernel32.InitializeProcThreadAttributeList(
                        None, attr_count, 0, ctypes.byref(attr_size)
                    )
                    if attr_size.value == 0:
                        raise WorkerContainmentError("InitializeProcThreadAttributeList returned 0 size")
                    attr_buf = ctypes.create_string_buffer(attr_size.value)
                    if not self._kernel32.InitializeProcThreadAttributeList(
                        attr_buf, attr_count, 0, ctypes.byref(attr_size)
                    ):
                        raise WorkerContainmentError("InitializeProcThreadAttributeList failed")
                    attr_initialized = True

                    handle_arr = (ctypes.c_void_p * 3)(child_in, child_out, child_err)
                    if not self._kernel32.UpdateProcThreadAttribute(
                        attr_buf,
                        0,
                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                        ctypes.byref(handle_arr),
                        ctypes.sizeof(handle_arr),
                        None,
                        None,
                    ):
                        raise WorkerContainmentError(
                            "UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST) failed"
                        )

                    child_policy_val = ctypes.c_uint32(PROCESS_CREATION_CHILD_PROCESS_RESTRICTED)
                    if self.restrict_child_processes:
                        if not self._kernel32.UpdateProcThreadAttribute(
                            attr_buf,
                            0,
                            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                            ctypes.byref(child_policy_val),
                            ctypes.sizeof(child_policy_val),
                            None,
                            None,
                        ):
                            raise WorkerContainmentError(
                                "UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY) failed"
                            )

                    si_ex = _STARTUPINFOEXW()
                    si_ex.StartupInfo.cb = ctypes.sizeof(_STARTUPINFOEXW)
                    si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES
                    si_ex.StartupInfo.hStdInput = child_in
                    si_ex.StartupInfo.hStdOutput = child_out
                    si_ex.StartupInfo.hStdError = child_err
                    si_ex.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)
                    flags |= EXTENDED_STARTUPINFO_PRESENT
                    si_ref = ctypes.byref(si_ex)
                else:
                    si = _STARTUPINFOW()
                    si.cb = ctypes.sizeof(_STARTUPINFOW)
                    si.dwFlags = STARTF_USESTDHANDLES
                    si.hStdInput = child_in
                    si.hStdOutput = child_out
                    si.hStdError = child_err
                    si_ref = ctypes.byref(si)

                try:
                    ok = self._kernel32.CreateProcessW(
                        app_name,
                        cmdline_buf,
                        None,
                        None,
                        1,  # bInheritHandles=True (filtered by PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
                        flags,
                        env_block,
                        worker_cwd,
                        si_ref,
                        ctypes.byref(pi),
                    )
                finally:
                    if attr_initialized and attr_buf is not None:
                        self._kernel32.DeleteProcThreadAttributeList(attr_buf)
                        attr_initialized = False

                # Parent closes child pipe endpoints immediately after CreateProcessW
                for ch in child_handles:
                    self._kernel32.CloseHandle(ch)
                child_handles.clear()

            if not ok:
                raise WorkerContainmentError("Win32 CreateProcessW failed")

            proc_handle = int(pi.hProcess)
            thread_handle = int(pi.hThread)
            pid = int(pi.dwProcessId)

            # 2. Assign suspended process to Job Object BEFORE resuming primary thread
            if job_handle is not None:
                assigned = self._kernel32.AssignProcessToJobObject(
                    job_handle, proc_handle
                )
                if not assigned:
                    if self.require_tree_containment:
                        self._kernel32.TerminateProcess(proc_handle, 1)
                        raise WorkerContainmentError(
                            "AssignProcessToJobObject failed (fail-closed)"
                        )
                    self._kernel32.CloseHandle(job_handle)
                    job_handle = None

            # 3. Resume primary thread only after Job Object assignment succeeds
            res = self._kernel32.ResumeThread(thread_handle)
            if res == 0xFFFFFFFF:
                if job_handle is not None:
                    self._kernel32.TerminateJobObject(job_handle, 1)
                self._kernel32.TerminateProcess(proc_handle, 1)
                raise WorkerContainmentError("Win32 ResumeThread failed")

            self._kernel32.CloseHandle(thread_handle)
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
                kernel32=self._kernel32,
            )
        except Exception:
            for ch in child_handles:
                self._kernel32.CloseHandle(ch)
            _safe_close_stream(stdin_stream)
            _safe_close_stream(stdout_stream)
            _safe_close_stream(stderr_stream)
            if thread_handle is not None:
                self._kernel32.CloseHandle(thread_handle)
            if proc_handle is not None:
                self._kernel32.TerminateProcess(proc_handle, 1)
                self._kernel32.CloseHandle(proc_handle)
            if job_handle is not None:
                self._kernel32.CloseHandle(job_handle)
            raise


def get_default_process_supervisor(
    *,
    require_tree_containment: bool = True,
    active_process_limit: Optional[int] = None,
    restrict_child_processes: bool = False,
) -> ProcessSupervisorPort:
    if sys.platform == "win32":
        return WindowsProcessSupervisor(
            require_tree_containment=require_tree_containment,
            active_process_limit=active_process_limit,
            restrict_child_processes=restrict_child_processes,
        )
    return PosixProcessSupervisor()
