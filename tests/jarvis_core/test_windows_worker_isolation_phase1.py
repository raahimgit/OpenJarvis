"""P4.6B Phase 1 tests: STARTUPINFOEXW, handle allowlisting, Job limits, env, and CWD."""

from __future__ import annotations

import ctypes
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.workers.process_supervisor import (
    CREATE_NO_WINDOW,
    CREATE_NEW_PROCESS_GROUP,
    CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT,
    DETACHED_PROCESS,
    EXTENDED_STARTUPINFO_PRESENT,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    WindowsProcessSupervisor,
    WorkerContainmentError,
    _JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    build_restricted_windows_env,
    resolve_neutral_working_dir,
    validate_pythonpath_entries,
)
from jarvis_core.workers.supervisor import SupervisedWorkerExecutor


class _ApiStub:
    def __init__(self, fn) -> None:
        self._fn = fn
        self.argtypes = None
        self.restype = None

    def __call__(self, *args, **kwargs):
        return self._fn(*args, **kwargs)


class _MockKernel32:
    def __init__(
        self,
        *,
        fail_create_process: bool = False,
        fail_create_pipe: bool = False,
        fail_set_handle_info: bool = False,
    ) -> None:
        self.fail_create_process = fail_create_process
        self.fail_create_pipe = fail_create_pipe
        self.fail_set_handle_info = fail_set_handle_info
        self.job_limit_flags: int = 0
        self.active_process_limit: int = 0
        self.attr_updates: list[tuple[int, int]] = []
        self.attr_deleted = 0
        self.closed_handles: list[int] = []
        self.terminated_procs: list[int] = []
        self.create_flags: int = 0
        self.create_cwd: str = ""
        self.create_app_name: object = None
        self._next_handle = 0x100
        for name in dir(self):
            if name.startswith("_"):
                continue
            val = getattr(self, name)
            if callable(val):
                setattr(self, name, _ApiStub(val))

    def CreateJobObjectW(self, sa, name):
        return 0xA001

    def SetInformationJobObject(self, job, info_class, info_ptr, info_size):
        info = ctypes.cast(
            info_ptr, ctypes.POINTER(_JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
        ).contents
        self.job_limit_flags = int(info.BasicLimitInformation.LimitFlags)
        self.active_process_limit = int(info.BasicLimitInformation.ActiveProcessLimit)
        return 1

    def CreatePipe(self, read_ptr, write_ptr, sa_ptr, size):
        if self.fail_create_pipe:
            return 0
        r = self._next_handle
        w = self._next_handle + 1
        self._next_handle += 2
        ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = r
        ctypes.cast(write_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = w
        return 1

    def SetHandleInformation(self, handle, mask, flags):
        return 0 if self.fail_set_handle_info else 1

    def InitializeProcThreadAttributeList(self, buf, count, flags, size_ptr):
        sz = ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_size_t))
        if buf is None:
            sz.contents.value = 128
            return 0
        return 1

    def UpdateProcThreadAttribute(self, buf, flags, attr, val_ptr, size, prev, ret):
        self.attr_updates.append((int(attr), int(size)))
        return 1

    def DeleteProcThreadAttributeList(self, buf):
        self.attr_deleted += 1

    def CreateProcessW(
        self, app, cmd, pa, ta, inherit, flags, env, cwd, si, pi_ptr
    ):
        self.create_app_name = app
        self.create_flags = int(flags)
        self.create_cwd = str(cwd)
        if self.fail_create_process:
            return 0
        pi = ctypes.cast(pi_ptr, ctypes.POINTER(ctypes.c_uint64 * 4))
        _ = pi
        return 1

    def CloseHandle(self, h):
        self.closed_handles.append(int(h))
        return 1

    def TerminateProcess(self, h, code):
        self.terminated_procs.append(int(h))
        return 1

    def AssignProcessToJobObject(self, job, proc):
        return 1

    def ResumeThread(self, th):
        return 1

    def TerminateJobObject(self, job, code):
        return 1


class TestWindowsWorkerIsolationPhase1Unit(unittest.TestCase):
    def test_environment_filtering_and_missing_core_vars(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env = build_restricted_windows_env(
                {
                    "SystemRoot": r"C:\Windows",
                    "PATH": r"C:\Windows\System32;C:\EvilUserWritable",
                    "PYTHONPATH": tmpdir,
                    "TEMP": r"C:\Temp",
                    "OPENAI_API_KEY": "sk-secret",
                    "OPENJARVIS_API_KEY": "server-secret",
                    "AWS_SECRET_ACCESS_KEY": "aws-secret",
                    "JARVIS_SIGNING_SECRET": "hmac-secret",
                }
            )
            self.assertIn("SystemRoot", env)
            self.assertIn("PATH", env)
            self.assertNotIn("EvilUserWritable", env["PATH"])
            self.assertIn("PYTHONPATH", env)
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("OPENJARVIS_API_KEY", env)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
            self.assertNotIn("JARVIS_SIGNING_SECRET", env)

            # Unsafe PYTHONPATH entries rejected
            with self.assertRaises(WorkerContainmentError):
                validate_pythonpath_entries("relative/dir")
            with self.assertRaises(WorkerContainmentError):
                validate_pythonpath_entries(f"{tmpdir}/../escape")
            with self.assertRaises(WorkerContainmentError):
                validate_pythonpath_entries(tmpdir, allowed_roots=[Path(tmpdir) / "sub"])

        with self.assertRaises(WorkerContainmentError):
            build_restricted_windows_env({"PATH": r"C:\Windows\System32"})
        with self.assertRaises(WorkerContainmentError):
            build_restricted_windows_env({"SystemRoot": r"C:\Windows"})

    def test_neutral_working_directory_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            self.assertEqual(resolve_neutral_working_dir(tmpdir), tmpdir)
            missing = Path(tmpdir) / "does_not_exist"
            with self.assertRaises(WorkerContainmentError):
                resolve_neutral_working_dir(missing)
        with self.assertRaises(WorkerContainmentError):
            resolve_neutral_working_dir(env={}, require_system_root=True)

    def test_pipe_creation_and_set_handle_information_failures_clean_up(self) -> None:
        k32_pipe = _MockKernel32(fail_create_pipe=True)
        sup_pipe = WindowsProcessSupervisor(kernel32=k32_pipe)
        with self.assertRaises(WorkerContainmentError):
            sup_pipe._create_inheritable_pipe(child_reads=True)

        k32_hi = _MockKernel32(fail_set_handle_info=True)
        sup_hi = WindowsProcessSupervisor(kernel32=k32_hi)
        with self.assertRaises(WorkerContainmentError):
            sup_hi._create_inheritable_pipe(child_reads=True)
        self.assertEqual(sorted(k32_hi.closed_handles), [0x100, 0x101])

    def test_pipe_ownership_transfer_open_osfhandle_and_fdopen_failures(self) -> None:
        # 1. open_osfhandle fails -> both raw OS handles (0x100, 0x101) closed via CloseHandle
        k32_osf = _MockKernel32()
        sup_osf = WindowsProcessSupervisor(kernel32=k32_osf)
        fake_msvcrt_fail = types.SimpleNamespace(
            open_osfhandle=lambda h, flags: (_ for _ in ()).throw(OSError("osf failed"))
        )
        with patch.dict(sys.modules, {"msvcrt": fake_msvcrt_fail}):
            with self.assertRaises(WorkerContainmentError):
                sup_osf._create_inheritable_pipe(child_reads=True)
        self.assertEqual(sorted(k32_osf.closed_handles), [0x100, 0x101])

        # 2. open_osfhandle succeeds (transfers parent_h=0x101 to fd=77), fdopen fails ->
        #    only child_h (0x100) closed via CloseHandle, fd (77) closed via os.close (no double close!)
        k32_fd = _MockKernel32()
        sup_fd = WindowsProcessSupervisor(kernel32=k32_fd)
        fake_msvcrt_ok = types.SimpleNamespace(open_osfhandle=lambda h, flags: 77)
        closed_fds: list[int] = []
        with patch.dict(sys.modules, {"msvcrt": fake_msvcrt_ok}):
            with patch("os.fdopen", side_effect=OSError("fdopen failed")):
                with patch("os.close", side_effect=lambda fd: closed_fds.append(fd)):
                    with self.assertRaises(WorkerContainmentError):
                        sup_fd._create_inheritable_pipe(child_reads=True)
        self.assertEqual(k32_fd.closed_handles, [0x100])
        self.assertEqual(closed_fds, [77])

    def test_startupinfoexw_attribute_list_job_limits_and_failure_cleanup(self) -> None:
        k32 = _MockKernel32(fail_create_process=True)
        with tempfile.TemporaryDirectory() as tmpdir:
            sup = WindowsProcessSupervisor(
                require_tree_containment=True,
                kernel32=k32,
                active_process_limit=1,
                restrict_child_processes=True,
                neutral_cwd=tmpdir,
                base_env={"SystemRoot": r"C:\Windows", "PATH": r"C:\Windows\System32"},
            )
            # Mock _create_inheritable_pipe so Linux unit tests do not require msvcrt
            sup._create_inheritable_pipe = lambda *, child_reads: (0x200, 0x201, None)  # type: ignore[method-assign]
            abs_exe = str(Path(tmpdir) / "python.exe")
            with self.assertRaises(WorkerContainmentError):
                sup.spawn([abs_exe, "-V"], worker_id="w1", attempt_id="a1")

            self.assertEqual(k32.create_app_name, abs_exe)

            # Job Object configured with KILL_ON_JOB_CLOSE + ACTIVE_PROCESS(1)
            self.assertEqual(
                k32.job_limit_flags,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            )
            self.assertEqual(k32.active_process_limit, 1)

            # STARTUPINFOEXW flags & attribute list updates + cleanup verified
            expected_flags = (
                CREATE_SUSPENDED
                | CREATE_NEW_PROCESS_GROUP
                | DETACHED_PROCESS
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT
            )
            self.assertEqual(k32.create_flags, expected_flags)
            self.assertEqual(k32.create_cwd, tmpdir)
            attrs = [a for a, _ in k32.attr_updates]
            self.assertIn(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, attrs)
            self.assertIn(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, attrs)
            self.assertEqual(k32.attr_deleted, 1)
            self.assertIn(0xA001, k32.closed_handles)

    def test_supervised_executor_enables_child_restriction_for_ui_worker(self) -> None:
        exe_ui = SupervisedWorkerExecutor(
            worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"]
        )
        if sys.platform == "win32":
            self.assertEqual(getattr(exe_ui._supervisor, "active_process_limit", None), 1)
            self.assertTrue(getattr(exe_ui._supervisor, "restrict_child_processes", False))


@unittest.skipUnless(sys.platform == "win32", "Native Windows P4.6B Phase 1 isolation tests")
class TestWindowsWorkerIsolationPhase1Native(unittest.TestCase):
    def test_native_handle_allowlist_env_cwd_and_child_process_denial(self) -> None:
        import msvcrt

        sup = WindowsProcessSupervisor(
            require_tree_containment=True,
            active_process_limit=1,
            restrict_child_processes=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel_path = Path(tmpdir) / "sentinel.txt"
            sentinel_path.write_text("secret-parent-file", encoding="utf-8")
            old_secret = os.environ.get("JARVIS_TEST_SECRET")
            old_pp = os.environ.get("PYTHONPATH")
            os.environ["JARVIS_TEST_SECRET"] = "do-not-inherit"
            os.environ["PYTHONPATH"] = str(SRC_ROOT)
            f = open(sentinel_path, "rb")
            try:
                os.set_inheritable(f.fileno(), True)
                sentinel_win_handle = int(msvcrt.get_osfhandle(f.fileno()))

                probe_code = "\n".join(
                    [
                        "import ctypes, json, os, subprocess, sys",
                        "sentinel = int(sys.argv[1])",
                        "info = (ctypes.c_byte * 64)()",
                        "h_ok = bool(ctypes.windll.kernel32.GetFileInformationByHandle(ctypes.c_void_p(sentinel), info))",
                        "child_blocked = False",
                        "try:",
                        "    subprocess.Popen([sys.executable, '-c', 'pass']).wait()",
                        "except OSError:",
                        "    child_blocked = True",
                        "print(json.dumps({",
                        "    'sentinel_accessible': h_ok,",
                        "    'child_blocked': child_blocked,",
                        "    'has_secret': 'JARVIS_TEST_SECRET' in os.environ,",
                        "    'cwd': os.getcwd(),",
                        "}))",
                    ]
                )
                handle = sup.spawn(
                    [sys.executable, "-c", probe_code, str(sentinel_win_handle)],
                    worker_id="w-iso",
                    attempt_id="a-iso",
                )
                try:
                    stdout, stderr, rc = handle.communicate_bounded(
                        b"",
                        timeout_seconds=10.0,
                        max_stdout_bytes=65536,
                    )
                finally:
                    status = handle.terminate_tree()

                self.assertEqual(rc, 0, msg=f"stderr={stderr.decode('utf-8', errors='replace')}")
                data = json.loads(stdout.decode("utf-8").strip())
                self.assertFalse(data["sentinel_accessible"])
                self.assertTrue(data["child_blocked"])
                self.assertFalse(data["has_secret"])
                self.assertEqual(
                    Path(data["cwd"]).resolve(),
                    Path(resolve_neutral_working_dir()).resolve(),
                )
                self.assertTrue(status.tree_contained)
                self.assertTrue(status.tree_terminated)
            finally:
                f.close()
                if old_secret is None:
                    os.environ.pop("JARVIS_TEST_SECRET", None)
                else:
                    os.environ["JARVIS_TEST_SECRET"] = old_secret
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp

    def test_native_concurrent_spawns_do_not_leak_handles(self) -> None:
        import concurrent.futures
        import msvcrt

        sup = WindowsProcessSupervisor(
            require_tree_containment=True,
            active_process_limit=1,
            restrict_child_processes=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            sentinel = Path(tmpdir) / "concurrent_sentinel.txt"
            sentinel.write_text("secret", encoding="utf-8")
            with open(sentinel, "rb") as f:
                os.set_inheritable(f.fileno(), True)
                sentinel_h = int(msvcrt.get_osfhandle(f.fileno()))

                probe = (
                    "import ctypes, json, sys; "
                    "info = (ctypes.c_byte * 64)(); "
                    "ok = bool(ctypes.windll.kernel32.GetFileInformationByHandle(ctypes.c_void_p(int(sys.argv[1])), info)); "
                    "print(json.dumps({'sentinel_ok': ok}))"
                )

                def _run_one(idx: int) -> bool:
                    h = sup.spawn(
                        [sys.executable, "-c", probe, str(sentinel_h)],
                        worker_id=f"wc-{idx}",
                        attempt_id=f"ac-{idx}",
                    )
                    try:
                        out, err, rc = h.communicate_bounded(
                            b"", timeout_seconds=10.0, max_stdout_bytes=8192
                        )
                    finally:
                        h.terminate_tree()
                    assert rc == 0, f"worker {idx} rc={rc} err={err!r}"
                    return bool(json.loads(out.decode("utf-8").strip())["sentinel_ok"])

                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    results = list(pool.map(_run_one, range(4)))
                self.assertEqual(results, [False, False, False, False])

    def test_native_independent_active_process_limit_and_child_policy(self) -> None:
        child_probe = "\n".join(
            [
                "import json, subprocess, sys",
                "blocked = False",
                "try:",
                "    subprocess.Popen([sys.executable, '-c', 'pass']).wait()",
                "except OSError:",
                "    blocked = True",
                "print(json.dumps({'blocked': blocked}))",
            ]
        )
        # 1. ActiveProcessLimit=1 alone (restrict_child_processes=False)
        sup_limit = WindowsProcessSupervisor(
            require_tree_containment=True,
            active_process_limit=1,
            restrict_child_processes=False,
        )
        # Note: venvlauncher.exe spawns base python.exe so use sys._base_executable when restrict_child_processes=False
        base_py = getattr(sys, "_base_executable", sys.executable)
        h1 = sup_limit.spawn([base_py, "-c", child_probe], worker_id="w-lim", attempt_id="a-lim")
        try:
            out1, err1, rc1 = h1.communicate_bounded(b"", timeout_seconds=10.0, max_stdout_bytes=4096)
        finally:
            h1.terminate_tree()
        self.assertEqual(rc1, 0, msg=f"err1={err1!r}")
        self.assertTrue(json.loads(out1.decode("utf-8").strip())["blocked"])

        # 2. CHILD_PROCESS_RESTRICTED alone (active_process_limit=None)
        sup_pol = WindowsProcessSupervisor(
            require_tree_containment=True,
            active_process_limit=None,
            restrict_child_processes=True,
        )
        h2 = sup_pol.spawn([sys.executable, "-c", child_probe], worker_id="w-pol", attempt_id="a-pol")
        try:
            out2, err2, rc2 = h2.communicate_bounded(b"", timeout_seconds=10.0, max_stdout_bytes=4096)
        finally:
            h2.terminate_tree()
        self.assertEqual(rc2, 0, msg=f"err2={err2!r}")
        self.assertTrue(json.loads(out2.decode("utf-8").strip())["blocked"])

    def test_native_repeated_spawn_terminate_handle_stability_50_cycles(self) -> None:
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k32.GetProcessHandleCount.restype = ctypes.c_int32

        def _handle_count() -> int:
            cnt = ctypes.c_uint32(0)
            ok = k32.GetProcessHandleCount(k32.GetCurrentProcess(), ctypes.byref(cnt))
            assert ok
            return int(cnt.value)

        sup = WindowsProcessSupervisor(
            require_tree_containment=True,
            active_process_limit=1,
            restrict_child_processes=True,
        )
        baseline_count: int | None = None
        for idx in range(50):
            h = sup.spawn([sys.executable, "-c", "pass"], worker_id=f"w-{idx}", attempt_id=f"a-{idx}")
            try:
                _, err, rc = h.communicate_bounded(b"", timeout_seconds=10.0, max_stdout_bytes=4096)
                self.assertEqual(rc, 0, msg=f"iter={idx} err={err!r}")
            finally:
                st = h.terminate_tree()
                self.assertTrue(st.tree_contained)
                self.assertTrue(st.tree_terminated)
            if idx == 4:
                baseline_count = _handle_count()

        assert baseline_count is not None
        final_count = _handle_count()
        self.assertLessEqual(
            final_count - baseline_count,
            4,
            msg=f"Potential handle leak: baseline={baseline_count}, final={final_count}",
        )


if __name__ == "__main__":
    unittest.main()
