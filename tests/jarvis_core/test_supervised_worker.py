"""Regression tests for P2 supervised worker process isolation and process-tree containment."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import psutil

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from jarvis_core.adapters.fake import (
    FakeIndependentObserver,
    FakeWorldState,
    InMemorySigningKeyProvider,
)
from jarvis_core.contracts.action import (
    ActionRecord,
    ActionState,
    ExpectedEffect,
    IdempotencyClass,
)
from jarvis_core.contracts.attempt import AttemptRecord, AttemptState
from jarvis_core.contracts.common import (
    EvidenceSourceTrust,
    FailureCategory,
    RiskClass,
    utc_now_iso,
)
from jarvis_core.contracts.observation import (
    ObservationCompleteness,
    ObservationMethod,
    ObservationRecord,
)
from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity
from jarvis_core.contracts.task import TaskState
from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.sqlite_store import (
    SqliteApprovalProvider,
    SqliteJarvisStore,
)
from jarvis_core.workers.supervisor import SupervisedWorkerExecutor

KEY_1 = b"jarvis-core-worker-key-1-32bytes"


def _future_iso(seconds: int = 90) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def _is_pid_alive(pid: int) -> bool:
    if not psutil.pid_exists(pid):
        return False
    try:
        proc = psutil.Process(pid)
        if proc.status() == psutil.STATUS_ZOMBIE:
            return False
        return proc.is_running()
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return False
    except psutil.AccessDenied:
        return True

class RealTempFileObserver:
    """Independent observer checking actual files written by the isolated worker."""

    observer_id = "test.fs.observer:1.0"
    observer_trust = EvidenceSourceTrust.INDEPENDENT_TRUSTED

    def __init__(self, marker_dir: Path, evidence_store: SqliteJarvisStore) -> None:
        self._dir = marker_dir
        self._store = evidence_store

    def observe(self, *, task_id: str, action: ActionRecord, attempt_id=None, preflight_check_id=None, trace_id: str) -> ObservationRecord:
        fname = Path(str(action.target.semantic_locator.get("path", "out.txt"))).name
        fpath = self._dir / fname
        exists = fpath.exists()
        state: dict[str, object] = {"file_exists": exists}
        refs = ()
        if exists:
            data = fpath.read_bytes()
            state["content_sha256"] = f"sha256:{hashlib.sha256(data).hexdigest()}"
            refs = (
                self._store.put(
                    data,
                    media_type="application/octet-stream",
                    source_identity=self.observer_id,
                    source_trust=self.observer_trust,
                ),
            )
        return ObservationRecord(
            observation_id=f"obs-{action.action_id}-{attempt_id or preflight_check_id}",
            attempt_id=attempt_id,
            action_id=action.action_id,
            task_id=task_id,
            target_id=action.target.target_id,
            observer_id=self.observer_id,
            observer_trust=self.observer_trust,
            method=ObservationMethod.DIRECT_STATE_QUERY,
            is_direct=True,
            completeness=ObservationCompleteness.COMPLETE,
            observed_at_utc=utc_now_iso(),
            freshness_ms=1,
            structured_state=state,
            evidence_refs=refs,
            preflight_check_id=preflight_check_id,
            trace_id=trace_id,
        )


class TestSupervisedWorkerIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._old_pythonpath = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = str(SRC_ROOT)
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.db_path = self.tmp / "worker.db"
        self.marker_dir = self.tmp / "markers"
        self.marker_dir.mkdir()
        self.store = SqliteJarvisStore(self.db_path)
        self.kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
        self.provider = SqliteApprovalProvider(self.store, key_provider=self.kp)
        self.policy = ApprovalPolicyEngine(key_provider=self.kp)
        self.executor = SupervisedWorkerExecutor()
        self.observer = RealTempFileObserver(self.marker_dir, self.store)
        self.coord = JarvisCoordinator(
            executor=self.executor,
            observer=self.observer,
            approval_provider=self.provider,
            evidence_store=self.store,
            state_store=self.store,
            audit_outbox=self.store,
            policy_engine=self.policy,
        )

    def tearDown(self) -> None:
        self.executor.shutdown_all()
        self.store.close()
        self._tmpdir.cleanup()
        if self._old_pythonpath is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = self._old_pythonpath

    def _make_action(
        self,
        *,
        task_id: str,
        action_id: str,
        mode: str = "success",
        timeout_ms: int = 3000,
        extra_args: dict | None = None,
        idempotency: IdempotencyClass = IdempotencyClass.NON_IDEMPOTENT,
    ) -> ActionRecord:
        content = "worker-ok"
        digest = f"sha256:{hashlib.sha256(content.encode('utf-8')).hexdigest()}"
        target = TargetIdentity(
            target_id=f"tgt-{action_id}",
            adapter_namespace="worker",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": f"/tmp/{action_id}.txt"},
        )
        args = {
            "content": content,
            "_worker_mode": mode,
            "_marker_dir": str(self.marker_dir),
        }
        if extra_args:
            args.update(extra_args)
        return ActionRecord(
            action_id=action_id,
            task_id=task_id,
            sequence_index=0,
            operation="fs.write",
            target=target,
            arguments=args,
            risk_class=RiskClass.HIGH,
            idempotency=idempotency,
            timeout_ms=timeout_ms,
            max_attempts=2,
            expected_effects=(
                ExpectedEffect(
                    effect_id="eff-1",
                    predicate_id="fs.content_sha256_equals",
                    predicate_version="1.0",
                    target_id=target.target_id,
                    parameters={"sha256": digest},
                ),
            ),
            trace_id=f"trace-{task_id}",
        )

    def test_1_successful_worker_execution_and_approval_consumed_once(self) -> None:
        act = self._make_action(task_id="t-ok", action_id="a-ok")
        t = self.coord.propose_task(
            task_id="t-ok",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Worker ok",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coord.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act_res, att_res = self.coord.execute_action(task=t, action=act, decision=dec)
        self.assertEqual(act_res.state, ActionState.VERIFIED)
        self.assertEqual(att_res.state, AttemptState.REPORTED_SUCCESS)
        status = self.executor.get_exit_status(att_res.attempt_id)
        assert status is not None
        self.assertEqual(status.exit_code, 0)
        self.assertFalse(status.timed_out)
        # Approval consumed exactly once
        g = self.provider.get_grant_state(dec.permission_decision_id)
        assert g is not None
        self.assertEqual(g.uses_remaining, 0)
        self.assertEqual(g.consumed_attempt_ids, (att_res.attempt_id,))

    def test_2_timeout_terminates_worker_and_blocks_duplicate_execution(self) -> None:
        act = self._make_action(
            task_id="t-hang",
            action_id="a-hang",
            mode="hang",
            timeout_ms=150,
            idempotency=IdempotencyClass.IDEMPOTENT,
        )
        t = self.coord.propose_task(
            task_id="t-hang",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Hang",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coord.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act_res, att_res = self.coord.execute_action(task=t, action=act, decision=dec)
        self.assertEqual(act_res.state, ActionState.RECONCILIATION_REQUIRED)
        self.assertEqual(att_res.state, AttemptState.RECONCILIATION_REQUIRED)
        status = self.executor.get_exit_status(att_res.attempt_id)
        assert status is not None
        self.assertTrue(status.terminated)
        self.assertFalse(_is_pid_alive(status.pid))
        self.assertEqual(self.executor.active_pids(), {})

        # Duplicate execution blocked while unresolved
        with self.assertRaises(ValueError):
            self.coord.execute_action(
                task=t, action=replace(act_res, state=ActionState.AUTHORIZED), decision=dec
            )

    def test_3_worker_crash_malformed_oversized_and_stale_ipc_recover_safely(self) -> None:
        for mode in ("crash", "exception", "malformed_ipc", "oversized_ipc", "stale_attempt_id"):
            tid = f"t-{mode}"
            aid = f"a-{mode}"
            act = self._make_action(task_id=tid, action_id=aid, mode=mode)
            t = self.coord.propose_task(
                task_id=tid,
                correlation_id="c",
                trace_id="tr",
                goal_summary=mode,
                initiated_by="u",
                actions=[act],
            )
            act, dec, _ = self.coord.authorize_action(
                task=t, action=act, reason="r", expires_at_utc=_future_iso()
            )
            assert dec is not None
            act_res, att_res = self.coord.execute_action(task=t, action=act, decision=dec)
            self.assertEqual(act_res.state, ActionState.RECONCILIATION_REQUIRED)
            self.assertEqual(att_res.state, AttemptState.RECONCILIATION_REQUIRED)
            # Reconcile -> file was not written -> FAILED
            act_rec, _ = self.coord.reconcile_attempt(task=t, action=act_res, attempt=att_res)
            self.assertEqual(act_rec.state, ActionState.FAILED)

    def test_4_parent_restart_with_unresolved_attempt_reconciles_from_sqlite(self) -> None:
        act = self._make_action(
            task_id="t-rst",
            action_id="a-rst",
            mode="slow",
            timeout_ms=3000,
            extra_args={"_delay_ms": 5000, "_apply_before_delay": True},
        )
        t = self.coord.propose_task(
            task_id="t-rst",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Restart",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coord.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act_to, att_to = self.coord.execute_action(task=t, action=act, decision=dec)
        self.assertEqual(act_to.state, ActionState.RECONCILIATION_REQUIRED)
        self.store.close()

        # Reopen in a fresh coordinator (simulating parent restart) and reconcile
        store2 = SqliteJarvisStore(self.db_path)
        try:
            coord2 = JarvisCoordinator(
                executor=SupervisedWorkerExecutor(),
                observer=RealTempFileObserver(self.marker_dir, store2),
                approval_provider=SqliteApprovalProvider(store2, key_provider=self.kp),
                evidence_store=store2,
                state_store=store2,
                audit_outbox=store2,
                policy_engine=self.policy,
            )
            t2 = store2.get_task("t-rst")
            a2 = store2.get_action("a-rst")
            att2 = store2.get_attempt(att_to.attempt_id)
            assert t2 is not None and a2 is not None and att2 is not None
            a_rec, _ = coord2.reconcile_attempt(task=t2, action=a2, attempt=att2)
            self.assertEqual(a_rec.state, ActionState.VERIFIED)
            self.assertEqual(coord2.aggregate_task_state(t2).state, TaskState.VERIFIED)
        finally:
            store2.close()

    def test_5_concurrent_worker_executions_and_shutdown_cleanup(self) -> None:
        errors: list[BaseException] = []

        def worker(idx: int) -> None:
            try:
                tid = f"t-cw-{idx}"
                aid = f"a-cw-{idx}"
                act = self._make_action(task_id=tid, action_id=aid)
                t = self.coord.propose_task(
                    task_id=tid,
                    correlation_id=f"c-{idx}",
                    trace_id=f"tr-{idx}",
                    goal_summary=f"CW {idx}",
                    initiated_by="u",
                    actions=[act],
                )
                act, dec, _ = self.coord.authorize_action(
                    task=t, action=act, reason="r", expires_at_utc=_future_iso()
                )
                assert dec is not None
                a_res, _ = self.coord.execute_action(task=t, action=act, decision=dec)
                self.assertEqual(a_res.state, ActionState.VERIFIED)
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(errors, [])
        self.assertEqual(self.executor.active_pids(), {})

    @unittest.skipIf(sys.platform == "win32", "POSIX process-group containment test")
    def test_6_posix_process_tree_containment_kills_descendants(self) -> None:
        child_pid_file = self.tmp / "child.pid"
        act = self._make_action(
            task_id="t-tree",
            action_id="a-tree",
            mode="spawn_child_and_hang",
            timeout_ms=400,
            extra_args={"_child_pid_file": str(child_pid_file)},
        )
        t = self.coord.propose_task(
            task_id="t-tree",
            correlation_id="c",
            trace_id="tr",
            goal_summary="Tree",
            initiated_by="u",
            actions=[act],
        )
        act, dec, _ = self.coord.authorize_action(
            task=t, action=act, reason="r", expires_at_utc=_future_iso()
        )
        assert dec is not None
        act_res, att_res = self.coord.execute_action(task=t, action=act, decision=dec)
        self.assertEqual(act_res.state, ActionState.RECONCILIATION_REQUIRED)
        status = self.executor.get_exit_status(att_res.attempt_id)
        assert status is not None
        self.assertTrue(status.tree_contained)
        self.assertTrue(status.tree_terminated)
        self.assertFalse(_is_pid_alive(status.pid))
        if child_pid_file.exists():
            child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
            time.sleep(0.05)
            self.assertFalse(_is_pid_alive(child_pid))


class _ApiFunc:
    """Callable wrapper supporting ctypes-style .argtypes and .restype attributes."""

    def __init__(self, fn) -> None:
        self._fn = fn
        self.argtypes = None
        self.restype = None

    def __call__(self, *args, **kwargs):
        return self._fn(*args, **kwargs)


class _FakeKernel32:
    """Mock Win32 kernel32 tracking call order, 64-bit handles, and Job Object config."""

    def __init__(
        self,
        *,
        fail_create_job: bool = False,
        fail_set_info: bool = False,
        fail_assign_job: bool = False,
        parent_already_exited: bool = True,
    ) -> None:
        self.calls: list[tuple[str, tuple[object, ...]]] = []
        self.closed_handles: list[int] = []
        self.terminated_jobs: list[int] = []
        self.terminated_procs: list[int] = []
        self.resumed_threads: list[int] = []
        self.limit_flags_seen: list[int] = []
        self.creation_flags_seen: list[int] = []
        self.fail_create_job = fail_create_job
        self.fail_set_info = fail_set_info
        self.fail_assign_job = fail_assign_job
        self.parent_already_exited = parent_already_exited
        # 64-bit handles above 32-bit INT_MAX to verify no c_int truncation
        self.job_handle = 0x00000123_80000011
        self.proc_handle = 0x00000123_80000022
        self.thread_handle = 0x00000123_80000033
        self._next_pipe = 0x00000123_90000000
        for name in (
            "CreateJobObjectW",
            "SetInformationJobObject",
            "OpenProcess",
            "CreatePipe",
            "SetHandleInformation",
            "CreateProcessW",
            "AssignProcessToJobObject",
            "ResumeThread",
            "TerminateJobObject",
            "TerminateProcess",
            "WaitForSingleObject",
            "GetExitCodeProcess",
            "CloseHandle",
        ):
            fn = getattr(self, f"_{name}", None)
            if fn is not None:
                setattr(self, name, _ApiFunc(fn))

    def _CreateJobObjectW(self, attrs: object, name: object) -> int:
        self.calls.append(("CreateJobObjectW", (attrs, name)))
        return 0 if self.fail_create_job else self.job_handle

    def _SetInformationJobObject(
        self, job: int, info_class: int, info_ptr: object, length: int
    ) -> int:
        import ctypes
        from jarvis_core.workers.process_supervisor import (
            _JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        )

        struct = ctypes.cast(
            info_ptr, ctypes.POINTER(_JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
        ).contents
        self.limit_flags_seen.append(int(struct.BasicLimitInformation.LimitFlags))
        self.calls.append(("SetInformationJobObject", (job, info_class, length)))
        return 0 if self.fail_set_info else 1

    def _CreatePipe(self, read_ptr: object, write_ptr: object, sa: object, size: int) -> int:
        import ctypes

        self._next_pipe += 2
        ctypes.cast(read_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = self._next_pipe
        ctypes.cast(write_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = self._next_pipe + 1
        return 1

    def _SetHandleInformation(self, handle: int, mask: int, flags: int) -> int:
        return 1

    def _CreateProcessW(
        self,
        app: object,
        cmdline: object,
        pa: object,
        ta: object,
        inherit: int,
        flags: int,
        env: object,
        cwd: object,
        si: object,
        pi_ptr: object,
    ) -> int:
        import ctypes
        from jarvis_core.workers.process_supervisor import _PROCESS_INFORMATION

        self.creation_flags_seen.append(int(flags))
        self.calls.append(("CreateProcessW", (cmdline, int(flags))))
        pi = ctypes.cast(pi_ptr, ctypes.POINTER(_PROCESS_INFORMATION)).contents
        pi.hProcess = self.proc_handle
        pi.hThread = self.thread_handle
        pi.dwProcessId = 4242
        pi.dwThreadId = 4243
        return 1

    def _AssignProcessToJobObject(self, job: int, proc: int) -> int:
        self.calls.append(("AssignProcessToJobObject", (job, proc)))
        return 0 if self.fail_assign_job else 1

    def _ResumeThread(self, thread: int) -> int:
        self.resumed_threads.append(int(thread))
        self.calls.append(("ResumeThread", (thread,)))
        return 1

    def _TerminateJobObject(self, job: int, exit_code: int) -> int:
        self.terminated_jobs.append(int(job))
        self.calls.append(("TerminateJobObject", (job, exit_code)))
        return 1

    def _TerminateProcess(self, proc: int, exit_code: int) -> int:
        self.terminated_procs.append(int(proc))
        self.calls.append(("TerminateProcess", (proc, exit_code)))
        return 1

    def _WaitForSingleObject(self, handle: int, timeout_ms: int) -> int:
        return 0  # WAIT_OBJECT_0

    def _GetExitCodeProcess(self, handle: int, code_ptr: object) -> int:
        import ctypes

        ctypes.cast(code_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = (
            0 if self.parent_already_exited else 259
        )
        return 1

    def _CloseHandle(self, handle: int) -> int:
        self.closed_handles.append(int(handle))
        self.calls.append(("CloseHandle", (handle,)))
        return 1


class TestWindowsJobObjectMocked(unittest.TestCase):
    """Mocked Win32 tests for Job Object containment, 64-bit handles, and fail-closed startup."""

    def _spawn_with_mock_pipes(self, k32: _FakeKernel32):
        from unittest.mock import patch
        from jarvis_core.workers.process_supervisor import WindowsProcessSupervisor

        sup = WindowsProcessSupervisor(require_tree_containment=True, kernel32=k32)

        def _fake_pipe(*, child_reads: bool):
            mode = "wb" if child_reads else "rb"
            return (101, 102, open(os.devnull, mode))

        with patch.object(sup, "_create_inheritable_pipe", side_effect=_fake_pipe):
            return sup.spawn(["worker.exe"], worker_id="wrk-1", attempt_id="att-1")

    def test_win32_ctypes_signatures_and_64bit_handles_and_kill_on_close(self) -> None:
        from jarvis_core.workers.process_supervisor import (
            CREATE_NEW_PROCESS_GROUP,
            CREATE_SUSPENDED,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            _configure_kernel32,
        )

        k32 = _FakeKernel32(parent_already_exited=True)
        _configure_kernel32(k32)
        handle = self._spawn_with_mock_pipes(k32)
        self.assertTrue(handle.tree_contained)
        self.assertEqual(k32.limit_flags_seen, [JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE])
        self.assertTrue(k32.creation_flags_seen[0] & CREATE_SUSPENDED)
        self.assertTrue(k32.creation_flags_seen[0] & CREATE_NEW_PROCESS_GROUP)

        # Verify assignment occurs BEFORE ResumeThread and 64-bit handles are intact
        names = [c[0] for c in k32.calls]
        self.assertLess(names.index("SetInformationJobObject"), names.index("CreateProcessW"))
        self.assertLess(names.index("CreateProcessW"), names.index("AssignProcessToJobObject"))
        self.assertLess(names.index("AssignProcessToJobObject"), names.index("ResumeThread"))
        assign_args = dict(k32.calls)[ "AssignProcessToJobObject" ]
        self.assertEqual(assign_args, (k32.job_handle, k32.proc_handle))

        # Even when parent already exited, TerminateJobObject MUST be called and handles closed
        status = handle.terminate_tree()
        self.assertTrue(status.tree_terminated)
        self.assertEqual(k32.terminated_jobs, [k32.job_handle])
        self.assertIn(k32.job_handle, k32.closed_handles)
        self.assertIn(k32.proc_handle, k32.closed_handles)
        # Idempotent second terminate_tree() does not double-close
        prev_closes = len(k32.closed_handles)
        handle.terminate_tree()
        self.assertEqual(len(k32.closed_handles), prev_closes)

    def test_win32_restricted_job_object_environments_fail_closed(self) -> None:
        from jarvis_core.workers.process_supervisor import WorkerContainmentError

        for kwargs in (
            {"fail_create_job": True},
            {"fail_set_info": True},
            {"fail_assign_job": True},
        ):
            k32 = _FakeKernel32(**kwargs)
            with self.assertRaises(WorkerContainmentError):
                self._spawn_with_mock_pipes(k32)
            # Failed assignment must terminate suspended process & never call ResumeThread
            self.assertEqual(k32.resumed_threads, [])
            if kwargs.get("fail_assign_job"):
                self.assertIn(k32.proc_handle, k32.terminated_procs)
                self.assertIn(k32.job_handle, k32.closed_handles)
                self.assertIn(k32.proc_handle, k32.closed_handles)
                self.assertIn(k32.thread_handle, k32.closed_handles)


class TestIpcValidationAndRaces(unittest.TestCase):
    """Tests for strict IPC validation, bounded pipes, and execute()/cancel() races."""

    def test_simultaneous_stdout_stderr_and_size_limits(self) -> None:
        from jarvis_core.lifecycle.coordinator import AdapterCrashOrTimeoutError
        from jarvis_core.workers.fake_worker import main as _  # noqa: F401

        tmp = tempfile.TemporaryDirectory()
        try:
            store = SqliteJarvisStore(Path(tmp.name) / "ipc.db")
            kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
            prov = SqliteApprovalProvider(store, key_provider=kp)
            pol = ApprovalPolicyEngine(key_provider=kp)
            exe = SupervisedWorkerExecutor()
            obs = FakeIndependentObserver(FakeWorldState(), store)
            coord = JarvisCoordinator(
                executor=exe,
                observer=obs,
                approval_provider=prov,
                evidence_store=store,
                state_store=store,
                audit_outbox=store,
                policy_engine=pol,
            )
            old_pp = os.environ.get("PYTHONPATH")
            os.environ["PYTHONPATH"] = str(SRC_ROOT)
            try:
                target = TargetIdentity(
                    target_id="tgt-1",
                    adapter_namespace="worker",
                    strategy=LocatorStrategy.FILESYSTEM_PATH,
                    semantic_locator={"path": "/tmp/x.txt"},
                )
                # 1. Simultaneous stdout + stderr within limits succeeds without deadlock
                act_ok = ActionRecord(
                    action_id="a-flood",
                    task_id="t-flood",
                    sequence_index=0,
                    operation="fs.write",
                    target=target,
                    arguments={"_worker_mode": "flood_both"},
                    risk_class=RiskClass.LOW,
                    idempotency=IdempotencyClass.IDEMPOTENT,
                    timeout_ms=3000,
                    max_attempts=1,
                    expected_effects=(),
                    trace_id="tr-1",
                )
                t1 = coord.propose_task(
                    task_id="t-flood",
                    correlation_id="c1",
                    trace_id="tr-1",
                    goal_summary="Flood",
                    initiated_by="u",
                    actions=[act_ok],
                )
                act_ok, dec1, _ = coord.authorize_action(
                    task=t1, action=act_ok, reason="r", expires_at_utc=_future_iso()
                )
                assert dec1 is not None
                res1, att1 = coord.execute_action(task=t1, action=act_ok, decision=dec1)
                self.assertEqual(att1.state, AttemptState.REPORTED_SUCCESS)
                self.assertEqual(res1.state, ActionState.UNVERIFIED)

                # 2. Oversized stderr terminates worker immediately and enters reconciliation
                act_err = ActionRecord(
                    action_id="a-err",
                    task_id="t-err",
                    sequence_index=0,
                    operation="fs.write",
                    target=target,
                    arguments={"_worker_mode": "oversized_stderr"},
                    risk_class=RiskClass.LOW,
                    idempotency=IdempotencyClass.IDEMPOTENT,
                    timeout_ms=3000,
                    max_attempts=1,
                    expected_effects=(),
                    trace_id="tr-2",
                )
                t2 = coord.propose_task(
                    task_id="t-err",
                    correlation_id="c2",
                    trace_id="tr-2",
                    goal_summary="Stderr",
                    initiated_by="u",
                    actions=[act_err],
                )
                act_err, dec2, _ = coord.authorize_action(
                    task=t2, action=act_err, reason="r", expires_at_utc=_future_iso()
                )
                assert dec2 is not None
                res2, att2 = coord.execute_action(task=t2, action=act_err, decision=dec2)
                self.assertEqual(res2.state, ActionState.RECONCILIATION_REQUIRED)
                self.assertEqual(att2.state, AttemptState.RECONCILIATION_REQUIRED)
            finally:
                exe.shutdown_all()
                store.close()
                if old_pp is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pp
        finally:
            tmp.cleanup()

    def test_execute_cancel_race_preserves_cancel_history(self) -> None:
        from jarvis_core.lifecycle.coordinator import AdapterCrashOrTimeoutError
        from jarvis_core.workers.process_supervisor import ProcessExitStatus

        class _RacyHandle:
            worker_id = "wrk-racy"
            attempt_id = "att-racy"
            pid = 9999
            tree_contained = True

            def __init__(self, executor_ref: list[SupervisedWorkerExecutor]) -> None:
                self._exe_ref = executor_ref

            def communicate_bounded(self, input_bytes, *, timeout_seconds, max_stdout_bytes, max_stderr_bytes=65536):
                # Trigger cancel() concurrently before execute() finishes
                self._exe_ref[0].cancel("att-racy")
                return b"{}", b"", 0

            def terminate_tree(self, *, grace_seconds=0.25):
                # First call (from cancel) reports terminated=True; second would report False
                return ProcessExitStatus(
                    worker_id="wrk-racy",
                    attempt_id="att-racy",
                    pid=9999,
                    exit_code=1,
                    timed_out=False,
                    terminated=True,
                    tree_contained=True,
                    tree_terminated=True,
                )

        class _RacySupervisor:
            def __init__(self, executor_ref: list[SupervisedWorkerExecutor]) -> None:
                self._exe_ref = executor_ref

            def spawn(self, cmd, *, worker_id, attempt_id):
                return _RacyHandle(self._exe_ref)

        exe_ref: list[SupervisedWorkerExecutor] = []
        exe = SupervisedWorkerExecutor(supervisor=_RacySupervisor(exe_ref))
        exe_ref.append(exe)
        target = TargetIdentity(
            target_id="tgt-r",
            adapter_namespace="worker",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": "/tmp/r.txt"},
        )
        act = ActionRecord(
            action_id="a-r",
            task_id="t-r",
            sequence_index=0,
            operation="fs.write",
            target=target,
            arguments={},
            risk_class=RiskClass.LOW,
            idempotency=IdempotencyClass.IDEMPOTENT,
            timeout_ms=1000,
            max_attempts=1,
            expected_effects=(),
            trace_id="tr-r",
        )
        att = AttemptRecord(
            attempt_id="att-racy",
            action_id="a-r",
            task_id="t-r",
            attempt_number=1,
            permission_decision_id="dec-1",
            state=AttemptState.RUNNING,
            started_at_utc=utc_now_iso(),
            timeout_ms=1000,
        )
        with self.assertRaises(AdapterCrashOrTimeoutError):
            exe.execute(act, att)
        status = exe.get_exit_status("att-racy")
        assert status is not None
        self.assertTrue(status.terminated)
        self.assertEqual(status.exit_code, 1)

    def test_strict_malformed_ipc_rejection(self) -> None:
        import json
        from jarvis_core.workers.protocol import (
            IPC_PROTOCOL_VERSION,
            WorkerProtocolError,
            parse_worker_response,
        )

        target = TargetIdentity(
            target_id="t",
            adapter_namespace="worker",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": "/tmp/x"},
        )
        act = ActionRecord(
            action_id="a1",
            task_id="t1",
            sequence_index=0,
            operation="fs.write",
            target=target,
            arguments={},
            risk_class=RiskClass.LOW,
            idempotency=IdempotencyClass.IDEMPOTENT,
            timeout_ms=1000,
            max_attempts=1,
            expected_effects=(),
            trace_id="tr1",
        )
        base = {
            "protocol_version": IPC_PROTOCOL_VERSION,
            "worker_id": "w1",
            "attempt_id": "att1",
            "execution_result_id": "er1",
            "adapter_id": "fake:1",
            "adapter_reported_success": True,
            "reported_effects": [],
            "started_at_utc": "2026-01-01T00:00:00Z",
            "ended_at_utc": "2026-01-01T00:00:01Z",
            "duration_ms": 5,
        }
        bad_payloads = [
            {**base, "duration_ms": -1},
            {**base, "duration_ms": True},
            {**base, "duration_ms": "5"},
            {**base, "adapter_reported_success": "yes"},
            {**base, "execution_result_id": ""},
            {**base, "reported_effects": ["not-a-dict"]},
            {**base, "reported_effects": [{"description": 123, "claimed_success": True}]},
            {
                **base,
                "failure": {
                    "category": "not_a_real_category",
                    "code": "c",
                    "message": "m",
                    "retryable": False,
                    "requires_reconciliation": False,
                },
            },
        ]
        for payload in bad_payloads:
            raw = json.dumps(payload).encode("utf-8")
            with self.assertRaises(WorkerProtocolError, msg=f"Should reject {payload}"):
                parse_worker_response(
                    raw, expected_worker_id="w1", expected_attempt_id="att1", action=act
                )


@unittest.skipUnless(sys.platform == "win32", "Native Windows Job Object integration tests")
class TestWindowsNativeIntegration(unittest.TestCase):
    """Native Windows tests for Job Object assignment, KILL_ON_JOB_CLOSE, and descendant kill."""

    def test_native_windows_job_object_kills_descendants_on_timeout(self) -> None:
        from jarvis_core.workers.process_supervisor import WindowsProcessSupervisor

        sup = WindowsProcessSupervisor(require_tree_containment=True)
        child_pid_file = Path(tempfile.gettempdir()) / f"jarvis_win_child_{os.getpid()}.pid"
        if child_pid_file.exists():
            child_pid_file.unlink()
        exe = SupervisedWorkerExecutor(supervisor=sup, require_tree_containment=True)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                store = SqliteJarvisStore(Path(tmp) / "win.db")
                kp = InMemorySigningKeyProvider(KEY_1, key_id="k1")
                prov = SqliteApprovalProvider(store, key_provider=kp)
                pol = ApprovalPolicyEngine(key_provider=kp)
                obs = FakeIndependentObserver(FakeWorldState(), store)
                coord = JarvisCoordinator(
                    executor=exe,
                    observer=obs,
                    approval_provider=prov,
                    evidence_store=store,
                    state_store=store,
                    audit_outbox=store,
                    policy_engine=pol,
                )
                target = TargetIdentity(
                    target_id="tgt-w",
                    adapter_namespace="worker",
                    strategy=LocatorStrategy.FILESYSTEM_PATH,
                    semantic_locator={"path": "out.txt"},
                )
                act = ActionRecord(
                    action_id="a-win",
                    task_id="t-win",
                    sequence_index=0,
                    operation="fs.write",
                    target=target,
                    arguments={
                        "_worker_mode": "spawn_child_and_hang",
                        "_child_pid_file": str(child_pid_file),
                    },
                    risk_class=RiskClass.HIGH,
                    idempotency=IdempotencyClass.IDEMPOTENT,
                    timeout_ms=500,
                    max_attempts=1,
                    expected_effects=(),
                    trace_id="tr-win",
                )
                t = coord.propose_task(
                    task_id="t-win",
                    correlation_id="cw",
                    trace_id="tr-win",
                    goal_summary="Win tree",
                    initiated_by="u",
                    actions=[act],
                )
                act, dec, _ = coord.authorize_action(
                    task=t, action=act, reason="r", expires_at_utc=_future_iso()
                )
                assert dec is not None
                act_res, att_res = coord.execute_action(task=t, action=act, decision=dec)
                self.assertEqual(act_res.state, ActionState.RECONCILIATION_REQUIRED)
                status = exe.get_exit_status(att_res.attempt_id)
                assert status is not None
                self.assertTrue(status.tree_contained)
                self.assertTrue(status.tree_terminated)
                store.close()
        finally:
            exe.shutdown_all()
            if child_pid_file.exists():
                child_pid_file.unlink()


if __name__ == "__main__":
    unittest.main()
