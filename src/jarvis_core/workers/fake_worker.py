"""Test worker process supporting deterministic success, slow, hang, crash, and IPC fault modes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from jarvis_core.contracts.common import utc_now_iso
from jarvis_core.workers.protocol import (
    IPC_PROTOCOL_VERSION,
    MAX_IPC_MESSAGE_BYTES,
    WorkerExecuteRequest,
)


def _apply_simulated_fs_effect(req: WorkerExecuteRequest) -> None:
    marker_dir = req.arguments.get("_marker_dir")
    if marker_dir and req.operation == "fs.write":
        path = Path(str(marker_dir)) / Path(str(req.semantic_locator.get("path", "out.txt"))).name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(str(req.arguments.get("content", "")), encoding="utf-8")


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_IPC_MESSAGE_BYTES + 1)
    req = WorkerExecuteRequest.from_json_bytes(raw)
    mode = str(req.arguments.get("_worker_mode", "success"))
    started_at = utc_now_iso()

    if mode == "crash":
        os._exit(139)

    if mode == "exception":
        raise RuntimeError("Simulated worker exception")

    if mode == "malformed_ipc":
        sys.stdout.write("{not-valid-json\n")
        sys.stdout.flush()
        return 0

    if mode == "oversized_ipc":
        big = "x" * (MAX_IPC_MESSAGE_BYTES + 1024)
        sys.stdout.write(json.dumps({"protocol_version": IPC_PROTOCOL_VERSION, "blob": big}) + "\n")
        sys.stdout.flush()
        return 0

    if mode == "oversized_stderr":
        sys.stderr.write("e" * (65_536 + 1024))
        sys.stderr.flush()
        return 0

    if mode == "flood_both":
        # Interleave moderate stdout/stderr chunks to verify concurrent pipe reading without deadlock
        for _ in range(16):
            sys.stderr.write("w" * 2048)
            sys.stderr.flush()
        big_ok = "y" * 65536
        resp = {
            "protocol_version": IPC_PROTOCOL_VERSION,
            "worker_id": req.worker_id,
            "attempt_id": req.attempt_id,
            "execution_result_id": f"exec-{req.attempt_id}",
            "adapter_id": "fake.worker:1.0",
            "adapter_reported_success": True,
            "reported_effects": [{"description": big_ok, "claimed_success": True}],
            "started_at_utc": started_at,
            "ended_at_utc": utc_now_iso(),
            "duration_ms": 1,
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
        return 0

    if mode == "stale_attempt_id":
        resp = {
            "protocol_version": IPC_PROTOCOL_VERSION,
            "worker_id": req.worker_id,
            "attempt_id": "att-wrong-stale",
            "execution_result_id": f"exec-{req.attempt_id}",
            "adapter_id": "fake.worker:1.0",
            "adapter_reported_success": True,
            "reported_effects": [],
            "started_at_utc": started_at,
            "ended_at_utc": utc_now_iso(),
            "duration_ms": 1,
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
        return 0

    if mode == "spawn_child_and_hang":
        child_pid_file = req.arguments.get("_child_pid_file")
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            shell=False,
        )
        if child_pid_file:
            Path(str(child_pid_file)).write_text(str(child.pid), encoding="utf-8")
        time.sleep(60)
        return 0

    if mode == "hang":
        time.sleep(60)
        return 0

    if mode == "slow":
        delay_ms = int(req.arguments.get("_delay_ms", 50))
        if req.arguments.get("_apply_before_delay"):
            _apply_simulated_fs_effect(req)
        time.sleep(delay_ms / 1000.0)
        if not req.arguments.get("_apply_before_delay"):
            _apply_simulated_fs_effect(req)
    else:
        _apply_simulated_fs_effect(req)

    resp = {
        "protocol_version": IPC_PROTOCOL_VERSION,
        "worker_id": req.worker_id,
        "attempt_id": req.attempt_id,
        "execution_result_id": f"exec-{req.attempt_id}",
        "adapter_id": "fake.worker:1.0",
        "adapter_reported_success": True,
        "reported_effects": [
            {"description": f"Executed {req.operation}", "claimed_success": True}
        ],
        "started_at_utc": started_at,
        "ended_at_utc": utc_now_iso(),
        "duration_ms": 1,
    }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
