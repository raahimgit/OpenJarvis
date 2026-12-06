"""Isolated worker process for controlled Windows Notepad mutation (no DB/key access)."""

from __future__ import annotations

import json
import sys

from jarvis_core.adapters.windows_notepad_mutator import WindowsNotepadMutator
from jarvis_core.contracts.common import FailureCategory, utc_now_iso
from jarvis_core.workers.protocol import (
    IPC_PROTOCOL_VERSION,
    MAX_IPC_MESSAGE_BYTES,
    WorkerExecuteRequest,
)


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_IPC_MESSAGE_BYTES + 1)
    req = WorkerExecuteRequest.from_json_bytes(raw)
    started_at = utc_now_iso()

    if req.operation != "notepad.create_and_save":
        resp = {
            "protocol_version": IPC_PROTOCOL_VERSION,
            "worker_id": req.worker_id,
            "attempt_id": req.attempt_id,
            "execution_result_id": f"exec-{req.attempt_id}",
            "adapter_id": WindowsNotepadMutator.adapter_id,
            "adapter_reported_success": False,
            "reported_effects": [],
            "started_at_utc": started_at,
            "ended_at_utc": utc_now_iso(),
            "duration_ms": 0,
            "failure": {
                "category": FailureCategory.POLICY_DENIAL.value,
                "code": "unsupported_operation",
                "message": f"Unsupported operation: {req.operation}",
                "retryable": False,
                "requires_reconciliation": False,
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
        return 0

    mutator = WindowsNotepadMutator()
    res = mutator.create_and_save(
        attempt_id=req.attempt_id,
        action_id=req.action_id,
        task_id=req.task_id,
        trace_id=req.trace_id,
        output_path=str(req.arguments.get("output_path") or req.semantic_locator.get("path", "")),
        allowed_root=str(req.arguments.get("allowed_root", "")),
        text=str(req.arguments.get("text", "")),
        timeout_ms=req.timeout_ms,
    )
    resp = {
        "protocol_version": IPC_PROTOCOL_VERSION,
        "worker_id": req.worker_id,
        "attempt_id": req.attempt_id,
        "execution_result_id": res.execution_result_id,
        "adapter_id": res.adapter_id,
        "adapter_reported_success": res.adapter_reported_success,
        "reported_effects": [
            {
                "description": eff.description,
                "claimed_success": eff.claimed_success,
                "raw_adapter_code": eff.raw_adapter_code,
            }
            for eff in res.reported_effects
        ],
        "started_at_utc": res.started_at_utc,
        "ended_at_utc": res.ended_at_utc,
        "duration_ms": res.duration_ms,
        "failure": (
            {
                "category": res.failure.category.value,
                "code": res.failure.code,
                "message": res.failure.message,
                "retryable": res.failure.retryable,
                "requires_reconciliation": res.failure.requires_reconciliation,
            }
            if res.failure is not None
            else None
        ),
    }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
