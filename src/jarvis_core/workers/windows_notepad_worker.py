"""Isolated worker process for controlled Windows Notepad mutation (no DB/key access)."""

from __future__ import annotations

import json
import sys
import time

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

    if req.digest_scheme == "jarvis-jcs-sha256-v2":
        from jarvis_core.contracts.common import unfreeze_json_value
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME, validate_v2_arguments_payload
        from jarvis_core.adapters.windows_notepad_mutator import validate_safe_output_path
        import hashlib
        import os

        try:
            if sys.platform != "win32" or req.target_freshness_ttl_ms is None:
                raise ValueError("V2 Notepad worker requires Windows and an action-bound freshness TTL")
            args = validate_v2_arguments_payload(req.arguments)
            payload = args["payload"]
            locator = req.semantic_locator
            if set(locator) != {"path", "allowed_root"}:
                raise ValueError("Invalid V2 filesystem target locator")
            if locator["path"] != payload["output_path"] or locator["allowed_root"] != payload["allowed_root"]:
                raise ValueError("V2 target and argument paths differ")
            if f"sha256:{hashlib.sha256(payload['text'].encode('utf-8')).hexdigest()}" != payload["content_sha256"]:
                raise ValueError("Bound content digest does not match proposed text")
            token = json.loads(req.native_handle_token or "{}")
            identity = token.get("filesystem_path")
            if not isinstance(identity, dict) or set(identity) != {"identity_type", "path", "allowed_root", "parent_identity"}:
                raise ValueError("Trusted filesystem resolution evidence is missing")
            if identity["identity_type"] != "filesystem_path" or identity["path"] != payload["output_path"] or identity["allowed_root"] != payload["allowed_root"]:
                raise ValueError("Resolved filesystem identity differs from the authorized target")
            parent_identity = identity["parent_identity"]
            if not isinstance(parent_identity, dict) or set(parent_identity) != {"device", "inode"}:
                raise ValueError("Resolved parent directory identity is malformed")
            # Resolution and mutation share this worker-local monotonic clock.
            resolved_at = time.monotonic()
            safe_path = validate_safe_output_path(payload["output_path"], payload["allowed_root"])
            parent_stat = safe_path.parent.stat()
            if (int(parent_stat.st_dev), int(parent_stat.st_ino)) != (parent_identity["device"], parent_identity["inode"]):
                raise ValueError("Authorized parent directory identity changed")
            if (time.monotonic() - resolved_at) * 1000 > req.target_freshness_ttl_ms:
                raise ValueError("Filesystem target resolution freshness expired")
        except Exception as exc:
            resp = {
                "protocol_version": IPC_PROTOCOL_VERSION, "worker_id": req.worker_id,
                "attempt_id": req.attempt_id, "execution_result_id": f"exec-{req.attempt_id}",
                "adapter_id": WindowsNotepadMutator.adapter_id, "adapter_reported_success": False,
                "reported_effects": [], "started_at_utc": started_at, "ended_at_utc": utc_now_iso(),
                "duration_ms": 0,
                "failure": {"category": FailureCategory.TARGET_STALE.value, "code": "v2_target_validation_failed",
                    "message": str(exc), "retryable": False, "requires_reconciliation": True},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            return 0
        output_path = payload["output_path"]
        allowed_root = payload["allowed_root"]
        text = payload["text"]
        expected_parent_identity = (int(parent_identity["device"]), int(parent_identity["inode"]))
        resolved_at_monotonic = resolved_at
        freshness_ttl_ms = req.target_freshness_ttl_ms
    else:
        output_path = str(req.arguments.get("output_path") or req.semantic_locator.get("path", ""))
        allowed_root = str(req.arguments.get("allowed_root", ""))
        text = str(req.arguments.get("text", ""))
        expected_parent_identity = None
        resolved_at_monotonic = None
        freshness_ttl_ms = None

    mutator = WindowsNotepadMutator()
    res = mutator.create_and_save(
        attempt_id=req.attempt_id,
        action_id=req.action_id,
        task_id=req.task_id,
        trace_id=req.trace_id,
        output_path=output_path,
        allowed_root=allowed_root,
        text=text,
        timeout_ms=req.timeout_ms,
        expected_parent_identity=expected_parent_identity,
        resolved_at_monotonic=resolved_at_monotonic,
        freshness_ttl_ms=freshness_ttl_ms,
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
