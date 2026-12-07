"""Disposable P4.6B Phase 2.3A Broker prototype with strict allowlisted business API."""

from __future__ import annotations

import ctypes
import json
import os
import re
import threading
from ctypes import wintypes
from pathlib import Path
from typing import Any, Dict, Optional, Set

from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
    PIPE_PROTOCOL_VERSION,
    NamedPipeSecurityConfig,
    NamedPipeSecurityError,
    NamedPipeServer,
    PipeClientIdentity,
)

ALLOWED_BROKER_OPS = frozenset({"health.check", "broker.status", "test.write", "test.read"})
_REQ_KEYS = frozenset({"protocol_version", "request_id", "sequence_no", "operation", "payload"})
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_VALUE_LEN = 4096


class BrokerValidationError(ValueError):
    """Raised when a broker request violates schema, replay, or allowlist rules."""


def validate_broker_request(
    req: Dict[str, Any],
    *,
    last_seq: int,
    seen_request_ids: Set[str],
) -> tuple[str, int, str, Dict[str, Any]]:
    if set(req.keys()) != _REQ_KEYS:
        extra = set(req.keys()) - _REQ_KEYS
        missing = _REQ_KEYS - set(req.keys())
        raise BrokerValidationError(f"Invalid request keys extra={sorted(extra)} missing={sorted(missing)}")
    if req["protocol_version"] != PIPE_PROTOCOL_VERSION:
        raise BrokerValidationError(f"Unsupported protocol_version={req['protocol_version']!r}")
    req_id = req["request_id"]
    if not isinstance(req_id, str) or not req_id.strip() or len(req_id) > 128:
        raise BrokerValidationError("Invalid request_id")
    if req_id in seen_request_ids:
        raise BrokerValidationError(f"Replay detected: duplicate request_id={req_id!r}")
    seq = req["sequence_no"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq <= last_seq:
        raise BrokerValidationError(f"Invalid/replayed sequence_no={seq!r} (last={last_seq})")
    op = req["operation"]
    if not isinstance(op, str) or op not in ALLOWED_BROKER_OPS:
        raise BrokerValidationError(f"Operation {op!r} is not allowlisted")
    payload = req["payload"]
    if not isinstance(payload, dict):
        raise BrokerValidationError("payload must be a JSON object")
    return req_id, seq, op, payload


def lookup_virtual_service_sid(service_name: str = r"NT SERVICE\OpenJarvisBroker") -> str:
    """Resolve the deterministic Windows Virtual Service Account SID without creating a service."""
    import subprocess

    short_name = service_name.split("\\", 1)[-1]
    res = subprocess.run(
        ["sc.exe", "showsid", short_name],
        capture_output=True,
        text=True,
        check=True,
        timeout=5.0,
    )
    for line in res.stdout.splitlines():
        if "SERVICE SID:" in line:
            return line.split("SERVICE SID:", 1)[1].strip()
    raise OSError(f"Could not parse SERVICE SID from sc.exe showsid output: {res.stdout!r}")


class DisposableBrokerServer:
    """In-process threaded disposable Broker over NamedPipeServer for Phase 2.3A tests."""

    def __init__(self, pipe_cfg: NamedPipeSecurityConfig, state_dir: Path) -> None:
        self.pipe_cfg = pipe_cfg
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._kv_path = self.state_dir / "kv_store.json"
        self._server = NamedPipeServer(pipe_cfg, first_instance=True)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.authenticated_clients: list[PipeClientIdentity] = []
        self.rejected_events: list[str] = []
        self.handled_count = 0

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._server.close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def _handle_op(self, op: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if op == "health.check":
            if payload:
                raise BrokerValidationError("health.check takes an empty payload")
            return {"healthy": True}
        if op == "broker.status":
            if payload:
                raise BrokerValidationError("broker.status takes an empty payload")
            return {
                "handled_count": self.handled_count,
                "rejected_count": len(self.rejected_events),
                "state_dir_name": self.state_dir.name,
            }
        if op == "test.write":
            if set(payload.keys()) != {"key", "value"}:
                raise BrokerValidationError("test.write requires exactly {'key', 'value'}")
            key, val = payload["key"], payload["value"]
            if not isinstance(key, str) or not _SAFE_KEY_RE.match(key):
                raise BrokerValidationError("Invalid key (path traversal / unsafe chars rejected)")
            if not isinstance(val, str) or len(val) > MAX_VALUE_LEN:
                raise BrokerValidationError("Invalid value")
            data: Dict[str, str] = {}
            if self._kv_path.exists():
                data = json.loads(self._kv_path.read_text(encoding="utf-8"))
            data[key] = val
            tmp_p = self._kv_path.with_suffix(".tmp")
            tmp_p.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp_p, self._kv_path)
            return {"written": True, "key": key}
        if op == "test.read":
            if set(payload.keys()) != {"key"}:
                raise BrokerValidationError("test.read requires exactly {'key'}")
            key = payload["key"]
            if not isinstance(key, str) or not _SAFE_KEY_RE.match(key):
                raise BrokerValidationError("Invalid key")
            data = {}
            if self._kv_path.exists():
                data = json.loads(self._kv_path.read_text(encoding="utf-8"))
            return {"found": key in data, "value": data.get(key)}
        raise BrokerValidationError(f"Unsupported operation: {op!r}")

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                ident = self._server.accept_and_authenticate(timeout_ms=250)
            except NamedPipeSecurityError as exc:
                if exc.winerr == 0x00000102:  # WAIT_TIMEOUT
                    continue
                if not self._stop.is_set():
                    self.rejected_events.append(str(exc))
                continue
            except Exception as exc:
                if not self._stop.is_set():
                    self.rejected_events.append(str(exc))
                break

            self.authenticated_clients.append(ident)
            last_seq = 0
            seen_ids: Set[str] = set()
            while not self._stop.is_set():
                try:
                    raw_req = self._server.read_message(timeout_ms=1000)
                except NamedPipeSecurityError as exc:
                    if exc.winerr == 0x00000102:
                        continue
                    self.rejected_events.append(f"read_err:{exc}")
                    break
                try:
                    req_id, seq, op, payload = validate_broker_request(
                        raw_req, last_seq=last_seq, seen_request_ids=seen_ids
                    )
                    last_seq = seq
                    seen_ids.add(req_id)
                    result = self._handle_op(op, payload)
                    self.handled_count += 1
                    self._server.write_message(
                        {"protocol_version": PIPE_PROTOCOL_VERSION, "request_id": req_id, "ok": True, "result": result}
                    )
                except BrokerValidationError as exc:
                    self.rejected_events.append(str(exc))
                    try:
                        self._server.write_message(
                            {
                                "protocol_version": PIPE_PROTOCOL_VERSION,
                                "request_id": raw_req.get("request_id", ""),
                                "ok": False,
                                "error": str(exc),
                            }
                        )
                    except Exception:
                        break
            self._server.disconnect()
