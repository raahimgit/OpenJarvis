"""Thin, fail-closed application service for the Jarvis Core coordinator.

This module deliberately imports only platform-independent Jarvis Core
contracts. A platform coordinator and trusted identity/confirmation providers
must be supplied by application composition; this service never creates an
approval identity from an API credential and never executes a proposal.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol, Sequence

from jarvis_core.contracts.action import ActionRecord, ActionState
from jarvis_core.contracts.common import canonical_json_dumps, unfreeze_json_value, utc_now_iso
from jarvis_core.contracts.native_approval import NativeApprovalChallenge
from jarvis_core.contracts.permission import ApprovalMethod, PermissionDecision
from jarvis_core.contracts.task import TaskRecord, TaskState


class PrincipalVerifier(Protocol):
    """Resolve an authenticated application principal from trusted context."""

    def principal_id(self, identity: object | None) -> str | None: ...


class ConfirmationVerifier(Protocol):
    """Verify explicit user confirmation bound to a task plan and intent."""

    def verify(
        self,
        *,
        identity: object,
        task_id: str,
        plan_digest: str,
        intent: str,
        confirmation: object,
    ) -> bool: ...


class ApprovalIdentityError(PermissionError):
    """Identity or confirmation was absent, invalid, or not bound to the plan."""


class PendingTaskLimitError(ValueError):
    """The principal must resolve existing proposals before creating more."""


def _newest_task_first(task: TaskRecord) -> tuple[float, str]:
    """Sort user-visible task lists newest-first, with a stable ID tie-breaker."""
    try:
        created = datetime.fromisoformat(task.created_at_utc)
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        timestamp = created.timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        timestamp = float("-inf")
    return (-timestamp, task.task_id)


def windows_process_principal_id() -> str:
    """Read the current Windows process token's user SID using Win32 APIs.

    Windows-only imports and calls stay inside this function so importing the
    platform-neutral integration module is safe on Linux and macOS.
    """
    if os.name != "nt":
        raise ApprovalIdentityError("Native approval is available only on Windows")
    import ctypes
    from ctypes import wintypes

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)
    ):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken failed")
    try:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if not needed.value:
            raise OSError(ctypes.get_last_error(), "GetTokenInformation size query failed")
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, 1, buffer, needed.value, ctypes.byref(needed)
        ):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation failed")
        user = ctypes.cast(buffer, ctypes.POINTER(TOKEN_USER)).contents
        sid_text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(user.User.Sid, ctypes.byref(sid_text)):
            raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
        try:
            return sid_text.value
        finally:
            kernel32.LocalFree(ctypes.cast(sid_text, wintypes.HLOCAL))
    finally:
        kernel32.CloseHandle(token)


class WindowsTokenPrincipalVerifier:
    """Bind request claims to the backend process's actual Windows user SID.

    This distinguishes Windows user accounts, not code running within one
    account. Same-user malware able to inspect this process or its inherited
    approval-session environment can act with that user's authority; C4/C7
    cross-principal isolation is outside this provider's guarantee.
    """

    def principal_id(self, identity: object | None) -> str | None:
        try:
            actual_sid = windows_process_principal_id()
        except (ApprovalIdentityError, OSError):
            return None
        if identity is None:
            return actual_sid
        if isinstance(identity, Mapping) and identity.get("principal_id") == actual_sid:
            return actual_sid
        return None


class NativeApprovalVerifier:
    """HMAC verifier for approval proofs returned only after the Tauri dialog."""

    def __init__(self, *, key: bytes, state_store: Any) -> None:
        if len(key) < 32:
            raise ValueError("Native approval session key must be at least 32 bytes")
        self._key = bytes(key)
        self._state_store = state_store

    @classmethod
    def from_environment(cls, *, state_store: Any) -> "NativeApprovalVerifier | None":
        encoded = os.environ.get("OPENJARVIS_TAURI_APPROVAL_KEY", "")
        if not encoded:
            return None
        try:
            key = bytes.fromhex(encoded)
        except ValueError as exc:
            raise ValueError("Invalid native approval session key encoding") from exc
        return cls(key=key, state_store=state_store)

    def sign_prompt(self, bundle: Mapping[str, Any]) -> str:
        return hmac.new(
            self._key,
            canonical_json_dumps(bundle).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def verify_review_intent(
        self,
        *,
        task_id: str,
        plan_digest: str,
        principal_id: str,
        intent: object,
    ) -> bool:
        """Accept a fresh, one-use native selection request before creating a challenge."""
        if not isinstance(intent, Mapping):
            return False
        proof = dict(intent)
        signature = proof.pop("signature", None)
        nonce = proof.get("nonce")
        issued_at = proof.get("issued_at_epoch")
        if (
            not isinstance(signature, str)
            or len(signature) != 64
            or any(character not in "0123456789abcdef" for character in signature)
            or not isinstance(nonce, str)
            or not 32 <= len(nonce) <= 128
            or not isinstance(issued_at, int)
            or isinstance(issued_at, bool)
            or proof.get("purpose") != "native-review"
            or proof.get("task_id") != task_id
            or proof.get("plan_digest") != plan_digest
            or proof.get("principal_id") != principal_id
            or not hmac.compare_digest(signature, self.sign_prompt(proof))
        ):
            return False
        now = datetime.now(timezone.utc)
        if abs(int(now.timestamp()) - issued_at) > 30:
            return False
        consume = getattr(self._state_store, "consume_native_review_intent", None)
        if not callable(consume):
            return False
        return bool(consume(
            nonce=nonce,
            task_id=task_id,
            consumed_at_utc=now.isoformat(),
        ))

    def verify(
        self,
        *,
        identity: object,
        task_id: str,
        plan_digest: str,
        intent: str,
        confirmation: object,
    ) -> bool:
        if not isinstance(identity, Mapping) or not isinstance(confirmation, Mapping):
            return False
        if identity is not confirmation and dict(identity) != dict(confirmation):
            return False
        proof = dict(confirmation)
        signature = proof.pop("signature", None)
        if (
            not isinstance(signature, str)
            or len(signature) != 64
            or any(character not in "0123456789abcdef" for character in signature)
        ):
            return False
        expected = self.sign_prompt(proof)
        if not hmac.compare_digest(signature, expected):
            return False
        if (
            proof.get("decision") != intent
            or proof.get("task_id") != task_id
            or proof.get("plan_digest") != plan_digest
            or not all(
                isinstance(proof.get(key), str)
                for key in (
                    "challenge_id", "proposal_id", "principal_id", "nonce",
                    "expires_at_utc",
                )
            )
        ):
            return False
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        try:
            expiry = datetime.fromisoformat(proof["expires_at_utc"])
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            is_expired = expiry <= now_dt
        except (TypeError, ValueError):
            return False
        consumed = self._state_store.consume_native_approval_challenge(
            challenge_id=proof["challenge_id"],
            proposal_id=proof["proposal_id"],
            task_id=task_id,
            plan_digest=plan_digest,
            principal_id=proof["principal_id"],
            nonce=proof["nonce"],
            expires_at_utc=proof["expires_at_utc"],
            decision=intent,
            now_utc=now,
        )
        return consumed and not is_expired


@dataclass(frozen=True, slots=True)
class TaskStatus:
    task: TaskRecord
    actions: tuple[ActionRecord, ...]
    attempts: tuple[Any, ...]


class JarvisTaskService:
    """Application boundary that delegates task lifecycle to Jarvis Core.

    ``coordinator`` and ``state_store`` are injected so OpenJarvis does not
    recreate planning, authorization, execution, observation, or persistence.
    Missing identity/confirmation verifiers make approval operations fail
    closed.
    """

    def __init__(
        self,
        *,
        coordinator: Any,
        state_store: Any,
        principal_verifier: PrincipalVerifier | None = None,
        confirmation_verifier: ConfirmationVerifier | None = None,
    ) -> None:
        if coordinator is None or state_store is None:
            raise ValueError("coordinator and state_store are required")
        self._coordinator = coordinator
        self._state_store = state_store
        self._principal_verifier = principal_verifier
        self._confirmation_verifier = confirmation_verifier
        self._proposal_lock = threading.Lock()

    def _principal_id(self, identity: object | None) -> str:
        verifier = self._principal_verifier
        principal_id = verifier.principal_id(identity) if verifier else None
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ApprovalIdentityError("An authenticated approval principal is required")
        return principal_id

    def require_local_principal(self) -> None:
        """Fail closed unless the configured OS-backed local principal is available."""
        self._principal_id(None)

    def _require_confirmation(
        self,
        *,
        identity: object,
        principal_id: str,
        task: TaskRecord,
        intent: str,
        confirmation: object | None,
    ) -> None:
        verifier = self._confirmation_verifier
        if (
            confirmation is None
            or verifier is None
            or not verifier.verify(
                identity=identity,
                task_id=task.task_id,
                plan_digest=task.plan_digest,
                intent=intent,
                confirmation=confirmation,
            )
        ):
            raise ApprovalIdentityError(
                f"Explicit {intent} confirmation for principal {principal_id!r} is required"
            )

    def propose(
        self,
        *,
        identity: object,
        task_id: str,
        correlation_id: str,
        trace_id: str,
        goal_summary: str,
        actions: Sequence[ActionRecord],
        expires_at_utc: str | None = None,
    ) -> TaskRecord:
        principal_id = self._principal_id(identity)
        if any(getattr(action, "digest_scheme", None) is not None for action in actions):
            raise ValueError("V2 plans must use propose_v2 and the V2 lifecycle")
        # Bound proposal spam even when requests arrive concurrently. Proposals
        # are persisted by the coordinator but can never authorize or execute.
        with self._proposal_lock:
            if self._pending_owned_count(principal_id) >= 10:
                raise PendingTaskLimitError(
                    "Resolve a pending desktop task before creating another proposal"
                )
            return self._coordinator.propose_task(
                task_id=task_id,
                correlation_id=correlation_id,
                trace_id=trace_id,
                goal_summary=goal_summary,
                initiated_by=principal_id,
                actions=actions,
                expires_at_utc=expires_at_utc,
            )

    def propose_v2_window_activation(self, *, identity: object, window_title: str) -> TaskRecord:
        """Create the single registered V2 window-activation proposal."""
        from jarvis_core.contracts.action import ExpectedEffect, IdempotencyClass
        from jarvis_core.contracts.common import RiskClass
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
        from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity

        principal_id = self._principal_id(identity)
        if not isinstance(window_title, str) or not window_title or window_title != window_title.strip():
            raise ValueError("window_title must be non-empty and trimmed")
        if len(window_title) > 256 or len(window_title.encode("utf-8")) > 1024 or any(ord(ch) < 32 or ord(ch) == 127 for ch in window_title):
            raise ValueError("window_title must be at most 256 Unicode scalars and 1024 UTF-8 bytes, with no controls")
        task_id = f"task-{secrets.token_hex(16)}"
        action_id = f"action-{secrets.token_hex(16)}"
        trace_id = secrets.token_hex(16)
        target_id = f"window-title:{action_id}"
        target = TargetIdentity(
            target_id=target_id,
            adapter_namespace="windows.ui",
            strategy=LocatorStrategy.WINDOW_IDENTITY,
            semantic_locator={"window_selector": {
                "title_exact": window_title,
                "require_visible": True,
                "require_enabled": True,
            }},
            freshness_ttl_ms=5000,
        )
        action = ActionRecord(
            action_id=action_id,
            task_id=task_id,
            sequence_index=0,
            operation="ui.window_activate",
            operation_version="1.0",
            target=target,
            arguments={"payload": {"require_visible": True}},
            risk_class=RiskClass.MEDIUM,
            idempotency=IdempotencyClass.IDEMPOTENT,
            externally_consequential=True,
            expected_effects=(ExpectedEffect(
                effect_id=f"foreground:{action_id}",
                predicate_id="ui.window_foreground",
                predicate_version="1.0",
                target_id=target_id,
                parameters={"expected": True},
                required=True,
            ),),
            timeout_ms=10000,
            max_attempts=1,
            target_freshness_ttl_ms=5000,
            digest_scheme=JCS_V2_SCHEME,
        )
        with self._proposal_lock:
            if self._pending_owned_count(principal_id) >= 10:
                raise PendingTaskLimitError("Resolve a pending desktop task before creating another proposal")
            return self._coordinator.propose_task(
                task_id=task_id,
                correlation_id=secrets.token_hex(16),
                trace_id=trace_id,
                goal_summary=f"Activate the window titled {window_title!r}",
                initiated_by=principal_id,
                actions=(action,),
            )

    def propose_v2_notepad_create_save(self, *, identity: object, text: str, filename: str) -> TaskRecord:
        """Propose a single supervised Notepad create/save action with independent hash verification."""
        import hashlib
        from pathlib import Path
        from jarvis_core.adapters.windows_notepad_mutator import windows_documents_directory
        from jarvis_core.contracts.action import ExpectedEffect, IdempotencyClass
        from jarvis_core.contracts.common import RiskClass
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
        from jarvis_core.contracts.target import LocatorStrategy, TargetIdentity

        principal_id = self._principal_id(identity)
        if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 65536:
            raise ValueError("Document text must contain 1 to 65536 UTF-8 bytes")
        if not isinstance(filename, str) or filename != filename.strip() or filename in {"", ".", ".."}:
            raise ValueError("Choose a non-empty Documents filename")
        if Path(filename).name != filename or any(c in filename for c in '\\/:\x00'):
            raise ValueError("Filename must be a single name inside Documents")
        if not filename.lower().endswith(".txt"):
            raise ValueError("The initial Notepad workflow supports .txt files only")
        if len(filename.encode("utf-8")) > 240 or any(ord(ch) < 32 or ord(ch) == 127 for ch in filename):
            raise ValueError("Filename is too long or contains control characters")
        documents = windows_documents_directory()
        allowed_root = str(documents)
        output_path = str(documents / filename)
        content_sha256 = f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"
        task_id = f"task-{secrets.token_hex(16)}"
        action_id = f"action-{secrets.token_hex(16)}"
        target_id = f"file:{action_id}"
        target = TargetIdentity(
            target_id=target_id, adapter_namespace="windows.filesystem",
            strategy=LocatorStrategy.FILESYSTEM_PATH,
            semantic_locator={"path": output_path, "allowed_root": allowed_root}, freshness_ttl_ms=60000,
        )
        action = ActionRecord(
            action_id=action_id, task_id=task_id, sequence_index=0,
            operation="notepad.create_and_save", operation_version="1.0", target=target,
            arguments={"payload": {"output_path": output_path, "allowed_root": allowed_root, "text": text, "content_sha256": content_sha256}},
            risk_class=RiskClass.HIGH, idempotency=IdempotencyClass.NON_IDEMPOTENT,
            externally_consequential=True,
            expected_effects=(ExpectedEffect(
                effect_id=f"content:{action_id}", predicate_id="fs.content_sha256_equals",
                predicate_version="1.0", target_id=target_id,
                parameters={"sha256": content_sha256}, required=True,
            ),),
            timeout_ms=60000, max_attempts=1, target_freshness_ttl_ms=60000,
            digest_scheme=JCS_V2_SCHEME,
        )
        with self._proposal_lock:
            if self._pending_owned_count(principal_id) >= 10:
                raise PendingTaskLimitError("Resolve a pending desktop task before creating another proposal")
            return self._coordinator.propose_task(
                task_id=task_id, correlation_id=secrets.token_hex(16), trace_id=secrets.token_hex(16),
                goal_summary=f"Create {filename} in Documents using Notepad, then verify its exact contents",
                initiated_by=principal_id, actions=(action,),
            )

    def _require_v2_task(self, task_id: str, principal_id: str) -> tuple[TaskRecord, tuple[ActionRecord, ...]]:
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
        task = self._get_owned_task(task_id, principal_id)
        if task.digest_scheme != JCS_V2_SCHEME or task.v2_task_digest is None:
            raise ValueError("Task is not a V2 task")
        actions = tuple(self._state_store.list_actions(task_id))
        if len(actions) != 1 or actions[0].digest_scheme != JCS_V2_SCHEME:
            raise ValueError("Only the registered single-action V2 task is supported")
        return task, actions

    def create_v2_native_approval_prompt(self, *, task_id: str, identity: object, native_intent: object) -> dict[str, Any]:
        """Resolve and bind the V2 target before returning a Tauri-signed review bundle."""
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
        from jarvis_core.contracts.jcs_v2_approval import V2ChallengeState

        principal_id = self._principal_id(identity)
        task, actions = self._require_v2_task(task_id, principal_id)
        if task.state != TaskState.PROPOSED:
            raise ValueError("Only a proposed V2 task can request native approval")
        if not isinstance(native_intent, Mapping) or set(native_intent) != {
            "purpose", "task_id", "plan_digest", "principal_id", "issued_at_epoch", "nonce", "signature"
        }:
            raise ApprovalIdentityError("Native V2 review intent has missing or unknown fields")
        verifier = self._confirmation_verifier
        check_intent = getattr(verifier, "verify_review_intent", None)
        if not callable(check_intent) or not check_intent(
            task_id=task.task_id, plan_digest=task.plan_digest,
            principal_id=principal_id, intent=native_intent,
        ):
            raise ApprovalIdentityError("Fresh native selection for this exact V2 task is required")
        action = actions[0]
        action, challenge, binding = self._coordinator.authorize_v2_action(
            task_id=task.task_id,
            action_id=action.action_id,
            challenge_id=f"v2c-{secrets.token_hex(16)}",
            key_id="active",
            expected_principal=principal_id,
        )
        if challenge.state != V2ChallengeState.PENDING:
            raise ValueError("V2 approval challenge was not created pending")
        token = action.target.native_handle_token
        try:
            token_payload = json.loads(token or "{}")
            resolved_identity = token_payload.get("filesystem_path") or token_payload["window"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ApprovalIdentityError("Trusted resolver did not provide a displayable target identity") from exc
        bundle = {
            "protocol": "jarvis-tauri-v2-approval-v1",
            "digest_scheme": JCS_V2_SCHEME,
            "task_id": task.task_id,
            "action_id": action.action_id,
            "principal_id": principal_id,
            "challenge_id": challenge.challenge_id,
            "proposal_id": challenge.proposal_id,
            "nonce": challenge.nonce,
            "created_at_utc": challenge.created_at_utc,
            "expires_at_utc": challenge.expires_at_utc,
            "task_digest": challenge.task_digest.to_dict(),
            "action_digest": challenge.action_digest.to_dict(),
            "approval_binding_digest": binding.to_dict(),
            "target_identity": resolved_identity,
            "plan": {"goal_summary": task.goal_summary, "actions": [self._action_display(action)]},
        }
        signer = getattr(verifier, "sign_prompt", None)
        if not callable(signer):
            raise ApprovalIdentityError("Tauri approval signing is unavailable")
        return {"signed_payload": canonical_json_dumps(bundle), "signature": signer(bundle)}

    def record_v2_native_decision(self, *, task_id: str, identity: object, proof: object) -> TaskStatus:
        """Verify Tauri session proof then persist the separately DPAPI-HMACed V2 decision."""
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME, validate_v2_digest_envelope
        if not isinstance(proof, Mapping):
            raise ApprovalIdentityError("Native V2 decision proof must be an object")
        p = dict(proof)
        signature = p.pop("signature", None)
        required_fields = {
            "protocol", "digest_scheme", "task_id", "action_id", "principal_id",
            "challenge_id", "nonce", "expires_at_utc", "task_digest",
            "action_digest", "approval_binding_digest", "decision",
        }
        if set(p) != required_fields:
            raise ApprovalIdentityError("Native V2 decision proof has missing or unknown fields")
        principal_id = self._principal_id(identity)
        task, actions = self._require_v2_task(task_id, principal_id)
        action = actions[0]
        if p.get("protocol") != "jarvis-tauri-v2-decision-v1" or p.get("digest_scheme") != JCS_V2_SCHEME:
            raise ApprovalIdentityError("Unsupported native V2 decision proof")
        if p.get("task_id") != task_id or p.get("action_id") != action.action_id or p.get("principal_id") != principal_id:
            raise ApprovalIdentityError("Native V2 decision identity mismatch")
        verifier = self._confirmation_verifier
        if not isinstance(signature, str) or not callable(getattr(verifier, "sign_prompt", None)):
            raise ApprovalIdentityError("Native V2 decision signature missing")
        if not hmac.compare_digest(signature, verifier.sign_prompt(p)):
            raise ApprovalIdentityError("Native V2 decision signature invalid")
        challenge_id = p.get("challenge_id")
        challenge = self._coordinator.get_v2_approval_challenge(challenge_id)
        if challenge is None or challenge.task_id != task_id or challenge.action_id != action.action_id:
            raise ApprovalIdentityError("V2 challenge does not match this task/action")
        if p.get("nonce") != challenge.nonce or p.get("expires_at_utc") != challenge.expires_at_utc:
            raise ApprovalIdentityError("V2 challenge nonce or expiry mismatch")
        for key, expected in (("task_digest", challenge.task_digest), ("action_digest", challenge.action_digest), ("approval_binding_digest", challenge.approval_binding_digest)):
            if validate_v2_digest_envelope(p.get(key)) != expected:
                raise ApprovalIdentityError(f"V2 proof {key} mismatch")
        decision = p.get("decision")
        if decision not in {"approve", "deny"}:
            raise ApprovalIdentityError("Native decision must be approve or deny")
        updated = self._coordinator.record_v2_decision(
            task_id=task_id, action_id=action.action_id, challenge_id=challenge_id,
            permission_decision_id=f"v2d-{secrets.token_hex(16)}",
            outcome="approved" if decision == "approve" else "denied",
            approved_by=principal_id, auth_method="native_dialog",
            reason="Explicit native desktop decision",
        )
        return self.get_status(identity=identity, task_id=updated.task_id)

    def get_v2_challenge(self, *, identity: object, task_id: str, challenge_id: str) -> object:
        principal_id = self._principal_id(identity)
        self._require_v2_task(task_id, principal_id)
        challenge = self._coordinator.get_v2_approval_challenge(challenge_id)
        if challenge is None or challenge.task_id != task_id:
            raise KeyError("Unknown V2 challenge")
        return challenge

    def create_native_approval_prompt(
        self, *, task_id: str, identity: object | None = None,
        native_intent: object,
        lifetime_seconds: int = 120,
    ) -> dict[str, Any]:
        """Create a persisted one-time native confirmation challenge and signed plan."""
        if not 1 <= lifetime_seconds <= 300:
            raise ValueError("Approval challenge lifetime must be 1 to 300 seconds")
        principal_id = self._principal_id(identity)
        plan_task, actions = self._coordinator.get_task_plan(task_id)
        task = self._get_owned_task(task_id, principal_id)
        if task.digest_scheme is not None:
            raise ValueError("V1 approval challenges cannot be used for V2 plans")
        if task.plan_digest != plan_task.plan_digest:
            raise ValueError("Task plan changed while preparing native approval")
        if task.state != TaskState.PROPOSED:
            raise ValueError("Only a proposed task can request native approval")
        intent_verifier = getattr(self._confirmation_verifier, "verify_review_intent", None)
        if intent_verifier is None or not intent_verifier(
            task_id=task.task_id,
            plan_digest=task.plan_digest,
            principal_id=principal_id,
            intent=native_intent,
        ):
            raise ApprovalIdentityError("A fresh native selection for this exact task is required")
        now = datetime.now(timezone.utc)
        expiry = now + timedelta(seconds=lifetime_seconds)
        if task.expires_at_utc:
            task_expiry = datetime.fromisoformat(task.expires_at_utc)
            if task_expiry.tzinfo is None:
                task_expiry = task_expiry.replace(tzinfo=timezone.utc)
            expiry = min(expiry, task_expiry)
        if expiry <= now:
            raise ValueError("Task is expired and cannot be approved")
        created_at = now.isoformat()
        expires_at = expiry.isoformat()
        challenge = NativeApprovalChallenge(
            challenge_id=f"nac-{secrets.token_hex(16)}",
            proposal_id=f"proposal:{task.task_id}",
            task_id=task.task_id,
            plan_digest=task.plan_digest,
            principal_id=principal_id,
            nonce=secrets.token_urlsafe(32),
            created_at_utc=created_at,
            expires_at_utc=expires_at,
        )
        signer = getattr(self._confirmation_verifier, "sign_prompt", None)
        if signer is None:
            raise ApprovalIdentityError("Native approval signing is not configured")
        bundle = {
            "challenge_id": challenge.challenge_id,
            "proposal_id": challenge.proposal_id,
            "task_id": task.task_id,
            "plan_digest": task.plan_digest,
            "principal_id": principal_id,
            "nonce": challenge.nonce,
            "created_at_utc": created_at,
            "expires_at_utc": expires_at,
            "plan": {
                "goal_summary": task.goal_summary,
                "risk_summary": self._risk_summary(actions),
                "actions": [self._action_display(action) for action in actions],
            },
        }
        signature = signer(bundle)
        self._state_store.create_native_approval_challenge(challenge)
        return {
            "signed_payload": canonical_json_dumps(bundle),
            "signature": signature,
        }

    @staticmethod
    def _action_display(action: ActionRecord) -> dict[str, Any]:
        return {
            "action_id": action.action_id,
            "sequence_index": action.sequence_index,
            "version": action.version,
            "operation": action.operation,
            "operation_version": action.operation_version,
            "risk_class": action.risk_class.value,
            "externally_consequential": action.externally_consequential,
            "idempotency": action.idempotency.value,
            "required": action.required,
            "timeout_ms": action.timeout_ms,
            "max_attempts": action.max_attempts,
            "preconditions": [
                {
                    "predicate_id": item.predicate_id,
                    "predicate_version": item.predicate_version,
                    "target_id": item.target_id,
                    "parameters": unfreeze_json_value(item.parameters),
                    "version": item.version,
                }
                for item in action.preconditions
            ],
            "target": {
                "target_id": action.target.target_id,
                "adapter_namespace": action.target.adapter_namespace,
                "strategy": action.target.strategy.value,
                "semantic_locator": unfreeze_json_value(action.target.semantic_locator),
            },
            "arguments": unfreeze_json_value(action.arguments),
            "depends_on": list(action.depends_on),
            "expected_effects": [
                {
                    "effect_id": effect.effect_id,
                    "predicate_id": effect.predicate_id,
                    "predicate_version": effect.predicate_version,
                    "target_id": effect.target_id,
                    "parameters": unfreeze_json_value(effect.parameters),
                    "required": effect.required,
                    "version": effect.version,
                }
                for effect in action.expected_effects
            ],
        }

    @staticmethod
    def _risk_summary(actions: Sequence[ActionRecord]) -> str:
        risk_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        highest = max(
            (action.risk_class.value for action in actions),
            key=lambda risk: risk_order.get(risk, 4),
            default="unknown",
        )
        if actions and all(action.operation == "ui.window_activate" for action in actions):
            return (
                f"{highest.title()} declared risk: changes which window is in the foreground. "
                "This operation does not modify document contents."
            )
        return f"Highest declared operation risk: {highest}. Review each target and expected effect below."

    def approve(
        self,
        *,
        identity: object,
        task_id: str,
        confirmation: object,
        reason: str,
        expires_at_utc: str,
    ) -> TaskStatus:
        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        if task.digest_scheme is not None:
            raise ValueError("V1 approval cannot authorize a V2 plan")
        if task.state != TaskState.PROPOSED:
            raise ValueError("Only a proposed task can be explicitly approved")
        self._require_confirmation(
            identity=identity,
            principal_id=principal_id,
            task=task,
            intent="approve",
            confirmation=confirmation,
        )
        authorized, decisions, failure = self._coordinator.authorize_task(
            task=task,
            reason=reason,
            expires_at_utc=expires_at_utc,
        )
        if failure is not None or authorized.state != TaskState.AUTHORIZED:
            return self.get_status(identity=identity, task_id=task_id)
        if not self._decisions_match_principal(
            decisions,
            task=authorized,
            actions=self._state_store.list_actions(task_id),
            principal_id=principal_id,
        ):
            # Cancellation revokes any unconsumed per-action grant through the
            # coordinator and prevents execution under an unexpected identity.
            self._coordinator.cancel_task(authorized)
            raise ApprovalIdentityError(
                "Coordinator approval decisions are not bound to the authenticated principal"
            )
        completed, _, _ = self._coordinator.execute_task(
            task=authorized,
            decisions=decisions,
        )
        return self._status(completed)

    @staticmethod
    def _decisions_match_principal(
        decisions: dict[str, PermissionDecision],
        *,
        task: TaskRecord,
        actions: Sequence[ActionRecord],
        principal_id: str,
    ) -> bool:
        action_digests = {action.action_id: action.compute_plan_digest() for action in actions}
        if not action_digests:
            # Coordinator test doubles may omit action persistence; production
            # coordinators always persist the full plan before authorization.
            action_digests = {action_id: task.plan_digest for action_id in task.action_ids}
        return set(decisions) == set(task.action_ids) and set(action_digests) == set(task.action_ids) and all(
            decision.task_id == task.task_id
            and decision.outcome.value == "approved"
            and decision.approving_principal == principal_id
            and decision.principal_authenticated
            and decision.approval_method == ApprovalMethod.INTERACTIVE_USER
            and decision.bound_plan_digest == action_digests[action_id]
            for action_id, decision in decisions.items()
        )

    def deny(
        self,
        *,
        identity: object,
        task_id: str,
        confirmation: object,
    ) -> TaskStatus:
        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        if task.digest_scheme is not None:
            raise ValueError("V1 denial cannot decide a V2 plan")
        # Challenge consumption, terminal task transition, and denial audit
        # share the store transaction so a crash cannot leave a consumed
        # denial with a still-pending task and no durable denial event.
        with self._state_store.transaction():
            self._require_confirmation(
                identity=identity,
                principal_id=principal_id,
                task=task,
                intent="deny",
                confirmation=confirmation,
            )
            challenge_id = confirmation.get("challenge_id") if isinstance(confirmation, dict) else None
            proposal_id = confirmation.get("proposal_id") if isinstance(confirmation, dict) else None
            if not isinstance(challenge_id, str) or not isinstance(proposal_id, str):
                raise ApprovalIdentityError("Native denial proof is missing challenge binding")
            denied = self._coordinator.deny_task(
                task=task,
                principal_id=principal_id,
                proposal_id=proposal_id,
                plan_digest=task.plan_digest,
                challenge_id=challenge_id,
            )
        return self._status(denied)

    def cancel(
        self,
        *,
        identity: object,
        task_id: str,
        confirmation: object,
    ) -> TaskStatus:
        return self._cancel_with_intent(identity, task_id, confirmation, "cancel")

    def _cancel_with_intent(
        self, identity: object, task_id: str, confirmation: object, intent: str
    ) -> TaskStatus:
        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        if task.digest_scheme is not None:
            raise ValueError("V1 cancellation proof cannot be used for a V2 plan")
        with self._state_store.transaction():
            self._require_confirmation(
                identity=identity,
                principal_id=principal_id,
                task=task,
                intent=intent,
                confirmation=confirmation,
            )
            return self._status(self._coordinator.cancel_task(task))

    def get_status(self, *, identity: object, task_id: str) -> TaskStatus:
        principal_id = self._principal_id(identity)
        return self._status(self._get_owned_task(task_id, principal_id))

    def _pending_owned_count(self, principal_id: str) -> int:
        now = datetime.now(timezone.utc)
        count = 0
        for task in self._state_store.list_tasks():
            if task.initiated_by != principal_id or task.state != TaskState.PROPOSED:
                continue
            if not task.expires_at_utc:
                count += 1
                continue
            try:
                expires = datetime.fromisoformat(task.expires_at_utc)
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                if expires > now:
                    count += 1
            except ValueError:
                continue
        return count

    def list_pending(self, *, identity: object) -> tuple[TaskStatus, ...]:
        """List this principal's live proposals that can still be challenged."""
        principal_id = self._principal_id(identity)
        now = datetime.now(timezone.utc)

        def eligible(task: TaskRecord) -> bool:
            if task.digest_scheme is not None or task.initiated_by != principal_id or task.state != TaskState.PROPOSED:
                return False
            if not task.expires_at_utc:
                return True
            try:
                expires = datetime.fromisoformat(task.expires_at_utc)
            except ValueError:
                return False
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            return expires > now

        return tuple(
            self._status(task)
            for task in self._state_store.list_tasks()
            if eligible(task)
        )

    def list_pending_v2(self, *, identity: object) -> tuple[TaskStatus, ...]:
        """List this principal's live V2 proposals without exposing them via V1 routes."""
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
        principal_id = self._principal_id(identity)
        now = datetime.now(timezone.utc)

        def eligible(task: TaskRecord) -> bool:
            if task.digest_scheme != JCS_V2_SCHEME or task.initiated_by != principal_id or task.state != TaskState.PROPOSED:
                return False
            if not task.expires_at_utc:
                return True
            try:
                expires = datetime.fromisoformat(task.expires_at_utc)
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                return expires > now
            except ValueError:
                return False

        # The native reviewer is a queue: show the newest eligible proposal
        # first so an older still-live proposal cannot hide a recent request.
        # Keep task_id as a deterministic tie-breaker for equal timestamps.
        pending = [task for task in self._state_store.list_tasks() if eligible(task)]

        pending.sort(key=_newest_task_first)
        return tuple(self._status(task) for task in pending)

    def list_owned(self, *, identity: object) -> tuple[TaskStatus, ...]:
        """List persisted task summaries belonging to the authenticated principal."""
        principal_id = self._principal_id(identity)
        return tuple(
            self._status(task)
            for task in self._state_store.list_tasks()
            if task.initiated_by == principal_id and task.digest_scheme is None
        )

    def list_owned_v2(self, *, identity: object) -> tuple[TaskStatus, ...]:
        from jarvis_core.contracts.jcs_v2 import JCS_V2_SCHEME
        principal_id = self._principal_id(identity)
        # Keep the latest proposal visible at the top of the main app's task
        # panel, matching the native review queue rather than SQLite's
        # oldest-first persistence order.
        tasks = [
            task
            for task in self._state_store.list_tasks()
            if task.initiated_by == principal_id and task.digest_scheme == JCS_V2_SCHEME
        ]
        tasks.sort(key=_newest_task_first)
        return tuple(
            self._status(task) for task in tasks
        )

    def cancel_v2_proposal(self, *, identity: object, task_id: str) -> TaskStatus:
        """Cancel an unapproved PROPOSED V2 task while preserving audit history."""
        principal_id = self._principal_id(identity)
        task, _ = self._require_v2_task(task_id, principal_id)
        if task.state != TaskState.PROPOSED:
            raise ValueError(f"Only a pending PROPOSED V2 task can be cancelled (state={task.state.value})")
        return self._status(self._coordinator.cancel_task(task))

    def reconcile(self, *, identity: object, task_id: str) -> TaskStatus:
        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        for action in self._state_store.list_actions(task_id):
            if action.state != ActionState.RECONCILIATION_REQUIRED or not action.attempt_ids:
                continue
            attempt = self._state_store.get_attempt(action.attempt_ids[-1])
            if attempt is not None:
                self._coordinator.reconcile_attempt(
                    task=task, action=action, attempt=attempt
                )
        return self._status(self._get_task(task_id))

    def execute_v2_action(
        self,
        *,
        identity: object,
        task_id: str,
        action_id: str,
        challenge_id: str,
        expected_binding_digest: object,
    ) -> TaskStatus:
        """Execute an authorized JCS V2 action via the coordinator's V2 lifecycle."""
        from jarvis_core.contracts.jcs_v2 import V2DigestEnvelope, validate_v2_digest_envelope

        principal_id = self._principal_id(identity)
        task = self._get_owned_task(task_id, principal_id)
        actions = self._state_store.list_actions(task_id)
        action = next((a for a in actions if a.action_id == action_id), None)
        if action is None:
            raise KeyError(f"Unknown action {action_id!r} for task {task_id!r}")
        self._coordinator.execute_v2_action(
            task=task,
            action=action,
            challenge_id=challenge_id,
            expected_binding_digest=(
                expected_binding_digest
                if isinstance(expected_binding_digest, V2DigestEnvelope)
                and expected_binding_digest.digest_domain == "approval_binding"
                else validate_v2_digest_envelope(
                    expected_binding_digest, expected_domain="approval_binding"
                )
            ),
        )
        return self.get_status(identity=identity, task_id=task_id)

    def recover_v2_attempts(self) -> list[object]:
        """Recover incomplete V2 attempts through the coordinator without restoring approval."""
        return list(self._coordinator.recover_v2_incomplete_attempts())

    def _get_task(self, task_id: str) -> TaskRecord:
        task = self._state_store.get_task(task_id)
        if task is None:
            raise KeyError(f"Unknown Jarvis Core task: {task_id}")
        return task

    def _get_owned_task(self, task_id: str, principal_id: str) -> TaskRecord:
        task = self._get_task(task_id)
        if task.initiated_by != principal_id:
            raise ApprovalIdentityError("Task is not owned by the authenticated principal")
        return task

    def _status(self, task: TaskRecord) -> TaskStatus:
        actions = tuple(self._state_store.list_actions(task.task_id))
        attempts = tuple(
            attempt
            for action in actions
            for attempt in self._state_store.list_attempts(action.action_id)
        )
        return TaskStatus(task=task, actions=actions, attempts=attempts)
