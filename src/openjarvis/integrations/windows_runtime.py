"""Production, fail-closed Windows composition for the Jarvis Core service."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, MutableMapping

from jarvis_core.lifecycle.coordinator import JarvisCoordinator
from jarvis_core.lifecycle.policy import ApprovalPolicyEngine
from jarvis_core.persistence.native_approval_provider import NativeChallengeApprovalProvider
from jarvis_core.persistence.sqlite_store import SqliteJarvisStore
from jarvis_core.contracts.jcs_v2_approval import SqliteV2ApprovalStore
from openjarvis.integrations.jarvis_core import (
    ApprovalIdentityError,
    JarvisTaskService,
    NativeApprovalVerifier,
    WindowsTokenPrincipalVerifier,
)


@dataclass(slots=True)
class WindowsJarvisRuntime:
    """Owned Windows execution runtime; close it with the server lifecycle."""

    service: JarvisTaskService
    coordinator: JarvisCoordinator
    state_store: SqliteJarvisStore
    v2_approval_store: SqliteV2ApprovalStore

    def close(self) -> None:
        self.state_store.close()
        self.v2_approval_store.close()


def consume_tauri_approval_key(
    environ: MutableMapping[str, str] | None = None,
) -> bytes:
    """Consume the launch key so subsequent child processes cannot inherit it."""
    environment = os.environ if environ is None else environ
    encoded_key = environment.pop("OPENJARVIS_TAURI_APPROVAL_KEY", "")
    if not encoded_key:
        raise ApprovalIdentityError("No Tauri-owned native approval session is present")
    try:
        session_key = bytes.fromhex(encoded_key)
    except ValueError as exc:
        raise ApprovalIdentityError("Native approval session key is malformed") from exc
    if len(session_key) < 32:
        raise ApprovalIdentityError("Native approval session key is too short")
    return session_key


def create_windows_jarvis_runtime(*, config_dir: Path | None = None) -> WindowsJarvisRuntime:
    """Build the actual Windows coordinator stack only for a Tauri-owned session.

    The Tauri launcher supplies a per-launch confirmation key to its backend
    child. Without that key or a resolvable process-token SID, construction
    fails before creating state files or initializing DPAPI storage.
    """
    if os.name != "nt":
        raise RuntimeError("The native Jarvis desktop runtime requires Windows")
    # Consume the inherited launch secret immediately. The verifier keeps its
    # own in-memory copy; child workers and later subprocesses won't inherit it.
    session_key = consume_tauri_approval_key()
    principal_verifier = WindowsTokenPrincipalVerifier()
    principal_id = principal_verifier.principal_id(None)
    if not principal_id or not principal_id.startswith("S-1-"):
        raise ApprovalIdentityError("Cannot establish the Windows process-token SID")

    # Keep Windows modules and APIs out of cross-platform startup imports.
    from jarvis_core.security.dpapi_keys import WindowsDpapiSigningKeyProvider
    from jarvis_core.workers.supervisor import SupervisedWorkerExecutor
    from jarvis_core.adapters.windows_observer import WindowsObserverAdapter
    from openjarvis.core.paths import get_config_dir

    root = Path(config_dir) if config_dir is not None else get_config_dir()
    state_dir = root / "jarvis_core"
    state_store = SqliteJarvisStore(state_dir / "state.sqlite3")
    v2_approval_store: SqliteV2ApprovalStore | None = None
    try:
        v2_approval_store = SqliteV2ApprovalStore(state_dir / "v2_approval.sqlite3")
        approval_verifier = NativeApprovalVerifier(
            key=session_key,
            state_store=state_store,
        )
        key_provider = WindowsDpapiSigningKeyProvider(
            state_dir / "keys" / "approval-keyring.dpapi",
            create_if_missing=True,
        )
        approval_provider = NativeChallengeApprovalProvider(
            state_store=state_store,
            key_provider=key_provider,
        )
        executor = SupervisedWorkerExecutor(
            worker_cmd=[sys.executable, "-m", "jarvis_core.workers.windows_ui_worker"],
            require_tree_containment=True,
        )
        observer = WindowsObserverAdapter(evidence_store=state_store)
        coordinator = JarvisCoordinator(
            executor=executor,
            observer=observer,
            approval_provider=approval_provider,
            evidence_store=state_store,
            state_store=state_store,
            audit_outbox=state_store,
            policy_engine=ApprovalPolicyEngine(key_provider=key_provider),
            v2_approval_store=v2_approval_store,
            v2_signing_key_provider=key_provider,
        )
        coordinator.recover_v2_incomplete_attempts()
        service = JarvisTaskService(
            coordinator=coordinator,
            state_store=state_store,
            principal_verifier=principal_verifier,
            confirmation_verifier=approval_verifier,
        )
        return WindowsJarvisRuntime(
            service=service,
            coordinator=coordinator,
            state_store=state_store,
            v2_approval_store=v2_approval_store,
        )
    except BaseException:
        if v2_approval_store is not None:
            v2_approval_store.close()
        state_store.close()
        raise
