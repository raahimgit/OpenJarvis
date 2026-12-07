"""P4.6B Phase 2.3A disposable Broker, Named-Pipe IPC, and Session Bridge prototype.

Strictly isolated prototype package; does not modify production modules.
"""

from jarvis_core.workers.prototype_p2_3a.named_pipe_ipc import (
    MAX_PIPE_MESSAGE_BYTES,
    PIPE_PROTOCOL_VERSION,
    NamedPipeClient,
    NamedPipeSecurityConfig,
    NamedPipeSecurityError,
    NamedPipeServer,
    PipeClientIdentity,
    build_pipe_sddl,
    build_session_pipe_name,
    current_process_identity,
)

__all__ = [
    "MAX_PIPE_MESSAGE_BYTES",
    "PIPE_PROTOCOL_VERSION",
    "NamedPipeClient",
    "NamedPipeSecurityConfig",
    "NamedPipeSecurityError",
    "NamedPipeServer",
    "PipeClientIdentity",
    "build_pipe_sddl",
    "build_session_pipe_name",
    "current_process_identity",
]
