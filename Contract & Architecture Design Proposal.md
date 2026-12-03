Ran list repository root directory
Analyzing jarviscore.md
Ran list src directory
Ran list src tree up to depth 3

Error: API error (attempt 1): transport error (Unavailable, HTTP 503): No capacity available for model gemini-4-hydrogen-medium on the server: UNAVAILABLE (code 503): No capacity available for model gemini-4-hydrogen-medium on the server (Error ID: 18ec7dba-55d3-4b7c-a14d-d041eb5a9130-8-2010)

Analyzed jarviscore.md:L1-273
Ran list src/src package tree
Ran list openjarvis top-level modules
Ran list core and security modules
Analyzed pyproject.toml:L1-100
Analyzed events.py:L1-150
Analyzed types.py:L1-150

Error: API error (attempt 1): transport error (Unavailable, HTTP 503): No capacity available for model gemini-4-hydrogen-medium on the server: UNAVAILABLE (code 503): No capacity available for model gemini-4-hydrogen-medium on the server (Error ID: 18ec7dba-55d3-4b7c-a14d-d041eb5a9130-21-2010)

Error: API error (attempt 2): transport error (Unavailable, HTTP 503): No capacity available for model gemini-4-hydrogen-medium on the server: UNAVAILABLE (code 503): No capacity available for model gemini-4-hydrogen-medium on the server (Error ID: 18ec7dba-55d3-4b7c-a14d-d041eb5a9130-22-2010)

Error: API error (attempt 3): transport error (Unavailable, HTTP 503): No capacity available for model gemini-4-hydrogen-medium on the server: UNAVAILABLE (code 503): No capacity available for model gemini-4-hydrogen-medium on the server (Error ID: 18ec7dba-55d3-4b7c-a14d-d041eb5a9130-23-2010)

Analyzed runtime.py:L1-160
Analyzed audit.py:L1-150
Analyzed approval_store.py:L1-150
Analyzed capabilities.py:L1-150
Ran search runtime wiring of security classes · Exited with code 127
Analyzed collector.py:L1-160
Ran search runtime wiring with grep
Analyzed __init__.py:L45-145
Analyzed _stubs.py:L120-250
Analyzed _stubs.py:L251-400
Analyzed _stubs.py:L401-460
Ran list desktop directory
Ran check SecurityConfig defaults in config.py
Ran check CapabilitiesConfig defaults

Error: API error (attempt 1): transport error (Unavailable, HTTP 503): No capacity available for model gemini-4-hydrogen-medium on the server: UNAVAILABLE (code 503): No capacity available for model gemini-4-hydrogen-medium on the server (Error ID: 18ec7dba-55d3-4b7c-a14d-d041eb5a9130-47-2010)

Error: API error (attempt 2): transport error (Unavailable, HTTP 503): No capacity available for model gemini-4-hydrogen-medium on the server: UNAVAILABLE (code 503): No capacity available for model gemini-4-hydrogen-medium on the server (Error ID: 18ec7dba-55d3-4b7c-a14d-d041eb5a9130-48-2010)

Error: API error (attempt 3): transport error (Unavailable, HTTP 503): No capacity available for model gemini-4-hydrogen-medium on the server: UNAVAILABLE (code 503): No capacity available for model gemini-4-hydrogen-medium on the server (Error ID: 18ec7dba-55d3-4b7c-a14d-d041eb5a9130-49-2010)

Analyzed registry.py:L1-45
Analyzed store.py:L1-45

# Jarvis Core Foundation v1 — Contract & Architecture Design Proposal

This design defines the platform-independent contracts, lifecycle state machines, authorization model, and OpenJarvis integration boundaries for **Jarvis Core**. It incorporates the architectural review in [jarviscore.md](file:///home/raahimunix/.openjarvis/src/jarviscore.md) and reflects direct inspection of the OpenJarvis checkout in `/home/raahimunix/.openjarvis/src`.

**No source files, configurations, dependencies, or services were modified.**

---

## Confirmed Findings vs. Recommendations

### Confirmed by Source Inspection
1. **Core typing style**: Core OpenJarvis dependencies in [pyproject.toml](file:///home/raahimunix/.openjarvis/src/pyproject.toml#L29-L55) do not include `pydantic` (`pydantic>=2.0` is optional under `[project.optional-dependencies].server` at [pyproject.toml](file:///home/raahimunix/.openjarvis/src/pyproject.toml#L97-L100)). Core records in [types.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/core/types.py) and [events.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/core/events.py) use stdlib `dataclass(slots=True)` and `str, Enum`.
2. **RBAC is opt-in and open by default**: `CapabilitiesConfig.enabled` and `CapabilitiesConfig.default_deny` both default to `False` in [config.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/core/config.py#L1423-L1428), and `CapabilityPolicy` defaults to `default_deny=False` in [capabilities.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/capabilities.py#L80-L85).
3. **File policy is unrestricted by default**: `SecurityConfig.allowed_dirs` defaults to `[]` ("empty means unrestricted") in [config.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/core/config.py#L1454-L1455).
4. **Tool confirmation is binary and non-durable**: `ToolExecutor` in [_stubs.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/tools/_stubs.py#L401-L418) checks `tool.spec.requires_confirmation` using a synchronous `Callable[[str], bool]` when `interactive=True` (failing closed otherwise). It has no scope binding, expiry, or persistence. Meanwhile, `ApprovalStore` in [approval_store.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/tools/approval_store.py) is a separate SQLite store wired only to `ProactiveAgent` and [approval_routes.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/server/approval_routes.py).
5. **Audit logging is best-effort event subscription**: `AuditLogger` in [audit.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/audit.py#L77-L83) maintains a SHA-256 Merkle hash chain in SQLite (`audit.db`), but only subscribes to 6 `EventType`s (`SECURITY_SCAN`, `SECURITY_ALERT`, `SECURITY_BLOCK`, `TOOL_CALL_END`, `CAPABILITY_DENIED`, `RATE_LIMITED`). In [__init__.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/__init__.py#L119-L126), `AuditLogger` initialization failures are swallowed at `logger.debug(...)`, and [runtime.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/runtime.py#L71-L74) warns that an executor on a stale/None bus can silently lose its audit trail.
6. **Traces are observability, not authoritative state**: `TraceCollector` in [collector.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/traces/collector.py) and `TraceStore` in [store.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/traces/store.py) record inference/tool telemetry for analysis, not transactional task/action state.

### Recommendations
- Keep **Jarvis Core** as the sole authority for desktop task lifecycle, scope-bound authorization, execution attempts, observation, verification, and durable audit.
- Separate **Task** and **Action/Attempt** state machines with explicit aggregation rules.
- Treat all UI/application content as **untrusted input** (never directly driving authorization, scope, or predicate definitions).
- Do not expose unrestricted shell execution as a desktop automation interface; expose narrow, typed semantic operations behind platform-independent ports.

---

## 1. Proposed Package / Module Structure

Place `jarvis_core` as a standalone package under `src/jarvis_core/` (sibling to `src/openjarvis/`) with zero dependency on Windows UI Automation, macOS Accessibility, PowerShell, AppleScript, or any UI library:

```text
src/jarvis_core/
├── __init__.py
├── contracts/                  # Pure data schemas, enums, JSON-schema export
│   ├── __init__.py
│   ├── common.py               # IDs, timestamps, RiskClass, FailureRecord, EvidenceRef, JsonValue
│   ├── task.py                 # TaskRecord, TaskState, TaskAggregationPolicy
│   ├── target.py               # TargetIdentity, TargetFreshness, LocatorStrategy
│   ├── action.py               # ActionRecord, ActionState, Precondition, ExpectedEffect, IdempotencyClass
│   ├── attempt.py              # AttemptRecord, AttemptState (per-retry durable identity)
│   ├── permission.py           # PermissionRequest, PermissionDecision, ApprovalScope, ApprovalBinding
│   ├── execution.py            # ExecutionResult, ReportedEffect
│   ├── observation.py          # ObservationRecord, ObservationMethod, ObservationCompleteness
│   └── verification.py         # VerificationRecord, VerificationOutcome, PredicateSpec
├── ports/                      # Replaceable platform/infrastructure interfaces (Protocols)
│   ├── __init__.py
│   ├── executor.py             # DesktopExecutorPort (implemented by Win C# / macOS Swift adapters)
│   ├── observer.py             # DesktopObserverPort (independent state/UI/file observation)
│   ├── verifier.py             # PredicateEvaluatorPort & TrustedPredicateRegistry
│   ├── approval.py             # ApprovalProviderPort (human-in-the-loop prompt/revocation)
│   ├── evidence_store.py       # EvidenceStorePort (opaque ID -> hash-verified local blob)
│   └── state_store.py          # TaskStateStorePort (transactional state + outbox persistence)
├── lifecycle/                  # Coordinator, state machines, policy, crash recovery
│   ├── __init__.py
│   ├── state_machine.py        # Task & Action/Attempt transition guards
│   ├── coordinator.py          # Orchestrates propose -> authorize -> execute -> observe -> verify
│   ├── policy.py               # Fail-closed risk & approval evaluation
│   ├── predicates.py           # Versioned, allowlisted verification predicate registry
│   └── recovery.py             # Startup reconciliation for OUTCOME_UNKNOWN / RUNNING attempts
├── audit/                      # Durable audit & OpenJarvis EventBus bridge
│   ├── __init__.py
│   ├── events.py               # JarvisLifecycleEvent (event_id + correlation IDs)
│   └── outbox.py               # Transactional outbox -> durable AuditLogger / OpenJarvis EventBus
├── integration/                # Narrow OpenJarvis adapter (registered BaseTool facade)
│   ├── __init__.py
│   └── openjarvis_bridge.py    # Exposes Jarvis Core operations as OpenJarvis tools + trace correlation
└── adapters/                   # Platform adapter clients (IPC/FFI/gRPC/stdio to native C# / Swift)
    ├── __init__.py
    └── fake.py                 # Deterministic in-memory fake adapter for conformance & tests
```

---

## 2. Typed Schema Definitions (Design Proposal)

Uses stdlib `dataclasses(slots=True, frozen=True)` for immutable records/snapshots and `str, Enum` for JSON-serializable enums, matching OpenJarvis core conventions. Every record carries schema `version: str = "1.0"`.

### 2.1 Common Types, Risk, Failure, and Evidence (`contracts/common.py`)

```python
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

class RiskClass(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"  # Fail-closed: treated as requiring explicit CRITICAL-level approval or denial

class SensitivityClass(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

class FailureCategory(str, Enum):
    POLICY_DENIAL = "policy_denial"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_REVOKED = "approval_revoked"
    SCOPE_MISMATCH = "scope_mismatch"
    TARGET_NOT_FOUND = "target_not_found"
    TARGET_STALE = "target_stale"
    TARGET_AMBIGUOUS = "target_ambiguous"
    PRECONDITION_FAILED = "precondition_failed"
    EXECUTION_FAILURE = "execution_failure"
    EXECUTION_TIMEOUT = "execution_timeout"
    OBSERVATION_FAILURE = "observation_failure"
    VERIFICATION_FAILURE = "verification_failure"
    VERIFICATION_INCONCLUSIVE = "verification_inconclusive"
    AUDIT_PERSISTENCE_FAILURE = "audit_persistence_failure"
    CANCELLED = "cancelled"
    OUTCOME_UNKNOWN = "outcome_unknown"

@dataclass(frozen=True, slots=True)
class FailureRecord:
    category: FailureCategory
    code: str
    message: str                    # Sanitized; untrusted UI text must be marked/truncated
    retryable: bool
    requires_reconciliation: bool   # True for timeouts/crashes before any retry
    details: Dict[str, Any] = field(default_factory=dict)

@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """Opaque reference resolved only via EvidenceStorePort (never raw arbitrary URIs)."""
    evidence_id: str                # UUIDv7 / opaque store key
    content_hash: str               # "sha256:<hex>" verified on read
    media_type: str                 # e.g. "application/json", "image/png", "text/plain"
    byte_length: int
    captured_at_utc: str            # ISO-8601 UTC timestamp
    source_identity: str            # e.g. "observer:win32-uia:v1" or "verifier:fs-hash:v1"
    sensitivity: SensitivityClass = SensitivityClass.INTERNAL
    retention_ttl_seconds: Optional[int] = None
```

### 2.2 Target Identity (`contracts/target.py`)

Prevents acting on stale, ambiguous, or cross-adapter handles.

```python
class LocatorStrategy(str, Enum):
    SEMANTIC_PATH = "semantic_path"     # Portable app/window/control descriptor
    FILESYSTEM_PATH = "filesystem_path" # Canonicalized path
    WINDOW_IDENTITY = "window_identity"
    PROCESS_IDENTITY = "process_identity"

@dataclass(frozen=True, slots=True)
class TargetIdentity:
    target_id: str                      # Stable logical UUID for this target within task
    adapter_namespace: str              # e.g. "windows.uia", "macos.ax", "posix.fs", "fake"
    strategy: LocatorStrategy
    semantic_locator: Dict[str, Any]    # Portable attributes (app_id, role, name, automation_key)
    native_handle_token: Optional[str] = None  # Opaque adapter-scoped handle (never portable)
    generation: int = 0                 # Incremented on target re-resolution
    resolved_at_utc: Optional[str] = None
    freshness_ttl_ms: int = 5000        # Max age before target must be re-verified
    untrusted_label_hash: Optional[str] = None  # Hash of untrusted UI text seen at resolution
```

### 2.3 Task & Action Contracts (`contracts/task.py`, `contracts/action.py`, `contracts/attempt.py`)

```python
class TaskState(str, Enum):
    PROPOSED = "proposed"
    AUTHORIZED = "authorized"
    EXECUTING = "executing"
    OBSERVING = "observing"
    VERIFIED = "verified"       # Terminal: all required actions verified
    UNVERIFIED = "unverified"   # Terminal: insufficient/inconclusive evidence
    FAILED = "failed"           # Terminal: definitive failure or policy denial
    CANCELLED = "cancelled"     # Terminal: cancelled before completion

class TaskAggregationPolicy(str, Enum):
    ALL_REQUIRED_VERIFIED = "all_required_verified"  # Default: any required fail -> FAILED; any required unverified -> UNVERIFIED

@dataclass(frozen=True, slots=True)
class TaskRecord:
    task_id: str                # UUID
    correlation_id: str         # Links OpenJarvis session/request
    trace_id: str               # OpenJarvis Trace.trace_id
    goal_summary: str
    initiated_by: str           # Principal / agent_id
    state: TaskState
    aggregation_policy: TaskAggregationPolicy = TaskAggregationPolicy.ALL_REQUIRED_VERIFIED
    action_ids: tuple[str, ...] = ()
    created_at_utc: str = ""
    updated_at_utc: str = ""
    expires_at_utc: Optional[str] = None
    cancellation_requested: bool = False
    failure: Optional[FailureRecord] = None
    version: str = "1.0"
```

```python
class ActionState(str, Enum):
    PROPOSED = "proposed"
    AUTHORIZED = "authorized"
    EXECUTING = "executing"       # Has an active AttemptRecord
    OBSERVED = "observed"         # Execution finished/unknown + observation collected
    VERIFIED = "verified"         # Expected effects proven by trusted predicate
    UNVERIFIED = "unverified"     # Evidence unavailable/inconclusive or outcome unknown
    FAILED = "failed"             # Definitive execution/precondition/verification failure
    CANCELLED = "cancelled"

class IdempotencyClass(str, Enum):
    IDEMPOTENT = "idempotent"
    NON_IDEMPOTENT = "non_idempotent"
    COMPENSATABLE = "compensatable"

@dataclass(frozen=True, slots=True)
class Precondition:
    predicate_id: str             # Must exist in TrustedPredicateRegistry
    predicate_version: str
    target_id: str
    parameters: Dict[str, Any] = field(default_factory=dict)

@dataclass(frozen=True, slots=True)
class ExpectedEffect:
    effect_id: str
    predicate_id: str             # Versioned, allowlisted predicate (model cannot invent evaluators)
    predicate_version: str
    target_id: str
    parameters: Dict[str, Any] = field(default_factory=dict)
    required: bool = True

@dataclass(frozen=True, slots=True)
class ActionRecord:
    action_id: str                # Stable logical UUID across retries
    task_id: str
    sequence_index: int
    depends_on: tuple[str, ...] = ()
    operation: str                # Semantic op, e.g. "ui.invoke", "ui.set_value", "fs.write" (never "shell.exec")
    target: TargetIdentity = ...
    arguments: Dict[str, Any] = field(default_factory=dict)
    arguments_digest: str = ""    # Canonical SHA-256 of arguments
    risk_class: RiskClass = RiskClass.UNKNOWN
    idempotency: IdempotencyClass = IdempotencyClass.NON_IDEMPOTENT
    required: bool = True         # Whether failure/unverified blocks TaskRecord.VERIFIED
    preconditions: tuple[Precondition, ...] = ()
    expected_effects: tuple[ExpectedEffect, ...] = ()
    timeout_ms: int = 10000
    max_attempts: int = 1
    state: ActionState = ActionState.PROPOSED
    active_permission_decision_id: Optional[str] = None
    attempt_ids: tuple[str, ...] = ()
    trace_id: str = ""
    version: str = "1.0"
```

```python
class AttemptState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    REPORTED_SUCCESS = "reported_success"
    REPORTED_FAILURE = "reported_failure"
    OUTCOME_UNKNOWN = "outcome_unknown"   # Timeout, crash, or lost adapter connection
    CANCELLED = "cancelled"

@dataclass(frozen=True, slots=True)
class AttemptRecord:
    attempt_id: str               # Unique UUID per execution attempt
    action_id: str
    task_id: str
    attempt_number: int           # 1-based
    permission_decision_id: str   # Explicit authorization used for this attempt
    state: AttemptState = AttemptState.PENDING
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    timeout_ms: int = 10000
    cancellation_requested_at_utc: Optional[str] = None
    execution_result_id: Optional[str] = None
    observation_ids: tuple[str, ...] = ()
    verification_id: Optional[str] = None
    failure: Optional[FailureRecord] = None
```

### 2.4 Permission & Approval Contracts (`contracts/permission.py`)

Cryptographically bound to the exact canonical action plan; any material change invalidates the decision.

```python
class ApprovalOutcome(str, Enum):
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    REVOKED = "revoked"

class ApprovalMethod(str, Enum):
    POLICY_AUTO = "policy_auto"
    INTERACTIVE_USER = "interactive_user"
    OS_AUTH_PROMPT = "os_auth_prompt"

@dataclass(frozen=True, slots=True)
class ApprovalScope:
    task_id: str
    action_id: str
    operation: str
    target_digest: str            # SHA-256 of canonical TargetIdentity (excluding native handle)
    arguments_digest: str         # SHA-256 of canonical arguments
    expected_effects_digest: str  # SHA-256 of expected_effects
    plan_digest: str              # Combined canonical SHA-256 binding all of the above
    one_time: bool = True
    max_uses: int = 1

@dataclass(frozen=True, slots=True)
class PermissionRequest:
    permission_request_id: str
    task_id: str
    action_id: str
    trace_id: str
    risk_class: RiskClass
    scope: ApprovalScope
    reason: str
    requested_at_utc: str
    expires_at_utc: str
    untrusted_context_present: bool = False  # True if derived from UI/app content

@dataclass(frozen=True, slots=True)
class PermissionDecision:
    permission_decision_id: str
    permission_request_id: str
    task_id: str
    action_id: str
    outcome: ApprovalOutcome
    bound_plan_digest: str        # Must match ActionRecord's computed plan_digest at execution
    approving_principal: str      # Authenticated user/policy ID
    approval_method: ApprovalMethod
    decided_at_utc: str
    expires_at_utc: str
    uses_remaining: int = 1
    revoked_at_utc: Optional[str] = None
    reauth_verified: bool = False
```

### 2.5 Execution, Observation, and Verification (`contracts/execution.py`, `contracts/observation.py`, `contracts/verification.py`)

```python
@dataclass(frozen=True, slots=True)
class ReportedEffect:
    description: str
    claimed_success: bool
    raw_adapter_code: Optional[str] = None

@dataclass(frozen=True, slots=True)
class ExecutionResult:
    execution_result_id: str
    attempt_id: str
    action_id: str
    task_id: str
    adapter_id: str               # e.g. "windows.uia:1.0"
    adapter_reported_success: bool
    reported_effects: tuple[ReportedEffect, ...] = ()
    evidence_refs: tuple[EvidenceRef, ...] = ()
    started_at_utc: str = ""
    ended_at_utc: str = ""
    duration_ms: int = 0
    failure: Optional[FailureRecord] = None
    trace_id: str = ""
```

```python
class ObservationMethod(str, Enum):
    DIRECT_STATE_QUERY = "direct_state_query"   # e.g. OS accessibility tree / filesystem stat/hash
    SCREENSHOT_CAPTURE = "screenshot_capture"
    PROCESS_INSPECT = "process_inspect"
    DERIVED = "derived"

class ObservationCompleteness(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"

@dataclass(frozen=True, slots=True)
class ObservationRecord:
    observation_id: str
    attempt_id: str
    action_id: str
    task_id: str
    target_id: str
    observer_id: str
    method: ObservationMethod
    is_direct: bool
    completeness: ObservationCompleteness
    observed_at_utc: str
    freshness_ms: int
    structured_state: Dict[str, Any] = field(default_factory=dict)  # Treated as untrusted data
    evidence_refs: tuple[EvidenceRef, ...] = ()
    failure: Optional[FailureRecord] = None
    trace_id: str = ""
```

```python
class VerificationOutcome(str, Enum):
    VERIFIED = "verified"         # All required expected effects proven by independent observation
    UNVERIFIED = "unverified"     # Evidence missing, stale, or inconclusive
    FAILED = "failed"             # Observation conclusively contradicts expected effect

@dataclass(frozen=True, slots=True)
class PredicateEvaluation:
    effect_id: str
    predicate_id: str
    predicate_version: str
    evaluator_id: str
    outcome: VerificationOutcome
    evidence_ids: tuple[str, ...] = ()
    reason: str = ""

@dataclass(frozen=True, slots=True)
class VerificationRecord:
    verification_id: str
    attempt_id: str
    action_id: str
    task_id: str
    outcome: VerificationOutcome
    predicate_evaluations: tuple[PredicateEvaluation, ...] = ()
    observation_ids: tuple[str, ...] = ()
    verified_at_utc: str = ""
    failure: Optional[FailureRecord] = None
    trace_id: str = ""
```

---

## 3. Lifecycle & State-Transition Specification

Jarvis Core enforces two coupled state machines. **Execution success never implies verification success.**

### 3.1 Action & Attempt Lifecycle

```text
ActionRecord:
  PROPOSED ──(PermissionDecision == APPROVED & valid scope)──▶ AUTHORIZED
  PROPOSED ──(DENIED / EXPIRED / policy block)───────────────▶ FAILED
  AUTHORIZED ──(create AttemptRecord)────────────────────────▶ EXECUTING
  AUTHORIZED ──(cancel / approval expired or revoked)────────▶ CANCELLED | FAILED
  EXECUTING ──(ExecutionResult or OUTCOME_UNKNOWN + Observe)─▶ OBSERVED
  OBSERVED ──(VerificationOutcome == VERIFIED)───────────────▶ VERIFIED
  OBSERVED ──(VerificationOutcome == UNVERIFIED)─────────────▶ UNVERIFIED
  OBSERVED ──(VerificationOutcome == FAILED)─────────────────▶ FAILED
```

**Attempt-level sub-states** (`AttemptRecord`):
- `PENDING → RUNNING → REPORTED_SUCCESS | REPORTED_FAILURE | OUTCOME_UNKNOWN | CANCELLED`.
- **Timeouts & Crashes**: If `timeout_ms` elapses or the process restarts while `RUNNING`, the attempt transitions to `OUTCOME_UNKNOWN`.
- **Retry & Reconciliation Rule**: A `NON_IDEMPOTENT` action whose prior attempt ended in `OUTCOME_UNKNOWN` **cannot** be retried until an `ObservationRecord` + `VerificationRecord` reconciles whether the effect already occurred.
- **Cancellation Rule**: `cancellation_requested_at_utc` is recorded immediately; `CANCELLED` is only entered if the adapter confirms cancellation before effect commitment or observation confirms no effect occurred.

### 3.2 Task Lifecycle & Aggregation

`TaskRecord`: `PROPOSED → AUTHORIZED → EXECUTING → OBSERVING → VERIFIED | UNVERIFIED | FAILED | CANCELLED`

Aggregation rules (`ALL_REQUIRED_VERIFIED`):
1. If any `required=True` action reaches `FAILED` → Task becomes `FAILED`.
2. Else if all `required=True` actions are `VERIFIED` → Task becomes `VERIFIED` (even if optional actions are `UNVERIFIED`/`FAILED`, which are surfaced in task metadata).
3. Else if all `required=True` actions are terminal and at least one is `UNVERIFIED` → Task becomes `UNVERIFIED`.
4. `FAILED` vs `UNVERIFIED`:
   - `FAILED`: Conclusive proof that the expected effect is absent/contradicted, or a hard policy/execution error occurred with proven no-effect.
   - `UNVERIFIED`: Observation was `UNAVAILABLE`/`PARTIAL`, evidence hash failed, or outcome is `OUTCOME_UNKNOWN`.

---

## 4. Permission & Risk Matrix

All evaluations **fail closed** (missing policy, `RiskClass.UNKNOWN`, expired decision, or `plan_digest` mismatch → deny/block).

| RiskClass | Example Operations | Default Policy | Approval Requirement | Scope & Expiry | Prompt-Injection / Untrusted UI Rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **LOW** | Read-only UI tree query, focus check, screenshot capture | Allow if capability granted | `POLICY_AUTO` (or ask-once in strict mode) | Bound to `task_id` + `target_digest`; short TTL | Untrusted UI text may never elevate risk or grant new targets |
| **MEDIUM** | Focus window, scroll, non-destructive navigation, draft text | Ask unless matching active session grant | `INTERACTIVE_USER` | Bound to `plan_digest`; `one_time=True` by default | If `untrusted_context_present=True`, never auto-approve |
| **HIGH** | Save/overwrite file, modify app settings, submit form, send message | Always ask | `INTERACTIVE_USER` (no auto-remember) | Strict `one_time=True`, `plan_digest`, TTL ≤ 120s | Re-verify target freshness before execution; block if stale |
| **CRITICAL** | Delete files, credential/system settings, financial/external commit | Always ask + step-up auth | `OS_AUTH_PROMPT` (`reauth_verified=True`) | Strict `one_time=True`, `plan_digest`, TTL ≤ 60s | Hard block if action was proposed solely from untrusted UI content |
| **UNKNOWN** | Unclassified operation or unmapped target | **Fail closed** | Treated as `CRITICAL` or denied by policy | Cannot auto-approve | Rejected unless explicitly classified and approved |

---

## 5. Mapping to Existing OpenJarvis Modules

| Jarvis Core Component | Existing OpenJarvis Module | Status (Confirmed vs. Recommendation) | Integration Boundary |
| :--- | :--- | :--- | :--- |
| Agent planning & LLM inference | `openjarvis.agents.*`, `openjarvis.engine.*` | **Confirmed**: OpenJarvis handles inference and ReAct/orchestration loops. | **Recommendation**: Agents may only *propose* `TaskRecord`/`ActionRecord` via a narrow `BaseTool` facade; they must never call platform adapters directly. |
| Tool registration | [registry.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/core/registry.py), [_stubs.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/tools/_stubs.py) | **Confirmed**: `ToolRegistry` & `BaseTool` register tools. | **Recommendation**: Register Jarvis Core actions as typed `BaseTool`s; do not register unrestricted `shell_exec` as a desktop automation tool. |
| RBAC & rate limiting | [capabilities.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/capabilities.py), [rate_limiter.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/rate_limiter.py) | **Confirmed**: `CapabilityPolicy` defaults to `default_deny=False` and `CapabilitiesConfig.enabled=False`. | **Recommendation**: Jarvis Core enforces its own fail-closed `policy.py` independent of OpenJarvis's opt-in `CapabilityPolicy`. |
| Approvals | [approval_store.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/tools/approval_store.py) | **Confirmed**: Only wired to `ProactiveAgent` and `server/approval_routes.py`; lacks `plan_digest` binding. | **Recommendation**: Implement `ApprovalProviderPort` backed by a new scope-bound store (or extend `ApprovalStore` with `plan_digest`, `uses_remaining`, and `revoked_at`). |
| Audit & Events | [events.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/core/events.py), [audit.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/audit.py) | **Confirmed**: `EventBus` is in-memory pub/sub; `AuditLogger` has a Merkle chain but only subscribes to 6 event types and init errors are swallowed. | **Recommendation**: Persist Jarvis Core state + `JarvisLifecycleEvent` via a transactional outbox first, then mirror to `AuditLogger` and `EventBus`. |
| Tracing | [collector.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/traces/collector.py), [store.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/traces/store.py) | **Confirmed**: `TraceCollector` records `Trace` / `TraceStep` for telemetry. | **Recommendation**: Pass `trace_id` into all Jarvis Core records for correlation, but never use `traces.db` as the source of truth for task state. |
| Untrusted content scanning | [injection_scanner.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/injection_scanner.py), [taint.py](file:///home/raahimunix/.openjarvis/src/src/openjarvis/security/taint.py) | **Confirmed**: Wired inside `ToolExecutor` for non-local tool outputs and session taint. | **Recommendation**: Mark all `ObservationRecord.structured_state` as untrusted/tainted before returning summaries to OpenJarvis agents. |

---

## 6. Test Strategy (Including Failed Verification & Conformance)

1. **Contract & Serialization Tests**: Round-trip JSON serialization, schema version checks, and canonical `plan_digest` stability across key ordering.
2. **State Machine & Coordinator Tests (with `FakeAdapter`)**:
   - **Adapter reports success, effect absent**: `adapter_reported_success=True`, independent observer shows file/control unchanged → Action/Task **never** `VERIFIED` (must be `FAILED` or `UNVERIFIED`).
   - **Evidence unavailable / hash mismatch**: `ObservationCompleteness.UNAVAILABLE` or tampered `EvidenceRef` → `UNVERIFIED` (not `FAILED`, not `VERIFIED`).
   - **Evidence contradicts expected effect**: File exists without expected content → `FAILED`.
   - **Target stale or ambiguous**: `freshness_ttl_ms` exceeded or >1 match → blocked before execution (`TARGET_STALE` / `TARGET_AMBIGUOUS`).
   - **Approval expiry, revocation, & scope tampering**: Mutating `arguments` or `target` after `PermissionDecision` → `SCOPE_MISMATCH` block.
   - **Prompt injection in UI content**: Untrusted UI string attempting to alter `operation`, `scope`, or `predicate_id` → ignored/blocked.
   - **Timeout & crash recovery (`OUTCOME_UNKNOWN`)**: Non-idempotent action times out → retry blocked until `recovery.py` runs `ObserverPort` reconciliation.
   - **Audit persistence failure**: Simulate `outbox` write failure → coordinator refuses to report operation as recorded/succeeded.
   - **Fabricated adapter evidence**: Adapter returns unverified/unregistered evidence or model invents unknown `predicate_id` → rejected by `TrustedPredicateRegistry`.
3. **Cross-Platform Adapter Conformance Suite**: Parameterized contract test suite run against `FakeAdapter` first, then identically against future Windows C# and macOS Swift adapters.

---

## 7. Unresolved Architectural Decisions

1. **IPC / Transport for Native Adapters**: How Python `jarvis_core` communicates with Windows (C# / UIA) and macOS (Swift / AXUIElement) native hosts (local stdio JSON-RPC, named pipes / Unix domain sockets, or PyO3/Rust bridge).
2. **Predicate Registry Scope for v1**: Exact minimal set of allowlisted `predicate_id`s for Milestone 1 (e.g., `fs.file_exists`, `fs.content_sha256_equals`, `ui.window_exists`, `ui.control_value_equals`).
3. **Persistence Backend**: Whether `jarvis_core` uses a dedicated SQLite database (`jarvis_core.db`) with WAL mode and transactional outbox, or shares a schema-isolated connection with `audit.db`.
4. **Evidence Store Retention & Encryption**: Default `retention_ttl_seconds` for screenshots/DOM snapshots containing `CONFIDENTIAL`/`RESTRICTED` data and whether at-rest encryption uses OpenJarvis's `.vault_key`.
5. **Reusable Session Grants**: Whether `MEDIUM`-risk operations may use time-bounded, target-scoped reusable grants (`one_time=False, max_uses=N`) in v1, or if v1 should strictly require `one_time=True` for all state-changing actions.

---

**Next Step**: Review and approve this contract specification before any implementation begins (Milestone 1: finalize schemas + coordinator state machine + `FakeAdapter` test suite).
