> **Archived execution snapshot.** The authoritative, maintained engineering roadmap is the repository-root [`roadmap.md`](../roadmap.md). This file is retained as historical context and must not be used to infer current milestone status.

## Historical execution status — 2026-12-12

- **Phase 0 — PASSED.** Repository is writable. Codex runs under WSL2/Linux with Bash. Windows interop works through approved execution while the regular sandbox remains `workspace-write`; PowerShell 5.1.26100.9818, Windows Python 3.13.17, pytest 9.2.0, and psutil 7.2.2 were verified. Linux pytest was restored in the existing venv; focused Linux suites passed: `test_jarvis_core.py` (28 passed) and `test_windows_ui_interaction.py` (5 passed, 2 skipped).
- **Phase 1 — COMPLETE (bounded window activation operation).** The interactor now treats an already-foreground target as verified without calling `SetForegroundWindow`; otherwise it calls the API once, observes the foreground result, and returns `foreground_activation_denied` with target HWND/PID, BOOL return, and observed foreground HWND when Windows refuses. The independent observer reports `is_foreground`, and `ui.window_foreground` verifies it through the coordinator. A native authorized coordinator action passed with supervised worker containment and independent verification. Windows returned FALSE in the initial Notepad diagnostic (target HWND `1114610`, PID `5424`; launcher PID `10672`; foreground stayed at `590480`), which was reported as failure; subsequent native Notepad activations passed three consecutive runs. No focus settings or security controls were changed.
- **Phase 1 verification:** Linux full `jarvis_core`: 145 passed, 33 skipped, 63 subtests; native Windows full `jarvis_core`: 176 passed, 2 skipped, 63 subtests; native UIA/Notepad regression: 25 passed, 1 skipped. The native authorized coordinator activation passed three consecutive runs; the Notepad activation regression passed three consecutive runs. If a later foreground-dependent step encounters an OS denial, its test asserts the denial and independent observed state before explicitly skipping those dependent steps.
- **Security limitation:** C4 and C7 remain outstanding; prototype reports do not establish cross-principal production isolation.
- **Phase 2 — PASSED.** The existing coordinator now accepts an immutable ordered multi-action plan with explicit prerequisites, binds each approval to the full plan, obtains approval for every action before task execution, executes through the existing executor, independently verifies each action, stops on the first non-verified result, revokes/cancels unexecuted steps, and rejects duplicate task execution. Plan order and digest persist across SQLite reopen. Native Windows WPF integration set two distinct controls through supervised UIA workers in dependency order; the independent observer verified both results and both worker trees were contained and terminated. Verification without corroborating state enters reconciliation-required and does not run later actions.
- **Phase 2 verification:** Linux `pytest tests/jarvis_core -q`: 152 passed, 34 skipped, 63 subtests; native Windows `pytest tests\jarvis_core -q`: 184 passed, 2 skipped, 63 subtests. Native worker/UIA regressions: 19 passed; SQLite persistence regressions: 11 passed on Windows; dedicated native two-action integration: 1 passed. The Windows desktop was available for the isolated WPF integration. The two full-suite skips remain skips and are not counted as native integration evidence. Deterministic tests cover independent and dependent actions, three-step ordering, authorization denial, invalid prerequisites, verification uncertainty, downstream cancellation, and duplicate execution.
- **Phase 2 scope limit:** Jarvis Core consumes a structured action plan; natural-language conversion and conversational presentation of the complete plan are not provided by this coordinator change and remain part of the later OpenJarvis integration/personal-use milestone. C4/C7 production cross-principal isolation remains outstanding.
- **Phase 3A — PASSED (integration foundation only).** OpenJarvis now has an injected `JarvisTaskService` that delegates task lifecycle to `JarvisCoordinator`; proposals cannot authorize or execute. Approval requires a separately verified principal and explicit confirmation bound to the task plan, and execution is withheld unless coordinator decisions match that principal. The wheel and an isolated editable install both include/import `jarvis_core`. Linux integration/core tests passed (161 passed, 34 skipped); native Windows core tests passed (191 passed, 2 skipped). No chat/tool path or desktop approval UI is wired. `jarvis serve` leaves the service disabled because there is no trusted local-user identity/confirmation provider in the existing runtime. C4/C7 remain outstanding and unchanged.
- **Phase 3B — BLOCKED (native task selection and signed review intent implemented; acceptance not met).** The tray flow now retrieves all owner-scoped, unexpired proposed tasks and presents each through native “Review exact plan / Next task / Stop review” choices. It creates a challenge only after explicit selection. The native selection intent is HMAC-bound to task ID, immutable plan digest, Windows SID, a 30-second issue time, and a random nonce; SQLite consumes that nonce once before challenge creation. The subsequent native dialog verifies the backend signature and displays the selected task ID, digest, full actions, targets, effects, and risk before approval/denial/cancellation. Challenge creation without the native selection intent fails closed. Proposal creation is limited to ten pending tasks per principal under a service lock. The Tauri signer has no `#[tauri::command]` registration and remains outside the webview invoke handler; there is no general execution endpoint. `JarvisCoordinator` remains the authorization/execution authority, followed by supervised worker execution and independent observer verification. The backend consumes `OPENJARVIS_TAURI_APPROVAL_KEY` from its environment after Windows runtime initialization so later worker subprocesses do not inherit it. This key still exists in Tauri and backend process memory; same-user code may inspect process state, and no same-user malware protection is claimed. A safer deployment direction is asymmetric native signing with only a public verification key in the backend, or an authenticated native IPC signer; neither is implemented or demonstrated.

  The action plan digest now also binds risk, idempotency, requiredness, preconditions, expected-effect schema versions, external consequence, execution limits, and action schema version. Existing persisted plans made with the earlier digest definition will fail current plan validation and must be re-proposed; no silent compatibility migration is provided. Linux Jarvis Core plus task route suite passed (197 passed, 35 skipped, 63 subtests). Focused approval/service coverage passed (33 passed, 1 Windows-only skip); Rust task-picker unit tests and `cargo fmt --check` pass as formatting/source checks only and were not compiled or executed. The earlier Starlette `TestClient` proposal test stalled in `httpx2`; route tests were changed to call async handlers directly and now pass. A source regression test confirms the native signer is unannotated and absent from Tauri's invoke-handler list; it is not a compiled IPC bypass test. No native Windows approval/full suite or real Windows approval-to-worker-to-observer run was possible. Only `x86_64-unknown-linux-gnu` is installed; offline Cargo test fails because locked `hmac` is not cached. MSVC and Windows SDK are not available in the Linux PATH or standard SDK roots, and PowerShell/Windows process invocation fails with WSL `UtilBindVsockAnyPort` socket error. A Windows Node executable is present under `C:\Program Files\nodejs`, but it cannot launch from WSL for the same interop error; Linux Node and `frontend/node_modules` are absent. No native Tauri build evidence exists. C4/C7 remain outstanding.

### Commercial deployment architecture decision — 2026-12-12

**Decision: retain a local-first user-session execution architecture for current Phase 3B work; target a service broker plus per-session desktop agent for commercial multi-user deployments. Do not install a Windows service yet.** Jarvis Core's coordinator can stay the sole lifecycle and policy authority, but its current concrete Windows observer and worker require the logged-in interactive desktop. A service in Session 0 cannot simply host those adapters and still operate the user's UIA desktop. The production split therefore requires typed coordinator ports across authenticated IPC to a session agent; the agent performs only validated UIA operations in its own session, under Job Object containment, and returns observations for coordinator-controlled verification. Service/account, IPC, and C4/C7 isolation require native Windows implementation and SID-bound adversarial tests first.

```mermaid
flowchart LR
  UI[Desktop Tauri / WebView] -->|task proposal and status| B[Local broker: coordinator, policy, state, audit]
  UI -->|native confirmation of signed exact plan| B
  B -->|narrow typed UIA request over authenticated IPC| A[Per-user interactive session agent]
  A --> W[Contained UIA worker]
  A -->|independent observation| B
  C[Commercial control plane] -->|short-lived signed entitlement / usage lease| B
```

- **Layer boundaries:** Tauri owns conversation, proposal display, settings and task status; it holds no reusable commercial or execution signing secret. The broker owns Jarvis Core coordination, authorization, durable state/audit, entitlement validation and IPC policy under a dedicated service SID/virtual account, never LocalSystem by default. A per-session agent is required for UIA and must not decide authorization. The remote control plane owns account/subscription decisions and billable usage; it is not on the per-action desktop execution path when a valid bounded offline lease exists.
- **IPC and approvals:** use a local named pipe with a service-SID-owned DACL, reject remote clients, impersonate and inspect each client token (user SID, logon SID and session ID), and bind requests to task ID, immutable plan digest, principal/session, nonce, expiry, and replay-safe request ID. The broker must revalidate the plan and authorization; expose typed task/desktop operations only, never shell or arbitrary command strings. Approval must be displayed by the actual interactive session's native UI and returned as a one-time proof bound to the exact challenge. SID/ACL checks distinguish accounts and sessions but do not distinguish trusted from malicious code running as the same user.
- **Entitlements and offline use:** embed only the control-plane public verification key. The server issues short-lived signed device/account entitlement leases and reserves bounded usage units; the broker verifies signature, device, features, quota, sequence, and expiry before accepting work, then reconciles signed usage records. Offline mode consumes only a finite pre-authorized allowance. Without server contact or hardware-backed anti-rollback state, local quotas cannot be made authoritative against a local administrator who can patch binaries, restore storage, or alter the clock; no “unlimited-resistant” claim is justified for that threat.
- **Distribution and updates:** the current Tauri startup searches for and may clone a readable OpenJarvis checkout, then invokes `uv sync`; this is a developer bootstrap, not a proprietary installer. The Python wheel includes readable `openjarvis` and `jarvis_core` modules. Compiled/obfuscated packaging can raise reverse-engineering cost but cannot keep client code secret. Commercial releases need reproducible packaged runtime artifacts, Authenticode-signed installers/binaries, signed update metadata, protected trust roots, version/rollback policy, and a service-enforced signer/version check. Current Windows certificate thumbprint is unset and updater artifact generation is disabled.
- **Threat boundary:** untrusted models/tools and ordinary API clients must never create native proofs or call coordinator execution; a compromised webview can invoke exposed Tauri commands and can request a dialog, so exact-plan native confirmation is mandatory and must not be treated as proof that the caller is trustworthy. Same-user malware may inspect process memory/environment or automate UIA and is not contained by this design. A local administrator can replace binaries/state and defeat local-only controls. Remote clients are constrained by loopback binding/API auth only where configured; a shared bearer key proves possession, not a human identity. Signed leases can constrain ordinary tampering and stale/offline use, not a hostile administrator with control of the machine.
- **Phase 3B compatibility:** retain the coordinator, task/action contracts, independent observer semantics, SQLite lifecycle and explicit native confirmation concepts. Replace the Tauri-to-backend environment HMAC key before claiming a secure product boundary; it is accessible to same-user process inspection. Defer Windows service, named-pipe production boundary, multi-user state isolation, and commercial entitlements to Phase 5. The current UIA adapter/worker cannot be moved wholesale into Session 0. C4/C7 remain open.

**Current Phase 3B continuation changes:** the desktop task panel proposes only the fixed window-activation operation and displays backend-authoritative task state. Native tray review presents all eligible proposals one at a time for explicit selection, then signs a short-lived selection intent before requesting the challenge. The exact signed plan is shown in a native dialog; dismissal returns without a decision, while denial and task cancellation are separate explicit decisions. The existing `ApprovalBell` remains part of managed-agent approvals and is not reused. Webview proposals can fill at most ten pending slots; challenge requests without a valid native intent cannot create or supersede a challenge. Phase 3B stays blocked until native Tauri compilation, native Windows suites, production Windows composition, and real Windows approval-to-worker-to-independent-observer execution are demonstrated.

### Phase 3B.1 — Native Windows build and independent security review (2026-12-12)

**Status: BLOCKED.** No Phase 3C work was started. The pre-existing Phase 3B changes remain intact. This review inspected the current staged native and backend paths independently; passing source tests is not treated as proof of a Windows trust boundary.

- **Selection/proof review:** the tray flow fetches the owner's eligible pending tasks and offers each as an explicit native choice; it does not automatically select the first item. The selected task ID and digest feed a private Rust HMAC intent signer, which is not registered as a Tauri webview command. The backend binds that intent to the SID, expiry, nonce, task and digest and consumes the nonce in SQLite before challenge creation. The challenge and final decision are one-use and task/digest-bound; the coordinator remains the authorization/execution authority, with supervised workers, observer verification, and persisted task transitions downstream. I found no webview-invocable signer or general execution command in the inspected invoke-handler path. This is source inspection plus Python/Rust source tests only; native code was not compiled and same-user malware resistance is not claimed.
- **Independent integration defect:** `review_pending_desktop_task` sends the pending-task GET, approval-challenge POST and approval-decision POST without `Authorization: Bearer ...` (`frontend/src-tauri/src/lib.rs`). `AuthMiddleware` requires that header for `/v1/*` when an API key is configured (`src/openjarvis/server/auth_middleware.py`). The native workflow therefore fails under API-key-protected configuration unless a bypass or other unreviewed middleware behavior exists. Do not claim the native approval path is connected end-to-end until this is addressed and tested. The bearer key must remain transport authentication only, never human identity.
- **Cryptographic/data review:** Python computes the expanded plan digest; Rust displays and forwards the signed bundle's digest rather than recomputing the plan digest. The backend verifies its own canonical plan digest and Rust verifies the exact signed payload bytes. Thus there is no demonstrated Python/Rust independent digest equivalence test; canonicalization consistency remains unproven across implementations. Stored plans using the earlier digest definition fail current validation and need re-proposal. SQLite nonce/challenge consumption is atomic within each consume operation, though consuming a review nonce and later creating a challenge are separate operations: a crash between them burns the intent but should fail closed.
- **Principal/key review:** the native path obtains the Windows SID and backend principal resolution binds decisions to that SID. A shared API bearer is not a principal. The ephemeral HMAC secret is passed from Tauri to Python in `OPENJARVIS_TAURI_APPROVAL_KEY`, then removed from the backend environment after initialization. It still resides in both processes' memory and is exposed in the child environment during startup; a malicious same-user process capable of inspecting process memory/environment may recover it and forge native proofs. No protection against that same-user threat is established. Asymmetric native signing or authenticated native IPC with a backend-held verifier is a safer direction, but is not implemented or validated.
- **Windows environment:** Windows Rustup is installed with `stable-x86_64-pc-windows-msvc`, Rust `1.100.1`, Cargo `1.100.1`, and target `x86_64-pc-windows-msvc`. Windows Node is `v24.22.1`, npm `11.19.1`; locked `npm ci` completed (572 packages added; npm reported 2 audit advisories). `cl.exe`, `link.exe`, `rc.exe`, and Windows SDK libraries were not found. The Visual Studio Build Tools installation attempt failed with installer exit `1602` under the available non-admin account.
- **Exact checks and outcomes:** Windows `cargo fmt --manifest-path \\wsl.localhost\Ubuntu-24.04\home\raahimunix\.openjarvis\src\frontend\src-tauri\Cargo.toml -- --check` — exit 0 (formatting only). Windows `cargo test --locked --target x86_64-pc-windows-msvc` from `frontend/src-tauri` — exit 101; Windows Application Control blocked generated build-script executables from the WSL mapped workspace (`os error 4551`). This is not a successful native compile or test. Windows `npm test` from `frontend` using `cmd /c "pushd \\\\wsl.localhost\\Ubuntu-24.04\\home\\raahimunix\\.openjarvis\\src\\frontend && npm test"` — exit 0, 28 files and 162 tests passed. Windows `npm run build` with the same `pushd` — exit 0; production assets generated, with chunk-size and ineffective-dynamic-import warnings. Windows frontend tests/build do not establish native Tauri compilation.
- **End-to-end evidence:** no Windows run demonstrated proposal → selected native task → signed review intent → native confirmation → proof verification/SQLite consumption → coordinator authorization → supervised worker → independent observer. Denial/dismissal/replay/expiry/concurrency/cancellation remain Python or source-level coverage only; there is no real Windows approval execution evidence. Native Windows Jarvis Core suite was not run because pytest is unavailable in the Windows Python environment and no verified test/runtime setup was created.
- **Acceptance blockers:** missing MSVC C++ build tools/linker and Windows SDK; Cargo build scripts blocked by Windows Application Control; API-key-authenticated native requests omit the required bearer header; no real Windows approval-to-observer execution; cross-language independent digest equivalence and production-composition adversarial tests are absent; HMAC key remains inspectable to capable same-user processes. Phase 3B remains BLOCKED until the specified native build, security tests, and real Windows end-to-end evidence pass.

### Phase 3B.2 — Native API authentication and Windows CI strategy (2026-12-12)

**Status: BLOCKED.** This section supersedes the Phase 3B.1 finding that native tray API authentication was missing; it records the repair and remaining limitations. Baseline for this continuation was clean at HEAD `1fe76ec72ff1c94386fb5ea991385c8a13d68015` on `main`; there were no staged, unstaged, or untracked changes. No existing user changes or generated frontend artifacts were restored or discarded.

- **Native tray auth repair:** Rust now resolves `OPENJARVIS_API_KEY` first, then `[server.auth].api_key` from the same config-root precedence used by Python (`OPENJARVIS_HOME`, `XDG_DATA_HOME/openjarvis`, then the user profile `.openjarvis/config.toml`). Read/parse/type errors fail closed. The key remains in a private native function and is used only to attach a bearer header to pending-task retrieval, challenge creation, and decision submission. The key is not returned through Tauri IPC. Config-only keys are not forwarded to child processes; an environment-configured key remains inherited by the backend according to existing server policy, while the supervised worker environment allowlist excludes it. With no key, those requests omit Authorization, matching the existing keyless server mode. Existing `AuthMiddleware` protects all `/v1/*` routes when configured; all task proposal/status/challenge/decision endpoints use that path namespace, and no general execution endpoint exists.
- **Remaining webview exposure:** the existing general frontend API client (`frontend/src/lib/api.ts`) reads `apiKey` from `openjarvis-settings` in webview localStorage and attaches it to ordinary JavaScript requests. The tray repair does not expose its native config read through IPC, but a server key separately entered/stored in that webview setting remains visible to JavaScript. Global elimination requires an authenticated native/backend session or API proxy for general frontend traffic; this continuation did not implement that broader redesign. Therefore the requirement that the API key never be exposed to ordinary webview JavaScript is not established for the application as a whole.
- **Tests:** focused Linux approval/auth command `../.venv/bin/python -m pytest tests/jarvis_core/test_native_local_approval.py tests/server/test_jarvis_integration.py -q --tb=short` — exit 0, 39 passed, 1 skipped. Full Linux `../.venv/bin/python -m pytest tests/jarvis_core -q --tb=short` — exit 0, 187 passed, 35 skipped, 63 subtests. Worker isolation `../.venv/bin/python -m pytest tests/jarvis_core/test_windows_worker_isolation_phase1.py -q --tb=short` — exit 0, 6 passed, 4 skipped. The integrated test exercises all desktop task route paths with correct, wrong, missing, and disabled auth; source coverage confirms the credential loader is not a Tauri command; the worker allowlist test asserts `OPENJARVIS_API_KEY` is absent. A broader command including the legacy synchronous `tests/server/test_auth_middleware.py` was interrupted after it stalled in this environment (exit 130); the focused async ASGI route test passes. Windows Node frontend `npm test` — exit 0, 28 files/162 tests passed; `npm run build` — exit 0, with existing chunk-size and ineffective-dynamic-import warnings. The build regenerated tracked `frontend/tsconfig.tsbuildinfo`; it was left in the working tree and not restored. `cargo fmt --manifest-path frontend/src-tauri/Cargo.toml -- --check` — exit 0; `git diff --check` — exit 0; workflow YAML parse — exit 0; `actionlint` unavailable. `cargo test --locked --offline --manifest-path frontend/src-tauri/Cargo.toml` — exit 101 because Linux Cargo has no cached `hmac` crate. Rust unit tests were not run; this Linux dependency failure and Windows Smart App Control block leave no compile/test evidence for the new Rust code.
- **Application Control evidence:** read-only Windows checks on 2026-12-12 reported `VerifiedAndReputablePolicyState = 1` (Smart App Control enabled), Device Guard `CodeIntegrityPolicyEnforcementStatus = 2` and `UsermodeCodeIntegrityPolicyEnforcementStatus = 2`. The CodeIntegrity Operational log recorded event 3118 (Smart App Control block details) and error events 3077/3033 at 14:44:24–14:44:40 for Cargo-generated `build_script_build.exe` files under the WSL-mapped Cargo target, with policy ID `{0283ac0f-fff1-49ae-ada1-8a933130cad6}`. This confirms generated build scripts were blocked. `CiTool.exe -lp -json` returned `OperationResult -2147024891` (access denied), so other installed policy details could not be enumerated. No Windows policy was changed. A Windows-local Cargo target directory could avoid the observed WSL-mapped file location, but unsigned generated build scripts may still violate the active signing policy; there is no evidence to claim moving `CARGO_TARGET_DIR` would fix it, and no retry was made.
- **Windows CI added:** `.github/workflows/jarvis-task-windows.yml` uses a clean `windows-latest` checkout, locked Python 3.12 (`uv sync --locked --extra dev --extra server`) for task-auth and worker-isolation regressions, Node 22.22.1/npm 11.19.0 with `npm ci`, stable Rust plus `x86_64-pc-windows-msvc` and the MSVC developer environment, locked Cargo tests and a release build of the `openjarvis-desktop` executable, frontend tests and production builds, and uploads logs plus the executable as artifacts. It uses read-only repository permissions and no signing keys/application secrets. This workflow was syntax-parsed locally but has not run on GitHub; `actionlint` was unavailable. It is a build/test strategy, not evidence of a Windows build.
- **Acceptance blockers:** application-wide webview visibility of the API key remains; no native Windows Rust/Tauri build or Rust test run; the new Windows workflow has not executed; no real Windows approval-to-worker-to-independent-observer result exists; prior same-user HMAC key exposure and unproven Rust/Python plan-digest equivalence remain open. Phase 3B remains BLOCKED.

### Phase 3B.3 — Windows CI build verification (2026-12-12)

**Status: BLOCKED.** This evidence supersedes the Phase 3B.2 statement that the workflow had not run. The Windows CI run succeeded and closes the native compilation and native Rust unit-test gaps for the workflow build. It does not demonstrate a production desktop approval-to-execution run.

- **Workflow evidence:** run `48967496904` (`windows-desktop`) succeeded in 14m 26s. Its artifact `jarvis-task-windows-48967496904` (artifact ID `16614268751`) contains the release executable and logs. The workflow ran `cargo fmt -- --check`, locked `cargo test --locked --target x86_64-pc-windows-msvc` (56 passed, 0 failed), and `cargo build --locked --release --target x86_64-pc-windows-msvc --manifest-path src-tauri/Cargo.toml --bin openjarvis-desktop` (success). The frontend suite passed 28 files / 162 tests, and `npm run build` completed. The workflow includes locked Python auth/worker-isolation tests; the supplied `workflowlogs.md` omits their test summary, though the overall job succeeded and the Python test log is among the uploaded artifact files.
- **Warnings:** Cargo reports `NativeApprovalBundle.created_at_utc` as unused. Frontend build output retains chunk-size and ineffective-dynamic-import warnings. `npm ci` reports 2 dependency vulnerabilities (1 moderate, 1 high); lockfiles were not changed and `npm audit fix` was not run.
- **What this proves:** the Windows MSVC target compiled and linked the actual `openjarvis-desktop.exe`; the native Rust test binary ran on the Windows runner. This is CI build/test evidence only. No GUI was launched, no native confirmation was made, and no task was executed or independently observed.
- **Remaining acceptance blockers:** run the artifact in a real Windows user session and demonstrate authenticated proposal retrieval, explicit selection and native confirmation of the immutable plan, proof verification and one-time SQLite consumption, coordinator authorization, supervised worker execution, and independent observer verification. Denial, dismissal, replay, expiry, concurrency and cancellation still need production-composition validation. The webview localStorage API-key exposure, same-user HMAC-key exposure, and independent Rust/Python plan-digest equivalence findings also remain open. Phase 3B remains BLOCKED.

4. FIXED DEVELOPMENT ROADMAP

Follow these milestones in order.

PHASE 0 — REPOSITORY TAKEOVER

Inspect:

Git status, HEAD and all uncommitted changes.

Existing architecture and implementation documents.

Coordinator, contracts, lifecycle, persistence, policies and approvals.

Windows supervisor, worker, observer and interactor.

Broker prototype and all outstanding security gates.

Existing tests and actual Windows/Linux execution environments.

Existing OpenJarvis integration points.

Do not recursively index the entire repository again.

Use the existing reports as navigation, then verify the relevant source.

Deliver a concise baseline and a single authoritative development roadmap.

Do not modify unrelated files.

Once the baseline is established, proceed to Phase 1 in the same working session. Do not stop to ask me whether to begin.

PHASE 1 — WINDOWS SINGLE-ACTION EXECUTION

Objective: Make individual atomic desktop operations reliable.

One user instruction should produce one clearly scoped action.

Test and implement supported operations across these categories:

A. Window operations:

Enumerate windows.

Inspect window properties.

Activate a specific window.

Verify foreground/window state.

B. UI operations:

Locate controls.

Inspect control properties.

Set supported control values.

Click supported controls.

Use keyboard fallback only under established selector and authorization requirements.

C. Filesystem operations:

Create files.

Read files.

Write files.

Modify existing files within approved scope.

Verify file existence and content hashes.

D. Application operations:

Launch supported applications.

Inspect application state.

Interact with supported application interfaces.

Verify actual results.

Do not assume every operation is already implemented. Map the existing supported operations and fill genuine gaps.

Acceptance:

Each supported operation has a deterministic test.

Each operation has an independently verifiable outcome.

Invalid targets fail closed.

Ambiguous targets are not guessed.

Unauthorized actions are rejected.

Timeouts and partial failures are handled correctly.

No false-positive success.

Produce a concise single-action capability matrix.

Do not advance to multi-action orchestration while fundamental operations are unreliable.

PHASE 2 — WINDOWS MULTI-ACTION EXECUTION

Objective: Allow one natural-language instruction to execute a sequence of dependent operations.

Example:

"Open Notepad, write Hello World, save it as Documents/Hello.txt, reopen it and verify its contents."

Required capabilities:

Convert instructions into structured action plans.

Establish action dependencies and ordering.

Authorize the appropriate scope.

Execute through the existing coordinator.

Maintain individual attempt records.

Independently observe and verify each result.

Stop safely when a required action fails.

Handle partial completion.

Reconcile uncertain outcomes before retrying.

Avoid duplicate destructive actions.

Report accurate final status.

Test:

Successful sequences.

Invalid intermediate actions.

Timeouts.

Application closure during execution.

Partial completion.

Recovery and retry.

Duplicate requests.

Approval expiration.

Unexpected external changes.

Acceptance:

One instruction can produce multiple dependent actions.

Every action remains individually authorized and tracked.

The final result is based on independent evidence.

Recovery does not duplicate unsafe operations.

The coordinator remains the sole execution authority.

PHASE 3 — OPENJARVIS INTEGRATION & PERSONAL WINDOWS VALIDATION

Objective: Turn the proven execution subsystem into an actual usable assistant.

First, implement the thinnest appropriate integration between the existing OpenJarvis intelligence/agent interface and jarvis_core.

Requirements:

The AI layer proposes structured actions.

jarvis_core controls authorization and execution.

The AI layer cannot bypass the coordinator.

Results and evidence are returned to the conversational interface.

Unsupported requests are handled honestly.

Memory and conversation context do not override security policy.

Then conduct real Windows personal-use validation.

Test realistic instructions, including:

Opening and inspecting applications.

Creating and editing documents.

Working with existing files.

Multi-step desktop workflows.

Handling unexpected dialogs.

Recovering after interruptions.

Repeated usage.

Approval workflows.

Acceptance:

Usable through the intended OpenJarvis interface.

No manual code intervention for ordinary supported tasks.

No false completion claims.

Stable repeated execution.

Security and failure handling remain intact.

This phase must produce a practical personal-use acceptance report.

Do not confuse passing automated tests with real-world usability.

PHASE 4 — PRODUCTION SECURITY BOUNDARY

Objective: Close the remaining mandatory cross-principal security gaps.

Outstanding requirements:

C4:

Distinct Virtual Service Account identity.

Broker-owned protected state directory.

Broker-only SQLite and audit-key access.

DPAPI isolation.

Protected executable/service identity.

Actual cross-principal read/write denial.

C7:

Genuine cross-principal pipe-squatting tests.

Unauthorized token and impersonation rejection.

Broker-state access denial.

DPAPI denial.

Global mutex ACL validation.

Adversarial tests across actual SID/integrity boundaries.

Requirements:

Follow the established architecture.

Reuse the existing broker prototype.

Implement production components rather than endlessly refining prototypes.

Perform real native Windows tests.

Do not claim cross-principal isolation based on same-user tests.

Do not silently bypass elevation requirements.

Administrator elevation and service registration require my explicit authorization.

Acceptance:

C4 and C7 have actual execution evidence.

The service boundary is operational.

Existing UIA functionality remains intact.

The production security invariants are satisfied.

Once these conditions pass, freeze the security architecture unless a concrete defect is discovered.

PHASE 5 — BUSINESS / GLOBAL READINESS

Objective: Prepare OpenJarvis for deployment beyond a single personal Windows machine.

Evaluate and implement only necessary production capabilities:

Multiple users and isolated user sessions.

Secure account and permission boundaries.

Concurrent task execution.

Reliable task persistence and recovery.

Secure installation and upgrades.

Configuration management.

Logging and operational diagnostics.

Resource and process limits.

Failure isolation.

Deployment and maintenance procedures.

Security and privacy acceptance.

Scalability of the existing architecture.

Do not prematurely turn the application into a distributed cloud platform.

Keep local-first operation as the foundation.

Acceptance:

A documented supported deployment model.

No cross-user data leakage.

Tested concurrent workflows.

Secure installation and recovery.

Business deployment acceptance tests pass.

PHASE 6 — MACOS IMPLEMENTATION

Objective: Bring equivalent functionality to macOS without duplicating the entire application.

Preserve:

Platform-independent contracts.

Coordinator lifecycle.

State machine.

Policy and approval logic.

Action planning.

Verification predicates where portable.

Recovery and audit principles.

Implement native macOS components for:

Accessibility inspection and interaction.

Window observation.

Application control.

Process supervision.

Permission management.

Secure secret storage.

Native containment and isolation.

Independent outcome verification.

Do not assume Windows security primitives have direct macOS equivalents.

Use the appropriate macOS security mechanisms while preserving equivalent guarantees.

Repeat:

Single-action validation.

Multi-action validation.

Personal macOS validation.

Security regression testing.

Acceptance:

Equivalent functional capabilities.

Equivalent authorization and verification guarantees.

Platform-specific differences documented.

Windows functionality remains unaffected.

5. MILESTONE CONTROL

Maintain one authoritative roadmap with these statuses:

NOT STARTED
IN PROGRESS
BLOCKED
COMPLETE

A milestone becomes COMPLETE only when its acceptance criteria have been met with actual evidence.

Do not reopen completed milestones without a reproducible defect, a security violation or a concrete requirement change.

Do not add new milestones merely because another potential improvement is discovered. Put nonessential improvements into a deferred backlog.

Do not start the next major milestone until the current milestone's acceptance criteria pass.

6. IMMEDIATE EXECUTION INSTRUCTIONS

Start now.

First:

Verify the exact current Git HEAD and working-tree state.

Identify all existing uncommitted changes.

Verify the latest Gate 1, Gate 2 and C6/C7 implementation state.

Confirm which security requirements are actually outstanding.

Identify the actual Windows test environment available.

Establish the roadmap and milestone baseline.

Then begin PHASE 1.

Choose the first representative, reversible, atomic desktop operation supported by the existing architecture. Implement or repair it, execute it on native Windows, independently verify its outcome, and add regression coverage.

Do not begin with another broad architectural audit.

Do not spend the session writing a plan and stopping.

Do not implement all six phases at once.

Work on the current milestone, finish its bounded scope, report actual evidence and stop at its completion gate.

FINAL OBJECTIVE

A genuinely usable desktop assistant:

First, one action reliably.

Then, many actions reliably.

Then, personal Windows usage.

Then, secure business/global deployment.

Finally, equivalent macOS support.

Build the product. Prove it works. Move forward.

## Jarvis JCS V2 implementation track — 2026-12-14

**Status: IN PROGRESS.** Milestones 1–7 (strict V2 registry/schema foundation, RFC 8785 JCS & shared corpus in Python `src/jarvis_core/contracts/jcs_v2.py` and Rust `rust/crates/openjarvis-jcs-v2`, versioned SQLite provenance & envelope persistence, Rust verification & V2 approval challenge/HMAC protocol in `src/jarvis_core/contracts/jcs_v2_approval.py`, trusted 5-field native target identity binding, independent observer full-tuple/foreground-HWND verification, worker-local monotonic `target_freshness_ttl_ms` enforcement, and atomic three-state attempt lifecycle accounting & crash recovery) are implemented and verified with unit/integration tests on Linux and native Windows. V2 production execution remains gated until live native Windows end-to-end approval → worker → independent observation acceptance is verified.

Selected contract: `jarvis-jcs-sha256-v2`, RFC 8785 JCS, SHA-256, explicit digest domains/envelopes, strict duplicate-aware parsing, V1 historical verification, and independent Python/Rust verification. The initial production registry is `window_identity@1.0`, `ui.window_activate@1.0`, and `ui.window_foreground@1.0`; other strategies, operations, and predicates remain unavailable pending separate production-path review.

**Document authority:** [`docs/security/JARVIS_JCS_V2.md`](docs/security/JARVIS_JCS_V2.md) is the normative frozen V2 contract. This file, `src/roadmap.md`, is the canonical implementation roadmap. Root-level `roadmap.md` is an existing untracked legacy roadmap snapshot and is not authoritative for JCS V2; preserve it until its disposition is explicitly reviewed.

### Ordered implementation work

1. **Normative specification and schema foundation**
   - Keep the V2 contract version-controlled in `docs/security/JARVIS_JCS_V2.md`; implementation changes must conform to that document. Contract changes require a reviewed versioned amendment before code changes.
   - Add versioned V2 target, operation, predicate, action, task, digest-envelope, and approval schemas.
   - Use only `action_digest` in V2 task references; reject V1 aliases and unknown fields in V2.
   - Enforce the frozen numeric, locator, structural, payload, timeout, retry, freshness-TTL, and 1 MiB worker-request limits at proposal, persistence, authorization, Rust, coordinator, and worker boundaries.
   - Add explicit trusted V1 provenance and migration markers. Preserve original persisted records and proof bytes; never infer V1 from missing metadata or reinterpret V1 as V2.

2. **Independent JCS library qualification**
   - Select pinned, maintained Python and Rust RFC 8785 implementations after reviewing license, supported platforms, offline/build behavior, and duplicate-key parsing options.
   - Verify each implementation against independently generated RFC 8785 vectors, not merely against the other implementation.
   - Keep V1 digest and HMAC reconstruction functions byte-for-byte unchanged.

3. **Shared vectors and parser parity**
   - Commit one language-independent corpus before trusting either implementation’s outputs.
   - Cover canonical valid vectors, numeric token class, negative zero, safe-integer limits, duplicate and escaped-duplicate keys, invalid Unicode/UTF-8, every resource boundary, unknown/missing envelope fields, and invalid domain/scheme cases.
   - Include complete target, action, task, and approval-binding examples plus same-wrong-digest replacement attacks.

4. **Python implementation and persistence**
   - Add dedicated V2 canonicalization/digest functions; do not change global `canonical_json_dumps` or historical signing serializers.
   - Persist scheme/domain/digest envelopes consistently for target, arguments, expected effects, action, task, and approval binding.
   - Make provenance migration transactional, idempotent, restart-safe, and fail-closed for partial/conflicting/unknown provenance. Preserve original V1 record and proof bytes for historical verification.

5. **Rust verification and approval integration**
   - Implement independent V2 parsing, schema validation, digest recomputation, and strict envelope validation in Rust.
   - Keep V1 approval HMAC reconstruction unchanged. Version V2 approval-binding and HMAC payloads separately; bind the exact authorized intent to challenge, proof, and decision.
   - Prove Rust rejects modified plans even when task and all action digests are replaced with the same incorrect digest.

6. **Trusted target identity and worker freshness**
   - Obtain the identity shown during approval only from the trusted native resolver; reject caller-supplied identity fields and worker telemetry as identity sources.
   - Have the independent observer independently establish the complete HWND/PID/process-creation-time/executable/class identity tuple and target ID; compare it with the approval-bound tuple. Do not reuse worker-reported identity as the observer’s evidence.
   - Require real native preflight and final resolution inside the mutation worker. Synthetic supervisor generation/timestamp fallback must never satisfy V2.
   - Enforce action-bound TTL using one worker-local monotonic clock from final resolution to mutation; discard timing evidence on restart and resolve again.
   - Minimize the gap between final native identity checks and mutation. Ordinary UI Automation cannot make check and mutation perfectly atomic; fail closed on any detected replacement, mismatch, unavailable identity, resolver error, or TTL expiry, and document the residual TOCTOU interval.

7. **Atomic attempt accounting and recovery**
   - Persist three distinct lifecycle states: `AUTHORIZED_ATTEMPT_COMMITTED`, `WORKER_DISPATCHED`, and `ATTEMPT_TERMINAL`. Authorization commit MUST NOT be represented as worker dispatch.
   - Atomically commit one-time authorization consumption with `AUTHORIZED_ATTEMPT_COMMITTED`. Record `WORKER_DISPATCHED` only at the supervised worker handoff. Record `ATTEMPT_TERMINAL` only after a terminal result or explicit conservative recovery classification.
   - Test crashes before commit, after commit but before dispatch, after dispatch but before result, and during terminal persistence. Recovery MUST preserve the distinction, MUST NOT restore consumed authorization, and MUST represent uncertain dispatch/results as indeterminate rather than fabricate a transition.
   - Every retry requires a new one-time authorization and approval binding; enforce `max_attempts` over committed `AUTHORIZED_ATTEMPT_COMMITTED` events, separately tracking actual dispatches.

8. **Acceptance and platform validation**
   - Pass shared Python/Rust golden vectors and mutation/adversarial tests.
   - Verify SQLite migration, rollback/restart/crash recovery, approval replay, modified-plan rejection, unknown scheme/provenance rejection, and byte-for-byte historical V1 digest/HMAC verification.
   - On native Windows, demonstrate trusted identity acquisition for approval, in-worker fresh resolution and mutation, and a separately sourced observer identity plus foreground verification. Test delayed IPC, target replacement, resolver failure, TTL expiration, and process restart.
   - Do not claim cross-language compatibility or complete the track until executable conformance tests and the native Windows end-to-end path pass. macOS preparation follows only after the Windows contract passes; it must implement the same contract with a separately reviewed native resolver and observer.

### Required evidence gates

- **Library gate:** pinned libraries pass independently generated RFC 8785 vectors on supported Python/Rust targets, including Windows and macOS compatibility checks and offline build evaluation.
- **Digest gate:** Python and Rust produce the same expected canonical bytes and digests from committed independent vectors; all invalid vectors reject in the same category.
- **Approval gate:** the displayed identity is resolver-derived; challenge/proof/decision bind the exact approval-binding envelope; historical V1 proof bytes still verify unchanged.
- **Observer gate:** observer independently resolves and reports the full identity tuple and rejects a foreground window belonging to another target.
- **Execution gate:** atomic attempt consumption/recovery behaves as specified; every retry requires new approval; worker freshness and fail-closed behavior pass adversarial tests.
- **Migration gate:** original V1 records and proof bytes are retained and verifiable; migration is atomic/restart-safe; missing or ambiguous provenance never defaults to V1 or V2.
- **Release gate:** native Windows end-to-end acceptance passes; only then may this track be marked COMPLETE. No implementation status is inferred from this specification or from source-level review alone.

## M8.4 HTTP + Tauri V2 approval integration — 2026-12-17

**Status: IN PROGRESS; not accepted.** The integration is using the existing `JarvisCoordinator`, `SqliteV2ApprovalStore`, DPAPI signing key provider, worker, observer, and per-launch Tauri `ApprovalSession`. Do not mark M8.4 complete based on the current code changes: native Windows end-to-end execution and regression gates remain outstanding.

### Current implementation work

- Windows runtime now wires the V2 SQLite approval store and DPAPI key provider into the coordinator and runs conservative incomplete-attempt recovery at startup.
- FastAPI has a separate `/v2/desktop/tasks` family for proposals, pending/list/status, native challenge, native decision, and action execution. `/v2/` is covered by configured API-key middleware. V1 operations remain on their existing routes and V1 service methods reject V2 plans.
- V1 and V2 pending/owned list methods now filter by digest scheme so V1 tray/API flows cannot present V2 work as V1; the pending proposal cap still counts both schemes together.
- Tauri has a separate tray-only V2 review flow. It requests a V2 challenge, verifies the backend session-key signature, displays the resolver-provided target identity and exact intent in a native dialog, signs the explicit decision with the per-launch approval session, records it, and requests supervised execution after approval.
- The desktop task panel now creates/lists V2 proposals and displays the nested V2 title selector.

### M8.4 required completion gates

1. Add strict route and service tests for duplicate-key/raw JSON parsing, exact request schemas, API authentication, local Windows SID identity, V1/V2 separation, challenge expiry, denial, replay, mismatched identity, and owned status/attempt retrieval.
2. Add Rust tests for V2 bundle/proof envelope validation and exercise the actual private tray/native dialog path; webview code MUST NOT be able to sign approval decisions.
3. Prove decision HMAC, approval-binding digest, and one-time challenge consumption remain distinct and bind the same task/action/target identity. Verify execution cannot occur before a stored approved decision.
4. Test restart recovery for all three attempt lifecycle states and show that consumed approvals are never restored. The runtime startup recovery path MUST retain conservative outcome classification.
5. Run relevant V1 server regressions, new V2 route tests, approval and coordinator suites, full Linux regression, then sequential native Windows tests and Tauri Windows build/integration tests.
6. Complete a real Windows Tauri flow: proposal → trusted target resolution → native identity display and user decision → supervised worker execution → separately sourced observer → expected-effect verification → persisted terminal status shown to the user. Also demonstrate denial, replay, expiry, target mismatch, and interrupted execution.

### M8.4 validation checkpoint — 2026-12-17

Passed on the current checkout:

- Linux `tests/jarvis_core`: **228 passed, 37 skipped, 92 subtests passed** (final run after list separation).
- Windows Python 3.13.17 V2 coordinator integration: **5 passed**.
- Windows FastAPI integration: **21 passed** (8 existing FastAPI lifecycle deprecation warnings).
- Windows `tests/jarvis_core`: **262 passed, 2 skipped, 97 subtests passed**.
- Windows Tauri frontend `npm run build:tauri`: TypeScript and Vite build succeeded.
- Windows `cargo check --offline` for Tauri: succeeded.
- Windows Tauri Rust unit tests: **65 passed, 0 failed** (including V2 digest envelope scheme/domain rejection).
- Final focused Windows rerun after V1/V2 list separation: service integration **10 passed**, server integration **21 passed**, coordinator integration **5 passed**.
- Linux focused V2 service/server/coordinator rerun after list separation: **36 passed**; final Linux Jarvis Core rerun: **228 passed, 37 skipped, 92 subtests passed**.

The separate Linux `tests/server/test_auth_middleware.py` command did not complete within 45 seconds in this environment (pytest `TestClient` did not return). Route-level V1/V2 middleware coverage in `tests/server/test_jarvis_integration.py` completed on both Windows and Linux; do not count the stalled standalone file as passed.

The Tauri build/test and Python suites validate compilation, route/service lifecycle behavior, and mocked coordinator execution. **The actual interactive Tauri tray approval followed by the real supervised Windows worker and independent native observer has not been exercised.** M8.4 remains IN PROGRESS; do not claim end-to-end native acceptance or close the milestone until gate 6 and its denial/replay/expiry/mismatch/restart scenarios pass in a live desktop session.

Until every gate passes, state only the verified layer and environment. Mocked tests do not establish Windows UIA, Tauri dialog, worker, or observer end-to-end support. No new operations or registry entries are in scope.

## M8.5 Live Windows desktop acceptance — 2026-12-17

**Status: BLOCKED; live acceptance incomplete.** This checkpoint records one real Windows desktop startup and proposal attempt. It does not close M8.4 or M8.5.

### Demonstrated on native Windows

- The current Tauri frontend built successfully with the Windows `npm run build:tauri` path, and the Rust desktop binary built successfully using the Windows MSVC toolchain.
- The binary launched in the interactive Windows session. Running the backend from the WSL UNC checkout failed because its Windows `psutil` native extension could not load from the UNC-hosted virtual environment. A temporary NTFS mirror of the current source was then used; the original checkout was not modified by that workaround.
- First-run `uv sync` in the NTFS mirror compiled the actual `openjarvis_rust` extension. The actual FastAPI server then started; `GET /health` returned HTTP 200 with `{"status":"ok"}`.
- A real Notepad window was launched and its actual title/process identity was inspected using Windows UI Automation. Submitting that title through the Tauri `Jarvis Core desktop tasks` panel created a persisted `jarvis-jcs-sha256-v2` task. The backend returned its task, target, arguments, expected-effects, action, and task digest envelopes. The V2 pending route reported the proposal as eligible.
- The real Tauri tray command opened the native V2 task-selection dialog and displayed the proposed operation, exact selector, expected foreground effect, and task digest.

### Not demonstrated / current blocker

- The first tray review was opened before the proposal existed and displayed “There are no eligible pending JCS V2 tasks.” The later proposal was present in the backend pending list, but the stale modal remained stacked over the task-selection dialog. The native dialog was not safely advanced to obtain a fresh trusted target resolution, challenge, approval decision, or execution result in this session. This is an acceptance-harness sequencing issue observed during this attempt; it is not evidence that the application’s challenge flow is defective.
- Consequently, no real target identity was shown in an approval challenge; no native approval or denial was recorded; no supervised worker mutation or independent observer verification occurred; and no verified terminal result was displayed.
- Replay rejection, challenge expiry, identity mismatch, worker interruption, restart recovery, and persisted attempt-state behavior were not exercised live.
- No automated suites were rerun in this checkpoint. Prior Windows/Linux/Tauri suite results remain the M8.4 baseline above and are not new M8.5 evidence.
- Further Windows PowerShell inspection was blocked by the command approval service’s usage limit (review failure, not a safety rejection). Do not bypass that gate. The current Windows app/server process and temporary mirror may still be running and need to be cleanly stopped before another live run.

### Exact next milestone action

Resume M8.5 in an approved interactive Windows session with the local NTFS source mirror. First inspect whether the app and backend are healthy; reuse them if so, otherwise cleanly restart the existing binary. Submit the Notepad proposal first, confirm it appears in `/v2/desktop/tasks/pending`, and only then open the tray review command. Verify the trusted resolver identity and backend-signed challenge in the native approval dialog before approving. Continue through the supervised worker, independently sourced foreground observation, verification, and displayed persisted result. Run denial, replay, expiry, target mismatch, interruption/restart scenarios where the live interfaces permit, then run Windows Core, coordinator, service, server, and relevant Tauri tests sequentially. Record exact outputs and cleanup the temporary processes/mirror. Keep M8.5 BLOCKED until the complete live success path and required security/recovery results have evidence.

### M8.5 resume checkpoint — 2026-12-17

**Status: BLOCKED; Windows live session is not reachable from this continuation.** Do not infer that prior processes exited: the earlier checkpoint last observed Tauri PID `8356`, backend/uv process IDs `13660`, `11200`, `7944`, and `3956`, and temporary NTFS mirror `C:\Users\PC\AppData\Local\Temp\OpenJarvis-M85-acceptance-2eebb3e9be7e4b8ab0976a69db57d473`. These may have changed since that observation.

- The last known task ID is `task-5e8cc67130356a20fceda84ac85d1fcf`; the proposal came from the actual Tauri task panel and was reported as `proposed`, with scheme `jarvis-jcs-sha256-v2`. The prior live call to `/v2/desktop/tasks/pending` returned it as eligible. This continuation could not refresh the task/status: WSL `curl` to `127.0.0.1:8000` received connection refused, and the Windows command approval system remains unavailable. Do not treat the task as currently pending without rechecking through the running app/API.
- No tray reviewer was opened or native decision made during this continuation. No challenge, trusted resolver identity, approval proof, worker execution, independent observation, or terminal result was produced. Denial and replay rejection remain untested live.
- The frontend test `frontend/src/lib/jarvis-tasks.test.ts` had stale V1 endpoint expectations while the current task client calls V2 routes. Test-only expectations now match `/v2/desktop/tasks` and `/v2/desktop/tasks/{task_id}/status`, and an owner-scoped V2 list assertion was added. These tests have **not** run: this environment has no Linux Node executable, and invoking the Windows `npm` shim from WSL returned `WSL 1 is not supported` / `Could not determine Node.js install directory`. This is not a test pass and does not establish live frontend/API integration.
- No WebDriver dependencies or Tauri WebDriver plugin are configured in `frontend/package.json`, `frontend/src-tauri/Cargo.toml`, or `frontend/src-tauri/tauri.conf.json`. Tauri’s current WebDriver guidance recommends WebdriverIO with `@wdio/tauri-service`; it supports launching the real app and driving its webview on Windows. The default Windows route uses `tauri-driver` with a matching Edge WebDriver; the embedded provider requires a WebDriver plugin and capabilities in the app. See [Tauri WebDriver guidance](https://tauri.app/develop/tests/webdriver/) and [WebdriverIO Tauri service](https://webdriver.io/docs/wdio-tauri-service).
- A future WDIO suite can exercise the real task panel, its actual HTTP requests, pending/status refresh, and displayed result against a live backend. It must use the production backend and must not mock Tauri commands or API responses for acceptance. WebDriver controls the webview surface; it does not by itself prove the private native tray handler, OS approval dialog, user decision, DPAPI/SID binding, supervised worker, or independently sourced Windows observer. Keep those as native Windows UI Automation/manual gates. Do not add `browser.tauri.execute()` or IPC mocking to the security acceptance path.
- No WebDriver dependencies, plugin, or test suite were added in this continuation. The concrete independent automation improvement is limited to correcting/strengthening the existing mocked task-client unit test; it remains unexecuted pending a supported Node environment.

**Exact prerequisite to resume:** restore an approved interactive Windows PowerShell execution session (do not route around its approval/usage limits). First inspect whether the listed app/backend/mirror still exist; if so, re-query the task and pending route. If not, start the already-built app from the existing NTFS mirror, ensure its backend is healthy, create a fresh Notepad task through the Tauri panel, verify it is pending, and only then open the tray reviewer. Then run native approve→supervised execution→independent observation→displayed terminal status, followed by genuine denial and replay rejection. Run Windows Core, coordinator, service, server, relevant Tauri, and the corrected frontend tests sequentially in their supported environments. Keep M8.5 BLOCKED until those results are captured.

### M8.5 resume: approval-binding timestamp defect and execution boundary — 2026-12-17

**Status: BLOCKED; live acceptance and repeatable WebdriverIO integration remain incomplete.** This attempt found a concrete production defect before approval challenge creation. It did not produce an approval, worker dispatch, independent verification, or terminal success.

- **Native Windows evidence from the available interactive session:** the backend was healthy and the existing pending proposal was `task-5e8cc67130356a20fceda84ac85d1fcf`. The actual Windows UIA resolver found the real Notepad target, including HWND, PID, process creation time, executable, title, and class. The supervisor returned a resolved identity with a native handle token. The approval-binding builder then rejected `process_created_at_utc` because the resolver emitted `2026-12-17T18:30:25.914335+00:00`, while the binding contract requires UTC RFC 3339 ending in `Z`. The native review intent was consumed, but no challenge row or `v2_challenge_created` audit event was persisted. The tray dialog’s silent close therefore followed a demonstrated resolver-to-binding format mismatch; no approval decision or successful challenge occurred.
- **Focused defect correction:** `src/jarvis_core/adapters/windows_uia_core.py` now formats the shared process creation timestamp with a UTC `Z` suffix. The same helper feeds initial resolution and identity revalidation. `tests/jarvis_core/test_windows_uia_core.py` has a focused regression test for this format. It passed in the repository Python 3.13 Linux environment (`1 passed`), which verifies formatting only and is not Windows validation.
- **Windows verification still required:** a direct PowerShell invocation from this continuation failed with `WSL ERROR: UtilBindVsockAnyPort:317: socket failed 1`. The corrected files have not been copied to the NTFS mirror, no Windows process was restarted, and no Windows test was run after the correction. Do not assume the app/backend or pending proposal is still live. In an approved Windows session, recheck them, sync the source and test to the existing mirror, run the focused test with its existing Windows Python 3.13 environment, restart from that mirror, and verify a fresh real Tauri proposal creates and displays a signed challenge with the trusted `Z`-form identity before deciding approval.
- **No WebdriverIO harness was added:** the frontend has no WDIO packages/configuration. The external Windows provider or embedded provider must be exercised from the supported Windows/Node environment before dependencies are selected. The embedded provider also requires a Tauri WebDriver plugin/capability and needs a confirmed development-only boundary. WebDriver can automate real task-panel DOM and HTTP behavior; it cannot establish tray reviewer authenticity, native approval, DPAPI/SID enforcement, worker dispatch, or independent observation. No frontend tests ran in this attempt.
- **Not demonstrated:** challenge creation after the fix, native approval or denial, supervised execution, independent foreground observation, persisted/displayed verified terminal result, replay rejection, expiry, target mismatch, worker interruption/restart recovery, or any suite beyond the one focused Linux timestamp regression. M8.5 remains blocked.

**Next milestone action:** resume only through an approved native Windows interactive session. Inspect app/backend/mirror/task state first. Sync the two changed files into the mirror; run the timestamp regression in its existing Windows Python 3.13 environment; restart and verify a fresh real Tauri proposal creates a signed challenge. Complete native approval→supervised worker→independent observer→verified displayed result, then exercise denial and replay plus expiry/mismatch/interruption recovery where supported. Establish the minimum WDIO harness in the supported Windows Node environment against the actual app and backend, while keeping WDIO results separate from native security acceptance. Run the requested Windows suites sequentially and record exact results. Do not close M8.5 until the live success path and required security/recovery results are evidenced.

### M8.5 resume attempt — Windows interop unavailable — 2026-12-17

**Status: BLOCKED; no new native acceptance evidence.** Re-read this checkpoint, the task panel/client, Tauri config, and Rust dependencies before attempting to resume.

- The approved interactive Windows execution route was not reachable from this WSL command session. A direct invocation of the Windows PowerShell executable failed immediately with `WSL ERROR: UtilBindVsockAnyPort:317: socket failed 1`. Linux-side `GET http://127.0.0.1:8000/health` also failed with connection refused. Therefore app/backend, reviewer, proposal, and challenge state could not be refreshed; do not infer prior process state.
- No Windows command was retried through another mechanism, no approval gate was bypassed, and no file was copied into or process restarted from the NTFS mirror. The timestamp correction remains unverified on native Windows; the earlier single Linux regression pass is the only test evidence for that correction.
- WDIO assessment: the frontend still has no `@wdio/cli`, `@wdio/tauri-service`, configuration, or Tauri WebDriver plugin. The available Linux Node is `v22.21.1`, below this frontend’s declared `>=22.22` engine, and there is no Linux npm executable. The Windows npm shim requires WSL interop, which failed. No WDIO harness or dependencies were added because a supported package installation/lockfile update and executable verification were unavailable. Current Tauri/WebdriverIO guidance describes embedded WebDriver as requiring `tauri-plugin-wdio-webdriver`; the external Windows provider can manage Edge WebDriver but still requires the supported Windows Node installation. Neither provider is currently configured. See [Tauri WebDriver documentation](https://tauri.app/develop/tests/webdriver/) and [WebdriverIO Tauri service documentation](https://webdriver.io/docs/wdio-tauri-service).
- **Not run in this attempt:** frontend suite, WDIO suite, Windows Core/coordinator/service/server suites, or Rust tests. No native proposal submission, challenge signature/identity review, approval/denial, worker dispatch, independent observation, terminal verification, replay, expiry, mismatch, interruption, or restart recovery was exercised.

**Exact next prerequisite:** start/resume the approved interactive Windows environment (or provide its approved command execution session) and use its existing supported Node/npm and Python 3.13 environments. First inspect app/backend/mirror/proposal health; then sync and verify the timestamp fix, continue native acceptance, and add/run WDIO with lockfile changes using the selected embedded development-only or external provider. Keep M8.5 open until native execution and observer evidence, security/recovery outcomes, and the sequential regression results are recorded.

### M8.5 continuation — Linux regression and WDIO feasibility — 2026-12-17

**Status: BLOCKED; native Windows acceptance and WDIO implementation are incomplete.** At this checkpoint, the working tree was clean at HEAD `c99fb26`; the timestamp correction and its regression test are present in the current committed source.

- **Native Windows:** direct launch of the known PowerShell executable still fails from this WSL session with `WSL ERROR: UtilBindVsockAnyPort:317: socket failed 1`. Linux-side `GET http://127.0.0.1:8000/health` returned connection refused. Current Windows app/backend/mirror/proposal/challenge state is unknown. No native action was taken and no approval path was bypassed.
- **Python/Linux tests:** existing Python 3.13.18 venv / pytest 9.2.0, `tests/jarvis_core`: **229 passed, 37 skipped** in 16.06 seconds. This includes the timestamp-format regression and V2 coordinator/service tests. Skips are platform-gated and do not establish native Windows behavior. `tests/server/test_jarvis_integration.py`: **21 passed**, with 8 FastAPI lifecycle deprecation warnings.
- **Frontend:** available Linux Node is `v22.21.1`, while `frontend/package.json` requires `>=22.22`; no Linux npm executable is available. Directly running the already-installed Vitest entry point failed at startup because the checkout’s `node_modules` lacks the Linux Rolldown binding `@rolldown/binding-wasm32-wasi`. No frontend test passed in this run. Do not remove the lockfile/node_modules or reinstall through an unsupported environment to work around this.
- **Rust/Tauri tests:** `cargo test --offline --lib` could not resolve uncached crate `cookie`, required by locked Tauri `2.12.2`; the run exited before compiling tests. No network retry was made. No Tauri build or native Windows tests ran.
- **WDIO architecture assessment:** current `tauri-plugin-wdio-webdriver` is appropriate for embedded WebDriver on Tauri v2 and enables Windows/Linux/macOS without external driver installation. Registering it must be behind a dedicated test feature, additionally rejected in non-debug/release compilation, and loaded only by a dedicated E2E Tauri config/capability. The default production capabilities must not include `wdio-webdriver:default`. The separate `tauri-plugin-wdio` execute/log bridge is not necessary for DOM-driven task-panel tests and would grant additional JavaScript execution/log access; do not add it unless a narrowly scoped need is demonstrated. Use WebDriver DOM interactions and the real backend HTTP routes, with service-supported frontend/backend log capture only if that requires the additional plugin's security review. Keep shell, filesystem, worker, approval signing, and execution controls inaccessible through test permissions. A browser-mode frontend suite can provide fast isolated renderer coverage, but it cannot replace the real Tauri/backend integration suite or native security acceptance. These findings are design assessment only; no WDIO dependency, plugin, config, or spec was added because the supported npm/package-lock and Rust dependency workflows are unavailable here. See [Tauri WebDriver documentation](https://v2.tauri.app/develop/tests/webdriver/), [WebdriverIO Tauri service](https://webdriver.io/docs/wdio-tauri-service), and [WebdriverIO plugin setup](https://webdriver.io/docs/desktop-testing/tauri/plugin-setup).
- **Not demonstrated:** WDIO launch/panel/proposal/list/status/error tests, live V2 proposal/challenge state, native approval or denial, supervised worker dispatch, independent Windows observer verification, terminal result display, replay/expiry/target mismatch/interruption/restart scenarios, or any Tauri Rust/Windows test results.

**Exact next milestone:** resume in the approved interactive Windows environment using its compatible Node/npm and Windows Python 3.13. Recheck mirror/app/backend/task state; run the timestamp regression natively and verify challenge creation. Then install WDIO dependencies and update the lockfile using the supported package manager, add only a feature-gated embedded WebDriver plugin and E2E-only capability/config, and test the actual Tauri panel against the real V2 backend. Run sequential Windows Core/coordinator/service/server/Tauri suites, then complete genuine native approval→worker→independent observer→verified result and the required denial/replay/expiry/mismatch/recovery cases. M8.5 remains open until those gates are evidenced.

### M8.5 continuation — isolated WDIO infrastructure — 2026-12-18

**Status: WDIO harness implemented; Tauri E2E and native acceptance remain blocked.** This adds internal QA infrastructure for the actual Tauri task panel. It does not close M8.5 or establish native Windows approval/execution.

- Pinned `@wdio/cli`, local runner, Mocha framework, globals, spec reporter, `@wdio/tauri-service`, and its log plugin to compatible 9.31.x / 1.5.1 versions. Added optional Rust `tauri-plugin-wdio` and `tauri-plugin-wdio-webdriver` 1.5.1 dependencies behind the `wdio` Cargo feature. Default features do not enable WDIO; Rust rejects a `wdio` build when `debug_assertions` is disabled.
- WDIO lives under `frontend/e2e/`, uses the embedded loopback provider, a debug-only build command, a separate Tauri config overlay, a separate `wdio` capability, and a separate ignored `dist-wdio` frontend output directory. Production config keeps `withGlobalTauri: false` and only the `default` capability. WDIO capability permissions are limited to frontend log forwarding and embedded WebDriver; no execute, shell, filesystem, worker, approval-signing, or action-execution permission is added. E2E tests use DOM/WebDriver and real local backend requests; they do not use command mocks or an approval/execution bridge. The V2 proposal scenario is Windows-only and requires `OPENJARVIS_WDIO_WINDOW_TITLE`. Tauri's docs describe the embedded provider and platform support; these do not prove OpenJarvis native support ([Tauri WebDriver](https://v2.tauri.app/develop/tests/webdriver/), [WDIO plugin setup](https://webdriver.io/docs/desktop-testing/tauri/plugin-setup)).
- Added isolated component tests for truthful loading, empty, error, proposal refresh, and task/action/attempt status rendering. These are mocked renderer tests and are not native security acceptance.
- **Run in this Linux environment (Node 22.23.4 / npm 11.19.0 temporary toolchain):** frontend Vitest **29 files / 169 tests passed**; production frontend build **passed** with existing large-chunk and analytics dynamic-import warnings; isolated WDIO frontend built to `dist-wdio`; `check:tauri:wdio-isolation` **passed**, confirming the normal Cargo graph excludes both plugins, production Tauri config/capability excludes WDIO, production frontend lacks the checked WDIO markers, and the WDIO frontend includes its test bridge marker. WDIO config, spec, build helpers, and isolation checker passed `node --check`; WDIO CLI reports **9.31.9**. `cargo metadata --no-deps --locked --offline` passed, and Cargo dependency-graph inspection confirmed default excludes the plugins while `--features wdio` includes both.
- **Not built or run:** the WDIO-enabled native binary and WDIO tests. `npm run test:e2e:build` built the E2E frontend, then Linux Cargo stopped in `libdbus-sys` because `pkg-config` and `dbus-1` development files are unavailable. Installing system packages was not permitted in this environment. Tauri lists Linux native packages as build prerequisites ([Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)). No Rust release binary was built; plugin exclusion has static Cargo/config checks and frontend bundle evidence, not a completed release-binary inspection.
- **Python regression suites not rerun in this environment:** system Python 3.12.3 has no pytest, while the repository `.venv` contains Windows `Scripts` rather than a Linux `bin/python`; its Windows interpreter is subject to the same unavailable WSL interop. No environment was recreated or dependencies installed. The prior Linux suite counts above are historical evidence, not a rerun for this checkpoint.
- **Native Windows remains blocked:** one direct PowerShell interop health check failed with `WSL ERROR: UtilBindVsockAnyPort:317: socket failed 1`. No app/backend state was inspected, and no native proposal, approval/denial, supervised worker, independent observation, replay, expiry, mismatch, or recovery scenario ran. Resume only in the approved interactive Windows session; do not route around its execution gate.
- **Dependency install note:** WDIO npm dependencies were installed using `--ignore-scripts` because the repository's strict npm `allowScripts` policy blocks dependency lifecycle scripts. No install scripts were run. npm reported 31 dependency advisories (16 moderate, 15 high); no automated upgrades were applied.

**Next milestone:** provide the approved Windows interactive session and a supported native Linux build environment (or use an already-supported Windows/macOS builder). Build and execute the debug WDIO app against the real backend. Then complete native approval → supervised worker → independent observation → verified terminal result, with denial/replay and recovery evidence, in Windows. M8.5 remains open; multi-action execution is still a later product milestone.

### Windows credential ACL synchronization and validation — 2026-12-19

**Status: validated on native Windows.** The Windows mirror at `/mnt/c/Users/PC/OpenJarvis` resolves to `/mnt/d/Dev/OpenJarvis`. The three files from commit `6a9e8d0` (`src/openjarvis/core/credentials.py`, `src/openjarvis/security/file_utils.py`, and `tests/core/test_credentials.py`) were already byte-identical between the Linux and Windows checkouts, so no copy or overwrite was needed. Windows source searches confirmed the ACL helpers and both inheritance/secure-temp tests are present. The legacy `assert mode == "0o600"` remains inside the platform-specific test logic; Windows validation now uses the ACL path rather than assuming POSIX mode bits.

- Focused Windows Python test: `tests/core/test_credentials.py` — **27 passed**.
- Full Windows core suite: `tests/core` — **336 passed, 2 skipped**.
- Both suites ran sequentially with the existing `C:\Users\PC\OpenJarvis\.venv\Scripts\python.exe`. The first ordinary WSL executable launch failed with `UtilBindVsockAnyPort`; the specific PowerShell test launch was then approved and succeeded. No unrelated Windows-side files were copied or changed by the synchronization step.

This closes the reported credential-test source-sync blocker. It does not establish M8.5 desktop approval/execution acceptance, which remains separately blocked on the live native Jarvis task lifecycle.

### M8.5 continuation — Windows checkout is not the V2 source line — 2026-12-19

**Status: BLOCKED before native task acceptance.** The relocated distro is registered as WSL2 `Ubuntu-24.04`, and `D:\WSL\Ubuntu-24.04\ext4.vhdx` exists; the Linux repository is accessible at `/home/raahimunix/.openjarvis/src`, and the D: Windows repository path is accessible. The historical M8.5 temporary acceptance mirror is absent.

- Linux source HEAD is `68c323f`; Windows `D:\Dev\OpenJarvis` HEAD is `a626c1b`. They have diverged (24 commits unique to the Windows line and 58 unique to the Linux line), and the Windows worktree contains extensive local modifications. Do not copy/replace the repository or merge/reset that worktree as part of this checkpoint.
- The Windows checkout does not contain the current V2 task panel, `frontend/e2e` harness, `build:tauri:wdio` script, or the current V2 backend routes. The release binary present at `D:\Dev\OpenJarvis\frontend\src-tauri\target\release\openjarvis-desktop.exe` is therefore not the V2 acceptance binary. The Windows WDIO build command failed immediately with `npm error Missing script: "build:tauri:wdio"`; no compilation or test run occurred.
- The old release binary was started to inspect its existing runtime. Its local `/health` returned `{"status":"ok"}`, while `/v2/desktop/tasks/pending` returned 404. The process was then closed gracefully; the local health endpoint stopped responding afterward. The existing Ollama service already had `qwen3.5:2b`; no model was downloaded. No V2 proposal, native approval, worker execution, or observer verification occurred.
- The source branch mismatch makes a narrow WDIO-only sync unsafe: the Windows Tauri source and backend do not share the current Linux V2 implementation, while many Windows files have independent local edits. The next required decision is to establish a Windows checkout aligned with the Linux V2 source line while preserving/backing up the current Windows worktree, or explicitly authorize a reviewed port/merge of the V2 changes into the Windows line. Until that is decided and performed safely, do not report Windows-native V2 validation.

M8.5 remains incomplete. Once source alignment is resolved, the next executable gates are the Windows WDIO debug build and real task-panel/backend tests, followed by fresh proposal → trusted target resolution → native human decision → supervised worker → independent observation → verified terminal result, then denial/replay/expiry/mismatch/recovery tests.
