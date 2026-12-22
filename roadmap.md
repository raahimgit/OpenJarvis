# Canonical engineering roadmap

This repository-root file is the single authoritative engineering execution roadmap. `src/roadmap.md` is archived history; `docs/development/roadmap.md` describes broader product workstreams and is not a milestone status tracker.

## Current execution status — 2026-12-21

- **Deterministic Documents `.txt` routing, stale-proposal dismissal, and repeatable Windows release script — reconciled onto `main` (`233aee6`); native Windows acceptance & packaged release run pending.**
  - **Document task routing gap:** `interpret_v2_desktop_instruction()` (`src/openjarvis/server/routes.py`) previously routed `Create a text document named JarvisAcceptance.txt in my Documents folder containing: ...` through the small local LLM (`qwen3.5:2b`), which took ~48.5s and returned `unsupported_desktop_task` when its strict JSON output did not match. Added `_parse_deterministic_notepad_create_save()` so unambiguous Documents `.txt` create-and-save requests deterministically build the exact 4-step `notepad_create_save` proposal without calling the LLM, while rejecting path traversal/separators and unsupported side effects (`close`/`exit`/`quit`/`email`/`upload`/`delete`/`overwrite`). Still flows through `propose_v2_notepad_create_save()`, native review, supervised worker, and independent SHA-256 verification.
  - **Stale proposal handling:** Added `JarvisTaskService.cancel_v2_proposal()` (`src/openjarvis/integrations/jarvis_core.py`) and `POST /v2/desktop/tasks/{task_id}/cancel` (`routes.py`) allowing only `PROPOSED` V2 tasks to transition to `CANCELLED` via `coordinator.cancel_task()` (preserving audit trail and replay protection). Updated `JarvisTaskPanel.tsx` / `jarvis-tasks.ts` with `Dismiss proposal` and explicit `Expired proposal` state disabling `Review and authorize` when `expires_at_utc` is in the past.
  - **Repeatable Windows release workflow (Stage 2 hardened):** Hardened `scripts/release_windows.ps1` to default `ReleaseRoot` to `<SourceRoot>\release\` (gitignored and excluded from packaging), validate `origin` (`raahimgit/OpenJarvis`) and branch `main` (refusing detached HEAD or dirty tree unless `-AllowDirty` is passed), write full SHA/branch/origin/dirty/backend-hash metadata into `manifest.json`, keep each `release\builds\<release-id>\` immutable, and atomically promote `release\latest\` with `latest.prev\` rollback only after all gates pass.
  - **Observed Linux validation (pre-reconciliation on M85):** `compileall` + `tests/server/test_jarvis_integration.py`: `38 passed, 9 warnings in 33.82s`.
- **Main-panel native review error masking — fixed in source; Windows rebuild & live acceptance pending.** Tracing `Review and authorize` through `JarvisTaskPanel.tsx` → `reviewDesktopTask` → `review_v2_task_from_ui` → `run_v2_desktop_review` → `review_pending_v2_desktop_task_inner` revealed two UI defects: (1) Tauri v2 `invoke()` rejects with a plain `string` when Rust returns `Result<(), String>`, so `e instanceof Error ? e.message : 'Native task review could not continue.'` discarded every real native/backend error (e.g., HTTP 409 `Target resolution failed (target_not_found)` for the stale `*P4Step3OK - Notepad` task, missing approval session, or backend ownership errors); (2) the 3-second `refresh()` interval unconditionally called `setError('')`, wiping out review/proposal errors. `JarvisTaskPanel.tsx` now extracts string/`Error`/`{ message }` details via `errorMessage()` and separates `loadError` from `actionError` so background polling preserves action errors. Added a regression test in `JarvisTaskPanel.test.tsx` rejecting with a raw Tauri-style string and advancing timers past the 3s refresh. Confirmed `C:\Users\PC\Documents\JarvisAcceptance.txt` does not exist yet and `frontend/dist/` contains no `sw.js` or `manifest.webmanifest`. No native Windows frontend test run, rebuild, release-script execution, or live `JarvisAcceptance.txt` approval/execution has been executed from this WSL shell yet; M8.5 remains open until verified on native Windows.

## Current execution status — 2026-12-20

- **Stale Tauri frontend — root cause narrowed and fix prepared.** The user confirmed the running process is the new D:\Dev\OpenJarvis-M85-acceptance executable. Its compiled dist bundle contains the V2 Review and authorize UI and /v2/desktop/tasks/interpret, and does not contain the old tray-only copy, while the screenshot still renders the old interface. That build also generated a PWA service worker (sw.js/registerSW.js) for the persistent Tauri WebView origin. The Tauri build now uses a separate Vite mode without PWA registration; native startup unregisters an existing same-origin OpenJarvis worker and removes only Workbox caches before reloading once. A build-output assertion checks the V2 UI is present and PWA files/retired copy are absent. Linux cargo fmt --check and the 36 server integration tests pass. Rust test execution remains blocked by missing Linux pkg-config/dbus-1 development files; no Windows rebuild or post-cleanup UI run has occurred.
- **Acceptance request binding — fixed and Linux-tested; Windows deployment still blocked.** The exact user phrasing “Create a text document named … in my Documents folder containing: …” was rejected because the planner required the literal word “save.” The interpreter now accepts explicit creation of a named .txt in Documents, requires the model-returned filename to match the user's named file, and requires text after an explicit containing: marker to match exactly. It still rejects close/exit requests and unsupported step lists. The model integration suite passes 36 tests, including exact acceptance wording and model-invented filename/content rejection. Coordinator and no-overwrite focused tests pass 6 tests. The active Linux source is at 0fddeaa; D:\Dev\OpenJarvis-M85 is at 68c323f and its interpreter still supports exact-title activation only. The installed workflow cannot be updated or exercised from this session: Windows PowerShell process launch via WSL continues to fail with UtilBindVsockAnyPort:317: socket failed 1. No Windows build, native approval, file creation, or independent Windows observation is claimed.

- **Desktop request misrouting — corrected in source; Windows artifact is demonstrably stale.** The user's installed screenshot still shows the retired `Chat does not execute desktop tasks. Review proposals from the native tray menu.` copy and has no current main-panel `Review and authorize` controls; that exact copy is absent from current frontend source, so the installed UI is not built from the present source. Its response also came from ordinary chat for an explicit action request. Current backend source allowed the model to override action intent as `conversation`, and allowed model-inferred window activation targets. The planner now preserves explicit action intent, accepts activation only for deterministic exact-title requests, accepts a Notepad create/save request only when its named `.txt` and supported Documents destination are explicit, binds model output to explicit user filename/content, and rejects a requested close because no close operation is registered. Unsupported requests receive a task-specific clear message rather than a fabricated “no OS access” claim or a misleading activation proposal. Regression tests cover model misclassification to conversation, invented activation target, unsupported close/no-save flow, the supported Notepad save path, exact create-in-Documents wording, and rejection of model-invented filename/content. `tests/server/test_jarvis_integration.py`: 36 passed; Python compileall and `git diff --check` passed. These Linux tests do not validate Windows UIA. Current registered native operations remain exact-title `ui.window_activate` and the scoped `notepad.create_and_save`; arbitrary UIA typing/closing is not implemented. The corrected source has not yet been included in a successful GitHub artifact or run on Windows. Do not ask the user to retest until the workflow artifact visibly contains the current panel and passes packaged-source startup checks.
- **Windows artifact/backend source mismatch — package fixed again after user-reproduced Hatch failure; Windows verification pending.** The first source archive omitted Hatch's explicit `force-include` inputs. The user reproduced the exact failure: `uv sync` raised `FileNotFoundError: Forced include not found: ...\src\scripts\install`. The workflow now includes every forced-include source (`scripts/install`, `deploy/windows`, `configs/openjarvis/examples`, the Claude Code runner files, and the WhatsApp bridge) along with Python/Rust sources and metadata. Before upload, CI checks each required input exists in the extracted sibling `src/` tree and runs the same locked `uv sync --extra desktop --extra inference-cloud --extra inference-google --group desktop-native --inexact` command used by desktop startup from that extracted tree. It captures the sync log into the artifact evidence and triggers on the added packaging-input paths. Local workflow parsing and archive-content checks pass; archive inputs total about 11.6 MB uncompressed. No GitHub rerun, packaged Windows `uv sync`, or desktop launch has yet verified this correction. Startup reports the selected source directory on API validation failure. The route mismatch is established; port conflict is not.
- **Windows desktop CI Node and npm install-script gates — fixes prepared, validation pending.** Run `50625545802` stopped at `npm ci`: workflow Node `22.22.1` was below the locked transitive `@wdio/logger@9.33.1` minimum `22.23.4`. The workflow now selects Node `22.23.4`; the next run installed that version and passed the Windows Python step (40 passed), then `npm ci` stopped because npm 11 strict install-script policy found three unreviewed packages. `frontend/package.json` now allows only locked `esbuild@0.28.2` (needed by frontend build) and explicitly denies install scripts for `edgedriver@6.3.1` and `geckodriver@6.1.1` (the WDIO config uses the embedded Tauri driver provider, not these external browser drivers). Existing script policy remains strict; no blanket bypass or lockfile change was made. Manifest/lockfile consistency and workflow syntax are checked locally. Local `npm --version` cannot execute the Windows Node installation from this WSL shell (`WSL 1 is not supported`), so no local `npm ci` result is claimed. Rerun GitHub Actions and inspect the resulting build/test artifact before using it to test the Windows desktop.
- **Backend daemon registration recovery — implemented and Linux-validated.** Startup could bind its listener successfully and then exit because the PID registry still named an old process that remained alive while unwinding but no longer owned the advertised listening socket. Registration now reclaims only a ready stale record whose process is positively confirmed not to own that port; a live owner or unavailable ownership evidence still fails closed. The registry cleanup is scoped to the stale PID and does not terminate a process. Regression coverage: `tests/cli/test_daemon_state.py` plus `tests/cli/test_gui_lifecycle.py`: 58 passed; `git diff --check` and Python compileall passed. Server/coordinator/native-approval integration set: 62 passed, 1 skipped. Live Uvicorn bind/startup tests could not be run in this restricted Linux environment because socket creation is denied (`PermissionError: Operation not permitted`); native Windows startup and desktop acceptance remain unverified.
- **Native review error propagation — implemented, frontend test added but unrun.** The task-panel Tauri command previously returned success after invoking a wrapper that swallowed review errors (the tray still showed a native dialog). The panel now calls the shared guarded review runner directly, so backend challenge failures, stale task errors, and concurrent-review rejection propagate through `invoke` into the panel's existing visible error state. Tray review retains its native error dialog. Added a focused UI regression test. Linux Node/npm are unavailable (`node: command not found`), so that test has not run. Rust formatting passes; offline Tauri compile/test remains blocked by missing system `pkg-config` and `dbus-1` development files. No native Windows build or interaction is claimed.
- **Execution-chain status:** the production Chat handler submits text to `/v2/desktop/tasks/interpret`; the backend planner validates a bounded supported plan and persists a V2 proposal through `JarvisTaskService`. The Desktop Tasks panel refreshes persisted task/action/attempt status and invokes the existing `review_v2_task_from_ui` Tauri command for the selected task ID. That native flow obtains and verifies the existing signed approval challenge/decision, then calls the existing V2 execution route; coordinator dispatches to the supervised worker and independently observes expected effects. The UI polls persisted status every three seconds. No separate tray-only requirement is imposed by the panel. This is source and component-test evidence only; there is still no observed Windows run of native approval → worker execution → independent verification → terminal UI result.
- **Next action, in the required order:** run the updated backend and desktop app in the current Windows checkout, submit a fresh supported task through Chat or Desktop Tasks, approve it through the main app's native review action, and capture the persisted independently verified result. Then exercise denial/replay/expiry/target mismatch/interruption recovery. Do not expand the planner until this real task succeeds. Windows interop is unavailable in this session, so do not claim M8.5 acceptance.

- **Real UI task workflow — implementation in progress, Windows acceptance blocked.** The production Chat interpreter now uses the configured model to distinguish conversation from a bounded Notepad create/save request, validates an exact four-step plan, and creates a normal persisted V2 proposal. Desktop Tasks presents the exact destination/text, required high-risk review, action status, and a main-window `Review and authorize` action. Its V2 task list sorts newest-first, matching the native review queue so stale proposals do not hide the latest request. A narrowly scoped `notepad.create_and_save@1.0` operation writes a new `.txt` directly under the Windows Documents known folder through the supervised Notepad worker, binds the output path/content hash/parent identity into the existing signed approval lifecycle, refuses overwrite/reparse escapes, checks target identity and the worker-local monotonic TTL immediately before saving, and independently reads/hashes the resulting file. The JCS V2 spec contains capability Amendment A1. This is **not a live-accepted feature**: no proposal was created, approved, dispatched, or verified in the running Windows app during this continuation.
- **Validation for the workflow change:** Linux Jarvis Core: 233 passed, 37 skipped, 92 subtests passed; focused JCS/observer/persistence/IPC tests: 33 passed, 3 skipped, 23 subtests passed; Notepad mutator tests: 4 passed, 1 skipped; FastAPI integration module: 30 passed. Added an isolated frontend regression for the exact Notepad plan and pending-approval display; it could not run because Node interop reports `WSL 1 is not supported`. `cargo fmt --check`, Python compileall, and `git diff --check` passed. The offline Tauri Rust test/build stopped at `libdbus-sys` because `pkg-config` and the system `dbus-1` development package are unavailable; no system packages were installed. Native Windows commands currently fail with `UtilBindVsockAnyPort:317: socket failed 1`, and access to inspect the Windows checkout status stalled. No native Tauri build, Windows tests, live approval, worker execution, or independent native observation is claimed.
- **Next product gate:** restore the approved Windows execution channel, inspect the existing `D:\Dev\OpenJarvis-M85` changes before syncing only the reviewed files, gracefully close the old desktop process, build and launch the updated Windows application, then use Chat and Propose Task to submit and review the exact Notepad plan. Complete native approval → supervised save → independent file hash verification in the app; then test denial, replay, expiry, target mismatch, and interrupted execution. Until this happens, the user-facing workflow remains unaccepted.
- **Windows backend recovery and UI integration — implemented, not live-accepted.** The setup screen now offers `Retry backend` after startup failure without discarding the configured inference source. The native `start_backend` command stops any stale app-owned boot/child processes, resets visible status, and starts a fresh managed boot. Native Windows Rust tests: 70 passed; frontend: 30 files / 174 tests passed; production frontend build passed. The complete FastAPI integration module passed: 28 tests. The active desktop PID `21324` and `/health` (HTTP 200) were observed, but its live OpenAPI has no `/v2/desktop/tasks/interpret` route, confirming it predates the synchronized source. Release Tauri build failed only at replacing its locked executable (`Access is denied`, OS error 5); the current app was left running.
- **Earlier Chat/Desktop checkpoint — superseded by the current workflow status above.** At that checkpoint only exact-title activation could create a V2 proposal, and the Notepad save workflow was not in the registry. The prior acceptance still has no demonstrated native approval-to-worker-to-observer completion. M8.5 remains IN PROGRESS.

### Historical milestone snapshot — 2026-12-12

- **Phase 0 — PASSED.** Repository is writable. Codex ran under WSL2/Linux with Bash. Windows interop worked through approved execution while the regular sandbox remained `workspace-write`; PowerShell 5.1.26100.9818, Windows Python 3.13.17, pytest 9.2.0, and psutil 7.2.2 were verified. Linux pytest was restored in the existing venv; focused Linux suites passed: `test_jarvis_core.py` (28 passed) and `test_windows_ui_interaction.py` (5 passed, 2 skipped).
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

-x-

Current Objective:

**M8.5 — IN PROGRESS; native Windows approval and execution remain the gate.**

- The original `D:\Dev\OpenJarvis` checkout remains untouched. A separate clean native Windows checkout at `D:\Dev\OpenJarvis-M85` is aligned to source commit `68c323f`; the Linux repository remains on its current D:-backed WSL2 storage design. No reproducible build or runtime limitation requiring C: was found.
- The D: Windows checkout built both the WDIO-enabled debug app and the normal production Tauri executable. No Visual Studio workload change was needed; the existing MSVC toolchain compiled both builds.
- WDIO infrastructure fixes: the runner now lists the current spec explicitly (the former relative glob matched zero tests), its failure hook handles WDIO test-title shapes, and its isolated debug capability includes the service's execute permission. Production isolation check passed; WDIO remains absent from the default Cargo feature graph and production Tauri capabilities.
- Native Windows frontend unit suite: 29 files / 169 tests passed. Native default-feature Tauri Rust suite: 65 passed. Production Tauri build: passed. WDIO real-app smoke: 1 passed; proposal flow was intentionally skipped in that run.
- A separate WDIO run submitted a real V2 `ui.window_activate` proposal for the open Notepad window and observed the pending card in the desktop UI. The initial assertion expected internal state text `proposed`, while the UI correctly displays `Pending native review`; the assertion has been corrected to the user-visible state. That corrected proposal test has not yet been rerun. WDIO shutdown left a test-started backend process behind; the exact D: test processes were stopped before the production app was launched.
- Reviewer-flow repair: V2 proposals are now ordered newest-first (creation-time UTC, stable task-ID tie-break), selection summaries display state/created/expiry metadata, and selection is bound to the chosen task ID plus a validated matching V2 task-digest envelope. The signed challenge must match that exact envelope. A process-local review guard prevents overlapping tray sessions. Review errors, denial, cancel, Stop, and queue exhaustion now produce visible native feedback; no approval/execution semantics were relaxed.
- Live review diagnosis: task `task-5e8cc67130356a20fceda84ac85d1fcf` remains proposed and its action selector is exactly `*P4Step3OK - Notepad`; a read-only check found no live Notepad process and no persisted V2 approval challenge for the task. `authorize_v2_action` resolves the native target before persisting a challenge, and target resolution can raise `TargetResolutionError` (`RuntimeError`). The challenge route previously did not map that expected stale/missing/ambiguous-target rejection, resulting in generic HTTP 500. Exact Python traceback was not available from the running backend stderr buffer, so the root cause is classified as strongly supported by the stale task, absent target, source exception flow, and absence of challenge persistence—not as a captured traceback.
- Server correction: the V2 challenge endpoint now maps `TargetResolutionError` to HTTP 409 with its target failure category and message. It does not create or consume an approval challenge when target resolution fails. Added route tests for target-not-found, stale, and ambiguous cases.
- Native Windows validation after the route correction: focused challenge-route tests 4 passed; complete `tests/server/test_jarvis_integration.py` 24 passed (8 pre-existing FastAPI deprecation warnings). Earlier reviewer validation remains: focused service tests 11 passed; V2 coordinator integration 5 passed; complete `tests/jarvis_core` 261 passed, 6 skipped, 97 subtests passed; Tauri Rust suite 70 passed; Windows rustfmt and release-profile `cargo check` passed. Linux pytest was unavailable and Linux Tauri linking lacked pkg-config/DBus development files, so those were not counted as validation.
- The updated Tauri release was built and launched as PID 24124 before this Python route correction; that running backend therefore still has the old route behavior. No native approval, execution, or independent observation is claimed. Restart the app/backend normally to load the route correction before retesting.
- **Next action:** restart OpenJarvis normally, select the stale `*P4Step3OK - Notepad` proposal and verify it now reports target resolution conflict (409) without a challenge, then return to the newest eligible proposal targeting the currently open window and confirm the full signed plan dialog opens. Continue with native approve/deny and replay/expiry/mismatch/recovery acceptance; M8.5 remains open until supervised worker execution, independent observation, and terminal verification pass.

### Startup recovery — stale Windows server registration

- A later Windows launch reached Uvicorn startup and successfully bound `127.0.0.1:8000`, then exited while registering server state with `Another server is already registered (PID 3556)`. Windows inspection found no live process 3556 and no listener on port 8000 after exit. This is stale/reused PID bookkeeping, not a port bind conflict; dynamic port selection would not address this failure.
- `src/openjarvis/cli/daemon_cmd.py` now records Windows process creation-time identity and validates that identity when checking registered PIDs. Legacy PID-only registrations are adopted only after checking that the process command line is Jarvis `serve`, with identity rechecked after command inspection. Unreadable process identity remains fail-closed. Linux boot-ID/start-tick behavior is preserved.
- Added four Windows-specific identity regressions. Native Windows results: `test_daemon_identity.py -k windows_`: **4 passed**; `test_daemon_state.py`: **25 passed** after its synthetic-PID fixture was updated to supply deterministic Windows identities. The complete daemon identity module is not a valid Windows run because its Linux `/proc` identity cases are explicitly Linux-fixture tests; running it unfiltered on Windows produced 32 platform-fixture failures and 8 passes, not evidence of a production Windows failure. WSL-to-Windows interop still emits `UtilBindVsockAnyPort:317`; tests were run through the approved Windows PowerShell path.
- App relaunch after this change has not yet been demonstrated. **Next action:** fully exit OpenJarvis from its tray menu, then launch `D:\Dev\OpenJarvis-M85\frontend\src-tauri\target\release\openjarvis-desktop.exe` again. Confirm the API server reaches Ready and that `server.json` records the new live PID. Port 8000 remains fixed because the reported failure occurred after successful bind and the desktop client currently expects that endpoint.

Do not mark M8.5 complete based on builds, WDIO, API health, or proposal creation alone. The roadmap priority remains: one instruction reliably executed, then multiple instructions in one turn, personal Windows workflow validation, business/global reliability, then macOS.
   
