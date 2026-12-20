---
name: openjarvis-reliability-engineering
description: Use for all OpenJarvis engineering work, including implementation, bug fixes, refactoring, testing, and integration. Diagnose failures across the user flow, fix their root cause, and validate real behavior without weakening security.
metadata:
  short-description: Reliability-first OpenJarvis engineering
---

# Reliability-First Engineering

Use this workflow for OpenJarvis engineering tasks. Read the repository-root `AGENTS.md` and authoritative root `roadmap.md` alongside the relevant implementation. Historical roadmaps are not current project state.

## Understand before changing

- Establish the user's expected behavior and the observed failure.
- Inspect relevant source, contracts, configuration, tests, and roadmap state. Reuse existing reports for navigation rather than indexing the entire repository without need.
- Trace the affected path from the user interaction to the reported result. Follow UI, IPC, API, backend, persistence, coordinator, worker, native execution, and observation boundaries as applicable.
- Identify state ownership, lifecycle transitions, error mapping, cleanup, cancellation, restart/recovery, and concurrency behavior.
- Look for duplicate implementations, stale state, ordering/race issues, replay paths, and hidden assumptions. Search existing project abstractions and dependency capabilities before adding code.
- State the likely cause with supporting evidence before editing. If new evidence disagrees, update the diagnosis.

## Prefer established components

Use framework and platform APIs or existing dependencies when they adequately solve the problem. Prefer existing Tauri dialog/menu/window lifecycle APIs, established Python/Rust libraries, and OpenJarvis abstractions over custom implementations of common behavior.

For dialogs, prefer established components and explicit typed outcomes. For stateful workflows, use explicit states and transitions instead of ambiguous booleans or overlapping handlers. For server startup, verify socket ownership, process identity, health, and coordinated port discovery; use dynamic ports only when the actual failure is a bind conflict and every client can receive the selected address safely.

Do not add dependencies automatically. Before proposing one, check whether the standard library or current dependencies suffice; verify OS and toolchain compatibility, deployment model, licensing, security, size, maintenance, and whether it materially reduces complexity or defect risk.

## Validate complete behavior

Choose the relevant layers:

1. Unit tests for validation, local logic, and state transitions.
2. Integration tests for APIs, IPC, persistence, and process lifecycle.
3. Native platform tests for Windows/macOS-specific behavior.
4. End-to-end or manual acceptance for the actual user flow when automation cannot faithfully cover it.

For user-facing workflows, cover success, stale or invalid state, missing targets, empty queues, cancellation/dismissal, repeated and concurrent invocation where relevant, restart/recovery, boundary errors, cleanup/reopening, and truthful user-visible feedback. Do not stop at unit tests when the reported failure occurred in the running application.

Run focused tests first, then relevant integration/native suites. Build and launch the actual application when the acceptance criterion requires it. Distinguish mocks, source checks, builds, native tests, and manual interaction. Do not report unexecuted checks as passing or call an end-to-end flow reliable based on isolated tests.

If the environment blocks a check, report the exact limitation and continue with valid independent checks. Reassess a failing execution path instead of repeatedly retrying the same broken command.

## Fix the defect category

Correct the shared cause when one incident demonstrates a reusable weakness: dialog result semantics, process ownership and stale-registration recovery, expected API error mapping, stable task selection, or explicit lifecycle state transitions. Keep the fix proportional to demonstrated evidence; do not build a generalized framework unless the defect requires it.

Implement the smallest complete root-cause fix and focused regression prevention. Do not:

- Apply speculative fixes or hide failures with silent fallback, swallowed errors, or unnecessary retries that can duplicate actions.
- Bypass approval, authentication, identity, task-digest, or execution safeguards.
- Weaken security assertions or production behavior to make tests pass.
- Rewrite unrelated architecture or add infrastructure that does not unblock the user's objective.
- Spend the task on repeated audits that do not change the next engineering decision.

## Efficient execution

1. Read `AGENTS.md`, this skill, and the authoritative roadmap.
2. Confirm expected behavior and evidence for the failure.
3. Inspect the narrow source paths and existing architecture.
4. Identify root cause and affected boundaries.
5. Select the simplest robust fix using established components.
6. Implement the fix and regression tests.
7. Run focused tests, then relevant integration and native tests.
8. Build/launch the application when needed and validate user-visible behavior, or state the exact remaining manual gate.
9. Update the roadmap with demonstrated outcomes and blockers.
10. Report the cause, fix, observed validation, remaining limitations, and exact next action.
