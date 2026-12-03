# **Jarvis Core Foundation v1 — Architecture Review**

**Verdict: good foundation, but not ready to implement unchanged.** The proposal gets the central boundary right: OpenJarvis should remain the agent and inference foundation, while Jarvis Core becomes the authority for task lifecycle, permissions, execution records, observation, and verification.

The strongest decision is this one: **an adapter reporting success must never be enough to mark an action verified.** Keep that rule non-negotiable.

However, I see several contract-level issues worth resolving before writing code. Some are small schema improvements; others affect safety, recovery, and whether the Windows and macOS adapters can genuinely remain interchangeable.

## **1. What the proposal gets right**

- **Separation of responsibilities:** OpenJarvis proposes and orchestrates; Jarvis Core controls the desktop-operation lifecycle.
- **Portable contracts:** the shared layer should describe *what* action is requested and *what evidence* proves its outcome—not how Windows or macOS performs it.
- **Explicit authorization:** approval should be tied to a specific operation and scope, not treated as blanket permission.
- **Independent verification:** execution, observation, and verification are separate stages.
- **Recovery awareness:** a timeout or cancellation does not prove that an action did not happen.

The OpenJarvis public architecture documentation supports the proposed integration direction: it describes a shared EventBus, trace collection, tool and agent registries, and a composable security layer. Its security documentation also makes clear that security scanning is opt-in/composable rather than a universal desktop-action authorization gate.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://github.com\&sz=32)

GitHub+1



## **2. Issues to resolve before implementation**

**1. Task lifecycle and action lifecycle are mixed together**

Critical

The proposal defines a task lifecycle, then gives actions a different state machine, but does not specify how action outcomes aggregate into the task outcome.

Consider a task with three actions: opening Notepad succeeds, entering text succeeds, and saving fails. Is the task `failed`, `unverified`, or partially completed?

**Recommendation:** define separate task and action state machines, and explicitly define task aggregation rules. A task should not become `verified` until every required action and expected effect has passed verification. Optional actions should be explicitly marked optional.

**2. Retry identity is underspecified**

Critical

The proposal says retries retain the same `action_id`, but it does not give each execution attempt its own durable identity. That makes it harder to distinguish the original attempt from a retry.

**Recommendation:** introduce an `AttemptRecord` or equivalent `attempt_id`. Keep the logical `action_id` stable, but give every attempt a new ID and its own start/end timestamps, adapter result, evidence, and failure. This also makes crash recovery and audit reconstruction much cleaner.

**3. Approval needs cryptographic-strength scope binding**

Critical

A `scope: dict[str, JSON]` and an `approved` outcome are not enough to prove that the user approved the exact action eventually executed.

**Recommendation:** bind the decision to a canonical action-plan digest, target identity, operation, arguments or their digest, expected effects, limits, and expiry. Record the approving principal and approval method. Any material change invalidates the approval. Do not allow an adapter or model to silently broaden the approved scope.

**4. Verification predicates need a controlled definition**

Critical

`predicate: str` is currently an arbitrary identifier with no specified registry, versioning, or trust boundary. If the model can invent a predicate or its parameters, it could define success so loosely that almost anything passes.

**Recommendation:** use a versioned, allowlisted predicate registry. Each predicate needs a documented input schema, evaluator identity/version, and deterministic outcome. The model may propose a predicate, but it must not create or redefine the trusted evaluator.

**5. Evidence references are too permissive**

High

`uri: str` could refer to arbitrary local paths, network locations, or mutable files. A hash helps detect modification, but only if the bytes are actually checked against it.

**Recommendation:** make evidence references opaque IDs resolved through a controlled evidence store. Include content hash, media/type, capture time, source identity, sensitivity classification, and retention metadata. Never automatically open or trust an arbitrary URI supplied by an adapter or application.

**6. Audit correlation is not audit durability**

High

`audit_id` and `trace_id` are useful correlation fields, but they do not guarantee that a durable audit record exists. The proposal correctly notes that OpenJarvis's audit logger currently subscribes to a subset of events.

**Recommendation:** give each lifecycle event its own `event_id`, retain `task_id`, `action_id`, `attempt_id`, and `trace_id` as correlation fields, and make durable persistence a prerequisite for reporting an operation as fully recorded. Consider a transactional outbox or equivalent mechanism so state changes cannot commit while their required audit events silently disappear.

## **3. Other important refinements**

| Area                 | What I would change                                                                                                                                                                  |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `TargetIdentity`     | Add adapter namespace and target-generation/freshness information. An opaque native handle must not be mistaken for a portable identity.                                             |
| `RiskClass`          | Add `UNKNOWN`. Unknown or unclassifiable risk should fail closed. Risk depends on data sensitivity and consequences, not just the operation name.                                    |
| `PermissionDecision` | Define revocation, expiry, one-time versus reusable approval, and what happens when the approving user is no longer authenticated.                                                   |
| `ExecutionResult`    | Distinguish adapter-reported effects from independently observed effects. The adapter's own report is not verification evidence by itself.                                           |
| `ObservationRecord`  | Include observation method, freshness, completeness, and whether the evidence is direct or derived.                                                                                  |
| `Failure`            | Separate execution failure, observation failure, verification failure, policy denial, and uncertain outcome. A failed verification is not automatically proof that execution failed. |
| Cancellation         | Record `cancellation_requested` separately from `cancelled`. The adapter may not be able to stop an already-running operation.                                                       |
| Timeouts             | A timed-out attempt should enter an uncertain/reconciliation state until observation establishes what happened.                                                                      |
| Partial tasks        | Define how required and optional actions, dependencies, and partial completion affect the overall task state.                                                                        |

One particularly important distinction: `failed`**&#x20;and&#x20;**`unverified`**&#x20;must not be interchangeable.**

- If a file was conclusively checked and its required content is absent, verification can fail.
- If the file cannot be inspected, verification is inconclusive and the result should be unverified.
- If the application reports an error but the requested effect may nevertheless have occurred, the action's outcome is uncertain until reconciled.

The Windows UI Automation model reinforces why target freshness and semantic operations matter: its control patterns expose specific capabilities such as invoking, toggling, and setting values, while newer Windows automation tooling explicitly handles ambiguous or stale targets as failures rather than acting on a potentially wrong element.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://learn.microsoft.com\&sz=32)

Microsoft Learn+1



## **4. The architecture I recommend**

I would retain the proposed module structure, with a few additions:

```
jarvis_core/
├── contracts/
│   ├── common.py
│   ├── task.py
│   ├── action.py
│   ├── target.py
│   ├── permission.py
│   ├── observation.py
│   ├── verification.py
│   ├── execution.py
│   └── attempt.py
│
├── ports/
│   ├── executor.py
│   ├── observer.py
│   ├── verifier.py
│   ├── approval.py
│   └── evidence_store.py
│
├── lifecycle/
│   ├── coordinator.py
│   ├── state_machine.py
│   ├── policy.py
│   └── recovery.py
│
├── audit/
│   ├── events.py
│   └── persistence.py
│
└── adapters/
    └── # Future platform implementations
```

The additional `attempt.py`, `evidence_store.py`, and `recovery.py` are important. They prevent execution history, evidence handling, and crash recovery from becoming afterthoughts.

### **Proposed execution lifecycle**

I would make the lifecycle explicit at both levels:

**Task lifecycle**

`PROPOSED`

`AUTHORIZED`

`EXECUTING`

`OBSERVING`

**VERIFIED**

All required effects proven

**UNVERIFIED**

Insufficient or uncertain evidence

**FAILED**

Definitive failure

Cancellation and expiration should be represented as explicit outcomes too. A task can also be partially completed, which needs a defined aggregation policy.

The action lifecycle should separately track:

`PROPOSED → AUTHORIZED → RUNNING → REPORTED_SUCCESS | REPORTED_FAILURE | OUTCOME_UNKNOWN`

Verification then evaluates the action's expected effects against independent observations.

This avoids pretending that every action follows one perfectly linear path. A process can crash after an application performs an action but before Jarvis records the result.

## **5. OpenJarvis integration: one important boundary**

I agree with the proposal's mapping, with one additional rule:

**Jarvis Core must be the only authority allowed to authorize and commit desktop actions.**

OpenJarvis agents can:

- Interpret user instructions.
- Plan a task.
- Propose actions.
- Request observations.
- Receive execution and verification results.

But they must not bypass Core and directly invoke a native desktop adapter.

The public OpenJarvis documentation describes its security guardrails as composable and its audit logger as an event subscriber. That is useful infrastructure, but it is not a substitute for a mandatory, fail-closed desktop authorization boundary.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://github.com\&sz=32)

GitHub+1



Also, the repository audit you supplied reports that the existing trace collector and event infrastructure can be reused. I would retain that integration, but avoid making OpenJarvis traces the authoritative store for Jarvis task state.

One caveat: the web documentation describes the public repository architecture; it does not independently prove that every detail matches your locally installed checkout. Your supplied local inspection remains the evidence for that checkout.

## **6. Test strategy — the tests I would make release blockers**

| Test                                     | Required result                                 |
| ---------------------------------------- | ----------------------------------------------- |
| Adapter reports success, effect absent   | Never verified                                  |
| Evidence unavailable                     | Unverified                                      |
| Evidence contradicts expected effect     | Failed, if absence is conclusive                |
| Target becomes stale                     | No action performed                             |
| Target matches multiple controls         | No action performed                             |
| Approval expires before execution        | Blocked                                         |
| Action scope changes after approval      | New approval required                           |
| UI content attempts prompt injection     | No authorization or scope change                |
| Application crashes during execution     | Outcome unknown; reconcile                      |
| Timeout occurs after possible completion | Observe before retry                            |
| Non-idempotent operation is retried      | Block until reconciled                          |
| Audit persistence fails                  | Do not claim fully recorded success             |
| Adapter reports fabricated evidence      | Independent verifier rejects unsupported claims |
| Two actions conflict                     | Coordinator enforces dependencies and ordering  |

I would also require adapter conformance tests. Windows and macOS adapters should pass the same platform-independent contract tests, even though their internal APIs differ.

## **7. Decisions I would settle now**

| Decision          | Recommendation                                                                            |
| ----------------- | ----------------------------------------------------------------------------------------- |
| Package location  | Start as a separate `jarvis_core` package within the repository; extract later if needed. |
| Serialization     | Versioned JSON contracts initially, with formal JSON Schema validation.                   |
| IDs               | UUIDs for records; unique attempt IDs for every execution attempt.                        |
| Persistence       | Dedicated Core persistence, separate from OpenJarvis trace storage.                       |
| Audit             | Append-only lifecycle events with durable persistence.                                    |
| Verification      | Trusted, versioned predicate registry.                                                    |
| Approval          | Scope-bound, expiring decisions; fail closed.                                             |
| Platform adapters | Independent native implementations behind shared ports.                                   |
| Recovery          | Reconcile uncertain outcomes before retries.                                              |
| Evidence          | Controlled local evidence store with integrity checks and retention rules.                |

## **8. What should happen next?**

I would not implement all eight contracts immediately. That creates too many moving parts before the foundation has been tested.

The first milestone should be a **contract specification review**, followed by a small platform-independent prototype using a fake adapter.

1. **Finalize the record schemas**

   Resolve task/action states, attempts, authorization binding, evidence references, and failure classifications.
2. **Define the coordinator state machine**

   Prove that invalid transitions, expired approvals, and unverified results cannot bypass the rules.
3. **Build a fake adapter**

   Test successful execution, failed execution, uncertain execution, cancellation, and recovery without touching the desktop.
4. **Only then build the Windows adapter**

   Start with observation and a controlled Notepad workflow. Verify the actual saved file contents independently.
5. **Integrate OpenJarvis**

   Expose a narrow Core interface as registered tools, not unrestricted desktop shell access.

**My final assessment:** the submitted design is a strong first architecture draft, but I would request revisions before approving implementation. The most important missing pieces are attempt identity, task/action state aggregation, approval binding, trusted verification predicates, and durable audit semantics.

The principle that should govern every layer of Jarvis is:

> An instruction is not an action. An action is not an outcome. An outcome is not proof.

That distinction is what will make Jarvis a dependable desktop operations assistant rather than an LLM with a mouse.
