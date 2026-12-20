# Jarvis JCS V2 Canonicalization and Digest Specification

**Status:** Normative specification, frozen for implementation planning. This document describes required behavior; it does not claim that Python, Rust, persistence, approval, or native Windows code already implements it.

**Scheme:** `jarvis-jcs-sha256-v2`  
**Serialization:** RFC 8785 JSON Canonicalization Scheme (JCS)  
**Digest:** SHA-256  
**Base registry:** `window_identity@1.0`, `ui.window_activate@1.0`, `ui.window_foreground@1.0`. **Approved capability amendment A1 (2026-12-20):** a constrained `filesystem_path@1.0` target for new Documents text files, `notepad.create_and_save@1.0`, and `fs.content_sha256_equals@1.0`.

This Jarvis profile adds typed plan schemas, strict input validation, resource bounds, digest domains, approval binding, and compatibility rules on top of RFC 8785. RFC 8785 governs canonical JSON serialization; Jarvis-specific requirements are identified as this profile.

## 1. Normative language and status

“MUST”, “MUST NOT”, “SHOULD”, and “MAY” are normative. Source behavior is not evidence of conformance. Cross-language compatibility MUST NOT be claimed until the independent Python and Rust implementations pass the same committed conformance corpus against independently established expected values.

The architecture is closed. Implementation MUST NOT broaden the registry or change the byte contract without a versioned specification amendment and review. Amendment A1 adds only the schemas in this section; it does not admit generic filesystem reads/writes, arbitrary UI operations, or multi-operation plans.

## 2. Accepted registry and operation contract

| Type | Identifier | Initial rule |
|---|---|---|
| Locator | `window_identity@1.0` | Accept only the locator shape in §4. |
| Operation | `ui.window_activate@1.0` | The wire action has `operation:"ui.window_activate"` and `operation_version:"1.0"`. |
| Predicate | `ui.window_foreground@1.0` | Parameters are exactly `{ "expected": true }` for the initial activation proposal. |
| Locator | `filesystem_path@1.0` | Accepted only for `notepad.create_and_save`; exact semantic locator fields are `path` and `allowed_root`, both absolute UTF-8 paths. |
| Operation | `notepad.create_and_save@1.0` | Creates a new `.txt` directly in the resolved Windows Documents known folder using the controlled Notepad worker. It MUST reject an existing destination, paths outside Documents, traversal, symlinks/reparse points, and unsupported encodings/oversized input. Risk is `high`, idempotency is `non_idempotent`, external consequence is `true`, and `max_attempts` is exactly 1. |
| Predicate | `fs.content_sha256_equals@1.0` | Parameters are exactly `{ "sha256": "sha256:<64 lowercase hex>" }`; the independent filesystem observer computes the hash after execution. |

All other locator strategies, operations, predicates, and precondition schemas MUST be rejected by V2. The two predicates are operation-bound: activation requires `ui.window_foreground`; Notepad requires `fs.content_sha256_equals` matching the argument hash and target ID. Worker implementation, enum declarations, fakes, tests, and documentation do not establish production registry eligibility.

For the initial activation action, `arguments` is exactly:

```json
{"payload":{"require_visible":true}}
```

`require_visible` MUST be a JSON boolean. It is required in V2; no default is inserted before hashing. `preconditions` MUST be an empty array. Expected effects MUST contain the required `ui.window_foreground@1.0` effect with exact boolean parameter `expected:true`.

The end-to-end flow MUST validate and hash the immutable plan, resolve the concrete target through a trusted native resolver for approval display, bind that identity into the approval intent, authenticate and consume one-time authorization, execute through a contained worker with a fresh in-worker resolution, then independently observe and verify the same target and foreground effect.

For Notepad, `arguments` is exactly `{"payload":{"output_path":"<absolute Documents path>","allowed_root":"<resolved Documents known folder>","text":"<user text>","content_sha256":"sha256:<64 lowercase hex>"}}`. `semantic_locator` MUST exactly repeat `output_path` as `path` and `allowed_root`. The server chooses the directory from `FOLDERID_Documents`; the model may choose only a filename and extracted text. The proposed hash is SHA-256 of the UTF-8 bytes of `text`. The native review MUST display the exact path and text. The operation MUST NOT overwrite. The action MUST have exactly one required `fs.content_sha256_equals@1.0` expected effect whose SHA-256 equals `arguments.payload.content_sha256`.

## 3. Jarvis data profile and numeric rules

Inputs MUST be JSON-compatible values. Unsupported runtime values MUST fail closed; generic implicit conversion is forbidden.

- `null` and booleans retain their JSON meanings. Booleans MUST NOT pass integer fields.
- Integer tokens and integer-typed values MUST be in the inclusive safe range `-(2^53-1)` through `+(2^53-1)`. Larger integers MUST be represented only as validated decimal strings in schema fields that explicitly define that representation.
- Integer schema fields MUST receive integer JSON tokens, not float tokens. Thus `1.0` and `1e0` reject in an integer field.
- Floating tokens MUST parse as finite IEEE 754 binary64. NaN and infinities reject. JCS number serialization applies after schema validation; JCS may serialize `1.0` as `1` and negative zero as `0`.
- Decimal runtime values MUST NOT silently become binary floats. A decimal is accepted only where a schema explicitly defines a validated string form; no such decimal field exists in the initial registry.
- Strings MUST be valid Unicode scalar sequences. Lone surrogates and invalid UTF-8 reject. Unicode MUST NOT be normalized.
- Arrays preserve their schema-defined order. Objects reject duplicate keys before map construction, including keys equal after JSON escape decoding.
- Date/time values MUST be schema-defined strings in UTC. The target process creation time uses an RFC 3339 UTC timestamp ending in `Z`, with an optional decimal fraction; naive timestamps reject.

Python raw JSON parsing MUST retain integer-token versus floating-token categories until schema validation (for example, distinct integer/float parse hooks). Rust MUST use a raw-token-preserving or visitor-based parser with equivalent behavior. Both implementations MUST reject the same input categories. Already-constructed values MUST pass the same typed validator.

## 4. Locator schema

The initial window locator is exactly:

```json
{
  "window_selector": {
    "title_exact": "...",
    "require_visible": true,
    "require_enabled": true
  }
}
```

The outer object has exactly one field, `window_selector`. That selector has exactly three fields: required `title_exact`, `require_visible`, and `require_enabled`. Both flags are required booleans. `control_selector`, top-level aliases, and unknown fields reject. In particular, `title_contains`, `title`, `window_key`, `mode`, top-level HWND/PID, and observer aliases are not V2 inputs.

`title_exact` MUST contain 1–256 Unicode scalar values and 1–1,024 UTF-8 bytes. It MUST NOT be empty, whitespace-only, or have leading/trailing Unicode White_Space code points. It is otherwise preserved exactly; no case folding or normalization occurs in the digest.

The following rules reserve cross-language behavior for later reviewed schemas and MUST be used if those fields are admitted by a versioned registry amendment: selector strings other than `title_exact` are 1–4,096 UTF-8 bytes and not whitespace-only; HWND is lowercase canonical `0x` plus 1–16 lowercase hexadecimal digits with no leading zero; PID is an integer token in `1..=4,294,967,295`; ancestor arrays contain at most 64 entries; tree paths contain 1–64 indices, each an integer token in `0..=4095`. Direct model constructors and raw parsers MUST share validators. These broader selector fields are not admitted by the initial registry.

The observer MUST translate the strict nested locator internally to its native query API. That adaptation MUST NOT admit V1 aliases at the V2 boundary.

Amendment A1's `filesystem_path@1.0` semantic locator is exactly `{ "path": "<absolute output path>", "allowed_root": "<absolute Documents known folder>" }`. It is accepted only with `notepad.create_and_save@1.0`. The trusted Windows resolver MUST canonicalize both paths, prove the output is a strict child of the known folder, refuse traversal/reparse points/existing destination, and bind the resolved output path plus parent volume/device and file-index/inode metadata into the approval-binding identity. The worker MUST recheck that identity immediately before saving under one worker-local monotonic TTL interval. Restart or worker replacement requires fresh authorization and resolution.

## 5. Resource limits

| Resource | Limit and counting rule |
|---|---|
| Raw JSON document | 1 MiB, measured on received UTF-8 bytes. |
| Canonical output | 1 MiB, checked after JCS serialization and before hashing. |
| Nesting | At most 64 containers; a root container has depth 1. |
| Total JSON values | 10,000; keys are not values; every scalar/container value including root counts once. |
| Object members | 1,024 per object. |
| Array elements | 4,096 per array. |
| Individual decoded string or key | 64 KiB UTF-8 bytes, measured after JSON escape decoding. |
| Aggregate decoded strings and keys | 512 KiB UTF-8 bytes. |
| Worker request | 1 MiB of raw UTF-8 JSON line including terminating newline. |

Raw limits apply to transport documents. Internally constructed payloads MUST independently pass structural, string, and canonical-output limits. Canonical expansion beyond 1 MiB rejects before hashing. Python and Rust MUST enforce the same boundaries and rejection categories at proposal, persistence load/save, authorization, coordinator, IPC, and worker entry points.

## 6. Digest envelopes, payloads, and byte contract

Every V2 digest reference MUST be exactly:

```json
{
  "digest_scheme":"jarvis-jcs-sha256-v2",
  "digest_domain":"<registered domain>",
  "digest":"sha256:<64 lowercase hexadecimal characters>"
}
```

Missing, malformed, unknown, conflicting, duplicate, or extra fields reject. No aliases are accepted. The scheme is included in the hash input and independently persisted in the envelope.

The digest input bytes are exactly:

```text
ASCII("Jarvis\0jarvis-jcs-sha256-v2\0" + domain + "\0") || JCS(payload).UTF8
```

There is no additional separator, BOM, or newline. The six permitted domain strings are `target`, `arguments`, `expected_effects`, `action`, `task`, and `approval_binding`. Compute SHA-256 over the concatenated bytes and encode as `sha256:` followed by 64 lowercase hex characters.

JCS behavior is exactly RFC 8785: UTF-8 output; deterministic property ordering by UTF-16 code units; RFC 8785 string escaping; no Unicode normalization; and ECMAScript-compatible IEEE 754 binary64 number serialization. Invalid Unicode and non-finite numbers reject. Jarvis validates the profile before passing values to the JCS library.

### Payload schemas

- **Target / `target`:** exactly `target_id`, `adapter_namespace`, `strategy`, `semantic_locator`, `version`. Window values use `window_identity@1.0`; Notepad values use `filesystem_path@1.0` and `adapter_namespace:"windows.filesystem"`. Dynamic native identity, timestamps, and TTL are excluded.
- **Arguments / `arguments`:** exactly one of the operation schemas in §2; no unknown fields.
- **Expected effects / `expected_effects`:** ordered array of records with exactly `effect_id`, `predicate_id`, `predicate_version`, `target_id`, `parameters`, `required`, `version`; predicate and parameters are operation-bound as specified in §2.
- **Action / `action`:** exactly `task_id`, `action_id`, `sequence_index`, `depends_on`, `operation`, `operation_version`, `target_digest`, `arguments_digest`, `risk_class`, `idempotency`, `required`, `externally_consequential`, `preconditions`, `expected_effects_digest`, `timeout_ms`, `max_attempts`, `target_freshness_ttl_ms`, `version`. Nested digest values are full envelopes. Initial `preconditions` is empty.
- **Task / `task`:** exactly `task_id` and `actions`. Each action entry contains exactly `action_id`, `sequence_index`, `depends_on`, and `action_digest` envelope. Actions are ordered by `sequence_index`; dependency lists retain declared order, contain unique IDs, and refer only to earlier actions.
- **Approval binding / `approval_binding`:** exactly `task_id`, `action_id`, `task_digest`, `action_digest`, `authorized_target_identity`, `one_time`. For window actions, target identity is exactly `hwnd`, `process_id`, `process_created_at_utc`, `executable_name`, `class_name`. For Notepad, it is exactly `identity_type:"filesystem_path"`, `path`, `allowed_root`, `parent_identity:{device,inode}` with safe positive integer device/inode values. `one_time` is `true`.

`action_digest` is the only V2 action-digest reference name. `action_plan_digest` is V1-only and MUST reject in V2. Mutable lifecycle fields are excluded. Unknown digest payload fields reject rather than being ignored.

## 7. Target identity and independent observation

The identity displayed for approval MUST be obtained from a trusted native resolver; caller-provided fields and worker telemetry are not identity sources. If any required identity field is unavailable, approval creation fails closed.

For window actions, the independently trusted observer MUST independently resolve the target using the strict locator and establish the full window identity tuple. It MUST compare exact `target_id`, HWND, PID, process creation instant, and class; executable names compare ordinally case-insensitive. It MUST independently compare the actual foreground HWND to the same HWND. For Notepad, an independent read-only filesystem observer MUST re-resolve the bound path/root/parent identity, read the resulting file, enforce the evidence size limit, and compute SHA-256 independently of worker output. A file at another path or a mismatched digest MUST fail. Worker-reported identity and effects MUST NOT be reused as observer evidence.

## 8. Approval and HMAC separation

Task/action digests establish plan integrity. The approval-binding digest identifies the exact task, action, and approval-bound native target instance. A V2 challenge record MUST contain exactly `challenge_version`, `challenge_id`, `proposal_id`, `task_id`, `action_id`, `task_digest`, `action_digest`, `approval_binding_digest`, `principal_id`, `nonce`, `created_at_utc`, `expires_at_utc`, and `state`. Its digest references are full envelopes. `challenge_version` is `jarvis-approval-challenge-v2`. The nonce is at least 256 bits from a cryptographically secure random source, encoded as unpadded base64url. Timestamps are UTC RFC 3339 strings; expiry MUST be after creation and bounded by the deployment's approval lifetime policy.

A V2 decision HMAC payload MUST contain exactly `decision_version`, `permission_decision_id`, `permission_request_id`, `challenge_id`, `challenge_nonce`, `task_id`, `action_id`, `outcome`, `approval_binding_digest`, `approving_principal`, `principal_authenticated`, `approval_method`, `decided_at_utc`, `expires_at_utc`, `one_time`, `max_uses`, `reauth_verified`, and `key_id`. `decision_version` is `jarvis-approval-hmac-v2`; `challenge_nonce` and `approval_binding_digest` MUST match the challenge; `one_time` MUST be true and `max_uses` MUST equal 1. The payload has no extra fields.

V2 HMAC input bytes are exactly ASCII `Jarvis\0jarvis-approval-hmac-v2\0decision\0` concatenated with UTF-8 JCS bytes of that payload. Compute HMAC-SHA-256 with the protected decision key; store as `hmac-sha256:` plus 64 lowercase hexadecimal characters. Compare signatures in constant time. Key selection MUST use the authenticated `key_id`; unknown keys fail closed. Historical V1 HMAC reconstruction MUST remain byte-for-byte unchanged and MUST NOT use this V2 payload or prefix.

HMAC-SHA-256 authenticates decision data relative to a protected secret; neither SHA-256 nor HMAC alone proves a human decision. The native approval ceremony establishes the human authorization decision.

## 9. Execution, freshness, and attempt lifecycle

The shared limits are `timeout_ms` 1–60,000, `max_attempts` 1–3, and `target_freshness_ttl_ms` 1–60,000. Each is an integer token; booleans, float tokens, and out-of-range values reject. The TTL is copied from the proposal into the immutable action and bound by its action digest; any persisted target TTL MUST equal it.

The mutation worker MUST perform a real final native resolution, start a worker-local monotonic interval immediately after that resolution, revalidate HWND/PID/process creation/executable/class immediately before mutation, and reject if the interval exceeds the bound TTL. The same clock domain is used through mutation. A process restart invalidates ephemeral timing evidence and requires fresh resolution. Synthetic supervisor generation increments or timestamps do not constitute resolution. Ordinary UI Automation cannot make the identity check and side effect perfectly atomic; minimize the interval and fail closed on any detected replacement or mismatch.

Each attempt has three distinct durable lifecycle events:

1. `AUTHORIZED_ATTEMPT_COMMITTED`: one-time authorization consumption and persistence of the attempt-start record commit atomically. A committed attempt authorization is not yet proof that a worker was launched.
2. `WORKER_DISPATCHED`: the coordinator records that the supervised worker process was started and the request was handed to its IPC boundary. This is a separate durable transition; retries or recovery MUST NOT fabricate dispatch from a committed authorization alone.
3. `ATTEMPT_TERMINAL`: the attempt records a terminal outcome, including success, failure, timeout, cancellation, or indeterminate crash recovery. If the process crashes after handoff but before the dispatch marker commits, recovery MUST record an indeterminate terminal outcome because side effects may have occurred; it MUST NOT claim “not dispatched” or automatically retry.

After restart, an authorized-but-not-dispatched attempt remains distinguishable from a dispatched-but-not-terminal attempt whenever the durable dispatch marker is present. The OS process handoff and database commit cannot be made one atomic transaction; a crash in that gap is explicitly indeterminate. Recovery MUST be conservative, MUST NOT restore consumed authorization, and MUST record indeterminate outcomes where dispatch/result cannot be established. A retry requires a new one-time authorization and approval binding. `max_attempts` counts committed authorized attempt starts; dispatch state is recorded separately.

## 10. V1 provenance and migration

Historical V1 records and proof bytes MUST be preserved unchanged and verified only by the historical V1 digest/HMAC reconstruction. Missing metadata is not evidence of V1. Trusted schema/history metadata or an authenticated migration manifest is required to establish V1 provenance. Unknown, conflicting, partially migrated, or modified-after-migration provenance fails closed.

Migration MUST be atomic, idempotent, restart-safe, and retain original record/proof bytes and provenance. No silent digest replacement or reinterpretation is permitted. New proposals use V2 only after both implementations pass the shared conformance and integration gates.

## 11. Conformance corpus and acceptance

Python and Rust MUST consume one committed language-independent corpus with independently established expected outputs. Valid cases include canonical bytes, exact prefix, domain, scheme, full SHA-256, and stored digest for every domain, including complete action/task/approval examples. Invalid cases include duplicate and escaped-duplicate keys, invalid UTF-8/Unicode, unsafe integers, wrong numeric token kinds, non-finite values, unsupported decimals/types, unknown/missing fields, wrong scheme/domain, malformed envelopes, and each resource boundary and boundary-plus-one.

Vectors MUST cover empty/nested values, property insertion order, Unicode/supplementary characters, escapes/control characters, safe integer endpoints, large integer strings, `1`, `1.0`, `-0`, `-0.0`, exponent notation, and finite float boundaries. Adversarial tests MUST replace the task digest and every action digest with the same incorrect value and prove independent recomputation rejects the plan.

Acceptance requires independently generated RFC 8785 vectors passing in both pinned libraries; cross-language execution of the shared corpus; identical invalid-input categories; persistence/restart/migration tests; unchanged V1 digest and HMAC evidence; approval replay/modified-plan rejection; atomic three-state attempt recovery; and native Windows approval → worker → independent observer verification. macOS compatibility preparation uses the same profile but requires its own reviewed resolver/observer implementation. No compatibility claim precedes executable conformance tests.
