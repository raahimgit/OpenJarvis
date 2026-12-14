//! Jarvis JCS V2 normative schema, registry, RFC 8785 canonicalization, and SHA-256 digest crate.

pub mod jcs;
pub mod parser;
pub mod schema;
pub mod verify;

pub use jcs::{compute_v2_digest, format_jcs_number, jcs_canonicalize};
pub use parser::{parse_v2_json_bytes, RawJsonValue};
pub use verify::{
    compute_v2_decision_hmac, verify_v2_action_bundle, verify_v2_approval_binding,
    verify_v2_decision_hmac, verify_v2_task_plan, V2_HMAC_DECISION_VERSION,
};
pub use schema::{
    discriminate_record_version, parse_and_digest_v2, validate_v2_action_payload,
    validate_v2_approval_binding_payload, validate_v2_arguments_payload,
    validate_v2_digest_envelope, validate_v2_expected_effects_payload, validate_v2_locator,
    validate_v2_payload, validate_v2_target_payload, validate_v2_task_payload, JcsV2Error,
    V2DigestEnvelope, V2WindowSelector, JCS_V2_SCHEME, MAX_AGGREGATE_STRING_BYTES,
    MAX_ARRAY_ELEMENTS, MAX_CANONICAL_OUTPUT_BYTES, MAX_DECODED_STRING_BYTES, MAX_NESTING_DEPTH,
    MAX_OBJECT_MEMBERS, MAX_RAW_JSON_BYTES, MAX_SAFE_INT, MAX_TOTAL_JSON_VALUES,
    MAX_WORKER_REQUEST_BYTES, MIN_SAFE_INT, V2_DIGEST_DOMAINS, V2_LOCATOR_STRATEGY,
    V2_LOCATOR_VERSION, V2_OPERATION, V2_OPERATION_VERSION, V2_PREDICATE_ID, V2_PREDICATE_VERSION,
};
pub use verify::{
    compute_v2_decision_hmac, verify_v2_action_bundle, verify_v2_approval_binding,
    verify_v2_decision_hmac, verify_v2_task_plan, V2_HMAC_DECISION_VERSION,
};
