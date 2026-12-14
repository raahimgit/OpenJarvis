use std::collections::{HashMap, HashSet};

use thiserror::Error;

use crate::jcs::compute_v2_digest;
use crate::parser::{parse_v2_json_bytes, RawJsonValue};

pub const JCS_V2_SCHEME: &str = "jarvis-jcs-sha256-v2";

pub const V2_LOCATOR_STRATEGY: &str = "window_identity";
pub const V2_LOCATOR_VERSION: &str = "1.0";
pub const V2_OPERATION: &str = "ui.window_activate";
pub const V2_OPERATION_VERSION: &str = "1.0";
pub const V2_PREDICATE_ID: &str = "ui.window_foreground";
pub const V2_PREDICATE_VERSION: &str = "1.0";

pub const V2_DIGEST_DOMAINS: &[&str] = &[
    "target",
    "arguments",
    "expected_effects",
    "action",
    "task",
    "approval_binding",
];

pub const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
pub const MIN_SAFE_INT: i64 = -MAX_SAFE_INT;
pub const MAX_RAW_JSON_BYTES: usize = 1_048_576;
pub const MAX_CANONICAL_OUTPUT_BYTES: usize = 1_048_576;
pub const MAX_NESTING_DEPTH: usize = 64;
pub const MAX_TOTAL_JSON_VALUES: usize = 10_000;
pub const MAX_OBJECT_MEMBERS: usize = 1_024;
pub const MAX_ARRAY_ELEMENTS: usize = 4_096;
pub const MAX_DECODED_STRING_BYTES: usize = 65_536;
pub const MAX_AGGREGATE_STRING_BYTES: usize = 524_288;
pub const MAX_WORKER_REQUEST_BYTES: usize = 1_048_576;

pub const MIN_TIMEOUT_MS: i64 = 1;
pub const MAX_TIMEOUT_MS: i64 = 60_000;
pub const MIN_MAX_ATTEMPTS: i64 = 1;
pub const MAX_MAX_ATTEMPTS: i64 = 3;
pub const MIN_FRESHNESS_TTL_MS: i64 = 1;
pub const MAX_FRESHNESS_TTL_MS: i64 = 60_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JcsV2Error {
    #[error("V2 resource limit exceeded: {0}")]
    ResourceLimit(String),
    #[error("V2 schema error: {0}")]
    Schema(String),
    #[error("V2 provenance error: {0}")]
    Provenance(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2DigestEnvelope {
    pub digest_scheme: String,
    pub digest_domain: String,
    pub digest: String,
}

impl V2DigestEnvelope {
    pub fn new(
        digest_scheme: impl Into<String>,
        digest_domain: impl Into<String>,
        digest: impl Into<String>,
    ) -> Result<Self, JcsV2Error> {
        let digest_scheme = digest_scheme.into();
        let digest_domain = digest_domain.into();
        let digest = digest.into();
        if digest_scheme != JCS_V2_SCHEME {
            return Err(JcsV2Error::Schema(format!(
                "Unsupported digest_scheme: {digest_scheme:?}"
            )));
        }
        if !V2_DIGEST_DOMAINS.contains(&digest_domain.as_str()) {
            return Err(JcsV2Error::Schema(format!(
                "Unsupported digest_domain: {digest_domain:?}"
            )));
        }
        if !is_valid_sha256_digest(&digest) {
            return Err(JcsV2Error::Schema(format!(
                "Malformed V2 digest: {digest:?}"
            )));
        }
        Ok(Self {
            digest_scheme,
            digest_domain,
            digest,
        })
    }

    pub fn to_raw(&self) -> RawJsonValue {
        RawJsonValue::Object(vec![
            (
                "digest_scheme".into(),
                RawJsonValue::Str(self.digest_scheme.clone()),
            ),
            (
                "digest_domain".into(),
                RawJsonValue::Str(self.digest_domain.clone()),
            ),
            ("digest".into(), RawJsonValue::Str(self.digest.clone())),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2WindowSelector {
    pub title_exact: String,
    pub require_visible: bool,
    pub require_enabled: bool,
}

impl V2WindowSelector {
    pub fn new(
        title_exact: impl Into<String>,
        require_visible: bool,
        require_enabled: bool,
    ) -> Result<Self, JcsV2Error> {
        let title_exact = require_nonempty_str_val(
            &title_exact.into(),
            "window_selector.title_exact",
            1024,
            true,
        )?;
        let scalar_len = title_exact.chars().count();
        if !(1..=256).contains(&scalar_len) {
            return Err(JcsV2Error::Schema(
                "window_selector.title_exact scalar length must be 1..256".into(),
            ));
        }
        Ok(Self {
            title_exact,
            require_visible,
            require_enabled,
        })
    }

    pub fn to_raw(&self) -> RawJsonValue {
        RawJsonValue::Object(vec![
            (
                "title_exact".into(),
                RawJsonValue::Str(self.title_exact.clone()),
            ),
            (
                "require_visible".into(),
                RawJsonValue::Bool(self.require_visible),
            ),
            (
                "require_enabled".into(),
                RawJsonValue::Bool(self.require_enabled),
            ),
        ])
    }
}

fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_hwnd(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("0x") else {
        return false;
    };
    if hex == "0" {
        return true;
    }
    let bytes = hex.as_bytes();
    (1..=16).contains(&bytes.len())
        && matches!(bytes[0], b'1'..=b'9' | b'a'..=b'f')
        && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_utc_rfc3339(s: &str) -> bool {
    let Some(core) = s.strip_suffix('Z') else {
        return false;
    };
    let (dt, frac) = match core.split_once('.') {
        Some((d, f)) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            (d, true)
        }
        None => (core, false),
    };
    let _ = frac;
    let b = dt.as_bytes();
    if b.len() != 19 {
        return false;
    }
    b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[4] == b'-'
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[7] == b'-'
        && b[8..10].iter().all(|c| c.is_ascii_digit())
        && b[10] == b'T'
        && b[11..13].iter().all(|c| c.is_ascii_digit())
        && b[13] == b':'
        && b[14..16].iter().all(|c| c.is_ascii_digit())
        && b[16] == b':'
        && b[17..19].iter().all(|c| c.is_ascii_digit())
}

fn require_object_exact<'a>(
    val: &'a RawJsonValue,
    required_keys: &[&str],
    context: &str,
) -> Result<HashMap<&'a str, &'a RawJsonValue>, JcsV2Error> {
    let RawJsonValue::Object(entries) = val else {
        return Err(JcsV2Error::Schema(format!(
            "{context} must be a JSON object"
        )));
    };
    let mut map = HashMap::with_capacity(entries.len());
    let req: HashSet<&str> = required_keys.iter().copied().collect();
    for (k, v) in entries {
        if !req.contains(k.as_str()) {
            return Err(JcsV2Error::Schema(format!(
                "{context} unexpected field {k:?}"
            )));
        }
        if map.insert(k.as_str(), v).is_some() {
            return Err(JcsV2Error::Schema(format!(
                "{context} duplicate field {k:?}"
            )));
        }
    }
    for k in required_keys {
        if !map.contains_key(k) {
            return Err(JcsV2Error::Schema(format!(
                "{context} missing required field {k:?}"
            )));
        }
    }
    Ok(map)
}

fn require_bool(val: &RawJsonValue, field: &str) -> Result<bool, JcsV2Error> {
    match val {
        RawJsonValue::Bool(b) => Ok(*b),
        _ => Err(JcsV2Error::Schema(format!(
            "{field} must be a JSON boolean"
        ))),
    }
}

fn require_int_token(
    val: &RawJsonValue,
    field: &str,
    min_v: i64,
    max_v: i64,
) -> Result<i64, JcsV2Error> {
    match val {
        RawJsonValue::Int(i) => {
            if *i < min_v || *i > max_v {
                return Err(JcsV2Error::Schema(format!(
                    "{field}={i} out of range [{min_v}, {max_v}]"
                )));
            }
            Ok(*i)
        }
        _ => Err(JcsV2Error::Schema(format!(
            "{field} must be an integer token (not bool/float)"
        ))),
    }
}

fn require_nonempty_str_val(
    s: &str,
    field: &str,
    max_utf8_bytes: usize,
    no_leading_trailing_ws: bool,
) -> Result<String, JcsV2Error> {
    if s.is_empty() || s.len() > max_utf8_bytes {
        return Err(JcsV2Error::Schema(format!(
            "{field} UTF-8 length {} out of range [1, {max_utf8_bytes}]",
            s.len()
        )));
    }
    if s.trim().is_empty() {
        return Err(JcsV2Error::Schema(format!(
            "{field} must not be whitespace-only"
        )));
    }
    if no_leading_trailing_ws && s != s.trim() {
        return Err(JcsV2Error::Schema(format!(
            "{field} must not have leading/trailing whitespace"
        )));
    }
    Ok(s.to_string())
}

fn require_str(
    val: &RawJsonValue,
    field: &str,
    max_utf8_bytes: usize,
    no_leading_trailing_ws: bool,
) -> Result<String, JcsV2Error> {
    match val {
        RawJsonValue::Str(s) => {
            require_nonempty_str_val(s, field, max_utf8_bytes, no_leading_trailing_ws)
        }
        _ => Err(JcsV2Error::Schema(format!("{field} must be a string"))),
    }
}

pub fn validate_v2_digest_envelope(
    raw: &RawJsonValue,
    expected_domain: Option<&str>,
) -> Result<V2DigestEnvelope, JcsV2Error> {
    let m = require_object_exact(
        raw,
        &["digest_scheme", "digest_domain", "digest"],
        "digest_envelope",
    )?;
    let env = V2DigestEnvelope::new(
        require_str(m["digest_scheme"], "digest_scheme", 64, false)?,
        require_str(m["digest_domain"], "digest_domain", 64, false)?,
        require_str(m["digest"], "digest", 128, false)?,
    )?;
    if let Some(exp) = expected_domain {
        if env.digest_domain != exp {
            return Err(JcsV2Error::Schema(format!(
                "digest_domain mismatch: got {:?}, expected {exp:?}",
                env.digest_domain
            )));
        }
    }
    Ok(env)
}

pub fn validate_v2_locator(raw: &RawJsonValue) -> Result<V2WindowSelector, JcsV2Error> {
    let outer = require_object_exact(raw, &["window_selector"], "semantic_locator")?;
    let ws = require_object_exact(
        outer["window_selector"],
        &["title_exact", "require_visible", "require_enabled"],
        "window_selector",
    )?;
    V2WindowSelector::new(
        require_str(ws["title_exact"], "window_selector.title_exact", 1024, true)?,
        require_bool(ws["require_visible"], "window_selector.require_visible")?,
        require_bool(ws["require_enabled"], "window_selector.require_enabled")?,
    )
}

pub fn validate_v2_target_payload(raw: &RawJsonValue) -> Result<RawJsonValue, JcsV2Error> {
    let m = require_object_exact(
        raw,
        &[
            "target_id",
            "adapter_namespace",
            "strategy",
            "semantic_locator",
            "version",
        ],
        "target",
    )?;
    let strategy = require_str(m["strategy"], "target.strategy", 64, false)?;
    let version = require_str(m["version"], "target.version", 32, false)?;
    if strategy != V2_LOCATOR_STRATEGY || version != V2_LOCATOR_VERSION {
        return Err(JcsV2Error::Schema(format!(
            "Unregistered V2 locator: {strategy}@{version}"
        )));
    }
    let ws = validate_v2_locator(m["semantic_locator"])?;
    Ok(RawJsonValue::Object(vec![
        (
            "target_id".into(),
            RawJsonValue::Str(require_str(m["target_id"], "target.target_id", 256, false)?),
        ),
        (
            "adapter_namespace".into(),
            RawJsonValue::Str(require_str(
                m["adapter_namespace"],
                "target.adapter_namespace",
                128,
                false,
            )?),
        ),
        ("strategy".into(), RawJsonValue::Str(strategy)),
        (
            "semantic_locator".into(),
            RawJsonValue::Object(vec![("window_selector".into(), ws.to_raw())]),
        ),
        ("version".into(), RawJsonValue::Str(version)),
    ]))
}

pub fn validate_v2_arguments_payload(raw: &RawJsonValue) -> Result<RawJsonValue, JcsV2Error> {
    let m = require_object_exact(raw, &["payload"], "arguments")?;
    let p = require_object_exact(m["payload"], &["require_visible"], "arguments.payload")?;
    let rv = require_bool(p["require_visible"], "arguments.payload.require_visible")?;
    Ok(RawJsonValue::Object(vec![(
        "payload".into(),
        RawJsonValue::Object(vec![("require_visible".into(), RawJsonValue::Bool(rv))]),
    )]))
}

pub fn validate_v2_expected_effects_payload(
    raw: &RawJsonValue,
) -> Result<RawJsonValue, JcsV2Error> {
    let RawJsonValue::Array(arr) = raw else {
        return Err(JcsV2Error::Schema(
            "expected_effects must be an array".into(),
        ));
    };
    if arr.len() != 1 {
        return Err(JcsV2Error::Schema(
            "expected_effects must contain exactly 1 V2 effect".into(),
        ));
    }
    let eff = require_object_exact(
        &arr[0],
        &[
            "effect_id",
            "predicate_id",
            "predicate_version",
            "target_id",
            "parameters",
            "required",
            "version",
        ],
        "expected_effects[0]",
    )?;
    let pred_id = require_str(eff["predicate_id"], "predicate_id", 128, false)?;
    let pred_ver = require_str(eff["predicate_version"], "predicate_version", 32, false)?;
    if pred_id != V2_PREDICATE_ID || pred_ver != V2_PREDICATE_VERSION {
        return Err(JcsV2Error::Schema(format!(
            "Unregistered V2 predicate: {pred_id}@{pred_ver}"
        )));
    }
    let params = require_object_exact(
        eff["parameters"],
        &["expected"],
        "expected_effects[0].parameters",
    )?;
    if !require_bool(
        params["expected"],
        "expected_effects[0].parameters.expected",
    )? {
        return Err(JcsV2Error::Schema(
            "ui.window_foreground@1.0 requires parameters.expected == true".into(),
        ));
    }
    Ok(RawJsonValue::Array(vec![RawJsonValue::Object(vec![
        (
            "effect_id".into(),
            RawJsonValue::Str(require_str(eff["effect_id"], "effect_id", 256, false)?),
        ),
        ("predicate_id".into(), RawJsonValue::Str(pred_id)),
        ("predicate_version".into(), RawJsonValue::Str(pred_ver)),
        (
            "target_id".into(),
            RawJsonValue::Str(require_str(eff["target_id"], "target_id", 256, false)?),
        ),
        (
            "parameters".into(),
            RawJsonValue::Object(vec![("expected".into(), RawJsonValue::Bool(true))]),
        ),
        (
            "required".into(),
            RawJsonValue::Bool(require_bool(eff["required"], "required")?),
        ),
        (
            "version".into(),
            RawJsonValue::Str(require_str(eff["version"], "version", 32, false)?),
        ),
    ])]))
}

pub fn validate_v2_action_payload(raw: &RawJsonValue) -> Result<RawJsonValue, JcsV2Error> {
    let m = require_object_exact(
        raw,
        &[
            "task_id",
            "action_id",
            "sequence_index",
            "depends_on",
            "operation",
            "operation_version",
            "target_digest",
            "arguments_digest",
            "risk_class",
            "idempotency",
            "required",
            "externally_consequential",
            "preconditions",
            "expected_effects_digest",
            "timeout_ms",
            "max_attempts",
            "target_freshness_ttl_ms",
            "version",
        ],
        "action",
    )?;
    let op = require_str(m["operation"], "action.operation", 128, false)?;
    let op_ver = require_str(
        m["operation_version"],
        "action.operation_version",
        32,
        false,
    )?;
    if op != V2_OPERATION || op_ver != V2_OPERATION_VERSION {
        return Err(JcsV2Error::Schema(format!(
            "Unregistered V2 operation: {op}@{op_ver}"
        )));
    }
    match m["preconditions"] {
        RawJsonValue::Array(a) if a.is_empty() => {}
        _ => {
            return Err(JcsV2Error::Schema(
                "action.preconditions must be an empty array in initial V2 registry".into(),
            ))
        }
    }
    let RawJsonValue::Array(deps_raw) = m["depends_on"] else {
        return Err(JcsV2Error::Schema(
            "action.depends_on must be an array".into(),
        ));
    };
    let mut deps = Vec::with_capacity(deps_raw.len());
    let mut seen_deps = HashSet::new();
    for d in deps_raw {
        let ds = require_str(d, "action.depends_on[]", 256, false)?;
        if !seen_deps.insert(ds.clone()) {
            return Err(JcsV2Error::Schema(
                "action.depends_on must not contain duplicates".into(),
            ));
        }
        deps.push(RawJsonValue::Str(ds));
    }
    let risk = require_str(m["risk_class"], "action.risk_class", 32, false)?;
    if !matches!(risk.as_str(), "low" | "medium" | "high" | "critical") {
        return Err(JcsV2Error::Schema(format!("Invalid risk_class: {risk:?}")));
    }
    let idem = require_str(m["idempotency"], "action.idempotency", 32, false)?;
    if !matches!(idem.as_str(), "idempotent" | "non_idempotent" | "unknown") {
        return Err(JcsV2Error::Schema(format!("Invalid idempotency: {idem:?}")));
    }

    Ok(RawJsonValue::Object(vec![
        (
            "task_id".into(),
            RawJsonValue::Str(require_str(m["task_id"], "action.task_id", 256, false)?),
        ),
        (
            "action_id".into(),
            RawJsonValue::Str(require_str(m["action_id"], "action.action_id", 256, false)?),
        ),
        (
            "sequence_index".into(),
            RawJsonValue::Int(require_int_token(
                m["sequence_index"],
                "action.sequence_index",
                0,
                MAX_SAFE_INT,
            )?),
        ),
        ("depends_on".into(), RawJsonValue::Array(deps)),
        ("operation".into(), RawJsonValue::Str(op)),
        ("operation_version".into(), RawJsonValue::Str(op_ver)),
        (
            "target_digest".into(),
            validate_v2_digest_envelope(m["target_digest"], Some("target"))?.to_raw(),
        ),
        (
            "arguments_digest".into(),
            validate_v2_digest_envelope(m["arguments_digest"], Some("arguments"))?.to_raw(),
        ),
        ("risk_class".into(), RawJsonValue::Str(risk)),
        ("idempotency".into(), RawJsonValue::Str(idem)),
        (
            "required".into(),
            RawJsonValue::Bool(require_bool(m["required"], "action.required")?),
        ),
        (
            "externally_consequential".into(),
            RawJsonValue::Bool(require_bool(
                m["externally_consequential"],
                "action.externally_consequential",
            )?),
        ),
        ("preconditions".into(), RawJsonValue::Array(vec![])),
        (
            "expected_effects_digest".into(),
            validate_v2_digest_envelope(m["expected_effects_digest"], Some("expected_effects"))?
                .to_raw(),
        ),
        (
            "timeout_ms".into(),
            RawJsonValue::Int(require_int_token(
                m["timeout_ms"],
                "action.timeout_ms",
                MIN_TIMEOUT_MS,
                MAX_TIMEOUT_MS,
            )?),
        ),
        (
            "max_attempts".into(),
            RawJsonValue::Int(require_int_token(
                m["max_attempts"],
                "action.max_attempts",
                MIN_MAX_ATTEMPTS,
                MAX_MAX_ATTEMPTS,
            )?),
        ),
        (
            "target_freshness_ttl_ms".into(),
            RawJsonValue::Int(require_int_token(
                m["target_freshness_ttl_ms"],
                "action.target_freshness_ttl_ms",
                MIN_FRESHNESS_TTL_MS,
                MAX_FRESHNESS_TTL_MS,
            )?),
        ),
        (
            "version".into(),
            RawJsonValue::Str(require_str(m["version"], "action.version", 32, false)?),
        ),
    ]))
}

pub fn validate_v2_task_payload(raw: &RawJsonValue) -> Result<RawJsonValue, JcsV2Error> {
    let m = require_object_exact(raw, &["task_id", "actions"], "task")?;
    let task_id = require_str(m["task_id"], "task.task_id", 256, false)?;
    let RawJsonValue::Array(actions_raw) = m["actions"] else {
        return Err(JcsV2Error::Schema(
            "task.actions must be a non-empty array".into(),
        ));
    };
    if actions_raw.is_empty() {
        return Err(JcsV2Error::Schema(
            "task.actions must be a non-empty array".into(),
        ));
    }
    let mut actions = Vec::with_capacity(actions_raw.len());
    let mut seen_ids = HashSet::new();
    let mut prev_seq: i64 = -1;
    for (idx, item) in actions_raw.iter().enumerate() {
        let entry = require_object_exact(
            item,
            &["action_id", "sequence_index", "depends_on", "action_digest"],
            &format!("task.actions[{idx}]"),
        )?;
        let aid = require_str(entry["action_id"], "action_id", 256, false)?;
        if seen_ids.contains(&aid) {
            return Err(JcsV2Error::Schema(format!(
                "Duplicate action_id in task: {aid:?}"
            )));
        }
        let seq = require_int_token(entry["sequence_index"], "sequence_index", 0, MAX_SAFE_INT)?;
        if seq <= prev_seq {
            return Err(JcsV2Error::Schema(
                "task.actions must be strictly ordered by sequence_index".into(),
            ));
        }
        prev_seq = seq;
        let RawJsonValue::Array(deps_raw) = entry["depends_on"] else {
            return Err(JcsV2Error::Schema(
                "task.actions[].depends_on must be an array".into(),
            ));
        };
        let mut deps = Vec::with_capacity(deps_raw.len());
        let mut seen_d = HashSet::new();
        for d in deps_raw {
            let ds = require_str(d, "task.actions[].depends_on[]", 256, false)?;
            if !seen_d.insert(ds.clone()) {
                return Err(JcsV2Error::Schema(
                    "task.actions[].depends_on must contain unique IDs".into(),
                ));
            }
            if !seen_ids.contains(&ds) {
                return Err(JcsV2Error::Schema(format!(
                    "task.actions[{idx}] depends_on unknown/non-earlier action {ds:?}"
                )));
            }
            deps.push(RawJsonValue::Str(ds));
        }
        seen_ids.insert(aid.clone());
        let env = validate_v2_digest_envelope(entry["action_digest"], Some("action"))?;
        actions.push(RawJsonValue::Object(vec![
            ("action_id".into(), RawJsonValue::Str(aid)),
            ("sequence_index".into(), RawJsonValue::Int(seq)),
            ("depends_on".into(), RawJsonValue::Array(deps)),
            ("action_digest".into(), env.to_raw()),
        ]));
    }
    Ok(RawJsonValue::Object(vec![
        ("task_id".into(), RawJsonValue::Str(task_id)),
        ("actions".into(), RawJsonValue::Array(actions)),
    ]))
}

pub fn validate_v2_approval_binding_payload(
    raw: &RawJsonValue,
) -> Result<RawJsonValue, JcsV2Error> {
    let m = require_object_exact(
        raw,
        &[
            "task_id",
            "action_id",
            "task_digest",
            "action_digest",
            "authorized_target_identity",
            "one_time",
        ],
        "approval_binding",
    )?;
    if !require_bool(m["one_time"], "approval_binding.one_time")? {
        return Err(JcsV2Error::Schema(
            "approval_binding.one_time must be true".into(),
        ));
    }
    let tid = require_object_exact(
        m["authorized_target_identity"],
        &[
            "hwnd",
            "process_id",
            "process_created_at_utc",
            "executable_name",
            "class_name",
        ],
        "authorized_target_identity",
    )?;
    let hwnd = require_str(tid["hwnd"], "authorized_target_identity.hwnd", 32, false)?;
    if !is_valid_hwnd(&hwnd) {
        return Err(JcsV2Error::Schema(format!(
            "Invalid canonical HWND: {hwnd:?}"
        )));
    }
    let pid = require_int_token(
        tid["process_id"],
        "authorized_target_identity.process_id",
        1,
        4_294_967_295,
    )?;
    let created = require_str(
        tid["process_created_at_utc"],
        "authorized_target_identity.process_created_at_utc",
        64,
        false,
    )?;
    if !is_valid_utc_rfc3339(&created) {
        return Err(JcsV2Error::Schema(format!(
            "authorized_target_identity.process_created_at_utc must be UTC RFC 3339 ending in 'Z': {created:?}"
        )));
    }
    Ok(RawJsonValue::Object(vec![
        (
            "task_id".into(),
            RawJsonValue::Str(require_str(
                m["task_id"],
                "approval_binding.task_id",
                256,
                false,
            )?),
        ),
        (
            "action_id".into(),
            RawJsonValue::Str(require_str(
                m["action_id"],
                "approval_binding.action_id",
                256,
                false,
            )?),
        ),
        (
            "task_digest".into(),
            validate_v2_digest_envelope(m["task_digest"], Some("task"))?.to_raw(),
        ),
        (
            "action_digest".into(),
            validate_v2_digest_envelope(m["action_digest"], Some("action"))?.to_raw(),
        ),
        (
            "authorized_target_identity".into(),
            RawJsonValue::Object(vec![
                ("hwnd".into(), RawJsonValue::Str(hwnd)),
                ("process_id".into(), RawJsonValue::Int(pid)),
                ("process_created_at_utc".into(), RawJsonValue::Str(created)),
                (
                    "executable_name".into(),
                    RawJsonValue::Str(require_str(
                        tid["executable_name"],
                        "executable_name",
                        4096,
                        false,
                    )?),
                ),
                (
                    "class_name".into(),
                    RawJsonValue::Str(require_str(tid["class_name"], "class_name", 4096, false)?),
                ),
            ]),
        ),
        ("one_time".into(), RawJsonValue::Bool(true)),
    ]))
}

pub fn validate_v2_payload(domain: &str, raw: &RawJsonValue) -> Result<RawJsonValue, JcsV2Error> {
    match domain {
        "target" => validate_v2_target_payload(raw),
        "arguments" => validate_v2_arguments_payload(raw),
        "expected_effects" => validate_v2_expected_effects_payload(raw),
        "action" => validate_v2_action_payload(raw),
        "task" => validate_v2_task_payload(raw),
        "approval_binding" => validate_v2_approval_binding_payload(raw),
        _ => Err(JcsV2Error::Schema(format!(
            "Unknown V2 digest domain: {domain:?}"
        ))),
    }
}

pub fn parse_and_digest_v2(
    domain: &str,
    raw_bytes: &[u8],
) -> Result<(RawJsonValue, String), JcsV2Error> {
    let parsed = parse_v2_json_bytes(raw_bytes)?;
    let validated = validate_v2_payload(domain, &parsed)?;
    let digest = compute_v2_digest(domain, &validated)?;
    Ok((validated, digest))
}

pub fn discriminate_record_version(
    record: &RawJsonValue,
    provenance: Option<&str>,
) -> Result<&'static str, JcsV2Error> {
    let RawJsonValue::Object(entries) = record else {
        return Err(JcsV2Error::Provenance(
            "Record must be a JSON object".into(),
        ));
    };
    let scheme = entries
        .iter()
        .find(|(k, _)| k == "digest_scheme")
        .and_then(|(_, v)| match v {
            RawJsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        });
    let has_v1_alias = entries.iter().any(|(k, _)| k == "action_plan_digest");

    if provenance == Some("v1_legacy_provenance") {
        if scheme.is_some() {
            return Err(JcsV2Error::Provenance(
                "Conflicting V1 provenance with digest_scheme present".into(),
            ));
        }
        return Ok("v1");
    }
    if let Some(p) = provenance {
        if p != JCS_V2_SCHEME {
            return Err(JcsV2Error::Provenance(format!(
                "Unknown record provenance: {p:?}"
            )));
        }
    }
    if scheme == Some(JCS_V2_SCHEME) {
        if has_v1_alias {
            return Err(JcsV2Error::Provenance(
                "V1 action_plan_digest is forbidden in V2 records".into(),
            ));
        }
        return Ok("v2");
    }
    Err(JcsV2Error::Provenance(
        "Missing or untrusted record provenance: V1 requires explicit trusted provenance".into(),
    ))
}
