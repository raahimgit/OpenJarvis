use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::jcs::{compute_v2_digest, jcs_canonicalize};
use crate::parser::{parse_v2_json_bytes, RawJsonValue};
use crate::schema::{
    parse_and_digest_v2, validate_v2_digest_envelope, JcsV2Error, V2DigestEnvelope, JCS_V2_SCHEME,
};

pub const V2_HMAC_DECISION_VERSION: &str = "jarvis-approval-hmac-v2";

fn get_obj_field<'a>(val: &'a RawJsonValue, key: &str) -> Result<&'a RawJsonValue, JcsV2Error> {
    let RawJsonValue::Object(entries) = val else {
        return Err(JcsV2Error::Schema("Expected JSON object".into()));
    };
    entries
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| JcsV2Error::Schema(format!("Missing field {key:?}")))
}

fn get_obj_str<'a>(val: &'a RawJsonValue, key: &str) -> Result<&'a str, JcsV2Error> {
    match get_obj_field(val, key)? {
        RawJsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(JcsV2Error::Schema(format!(
            "Field {key:?} must be a string"
        ))),
    }
}

pub fn verify_v2_action_bundle(
    target_bytes: &[u8],
    arguments_bytes: &[u8],
    effects_bytes: &[u8],
    action_bytes: &[u8],
) -> Result<(String, V2DigestEnvelope), JcsV2Error> {
    let (_, t_dig) = parse_and_digest_v2("target", target_bytes)?;
    let (_, a_dig) = parse_and_digest_v2("arguments", arguments_bytes)?;
    let (_, e_dig) = parse_and_digest_v2("expected_effects", effects_bytes)?;
    let (act_val, act_dig) = parse_and_digest_v2("action", action_bytes)?;

    let t_env =
        validate_v2_digest_envelope(get_obj_field(&act_val, "target_digest")?, Some("target"))?;
    if t_env.digest != t_dig {
        return Err(JcsV2Error::Schema("action.target_digest mismatch".into()));
    }
    let a_env = validate_v2_digest_envelope(
        get_obj_field(&act_val, "arguments_digest")?,
        Some("arguments"),
    )?;
    if a_env.digest != a_dig {
        return Err(JcsV2Error::Schema(
            "action.arguments_digest mismatch".into(),
        ));
    }
    let e_env = validate_v2_digest_envelope(
        get_obj_field(&act_val, "expected_effects_digest")?,
        Some("expected_effects"),
    )?;
    if e_env.digest != e_dig {
        return Err(JcsV2Error::Schema(
            "action.expected_effects_digest mismatch".into(),
        ));
    }
    let aid = get_obj_str(&act_val, "action_id")?.to_string();
    Ok((
        aid,
        V2DigestEnvelope::new(JCS_V2_SCHEME, "action", act_dig)?,
    ))
}

pub fn verify_v2_task_plan(
    task_bytes: &[u8],
    action_bundles: &[(&[u8], &[u8], &[u8], &[u8])],
    claimed_task_digest: Option<&str>,
) -> Result<V2DigestEnvelope, JcsV2Error> {
    let (task_val, task_dig) = parse_and_digest_v2("task", task_bytes)?;
    if let Some(claimed) = claimed_task_digest {
        if claimed != task_dig {
            return Err(JcsV2Error::Schema("Claimed task digest mismatch".into()));
        }
    }
    let RawJsonValue::Array(task_actions) = get_obj_field(&task_val, "actions")? else {
        return Err(JcsV2Error::Schema("task.actions must be an array".into()));
    };
    if task_actions.len() != action_bundles.len() {
        return Err(JcsV2Error::Schema(
            "Action bundle count does not match task.actions".into(),
        ));
    }
    for (entry, (tb, ab, eb, actb)) in task_actions.iter().zip(action_bundles.iter()) {
        let entry_aid = get_obj_str(entry, "action_id")?;
        let entry_env =
            validate_v2_digest_envelope(get_obj_field(entry, "action_digest")?, Some("action"))?;
        let (recomputed_aid, recomputed_env) = verify_v2_action_bundle(tb, ab, eb, actb)?;
        if entry_aid != recomputed_aid || entry_env != recomputed_env {
            return Err(JcsV2Error::Schema(format!(
                "Action {entry_aid:?} failed independent digest verification"
            )));
        }
    }
    V2DigestEnvelope::new(JCS_V2_SCHEME, "task", task_dig)
}

pub fn verify_v2_approval_binding(
    binding_bytes: &[u8],
    expected_task_env: &V2DigestEnvelope,
    expected_action_env: &V2DigestEnvelope,
) -> Result<V2DigestEnvelope, JcsV2Error> {
    let (val, dig) = parse_and_digest_v2("approval_binding", binding_bytes)?;
    let t_env = validate_v2_digest_envelope(get_obj_field(&val, "task_digest")?, Some("task"))?;
    let a_env = validate_v2_digest_envelope(get_obj_field(&val, "action_digest")?, Some("action"))?;
    if &t_env != expected_task_env {
        return Err(JcsV2Error::Schema(
            "approval_binding.task_digest mismatch".into(),
        ));
    }
    if &a_env != expected_action_env {
        return Err(JcsV2Error::Schema(
            "approval_binding.action_digest mismatch".into(),
        ));
    }
    V2DigestEnvelope::new(JCS_V2_SCHEME, "approval_binding", dig)
}

pub fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k_pad[..32].copy_from_slice(&h.finalize());
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn compute_v2_decision_hmac(decision_bytes: &[u8], key: &[u8]) -> Result<String, JcsV2Error> {
    if key.is_empty() {
        return Err(JcsV2Error::Schema("HMAC key must not be empty".into()));
    }
    let val = parse_v2_json_bytes(decision_bytes)?;
    let ver = get_obj_str(&val, "decision_version")?;
    if ver != V2_HMAC_DECISION_VERSION {
        return Err(JcsV2Error::Schema(format!(
            "Unsupported decision_version: {ver:?}"
        )));
    }
    match get_obj_field(&val, "one_time")? {
        RawJsonValue::Bool(true) => {}
        _ => {
            return Err(JcsV2Error::Schema(
                "V2 decision one_time must be true".into(),
            ))
        }
    }
    match get_obj_field(&val, "max_uses")? {
        RawJsonValue::Int(1) => {}
        _ => return Err(JcsV2Error::Schema("V2 decision max_uses must be 1".into())),
    }
    let canon = jcs_canonicalize(&val)?;
    let prefix = format!("Jarvis\0{V2_HMAC_DECISION_VERSION}\0decision\0");
    let mut msg = Vec::with_capacity(prefix.len() + canon.len());
    msg.extend_from_slice(prefix.as_bytes());
    msg.extend_from_slice(&canon);
    let mac = hmac_sha256_bytes(key, &msg);
    let mut out = String::with_capacity(12 + 64);
    out.push_str("hmac-sha256:");
    for b in mac {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub fn verify_v2_decision_hmac(
    decision_bytes: &[u8],
    key: &[u8],
    expected_sig: &str,
) -> Result<(), JcsV2Error> {
    let computed = compute_v2_decision_hmac(decision_bytes, key)?;
    if !constant_time_eq(computed.as_bytes(), expected_sig.as_bytes()) {
        return Err(JcsV2Error::Schema(
            "V2 decision HMAC verification failed".into(),
        ));
    }
    Ok(())
}

pub fn recompute_v2_digest_raw(domain: &str, raw_bytes: &[u8]) -> Result<String, JcsV2Error> {
    let val = parse_v2_json_bytes(raw_bytes)?;
    compute_v2_digest(domain, &val)
}
