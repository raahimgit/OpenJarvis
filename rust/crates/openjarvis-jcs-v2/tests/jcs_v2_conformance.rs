use std::fs;
use std::path::PathBuf;

use openjarvis_jcs_v2::{
    compute_v2_decision_hmac, discriminate_record_version, jcs_canonicalize, parse_and_digest_v2,
    parse_v2_json_bytes, verify_v2_approval_binding, verify_v2_decision_hmac, verify_v2_task_plan,
    JcsV2Error, RawJsonValue, V2DigestEnvelope, V2WindowSelector, JCS_V2_SCHEME, MAX_NESTING_DEPTH,
};

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/jarvis_core/fixtures/jcs_v2_corpus.json")
}

fn as_str(v: &RawJsonValue) -> &str {
    match v {
        RawJsonValue::Str(s) => s.as_str(),
        _ => panic!("expected string"),
    }
}

fn get_field<'a>(v: &'a RawJsonValue, key: &str) -> &'a RawJsonValue {
    match v {
        RawJsonValue::Object(entries) => entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, val)| val)
            .unwrap_or_else(|| panic!("missing key {key}")),
        _ => panic!("expected object"),
    }
}

#[test]
fn test_shared_rfc8785_and_v2_corpus() {
    let raw_bytes = fs::read(corpus_path()).expect("read corpus");
    let corpus = parse_v2_json_bytes(&raw_bytes).expect("parse corpus");

    let RawJsonValue::Array(rfc_vecs) = get_field(&corpus, "rfc8785") else {
        panic!("rfc8785 not array");
    };
    for vec in rfc_vecs {
        let name = as_str(get_field(vec, "name"));
        let raw = as_str(get_field(vec, "raw"));
        let expected = as_str(get_field(vec, "expected"));
        let parsed = parse_v2_json_bytes(raw.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let canon = String::from_utf8(jcs_canonicalize(&parsed).unwrap()).unwrap();
        assert_eq!(canon, expected, "rfc8785 mismatch for {name}");
    }

    let RawJsonValue::Array(dom_vecs) = get_field(&corpus, "v2_domains") else {
        panic!("v2_domains not array");
    };
    for vec in dom_vecs {
        let domain = as_str(get_field(vec, "domain"));
        let raw = as_str(get_field(vec, "raw"));
        let exp_canon = as_str(get_field(vec, "expected_canonical"));
        let exp_digest = as_str(get_field(vec, "expected_digest"));
        let (validated, digest) =
            parse_and_digest_v2(domain, raw.as_bytes()).unwrap_or_else(|e| panic!("{domain}: {e}"));
        let canon = String::from_utf8(jcs_canonicalize(&validated).unwrap()).unwrap();
        assert_eq!(canon, exp_canon, "canonical mismatch for {domain}");
        assert_eq!(digest, exp_digest, "digest mismatch for {domain}");
    }

    let RawJsonValue::Array(inv_vecs) = get_field(&corpus, "invalid_raw_json") else {
        panic!("invalid_raw_json not array");
    };
    for vec in inv_vecs {
        let name = as_str(get_field(vec, "name"));
        let raw = as_str(get_field(vec, "raw"));
        assert!(
            parse_v2_json_bytes(raw.as_bytes()).is_err(),
            "expected invalid vector {name} to fail"
        );
    }
}

#[test]
fn test_numeric_token_distinction_limits_and_registry() {
    let raw_bytes = fs::read(corpus_path()).expect("read corpus");
    let corpus = parse_v2_json_bytes(&raw_bytes).expect("parse corpus");
    let RawJsonValue::Array(dom_vecs) = get_field(&corpus, "v2_domains") else {
        panic!();
    };
    let act_raw = dom_vecs
        .iter()
        .find(|v| as_str(get_field(v, "domain")) == "action")
        .map(|v| as_str(get_field(v, "raw")))
        .unwrap();

    for bad_tok in ["5000.0", "5e3", "true", "0", "60001"] {
        let mut_raw = act_raw.replace("\"timeout_ms\":5000", &format!("\"timeout_ms\":{bad_tok}"));
        assert!(matches!(
            parse_and_digest_v2("action", mut_raw.as_bytes()),
            Err(JcsV2Error::Schema(_))
        ));
    }

    // Nesting limit: 64 ok, 65 fails
    let ok_nest = format!(
        "{}{}",
        "[".repeat(MAX_NESTING_DEPTH),
        "]".repeat(MAX_NESTING_DEPTH)
    );
    assert!(parse_v2_json_bytes(ok_nest.as_bytes()).is_ok());
    let bad_nest = format!(
        "{}{}",
        "[".repeat(MAX_NESTING_DEPTH + 1),
        "]".repeat(MAX_NESTING_DEPTH + 1)
    );
    assert!(matches!(
        parse_v2_json_bytes(bad_nest.as_bytes()),
        Err(JcsV2Error::ResourceLimit(_))
    ));

    // Same-wrong-digest replacement attack in Rust
    let task_raw = dom_vecs
        .iter()
        .find(|v| as_str(get_field(v, "domain")) == "task")
        .map(|v| as_str(get_field(v, "raw")))
        .unwrap();
    let expected_task_digest = dom_vecs
        .iter()
        .find(|v| as_str(get_field(v, "domain")) == "task")
        .map(|v| as_str(get_field(v, "expected_digest")))
        .unwrap();
    let bogus = format!("sha256:{}", "0".repeat(64));
    let tampered_task = task_raw.replace(
        dom_vecs
            .iter()
            .find(|v| as_str(get_field(v, "domain")) == "action")
            .map(|v| as_str(get_field(v, "expected_digest")))
            .unwrap(),
        &bogus,
    );
    let (_, recomputed) = parse_and_digest_v2("task", tampered_task.as_bytes()).unwrap();
    assert_ne!(recomputed, bogus);
    assert_ne!(recomputed, expected_task_digest);

    // Direct constructors & provenance discrimination
    assert!(V2WindowSelector::new(" Notepad", true, true).is_err());
    assert!(V2DigestEnvelope::new(
        "jarvis-jcs-sha256-v1",
        "target",
        format!("sha256:{}", "a".repeat(64))
    )
    .is_err());

    let v2_rec = RawJsonValue::Object(vec![(
        "digest_scheme".into(),
        RawJsonValue::Str(JCS_V2_SCHEME.into()),
    )]);
    assert_eq!(discriminate_record_version(&v2_rec, None).unwrap(), "v2");

    let v1_rec = RawJsonValue::Object(vec![(
        "action_plan_digest".into(),
        RawJsonValue::Str("abc".into()),
    )]);
    assert!(discriminate_record_version(&v1_rec, None).is_err());
    assert_eq!(
        discriminate_record_version(&v1_rec, Some("v1_legacy_provenance")).unwrap(),
        "v1"
    );
}

#[test]
fn test_full_plan_and_v2_hmac_verification() {
    let raw_bytes = fs::read(corpus_path()).expect("read corpus");
    let corpus = parse_v2_json_bytes(&raw_bytes).expect("parse corpus");
    let RawJsonValue::Array(dom_vecs) = get_field(&corpus, "v2_domains") else {
        panic!();
    };
    let find_dom = |name: &str| -> (&str, &str) {
        let v = dom_vecs
            .iter()
            .find(|x| as_str(get_field(x, "domain")) == name)
            .unwrap();
        (
            as_str(get_field(v, "raw")),
            as_str(get_field(v, "expected_digest")),
        )
    };

    let (t_raw, _) = find_dom("target");
    let (a_raw, _) = find_dom("arguments");
    let (e_raw, _) = find_dom("expected_effects");
    let (act_raw, act_dig) = find_dom("action");
    let (task_raw, task_dig) = find_dom("task");
    let (ab_raw, _) = find_dom("approval_binding");

    let task_env = verify_v2_task_plan(
        task_raw.as_bytes(),
        &[(
            t_raw.as_bytes(),
            a_raw.as_bytes(),
            e_raw.as_bytes(),
            act_raw.as_bytes(),
        )],
        Some(task_dig),
    )
    .expect("valid V2 task plan");
    assert_eq!(task_env.digest, task_dig);

    let act_env = V2DigestEnvelope::new(JCS_V2_SCHEME, "action", act_dig).unwrap();
    let ab_env = verify_v2_approval_binding(ab_raw.as_bytes(), &task_env, &act_env)
        .expect("valid V2 approval binding");
    assert_eq!(ab_env.digest_domain, "approval_binding");

    // Same-wrong-digest substitution attack: replace BOTH task_digest claim and action_digest with bogus
    let bogus = format!("sha256:{}", "f".repeat(64));
    let forged_task = task_raw.replace(act_dig, &bogus);
    assert!(verify_v2_task_plan(
        forged_task.as_bytes(),
        &[(
            t_raw.as_bytes(),
            a_raw.as_bytes(),
            e_raw.as_bytes(),
            act_raw.as_bytes()
        )],
        Some(&bogus),
    )
    .is_err());

    // V2 Decision HMAC-SHA-256 verification
    let dec_json = format!(
        "{{\"decision_version\":\"jarvis-approval-hmac-v2\",\"permission_decision_id\":\"pd-1\",\"permission_request_id\":\"pr-1\",\"challenge_id\":\"ch-1\",\"challenge_nonce\":\"nonce256\",\"task_id\":\"task-1\",\"action_id\":\"act-1\",\"outcome\":\"approved\",\"approval_binding_digest\":\"{}\",\"approving_principal\":\"S-1-5-21-1-2-3-1002\",\"principal_authenticated\":true,\"approval_method\":\"native_dialog\",\"decided_at_utc\":\"2026-12-14T18:01:00Z\",\"expires_at_utc\":\"2026-12-14T18:06:00Z\",\"one_time\":true,\"max_uses\":1,\"reauth_verified\":true,\"key_id\":\"k-v2-1\"}}",
        ab_env.digest
    );
    let key = b"test-v2-hmac-secret-key-32-bytes";
    let sig = compute_v2_decision_hmac(dec_json.as_bytes(), key).unwrap();
    assert!(sig.starts_with("hmac-sha256:"));
    assert_eq!(sig.len(), 12 + 64);
    verify_v2_decision_hmac(dec_json.as_bytes(), key, &sig).unwrap();
    assert!(verify_v2_decision_hmac(dec_json.as_bytes(), b"wrong-key", &sig).is_err());
    let tampered_dec = dec_json.replace("\"outcome\":\"approved\"", "\"outcome\":\"denied\"");
    assert!(verify_v2_decision_hmac(tampered_dec.as_bytes(), key, &sig).is_err());
}
