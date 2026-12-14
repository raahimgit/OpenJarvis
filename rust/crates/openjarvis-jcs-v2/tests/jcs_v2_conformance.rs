use std::fs;
use std::path::PathBuf;

use openjarvis_jcs_v2::{
    discriminate_record_version, jcs_canonicalize, parse_and_digest_v2, parse_v2_json_bytes,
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
