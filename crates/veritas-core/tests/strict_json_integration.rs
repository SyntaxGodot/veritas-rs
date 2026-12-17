use serde_json::json;

use veritas_core::canonicalization::canonicalize;
use veritas_core::strict_json::{
    parse_strict_json,
    parse_strict_json_with_limits,
    StrictJsonLimits,
};

#[test]
fn parses_a_research_artifact() {
    let input = br#"{
        "name": "VERITAS-RS",
        "version": 1,
        "metadata": {
            "reproducible": true,
            "seed": 42
        }
    }"#;

    let parsed = parse_strict_json(input).unwrap();

    assert_eq!(parsed["name"], "VERITAS-RS");
    assert_eq!(parsed["version"], 1);
    assert_eq!(parsed["metadata"]["seed"], 42);
}

#[test]
fn rejects_duplicate_top_level_keys() {
    let input = br#"{"artifact":"first","artifact":"second"}"#;

    assert!(parse_strict_json(input).is_err());
}

#[test]
fn rejects_duplicate_nested_keys() {
    let input = br#"{"metadata":{"seed":1,"seed":2}}"#;

    assert!(parse_strict_json(input).is_err());
}

#[test]
fn rejects_duplicate_keys_with_escaped_equivalent_names() {
    let input = br#"{"name":"first","na\u006de":"second"}"#;

    assert!(parse_strict_json(input).is_err());
}

#[test]
fn rejects_trailing_json_values() {
    let input = br#"{"valid":true} {"another":true}"#;

    assert!(parse_strict_json(input).is_err());
}

#[test]
fn rejects_malformed_utf8() {
    let input = [b'{', b'"', b'x', b'"', b':', b'"', 0xff, b'"', b'}'];

    assert!(parse_strict_json(&input).is_err());
}

#[test]
fn rejects_excessive_nesting() {
    let input = br#"{"a":{"b":{"c":{"d":1}}}}"#;

    let result = parse_strict_json_with_limits(
        input,
        StrictJsonLimits { max_depth: 2 },
    );

    assert!(result.is_err());
}

#[test]
fn accepts_document_within_nesting_limit() {
    let input = br#"{"a":{"b":1}}"#;

    let result = parse_strict_json_with_limits(
        input,
        StrictJsonLimits { max_depth: 2 },
    );

    assert!(result.is_ok());
}

#[test]
fn canonicalizes_parsed_json() {
    let input = br#"{"z":3,"a":1,"m":2}"#;

    let parsed = parse_strict_json(input).unwrap();
    let canonical = canonicalize(&parsed).unwrap();

    assert_eq!(
        canonical.as_bytes(),
        br#"{"a":1,"m":2,"z":3}"#
    );
}

#[test]
fn equivalent_key_order_produces_same_canonical_bytes() {
    let first = parse_strict_json(
        br#"{"alpha":1,"beta":2,"gamma":3}"#,
    )
    .unwrap();

    let second = parse_strict_json(
        br#"{"gamma":3,"alpha":1,"beta":2}"#,
    )
    .unwrap();

    let first_bytes = canonicalize(&first).unwrap();
    let second_bytes = canonicalize(&second).unwrap();

    assert_eq!(first_bytes, second_bytes);
}

#[test]
fn preserves_json_null_and_boolean_values() {
    let parsed = parse_strict_json(
        br#"{"missing":null,"enabled":true,"disabled":false}"#,
    )
    .unwrap();

    assert_eq!(
        parsed,
        json!({
            "missing": null,
            "enabled": true,
            "disabled": false
        })
    );
}
