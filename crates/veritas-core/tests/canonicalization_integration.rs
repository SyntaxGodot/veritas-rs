use serde_json::json;
use veritas_core::canonicalization::{
    canonicalize,
    canonicalize_with_limits,
    CanonicalizationError,
    CanonicalizationLimits,
};

#[test]
fn canonicalization_is_independent_of_object_insertion_order() {
    let first = json!({
        "gamma": 3,
        "alpha": 1,
        "beta": 2
    });

    let second = json!({
        "beta": 2,
        "gamma": 3,
        "alpha": 1
    });

    let first_bytes = canonicalize(&first).unwrap();
    let second_bytes = canonicalize(&second).unwrap();

    assert_eq!(first_bytes.as_bytes(), second_bytes.as_bytes());
}

#[test]
fn canonicalization_preserves_nested_array_order() {
    let first = json!({
        "records": [
            {"id": 1, "value": "first"},
            {"id": 2, "value": "second"}
        ]
    });

    let second = json!({
        "records": [
            {"id": 2, "value": "second"},
            {"id": 1, "value": "first"}
        ]
    });

    let first_bytes = canonicalize(&first).unwrap();
    let second_bytes = canonicalize(&second).unwrap();

    assert_ne!(first_bytes, second_bytes);
}

#[test]
fn canonicalization_handles_empty_containers() {
    let value = json!({
        "array": [],
        "object": {}
    });

    let result = canonicalize(&value).unwrap();

    assert_eq!(
        result.as_bytes(),
        br#"{"array":[],"object":{}}"#
    );
}

#[test]
fn canonicalization_handles_large_unsigned_integer() {
    let value = json!({
        "counter": u64::MAX
    });

    let result = canonicalize(&value).unwrap();

    assert_eq!(
        result.as_bytes(),
        format!(r#"{{"counter":{}}}"#, u64::MAX).as_bytes()
    );
}

#[test]
fn canonicalization_rejects_floating_point_values() {
    let value = json!({
        "ratio": 1.5
    });

    assert_eq!(
        canonicalize(&value),
        Err(CanonicalizationError::UnsupportedNumber)
    );
}

#[test]
fn canonicalization_enforces_output_limit() {
    let value = json!({
        "payload": "veritas"
    });

    let limits = CanonicalizationLimits {
        max_depth: 16,
        max_output_bytes: 4,
    };

    assert_eq!(
        canonicalize_with_limits(&value, limits),
        Err(CanonicalizationError::OutputLimitExceeded)
    );
}

#[test]
fn canonicalization_enforces_nesting_limit() {
    let value = json!({
        "outer": {
            "inner": {
                "value": true
            }
        }
    });

    let limits = CanonicalizationLimits {
        max_depth: 1,
        max_output_bytes: 1024,
    };

    assert_eq!(
        canonicalize_with_limits(&value, limits),
        Err(CanonicalizationError::NestingLimitExceeded)
    );
}

#[test]
fn canonicalization_returns_stable_bytes_across_repeated_calls() {
    let value = json!({
        "artifact": "veritas-rs",
        "version": 1,
        "metadata": {
            "verified": true,
            "labels": ["research", "integrity"]
        }
    });

    let first = canonicalize(&value).unwrap();
    let second = canonicalize(&value).unwrap();
    let third = canonicalize(&value).unwrap();

    assert_eq!(first, second);
    assert_eq!(second, third);
}
