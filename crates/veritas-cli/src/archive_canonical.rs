use serde::Serialize;
use serde_json::{Map, Number, Value};
use std::fmt;

/// Identifier for the VERITAS-RS canonical JSON profile.
pub const CANONICAL_FORMAT_VERSION: &str = "veritas-json-v1";

/// Errors produced by canonical serialization.
#[derive(Debug)]
pub enum CanonicalSerializationError {
    Serialization(serde_json::Error),
    FloatingPointNotSupported,
}

impl fmt::Display for CanonicalSerializationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization(error) => {
                write!(formatter, "JSON serialization failed: {error}")
            }
            Self::FloatingPointNotSupported => {
                write!(
                    formatter,
                    "floating-point numbers are not supported by \
                     canonical format {CANONICAL_FORMAT_VERSION}"
                )
            }
        }
    }
}

impl std::error::Error for CanonicalSerializationError {}

/// Convert a serializable value into deterministic canonical JSON bytes.
///
/// Object keys are sorted recursively. Array order is preserved.
/// Floating-point values are rejected by this profile.
///
/// This is a VERITAS-RS-specific format, not a claim of RFC 8785
/// JSON Canonicalization Scheme compatibility.
pub fn canonical_serialize<T: Serialize>(
    value: &T,
) -> Result<Vec<u8>, CanonicalSerializationError> {
    let value = serde_json::to_value(value)
        .map_err(CanonicalSerializationError::Serialization)?;

    let normalized = normalize_value(value)?;

    serde_json::to_vec(&normalized)
        .map_err(CanonicalSerializationError::Serialization)
}

/// Produce a canonical JSON string.
pub fn canonical_serialize_to_string<T: Serialize>(
    value: &T,
) -> Result<String, CanonicalSerializationError> {
    let bytes = canonical_serialize(value)?;

    String::from_utf8(bytes).map_err(|error| {
        CanonicalSerializationError::Serialization(
            serde_json::Error::io(error),
        )
    })
}

/// Recursively normalize JSON values.
fn normalize_value(
    value: Value,
) -> Result<Value, CanonicalSerializationError> {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<(String, Value)> =
                object.into_iter().collect();

            entries.sort_by(|left, right| left.0.cmp(&right.0));

            let mut normalized = Map::new();

            for (key, value) in entries {
                normalized.insert(key, normalize_value(value)?);
            }

            Ok(Value::Object(normalized))
        }

        Value::Array(values) => {
            let normalized = values
                .into_iter()
                .map(normalize_value)
                .collect::<Result<Vec<_>, _>>()?;

            Ok(Value::Array(normalized))
        }

        Value::Number(number) => {
            normalize_number(number).map(Value::Number)
        }

        other => Ok(other),
    }
}

/// Accept integer JSON numbers only.
fn normalize_number(
    number: Number,
) -> Result<Number, CanonicalSerializationError> {
    if number.is_f64() {
        return Err(
            CanonicalSerializationError::FloatingPointNotSupported,
        );
    }

    Ok(number)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_object_keys() {
        let value = json!({
            "z": 1,
            "a": 2,
            "m": 3
        });

        let serialized = canonical_serialize_to_string(&value).unwrap();

        assert_eq!(serialized, r#"{"a":2,"m":3,"z":1}"#);
    }

    #[test]
    fn sorts_nested_object_keys() {
        let value = json!({
            "outer": {
                "z": 1,
                "a": 2
            }
        });

        let serialized = canonical_serialize_to_string(&value).unwrap();

        assert_eq!(
            serialized,
            r#"{"outer":{"a":2,"z":1}}"#
        );
    }

    #[test]
    fn preserves_array_order() {
        let first = json!([3, 2, 1]);
        let second = json!([1, 2, 3]);

        let first_bytes = canonical_serialize(&first).unwrap();
        let second_bytes = canonical_serialize(&second).unwrap();

        assert_ne!(first_bytes, second_bytes);
    }

    #[test]
    fn produces_same_bytes_for_different_key_insertion_orders() {
        let first = json!({
            "name": "VERITAS-RS",
            "version": 1,
            "enabled": true
        });

        let second = json!({
            "enabled": true,
            "version": 1,
            "name": "VERITAS-RS"
        });

        assert_eq!(
            canonical_serialize(&first).unwrap(),
            canonical_serialize(&second).unwrap()
        );
    }

    #[test]
    fn supports_integer_values() {
        let value = json!({
            "positive": 42,
            "negative": -7,
            "zero": 0
        });

        assert!(canonical_serialize(&value).is_ok());
    }

    #[test]
    fn rejects_floating_point_values() {
        let value = json!({
            "measurement": 3.14159
        });

        assert!(matches!(
            canonical_serialize(&value),
            Err(CanonicalSerializationError::FloatingPointNotSupported)
        ));
    }

    #[test]
    fn supports_null_boolean_and_string_values() {
        let value = json!({
            "nothing": null,
            "enabled": true,
            "disabled": false,
            "label": "archive"
        });

        let serialized = canonical_serialize_to_string(&value).unwrap();

        assert_eq!(
            serialized,
            r#"{"disabled":false,"enabled":true,"label":"archive","nothing":null}"#
        );
    }

    #[test]
    fn exposes_format_version() {
        assert_eq!(CANONICAL_FORMAT_VERSION, "veritas-json-v1");
    }
}
