use serde_json::{Map, Number, Value};
use std::fmt;

const DEFAULT_MAX_DEPTH: usize = 128;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalizationError {
    UnsupportedNumber,
    NestingLimitExceeded,
    OutputLimitExceeded,
    SerializationFailure,
}

impl fmt::Display for CanonicalizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedNumber => {
                write!(formatter, "floating-point numbers are not supported")
            }
            Self::NestingLimitExceeded => {
                write!(formatter, "maximum JSON nesting depth exceeded")
            }
            Self::OutputLimitExceeded => {
                write!(formatter, "canonical output size limit exceeded")
            }
            Self::SerializationFailure => {
                write!(formatter, "JSON serialization failed")
            }
        }
    }
}

impl std::error::Error for CanonicalizationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalizationLimits {
    pub max_depth: usize,
    pub max_output_bytes: usize,
}

impl Default for CanonicalizationLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalBytes {
    bytes: Vec<u8>,
}

impl CanonicalBytes {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

pub fn canonicalize(
    value: &Value,
) -> Result<CanonicalBytes, CanonicalizationError> {
    canonicalize_with_limits(value, CanonicalizationLimits::default())
}

pub fn canonicalize_with_limits(
    value: &Value,
    limits: CanonicalizationLimits,
) -> Result<CanonicalBytes, CanonicalizationError> {
    let mut output = Vec::new();

    write_value(value, 0, &limits, &mut output)?;

    Ok(CanonicalBytes { bytes: output })
}

fn write_value(
    value: &Value,
    depth: usize,
    limits: &CanonicalizationLimits,
    output: &mut Vec<u8>,
) -> Result<(), CanonicalizationError> {
    if depth > limits.max_depth {
        return Err(CanonicalizationError::NestingLimitExceeded);
    }

    match value {
        Value::Null => append(output, b"null", limits),

        Value::Bool(true) => append(output, b"true", limits),

        Value::Bool(false) => append(output, b"false", limits),

        Value::Number(number) => {
            write_number(number, limits, output)
        }

        Value::String(string) => {
            let encoded = serde_json::to_vec(string)
                .map_err(|_| CanonicalizationError::SerializationFailure)?;

            append(output, &encoded, limits)
        }

        Value::Array(values) => {
            append(output, b"[", limits)?;

            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    append(output, b",", limits)?;
                }

                write_value(item, depth + 1, limits, output)?;
            }

            append(output, b"]", limits)
        }

        Value::Object(object) => {
            write_object(object, depth, limits, output)
        }
    }
}

fn write_number(
    number: &Number,
    limits: &CanonicalizationLimits,
    output: &mut Vec<u8>,
) -> Result<(), CanonicalizationError> {
    let encoded = if let Some(value) = number.as_i64() {
        value.to_string()
    } else if let Some(value) = number.as_u64() {
        value.to_string()
    } else {
        return Err(CanonicalizationError::UnsupportedNumber);
    };

    append(output, encoded.as_bytes(), limits)
}

fn write_object(
    object: &Map<String, Value>,
    depth: usize,
    limits: &CanonicalizationLimits,
    output: &mut Vec<u8>,
) -> Result<(), CanonicalizationError> {
    let mut entries: Vec<(&String, &Value)> = object.iter().collect();

    entries.sort_unstable_by(|left, right| {
        left.0.as_bytes().cmp(right.0.as_bytes())
    });

    append(output, b"{", limits)?;

    for (index, (key, value)) in entries.iter().enumerate() {
        if index > 0 {
            append(output, b",", limits)?;
        }

        let encoded_key = serde_json::to_vec(key)
            .map_err(|_| CanonicalizationError::SerializationFailure)?;

        append(output, &encoded_key, limits)?;
        append(output, b":", limits)?;

        write_value(value, depth + 1, limits, output)?;
    }

    append(output, b"}", limits)
}

fn append(
    output: &mut Vec<u8>,
    bytes: &[u8],
    limits: &CanonicalizationLimits,
) -> Result<(), CanonicalizationError> {
    let new_length = output
        .len()
        .checked_add(bytes.len())
        .ok_or(CanonicalizationError::OutputLimitExceeded)?;

    if new_length > limits.max_output_bytes {
        return Err(CanonicalizationError::OutputLimitExceeded);
    }

    output.extend_from_slice(bytes);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Value {
        serde_json::from_str(input).expect("valid test JSON")
    }

    #[test]
    fn object_key_order_is_deterministic() {
        let first = parse(r#"{"z":1,"a":2,"m":3}"#);
        let second = parse(r#"{"m":3,"z":1,"a":2}"#);

        let first_bytes = canonicalize(&first).unwrap();
        let second_bytes = canonicalize(&second).unwrap();

        assert_eq!(first_bytes, second_bytes);
        assert_eq!(
            first_bytes.as_bytes(),
            br#"{"a":2,"m":3,"z":1}"#
        );
    }

    #[test]
    fn array_order_is_preserved() {
        let first = parse("[1,2,3]");
        let second = parse("[3,2,1]");

        assert_ne!(
            canonicalize(&first).unwrap(),
            canonicalize(&second).unwrap()
        );
    }

    #[test]
    fn nested_objects_are_canonicalized() {
        let value = parse(
            r#"{"outer":{"z":1,"a":2},"items":[{"y":3,"b":4}]}"#
        );

        let result = canonicalize(&value).unwrap();

        assert_eq!(
            result.as_bytes(),
            br#"{"items":[{"b":4,"y":3}],"outer":{"a":2,"z":1}}"#
        );
    }

    #[test]
    fn strings_use_deterministic_json_escaping() {
        let value = Value::String("line\nbreak".to_string());

        let result = canonicalize(&value).unwrap();

        assert_eq!(result.as_bytes(), br#""line\nbreak""#);
    }

    #[test]
    fn booleans_and_null_are_supported() {
        assert_eq!(
            canonicalize(&Value::Null).unwrap().as_bytes(),
            b"null"
        );

        assert_eq!(
            canonicalize(&Value::Bool(true)).unwrap().as_bytes(),
            b"true"
        );

        assert_eq!(
            canonicalize(&Value::Bool(false)).unwrap().as_bytes(),
            b"false"
        );
    }

    #[test]
    fn integer_values_are_supported() {
        let value = parse(r#"{"positive":42,"negative":-17}"#);
        let result = canonicalize(&value).unwrap();

        assert_eq!(
            result.as_bytes(),
            br#"{"negative":-17,"positive":42}"#
        );
    }

    #[test]
    fn floating_point_values_are_rejected() {
        let value = parse(r#"{"measurement":1.25}"#);

        assert_eq!(
            canonicalize(&value),
            Err(CanonicalizationError::UnsupportedNumber)
        );
    }

    #[test]
    fn output_size_limit_is_enforced() {
        let value = parse(r#"{"payload":"large"}"#);

        let limits = CanonicalizationLimits {
            max_depth: 128,
            max_output_bytes: 4,
        };

        assert_eq!(
            canonicalize_with_limits(&value, limits),
            Err(CanonicalizationError::OutputLimitExceeded)
        );
    }

    #[test]
    fn nesting_limit_is_enforced() {
        let value = parse(r#"{"a":{"b":{"c":1}}}"#);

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
    fn canonical_output_is_stable() {
        let value = parse(r#"{"z":[3,2,1],"a":{"x":true}}"#);

        let first = canonicalize(&value).unwrap();
        let second = canonicalize(&value).unwrap();

        assert_eq!(first, second);
    }
}
