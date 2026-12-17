use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonError {
    Parse(String),
    DuplicateKey(String),
    MaximumDepthExceeded { maximum: usize },
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(message) => write!(f, "JSON parsing failed: {message}"),
            Self::DuplicateKey(key) => {
                write!(f, "duplicate JSON object key: {key}")
            }
            Self::MaximumDepthExceeded { maximum } => {
                write!(f, "JSON maximum depth exceeded: {maximum}")
            }
        }
    }
}

impl std::error::Error for StrictJsonError {}

#[derive(Debug, Clone, Copy)]
pub struct StrictJsonLimits {
    pub max_depth: usize,
}

impl Default for StrictJsonLimits {
    fn default() -> Self {
        Self { max_depth: 128 }
    }
}

pub fn parse_strict_json(input: &[u8]) -> Result<Value, StrictJsonError> {
    parse_strict_json_with_limits(input, StrictJsonLimits::default())
}

pub fn parse_strict_json_with_limits(
    input: &[u8],
    limits: StrictJsonLimits,
) -> Result<Value, StrictJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);

    let value = ValueSeed {
        depth: 0,
        maximum: limits.max_depth,
    }
    .deserialize(&mut deserializer)
    .map_err(|error| StrictJsonError::Parse(error.to_string()))?;

    deserializer
        .end()
        .map_err(|error| StrictJsonError::Parse(error.to_string()))?;

    Ok(value)
}

struct ValueSeed {
    depth: usize,
    maximum: usize,
}

impl<'de> DeserializeSeed<'de> for ValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > self.maximum {
            return Err(serde::de::Error::custom(format!(
                "maximum depth exceeded: {}",
                self.maximum
            )));
        }

        deserializer.deserialize_any(ValueVisitor {
            depth: self.depth,
            maximum: self.maximum,
        })
    }
}

struct ValueVisitor {
    depth: usize,
    maximum: usize,
}

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(value)))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        ValueSeed {
            depth: self.depth + 1,
            maximum: self.maximum,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;

        if next_depth > self.maximum {
            return Err(serde::de::Error::custom(format!(
                "maximum depth exceeded: {}",
                self.maximum
            )));
        }

        let mut values = Vec::new();

        while let Some(value) = sequence.next_element_seed(ValueSeed {
            depth: next_depth,
            maximum: self.maximum,
        })? {
            values.push(value);
        }

        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth + 1;

        if next_depth > self.maximum {
            return Err(serde::de::Error::custom(format!(
                "maximum depth exceeded: {}",
                self.maximum
            )));
        }

        let mut values = Map::new();

        while let Some(key) = object.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON object key: {key}"
                )));
            }

            let value = object.next_value_seed(ValueSeed {
                depth: next_depth,
                maximum: self.maximum,
            })?;

            values.insert(key, value);
        }

        Ok(Value::Object(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_valid_json() {
        let value = parse_strict_json(
            br#"{"name":"VERITAS-RS","version":1}"#,
        )
        .unwrap();

        assert_eq!(
            value,
            json!({"name": "VERITAS-RS", "version": 1})
        );
    }

    #[test]
    fn rejects_duplicate_top_level_keys() {
        let result = parse_strict_json(
            br#"{"value":1,"value":2}"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_duplicate_nested_keys() {
        let result = parse_strict_json(
            br#"{"metadata":{"seed":1,"seed":2}}"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_trailing_data() {
        let result = parse_strict_json(b"{\"valid\":true} false");

        assert!(result.is_err());
    }

    #[test]
    fn rejects_invalid_json() {
        let result = parse_strict_json(b"{invalid}");

        assert!(result.is_err());
    }

    #[test]
    fn accepts_nested_arrays_within_limit() {
        let value = parse_strict_json_with_limits(
            br#"{"items":[[1,2],[3,4]]}"#,
            StrictJsonLimits { max_depth: 4 },
        );

        assert!(value.is_ok());
    }

    #[test]
    fn rejects_excessive_nesting() {
        let result = parse_strict_json_with_limits(
            br#"{"a":{"b":{"c":1}}}"#,
            StrictJsonLimits { max_depth: 2 },
        );

        assert!(result.is_err());
    }

    #[test]
    fn parses_null_boolean_and_numbers() {
        let value = parse_strict_json(
            br#"{"null":null,"enabled":true,"count":42}"#,
        )
        .unwrap();

        assert_eq!(value["null"], Value::Null);
        assert_eq!(value["enabled"], Value::Bool(true));
        assert_eq!(value["count"], json!(42));
    }
}
