use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_INPUT_BYTES: usize = 1_048_576;
const MAX_IDENTIFIER_BYTES: usize = 256;
const MAX_SEQUENCE: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FuzzTrustRecord {
    record_id: String,
    domain_id: String,
    sequence: u64,
    payload_digest: String,
    payload_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InputError {
    InputTooLarge,
    InvalidJson,
    EmptyIdentifier,
    IdentifierTooLong,
    InvalidIdentifier,
    InvalidSequence,
    InvalidDigest,
    PayloadTooLarge,
}

fn digest(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-TRUST-INPUT-FUZZ-V1");
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.')
        })
        && value != "."
        && value != ".."
}

fn validate_record(record: &FuzzTrustRecord) -> Result<(), InputError> {
    if record.record_id.is_empty() || record.domain_id.is_empty() {
        return Err(InputError::EmptyIdentifier);
    }

    if record.record_id.len() > MAX_IDENTIFIER_BYTES
        || record.domain_id.len() > MAX_IDENTIFIER_BYTES
    {
        return Err(InputError::IdentifierTooLong);
    }

    if !valid_identifier(&record.record_id)
        || !valid_identifier(&record.domain_id)
    {
        return Err(InputError::InvalidIdentifier);
    }

    if record.sequence == 0 || record.sequence > MAX_SEQUENCE {
        return Err(InputError::InvalidSequence);
    }

    if record.payload_digest.len() != 64
        || !record
            .payload_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(InputError::InvalidDigest);
    }

    if record.payload_size > MAX_INPUT_BYTES {
        return Err(InputError::PayloadTooLarge);
    }

    Ok(())
}

fn parse_and_validate(input: &[u8]) -> Result<FuzzTrustRecord, InputError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(InputError::InputTooLarge);
    }

    let record: FuzzTrustRecord =
        serde_json::from_slice(input).map_err(|_| InputError::InvalidJson)?;

    validate_record(&record)?;

    Ok(record)
}

fn valid_record_json() -> Vec<u8> {
    let record = FuzzTrustRecord {
        record_id: "record-001".to_string(),
        domain_id: "research-domain".to_string(),
        sequence: 1,
        payload_digest: digest(b"payload"),
        payload_size: 7,
    };

    serde_json::to_vec(&record).unwrap()
}

#[test]
fn valid_json_is_accepted() {
    let result = parse_and_validate(&valid_record_json());

    assert!(result.is_ok());
}

#[test]
fn empty_input_is_rejected() {
    assert_eq!(
        parse_and_validate(b""),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn truncated_json_is_rejected() {
    assert_eq!(
        parse_and_validate(
            br#"{"record_id":"record-001","domain_id":"domain""#
        ),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn invalid_utf8_is_rejected() {
    assert_eq!(
        parse_and_validate(&[0xff, 0xfe, 0xfd]),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn oversized_input_is_rejected_before_parsing() {
    let input = vec![b'a'; MAX_INPUT_BYTES + 1];

    assert_eq!(
        parse_and_validate(&input),
        Err(InputError::InputTooLarge)
    );
}

#[test]
fn unknown_fields_are_rejected() {
    let input = br#"{
        "record_id":"record-001",
        "domain_id":"domain",
        "sequence":1,
        "payload_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "payload_size":10,
        "unexpected":"value"
    }"#;

    assert_eq!(
        parse_and_validate(input),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn null_record_is_rejected() {
    assert_eq!(
        parse_and_validate(b"null"),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn array_root_is_rejected() {
    assert_eq!(
        parse_and_validate(b"[]"),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn string_root_is_rejected() {
    assert_eq!(
        parse_and_validate(br#""record""#),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn duplicate_json_fields_are_rejected_by_serde() {
    let input = br#"{
        "record_id":"first",
        "record_id":"second",
        "domain_id":"domain",
        "sequence":1,
        "payload_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "payload_size":10
    }"#;

    assert_eq!(
        parse_and_validate(input),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn missing_required_field_is_rejected() {
    let input = br#"{
        "record_id":"record-001",
        "domain_id":"domain",
        "sequence":1,
        "payload_size":10
    }"#;

    assert_eq!(
        parse_and_validate(input),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn negative_sequence_is_rejected_during_deserialization() {
    let input = br#"{
        "record_id":"record-001",
        "domain_id":"domain",
        "sequence":-1,
        "payload_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "payload_size":10
    }"#;

    assert_eq!(
        parse_and_validate(input),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn floating_point_sequence_is_rejected() {
    let input = br#"{
        "record_id":"record-001",
        "domain_id":"domain",
        "sequence":1.5,
        "payload_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "payload_size":10
    }"#;

    assert_eq!(
        parse_and_validate(input),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn sequence_overflow_is_rejected() {
    let input = br#"{
        "record_id":"record-001",
        "domain_id":"domain",
        "sequence":18446744073709551616,
        "payload_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "payload_size":10
    }"#;

    assert_eq!(
        parse_and_validate(input),
        Err(InputError::InvalidJson)
    );
}

#[test]
fn zero_sequence_is_rejected() {
    let mut record: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    record.sequence = 0;

    assert_eq!(
        validate_record(&record),
        Err(InputError::InvalidSequence)
    );
}

#[test]
fn excessively_large_sequence_is_rejected() {
    let mut record: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    record.sequence = MAX_SEQUENCE + 1;

    assert_eq!(
        validate_record(&record),
        Err(InputError::InvalidSequence)
    );
}

#[test]
fn empty_identifier_is_rejected() {
    let mut record: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    record.record_id.clear();

    assert_eq!(
        validate_record(&record),
        Err(InputError::EmptyIdentifier)
    );
}

#[test]
fn oversized_identifier_is_rejected() {
    let mut record: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    record.record_id = "x".repeat(MAX_IDENTIFIER_BYTES + 1);

    assert_eq!(
        validate_record(&record),
        Err(InputError::IdentifierTooLong)
    );
}

#[test]
fn path_traversal_identifier_is_rejected() {
    let mut record: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    record.record_id = "../private".to_string();

    assert_eq!(
        validate_record(&record),
        Err(InputError::InvalidIdentifier)
    );
}

#[test]
fn malformed_digest_is_rejected() {
    let mut record: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    record.payload_digest = "not-a-digest".to_string();

    assert_eq!(
        validate_record(&record),
        Err(InputError::InvalidDigest)
    );
}

#[test]
fn oversized_payload_metadata_is_rejected() {
    let mut record: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    record.payload_size = MAX_INPUT_BYTES + 1;

    assert_eq!(
        validate_record(&record),
        Err(InputError::PayloadTooLarge)
    );
}

#[test]
fn repeated_validation_is_deterministic() {
    let input = valid_record_json();

    assert_eq!(
        parse_and_validate(&input),
        parse_and_validate(&input)
    );
}

#[test]
fn serialization_roundtrip_preserves_record() {
    let original: FuzzTrustRecord =
        serde_json::from_slice(&valid_record_json()).unwrap();

    let encoded = serde_json::to_vec(&original).unwrap();
    let decoded: FuzzTrustRecord =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn digest_changes_when_payload_changes() {
    assert_ne!(digest(b"alpha"), digest(b"beta"));
}

#[test]
fn arbitrary_short_byte_sequences_do_not_panic() {
    for length in 0..512 {
        let input: Vec<u8> = (0..length)
            .map(|index| (index.wrapping_mul(37) % 256) as u8)
            .collect();

        let _ = parse_and_validate(&input);
    }
}
