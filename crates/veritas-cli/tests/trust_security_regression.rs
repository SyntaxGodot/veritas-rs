use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_RECORDS: usize = 10_000;
const MAX_IDENTIFIER_LENGTH: usize = 256;
const MAX_PAYLOAD_SIZE: usize = 1_048_576;
const MAX_REFERENCES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustRecord {
    record_id: String,
    domain_id: String,
    sequence: u64,
    payload_digest: String,
    payload_size: usize,
    references: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SecurityFinding {
    TooManyRecords,
    EmptyIdentifier,
    IdentifierTooLong,
    InvalidIdentifier,
    InvalidSequence,
    InvalidDigest,
    PayloadTooLarge,
    TooManyReferences,
    InvalidReference,
    DuplicateRecord,
    DuplicateReference,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SecurityReport {
    accepted: usize,
    rejected: usize,
    findings: Vec<(String, SecurityFinding)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SecurityError {
    EmptyIdentifier,
    IdentifierTooLong,
    InvalidIdentifier,
    InvalidSequence,
    InvalidDigest,
    PayloadTooLarge,
    TooManyReferences,
    InvalidReference,
    DuplicateReference,
}

fn hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-TRUST-SECURITY-REGRESSION-V1");
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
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

fn validate_reference(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_IDENTIFIER_LENGTH
        || value.contains('\\')
        || value.contains('\0')
    {
        return false;
    }

    let normalized = value.replace('\\', "/");

    if normalized.starts_with('/')
        || normalized.starts_with("//")
    {
        return false;
    }

    if normalized.contains(':') {
        return false;
    }

    !normalized
        .split('/')
        .any(|component| component == ".." || component == ".")
}

impl TrustRecord {
    fn validate(&self) -> Result<(), SecurityError> {
        if self.record_id.is_empty() || self.domain_id.is_empty() {
            return Err(SecurityError::EmptyIdentifier);
        }

        if self.record_id.len() > MAX_IDENTIFIER_LENGTH
            || self.domain_id.len() > MAX_IDENTIFIER_LENGTH
        {
            return Err(SecurityError::IdentifierTooLong);
        }

        if !valid_identifier(&self.record_id)
            || !valid_identifier(&self.domain_id)
        {
            return Err(SecurityError::InvalidIdentifier);
        }

        if self.sequence == 0 {
            return Err(SecurityError::InvalidSequence);
        }

        if !valid_digest(&self.payload_digest) {
            return Err(SecurityError::InvalidDigest);
        }

        if self.payload_size > MAX_PAYLOAD_SIZE {
            return Err(SecurityError::PayloadTooLarge);
        }

        if self.references.len() > MAX_REFERENCES {
            return Err(SecurityError::TooManyReferences);
        }

        let mut references = BTreeSet::new();

        for reference in &self.references {
            if !validate_reference(reference) {
                return Err(SecurityError::InvalidReference);
            }

            if !references.insert(reference) {
                return Err(SecurityError::DuplicateReference);
            }
        }

        Ok(())
    }
}

fn validate_records(records: &[TrustRecord]) -> SecurityReport {
    let mut findings = Vec::new();
    let mut accepted = 0;
    let mut rejected = 0;
    let mut record_ids = BTreeSet::new();

    if records.len() > MAX_RECORDS {
        return SecurityReport {
            accepted: 0,
            rejected: records.len(),
            findings: vec![(
                "record-set".to_string(),
                SecurityFinding::TooManyRecords,
            )],
        };
    }

    for record in records {
        if let Err(error) = record.validate() {
            rejected += 1;

            let finding = match error {
                SecurityError::EmptyIdentifier =>
                    SecurityFinding::EmptyIdentifier,
                SecurityError::IdentifierTooLong =>
                    SecurityFinding::IdentifierTooLong,
                SecurityError::InvalidIdentifier =>
                    SecurityFinding::InvalidIdentifier,
                SecurityError::InvalidSequence =>
                    SecurityFinding::InvalidSequence,
                SecurityError::InvalidDigest =>
                    SecurityFinding::InvalidDigest,
                SecurityError::PayloadTooLarge =>
                    SecurityFinding::PayloadTooLarge,
                SecurityError::TooManyReferences =>
                    SecurityFinding::TooManyReferences,
                SecurityError::InvalidReference =>
                    SecurityFinding::InvalidReference,
                SecurityError::DuplicateReference =>
                    SecurityFinding::DuplicateReference,
            };

            findings.push((record.record_id.clone(), finding));
            continue;
        }

        if !record_ids.insert(record.record_id.as_str()) {
            rejected += 1;
            findings.push((
                record.record_id.clone(),
                SecurityFinding::DuplicateRecord,
            ));
            continue;
        }

        accepted += 1;
    }

    SecurityReport {
        accepted,
        rejected,
        findings,
    }
}

fn record(id: &str, payload: &[u8]) -> TrustRecord {
    TrustRecord {
        record_id: id.to_string(),
        domain_id: "test-domain".to_string(),
        sequence: 1,
        payload_digest: hash(payload),
        payload_size: payload.len(),
        references: vec!["checkpoint/001".to_string()],
    }
}

#[test]
fn valid_record_is_accepted() {
    let item = record("record-001", b"payload");

    assert_eq!(item.validate(), Ok(()));
}

#[test]
fn empty_record_identifier_is_rejected() {
    let mut item = record("record-001", b"payload");
    item.record_id.clear();

    assert_eq!(
        item.validate(),
        Err(SecurityError::EmptyIdentifier)
    );
}

#[test]
fn oversized_identifier_is_rejected() {
    let mut item = record("record-001", b"payload");
    item.record_id = "a".repeat(MAX_IDENTIFIER_LENGTH + 1);

    assert_eq!(
        item.validate(),
        Err(SecurityError::IdentifierTooLong)
    );
}

#[test]
fn invalid_identifier_characters_are_rejected() {
    let mut item = record("record-001", b"payload");
    item.record_id = "record/../../admin".to_string();

    assert_eq!(
        item.validate(),
        Err(SecurityError::InvalidIdentifier)
    );
}

#[test]
fn zero_sequence_is_rejected() {
    let mut item = record("record-001", b"payload");
    item.sequence = 0;

    assert_eq!(
        item.validate(),
        Err(SecurityError::InvalidSequence)
    );
}

#[test]
fn malformed_digest_is_rejected() {
    let mut item = record("record-001", b"payload");
    item.payload_digest = "not-a-digest".to_string();

    assert_eq!(
        item.validate(),
        Err(SecurityError::InvalidDigest)
    );
}

#[test]
fn oversized_payload_is_rejected() {
    let mut item = record("record-001", b"payload");
    item.payload_size = MAX_PAYLOAD_SIZE + 1;

    assert_eq!(
        item.validate(),
        Err(SecurityError::PayloadTooLarge)
    );
}

#[test]
fn maximum_payload_size_is_allowed() {
    let mut item = record("record-001", b"payload");
    item.payload_size = MAX_PAYLOAD_SIZE;

    assert_eq!(item.validate(), Ok(()));
}

#[test]
fn too_many_references_are_rejected() {
    let mut item = record("record-001", b"payload");
    item.references = (0..=MAX_REFERENCES)
        .map(|index| format!("reference-{index}"))
        .collect();

    assert_eq!(
        item.validate(),
        Err(SecurityError::TooManyReferences)
    );
}

#[test]
fn duplicate_references_are_rejected() {
    let mut item = record("record-001", b"payload");
    item.references = vec![
        "checkpoint/001".to_string(),
        "checkpoint/001".to_string(),
    ];

    assert_eq!(
        item.validate(),
        Err(SecurityError::DuplicateReference)
    );
}

#[test]
fn parent_directory_reference_is_rejected() {
    assert!(!validate_reference("../secret"));
    assert!(!validate_reference("checkpoint/../../secret"));
}

#[test]
fn absolute_reference_is_rejected() {
    assert!(!validate_reference("/etc/passwd"));
    assert!(!validate_reference("//server/share"));
}

#[test]
fn windows_drive_reference_is_rejected() {
    assert!(!validate_reference("C:/private/file"));
    assert!(!validate_reference("C:\\private\\file"));
}

#[test]
fn embedded_null_reference_is_rejected() {
    assert!(!validate_reference("checkpoint/\0secret"));
}

#[test]
fn safe_nested_reference_is_accepted() {
    assert!(validate_reference("checkpoints/2026/001.json"));
}

#[test]
fn duplicate_record_identifiers_are_detected() {
    let first = record("duplicate-id", b"first");
    let second = record("duplicate-id", b"second");

    let report = validate_records(&[first, second]);

    assert_eq!(report.accepted, 1);
    assert_eq!(report.rejected, 1);
    assert!(report.findings.iter().any(|(_, finding)| {
        *finding == SecurityFinding::DuplicateRecord
    }));
}

#[test]
fn oversized_record_collection_is_rejected() {
    let records: Vec<TrustRecord> = (0..=MAX_RECORDS)
        .map(|index| record(&format!("record-{index}"), b"payload"))
        .collect();

    let report = validate_records(&records);

    assert_eq!(report.accepted, 0);
    assert_eq!(report.rejected, MAX_RECORDS + 1);
    assert_eq!(
        report.findings[0].1,
        SecurityFinding::TooManyRecords
    );
}

#[test]
fn mixed_valid_and_invalid_records_are_reported() {
    let valid = record("valid-record", b"payload");

    let mut invalid = record("invalid-record", b"payload");
    invalid.payload_digest = "bad".to_string();

    let report = validate_records(&[valid, invalid]);

    assert_eq!(report.accepted, 1);
    assert_eq!(report.rejected, 1);
}

#[test]
fn record_serialization_roundtrip_is_stable() {
    let original = record("record-001", b"payload");

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: TrustRecord =
        serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn digest_is_sensitive_to_payload_changes() {
    assert_ne!(hash(b"payload-a"), hash(b"payload-b"));
}

#[test]
fn record_validation_is_deterministic() {
    let records = vec![
        record("record-001", b"one"),
        record("record-002", b"two"),
    ];

    assert_eq!(
        validate_records(&records),
        validate_records(&records)
    );
}
