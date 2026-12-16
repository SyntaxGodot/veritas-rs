use serde::{Deserialize, Serialize};

const MAX_RECORDS: usize = 10_000;
const MAX_RECORD_BYTES: usize = 1_048_576;
const MAX_TOTAL_BYTES: usize = 64 * 1_048_576;
const MAX_IDENTIFIER_BYTES: usize = 256;
const MAX_REFERENCES_PER_RECORD: usize = 128;
const MAX_TOTAL_REFERENCES: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ResourceRecord {
    id: String,
    payload_size: usize,
    references: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResourceLimits {
    max_records: usize,
    max_record_bytes: usize,
    max_total_bytes: usize,
    max_identifier_bytes: usize,
    max_references_per_record: usize,
    max_total_references: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_records: MAX_RECORDS,
            max_record_bytes: MAX_RECORD_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            max_identifier_bytes: MAX_IDENTIFIER_BYTES,
            max_references_per_record: MAX_REFERENCES_PER_RECORD,
            max_total_references: MAX_TOTAL_REFERENCES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResourceError {
    TooManyRecords,
    IdentifierTooLarge,
    RecordTooLarge,
    AggregateSizeExceeded,
    TooManyReferencesInRecord,
    TooManyReferencesOverall,
    SizeOverflow,
    EmptyIdentifier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResourceReport {
    record_count: usize,
    total_payload_bytes: usize,
    total_references: usize,
}

fn checked_total_size(
    records: &[ResourceRecord],
) -> Result<usize, ResourceError> {
    records.iter().try_fold(0usize, |total, record| {
        total
            .checked_add(record.payload_size)
            .ok_or(ResourceError::SizeOverflow)
    })
}

fn checked_total_references(
    records: &[ResourceRecord],
) -> Result<usize, ResourceError> {
    records.iter().try_fold(0usize, |total, record| {
        total
            .checked_add(record.references.len())
            .ok_or(ResourceError::SizeOverflow)
    })
}

fn validate_resources(
    records: &[ResourceRecord],
    limits: &ResourceLimits,
) -> Result<ResourceReport, ResourceError> {
    if records.len() > limits.max_records {
        return Err(ResourceError::TooManyRecords);
    }

    for record in records {
        if record.id.is_empty() {
            return Err(ResourceError::EmptyIdentifier);
        }

        if record.id.len() > limits.max_identifier_bytes {
            return Err(ResourceError::IdentifierTooLarge);
        }

        if record.payload_size > limits.max_record_bytes {
            return Err(ResourceError::RecordTooLarge);
        }

        if record.references.len() > limits.max_references_per_record {
            return Err(ResourceError::TooManyReferencesInRecord);
        }
    }

    let total_payload_bytes = checked_total_size(records)?;

    if total_payload_bytes > limits.max_total_bytes {
        return Err(ResourceError::AggregateSizeExceeded);
    }

    let total_references = checked_total_references(records)?;

    if total_references > limits.max_total_references {
        return Err(ResourceError::TooManyReferencesOverall);
    }

    Ok(ResourceReport {
        record_count: records.len(),
        total_payload_bytes,
        total_references,
    })
}

fn record(id: &str, size: usize) -> ResourceRecord {
    ResourceRecord {
        id: id.to_string(),
        payload_size: size,
        references: Vec::new(),
    }
}

#[test]
fn empty_collection_is_valid() {
    let result = validate_resources(
        &[],
        &ResourceLimits::default(),
    );

    assert_eq!(
        result,
        Ok(ResourceReport {
            record_count: 0,
            total_payload_bytes: 0,
            total_references: 0,
        })
    );
}

#[test]
fn one_record_within_limits_is_valid() {
    let records = vec![record("record-001", 1024)];

    let report = validate_resources(
        &records,
        &ResourceLimits::default(),
    )
    .unwrap();

    assert_eq!(report.record_count, 1);
    assert_eq!(report.total_payload_bytes, 1024);
}

#[test]
fn maximum_record_count_is_allowed() {
    let records: Vec<ResourceRecord> = (0..MAX_RECORDS)
        .map(|index| record(&format!("record-{index}"), 1))
        .collect();

    assert!(validate_resources(
        &records,
        &ResourceLimits::default()
    )
    .is_ok());
}

#[test]
fn record_count_above_limit_is_rejected() {
    let records: Vec<ResourceRecord> = (0..=MAX_RECORDS)
        .map(|index| record(&format!("record-{index}"), 1))
        .collect();

    assert_eq!(
        validate_resources(&records, &ResourceLimits::default()),
        Err(ResourceError::TooManyRecords)
    );
}

#[test]
fn maximum_record_size_is_allowed() {
    let records = vec![record("record-001", MAX_RECORD_BYTES)];

    assert!(validate_resources(
        &records,
        &ResourceLimits::default()
    )
    .is_ok());
}

#[test]
fn record_size_above_limit_is_rejected() {
    let records = vec![record("record-001", MAX_RECORD_BYTES + 1)];

    assert_eq!(
        validate_resources(&records, &ResourceLimits::default()),
        Err(ResourceError::RecordTooLarge)
    );
}

#[test]
fn aggregate_size_at_limit_is_allowed() {
    let limits = ResourceLimits {
        max_record_bytes: MAX_TOTAL_BYTES,
        ..ResourceLimits::default()
    };

    let records = vec![
        record("record-a", MAX_TOTAL_BYTES / 2),
        record("record-b", MAX_TOTAL_BYTES / 2),
    ];

    assert!(validate_resources(&records, &limits).is_ok());
}

#[test]
fn aggregate_size_above_limit_is_rejected() {
    let limits = ResourceLimits {
        max_record_bytes: MAX_TOTAL_BYTES,
        ..ResourceLimits::default()
    };

    let records = vec![
        record("record-a", MAX_TOTAL_BYTES / 2),
        record("record-b", MAX_TOTAL_BYTES / 2 + 1),
    ];

    assert_eq!(
        validate_resources(&records, &limits),
        Err(ResourceError::AggregateSizeExceeded)
    );
}

#[test]
fn empty_identifier_is_rejected() {
    let records = vec![record("", 10)];

    assert_eq!(
        validate_resources(&records, &ResourceLimits::default()),
        Err(ResourceError::EmptyIdentifier)
    );
}

#[test]
fn maximum_identifier_size_is_allowed() {
    let id = "a".repeat(MAX_IDENTIFIER_BYTES);
    let records = vec![record(&id, 10)];

    assert!(validate_resources(
        &records,
        &ResourceLimits::default()
    )
    .is_ok());
}

#[test]
fn oversized_identifier_is_rejected() {
    let id = "a".repeat(MAX_IDENTIFIER_BYTES + 1);
    let records = vec![record(&id, 10)];

    assert_eq!(
        validate_resources(&records, &ResourceLimits::default()),
        Err(ResourceError::IdentifierTooLarge)
    );
}

#[test]
fn maximum_references_per_record_is_allowed() {
    let mut item = record("record-001", 10);

    item.references = (0..MAX_REFERENCES_PER_RECORD)
        .map(|index| format!("reference-{index}"))
        .collect();

    assert!(validate_resources(
        &[item],
        &ResourceLimits::default()
    )
    .is_ok());
}

#[test]
fn references_above_per_record_limit_are_rejected() {
    let mut item = record("record-001", 10);

    item.references = (0..=MAX_REFERENCES_PER_RECORD)
        .map(|index| format!("reference-{index}"))
        .collect();

    assert_eq!(
        validate_resources(&[item], &ResourceLimits::default()),
        Err(ResourceError::TooManyReferencesInRecord)
    );
}

#[test]
fn aggregate_reference_limit_is_enforced() {
    let limits = ResourceLimits {
        max_references_per_record: MAX_TOTAL_REFERENCES,
        ..ResourceLimits::default()
    };

    let mut item = record("record-001", 10);

    item.references = (0..=MAX_TOTAL_REFERENCES)
        .map(|index| format!("reference-{index}"))
        .collect();

    assert_eq!(
        validate_resources(&[item], &limits),
        Err(ResourceError::TooManyReferencesOverall)
    );
}

#[test]
fn checked_size_detects_integer_overflow() {
    let records = vec![
        record("record-a", usize::MAX),
        record("record-b", 1),
    ];

    assert_eq!(
        checked_total_size(&records),
        Err(ResourceError::SizeOverflow)
    );
}

#[test]
fn checked_reference_count_is_deterministic() {
    let mut first = record("record-a", 10);
    first.references = vec!["one".to_string(), "two".to_string()];

    let mut second = record("record-b", 20);
    second.references = vec!["three".to_string()];

    let records = vec![first, second];

    assert_eq!(checked_total_references(&records), Ok(3));
    assert_eq!(checked_total_references(&records), Ok(3));
}

#[test]
fn report_contains_exact_resource_totals() {
    let mut first = record("record-a", 100);
    first.references = vec!["ref-a".to_string(), "ref-b".to_string()];

    let mut second = record("record-b", 200);
    second.references = vec!["ref-c".to_string()];

    let report = validate_resources(
        &[first, second],
        &ResourceLimits::default(),
    )
    .unwrap();

    assert_eq!(report.record_count, 2);
    assert_eq!(report.total_payload_bytes, 300);
    assert_eq!(report.total_references, 3);
}

#[test]
fn serialization_roundtrip_preserves_resource_metadata() {
    let mut original = record("record-001", 512);
    original.references = vec![
        "checkpoint/001".to_string(),
        "checkpoint/002".to_string(),
    ];

    let encoded = serde_json::to_vec(&original).unwrap();
    let decoded: ResourceRecord =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn validation_is_deterministic_for_same_input() {
    let records = vec![
        record("record-a", 100),
        record("record-b", 200),
    ];

    let first = validate_resources(
        &records,
        &ResourceLimits::default(),
    );

    let second = validate_resources(
        &records,
        &ResourceLimits::default(),
    );

    assert_eq!(first, second);
}
