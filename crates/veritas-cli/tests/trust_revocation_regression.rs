use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum RevocationStatus {
    Active,
    Revoked,
    Expired,
    Unknown,
    Stale,
    Invalid,
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum RevocationReason {
    KeyCompromise,
    Superseded,
    CessationOfOperation,
    PrivilegeWithdrawn,
    Unspecified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RevocationRecord {
    record_id: String,
    key_id: String,
    sequence: u64,
    effective_at: u64,
    issued_at: u64,
    reason: RevocationReason,
    revoked: bool,
    previous_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RevocationError {
    EmptyIdentifier,
    InvalidIdentifier,
    InvalidSequence,
    InvalidTimestamp,
    FutureIssueTime,
    InvalidDigest,
    DuplicateRecord,
    DuplicateSequence,
    ConflictingStatus,
    StaleInformation,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.')
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn record_digest(record: &RevocationRecord) -> String {
    let encoded = serde_json::to_vec(record).unwrap_or_default();
    let mut hasher = Sha256::new();

    hasher.update(b"VERITAS-REVOCATION-REGRESSION-V1");
    hasher.update((encoded.len() as u64).to_be_bytes());
    hasher.update(encoded);

    format!("{:x}", hasher.finalize())
}

fn validate_record(
    record: &RevocationRecord,
    evaluation_time: u64,
) -> Result<(), RevocationError> {
    if record.record_id.is_empty() || record.key_id.is_empty() {
        return Err(RevocationError::EmptyIdentifier);
    }

    if !valid_identifier(&record.record_id)
        || !valid_identifier(&record.key_id)
    {
        return Err(RevocationError::InvalidIdentifier);
    }

    if record.sequence == 0 {
        return Err(RevocationError::InvalidSequence);
    }

    if record.issued_at == 0 || record.effective_at == 0 {
        return Err(RevocationError::InvalidTimestamp);
    }

    if record.effective_at < record.issued_at {
        return Err(RevocationError::InvalidTimestamp);
    }

    if record.issued_at > evaluation_time {
        return Err(RevocationError::FutureIssueTime);
    }

    if let Some(previous) = &record.previous_digest {
        if !valid_digest(previous) {
            return Err(RevocationError::InvalidDigest);
        }
    }

    Ok(())
}

fn evaluate_status(
    records: &[RevocationRecord],
    key_id: &str,
    evaluation_time: u64,
    max_age: u64,
) -> Result<RevocationStatus, RevocationError> {
    if key_id.is_empty() {
        return Err(RevocationError::EmptyIdentifier);
    }

    let mut record_ids = BTreeSet::new();
    let mut sequences = BTreeSet::new();
    let mut applicable = Vec::new();

    for record in records {
        validate_record(record, evaluation_time)?;

        if !record_ids.insert(record.record_id.as_str()) {
            return Err(RevocationError::DuplicateRecord);
        }

        if !sequences.insert((record.key_id.as_str(), record.sequence)) {
            return Err(RevocationError::DuplicateSequence);
        }

        if record.key_id == key_id
            && record.effective_at <= evaluation_time
        {
            applicable.push(record);
        }
    }

    if applicable.is_empty() {
        return Ok(RevocationStatus::Unknown);
    }

    applicable.sort_by_key(|record| record.sequence);

    let latest = applicable.last().unwrap();

    if evaluation_time.saturating_sub(latest.issued_at) > max_age {
        return Ok(RevocationStatus::Stale);
    }

    if applicable.iter().any(|record| {
        record.sequence == latest.sequence
            && record.revoked != latest.revoked
    }) {
        return Err(RevocationError::ConflictingStatus);
    }

    if latest.revoked {
        Ok(RevocationStatus::Revoked)
    } else {
        Ok(RevocationStatus::Active)
    }
}

fn record(
    id: &str,
    key_id: &str,
    sequence: u64,
    issued_at: u64,
    effective_at: u64,
    revoked: bool,
) -> RevocationRecord {
    RevocationRecord {
        record_id: id.to_string(),
        key_id: key_id.to_string(),
        sequence,
        effective_at,
        issued_at,
        reason: RevocationReason::Unspecified,
        revoked,
        previous_digest: None,
    }
}

#[test]
fn valid_active_record_is_accepted() {
    let item = record("rev-001", "key-001", 1, 100, 100, false);

    assert_eq!(validate_record(&item, 200), Ok(()));
}

#[test]
fn valid_revocation_record_is_accepted() {
    let item = record("rev-001", "key-001", 1, 100, 100, true);

    assert_eq!(validate_record(&item, 200), Ok(()));
}

#[test]
fn empty_record_identifier_is_rejected() {
    let mut item = record("rev-001", "key-001", 1, 100, 100, true);
    item.record_id.clear();

    assert_eq!(
        validate_record(&item, 200),
        Err(RevocationError::EmptyIdentifier)
    );
}

#[test]
fn malformed_key_identifier_is_rejected() {
    let item = record("rev-001", "../key", 1, 100, 100, true);

    assert_eq!(
        validate_record(&item, 200),
        Err(RevocationError::InvalidIdentifier)
    );
}

#[test]
fn zero_sequence_is_rejected() {
    let item = record("rev-001", "key-001", 0, 100, 100, true);

    assert_eq!(
        validate_record(&item, 200),
        Err(RevocationError::InvalidSequence)
    );
}

#[test]
fn zero_issue_timestamp_is_rejected() {
    let item = record("rev-001", "key-001", 1, 0, 100, true);

    assert_eq!(
        validate_record(&item, 200),
        Err(RevocationError::InvalidTimestamp)
    );
}

#[test]
fn effective_time_before_issue_time_is_rejected() {
    let item = record("rev-001", "key-001", 1, 200, 100, true);

    assert_eq!(
        validate_record(&item, 300),
        Err(RevocationError::InvalidTimestamp)
    );
}

#[test]
fn future_issue_time_is_rejected() {
    let item = record("rev-001", "key-001", 1, 300, 300, true);

    assert_eq!(
        validate_record(&item, 200),
        Err(RevocationError::FutureIssueTime)
    );
}

#[test]
fn malformed_previous_digest_is_rejected() {
    let mut item = record("rev-001", "key-001", 2, 100, 100, true);
    item.previous_digest = Some("invalid".to_string());

    assert_eq!(
        validate_record(&item, 200),
        Err(RevocationError::InvalidDigest)
    );
}

#[test]
fn no_record_produces_unknown_status() {
    assert_eq!(
        evaluate_status(&[], "key-001", 200, 100),
        Ok(RevocationStatus::Unknown)
    );
}

#[test]
fn active_record_produces_active_status() {
    let records = vec![
        record("rev-001", "key-001", 1, 100, 100, false),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Ok(RevocationStatus::Active)
    );
}

#[test]
fn revoked_record_produces_revoked_status() {
    let records = vec![
        record("rev-001", "key-001", 1, 100, 100, true),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Ok(RevocationStatus::Revoked)
    );
}

#[test]
fn future_effective_revocation_does_not_apply_yet() {
    let records = vec![
        record("rev-001", "key-001", 1, 100, 300, true),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Ok(RevocationStatus::Unknown)
    );
}

#[test]
fn latest_sequence_controls_status() {
    let records = vec![
        record("rev-001", "key-001", 1, 100, 100, false),
        record("rev-002", "key-001", 2, 150, 150, true),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Ok(RevocationStatus::Revoked)
    );
}

#[test]
fn later_active_record_changes_current_status() {
    let records = vec![
        record("rev-001", "key-001", 1, 100, 100, true),
        record("rev-002", "key-001", 2, 150, 150, false),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Ok(RevocationStatus::Active)
    );
}

#[test]
fn stale_information_is_not_treated_as_active() {
    let records = vec![
        record("rev-001", "key-001", 1, 100, 100, false),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 500, 100),
        Ok(RevocationStatus::Stale)
    );
}

#[test]
fn duplicate_record_ids_are_rejected() {
    let records = vec![
        record("same-id", "key-001", 1, 100, 100, false),
        record("same-id", "key-002", 1, 100, 100, false),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Err(RevocationError::DuplicateRecord)
    );
}

#[test]
fn duplicate_key_sequences_are_rejected() {
    let records = vec![
        record("rev-001", "key-001", 1, 100, 100, false),
        record("rev-002", "key-001", 1, 110, 110, true),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Err(RevocationError::DuplicateSequence)
    );
}

#[test]
fn unrelated_key_records_do_not_change_status() {
    let records = vec![
        record("rev-001", "key-002", 1, 100, 100, true),
    ];

    assert_eq!(
        evaluate_status(&records, "key-001", 200, 500),
        Ok(RevocationStatus::Unknown)
    );
}

#[test]
fn revocation_record_digest_is_deterministic() {
    let item = record("rev-001", "key-001", 1, 100, 100, true);

    assert_eq!(record_digest(&item), record_digest(&item));
}

#[test]
fn reason_survives_serialization_roundtrip() {
    let mut item = record("rev-001", "key-001", 1, 100, 100, true);
    item.reason = RevocationReason::KeyCompromise;

    let encoded = serde_json::to_vec(&item).unwrap();
    let decoded: RevocationRecord =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(decoded.reason, RevocationReason::KeyCompromise);
}

#[test]
fn revocation_status_serialization_is_stable() {
    let encoded = serde_json::to_vec(&RevocationStatus::Revoked).unwrap();
    let decoded: RevocationStatus =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(decoded, RevocationStatus::Revoked);
}
