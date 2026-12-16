use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustUpdate {
    domain_id: String,
    sequence: u64,
    previous_digest: Option<String>,
    state_digest: String,
    policy_version: u64,
    timestamp: u64,
    update_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HistoryStatus {
    Verified,
    Invalid,
    Incomplete,
    OrderingConflict,
    ChainConflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HistoryReport {
    status: HistoryStatus,
    verified_updates: usize,
    failed_updates: usize,
    final_sequence: Option<u64>,
    reconstructed_state: Option<String>,
    findings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HistoryError {
    EmptyDomain,
    InvalidSequence,
    InvalidStateDigest,
    InvalidPreviousDigest,
    InvalidPolicyVersion,
    InvalidTimestamp,
    EmptyUpdateType,
}

fn hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-TRUST-HISTORY-V1");
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl TrustUpdate {
    fn validate(&self) -> Result<(), HistoryError> {
        if self.domain_id.trim().is_empty() {
            return Err(HistoryError::EmptyDomain);
        }

        if self.sequence == 0 {
            return Err(HistoryError::InvalidSequence);
        }

        if !valid_digest(&self.state_digest) {
            return Err(HistoryError::InvalidStateDigest);
        }

        if self
            .previous_digest
            .as_ref()
            .is_some_and(|value| !valid_digest(value))
        {
            return Err(HistoryError::InvalidPreviousDigest);
        }

        if self.policy_version == 0 {
            return Err(HistoryError::InvalidPolicyVersion);
        }

        if self.timestamp == 0 {
            return Err(HistoryError::InvalidTimestamp);
        }

        if self.update_type.trim().is_empty() {
            return Err(HistoryError::EmptyUpdateType);
        }

        Ok(())
    }

    fn update_digest(&self) -> String {
        let encoded = serde_json::to_vec(self)
            .expect("update serialization should succeed");

        hash(&encoded)
    }
}

fn verify_history(updates: &[TrustUpdate]) -> HistoryReport {
    let mut findings = Vec::new();
    let mut verified_updates = 0;
    let mut failed_updates = 0;
    let mut previous: Option<&TrustUpdate> = None;

    if updates.is_empty() {
        return HistoryReport {
            status: HistoryStatus::Incomplete,
            verified_updates: 0,
            failed_updates: 0,
            final_sequence: None,
            reconstructed_state: None,
            findings: vec!["EMPTY_HISTORY".to_string()],
        };
    }

    for update in updates {
        if let Err(error) = update.validate() {
            failed_updates += 1;
            findings.push(format!("INVALID_UPDATE:{error:?}"));
            continue;
        }

        if let Some(previous_update) = previous {
            if update.domain_id != previous_update.domain_id {
                failed_updates += 1;
                findings.push("DOMAIN_MISMATCH".to_string());
                continue;
            }

            if update.sequence <= previous_update.sequence {
                failed_updates += 1;
                findings.push("SEQUENCE_NOT_INCREASING".to_string());
                continue;
            }

            if update.timestamp < previous_update.timestamp {
                failed_updates += 1;
                findings.push("TIMESTAMP_REGRESSION".to_string());
                continue;
            }

            if update.previous_digest.as_deref()
                != Some(previous_update.update_digest().as_str())
            {
                failed_updates += 1;
                findings.push("PREDECESSOR_MISMATCH".to_string());
                continue;
            }
        } else if update.previous_digest.is_some() {
            failed_updates += 1;
            findings.push("MISSING_HISTORY_PREFIX".to_string());
            continue;
        }

        verified_updates += 1;
        previous = Some(update);
    }

    let status = if findings.iter().any(|finding| {
        finding == "SEQUENCE_NOT_INCREASING"
            || finding == "TIMESTAMP_REGRESSION"
    }) {
        HistoryStatus::OrderingConflict
    } else if findings.iter().any(|finding| {
        finding == "PREDECESSOR_MISMATCH"
            || finding == "MISSING_HISTORY_PREFIX"
    }) {
        HistoryStatus::ChainConflict
    } else if failed_updates > 0 {
        HistoryStatus::Invalid
    } else {
        HistoryStatus::Verified
    };

    HistoryReport {
        status,
        verified_updates,
        failed_updates,
        final_sequence: previous.map(|update| update.sequence),
        reconstructed_state: previous.map(|update| update.state_digest.clone()),
        findings,
    }
}

fn update(
    sequence: u64,
    state: &[u8],
    timestamp: u64,
) -> TrustUpdate {
    TrustUpdate {
        domain_id: "veritas-history-domain".to_string(),
        sequence,
        previous_digest: None,
        state_digest: hash(state),
        policy_version: 1,
        timestamp,
        update_type: "trust-store-update".to_string(),
    }
}

fn successor(
    previous: &TrustUpdate,
    sequence: u64,
    state: &[u8],
    timestamp: u64,
) -> TrustUpdate {
    TrustUpdate {
        domain_id: previous.domain_id.clone(),
        sequence,
        previous_digest: Some(previous.update_digest()),
        state_digest: hash(state),
        policy_version: previous.policy_version,
        timestamp,
        update_type: "trust-store-update".to_string(),
    }
}

#[test]
fn empty_history_is_incomplete() {
    let report = verify_history(&[]);

    assert_eq!(report.status, HistoryStatus::Incomplete);
    assert_eq!(report.verified_updates, 0);
}

#[test]
fn single_valid_update_is_verified() {
    let first = update(1, b"state-1", 100);

    let report = verify_history(&[first]);

    assert_eq!(report.status, HistoryStatus::Verified);
    assert_eq!(report.verified_updates, 1);
    assert_eq!(report.final_sequence, Some(1));
}

#[test]
fn linked_history_is_verified() {
    let first = update(1, b"state-1", 100);
    let second = successor(&first, 2, b"state-2", 200);
    let third = successor(&second, 3, b"state-3", 300);

    let report = verify_history(&[first, second, third]);

    assert_eq!(report.status, HistoryStatus::Verified);
    assert_eq!(report.verified_updates, 3);
    assert_eq!(report.final_sequence, Some(3));
}

#[test]
fn final_state_is_reconstructed_from_last_update() {
    let first = update(1, b"state-1", 100);
    let second = successor(&first, 2, b"state-2", 200);
    let expected = second.state_digest.clone();

    let report = verify_history(&[first, second]);

    assert_eq!(report.reconstructed_state, Some(expected));
}

#[test]
fn sequence_regression_is_detected() {
    let first = update(5, b"state-5", 100);
    let second = successor(&first, 4, b"state-4", 200);

    let report = verify_history(&[first, second]);

    assert_eq!(report.status, HistoryStatus::OrderingConflict);
    assert!(report.findings.contains(
        &"SEQUENCE_NOT_INCREASING".to_string()
    ));
}

#[test]
fn timestamp_regression_is_detected() {
    let first = update(1, b"state-1", 200);
    let second = successor(&first, 2, b"state-2", 100);

    let report = verify_history(&[first, second]);

    assert_eq!(report.status, HistoryStatus::OrderingConflict);
    assert!(report.findings.contains(
        &"TIMESTAMP_REGRESSION".to_string()
    ));
}

#[test]
fn predecessor_mismatch_is_detected() {
    let first = update(1, b"state-1", 100);
    let mut second = successor(&first, 2, b"state-2", 200);

    second.previous_digest = Some(hash(b"unknown-update"));

    let report = verify_history(&[first, second]);

    assert_eq!(report.status, HistoryStatus::ChainConflict);
    assert!(report.findings.contains(
        &"PREDECESSOR_MISMATCH".to_string()
    ));
}

#[test]
fn history_without_prefix_is_not_accepted_as_complete() {
    let first = update(1, b"state-1", 100);
    let second = successor(&first, 2, b"state-2", 200);

    let report = verify_history(&[second]);

    assert_eq!(report.status, HistoryStatus::ChainConflict);
    assert!(report.findings.contains(
        &"MISSING_HISTORY_PREFIX".to_string()
    ));
}

#[test]
fn different_domains_are_rejected() {
    let first = update(1, b"state-1", 100);
    let mut second = successor(&first, 2, b"state-2", 200);

    second.domain_id = "another-domain".to_string();

    let report = verify_history(&[first, second]);

    assert_eq!(report.status, HistoryStatus::Invalid);
    assert!(report.findings.contains(
        &"DOMAIN_MISMATCH".to_string()
    ));
}

#[test]
fn malformed_state_digest_is_rejected() {
    let mut item = update(1, b"state", 100);
    item.state_digest = "invalid".to_string();

    assert_eq!(
        item.validate(),
        Err(HistoryError::InvalidStateDigest)
    );
}

#[test]
fn zero_sequence_is_rejected() {
    let mut item = update(1, b"state", 100);
    item.sequence = 0;

    assert_eq!(
        item.validate(),
        Err(HistoryError::InvalidSequence)
    );
}

#[test]
fn zero_policy_version_is_rejected() {
    let mut item = update(1, b"state", 100);
    item.policy_version = 0;

    assert_eq!(
        item.validate(),
        Err(HistoryError::InvalidPolicyVersion)
    );
}

#[test]
fn empty_update_type_is_rejected() {
    let mut item = update(1, b"state", 100);
    item.update_type.clear();

    assert_eq!(
        item.validate(),
        Err(HistoryError::EmptyUpdateType)
    );
}

#[test]
fn update_digest_changes_when_content_changes() {
    let first = update(1, b"state-a", 100);
    let second = update(1, b"state-b", 100);

    assert_ne!(first.update_digest(), second.update_digest());
}

#[test]
fn update_serialization_roundtrip_is_stable() {
    let original = update(1, b"state", 100);

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: TrustUpdate = serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn verification_is_deterministic() {
    let first = update(1, b"state-1", 100);
    let second = successor(&first, 2, b"state-2", 200);

    let report_a = verify_history(&[first.clone(), second.clone()]);
    let report_b = verify_history(&[first, second]);

    assert_eq!(report_a, report_b);
}
