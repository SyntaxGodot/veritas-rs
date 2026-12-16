use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustCheckpoint {
    domain_id: String,
    sequence: u64,
    state_digest: String,
    history_digest: String,
    previous_digest: Option<String>,
    created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CheckpointStatus {
    Valid,
    Invalid,
    Incomplete,
    RollbackDetected,
    ChainConflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckpointReport {
    status: CheckpointStatus,
    verified_count: usize,
    failed_count: usize,
    findings: Vec<String>,
    final_sequence: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CheckpointError {
    EmptyDomain,
    ZeroSequence,
    InvalidStateDigest,
    InvalidHistoryDigest,
    InvalidPreviousDigest,
    InvalidTimestamp,
    DifferentDomains,
}

fn hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-TRUST-CHECKPOINT-V1");
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl TrustCheckpoint {
    fn validate(&self) -> Result<(), CheckpointError> {
        if self.domain_id.trim().is_empty() {
            return Err(CheckpointError::EmptyDomain);
        }

        if self.sequence == 0 {
            return Err(CheckpointError::ZeroSequence);
        }

        if !valid_digest(&self.state_digest) {
            return Err(CheckpointError::InvalidStateDigest);
        }

        if !valid_digest(&self.history_digest) {
            return Err(CheckpointError::InvalidHistoryDigest);
        }

        if self
            .previous_digest
            .as_ref()
            .is_some_and(|value| !valid_digest(value))
        {
            return Err(CheckpointError::InvalidPreviousDigest);
        }

        if self.created_at == 0 {
            return Err(CheckpointError::InvalidTimestamp);
        }

        Ok(())
    }

    fn checkpoint_digest(&self) -> String {
        let encoded = serde_json::to_vec(self)
            .expect("checkpoint serialization should succeed");

        hash(&encoded)
    }
}

fn verify_chain(
    checkpoints: &[TrustCheckpoint],
) -> CheckpointReport {
    let mut findings = Vec::new();
    let mut verified_count = 0;
    let mut failed_count = 0;
    let mut previous: Option<&TrustCheckpoint> = None;

    if checkpoints.is_empty() {
        return CheckpointReport {
            status: CheckpointStatus::Incomplete,
            verified_count: 0,
            failed_count: 0,
            findings: vec!["EMPTY_CHECKPOINT_CHAIN".to_string()],
            final_sequence: None,
        };
    }

    for checkpoint in checkpoints {
        if let Err(error) = checkpoint.validate() {
            failed_count += 1;
            findings.push(format!("INVALID_CHECKPOINT:{error:?}"));
            continue;
        }

        if let Some(previous_checkpoint) = previous {
            if checkpoint.domain_id != previous_checkpoint.domain_id {
                failed_count += 1;
                findings.push("TRUST_DOMAIN_MISMATCH".to_string());
                continue;
            }

            if checkpoint.sequence <= previous_checkpoint.sequence {
                failed_count += 1;
                findings.push("SEQUENCE_NOT_INCREASING".to_string());
                continue;
            }

            if checkpoint.created_at < previous_checkpoint.created_at {
                failed_count += 1;
                findings.push("TIMESTAMP_REGRESSION".to_string());
                continue;
            }

            if checkpoint.previous_digest.as_deref()
                != Some(previous_checkpoint.checkpoint_digest().as_str())
            {
                failed_count += 1;
                findings.push("PREDECESSOR_DIGEST_MISMATCH".to_string());
                continue;
            }
        } else if checkpoint.previous_digest.is_some() {
            failed_count += 1;
            findings.push("UNANCHORED_FIRST_CHECKPOINT".to_string());
            continue;
        }

        verified_count += 1;
        previous = Some(checkpoint);
    }

    let status = if failed_count > 0 {
        if findings.iter().any(|finding| {
            finding == "SEQUENCE_NOT_INCREASING"
        }) {
            CheckpointStatus::RollbackDetected
        } else if findings.iter().any(|finding| {
            finding == "PREDECESSOR_DIGEST_MISMATCH"
        }) {
            CheckpointStatus::ChainConflict
        } else {
            CheckpointStatus::Invalid
        }
    } else {
        CheckpointStatus::Valid
    };

    CheckpointReport {
        status,
        verified_count,
        failed_count,
        findings,
        final_sequence: previous.map(|checkpoint| checkpoint.sequence),
    }
}

fn checkpoint(
    sequence: u64,
    state: &[u8],
    history: &[u8],
    created_at: u64,
) -> TrustCheckpoint {
    TrustCheckpoint {
        domain_id: "veritas-test-domain".to_string(),
        sequence,
        state_digest: hash(state),
        history_digest: hash(history),
        previous_digest: None,
        created_at,
    }
}

fn linked_successor(
    previous: &TrustCheckpoint,
    sequence: u64,
    state: &[u8],
    history: &[u8],
    created_at: u64,
) -> TrustCheckpoint {
    TrustCheckpoint {
        domain_id: previous.domain_id.clone(),
        sequence,
        state_digest: hash(state),
        history_digest: hash(history),
        previous_digest: Some(previous.checkpoint_digest()),
        created_at,
    }
}

#[test]
fn valid_single_checkpoint_is_accepted() {
    let item = checkpoint(1, b"state", b"history", 100);

    let report = verify_chain(&[item]);

    assert_eq!(report.status, CheckpointStatus::Valid);
    assert_eq!(report.verified_count, 1);
    assert_eq!(report.failed_count, 0);
}

#[test]
fn valid_linked_checkpoints_are_accepted() {
    let first = checkpoint(1, b"state-1", b"history-1", 100);
    let second = linked_successor(
        &first,
        2,
        b"state-2",
        b"history-2",
        200,
    );

    let report = verify_chain(&[first, second]);

    assert_eq!(report.status, CheckpointStatus::Valid);
    assert_eq!(report.verified_count, 2);
    assert_eq!(report.final_sequence, Some(2));
}

#[test]
fn empty_chain_is_incomplete() {
    let report = verify_chain(&[]);

    assert_eq!(report.status, CheckpointStatus::Incomplete);
    assert_eq!(report.failed_count, 0);
}

#[test]
fn zero_sequence_is_rejected() {
    let mut item = checkpoint(1, b"state", b"history", 100);
    item.sequence = 0;

    assert_eq!(
        item.validate(),
        Err(CheckpointError::ZeroSequence)
    );
}

#[test]
fn invalid_state_digest_is_rejected() {
    let mut item = checkpoint(1, b"state", b"history", 100);
    item.state_digest = "invalid".to_string();

    assert_eq!(
        item.validate(),
        Err(CheckpointError::InvalidStateDigest)
    );
}

#[test]
fn invalid_history_digest_is_rejected() {
    let mut item = checkpoint(1, b"state", b"history", 100);
    item.history_digest = "invalid".to_string();

    assert_eq!(
        item.validate(),
        Err(CheckpointError::InvalidHistoryDigest)
    );
}

#[test]
fn invalid_previous_digest_is_rejected() {
    let mut item = checkpoint(1, b"state", b"history", 100);
    item.previous_digest = Some("bad".to_string());

    assert_eq!(
        item.validate(),
        Err(CheckpointError::InvalidPreviousDigest)
    );
}

#[test]
fn zero_timestamp_is_rejected() {
    let mut item = checkpoint(1, b"state", b"history", 100);
    item.created_at = 0;

    assert_eq!(
        item.validate(),
        Err(CheckpointError::InvalidTimestamp)
    );
}

#[test]
fn decreasing_sequence_detects_rollback() {
    let first = checkpoint(5, b"state-5", b"history-5", 100);
    let second = linked_successor(
        &first,
        4,
        b"state-4",
        b"history-4",
        200,
    );

    let report = verify_chain(&[first, second]);

    assert_eq!(
        report.status,
        CheckpointStatus::RollbackDetected
    );
    assert!(report.findings.contains(
        &"SEQUENCE_NOT_INCREASING".to_string()
    ));
}

#[test]
fn predecessor_digest_mismatch_detects_chain_conflict() {
    let first = checkpoint(1, b"state-1", b"history-1", 100);
    let mut second = linked_successor(
        &first,
        2,
        b"state-2",
        b"history-2",
        200,
    );

    second.previous_digest = Some(hash(b"unrelated-checkpoint"));

    let report = verify_chain(&[first, second]);

    assert_eq!(report.status, CheckpointStatus::ChainConflict);
}

#[test]
fn different_domains_are_rejected() {
    let first = checkpoint(1, b"state-1", b"history-1", 100);
    let mut second = linked_successor(
        &first,
        2,
        b"state-2",
        b"history-2",
        200,
    );

    second.domain_id = "another-domain".to_string();

    let report = verify_chain(&[first, second]);

    assert_eq!(report.status, CheckpointStatus::Invalid);
    assert!(report.findings.contains(
        &"TRUST_DOMAIN_MISMATCH".to_string()
    ));
}

#[test]
fn timestamp_regression_is_rejected() {
    let first = checkpoint(1, b"state-1", b"history-1", 200);
    let second = linked_successor(
        &first,
        2,
        b"state-2",
        b"history-2",
        100,
    );

    let report = verify_chain(&[first, second]);

    assert_eq!(report.status, CheckpointStatus::Invalid);
    assert!(report.findings.contains(
        &"TIMESTAMP_REGRESSION".to_string()
    ));
}

#[test]
fn first_checkpoint_must_be_anchored() {
    let mut first = checkpoint(1, b"state", b"history", 100);
    first.previous_digest = Some(hash(b"unknown-parent"));

    let report = verify_chain(&[first]);

    assert_eq!(report.status, CheckpointStatus::Invalid);
    assert!(report.findings.contains(
        &"UNANCHORED_FIRST_CHECKPOINT".to_string()
    ));
}

#[test]
fn checkpoint_digest_changes_when_content_changes() {
    let first = checkpoint(1, b"state-a", b"history", 100);
    let second = checkpoint(1, b"state-b", b"history", 100);

    assert_ne!(
        first.checkpoint_digest(),
        second.checkpoint_digest()
    );
}

#[test]
fn checkpoint_serialization_roundtrip_is_stable() {
    let original = checkpoint(1, b"state", b"history", 100);

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: TrustCheckpoint =
        serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn verification_report_is_deterministic() {
    let first = checkpoint(1, b"state-1", b"history-1", 100);
    let second = linked_successor(
        &first,
        2,
        b"state-2",
        b"history-2",
        200,
    );

    let first_report = verify_chain(&[first.clone(), second.clone()]);
    let second_report = verify_chain(&[first, second]);

    assert_eq!(first_report, second_report);
}
