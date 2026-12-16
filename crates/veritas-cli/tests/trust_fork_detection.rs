use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Checkpoint {
    trust_domain_id: String,
    sequence: u64,
    state_digest: String,
    history_digest: String,
    previous_checkpoint_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum ForkClassification {
    Consistent,
    Divergent,
    Rollback,
    ConflictingHistory,
    IncompleteEvidence,
    InvalidEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ForkEvidence {
    first: Checkpoint,
    second: Checkpoint,
    first_signature_valid: bool,
    second_signature_valid: bool,
    common_ancestor_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ForkFinding {
    classification: ForkClassification,
    sequence: Option<u64>,
    first_history_digest: Option<String>,
    second_history_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ForkError {
    MissingTrustDomain,
    InvalidSequence,
    InvalidStateDigest,
    InvalidHistoryDigest,
    InvalidPreviousDigest,
    DifferentTrustDomains,
}

fn digest(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-FORK-DETECTION-TEST-V1");
    hasher.update((input.len() as u64).to_be_bytes());
    hasher.update(input);
    format!("{:x}", hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl Checkpoint {
    fn validate(&self) -> Result<(), ForkError> {
        if self.trust_domain_id.trim().is_empty() {
            return Err(ForkError::MissingTrustDomain);
        }

        if self.sequence == 0 {
            return Err(ForkError::InvalidSequence);
        }

        if !valid_digest(&self.state_digest) {
            return Err(ForkError::InvalidStateDigest);
        }

        if !valid_digest(&self.history_digest) {
            return Err(ForkError::InvalidHistoryDigest);
        }

        if self
            .previous_checkpoint_digest
            .as_ref()
            .is_some_and(|value| !valid_digest(value))
        {
            return Err(ForkError::InvalidPreviousDigest);
        }

        Ok(())
    }
}

impl ForkEvidence {
    fn classify(&self) -> Result<ForkFinding, ForkError> {
        self.first.validate()?;
        self.second.validate()?;

        if self.first.trust_domain_id != self.second.trust_domain_id {
            return Err(ForkError::DifferentTrustDomains);
        }

        if !self.first_signature_valid || !self.second_signature_valid {
            return Ok(ForkFinding {
                classification: ForkClassification::InvalidEvidence,
                sequence: None,
                first_history_digest: None,
                second_history_digest: None,
            });
        }

        if self.first.sequence > self.second.sequence {
            return Ok(ForkFinding {
                classification: ForkClassification::Rollback,
                sequence: Some(self.second.sequence),
                first_history_digest: Some(self.first.history_digest.clone()),
                second_history_digest: Some(self.second.history_digest.clone()),
            });
        }

        if self.first.sequence == self.second.sequence {
            if self.first.history_digest != self.second.history_digest
                || self.first.state_digest != self.second.state_digest
            {
                return Ok(ForkFinding {
                    classification: ForkClassification::Divergent,
                    sequence: Some(self.first.sequence),
                    first_history_digest: Some(self.first.history_digest.clone()),
                    second_history_digest: Some(self.second.history_digest.clone()),
                });
            }

            return Ok(ForkFinding {
                classification: ForkClassification::Consistent,
                sequence: Some(self.first.sequence),
                first_history_digest: Some(self.first.history_digest.clone()),
                second_history_digest: Some(self.second.history_digest.clone()),
            });
        }

        if !self.common_ancestor_verified {
            return Ok(ForkFinding {
                classification: ForkClassification::IncompleteEvidence,
                sequence: None,
                first_history_digest: Some(self.first.history_digest.clone()),
                second_history_digest: Some(self.second.history_digest.clone()),
            });
        }

        if self.first.history_digest == self.second.history_digest {
            return Ok(ForkFinding {
                classification: ForkClassification::Consistent,
                sequence: Some(self.second.sequence),
                first_history_digest: Some(self.first.history_digest.clone()),
                second_history_digest: Some(self.second.history_digest.clone()),
            });
        }

        Ok(ForkFinding {
            classification: ForkClassification::ConflictingHistory,
            sequence: Some(self.first.sequence),
            first_history_digest: Some(self.first.history_digest.clone()),
            second_history_digest: Some(self.second.history_digest.clone()),
        })
    }
}

fn checkpoint(
    sequence: u64,
    state: &[u8],
    history: &[u8],
) -> Checkpoint {
    Checkpoint {
        trust_domain_id: "trust-domain-test".to_string(),
        sequence,
        state_digest: digest(state),
        history_digest: digest(history),
        previous_checkpoint_digest: None,
    }
}

fn evidence(
    first: Checkpoint,
    second: Checkpoint,
) -> ForkEvidence {
    ForkEvidence {
        first,
        second,
        first_signature_valid: true,
        second_signature_valid: true,
        common_ancestor_verified: true,
    }
}

#[test]
fn identical_checkpoints_are_consistent() {
    let first = checkpoint(10, b"state", b"history");
    let second = first.clone();

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(result.classification, ForkClassification::Consistent);
}

#[test]
fn equal_sequence_with_different_state_is_divergent() {
    let first = checkpoint(10, b"state-a", b"history");
    let second = checkpoint(10, b"state-b", b"history");

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(result.classification, ForkClassification::Divergent);
    assert_eq!(result.sequence, Some(10));
}

#[test]
fn equal_sequence_with_different_history_is_divergent() {
    let first = checkpoint(10, b"state", b"history-a");
    let second = checkpoint(10, b"state", b"history-b");

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(result.classification, ForkClassification::Divergent);
}

#[test]
fn older_remote_checkpoint_is_classified_as_rollback() {
    let first = checkpoint(12, b"state-a", b"history-a");
    let second = checkpoint(8, b"state-b", b"history-b");

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(result.classification, ForkClassification::Rollback);
    assert_eq!(result.sequence, Some(8));
}

#[test]
fn higher_sequence_without_ancestor_evidence_is_incomplete() {
    let first = checkpoint(10, b"state-a", b"history-a");
    let second = checkpoint(12, b"state-b", b"history-b");

    let mut input = evidence(first, second);
    input.common_ancestor_verified = false;

    let result = input.classify().unwrap();

    assert_eq!(
        result.classification,
        ForkClassification::IncompleteEvidence
    );
}

#[test]
fn higher_sequence_with_verified_common_ancestor_can_reveal_conflict() {
    let first = checkpoint(10, b"state-a", b"history-a");
    let second = checkpoint(12, b"state-b", b"history-b");

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(
        result.classification,
        ForkClassification::ConflictingHistory
    );
}

#[test]
fn invalid_signature_prevents_trusting_fork_evidence() {
    let first = checkpoint(10, b"state-a", b"history-a");
    let second = checkpoint(10, b"state-b", b"history-b");

    let mut input = evidence(first, second);
    input.second_signature_valid = false;

    let result = input.classify().unwrap();

    assert_eq!(result.classification, ForkClassification::InvalidEvidence);
}

#[test]
fn different_trust_domains_cannot_be_compared() {
    let first = checkpoint(10, b"state", b"history");
    let mut second = checkpoint(10, b"state", b"history");
    second.trust_domain_id = "another-domain".to_string();

    assert_eq!(
        evidence(first, second).classify(),
        Err(ForkError::DifferentTrustDomains)
    );
}

#[test]
fn malformed_checkpoint_digest_is_rejected() {
    let mut first = checkpoint(10, b"state", b"history");
    first.history_digest = "invalid".to_string();

    assert_eq!(
        first.validate(),
        Err(ForkError::InvalidHistoryDigest)
    );
}

#[test]
fn zero_sequence_checkpoint_is_rejected() {
    let mut first = checkpoint(10, b"state", b"history");
    first.sequence = 0;

    assert_eq!(
        first.validate(),
        Err(ForkError::InvalidSequence)
    );
}

#[test]
fn missing_trust_domain_is_rejected() {
    let mut first = checkpoint(10, b"state", b"history");
    first.trust_domain_id.clear();

    assert_eq!(
        first.validate(),
        Err(ForkError::MissingTrustDomain)
    );
}

#[test]
fn fork_finding_preserves_both_history_digests() {
    let first = checkpoint(10, b"state-a", b"history-a");
    let second = checkpoint(10, b"state-b", b"history-b");

    let expected_first = first.history_digest.clone();
    let expected_second = second.history_digest.clone();

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(result.first_history_digest, Some(expected_first));
    assert_eq!(result.second_history_digest, Some(expected_second));
}

#[test]
fn checkpoint_json_roundtrip_preserves_evidence() {
    let original = checkpoint(10, b"state", b"history");

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: Checkpoint = serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn checkpoint_digest_changes_when_history_changes() {
    assert_ne!(
        digest(b"history-a"),
        digest(b"history-b")
    );
}

#[test]
fn fork_classification_is_deterministic() {
    let first = checkpoint(10, b"state-a", b"history-a");
    let second = checkpoint(10, b"state-b", b"history-b");

    let first_result = evidence(first.clone(), second.clone())
        .classify()
        .unwrap();

    let second_result = evidence(first, second)
        .classify()
        .unwrap();

    assert_eq!(first_result, second_result);
}

#[test]
fn serialization_preserves_fork_classification() {
    let classification = ForkClassification::Divergent;

    let encoded = serde_json::to_string(&classification).unwrap();
    let decoded: ForkClassification = serde_json::from_str(&encoded).unwrap();

    assert_eq!(classification, decoded);
}
