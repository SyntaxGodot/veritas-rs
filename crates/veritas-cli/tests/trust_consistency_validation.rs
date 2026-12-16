use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustSnapshot {
    domain_id: String,
    version: u64,
    state_digest: String,
    history_digest: String,
    policy_version: u64,
    revocation_version: u64,
    checkpoint_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsistencyEvidence {
    snapshots: Vec<TrustSnapshot>,
    expected_domain: String,
    minimum_version: u64,
    require_same_policy: bool,
    require_same_revocation_version: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConsistencyStatus {
    Consistent,
    Inconsistent,
    Incomplete,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsistencyReport {
    status: ConsistencyStatus,
    snapshot_count: usize,
    findings: Vec<String>,
    observed_versions: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConsistencyError {
    EmptyDomain,
    ZeroVersion,
    ZeroPolicyVersion,
    InvalidStateDigest,
    InvalidHistoryDigest,
    ZeroCheckpointSequence,
}

fn hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-TRUST-CONSISTENCY-V1");
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl TrustSnapshot {
    fn validate(&self) -> Result<(), ConsistencyError> {
        if self.domain_id.trim().is_empty() {
            return Err(ConsistencyError::EmptyDomain);
        }

        if self.version == 0 {
            return Err(ConsistencyError::ZeroVersion);
        }

        if self.policy_version == 0 {
            return Err(ConsistencyError::ZeroPolicyVersion);
        }

        if !valid_digest(&self.state_digest) {
            return Err(ConsistencyError::InvalidStateDigest);
        }

        if !valid_digest(&self.history_digest) {
            return Err(ConsistencyError::InvalidHistoryDigest);
        }

        if self.checkpoint_sequence == 0 {
            return Err(ConsistencyError::ZeroCheckpointSequence);
        }

        Ok(())
    }
}

impl ConsistencyEvidence {
    fn evaluate(&self) -> ConsistencyReport {
        let mut findings = Vec::new();
        let mut observed_versions = Vec::new();

        if self.snapshots.is_empty() {
            return ConsistencyReport {
                status: ConsistencyStatus::Incomplete,
                snapshot_count: 0,
                findings: vec!["NO_SNAPSHOTS".to_string()],
                observed_versions,
            };
        }

        for snapshot in &self.snapshots {
            if let Err(error) = snapshot.validate() {
                findings.push(format!("INVALID_SNAPSHOT:{error:?}"));
                continue;
            }

            observed_versions.push(snapshot.version);

            if snapshot.domain_id != self.expected_domain {
                findings.push("DOMAIN_MISMATCH".to_string());
            }

            if snapshot.version < self.minimum_version {
                findings.push("STALE_VERSION".to_string());
            }
        }

        let valid_snapshots: Vec<&TrustSnapshot> = self
            .snapshots
            .iter()
            .filter(|snapshot| snapshot.validate().is_ok())
            .collect();

        if valid_snapshots.is_empty() {
            return ConsistencyReport {
                status: ConsistencyStatus::Invalid,
                snapshot_count: self.snapshots.len(),
                findings,
                observed_versions,
            };
        }

        let state_digests: BTreeSet<&str> = valid_snapshots
            .iter()
            .map(|snapshot| snapshot.state_digest.as_str())
            .collect();

        let history_digests: BTreeSet<&str> = valid_snapshots
            .iter()
            .map(|snapshot| snapshot.history_digest.as_str())
            .collect();

        let checkpoint_sequences: BTreeSet<u64> = valid_snapshots
            .iter()
            .map(|snapshot| snapshot.checkpoint_sequence)
            .collect();

        if state_digests.len() > 1 {
            findings.push("STATE_DIGEST_CONFLICT".to_string());
        }

        if history_digests.len() > 1 {
            findings.push("HISTORY_DIGEST_CONFLICT".to_string());
        }

        if checkpoint_sequences.len() > 1 {
            findings.push("CHECKPOINT_SEQUENCE_CONFLICT".to_string());
        }

        if self.require_same_policy {
            let policies: BTreeSet<u64> = valid_snapshots
                .iter()
                .map(|snapshot| snapshot.policy_version)
                .collect();

            if policies.len() > 1 {
                findings.push("POLICY_VERSION_CONFLICT".to_string());
            }
        }

        if self.require_same_revocation_version {
            let revocations: BTreeSet<u64> = valid_snapshots
                .iter()
                .map(|snapshot| snapshot.revocation_version)
                .collect();

            if revocations.len() > 1 {
                findings.push("REVOCATION_VERSION_CONFLICT".to_string());
            }
        }

        let status = if findings.iter().any(|finding| {
            finding.starts_with("INVALID_SNAPSHOT")
        }) {
            ConsistencyStatus::Invalid
        } else if !findings.is_empty() {
            ConsistencyStatus::Inconsistent
        } else {
            ConsistencyStatus::Consistent
        };

        ConsistencyReport {
            status,
            snapshot_count: self.snapshots.len(),
            findings,
            observed_versions,
        }
    }
}

fn snapshot(
    version: u64,
    state: &[u8],
    history: &[u8],
) -> TrustSnapshot {
    TrustSnapshot {
        domain_id: "test-domain".to_string(),
        version,
        state_digest: hash(state),
        history_digest: hash(history),
        policy_version: 1,
        revocation_version: 1,
        checkpoint_sequence: version,
    }
}

fn evidence(snapshots: Vec<TrustSnapshot>) -> ConsistencyEvidence {
    ConsistencyEvidence {
        snapshots,
        expected_domain: "test-domain".to_string(),
        minimum_version: 1,
        require_same_policy: true,
        require_same_revocation_version: true,
    }
}

#[test]
fn identical_snapshots_are_consistent() {
    let first = snapshot(5, b"state", b"history");
    let second = first.clone();

    let report = evidence(vec![first, second]).evaluate();

    assert_eq!(report.status, ConsistencyStatus::Consistent);
}

#[test]
fn empty_snapshot_set_is_incomplete() {
    let report = evidence(Vec::new()).evaluate();

    assert_eq!(report.status, ConsistencyStatus::Incomplete);
    assert!(report.findings.contains(&"NO_SNAPSHOTS".to_string()));
}

#[test]
fn conflicting_state_digests_are_detected() {
    let first = snapshot(5, b"state-a", b"history");
    let second = snapshot(5, b"state-b", b"history");

    let report = evidence(vec![first, second]).evaluate();

    assert_eq!(report.status, ConsistencyStatus::Inconsistent);
    assert!(report.findings.contains(
        &"STATE_DIGEST_CONFLICT".to_string()
    ));
}

#[test]
fn conflicting_history_digests_are_detected() {
    let first = snapshot(5, b"state", b"history-a");
    let second = snapshot(5, b"state", b"history-b");

    let report = evidence(vec![first, second]).evaluate();

    assert!(report.findings.contains(
        &"HISTORY_DIGEST_CONFLICT".to_string()
    ));
}

#[test]
fn checkpoint_sequence_conflicts_are_detected() {
    let first = snapshot(5, b"state", b"history");
    let mut second = first.clone();
    second.checkpoint_sequence = 6;

    let report = evidence(vec![first, second]).evaluate();

    assert!(report.findings.contains(
        &"CHECKPOINT_SEQUENCE_CONFLICT".to_string()
    ));
}

#[test]
fn policy_versions_must_match_when_required() {
    let first = snapshot(5, b"state", b"history");
    let mut second = first.clone();
    second.policy_version = 2;

    let report = evidence(vec![first, second]).evaluate();

    assert!(report.findings.contains(
        &"POLICY_VERSION_CONFLICT".to_string()
    ));
}

#[test]
fn policy_versions_can_differ_when_not_required() {
    let first = snapshot(5, b"state", b"history");
    let mut second = first.clone();
    second.policy_version = 2;

    let mut input = evidence(vec![first, second]);
    input.require_same_policy = false;

    let report = input.evaluate();

    assert_eq!(report.status, ConsistencyStatus::Consistent);
}

#[test]
fn revocation_versions_must_match_when_required() {
    let first = snapshot(5, b"state", b"history");
    let mut second = first.clone();
    second.revocation_version = 2;

    let report = evidence(vec![first, second]).evaluate();

    assert!(report.findings.contains(
        &"REVOCATION_VERSION_CONFLICT".to_string()
    ));
}

#[test]
fn revocation_versions_can_differ_when_not_required() {
    let first = snapshot(5, b"state", b"history");
    let mut second = first.clone();
    second.revocation_version = 2;

    let mut input = evidence(vec![first, second]);
    input.require_same_revocation_version = false;

    let report = input.evaluate();

    assert_eq!(report.status, ConsistencyStatus::Consistent);
}

#[test]
fn stale_snapshot_is_detected() {
    let first = snapshot(2, b"state", b"history");

    let mut input = evidence(vec![first]);
    input.minimum_version = 3;

    let report = input.evaluate();

    assert_eq!(report.status, ConsistencyStatus::Inconsistent);
    assert!(report.findings.contains(&"STALE_VERSION".to_string()));
}

#[test]
fn wrong_trust_domain_is_detected() {
    let mut item = snapshot(5, b"state", b"history");
    item.domain_id = "unexpected-domain".to_string();

    let report = evidence(vec![item]).evaluate();

    assert!(report.findings.contains(&"DOMAIN_MISMATCH".to_string()));
}

#[test]
fn malformed_snapshot_is_invalid() {
    let mut item = snapshot(5, b"state", b"history");
    item.state_digest = "invalid".to_string();

    let report = evidence(vec![item]).evaluate();

    assert_eq!(report.status, ConsistencyStatus::Invalid);
}

#[test]
fn zero_version_is_rejected() {
    let mut item = snapshot(5, b"state", b"history");
    item.version = 0;

    assert_eq!(
        item.validate(),
        Err(ConsistencyError::ZeroVersion)
    );
}

#[test]
fn zero_policy_version_is_rejected() {
    let mut item = snapshot(5, b"state", b"history");
    item.policy_version = 0;

    assert_eq!(
        item.validate(),
        Err(ConsistencyError::ZeroPolicyVersion)
    );
}

#[test]
fn invalid_checkpoint_sequence_is_rejected() {
    let mut item = snapshot(5, b"state", b"history");
    item.checkpoint_sequence = 0;

    assert_eq!(
        item.validate(),
        Err(ConsistencyError::ZeroCheckpointSequence)
    );
}

#[test]
fn consistency_report_is_deterministic() {
    let first = snapshot(5, b"state-a", b"history-a");
    let second = snapshot(5, b"state-b", b"history-b");

    let first_report = evidence(vec![first.clone(), second.clone()])
        .evaluate();

    let second_report = evidence(vec![first, second])
        .evaluate();

    assert_eq!(first_report, second_report);
}

#[test]
fn snapshot_serialization_roundtrip_is_stable() {
    let original = snapshot(5, b"state", b"history");

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: TrustSnapshot =
        serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn digest_changes_when_snapshot_content_changes() {
    assert_ne!(hash(b"state-a"), hash(b"state-b"));
}
