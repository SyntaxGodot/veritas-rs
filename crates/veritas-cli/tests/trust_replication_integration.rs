use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReplicaCheckpoint {
    replica_id: String,
    trust_domain_id: String,
    sequence: u64,
    state_digest: String,
    history_digest: String,
    previous_checkpoint_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum ReplicaStatus {
    Healthy,
    Stale,
    Divergent,
    Unavailable,
    Quarantined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum SynchronizationStatus {
    Pending,
    Discovering,
    Comparing,
    Transferring,
    Validating,
    Committed,
    Rejected,
    Conflicted,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReplicationError {
    MissingReplicaId,
    MissingTrustDomain,
    InvalidSequence,
    InvalidStateDigest,
    InvalidHistoryDigest,
    InvalidPreviousDigest,
    TrustDomainMismatch,
    CheckpointRollback,
    ForkDetected,
    InvalidTransition,
    ReplicaQuarantined,
    MissingEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SynchronizationEvidence {
    peer_authenticated: bool,
    checkpoint_verified: bool,
    history_verified: bool,
    state_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Replica {
    checkpoint: ReplicaCheckpoint,
    status: ReplicaStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SynchronizationSession {
    local_replica: Replica,
    remote_replica: Replica,
    evidence: Option<SynchronizationEvidence>,
    status: SynchronizationStatus,
}

fn digest(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-REPLICATION-TEST-V1");
    hasher.update((input.len() as u64).to_be_bytes());
    hasher.update(input);

    format!("{:x}", hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
}

impl ReplicaCheckpoint {
    fn validate(&self) -> Result<(), ReplicationError> {
        if self.replica_id.trim().is_empty() {
            return Err(ReplicationError::MissingReplicaId);
        }

        if self.trust_domain_id.trim().is_empty() {
            return Err(ReplicationError::MissingTrustDomain);
        }

        if self.sequence == 0 {
            return Err(ReplicationError::InvalidSequence);
        }

        if !valid_digest(&self.state_digest) {
            return Err(ReplicationError::InvalidStateDigest);
        }

        if !valid_digest(&self.history_digest) {
            return Err(ReplicationError::InvalidHistoryDigest);
        }

        if self
            .previous_checkpoint_digest
            .as_ref()
            .is_some_and(|value| !valid_digest(value))
        {
            return Err(ReplicationError::InvalidPreviousDigest);
        }

        Ok(())
    }

    fn compare(
        &self,
        remote: &Self,
    ) -> Result<(), ReplicationError> {
        self.validate()?;
        remote.validate()?;

        if self.trust_domain_id != remote.trust_domain_id {
            return Err(ReplicationError::TrustDomainMismatch);
        }

        if self.sequence > remote.sequence {
            return Err(ReplicationError::CheckpointRollback);
        }

        if self.sequence == remote.sequence
            && (
                self.state_digest != remote.state_digest
                || self.history_digest != remote.history_digest
            )
        {
            return Err(ReplicationError::ForkDetected);
        }

        Ok(())
    }
}

impl SynchronizationEvidence {
    fn is_complete(&self) -> bool {
        self.peer_authenticated
            && self.checkpoint_verified
            && self.history_verified
            && self.state_verified
    }
}

impl SynchronizationSession {
    fn transition(
        &mut self,
        next: SynchronizationStatus,
    ) -> Result<(), ReplicationError> {
        let valid = matches!(
            (&self.status, &next),
            (
                SynchronizationStatus::Pending,
                SynchronizationStatus::Discovering
            )
                | (
                    SynchronizationStatus::Discovering,
                    SynchronizationStatus::Comparing
                )
                | (
                    SynchronizationStatus::Comparing,
                    SynchronizationStatus::Transferring
                )
                | (
                    SynchronizationStatus::Comparing,
                    SynchronizationStatus::Rejected
                )
                | (
                    SynchronizationStatus::Comparing,
                    SynchronizationStatus::Conflicted
                )
                | (
                    SynchronizationStatus::Transferring,
                    SynchronizationStatus::Validating
                )
                | (
                    SynchronizationStatus::Validating,
                    SynchronizationStatus::Committed
                )
                | (
                    SynchronizationStatus::Validating,
                    SynchronizationStatus::Rejected
                )
                | (
                    SynchronizationStatus::Validating,
                    SynchronizationStatus::Incomplete
                )
        );

        if !valid {
            return Err(ReplicationError::InvalidTransition);
        }

        self.status = next;
        Ok(())
    }

    fn validate_before_commit(&self) -> Result<(), ReplicationError> {
        if self.local_replica.status == ReplicaStatus::Quarantined
            || self.remote_replica.status == ReplicaStatus::Quarantined
        {
            return Err(ReplicationError::ReplicaQuarantined);
        }

        let evidence = self
            .evidence
            .as_ref()
            .ok_or(ReplicationError::MissingEvidence)?;

        if !evidence.is_complete() {
            return Err(ReplicationError::MissingEvidence);
        }

        self.local_replica
            .checkpoint
            .compare(&self.remote_replica.checkpoint)
    }
}

fn sample_checkpoint(
    replica_id: &str,
    sequence: u64,
    state: &[u8],
    history: &[u8],
    previous: Option<String>,
) -> ReplicaCheckpoint {
    ReplicaCheckpoint {
        replica_id: replica_id.to_string(),
        trust_domain_id: "trust-domain-test".to_string(),
        sequence,
        state_digest: digest(state),
        history_digest: digest(history),
        previous_checkpoint_digest: previous,
    }
}

fn sample_replica(
    replica_id: &str,
    sequence: u64,
) -> Replica {
    Replica {
        checkpoint: sample_checkpoint(
            replica_id,
            sequence,
            b"shared-state",
            b"shared-history",
            None,
        ),
        status: ReplicaStatus::Healthy,
    }
}

fn sample_evidence() -> SynchronizationEvidence {
    SynchronizationEvidence {
        peer_authenticated: true,
        checkpoint_verified: true,
        history_verified: true,
        state_verified: true,
    }
}

fn sample_session() -> SynchronizationSession {
    SynchronizationSession {
        local_replica: sample_replica("replica-a", 10),
        remote_replica: sample_replica("replica-b", 10),
        evidence: Some(sample_evidence()),
        status: SynchronizationStatus::Pending,
    }
}

#[test]
fn valid_replica_checkpoint_passes_validation() {
    assert!(sample_replica("replica-a", 10).checkpoint.validate().is_ok());
}

#[test]
fn empty_replica_identifier_is_rejected() {
    let mut checkpoint = sample_replica("replica-a", 10).checkpoint;
    checkpoint.replica_id.clear();

    assert_eq!(
        checkpoint.validate(),
        Err(ReplicationError::MissingReplicaId)
    );
}

#[test]
fn invalid_checkpoint_digest_is_rejected() {
    let mut checkpoint = sample_replica("replica-a", 10).checkpoint;
    checkpoint.state_digest = "invalid".to_string();

    assert_eq!(
        checkpoint.validate(),
        Err(ReplicationError::InvalidStateDigest)
    );
}

#[test]
fn different_trust_domains_cannot_synchronize() {
    let local = sample_replica("replica-a", 10).checkpoint;
    let mut remote = sample_replica("replica-b", 10).checkpoint;
    remote.trust_domain_id = "another-domain".to_string();

    assert_eq!(
        local.compare(&remote),
        Err(ReplicationError::TrustDomainMismatch)
    );
}

#[test]
fn remote_checkpoint_rollback_is_detected() {
    let local = sample_replica("replica-a", 10).checkpoint;
    let remote = sample_replica("replica-b", 8).checkpoint;

    assert_eq!(
        local.compare(&remote),
        Err(ReplicationError::CheckpointRollback)
    );
}

#[test]
fn equal_sequence_with_different_state_is_a_fork() {
    let local = sample_replica("replica-a", 10).checkpoint;

    let remote = sample_checkpoint(
        "replica-b",
        10,
        b"different-state",
        b"shared-history",
        None,
    );

    assert_eq!(
        local.compare(&remote),
        Err(ReplicationError::ForkDetected)
    );
}

#[test]
fn equal_sequence_with_different_history_is_a_fork() {
    let local = sample_replica("replica-a", 10).checkpoint;

    let remote = sample_checkpoint(
        "replica-b",
        10,
        b"shared-state",
        b"different-history",
        None,
    );

    assert_eq!(
        local.compare(&remote),
        Err(ReplicationError::ForkDetected)
    );
}

#[test]
fn same_sequence_and_same_state_are_consistent() {
    let local = sample_replica("replica-a", 10).checkpoint;
    let remote = sample_replica("replica-b", 10).checkpoint;

    assert!(local.compare(&remote).is_ok());
}

#[test]
fn synchronization_evidence_requires_all_checks() {
    assert!(sample_evidence().is_complete());

    let incomplete = SynchronizationEvidence {
        peer_authenticated: true,
        checkpoint_verified: true,
        history_verified: false,
        state_verified: true,
    };

    assert!(!incomplete.is_complete());
}

#[test]
fn synchronization_requires_evidence() {
    let mut session = sample_session();
    session.evidence = None;

    assert_eq!(
        session.validate_before_commit(),
        Err(ReplicationError::MissingEvidence)
    );
}

#[test]
fn quarantined_replica_cannot_synchronize() {
    let mut session = sample_session();
    session.local_replica.status = ReplicaStatus::Quarantined;

    assert_eq!(
        session.validate_before_commit(),
        Err(ReplicationError::ReplicaQuarantined)
    );
}

#[test]
fn healthy_consistent_replicas_pass_precommit_validation() {
    assert!(sample_session().validate_before_commit().is_ok());
}

#[test]
fn synchronization_starts_in_pending_state() {
    assert_eq!(
        sample_session().status,
        SynchronizationStatus::Pending
    );
}

#[test]
fn valid_synchronization_lifecycle_completes() {
    let mut session = sample_session();

    session.transition(SynchronizationStatus::Discovering).unwrap();
    session.transition(SynchronizationStatus::Comparing).unwrap();

    session
        .validate_before_commit()
        .expect("replica evidence should be valid");

    session.transition(SynchronizationStatus::Transferring).unwrap();
    session.transition(SynchronizationStatus::Validating).unwrap();
    session.transition(SynchronizationStatus::Committed).unwrap();

    assert_eq!(
        session.status,
        SynchronizationStatus::Committed
    );
}

#[test]
fn invalid_synchronization_transition_is_rejected() {
    let mut session = sample_session();

    assert_eq!(
        session.transition(SynchronizationStatus::Committed),
        Err(ReplicationError::InvalidTransition)
    );
}

#[test]
fn forked_replica_session_is_rejected_before_transfer() {
    let mut session = sample_session();

    session.remote_replica.checkpoint = sample_checkpoint(
        "replica-b",
        10,
        b"forked-state",
        b"shared-history",
        None,
    );

    assert_eq!(
        session.validate_before_commit(),
        Err(ReplicationError::ForkDetected)
    );
}

#[test]
fn replica_checkpoint_roundtrips_through_json() {
    let original = sample_replica("replica-a", 10).checkpoint;

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: ReplicaCheckpoint = serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn checkpoint_digest_is_deterministic() {
    assert_eq!(
        digest(b"same-checkpoint"),
        digest(b"same-checkpoint")
    );
}

#[test]
fn checkpoint_digest_changes_with_input() {
    assert_ne!(
        digest(b"checkpoint-a"),
        digest(b"checkpoint-b")
    );
}

#[test]
fn stale_replica_status_is_representable() {
    let mut replica = sample_replica("replica-a", 10);
    replica.status = ReplicaStatus::Stale;

    assert_eq!(replica.status, ReplicaStatus::Stale);
}

#[test]
fn conflicting_replica_status_is_representable() {
    let mut replica = sample_replica("replica-b", 10);
    replica.status = ReplicaStatus::Divergent;

    assert_eq!(replica.status, ReplicaStatus::Divergent);
}
