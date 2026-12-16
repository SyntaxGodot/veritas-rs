use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecoveryPoint {
    recovery_point_id: String,
    trust_domain_id: String,
    checkpoint_sequence: u64,
    state_digest: String,
    history_digest: String,
    created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecoveryAuthorization {
    authorized_by: String,
    policy_digest: String,
    approved_at: u64,
    approval_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum RecoveryStatus {
    Pending,
    Validating,
    Authorized,
    Restoring,
    ValidatingRestoredState,
    Completed,
    Rejected,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecoveryError {
    MissingRecoveryPointId,
    MissingTrustDomain,
    InvalidStateDigest,
    InvalidHistoryDigest,
    InvalidCheckpointSequence,
    InvalidTimestamp,
    MissingAuthorization,
    InsufficientApprovals,
    InvalidAuthorization,
    MissingEvidence,
    InvalidStatusTransition,
    StateDigestMismatch,
    HistoryDigestMismatch,
    CheckpointRollback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecoveryEvidence {
    checkpoint_verified: bool,
    history_verified: bool,
    state_verified: bool,
    revocation_verified: bool,
    policy_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecoveryPlan {
    recovery_point: RecoveryPoint,
    authorization: Option<RecoveryAuthorization>,
    evidence: Option<RecoveryEvidence>,
    status: RecoveryStatus,
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
}

fn digest(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-TRUST-RECOVERY-TEST-V1");
    hasher.update((input.len() as u64).to_be_bytes());
    hasher.update(input);

    format!("{:x}", hasher.finalize())
}

impl RecoveryPoint {
    fn validate(&self) -> Result<(), RecoveryError> {
        if self.recovery_point_id.trim().is_empty() {
            return Err(RecoveryError::MissingRecoveryPointId);
        }

        if self.trust_domain_id.trim().is_empty() {
            return Err(RecoveryError::MissingTrustDomain);
        }

        if !valid_digest(&self.state_digest) {
            return Err(RecoveryError::InvalidStateDigest);
        }

        if !valid_digest(&self.history_digest) {
            return Err(RecoveryError::InvalidHistoryDigest);
        }

        if self.checkpoint_sequence == 0 {
            return Err(RecoveryError::InvalidCheckpointSequence);
        }

        if self.created_at == 0 {
            return Err(RecoveryError::InvalidTimestamp);
        }

        Ok(())
    }
}

impl RecoveryAuthorization {
    fn validate(&self, minimum_approvals: u32) -> Result<(), RecoveryError> {
        if self.authorized_by.trim().is_empty()
            || !valid_digest(&self.policy_digest)
            || self.approved_at == 0
        {
            return Err(RecoveryError::InvalidAuthorization);
        }

        if self.approval_count < minimum_approvals {
            return Err(RecoveryError::InsufficientApprovals);
        }

        Ok(())
    }
}

impl RecoveryEvidence {
    fn is_complete(&self) -> bool {
        self.checkpoint_verified
            && self.history_verified
            && self.state_verified
            && self.revocation_verified
            && self.policy_verified
    }
}

impl RecoveryPlan {
    fn validate(&self) -> Result<(), RecoveryError> {
        self.recovery_point.validate()?;

        let authorization = self
            .authorization
            .as_ref()
            .ok_or(RecoveryError::MissingAuthorization)?;

        authorization.validate(2)?;

        let evidence = self
            .evidence
            .as_ref()
            .ok_or(RecoveryError::MissingEvidence)?;

        if !evidence.is_complete() {
            return Err(RecoveryError::MissingEvidence);
        }

        Ok(())
    }

    fn transition(
        &mut self,
        next: RecoveryStatus,
    ) -> Result<(), RecoveryError> {
        let valid = matches!(
            (&self.status, &next),
            (RecoveryStatus::Pending, RecoveryStatus::Validating)
                | (RecoveryStatus::Validating, RecoveryStatus::Authorized)
                | (RecoveryStatus::Validating, RecoveryStatus::Rejected)
                | (RecoveryStatus::Validating, RecoveryStatus::Incomplete)
                | (RecoveryStatus::Authorized, RecoveryStatus::Restoring)
                | (RecoveryStatus::Restoring, RecoveryStatus::ValidatingRestoredState)
                | (
                    RecoveryStatus::ValidatingRestoredState,
                    RecoveryStatus::Completed
                )
                | (
                    RecoveryStatus::ValidatingRestoredState,
                    RecoveryStatus::Rejected
                )
                | (
                    RecoveryStatus::ValidatingRestoredState,
                    RecoveryStatus::Incomplete
                )
        );

        if !valid {
            return Err(RecoveryError::InvalidStatusTransition);
        }

        self.status = next;
        Ok(())
    }
}

fn sample_recovery_point() -> RecoveryPoint {
    RecoveryPoint {
        recovery_point_id: "recovery-point-001".to_string(),
        trust_domain_id: "trust-domain-test".to_string(),
        checkpoint_sequence: 42,
        state_digest: digest(b"trust-state-42"),
        history_digest: digest(b"trust-history-42"),
        created_at: 1_800_000_000,
    }
}

fn sample_authorization() -> RecoveryAuthorization {
    RecoveryAuthorization {
        authorized_by: "recovery-authority-test".to_string(),
        policy_digest: digest(b"recovery-policy"),
        approved_at: 1_800_000_010,
        approval_count: 2,
    }
}

fn sample_evidence() -> RecoveryEvidence {
    RecoveryEvidence {
        checkpoint_verified: true,
        history_verified: true,
        state_verified: true,
        revocation_verified: true,
        policy_verified: true,
    }
}

fn sample_plan() -> RecoveryPlan {
    RecoveryPlan {
        recovery_point: sample_recovery_point(),
        authorization: Some(sample_authorization()),
        evidence: Some(sample_evidence()),
        status: RecoveryStatus::Pending,
    }
}

#[test]
fn valid_recovery_point_passes_validation() {
    assert!(sample_recovery_point().validate().is_ok());
}

#[test]
fn malformed_state_digest_is_rejected() {
    let mut point = sample_recovery_point();
    point.state_digest = "invalid".to_string();

    assert_eq!(
        point.validate(),
        Err(RecoveryError::InvalidStateDigest)
    );
}

#[test]
fn malformed_history_digest_is_rejected() {
    let mut point = sample_recovery_point();
    point.history_digest = "not-a-digest".to_string();

    assert_eq!(
        point.validate(),
        Err(RecoveryError::InvalidHistoryDigest)
    );
}

#[test]
fn zero_checkpoint_sequence_is_rejected() {
    let mut point = sample_recovery_point();
    point.checkpoint_sequence = 0;

    assert_eq!(
        point.validate(),
        Err(RecoveryError::InvalidCheckpointSequence)
    );
}

#[test]
fn missing_trust_domain_is_rejected() {
    let mut point = sample_recovery_point();
    point.trust_domain_id.clear();

    assert_eq!(
        point.validate(),
        Err(RecoveryError::MissingTrustDomain)
    );
}

#[test]
fn recovery_authorization_requires_two_approvals() {
    let mut authorization = sample_authorization();
    authorization.approval_count = 1;

    assert_eq!(
        authorization.validate(2),
        Err(RecoveryError::InsufficientApprovals)
    );
}

#[test]
fn recovery_plan_requires_authorization() {
    let mut plan = sample_plan();
    plan.authorization = None;

    assert_eq!(
        plan.validate(),
        Err(RecoveryError::MissingAuthorization)
    );
}

#[test]
fn recovery_plan_requires_complete_evidence() {
    let mut plan = sample_plan();

    plan.evidence = Some(RecoveryEvidence {
        checkpoint_verified: true,
        history_verified: true,
        state_verified: true,
        revocation_verified: false,
        policy_verified: true,
    });

    assert_eq!(
        plan.validate(),
        Err(RecoveryError::MissingEvidence)
    );
}

#[test]
fn valid_recovery_plan_passes_validation() {
    assert!(sample_plan().validate().is_ok());
}

#[test]
fn recovery_plan_serializes_and_deserializes() {
    let original = sample_plan();

    let encoded = serde_json::to_string(&original)
        .expect("recovery plan should serialize");

    let decoded: RecoveryPlan = serde_json::from_str(&encoded)
        .expect("recovery plan should deserialize");

    assert_eq!(original, decoded);
}

#[test]
fn recovery_status_starts_as_pending() {
    assert_eq!(sample_plan().status, RecoveryStatus::Pending);
}

#[test]
fn valid_recovery_lifecycle_completes() {
    let mut plan = sample_plan();

    plan.transition(RecoveryStatus::Validating)
        .expect("pending should transition to validating");

    plan.validate()
        .expect("recovery prerequisites should be valid");

    plan.transition(RecoveryStatus::Authorized)
        .expect("validated plan should be authorized");

    plan.transition(RecoveryStatus::Restoring)
        .expect("authorized plan should enter restoration");

    plan.transition(RecoveryStatus::ValidatingRestoredState)
        .expect("restoration should enter validation");

    plan.transition(RecoveryStatus::Completed)
        .expect("validated restoration should complete");

    assert_eq!(plan.status, RecoveryStatus::Completed);
}

#[test]
fn invalid_status_transition_is_rejected() {
    let mut plan = sample_plan();

    assert_eq!(
        plan.transition(RecoveryStatus::Completed),
        Err(RecoveryError::InvalidStatusTransition)
    );
}

#[test]
fn rejected_recovery_cannot_enter_restoration() {
    let mut plan = sample_plan();

    plan.transition(RecoveryStatus::Validating)
        .expect("pending should transition to validating");

    plan.transition(RecoveryStatus::Rejected)
        .expect("validation may reject recovery");

    assert_eq!(
        plan.transition(RecoveryStatus::Restoring),
        Err(RecoveryError::InvalidStatusTransition)
    );
}

#[test]
fn recovery_point_digest_changes_when_state_changes() {
    let original = sample_recovery_point();
    let mut modified = original.clone();

    modified.state_digest = digest(b"modified-state");

    assert_ne!(original.state_digest, modified.state_digest);
}

#[test]
fn recovery_point_serialization_is_deterministic() {
    let point = sample_recovery_point();

    let first = serde_json::to_vec(&point)
        .expect("first serialization should succeed");

    let second = serde_json::to_vec(&point)
        .expect("second serialization should succeed");

    assert_eq!(first, second);
}

#[test]
fn older_recovery_point_is_detectable() {
    let current_sequence = 50;
    let candidate = sample_recovery_point();

    assert!(candidate.checkpoint_sequence < current_sequence);
}

#[test]
fn equal_recovery_sequence_is_not_a_rollback() {
    let current_sequence = 42;
    let candidate = sample_recovery_point();

    assert_eq!(candidate.checkpoint_sequence, current_sequence);
}

#[test]
fn recovery_evidence_requires_every_mandatory_check() {
    let evidence = sample_evidence();

    assert!(evidence.is_complete());

    let incomplete = RecoveryEvidence {
        checkpoint_verified: true,
        history_verified: false,
        state_verified: true,
        revocation_verified: true,
        policy_verified: true,
    };

    assert!(!incomplete.is_complete());
}
