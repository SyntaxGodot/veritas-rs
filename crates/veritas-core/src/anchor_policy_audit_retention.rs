use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const AUDIT_RETENTION_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditRetentionPolicy {
    version: u32,
    minimum_retention_ms: u64,
    archival_delay_ms: u64,
    maximum_retention_ms: Option<u64>,
    require_verified_archive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditRetentionDecision {
    archive_created_at_unix_ms: u64,
    evaluated_at_unix_ms: u64,
    eligible_for_archival: bool,
    eligible_for_expiration: bool,
    retention_remaining_ms: u64,
    reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorPolicyAuditRetentionError {
    #[error("unsupported retention policy version: {0}")]
    UnsupportedVersion(u32),

    #[error("minimum retention period must be greater than zero")]
    InvalidMinimumRetention,

    #[error("archival delay must be greater than zero")]
    InvalidArchivalDelay,

    #[error("maximum retention must not be shorter than minimum retention")]
    InvalidMaximumRetention,

    #[error("archive creation timestamp must be greater than zero")]
    InvalidCreationTimestamp,

    #[error("evaluation timestamp must not precede archive creation")]
    InvalidEvaluationTimestamp,

    #[error("time arithmetic overflow")]
    TimeOverflow,
}

impl AnchorPolicyAuditRetentionPolicy {
    pub fn new(
        minimum_retention_ms: u64,
        archival_delay_ms: u64,
        maximum_retention_ms: Option<u64>,
        require_verified_archive: bool,
    ) -> Result<Self, AnchorPolicyAuditRetentionError> {
        let policy = Self {
            version: AUDIT_RETENTION_VERSION,
            minimum_retention_ms,
            archival_delay_ms,
            maximum_retention_ms,
            require_verified_archive,
        };

        policy.validate()?;

        Ok(policy)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn minimum_retention_ms(&self) -> u64 {
        self.minimum_retention_ms
    }

    pub fn archival_delay_ms(&self) -> u64 {
        self.archival_delay_ms
    }

    pub fn maximum_retention_ms(&self) -> Option<u64> {
        self.maximum_retention_ms
    }

    pub fn requires_verified_archive(&self) -> bool {
        self.require_verified_archive
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyAuditRetentionError> {
        if self.version != AUDIT_RETENTION_VERSION {
            return Err(
                AnchorPolicyAuditRetentionError::UnsupportedVersion(self.version),
            );
        }

        if self.minimum_retention_ms == 0 {
            return Err(
                AnchorPolicyAuditRetentionError::InvalidMinimumRetention,
            );
        }

        if self.archival_delay_ms == 0 {
            return Err(
                AnchorPolicyAuditRetentionError::InvalidArchivalDelay,
            );
        }

        if self
            .maximum_retention_ms
            .is_some_and(|maximum| maximum < self.minimum_retention_ms)
        {
            return Err(
                AnchorPolicyAuditRetentionError::InvalidMaximumRetention,
            );
        }

        Ok(())
    }

    pub fn evaluate(
        &self,
        archive_created_at_unix_ms: u64,
        evaluated_at_unix_ms: u64,
        archive_verified: bool,
    ) -> Result<
        AnchorPolicyAuditRetentionDecision,
        AnchorPolicyAuditRetentionError,
    > {
        self.validate()?;

        if archive_created_at_unix_ms == 0 {
            return Err(
                AnchorPolicyAuditRetentionError::InvalidCreationTimestamp,
            );
        }

        if evaluated_at_unix_ms < archive_created_at_unix_ms {
            return Err(
                AnchorPolicyAuditRetentionError::InvalidEvaluationTimestamp,
            );
        }

        let age = evaluated_at_unix_ms
            .checked_sub(archive_created_at_unix_ms)
            .ok_or(AnchorPolicyAuditRetentionError::TimeOverflow)?;

        let archival_threshold = self.archival_delay_ms;

        let eligible_for_archival = age >= archival_threshold
            && (!self.require_verified_archive || archive_verified);

        let expiration_threshold = self.maximum_retention_ms;

        let eligible_for_expiration = expiration_threshold
            .is_some_and(|maximum| age >= maximum);

        let retention_remaining_ms = self
            .minimum_retention_ms
            .saturating_sub(age);

        let mut reasons = Vec::new();

        if !eligible_for_archival {
            if age < archival_threshold {
                reasons.push(
                    "archive has not reached its archival delay".to_owned(),
                );
            }

            if self.require_verified_archive && !archive_verified {
                reasons.push(
                    "archive verification is required".to_owned(),
                );
            }
        }

        if eligible_for_archival {
            reasons.push("archive is eligible for archival".to_owned());
        }

        if eligible_for_expiration {
            reasons.push("maximum retention period has elapsed".to_owned());
        } else if expiration_threshold.is_some() {
            reasons.push("archive has not reached expiration threshold".to_owned());
        }

        if retention_remaining_ms > 0 {
            reasons.push("minimum retention period is still active".to_owned());
        }

        Ok(AnchorPolicyAuditRetentionDecision {
            archive_created_at_unix_ms,
            evaluated_at_unix_ms,
            eligible_for_archival,
            eligible_for_expiration,
            retention_remaining_ms,
            reasons,
        })
    }
}

impl AnchorPolicyAuditRetentionDecision {
    pub fn archive_created_at_unix_ms(&self) -> u64 {
        self.archive_created_at_unix_ms
    }

    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    pub fn eligible_for_archival(&self) -> bool {
        self.eligible_for_archival
    }

    pub fn eligible_for_expiration(&self) -> bool {
        self.eligible_for_expiration
    }

    pub fn retention_remaining_ms(&self) -> u64 {
        self.retention_remaining_ms
    }

    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }
}
