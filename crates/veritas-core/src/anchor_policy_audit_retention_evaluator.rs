use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention::{
    AnchorPolicyAuditRetentionDecision,
    AnchorPolicyAuditRetentionError,
};
use crate::anchor_policy_audit_retention_registry::{
    AnchorPolicyAuditRetentionRegistry,
    RetentionRegistryError,
};

pub const RETENTION_EVALUATOR_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionEvaluationRecord {
    evaluator_version: u32,
    policy_name: String,
    policy_revision: u64,
    archive_id: String,
    archive_created_at_unix_ms: u64,
    evaluated_at_unix_ms: u64,
    archive_verified: bool,
    decision: AnchorPolicyAuditRetentionDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetentionEvaluatorError {
    #[error("archive identifier cannot be empty")]
    EmptyArchiveId,

    #[error("archive identifier is too long")]
    ArchiveIdTooLong,

    #[error("policy name cannot be empty")]
    EmptyPolicyName,

    #[error("policy revision must be greater than zero")]
    InvalidPolicyRevision,

    #[error("retention registry error: {0}")]
    Registry(String),

    #[error("retention policy evaluation error: {0}")]
    Evaluation(String),

    #[error("evaluation record is invalid")]
    InvalidRecord,

    #[error("unsupported evaluator version: {0}")]
    UnsupportedVersion(u32),
}

impl RetentionEvaluationRecord {
    pub fn evaluator_version(&self) -> u32 {
        self.evaluator_version
    }

    pub fn policy_name(&self) -> &str {
        &self.policy_name
    }

    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    pub fn archive_id(&self) -> &str {
        &self.archive_id
    }

    pub fn archive_created_at_unix_ms(&self) -> u64 {
        self.archive_created_at_unix_ms
    }

    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    pub fn archive_verified(&self) -> bool {
        self.archive_verified
    }

    pub fn decision(&self) -> &AnchorPolicyAuditRetentionDecision {
        &self.decision
    }

    pub fn validate(&self) -> Result<(), RetentionEvaluatorError> {
        if self.evaluator_version != RETENTION_EVALUATOR_VERSION {
            return Err(RetentionEvaluatorError::UnsupportedVersion(
                self.evaluator_version,
            ));
        }

        if self.policy_name.trim().is_empty() {
            return Err(RetentionEvaluatorError::EmptyPolicyName);
        }

        if self.policy_revision == 0 {
            return Err(RetentionEvaluatorError::InvalidPolicyRevision);
        }

        validate_archive_id(&self.archive_id)?;

        if self.archive_created_at_unix_ms == 0
            || self.evaluated_at_unix_ms < self.archive_created_at_unix_ms
        {
            return Err(RetentionEvaluatorError::InvalidRecord);
        }

        if self.decision.archive_created_at_unix_ms()
            != self.archive_created_at_unix_ms
            || self.decision.evaluated_at_unix_ms()
                != self.evaluated_at_unix_ms
        {
            return Err(RetentionEvaluatorError::InvalidRecord);
        }

        Ok(())
    }
}

pub struct AnchorPolicyAuditRetentionEvaluator;

impl AnchorPolicyAuditRetentionEvaluator {
    pub fn evaluate(
        registry: &AnchorPolicyAuditRetentionRegistry,
        policy_name: &str,
        archive_id: &str,
        archive_created_at_unix_ms: u64,
        evaluated_at_unix_ms: u64,
        archive_verified: bool,
    ) -> Result<RetentionEvaluationRecord, RetentionEvaluatorError> {
        validate_archive_id(archive_id)?;

        if policy_name.trim().is_empty() {
            return Err(RetentionEvaluatorError::EmptyPolicyName);
        }

        let registered = registry
            .get(policy_name)
            .map_err(map_registry_error)?;

        registered
            .validate()
            .map_err(map_registry_error)?;

        let decision = registered
            .policy()
            .evaluate(
                archive_created_at_unix_ms,
                evaluated_at_unix_ms,
                archive_verified,
            )
            .map_err(map_evaluation_error)?;

        let record = RetentionEvaluationRecord {
            evaluator_version: RETENTION_EVALUATOR_VERSION,
            policy_name: registered.name().to_owned(),
            policy_revision: registered.revision(),
            archive_id: archive_id.to_owned(),
            archive_created_at_unix_ms,
            evaluated_at_unix_ms,
            archive_verified,
            decision,
        };

        record.validate()?;

        Ok(record)
    }
}

fn validate_archive_id(
    archive_id: &str,
) -> Result<(), RetentionEvaluatorError> {
    if archive_id.trim().is_empty() {
        return Err(RetentionEvaluatorError::EmptyArchiveId);
    }

    if archive_id.len() > 256 {
        return Err(RetentionEvaluatorError::ArchiveIdTooLong);
    }

    Ok(())
}

fn map_registry_error(
    error: RetentionRegistryError,
) -> RetentionEvaluatorError {
    RetentionEvaluatorError::Registry(error.to_string())
}

fn map_evaluation_error(
    error: AnchorPolicyAuditRetentionError,
) -> RetentionEvaluatorError {
    RetentionEvaluatorError::Evaluation(error.to_string())
}
