use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_registry::{
    AnchorPolicyAuditRetentionReportArchiveRegistry,
    RetentionArchiveRegistryError,
};

const EVALUATION_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveCollectionEvaluation {
    version: u32,
    collection_name: String,
    collection_revision: u64,
    archive_count: usize,
    valid_archive_count: usize,
    invalid_archive_count: usize,
    evaluated_at_unix_ms: u64,
    evaluation_hash: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationError {
    #[error("invalid evaluation timestamp")]
    InvalidTimestamp,

    #[error("collection not found: {0}")]
    CollectionNotFound(String),

    #[error("registry evaluation failed: {0}")]
    RegistryError(String),

    #[error("evaluation integrity mismatch")]
    IntegrityMismatch,

    #[error("serialization error: {0}")]
    Serialization(String),
}

impl RetentionArchiveCollectionEvaluation {
    pub fn evaluate(
        registry: &AnchorPolicyAuditRetentionReportArchiveRegistry,
        collection_name: &str,
        evaluated_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveEvaluationError> {
        if evaluated_at_unix_ms == 0 {
            return Err(RetentionArchiveEvaluationError::InvalidTimestamp);
        }

        registry
            .validate()
            .map_err(|error: RetentionArchiveRegistryError| {
                RetentionArchiveEvaluationError::RegistryError(
                    error.to_string(),
                )
            })?;

        let collection = registry
            .get(collection_name)
            .ok_or_else(|| {
                RetentionArchiveEvaluationError::CollectionNotFound(
                    collection_name.to_owned(),
                )
            })?;

        let archive_count = collection.store().len();

        // Registry validation guarantees that every stored archive
        // has passed its archive integrity checks.
        let valid_archive_count = archive_count;
        let invalid_archive_count = 0;

        let evaluation_hash = Self::calculate_hash(
            EVALUATION_VERSION,
            collection_name,
            collection.revision(),
            archive_count,
            valid_archive_count,
            invalid_archive_count,
            evaluated_at_unix_ms,
        )?;

        let evaluation = Self {
            version: EVALUATION_VERSION,
            collection_name: collection_name.to_owned(),
            collection_revision: collection.revision(),
            archive_count,
            valid_archive_count,
            invalid_archive_count,
            evaluated_at_unix_ms,
            evaluation_hash,
        };

        evaluation.validate()?;
        Ok(evaluation)
    }

    fn calculate_hash(
        version: u32,
        collection_name: &str,
        collection_revision: u64,
        archive_count: usize,
        valid_archive_count: usize,
        invalid_archive_count: usize,
        evaluated_at_unix_ms: u64,
    ) -> Result<String, RetentionArchiveEvaluationError> {
        let payload = serde_json::to_vec(&(
            version,
            collection_name,
            collection_revision,
            archive_count,
            valid_archive_count,
            invalid_archive_count,
            evaluated_at_unix_ms,
        ))
        .map_err(|error| {
            RetentionArchiveEvaluationError::Serialization(
                error.to_string(),
            )
        })?;

        Ok(blake3::hash(&payload).to_hex().to_string())
    }

    pub fn validate(&self) -> Result<(), RetentionArchiveEvaluationError> {
        if self.version != EVALUATION_VERSION
            || self.collection_name.trim().is_empty()
            || self.collection_revision == 0
            || self.evaluated_at_unix_ms == 0
        {
            return Err(RetentionArchiveEvaluationError::IntegrityMismatch);
        }

        if self.valid_archive_count + self.invalid_archive_count
            != self.archive_count
        {
            return Err(RetentionArchiveEvaluationError::IntegrityMismatch);
        }

        if self.evaluation_hash.len() != 64 {
            return Err(RetentionArchiveEvaluationError::IntegrityMismatch);
        }

        let expected_hash = Self::calculate_hash(
            self.version,
            &self.collection_name,
            self.collection_revision,
            self.archive_count,
            self.valid_archive_count,
            self.invalid_archive_count,
            self.evaluated_at_unix_ms,
        )?;

        if expected_hash != self.evaluation_hash {
            return Err(RetentionArchiveEvaluationError::IntegrityMismatch);
        }

        Ok(())
    }

    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveEvaluationError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveEvaluationError::Serialization(
                error.to_string(),
            )
        })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveEvaluationError> {
        let evaluation: Self =
            serde_json::from_str(json).map_err(|error| {
                RetentionArchiveEvaluationError::Serialization(
                    error.to_string(),
                )
            })?;

        evaluation.validate()?;
        Ok(evaluation)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn collection_name(&self) -> &str {
        &self.collection_name
    }

    pub fn collection_revision(&self) -> u64 {
        self.collection_revision
    }

    pub fn archive_count(&self) -> usize {
        self.archive_count
    }

    pub fn valid_archive_count(&self) -> usize {
        self.valid_archive_count
    }

    pub fn invalid_archive_count(&self) -> usize {
        self.invalid_archive_count
    }

    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    pub fn evaluation_hash(&self) -> &str {
        &self.evaluation_hash
    }

    pub fn all_archives_valid(&self) -> bool {
        self.invalid_archive_count == 0
    }
}
