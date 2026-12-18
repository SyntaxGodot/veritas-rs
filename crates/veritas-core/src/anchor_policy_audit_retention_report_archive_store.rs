use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive::{
    AnchorPolicyAuditRetentionReportArchive,
    RetentionReportArchiveError,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionReportArchiveStoreError {
    #[error("archive already exists: {0}")]
    Duplicate(String),

    #[error("archive not found: {0}")]
    NotFound(String),

    #[error("archive validation failed: {0}")]
    InvalidArchive(String),

    #[error("archive identifier does not match its metadata")]
    IdentifierMismatch,
}

pub trait AnchorPolicyAuditRetentionReportArchiveStore {
    fn insert(
        &mut self,
        archive: AnchorPolicyAuditRetentionReportArchive,
    ) -> Result<(), RetentionReportArchiveStoreError>;

    fn get(
        &self,
        archive_id: &str,
    ) -> Option<&AnchorPolicyAuditRetentionReportArchive>;

    fn remove(
        &mut self,
        archive_id: &str,
    ) -> Option<AnchorPolicyAuditRetentionReportArchive>;

    fn len(&self) -> usize;

    fn is_empty(&self) -> bool;

    fn archive_ids(&self) -> Vec<String>;

    fn validate(&self) -> Result<(), RetentionReportArchiveStoreError>;
}

#[derive(Debug, Default)]
pub struct InMemoryRetentionReportArchiveStore {
    archives: BTreeMap<String, AnchorPolicyAuditRetentionReportArchive>,
}

impl InMemoryRetentionReportArchiveStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        archive: AnchorPolicyAuditRetentionReportArchive,
    ) -> Result<(), RetentionReportArchiveStoreError> {
        <Self as AnchorPolicyAuditRetentionReportArchiveStore>::insert(
            self,
            archive,
        )
    }

    pub fn get(
        &self,
        archive_id: &str,
    ) -> Option<&AnchorPolicyAuditRetentionReportArchive> {
        <Self as AnchorPolicyAuditRetentionReportArchiveStore>::get(
            self,
            archive_id,
        )
    }

    pub fn remove(
        &mut self,
        archive_id: &str,
    ) -> Option<AnchorPolicyAuditRetentionReportArchive> {
        <Self as AnchorPolicyAuditRetentionReportArchiveStore>::remove(
            self,
            archive_id,
        )
    }

    pub fn len(&self) -> usize {
        self.archives.len()
    }

    pub fn is_empty(&self) -> bool {
        self.archives.is_empty()
    }

    pub fn archive_ids(&self) -> Vec<String> {
        self.archives.keys().cloned().collect()
    }

    pub fn validate(&self) -> Result<(), RetentionReportArchiveStoreError> {
        <Self as AnchorPolicyAuditRetentionReportArchiveStore>::validate(
            self,
        )
    }
}

impl AnchorPolicyAuditRetentionReportArchiveStore
    for InMemoryRetentionReportArchiveStore
{
    fn insert(
        &mut self,
        archive: AnchorPolicyAuditRetentionReportArchive,
    ) -> Result<(), RetentionReportArchiveStoreError> {
        archive
            .validate()
            .map_err(|error: RetentionReportArchiveError| {
                RetentionReportArchiveStoreError::InvalidArchive(
                    error.to_string(),
                )
            })?;

        let archive_id = archive.metadata().archive_id().to_owned();

        if self.archives.contains_key(&archive_id) {
            return Err(
                RetentionReportArchiveStoreError::Duplicate(archive_id),
            );
        }

        self.archives.insert(archive_id, archive);
        Ok(())
    }

    fn get(
        &self,
        archive_id: &str,
    ) -> Option<&AnchorPolicyAuditRetentionReportArchive> {
        self.archives.get(archive_id)
    }

    fn remove(
        &mut self,
        archive_id: &str,
    ) -> Option<AnchorPolicyAuditRetentionReportArchive> {
        self.archives.remove(archive_id)
    }

    fn len(&self) -> usize {
        self.archives.len()
    }

    fn is_empty(&self) -> bool {
        self.archives.is_empty()
    }

    fn archive_ids(&self) -> Vec<String> {
        self.archives.keys().cloned().collect()
    }

    fn validate(&self) -> Result<(), RetentionReportArchiveStoreError> {
        for (archive_id, archive) in &self.archives {
            if archive.metadata().archive_id() != archive_id {
                return Err(
                    RetentionReportArchiveStoreError::IdentifierMismatch,
                );
            }

            archive
                .validate()
                .map_err(|error| {
                    RetentionReportArchiveStoreError::InvalidArchive(
                        error.to_string(),
                    )
                })?;
        }

        Ok(())
    }
}
