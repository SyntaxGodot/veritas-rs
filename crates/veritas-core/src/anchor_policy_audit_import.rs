use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_export::{
    AnchorPolicyAuditExport,
    AnchorPolicyAuditExportEvent,
};

pub const AUDIT_IMPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditImportReport {
    version: u32,
    source_integrity_hash: String,
    imported_events: usize,
    first_sequence: u64,
    last_sequence: u64,
    imported_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorPolicyAuditImportError {
    #[error("audit export validation failed: {0}")]
    InvalidExport(String),

    #[error("audit import contains no events")]
    EmptyImport,

    #[error("duplicate event sequence: {0}")]
    DuplicateSequence(u64),

    #[error("event sequence is not contiguous")]
    NonContiguousSequence,

    #[error("audit import timestamp is invalid")]
    InvalidTimestamp,

    #[error("audit import report version is unsupported: {0}")]
    UnsupportedVersion(u32),
}

impl AnchorPolicyAuditImportReport {
    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn source_integrity_hash(&self) -> &str {
        &self.source_integrity_hash
    }

    pub fn imported_events(&self) -> usize {
        self.imported_events
    }

    pub fn first_sequence(&self) -> u64 {
        self.first_sequence
    }

    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    pub fn imported_at_unix_ms(&self) -> u64 {
        self.imported_at_unix_ms
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyAuditImportError> {
        if self.version != AUDIT_IMPORT_VERSION {
            return Err(
                AnchorPolicyAuditImportError::UnsupportedVersion(self.version),
            );
        }

        if self.imported_events == 0 {
            return Err(AnchorPolicyAuditImportError::EmptyImport);
        }

        if self.first_sequence == 0
            || self.last_sequence < self.first_sequence
        {
            return Err(
                AnchorPolicyAuditImportError::NonContiguousSequence,
            );
        }

        let expected_count = self
            .last_sequence
            .checked_sub(self.first_sequence)
            .and_then(|difference| difference.checked_add(1))
            .ok_or(AnchorPolicyAuditImportError::NonContiguousSequence)?;

        if expected_count != self.imported_events as u64 {
            return Err(
                AnchorPolicyAuditImportError::NonContiguousSequence,
            );
        }

        if self.source_integrity_hash.len() != 64
            || !self
                .source_integrity_hash
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(
                AnchorPolicyAuditImportError::InvalidExport(
                    "source integrity hash is malformed".to_owned(),
                ),
            );
        }

        Ok(())
    }
}

pub struct AnchorPolicyAuditImporter;

impl AnchorPolicyAuditImporter {
    pub fn validate_export(
        export: &AnchorPolicyAuditExport,
    ) -> Result<(), AnchorPolicyAuditImportError> {
        export
            .validate()
            .map_err(|error| {
                AnchorPolicyAuditImportError::InvalidExport(error.to_string())
            })
    }

    pub fn import(
        export: &AnchorPolicyAuditExport,
        imported_at_unix_ms: u64,
    ) -> Result<AnchorPolicyAuditImportReport, AnchorPolicyAuditImportError> {
        Self::validate_export(export)?;

        if export.is_empty() {
            return Err(AnchorPolicyAuditImportError::EmptyImport);
        }

        if imported_at_unix_ms == 0 {
            return Err(AnchorPolicyAuditImportError::InvalidTimestamp);
        }

        Self::validate_sequences(export.events())?;

        let first_sequence = export
            .events()
            .first()
            .map(AnchorPolicyAuditExportEvent::sequence)
            .ok_or(AnchorPolicyAuditImportError::EmptyImport)?;

        let last_sequence = export
            .events()
            .last()
            .map(AnchorPolicyAuditExportEvent::sequence)
            .ok_or(AnchorPolicyAuditImportError::EmptyImport)?;

        let report = AnchorPolicyAuditImportReport {
            version: AUDIT_IMPORT_VERSION,
            source_integrity_hash: export.integrity_hash().to_owned(),
            imported_events: export.len(),
            first_sequence,
            last_sequence,
            imported_at_unix_ms,
        };

        report.validate()?;

        Ok(report)
    }

    fn validate_sequences(
        events: &[AnchorPolicyAuditExportEvent],
    ) -> Result<(), AnchorPolicyAuditImportError> {
        let mut seen = BTreeSet::new();

        for event in events {
            if !seen.insert(event.sequence()) {
                return Err(
                    AnchorPolicyAuditImportError::DuplicateSequence(
                        event.sequence(),
                    ),
                );
            }
        }

        for (index, event) in events.iter().enumerate() {
            let expected = (index as u64)
                .checked_add(1)
                .ok_or(
                    AnchorPolicyAuditImportError::NonContiguousSequence,
                )?;

            if event.sequence() != expected {
                return Err(
                    AnchorPolicyAuditImportError::NonContiguousSequence,
                );
            }
        }

        Ok(())
    }
}
