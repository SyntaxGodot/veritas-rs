//! JSON Lines importer for manifest audit batch reports.

#![forbid(unsafe_code)]

use crate::manifest_audit_batch::ManifestAuditBatchReport;
use crate::manifest_audit_batch_serialization::{
    ManifestAuditBatchDocument,
    ManifestAuditBatchSerializationError,
};

/// Errors produced while importing JSONL records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditBatchImportError {
    /// A record could not be decoded or validated.
    InvalidRecord {
        /// One-based line number of the invalid record.
        line: usize,
        /// Underlying decoding or validation error.
        reason: String,
    },
}

/// Imports newline-delimited JSON audit reports.
#[derive(Debug, Default)]
pub struct ManifestAuditBatchImporter;

impl ManifestAuditBatchImporter {
    /// Imports records while preserving their original order.
    ///
    /// Empty lines are ignored. Line numbers refer to the original input.
    pub fn import_jsonl(
        input: &str,
    ) -> Result<Vec<ManifestAuditBatchReport>, ManifestAuditBatchImportError> {
        let mut reports = Vec::new();

        for (index, line) in input.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }

            let document = ManifestAuditBatchDocument::from_json(line)
                .map_err(|error| Self::invalid_record(index + 1, error))?;

            let report = document
                .into_report()
                .map_err(|error| Self::invalid_record(index + 1, error))?;

            reports.push(report);
        }

        Ok(reports)
    }

    fn invalid_record(
        line: usize,
        error: ManifestAuditBatchSerializationError,
    ) -> ManifestAuditBatchImportError {
        ManifestAuditBatchImportError::InvalidRecord {
            line,
            reason: format!("{error:?}"),
        }
    }
}
