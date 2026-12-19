//! JSON Lines export for manifest audit batch reports.

#![forbid(unsafe_code)]

use crate::manifest_audit_batch::ManifestAuditBatchReport;
use crate::manifest_audit_batch_serialization::{
    ManifestAuditBatchDocument,
    ManifestAuditBatchSerializationError,
};

/// Errors produced by the JSONL exporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditBatchExportError {
    /// Encoding an individual report failed.
    Serialization(ManifestAuditBatchSerializationError),
}

/// Exports batch reports as newline-delimited JSON.
#[derive(Debug, Default)]
pub struct ManifestAuditBatchExporter;

impl ManifestAuditBatchExporter {
    /// Exports reports in input order, with one JSON object per line.
    pub fn export_jsonl<'a, I>(
        reports: I,
    ) -> Result<String, ManifestAuditBatchExportError>
    where
        I: IntoIterator<Item = &'a ManifestAuditBatchReport>,
    {
        let mut output = String::new();

        for report in reports {
            let document = ManifestAuditBatchDocument::from_report(report);
            let line = document
                .to_json()
                .map_err(ManifestAuditBatchExportError::Serialization)?;

            output.push_str(&line);
            output.push('\n');
        }

        Ok(output)
    }
}
