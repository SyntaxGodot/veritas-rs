use serde::{Deserialize, Serialize};

/// Machine-readable representation of an archive audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveOutput {
    /// Output schema version.
    pub schema_version: String,

    /// Name of the operation that produced this result.
    pub operation: String,

    /// Overall audit status.
    pub status: ArchiveStatus,

    /// Summary statistics.
    pub summary: ArchiveSummary,

    /// Individual audit findings.
    pub findings: Vec<ArchiveFinding>,

    /// Optional metadata about the audit.
    pub metadata: ArchiveMetadata,
}

impl ArchiveOutput {
    pub fn new(
        operation: impl Into<String>,
        status: ArchiveStatus,
        summary: ArchiveSummary,
        findings: Vec<ArchiveFinding>,
    ) -> Self {
        Self {
            schema_version: "1.0.0".to_owned(),
            operation: operation.into(),
            status,
            summary,
            findings,
            metadata: ArchiveMetadata::default(),
        }
    }

    pub fn with_metadata(mut self, metadata: ArchiveMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == FindingSeverity::Error)
    }

    pub fn has_warnings(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == FindingSeverity::Warning)
    }

    pub fn finding_count(&self) -> usize {
        self.findings.len()
    }
}

/// Overall result of an archive audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveStatus {
    Passed,
    PassedWithWarnings,
    Failed,
}

/// Aggregate archive statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSummary {
    pub records_discovered: u64,
    pub records_valid: u64,
    pub records_invalid: u64,
    pub generations_discovered: u64,
    pub generation_gaps: u64,
}

impl ArchiveSummary {
    pub fn is_empty(&self) -> bool {
        self.records_discovered == 0
    }

    pub fn validation_is_consistent(&self) -> bool {
        self.records_valid
            .checked_add(self.records_invalid)
            == Some(self.records_discovered)
    }
}

/// A single archive audit finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveFinding {
    pub code: String,
    pub severity: FindingSeverity,
    pub message: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

impl ArchiveFinding {
    pub fn new(
        code: impl Into<String>,
        severity: FindingSeverity,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            message: message.into(),
            record_id: None,
            generation: None,
        }
    }

    pub fn for_record(mut self, record_id: impl Into<String>) -> Self {
        self.record_id = Some(record_id.into());
        self
    }

    pub fn for_generation(mut self, generation: u64) -> Self {
        self.generation = Some(generation);
        self
    }
}

/// Severity assigned to an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Warning,
    Error,
}

/// Metadata describing the audit execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_version: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_fingerprint: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_output_with_schema_version() {
        let output = ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::Passed,
            ArchiveSummary::default(),
            Vec::new(),
        );

        assert_eq!(output.schema_version, "1.0.0");
        assert_eq!(output.operation, "archive_audit");
        assert_eq!(output.status, ArchiveStatus::Passed);
    }

    #[test]
    fn detects_error_findings() {
        let finding = ArchiveFinding::new(
            "INVALID_RECORD",
            FindingSeverity::Error,
            "Record validation failed",
        );

        let output = ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::Failed,
            ArchiveSummary::default(),
            vec![finding],
        );

        assert!(output.has_errors());
        assert!(!output.has_warnings());
        assert_eq!(output.finding_count(), 1);
    }

    #[test]
    fn detects_warning_findings() {
        let finding = ArchiveFinding::new(
            "GENERATION_GAP",
            FindingSeverity::Warning,
            "A generation is missing",
        );

        let output = ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::PassedWithWarnings,
            ArchiveSummary::default(),
            vec![finding],
        );

        assert!(!output.has_errors());
        assert!(output.has_warnings());
    }

    #[test]
    fn validates_summary_totals() {
        let summary = ArchiveSummary {
            records_discovered: 10,
            records_valid: 8,
            records_invalid: 2,
            generations_discovered: 10,
            generation_gaps: 0,
        };

        assert!(summary.validation_is_consistent());
    }

    #[test]
    fn detects_inconsistent_summary_totals() {
        let summary = ArchiveSummary {
            records_discovered: 10,
            records_valid: 8,
            records_invalid: 1,
            ..ArchiveSummary::default()
        };

        assert!(!summary.validation_is_consistent());
    }

    #[test]
    fn serializes_output_to_json() {
        let output = ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::Passed,
            ArchiveSummary::default(),
            Vec::new(),
        );

        let json = serde_json::to_string(&output)
            .expect("serialize archive output");

        assert!(json.contains("\"schema_version\":\"1.0.0\""));
        assert!(json.contains("\"status\":\"passed\""));
    }

    #[test]
    fn finding_builder_attaches_record_and_generation() {
        let finding = ArchiveFinding::new(
            "RECORD_WARNING",
            FindingSeverity::Warning,
            "Record requires review",
        )
        .for_record("record-42")
        .for_generation(42);

        assert_eq!(finding.record_id.as_deref(), Some("record-42"));
        assert_eq!(finding.generation, Some(42));
    }
}
