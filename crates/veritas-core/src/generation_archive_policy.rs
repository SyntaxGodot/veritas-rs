//! Policy evaluation for generation archive audits.

use serde::{Deserialize, Serialize};

use crate::GenerationArchiveAudit;

/// Severity assigned to an archive policy finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchivePolicySeverity {
    /// Informational finding.
    Info,

    /// Finding that requires attention.
    Warning,

    /// Finding that violates the configured policy.
    Failure,
}

/// Configurable generation archive audit policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationArchivePolicy {
    /// Reject archives containing invalid records.
    pub reject_invalid_records: bool,

    /// Reject archives containing multiple streams.
    pub reject_multiple_streams: bool,

    /// Reject gaps between recorded generations.
    pub reject_generation_gaps: bool,

    /// Require at least one valid record.
    pub require_non_empty_archive: bool,

    /// Require the first generation to equal this value, if specified.
    pub required_first_generation: Option<u64>,
}

impl Default for GenerationArchivePolicy {
    fn default() -> Self {
        Self {
            reject_invalid_records: true,
            reject_multiple_streams: true,
            reject_generation_gaps: false,
            require_non_empty_archive: true,
            required_first_generation: None,
        }
    }
}

/// A single policy evaluation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePolicyFinding {
    /// Finding severity.
    pub severity: ArchivePolicySeverity,

    /// Stable finding code.
    pub code: String,

    /// Human-readable explanation.
    pub message: String,
}

/// Outcome of evaluating an archive audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePolicyReport {
    /// Whether the archive satisfies the configured policy.
    pub accepted: bool,

    /// Individual findings.
    pub findings: Vec<ArchivePolicyFinding>,
}

impl GenerationArchivePolicy {
    /// Evaluates an archive audit against this policy.
    pub fn evaluate(
        &self,
        audit: &GenerationArchiveAudit,
    ) -> ArchivePolicyReport {
        let mut findings = Vec::new();

        if audit.records_discovered == 0 {
            let severity = if self.require_non_empty_archive {
                ArchivePolicySeverity::Failure
            } else {
                ArchivePolicySeverity::Info
            };

            findings.push(finding(
                severity,
                "ARCHIVE_EMPTY",
                "No generation records were discovered.",
            ));
        }

        if audit.records_invalid > 0 {
            let severity = if self.reject_invalid_records {
                ArchivePolicySeverity::Failure
            } else {
                ArchivePolicySeverity::Warning
            };

            findings.push(finding(
                severity,
                "INVALID_RECORDS",
                "One or more generation records failed validation.",
            ));
        }

        if !audit.single_stream {
            let severity = if self.reject_multiple_streams {
                ArchivePolicySeverity::Failure
            } else {
                ArchivePolicySeverity::Warning
            };

            findings.push(finding(
                severity,
                "MULTIPLE_STREAMS",
                "The archive contains records from multiple streams.",
            ));
        }

        if audit.has_generation_gaps {
            let severity = if self.reject_generation_gaps {
                ArchivePolicySeverity::Failure
            } else {
                ArchivePolicySeverity::Warning
            };

            findings.push(finding(
                severity,
                "GENERATION_GAP",
                "Generation numbers contain one or more gaps.",
            ));
        }

        if let Some(required) = self.required_first_generation {
            if audit.first_generation != Some(required) {
                findings.push(finding(
                    ArchivePolicySeverity::Failure,
                    "UNEXPECTED_FIRST_GENERATION",
                    "The first generation does not match the configured value.",
                ));
            }
        }

        let accepted = !findings.iter().any(|item| {
            item.severity == ArchivePolicySeverity::Failure
        });

        ArchivePolicyReport {
            accepted,
            findings,
        }
    }
}

fn finding(
    severity: ArchivePolicySeverity,
    code: &str,
    message: &str,
) -> ArchivePolicyFinding {
    ArchivePolicyFinding {
        severity,
        code: code.to_owned(),
        message: message.to_owned(),
    }
}
