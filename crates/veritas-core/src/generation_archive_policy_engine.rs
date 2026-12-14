//! Unified evaluation engine for generation archive policies.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{
    audit_generation_archive,
    ArchivePolicyReport,
    GenerationArchiveAudit,
    GenerationArchivePolicy,
    ArchivePolicySeverity,
};

/// Result of evaluating a generation archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationArchiveEvaluation {
    /// Archive consistency audit.
    pub audit: GenerationArchiveAudit,

    /// Policy evaluation report.
    pub policy_report: ArchivePolicyReport,

    /// Final acceptance decision.
    pub accepted: bool,
}

impl GenerationArchiveEvaluation {
    /// Checks consistency between the policy report and final decision.
    pub fn validate(&self) -> bool {
        self.accepted == self.policy_report.accepted
    }

    /// Returns the number of policy findings.
    pub fn finding_count(&self) -> usize {
        self.policy_report.findings.len()
    }

    /// Returns true when the report contains failures.
    pub fn has_failures(&self) -> bool {
        self.policy_report.findings.iter().any(|finding| {
            finding.severity == ArchivePolicySeverity::Failure
        })
    }

    /// Returns true when the report contains warnings.
    pub fn has_warnings(&self) -> bool {
        self.policy_report.findings.iter().any(|finding| {
            finding.severity == ArchivePolicySeverity::Warning
        })
    }
}

/// Unified generation archive policy evaluation engine.
#[derive(Debug, Clone)]
pub struct GenerationArchivePolicyEngine {
    policy: GenerationArchivePolicy,
}

impl GenerationArchivePolicyEngine {
    /// Creates an engine using the supplied policy.
    pub fn new(policy: GenerationArchivePolicy) -> Self {
        Self { policy }
    }

    /// Creates an engine using the default policy.
    pub fn with_default_policy() -> Self {
        Self::new(GenerationArchivePolicy::default())
    }

    /// Returns the configured policy.
    pub fn policy(&self) -> &GenerationArchivePolicy {
        &self.policy
    }

    /// Evaluates an existing archive audit.
    pub fn evaluate_audit(
        &self,
        audit: GenerationArchiveAudit,
    ) -> GenerationArchiveEvaluation {
        let policy_report = self.policy.evaluate(&audit);
        let accepted = policy_report.accepted;

        GenerationArchiveEvaluation {
            audit,
            policy_report,
            accepted,
        }
    }

    /// Audits a directory and evaluates its policy.
    pub fn evaluate_directory(
        &self,
        directory: impl AsRef<Path>,
    ) -> Result<GenerationArchiveEvaluation, std::io::Error> {
        let audit = audit_generation_archive(directory)?;
        Ok(self.evaluate_audit(audit))
    }
}

impl Default for GenerationArchivePolicyEngine {
    fn default() -> Self {
        Self::with_default_policy()
    }
}
