//! Command-line integration adapter for generation archive evaluation.

use std::path::PathBuf;

use crate::{
    GenerationArchiveEvaluation,
    GenerationArchivePolicy,
    GenerationArchivePolicyEngine,
};

/// Options supplied to the generation archive CLI adapter.
#[derive(Debug, Clone)]
pub struct GenerationArchiveCliOptions {
    /// Directory containing generation records.
    pub archive_directory: PathBuf,

    /// Reject generation gaps.
    pub strict_generation_gaps: bool,

    /// Required first generation, if configured.
    pub required_first_generation: Option<u64>,
}

impl GenerationArchiveCliOptions {
    /// Creates options with default policy settings.
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            archive_directory: directory.into(),
            strict_generation_gaps: false,
            required_first_generation: None,
        }
    }

    /// Builds the policy configured by these CLI options.
    pub fn build_policy(&self) -> GenerationArchivePolicy {
        GenerationArchivePolicy {
            reject_generation_gaps: self.strict_generation_gaps,
            required_first_generation: self.required_first_generation,
            ..GenerationArchivePolicy::default()
        }
    }
}

/// Errors returned by the CLI adapter.
#[derive(Debug)]
pub enum GenerationArchiveCliError {
    /// Archive evaluation failed because of an I/O error.
    Io(std::io::Error),
}

impl std::fmt::Display for GenerationArchiveCliError {
    fn fmt(
        &self,
        formatter: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::Io(error) => {
                write!(formatter, "archive evaluation failed: {error}")
            }
        }
    }
}

impl std::error::Error for GenerationArchiveCliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
        }
    }
}

/// Executes archive evaluation using CLI options.
pub fn evaluate_from_cli(
    options: &GenerationArchiveCliOptions,
) -> Result<GenerationArchiveEvaluation, GenerationArchiveCliError> {
    let engine =
        GenerationArchivePolicyEngine::new(options.build_policy());

    engine
        .evaluate_directory(&options.archive_directory)
        .map_err(GenerationArchiveCliError::Io)
}

/// Formats an evaluation as human-readable terminal output.
pub fn format_cli_report(
    evaluation: &GenerationArchiveEvaluation,
) -> String {
    let mut output = String::new();

    output.push_str("VERITAS-RS Generation Archive Audit\n");
    output.push_str("===================================\n");

    output.push_str(&format!(
        "Records discovered: {}\n",
        evaluation.audit.records_discovered
    ));

    output.push_str(&format!(
        "Records valid:      {}\n",
        evaluation.audit.records_valid
    ));

    output.push_str(&format!(
        "Records invalid:    {}\n",
        evaluation.audit.records_invalid
    ));

    output.push_str(&format!(
        "Latest generation:  {}\n",
        evaluation
            .audit
            .latest_generation
            .map_or_else(|| "unknown".to_owned(), |value| value.to_string())
    ));

    output.push_str(&format!(
        "Stream consistent:  {}\n",
        evaluation.audit.single_stream
    ));

    output.push_str(&format!(
        "Policy accepted:    {}\n",
        evaluation.accepted
    ));

    output.push_str("\nPolicy findings:\n");

    if evaluation.policy_report.findings.is_empty() {
        output.push_str("  No findings.\n");
    } else {
        for finding in &evaluation.policy_report.findings {
            output.push_str(&format!(
                "  [{:?}] {}: {}\n",
                finding.severity,
                finding.code,
                finding.message
            ));
        }
    }

    output
}
