use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// Arguments for comparing reproducibility records.
#[derive(Debug, Clone, Args)]
pub struct CliReproducibilityCommand {
    /// Reference experiment fingerprint or record.
    #[arg(value_name = "REFERENCE")]
    pub reference: PathBuf,

    /// Candidate experiment fingerprint or record.
    #[arg(value_name = "CANDIDATE")]
    pub candidate: PathBuf,

    /// Output report format.
    #[arg(long, value_enum, default_value_t = ReproducibilityOutputFormat::Text)]
    pub format: ReproducibilityOutputFormat,

    /// Require exact fingerprint equality.
    #[arg(long, default_value_t = false)]
    pub exact: bool,

    /// Include environment differences in the comparison.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub compare_environment: bool,

    /// Include dependency differences in the comparison.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub compare_dependencies: bool,

    /// Treat any detected difference as a command failure.
    #[arg(long, default_value_t = false)]
    pub fail_on_difference: bool,

    /// Output report to a file.
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Supported reproducibility report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReproducibilityOutputFormat {
    Text,
    Json,
}

/// Validated reproducibility command configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedReproducibilityCommand {
    pub reference: PathBuf,
    pub candidate: PathBuf,
    pub format: ReproducibilityOutputFormat,
    pub exact: bool,
    pub compare_environment: bool,
    pub compare_dependencies: bool,
    pub fail_on_difference: bool,
    pub output: Option<PathBuf>,
}

/// Errors produced during command validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReproducibilityCommandError {
    #[error("reference path must not be empty")]
    EmptyReferencePath,

    #[error("candidate path must not be empty")]
    EmptyCandidatePath,

    #[error("reference and candidate paths must be different")]
    IdenticalInputPaths,

    #[error("output path must not be empty")]
    EmptyOutputPath,

    #[error("output path must not overwrite either input")]
    OutputWouldOverwriteInput,

    #[error("at least one comparison dimension must be enabled")]
    NoComparisonDimensions,
}

impl CliReproducibilityCommand {
    /// Validate command arguments without opening experiment records.
    pub fn resolve(
        &self,
    ) -> Result<ResolvedReproducibilityCommand, ReproducibilityCommandError> {
        if self.reference.as_os_str().is_empty() {
            return Err(ReproducibilityCommandError::EmptyReferencePath);
        }

        if self.candidate.as_os_str().is_empty() {
            return Err(ReproducibilityCommandError::EmptyCandidatePath);
        }

        if self.reference == self.candidate {
            return Err(ReproducibilityCommandError::IdenticalInputPaths);
        }

        if !self.compare_environment && !self.compare_dependencies && !self.exact {
            return Err(ReproducibilityCommandError::NoComparisonDimensions);
        }

        if let Some(output) = &self.output {
            if output.as_os_str().is_empty() {
                return Err(ReproducibilityCommandError::EmptyOutputPath);
            }

            if output == &self.reference || output == &self.candidate {
                return Err(ReproducibilityCommandError::OutputWouldOverwriteInput);
            }
        }

        Ok(ResolvedReproducibilityCommand {
            reference: self.reference.clone(),
            candidate: self.candidate.clone(),
            format: self.format,
            exact: self.exact,
            compare_environment: self.compare_environment,
            compare_dependencies: self.compare_dependencies,
            fail_on_difference: self.fail_on_difference,
            output: self.output.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command() -> CliReproducibilityCommand {
        CliReproducibilityCommand {
            reference: PathBuf::from("reference.json"),
            candidate: PathBuf::from("candidate.json"),
            format: ReproducibilityOutputFormat::Text,
            exact: false,
            compare_environment: true,
            compare_dependencies: true,
            fail_on_difference: false,
            output: None,
        }
    }

    #[test]
    fn resolves_default_comparison_options() {
        let resolved = command().resolve().expect("valid options");

        assert_eq!(resolved.reference, PathBuf::from("reference.json"));
        assert_eq!(resolved.candidate, PathBuf::from("candidate.json"));
        assert_eq!(resolved.format, ReproducibilityOutputFormat::Text);
        assert!(resolved.compare_environment);
        assert!(resolved.compare_dependencies);
        assert!(!resolved.exact);
    }

    #[test]
    fn rejects_empty_reference_path() {
        let mut input = command();
        input.reference = PathBuf::new();

        assert_eq!(
            input.resolve(),
            Err(ReproducibilityCommandError::EmptyReferencePath)
        );
    }

    #[test]
    fn rejects_empty_candidate_path() {
        let mut input = command();
        input.candidate = PathBuf::new();

        assert_eq!(
            input.resolve(),
            Err(ReproducibilityCommandError::EmptyCandidatePath)
        );
    }

    #[test]
    fn rejects_identical_input_paths() {
        let mut input = command();
        input.candidate = input.reference.clone();

        assert_eq!(
            input.resolve(),
            Err(ReproducibilityCommandError::IdenticalInputPaths)
        );
    }

    #[test]
    fn rejects_disabled_comparison_dimensions() {
        let mut input = command();
        input.compare_environment = false;
        input.compare_dependencies = false;

        assert_eq!(
            input.resolve(),
            Err(ReproducibilityCommandError::NoComparisonDimensions)
        );
    }

    #[test]
    fn exact_comparison_can_be_the_only_dimension() {
        let mut input = command();
        input.exact = true;
        input.compare_environment = false;
        input.compare_dependencies = false;

        assert!(input.resolve().is_ok());
    }

    #[test]
    fn rejects_output_that_overwrites_reference() {
        let mut input = command();
        input.output = Some(input.reference.clone());

        assert_eq!(
            input.resolve(),
            Err(ReproducibilityCommandError::OutputWouldOverwriteInput)
        );
    }

    #[test]
    fn rejects_output_that_overwrites_candidate() {
        let mut input = command();
        input.output = Some(input.candidate.clone());

        assert_eq!(
            input.resolve(),
            Err(ReproducibilityCommandError::OutputWouldOverwriteInput)
        );
    }

    #[test]
    fn accepts_json_report_configuration() {
        let mut input = command();
        input.format = ReproducibilityOutputFormat::Json;
        input.exact = true;
        input.fail_on_difference = true;
        input.output = Some(PathBuf::from("comparison.json"));

        let resolved = input.resolve().expect("valid options");

        assert_eq!(resolved.format, ReproducibilityOutputFormat::Json);
        assert!(resolved.exact);
        assert!(resolved.fail_on_difference);
        assert_eq!(
            resolved.output,
            Some(PathBuf::from("comparison.json"))
        );
    }
}
