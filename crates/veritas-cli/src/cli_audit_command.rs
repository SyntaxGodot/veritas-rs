use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// Arguments for audit-chain inspection and verification.
#[derive(Debug, Clone, Args)]
pub struct CliAuditCommand {
    /// Path to the audit event data.
    #[arg(value_name = "AUDIT_FILE")]
    pub audit_file: PathBuf,

    /// Optional checkpoint file used to verify the audit chain.
    #[arg(long, value_name = "PATH")]
    pub checkpoint: Option<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = AuditOutputFormat::Text)]
    pub format: AuditOutputFormat,

    /// Maximum number of events to include in the report.
    #[arg(long, default_value_t = 1000)]
    pub limit: usize,

    /// Display events in reverse chronological order.
    #[arg(long, default_value_t = false)]
    pub reverse: bool,

    /// Require a checkpoint to be present.
    #[arg(long, default_value_t = false)]
    pub require_checkpoint: bool,

    /// Verify event-chain integrity.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub verify_chain: bool,

    /// Output report to a file.
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Supported audit report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuditOutputFormat {
    Text,
    Json,
}

/// Validated audit command configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAuditCommand {
    pub audit_file: PathBuf,
    pub checkpoint: Option<PathBuf>,
    pub format: AuditOutputFormat,
    pub limit: usize,
    pub reverse: bool,
    pub require_checkpoint: bool,
    pub verify_chain: bool,
    pub output: Option<PathBuf>,
}

/// Audit command configuration errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditCommandError {
    #[error("audit file path must not be empty")]
    EmptyAuditPath,

    #[error("audit file path must identify a file")]
    AuditPathIsDirectory,

    #[error("checkpoint path must not be empty")]
    EmptyCheckpointPath,

    #[error("a checkpoint path is required by the selected options")]
    CheckpointRequired,

    #[error("event limit must be greater than zero")]
    ZeroEventLimit,

    #[error("output path must not be empty")]
    EmptyOutputPath,

    #[error("output path must not be the same as the audit file")]
    OutputWouldOverwriteAudit,
}

impl CliAuditCommand {
    /// Validate command arguments without reading or modifying audit data.
    pub fn resolve(&self) -> Result<ResolvedAuditCommand, AuditCommandError> {
        if self.audit_file.as_os_str().is_empty() {
            return Err(AuditCommandError::EmptyAuditPath);
        }

        if self.audit_file.is_dir() {
            return Err(AuditCommandError::AuditPathIsDirectory);
        }

        if self.limit == 0 {
            return Err(AuditCommandError::ZeroEventLimit);
        }

        if self.require_checkpoint && self.checkpoint.is_none() {
            return Err(AuditCommandError::CheckpointRequired);
        }

        if let Some(checkpoint) = &self.checkpoint {
            if checkpoint.as_os_str().is_empty() {
                return Err(AuditCommandError::EmptyCheckpointPath);
            }
        }

        if let Some(output) = &self.output {
            if output.as_os_str().is_empty() {
                return Err(AuditCommandError::EmptyOutputPath);
            }

            if &self.audit_file == output {
                return Err(AuditCommandError::OutputWouldOverwriteAudit);
            }
        }

        Ok(ResolvedAuditCommand {
            audit_file: self.audit_file.clone(),
            checkpoint: self.checkpoint.clone(),
            format: self.format,
            limit: self.limit,
            reverse: self.reverse,
            require_checkpoint: self.require_checkpoint,
            verify_chain: self.verify_chain,
            output: self.output.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command() -> CliAuditCommand {
        CliAuditCommand {
            audit_file: PathBuf::from("audit.jsonl"),
            checkpoint: None,
            format: AuditOutputFormat::Text,
            limit: 1000,
            reverse: false,
            require_checkpoint: false,
            verify_chain: true,
            output: None,
        }
    }

    #[test]
    fn resolves_default_audit_options() {
        let resolved = command().resolve().expect("valid options");

        assert_eq!(resolved.audit_file, PathBuf::from("audit.jsonl"));
        assert_eq!(resolved.format, AuditOutputFormat::Text);
        assert_eq!(resolved.limit, 1000);
        assert!(resolved.verify_chain);
        assert!(!resolved.reverse);
    }

    #[test]
    fn rejects_empty_audit_path() {
        let mut input = command();
        input.audit_file = PathBuf::new();

        assert_eq!(
            input.resolve(),
            Err(AuditCommandError::EmptyAuditPath)
        );
    }

    #[test]
    fn rejects_directory_as_audit_file() {
        let mut input = command();
        input.audit_file = std::env::temp_dir();

        assert_eq!(
            input.resolve(),
            Err(AuditCommandError::AuditPathIsDirectory)
        );
    }

    #[test]
    fn rejects_zero_event_limit() {
        let mut input = command();
        input.limit = 0;

        assert_eq!(
            input.resolve(),
            Err(AuditCommandError::ZeroEventLimit)
        );
    }

    #[test]
    fn requires_checkpoint_when_requested() {
        let mut input = command();
        input.require_checkpoint = true;

        assert_eq!(
            input.resolve(),
            Err(AuditCommandError::CheckpointRequired)
        );
    }

    #[test]
    fn accepts_checkpoint_configuration() {
        let mut input = command();
        input.require_checkpoint = true;
        input.checkpoint = Some(PathBuf::from("checkpoint.json"));

        let resolved = input.resolve().expect("valid checkpoint options");

        assert!(resolved.require_checkpoint);
        assert_eq!(
            resolved.checkpoint,
            Some(PathBuf::from("checkpoint.json"))
        );
    }

    #[test]
    fn rejects_output_path_equal_to_audit_path() {
        let mut input = command();
        input.output = Some(PathBuf::from("audit.jsonl"));

        assert_eq!(
            input.resolve(),
            Err(AuditCommandError::OutputWouldOverwriteAudit)
        );
    }

    #[test]
    fn accepts_json_reverse_output_configuration() {
        let mut input = command();
        input.format = AuditOutputFormat::Json;
        input.reverse = true;
        input.output = Some(PathBuf::from("audit-report.json"));

        let resolved = input.resolve().expect("valid options");

        assert_eq!(resolved.format, AuditOutputFormat::Json);
        assert!(resolved.reverse);
        assert_eq!(
            resolved.output,
            Some(PathBuf::from("audit-report.json"))
        );
    }
}
