use crate::cli_security_options::{
    CliSecurityOptions,
    ResolvedSecurityOptions,
    SecurityOptionsError,
};
use clap::Args;
use std::path::{Path, PathBuf};

/// Arguments for verifying an archive.
#[derive(Debug, Clone, Args)]
pub struct CliArchiveVerifyCommand {
    /// Archive file to inspect and verify.
    #[arg(value_name = "ARCHIVE")]
    pub archive: PathBuf,

    /// Write the verification report to this file.
    #[arg(long, value_name = "PATH")]
    pub report_output: Option<PathBuf>,

    /// Emit the verification report as JSON.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Verify the archive without writing a report file.
    #[arg(long, default_value_t = false)]
    pub check_only: bool,

    /// Shared security and trust configuration.
    #[command(flatten)]
    pub security: CliSecurityOptions,
}

/// Validated configuration ready for the archive verification layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedArchiveVerifyCommand {
    pub archive: PathBuf,
    pub report_output: Option<PathBuf>,
    pub json: bool,
    pub check_only: bool,
    pub security: ResolvedSecurityOptions,
}

/// Errors produced while validating archive verification arguments.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveVerifyCommandError {
    #[error("archive path must not be empty")]
    EmptyArchivePath,

    #[error("archive path must identify a file")]
    ArchivePathIsDirectory,

    #[error("report output path must not be empty")]
    EmptyReportOutputPath,

    #[error("report output path must not be the same as the archive path")]
    ReportWouldOverwriteArchive,

    #[error("invalid security options: {0}")]
    InvalidSecurityOptions(#[from] SecurityOptionsError),
}

impl CliArchiveVerifyCommand {
    /// Validate command arguments without opening or modifying the archive.
    pub fn resolve(
        &self,
    ) -> Result<ResolvedArchiveVerifyCommand, ArchiveVerifyCommandError> {
        if self.archive.as_os_str().is_empty() {
            return Err(ArchiveVerifyCommandError::EmptyArchivePath);
        }

        if self.archive.is_dir() {
            return Err(ArchiveVerifyCommandError::ArchivePathIsDirectory);
        }

        if let Some(output) = &self.report_output {
            if output.as_os_str().is_empty() {
                return Err(ArchiveVerifyCommandError::EmptyReportOutputPath);
            }

            if same_path_lexically(&self.archive, output) {
                return Err(
                    ArchiveVerifyCommandError::ReportWouldOverwriteArchive,
                );
            }
        }

        let security = self.security.resolve()?;

        Ok(ResolvedArchiveVerifyCommand {
            archive: self.archive.clone(),
            report_output: self.report_output.clone(),
            json: self.json,
            check_only: self.check_only,
            security,
        })
    }
}

/// Compare paths without requiring either path to exist.
///
/// This is a lexical comparison, not a filesystem canonicalization check.
/// The verification layer must still protect against symlinks and filesystem
/// races before writing output.
fn same_path_lexically(left: &Path, right: &Path) -> bool {
    left == right
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(path: &str) -> CliArchiveVerifyCommand {
        CliArchiveVerifyCommand {
            archive: PathBuf::from(path),
            report_output: None,
            json: false,
            check_only: false,
            security: CliSecurityOptions::default(),
        }
    }

    #[test]
    fn resolves_basic_archive_command() {
        let resolved = command("archive.vrs")
            .resolve()
            .expect("valid command");

        assert_eq!(resolved.archive, PathBuf::from("archive.vrs"));
        assert!(resolved.report_output.is_none());
        assert!(!resolved.json);
        assert!(!resolved.check_only);
    }

    #[test]
    fn rejects_empty_archive_path() {
        let mut input = command("archive.vrs");
        input.archive = PathBuf::new();

        assert_eq!(
            input.resolve(),
            Err(ArchiveVerifyCommandError::EmptyArchivePath)
        );
    }

    #[test]
    fn rejects_directory_as_archive() {
        let directory = std::env::temp_dir();

        let mut input = command("unused.vrs");
        input.archive = directory;

        assert_eq!(
            input.resolve(),
            Err(ArchiveVerifyCommandError::ArchivePathIsDirectory)
        );
    }

    #[test]
    fn rejects_report_path_equal_to_archive_path() {
        let mut input = command("archive.vrs");
        input.report_output = Some(PathBuf::from("archive.vrs"));

        assert_eq!(
            input.resolve(),
            Err(ArchiveVerifyCommandError::ReportWouldOverwriteArchive)
        );
    }

    #[test]
    fn accepts_distinct_report_path() {
        let mut input = command("archive.vrs");
        input.report_output = Some(PathBuf::from("verification-report.json"));
        input.json = true;

        let resolved = input.resolve().expect("valid output configuration");

        assert_eq!(
            resolved.report_output,
            Some(PathBuf::from("verification-report.json"))
        );
        assert!(resolved.json);
    }

    #[test]
    fn preserves_check_only_option() {
        let mut input = command("archive.vrs");
        input.check_only = true;

        let resolved = input.resolve().expect("valid command");

        assert!(resolved.check_only);
    }

    #[test]
    fn rejects_invalid_security_configuration() {
        let mut input = command("archive.vrs");
        input.security.require_trusted_signer = true;
        input.security.trusted_keys = None;

        assert!(matches!(
            input.resolve(),
            Err(ArchiveVerifyCommandError::InvalidSecurityOptions(
                SecurityOptionsError::TrustedSignerRequiresSignature
            ))
        ));
    }
}
