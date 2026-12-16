use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// Arguments for read-only archive inspection.
#[derive(Debug, Clone, Args)]
pub struct CliArchiveInspectCommand {
    /// Archive file to inspect.
    #[arg(value_name = "ARCHIVE")]
    pub archive: PathBuf,

    /// Output format for the inspection report.
    #[arg(long, value_enum, default_value_t = InspectOutputFormat::Text)]
    pub format: InspectOutputFormat,

    /// Include archive entry details in the report.
    #[arg(long, default_value_t = false)]
    pub show_entries: bool,

    /// Maximum number of entries to display.
    #[arg(long, default_value_t = 100)]
    pub entry_limit: usize,

    /// Sort displayed entries by path.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub sort_entries: bool,

    /// Include manifest metadata in the report.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub show_metadata: bool,

    /// Include entry digests in the report.
    #[arg(long, default_value_t = false)]
    pub show_digests: bool,

    /// Output report to a file instead of standard output.
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Supported inspection output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InspectOutputFormat {
    Text,
    Json,
}

/// Validated inspection configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedArchiveInspectCommand {
    pub archive: PathBuf,
    pub format: InspectOutputFormat,
    pub show_entries: bool,
    pub entry_limit: usize,
    pub sort_entries: bool,
    pub show_metadata: bool,
    pub show_digests: bool,
    pub output: Option<PathBuf>,
}

/// Errors returned while validating inspection arguments.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveInspectCommandError {
    #[error("archive path must not be empty")]
    EmptyArchivePath,

    #[error("archive path must identify a file")]
    ArchivePathIsDirectory,

    #[error("entry limit must be greater than zero when listing entries")]
    ZeroEntryLimit,

    #[error("output path must not be empty")]
    EmptyOutputPath,

    #[error("output path must not be the same as the archive path")]
    OutputWouldOverwriteArchive,
}

impl CliArchiveInspectCommand {
    /// Validate the inspection arguments without reading the archive.
    pub fn resolve(
        &self,
    ) -> Result<ResolvedArchiveInspectCommand, ArchiveInspectCommandError> {
        if self.archive.as_os_str().is_empty() {
            return Err(ArchiveInspectCommandError::EmptyArchivePath);
        }

        if self.archive.is_dir() {
            return Err(ArchiveInspectCommandError::ArchivePathIsDirectory);
        }

        if self.show_entries && self.entry_limit == 0 {
            return Err(ArchiveInspectCommandError::ZeroEntryLimit);
        }

        if let Some(output) = &self.output {
            if output.as_os_str().is_empty() {
                return Err(ArchiveInspectCommandError::EmptyOutputPath);
            }

            if &self.archive == output {
                return Err(
                    ArchiveInspectCommandError::OutputWouldOverwriteArchive,
                );
            }
        }

        Ok(ResolvedArchiveInspectCommand {
            archive: self.archive.clone(),
            format: self.format,
            show_entries: self.show_entries,
            entry_limit: self.entry_limit,
            sort_entries: self.sort_entries,
            show_metadata: self.show_metadata,
            show_digests: self.show_digests,
            output: self.output.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command() -> CliArchiveInspectCommand {
        CliArchiveInspectCommand {
            archive: PathBuf::from("archive.vrs"),
            format: InspectOutputFormat::Text,
            show_entries: false,
            entry_limit: 100,
            sort_entries: true,
            show_metadata: true,
            show_digests: false,
            output: None,
        }
    }

    #[test]
    fn resolves_default_inspection_options() {
        let resolved = command().resolve().expect("valid options");

        assert_eq!(resolved.archive, PathBuf::from("archive.vrs"));
        assert_eq!(resolved.format, InspectOutputFormat::Text);
        assert!(!resolved.show_entries);
        assert_eq!(resolved.entry_limit, 100);
        assert!(resolved.sort_entries);
        assert!(resolved.show_metadata);
        assert!(!resolved.show_digests);
    }

    #[test]
    fn rejects_empty_archive_path() {
        let mut input = command();
        input.archive = PathBuf::new();

        assert_eq!(
            input.resolve(),
            Err(ArchiveInspectCommandError::EmptyArchivePath)
        );
    }

    #[test]
    fn rejects_directory_as_archive() {
        let mut input = command();
        input.archive = std::env::temp_dir();

        assert_eq!(
            input.resolve(),
            Err(ArchiveInspectCommandError::ArchivePathIsDirectory)
        );
    }

    #[test]
    fn rejects_zero_entry_limit_when_listing() {
        let mut input = command();
        input.show_entries = true;
        input.entry_limit = 0;

        assert_eq!(
            input.resolve(),
            Err(ArchiveInspectCommandError::ZeroEntryLimit)
        );
    }

    #[test]
    fn permits_zero_entry_limit_when_listing_is_disabled() {
        let mut input = command();
        input.show_entries = false;
        input.entry_limit = 0;

        assert!(input.resolve().is_ok());
    }

    #[test]
    fn rejects_output_path_equal_to_archive() {
        let mut input = command();
        input.output = Some(PathBuf::from("archive.vrs"));

        assert_eq!(
            input.resolve(),
            Err(ArchiveInspectCommandError::OutputWouldOverwriteArchive)
        );
    }

    #[test]
    fn accepts_json_output_and_digest_display() {
        let mut input = command();
        input.format = InspectOutputFormat::Json;
        input.show_entries = true;
        input.show_digests = true;
        input.output = Some(PathBuf::from("inspection.json"));

        let resolved = input.resolve().expect("valid options");

        assert_eq!(resolved.format, InspectOutputFormat::Json);
        assert!(resolved.show_entries);
        assert!(resolved.show_digests);
        assert_eq!(
            resolved.output,
            Some(PathBuf::from("inspection.json"))
        );
    }
}
