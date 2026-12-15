use crate::archive_cli_config::ArchiveCliConfig;
use crate::archive_cli_errors::{
    ArchiveCliError,
    ArchiveCliErrorCode,
    ArchiveCliErrorKind,
};
use std::fs;
use std::path::{Path, PathBuf};

/// Generation interval selected for an archive audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenerationRange {
    pub first: u64,
    pub last: u64,
}

impl GenerationRange {
    pub fn new(first: u64, last: u64) -> Result<Self, ArchiveCliError> {
        if first > last {
            return Err(ArchiveCliError::invalid_arguments(
                "First generation cannot exceed last generation",
            ));
        }

        Ok(Self { first, last })
    }

    pub fn contains(&self, generation: u64) -> bool {
        (self.first..=self.last).contains(&generation)
    }

    pub fn length(&self) -> Option<u64> {
        self.last.checked_sub(self.first)?.checked_add(1)
    }
}

/// Validated archive directory information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedArchivePath {
    path: PathBuf,
}

impl ValidatedArchivePath {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Validate that a path exists and is a directory.
pub fn validate_archive_directory(
    path: impl AsRef<Path>,
) -> Result<ValidatedArchivePath, ArchiveCliError> {
    let path = path.as_ref();

    if !path.exists() {
        return Err(ArchiveCliError::new(
            ArchiveCliErrorCode::ArchiveNotFound,
            ArchiveCliErrorKind::Filesystem,
            "Archive directory does not exist",
        )
        .with_context(path.display().to_string())
        .with_remediation("Check the supplied archive directory."));
    }

    let metadata = fs::metadata(path).map_err(|error| {
        ArchiveCliError::new(
            ArchiveCliErrorCode::ArchiveReadFailed,
            ArchiveCliErrorKind::Filesystem,
            error.to_string(),
        )
        .with_context(path.display().to_string())
    })?;

    if !metadata.is_dir() {
        return Err(ArchiveCliError::new(
            ArchiveCliErrorCode::InvalidArguments,
            ArchiveCliErrorKind::UserInput,
            "Archive path must refer to a directory",
        )
        .with_context(path.display().to_string()));
    }

    let canonical = fs::canonicalize(path).map_err(|error| {
        ArchiveCliError::new(
            ArchiveCliErrorCode::ArchiveReadFailed,
            ArchiveCliErrorKind::Filesystem,
            error.to_string(),
        )
        .with_context(path.display().to_string())
    })?;

    Ok(ValidatedArchivePath { path: canonical })
}

/// Validate that an optional generation range is well-formed.
pub fn validate_generation_range(
    first: Option<u64>,
    last: Option<u64>,
) -> Result<Option<GenerationRange>, ArchiveCliError> {
    match (first, last) {
        (None, None) => Ok(None),
        (Some(first), Some(last)) => {
            GenerationRange::new(first, last).map(Some)
        }
        (Some(first), None) => {
            GenerationRange::new(first, u64::MAX).map(Some)
        }
        (None, Some(last)) => {
            GenerationRange::new(0, last).map(Some)
        }
    }
}

/// Validate a requested maximum finding count.
pub fn validate_max_findings(maximum: usize) -> Result<(), ArchiveCliError> {
    if maximum == 0 {
        return Err(ArchiveCliError::invalid_arguments(
            "Maximum findings must be greater than zero",
        ));
    }

    Ok(())
}

/// Validate the complete CLI configuration.
pub fn validate_config(
    config: &ArchiveCliConfig,
) -> Result<(), ArchiveCliError> {
    config.validate()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_path(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir().join(format!(
            "veritas-validation-{name}-{unique}"
        ))
    }

    #[test]
    fn creates_valid_generation_range() {
        let range = GenerationRange::new(5, 10).unwrap();

        assert_eq!(range.first, 5);
        assert_eq!(range.last, 10);
        assert_eq!(range.length(), Some(6));
        assert!(range.contains(7));
        assert!(!range.contains(11));
    }

    #[test]
    fn rejects_reversed_generation_range() {
        assert!(GenerationRange::new(10, 5).is_err());
    }

    #[test]
    fn detects_generation_range_overflow() {
        let range = GenerationRange {
            first: 0,
            last: u64::MAX,
        };

        assert_eq!(range.length(), None);
    }

    #[test]
    fn supports_optional_generation_bounds() {
        let range =
            validate_generation_range(Some(10), None).unwrap().unwrap();

        assert_eq!(range.first, 10);
        assert_eq!(range.last, u64::MAX);
    }

    #[test]
    fn rejects_only_last_bound_when_invalid() {
        let range =
            validate_generation_range(None, Some(10)).unwrap().unwrap();

        assert_eq!(range.first, 0);
        assert_eq!(range.last, 10);
    }

    #[test]
    fn accepts_existing_directory() {
        let path = temporary_path("directory");
        fs::create_dir_all(&path).unwrap();

        let result = validate_archive_directory(&path);

        assert!(result.is_ok());

        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn rejects_missing_directory() {
        let path = temporary_path("missing");

        assert!(validate_archive_directory(path).is_err());
    }

    #[test]
    fn rejects_file_as_archive_directory() {
        let path = temporary_path("file");
        fs::write(&path, b"not a directory").unwrap();

        let result = validate_archive_directory(&path);

        assert!(result.is_err());

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_zero_findings_limit() {
        assert!(validate_max_findings(0).is_err());
        assert!(validate_max_findings(1).is_ok());
    }

    #[test]
    fn accepts_valid_configuration() {
        assert!(validate_config(&ArchiveCliConfig::default()).is_ok());
    }
}
