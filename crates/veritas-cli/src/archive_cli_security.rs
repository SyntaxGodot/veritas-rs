use crate::archive_cli_fingerprint::FINGERPRINT_ALGORITHM;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Security configuration for archive CLI operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSecurityPolicy {
    pub allowed_root: PathBuf,
    pub max_snapshot_size_bytes: u64,
    pub reject_symlinks: bool,
    pub require_regular_files: bool,
    pub allowed_fingerprint_algorithms: Vec<String>,
}

impl ArchiveSecurityPolicy {
    pub fn new(allowed_root: impl Into<PathBuf>) -> Self {
        Self {
            allowed_root: allowed_root.into(),
            max_snapshot_size_bytes: 64 * 1024 * 1024,
            reject_symlinks: true,
            require_regular_files: true,
            allowed_fingerprint_algorithms: vec![
                FINGERPRINT_ALGORITHM.to_owned(),
            ],
        }
    }

    pub fn with_max_snapshot_size(mut self, bytes: u64) -> Self {
        self.max_snapshot_size_bytes = bytes;
        self
    }

    pub fn allow_fingerprint_algorithm(
        mut self,
        algorithm: impl Into<String>,
    ) -> Self {
        let algorithm = algorithm.into();

        if !self.allowed_fingerprint_algorithms.contains(&algorithm) {
            self.allowed_fingerprint_algorithms.push(algorithm);
        }

        self
    }
}

/// Result of validating a snapshot file path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSnapshotFile {
    pub canonical_path: PathBuf,
    pub size_bytes: u64,
}

/// Security policy violations.
#[derive(Debug)]
pub enum ArchiveSecurityError {
    InvalidRoot,
    PathOutsideAllowedRoot,
    PathContainsTraversal,
    SymlinkRejected,
    NotARegularFile,
    FileTooLarge { actual: u64, maximum: u64 },
    UnsupportedFingerprintAlgorithm(String),
    Io(std::io::Error),
}

impl fmt::Display for ArchiveSecurityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot => write!(formatter, "allowed root is invalid"),
            Self::PathOutsideAllowedRoot => {
                write!(formatter, "snapshot path is outside the allowed root")
            }
            Self::PathContainsTraversal => {
                write!(formatter, "snapshot path contains traversal components")
            }
            Self::SymlinkRejected => {
                write!(formatter, "symbolic links are not allowed")
            }
            Self::NotARegularFile => {
                write!(formatter, "snapshot path is not a regular file")
            }
            Self::FileTooLarge { actual, maximum } => {
                write!(
                    formatter,
                    "snapshot file is too large: {actual} bytes, maximum {maximum}"
                )
            }
            Self::UnsupportedFingerprintAlgorithm(algorithm) => {
                write!(
                    formatter,
                    "fingerprint algorithm is not allowed: {algorithm}"
                )
            }
            Self::Io(error) => write!(formatter, "filesystem error: {error}"),
        }
    }
}

impl std::error::Error for ArchiveSecurityError {}

impl From<std::io::Error> for ArchiveSecurityError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Reject explicit parent-directory traversal components.
fn reject_traversal(path: &Path) -> Result<(), ArchiveSecurityError> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ArchiveSecurityError::PathContainsTraversal);
    }

    Ok(())
}

/// Validate a snapshot file against the configured security policy.
///
/// The file must already exist. This function canonicalizes both the root
/// and target before checking containment.
pub fn validate_snapshot_file(
    policy: &ArchiveSecurityPolicy,
    snapshot_path: impl AsRef<Path>,
) -> Result<ValidatedSnapshotFile, ArchiveSecurityError> {
    let snapshot_path = snapshot_path.as_ref();

    reject_traversal(snapshot_path)?;

    let canonical_root = fs::canonicalize(&policy.allowed_root)
        .map_err(|_| ArchiveSecurityError::InvalidRoot)?;

    let joined_path = if snapshot_path.is_absolute() {
        snapshot_path.to_path_buf()
    } else {
        canonical_root.join(snapshot_path)
    };

    if policy.reject_symlinks {
        reject_symlink_components(&canonical_root, &joined_path)?;
    }

    let canonical_path = fs::canonicalize(&joined_path)?;

    if !canonical_path.starts_with(&canonical_root) {
        return Err(ArchiveSecurityError::PathOutsideAllowedRoot);
    }

    let metadata = fs::metadata(&canonical_path)?;

    if policy.require_regular_files && !metadata.is_file() {
        return Err(ArchiveSecurityError::NotARegularFile);
    }

    let size_bytes = metadata.len();

    if size_bytes > policy.max_snapshot_size_bytes {
        return Err(ArchiveSecurityError::FileTooLarge {
            actual: size_bytes,
            maximum: policy.max_snapshot_size_bytes,
        });
    }

    Ok(ValidatedSnapshotFile {
        canonical_path,
        size_bytes,
    })
}

/// Check existing path components for symbolic links.
///
/// This is a best-effort pre-open check. For hostile concurrent environments,
/// use descriptor-based, no-follow file opening to avoid TOCTOU races.
fn reject_symlink_components(
    root: &Path,
    target: &Path,
) -> Result<(), ArchiveSecurityError> {
    let relative = target
        .strip_prefix(root)
        .map_err(|_| ArchiveSecurityError::PathOutsideAllowedRoot)?;

    let mut current = root.to_path_buf();

    for component in relative.components() {
        current.push(component);

        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(ArchiveSecurityError::SymlinkRejected);
            }
            Ok(_) => {}
            Err(error) => return Err(ArchiveSecurityError::Io(error)),
        }
    }

    Ok(())
}

/// Ensure that a fingerprint algorithm is explicitly allowed.
pub fn validate_fingerprint_algorithm(
    policy: &ArchiveSecurityPolicy,
    algorithm: &str,
) -> Result<(), ArchiveSecurityError> {
    if policy
        .allowed_fingerprint_algorithms
        .iter()
        .any(|allowed| allowed == algorithm)
    {
        Ok(())
    } else {
        Err(
            ArchiveSecurityError::UnsupportedFingerprintAlgorithm(
                algorithm.to_owned(),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();

            let path = std::env::temp_dir().join(format!(
                "veritas-security-test-{nonce}"
            ));

            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn accepts_file_inside_allowed_root() {
        let directory = TestDirectory::new();
        let file = directory.path().join("snapshot.json");
        fs::write(&file, b"{}").unwrap();

        let policy = ArchiveSecurityPolicy::new(directory.path());

        let result = validate_snapshot_file(&policy, "snapshot.json");

        assert!(result.is_ok());
        assert_eq!(result.unwrap().size_bytes, 2);
    }

    #[test]
    fn rejects_parent_directory_traversal() {
        let directory = TestDirectory::new();
        let policy = ArchiveSecurityPolicy::new(directory.path());

        let result = validate_snapshot_file(&policy, "../outside.json");

        assert!(matches!(
            result,
            Err(ArchiveSecurityError::PathContainsTraversal)
        ));
    }

    #[test]
    fn rejects_file_outside_allowed_root() {
        let directory = TestDirectory::new();
        let outside = std::env::temp_dir().join(format!(
            "veritas-outside-{}.json",
            std::process::id()
        ));

        fs::write(&outside, b"{}").unwrap();

        let policy = ArchiveSecurityPolicy::new(directory.path());
        let result = validate_snapshot_file(&policy, &outside);

        assert!(matches!(
            result,
            Err(ArchiveSecurityError::PathOutsideAllowedRoot)
        ));

        let _ = fs::remove_file(outside);
    }

    #[test]
    fn rejects_oversized_file() {
        let directory = TestDirectory::new();
        let file = directory.path().join("large.json");
        fs::write(&file, b"1234567890").unwrap();

        let policy = ArchiveSecurityPolicy::new(directory.path())
            .with_max_snapshot_size(5);

        let result = validate_snapshot_file(&policy, "large.json");

        assert!(matches!(
            result,
            Err(ArchiveSecurityError::FileTooLarge {
                actual: 10,
                maximum: 5
            })
        ));
    }

    #[test]
    fn accepts_allowlisted_algorithm() {
        let directory = TestDirectory::new();
        let policy = ArchiveSecurityPolicy::new(directory.path());

        assert!(
            validate_fingerprint_algorithm(
                &policy,
                FINGERPRINT_ALGORITHM
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_unknown_algorithm() {
        let directory = TestDirectory::new();
        let policy = ArchiveSecurityPolicy::new(directory.path());

        assert!(matches!(
            validate_fingerprint_algorithm(&policy, "unknown"),
            Err(ArchiveSecurityError::UnsupportedFingerprintAlgorithm(_))
        ));
    }

    #[test]
    fn supports_additional_allowlisted_algorithm() {
        let directory = TestDirectory::new();
        let policy = ArchiveSecurityPolicy::new(directory.path())
            .allow_fingerprint_algorithm("sha256");

        assert!(
            validate_fingerprint_algorithm(&policy, "sha256").is_ok()
        );
    }
}
