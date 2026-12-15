//! Versioned manifest model for VERITAS-RS archives.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Current archive manifest schema version.
pub const ARCHIVE_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Manifest format identifier.
pub const ARCHIVE_MANIFEST_FORMAT: &str = "veritas-archive-manifest";

/// Describes one file included in an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    /// Relative path within the archive.
    pub path: String,

    /// SHA-256 digest in lowercase hexadecimal.
    pub sha256: String,

    /// File size in bytes.
    pub size_bytes: u64,

    /// Logical file role, such as "data", "metadata", or "model".
    pub role: String,
}

impl ManifestFile {
    pub fn new(
        path: impl Into<String>,
        sha256: impl Into<String>,
        size_bytes: u64,
        role: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            sha256: sha256.into(),
            size_bytes,
            role: role.into(),
        }
    }

    pub fn validate(&self) -> Result<(), ArchiveManifestError> {
        if self.path.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyField("file.path"));
        }

        if !is_safe_relative_path(&self.path) {
            return Err(ArchiveManifestError::UnsafeFilePath(
                self.path.clone(),
            ));
        }

        if self.role.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyField("file.role"));
        }

        if !is_sha256_hex(&self.sha256) {
            return Err(ArchiveManifestError::InvalidSha256(
                self.path.clone(),
            ));
        }

        Ok(())
    }
}

/// Versioned description of an archive and its contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveManifest {
    pub schema_version: u32,
    pub format: String,
    pub manifest_id: String,
    pub artifact_id: String,
    pub artifact_version: String,
    pub created_at_unix: u64,
    pub digest_algorithm: String,
    pub archive_digest: String,
    pub files: Vec<ManifestFile>,
}

impl ArchiveManifest {
    /// Creates a new manifest.
    pub fn new(
        manifest_id: impl Into<String>,
        artifact_id: impl Into<String>,
        artifact_version: impl Into<String>,
        created_at_unix: u64,
        archive_digest: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: ARCHIVE_MANIFEST_SCHEMA_VERSION,
            format: ARCHIVE_MANIFEST_FORMAT.to_string(),
            manifest_id: manifest_id.into(),
            artifact_id: artifact_id.into(),
            artifact_version: artifact_version.into(),
            created_at_unix,
            digest_algorithm: "sha256".to_string(),
            archive_digest: archive_digest.into(),
            files: Vec::new(),
        }
    }

    /// Adds a file entry.
    pub fn add_file(
        &mut self,
        file: ManifestFile,
    ) -> Result<(), ArchiveManifestError> {
        file.validate()?;

        if self.files.iter().any(|existing| existing.path == file.path) {
            return Err(ArchiveManifestError::DuplicateFilePath(
                file.path.clone(),
            ));
        }

        self.files.push(file);
        self.files.sort_by(|left, right| left.path.cmp(&right.path));

        Ok(())
    }

    /// Validates manifest structure and file entries.
    pub fn validate(&self) -> Result<(), ArchiveManifestError> {
        if self.schema_version != ARCHIVE_MANIFEST_SCHEMA_VERSION {
            return Err(
                ArchiveManifestError::UnsupportedSchemaVersion(
                    self.schema_version,
                ),
            );
        }

        if self.format != ARCHIVE_MANIFEST_FORMAT {
            return Err(ArchiveManifestError::UnsupportedFormat(
                self.format.clone(),
            ));
        }

        if self.manifest_id.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyField("manifest_id"));
        }

        if self.artifact_id.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyField("artifact_id"));
        }

        if self.artifact_version.trim().is_empty() {
            return Err(ArchiveManifestError::EmptyField("artifact_version"));
        }

        if self.digest_algorithm != "sha256" {
            return Err(ArchiveManifestError::UnsupportedDigestAlgorithm(
                self.digest_algorithm.clone(),
            ));
        }

        if !is_sha256_hex(&self.archive_digest) {
            return Err(ArchiveManifestError::InvalidArchiveDigest);
        }

        let mut paths = BTreeSet::new();

        for file in &self.files {
            file.validate()?;

            if !paths.insert(file.path.as_str()) {
                return Err(ArchiveManifestError::DuplicateFilePath(
                    file.path.clone(),
                ));
            }
        }

        Ok(())
    }

    /// Returns the total number of files.
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Returns the sum of all declared file sizes.
    pub fn total_size_bytes(&self) -> Option<u64> {
        self.files
            .iter()
            .try_fold(0_u64, |total, file| {
                total.checked_add(file.size_bytes)
            })
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_safe_relative_path(path: &str) -> bool {
    if path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains(':')
        || path.contains('\0')
    {
        return false;
    }

    let components: Vec<&str> = path.split('/').collect();

    !components.is_empty()
        && components.iter().all(|component| {
            !component.is_empty()
                && *component != "."
                && *component != ".."
        })
}

/// Manifest validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveManifestError {
    UnsupportedSchemaVersion(u32),
    UnsupportedFormat(String),
    UnsupportedDigestAlgorithm(String),
    EmptyField(&'static str),
    InvalidSha256(String),
    InvalidArchiveDigest,
    UnsafeFilePath(String),
    DuplicateFilePath(String),
}

impl fmt::Display for ArchiveManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported manifest schema version: {version}")
            }
            Self::UnsupportedFormat(format) => {
                write!(formatter, "unsupported manifest format: {format}")
            }
            Self::UnsupportedDigestAlgorithm(algorithm) => {
                write!(formatter, "unsupported digest algorithm: {algorithm}")
            }
            Self::EmptyField(field) => {
                write!(formatter, "manifest field is empty: {field}")
            }
            Self::InvalidSha256(path) => {
                write!(formatter, "invalid SHA-256 digest for file: {path}")
            }
            Self::InvalidArchiveDigest => {
                write!(formatter, "invalid archive SHA-256 digest")
            }
            Self::UnsafeFilePath(path) => {
                write!(formatter, "unsafe archive file path: {path}")
            }
            Self::DuplicateFilePath(path) => {
                write!(formatter, "duplicate archive file path: {path}")
            }
        }
    }
}

impl std::error::Error for ArchiveManifestError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> String {
        "a".repeat(64)
    }

    fn manifest() -> ArchiveManifest {
        ArchiveManifest::new(
            "manifest-001",
            "artifact-001",
            "1.0.0",
            1_800_000_000,
            digest(),
        )
    }

    fn file(path: &str, size: u64) -> ManifestFile {
        ManifestFile::new(path, digest(), size, "data")
    }

    #[test]
    fn creates_valid_manifest() {
        assert!(manifest().validate().is_ok());
    }

    #[test]
    fn adds_file_and_counts_entries() {
        let mut value = manifest();

        value.add_file(file("data/input.json", 100)).unwrap();

        assert_eq!(value.file_count(), 1);
        assert_eq!(value.total_size_bytes(), Some(100));
        assert!(value.validate().is_ok());
    }

    #[test]
    fn sorts_files_by_path() {
        let mut value = manifest();

        value.add_file(file("z/output.bin", 10)).unwrap();
        value.add_file(file("a/input.json", 20)).unwrap();

        assert_eq!(value.files[0].path, "a/input.json");
        assert_eq!(value.files[1].path, "z/output.bin");
    }

    #[test]
    fn rejects_duplicate_paths() {
        let mut value = manifest();

        value.add_file(file("data/input.json", 10)).unwrap();

        assert_eq!(
            value.add_file(file("data/input.json", 20)),
            Err(ArchiveManifestError::DuplicateFilePath(
                "data/input.json".to_string()
            ))
        );
    }

    #[test]
    fn rejects_parent_directory_traversal() {
        let mut value = manifest();

        assert!(matches!(
            value.add_file(file("../secret.txt", 10)),
            Err(ArchiveManifestError::UnsafeFilePath(_))
        ));
    }

    #[test]
    fn rejects_absolute_paths() {
        let mut value = manifest();

        assert!(matches!(
            value.add_file(file("/etc/passwd", 10)),
            Err(ArchiveManifestError::UnsafeFilePath(_))
        ));
    }

    #[test]
    fn rejects_windows_paths() {
        let mut value = manifest();

        assert!(matches!(
            value.add_file(file("data\\secret.txt", 10)),
            Err(ArchiveManifestError::UnsafeFilePath(_))
        ));
    }

    #[test]
    fn rejects_invalid_file_digest() {
        let mut value = manifest();
        let invalid = ManifestFile::new(
            "data/input.json",
            "not-a-digest",
            10,
            "data",
        );

        assert!(matches!(
            value.add_file(invalid),
            Err(ArchiveManifestError::InvalidSha256(_))
        ));
    }

    #[test]
    fn detects_duplicate_paths_after_deserialization() {
        let mut value = manifest();
        value.files = vec![
            file("data/input.json", 10),
            file("data/input.json", 20),
        ];

        assert!(matches!(
            value.validate(),
            Err(ArchiveManifestError::DuplicateFilePath(_))
        ));
    }

    #[test]
    fn detects_size_overflow() {
        let mut value = manifest();
        value.files = vec![
            file("data/a.bin", u64::MAX),
            file("data/b.bin", 1),
        ];

        assert_eq!(value.total_size_bytes(), None);
    }

    #[test]
    fn serializes_and_deserializes_manifest() {
        let mut value = manifest();
        value.add_file(file("data/input.json", 42)).unwrap();

        let json = serde_json::to_string(&value).unwrap();
        let restored: ArchiveManifest =
            serde_json::from_str(&json).unwrap();

        assert_eq!(value, restored);
        assert!(restored.validate().is_ok());
    }
}
