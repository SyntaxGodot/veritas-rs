use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

const MAX_ARCHIVE_ID_LENGTH: usize = 256;
const MAX_ENTRIES: usize = 100_000;
const MAX_PATH_LENGTH: usize = 4_096;
const MAX_METADATA_FIELDS: usize = 256;
const MAX_METADATA_VALUE_LENGTH: usize = 4_096;
const IMPORT_DOMAIN: &[u8] = b"VERITAS-RS-ARCHIVE-IMPORT-VALIDATION-V1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveImportEntry {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub is_directory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveImportManifest {
    pub schema_version: u32,
    pub archive_id: String,
    pub created_at: u64,
    pub declared_total_size: u64,
    pub entries: Vec<ArchiveImportEntry>,
    pub metadata: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveImportPolicy {
    pub maximum_archive_size: u64,
    pub maximum_entry_size: u64,
    pub maximum_entries: usize,
    pub reject_empty_archives: bool,
    pub require_sha256: bool,
    pub reject_symlinks: bool,
    pub reject_hidden_entries: bool,
}

impl Default for ArchiveImportPolicy {
    fn default() -> Self {
        Self {
            maximum_archive_size: 2 * 1024 * 1024 * 1024,
            maximum_entry_size: 512 * 1024 * 1024,
            maximum_entries: 50_000,
            reject_empty_archives: true,
            require_sha256: true,
            reject_symlinks: true,
            reject_hidden_entries: false,
        }
    }
}

impl ArchiveImportPolicy {
    pub fn validate(&self) -> Result<(), ArchiveImportError> {
        if self.maximum_archive_size == 0
            || self.maximum_entry_size == 0
            || self.maximum_entries == 0
            || self.maximum_entries > MAX_ENTRIES
        {
            return Err(ArchiveImportError::InvalidPolicy);
        }

        if self.maximum_entry_size > self.maximum_archive_size {
            return Err(ArchiveImportError::InvalidPolicy);
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveImportStatus {
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveImportFinding {
    pub code: String,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveImportReport {
    pub schema_version: u32,
    pub archive_id: String,
    pub status: ArchiveImportStatus,
    pub entry_count: usize,
    pub declared_total_size: u64,
    pub findings: Vec<ArchiveImportFinding>,
    pub manifest_digest: String,
}

impl ArchiveImportReport {
    pub fn is_accepted(&self) -> bool {
        self.status == ArchiveImportStatus::Accepted
    }
}

pub struct ArchiveImportValidator {
    policy: ArchiveImportPolicy,
}

impl ArchiveImportValidator {
    pub fn new(
        policy: ArchiveImportPolicy,
    ) -> Result<Self, ArchiveImportError> {
        policy.validate()?;
        Ok(Self { policy })
    }

    pub fn policy(&self) -> &ArchiveImportPolicy {
        &self.policy
    }

    pub fn validate(
        &self,
        manifest: &ArchiveImportManifest,
    ) -> Result<ArchiveImportReport, ArchiveImportError> {
        validate_manifest_shape(manifest)?;

        let mut findings = Vec::new();

        if manifest.entries.is_empty() && self.policy.reject_empty_archives {
            findings.push(finding(
                "EMPTY_ARCHIVE",
                None,
                "Empty archives are not accepted by this policy",
            ));
        }

        if manifest.entries.len() > self.policy.maximum_entries {
            findings.push(finding(
                "ENTRY_COUNT_LIMIT",
                None,
                "Archive contains more entries than permitted",
            ));
        }

        if manifest.declared_total_size > self.policy.maximum_archive_size {
            findings.push(finding(
                "ARCHIVE_SIZE_LIMIT",
                None,
                "Declared archive size exceeds the configured limit",
            ));
        }

        let mut paths = BTreeSet::new();
        let mut calculated_total = 0u64;

        for entry in &manifest.entries {
            if !paths.insert(entry.path.as_str()) {
                findings.push(finding(
                    "DUPLICATE_PATH",
                    Some(&entry.path),
                    "Archive contains a duplicate entry path",
                ));
            }

            if let Err(error) = validate_entry_path(&entry.path) {
                findings.push(finding(
                    "UNSAFE_PATH",
                    Some(&entry.path),
                    &error.to_string(),
                ));
            }

            if entry.size_bytes > self.policy.maximum_entry_size {
                findings.push(finding(
                    "ENTRY_SIZE_LIMIT",
                    Some(&entry.path),
                    "Entry exceeds the configured size limit",
                ));
            }

            if entry.is_directory && entry.size_bytes != 0 {
                findings.push(finding(
                    "INVALID_DIRECTORY_SIZE",
                    Some(&entry.path),
                    "Directory entries must have zero declared content size",
                ));
            }

            if self.policy.require_sha256 && !is_sha256_hex(&entry.sha256) {
                findings.push(finding(
                    "INVALID_ENTRY_DIGEST",
                    Some(&entry.path),
                    "Entry must have a 64-character hexadecimal SHA-256 digest",
                ));
            }

            calculated_total = calculated_total
                .checked_add(entry.size_bytes)
                .ok_or(ArchiveImportError::SizeOverflow)?;

            if self.policy.reject_hidden_entries
                && entry.path.split('/').any(|component| component.starts_with('.'))
            {
                findings.push(finding(
                    "HIDDEN_ENTRY",
                    Some(&entry.path),
                    "Hidden entries are not permitted by this policy",
                ));
            }
        }

        if calculated_total != manifest.declared_total_size {
            findings.push(finding(
                "TOTAL_SIZE_MISMATCH",
                None,
                "Declared total size does not match the sum of entry sizes",
            ));
        }

        let manifest_digest = calculate_manifest_digest(manifest)?;

        let status = if findings.is_empty() {
            ArchiveImportStatus::Accepted
        } else {
            ArchiveImportStatus::Rejected
        };

        Ok(ArchiveImportReport {
            schema_version: 1,
            archive_id: manifest.archive_id.clone(),
            status,
            entry_count: manifest.entries.len(),
            declared_total_size: manifest.declared_total_size,
            findings,
            manifest_digest,
        })
    }
}

fn validate_manifest_shape(
    manifest: &ArchiveImportManifest,
) -> Result<(), ArchiveImportError> {
    if manifest.schema_version != 1 {
        return Err(ArchiveImportError::UnsupportedSchema(
            manifest.schema_version,
        ));
    }

    if manifest.archive_id.trim().is_empty()
        || manifest.archive_id.len() > MAX_ARCHIVE_ID_LENGTH
        || manifest.archive_id.chars().any(char::is_control)
    {
        return Err(ArchiveImportError::InvalidArchiveId);
    }

    if manifest.created_at == 0 {
        return Err(ArchiveImportError::InvalidTimestamp);
    }

    if manifest.entries.len() > MAX_ENTRIES {
        return Err(ArchiveImportError::TooManyEntries);
    }

    if manifest.metadata.len() > MAX_METADATA_FIELDS {
        return Err(ArchiveImportError::MetadataLimit);
    }

    for (key, value) in &manifest.metadata {
        if key.trim().is_empty()
            || key.len() > 256
            || key.chars().any(char::is_control)
            || value.len() > MAX_METADATA_VALUE_LENGTH
            || value.chars().any(char::is_control)
        {
            return Err(ArchiveImportError::InvalidMetadata);
        }
    }

    Ok(())
}

fn validate_entry_path(path: &str) -> Result<(), ArchiveImportError> {
    if path.is_empty() || path.len() > MAX_PATH_LENGTH {
        return Err(ArchiveImportError::UnsafePath);
    }

    if path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
    {
        return Err(ArchiveImportError::UnsafePath);
    }

    let components: Vec<&str> = path.split('/').collect();

    if components.iter().any(|component| {
        component.is_empty() || *component == "." || *component == ".."
    }) {
        return Err(ArchiveImportError::UnsafePath);
    }

    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
}

fn finding(
    code: &str,
    path: Option<&str>,
    message: &str,
) -> ArchiveImportFinding {
    ArchiveImportFinding {
        code: code.to_string(),
        path: path.map(str::to_string),
        message: message.to_string(),
    }
}

fn calculate_manifest_digest(
    manifest: &ArchiveImportManifest,
) -> Result<String, ArchiveImportError> {
    let mut hasher = Sha256::new();

    hasher.update(IMPORT_DOMAIN);
    hasher.update(manifest.schema_version.to_be_bytes());
    update_string(&mut hasher, &manifest.archive_id);
    hasher.update(manifest.created_at.to_be_bytes());
    hasher.update(manifest.declared_total_size.to_be_bytes());

    hasher.update((manifest.entries.len() as u64).to_be_bytes());

    for entry in &manifest.entries {
        update_string(&mut hasher, &entry.path);
        hasher.update(entry.size_bytes.to_be_bytes());
        update_string(&mut hasher, &entry.sha256);
        hasher.update([u8::from(entry.is_directory)]);
    }

    hasher.update((manifest.metadata.len() as u64).to_be_bytes());

    for (key, value) in &manifest.metadata {
        update_string(&mut hasher, key);
        update_string(&mut hasher, value);
    }

    let digest = hasher.finalize();

    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn update_string(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArchiveImportError {
    #[error("invalid archive import policy")]
    InvalidPolicy,

    #[error("unsupported archive manifest schema: {0}")]
    UnsupportedSchema(u32),

    #[error("invalid archive identifier")]
    InvalidArchiveId,

    #[error("invalid archive creation timestamp")]
    InvalidTimestamp,

    #[error("archive contains too many entries")]
    TooManyEntries,

    #[error("archive metadata limit exceeded")]
    MetadataLimit,

    #[error("invalid archive metadata")]
    InvalidMetadata,

    #[error("unsafe archive entry path")]
    UnsafePath,

    #[error("archive size calculation overflow")]
    SizeOverflow,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn digest() -> String {
        "a".repeat(64)
    }

    fn entry(path: &str, size: u64, directory: bool) -> ArchiveImportEntry {
        ArchiveImportEntry {
            path: path.to_string(),
            size_bytes: size,
            sha256: digest(),
            is_directory: directory,
        }
    }

    fn manifest(entries: Vec<ArchiveImportEntry>) -> ArchiveImportManifest {
        let total = entries.iter().map(|entry| entry.size_bytes).sum();

        ArchiveImportManifest {
            schema_version: 1,
            archive_id: "archive-001".to_string(),
            created_at: 100,
            declared_total_size: total,
            entries,
            metadata: BTreeMap::new(),
        }
    }

    fn validator() -> ArchiveImportValidator {
        ArchiveImportValidator::new(ArchiveImportPolicy::default())
            .expect("valid policy")
    }

    #[test]
    fn accepts_valid_manifest() {
        let value = manifest(vec![
            entry("data/model.bin", 100, false),
            entry("metadata/manifest.json", 50, false),
        ]);

        let report = validator().validate(&value).expect("validation");

        assert!(report.is_accepted());
        assert_eq!(report.entry_count, 2);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn rejects_path_traversal() {
        let value = manifest(vec![entry("../outside.txt", 10, false)]);

        let report = validator().validate(&value).expect("validation");

        assert!(!report.is_accepted());
        assert!(report.findings.iter().any(|item| item.code == "UNSAFE_PATH"));
    }

    #[test]
    fn rejects_absolute_paths() {
        let value = manifest(vec![entry("/etc/passwd", 10, false)]);

        let report = validator().validate(&value).expect("validation");

        assert!(!report.is_accepted());
    }

    #[test]
    fn rejects_windows_path_separators() {
        let value = manifest(vec![entry("folder\\file.txt", 10, false)]);

        let report = validator().validate(&value).expect("validation");

        assert!(!report.is_accepted());
    }

    #[test]
    fn rejects_duplicate_paths() {
        let value = manifest(vec![
            entry("data.bin", 10, false),
            entry("data.bin", 10, false),
        ]);

        let report = validator().validate(&value).expect("validation");

        assert!(report.findings.iter().any(|item| item.code == "DUPLICATE_PATH"));
    }

    #[test]
    fn rejects_size_mismatch() {
        let mut value = manifest(vec![entry("data.bin", 10, false)]);
        value.declared_total_size = 11;

        let report = validator().validate(&value).expect("validation");

        assert!(report.findings.iter().any(|item| {
            item.code == "TOTAL_SIZE_MISMATCH"
        }));
    }

    #[test]
    fn rejects_invalid_entry_digest() {
        let mut item = entry("data.bin", 10, false);
        item.sha256 = "invalid".to_string();

        let report = validator()
            .validate(&manifest(vec![item]))
            .expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "INVALID_ENTRY_DIGEST"
        }));
    }

    #[test]
    fn rejects_nonzero_directory_size() {
        let report = validator()
            .validate(&manifest(vec![entry("folder", 10, true)]))
            .expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "INVALID_DIRECTORY_SIZE"
        }));
    }

    #[test]
    fn rejects_empty_archive_by_default() {
        let report = validator()
            .validate(&manifest(Vec::new()))
            .expect("validation");

        assert!(!report.is_accepted());
        assert!(report.findings.iter().any(|finding| {
            finding.code == "EMPTY_ARCHIVE"
        }));
    }

    #[test]
    fn permits_empty_archive_when_policy_allows_it() {
        let policy = ArchiveImportPolicy {
            reject_empty_archives: false,
            ..Default::default()
        };

        let validator =
            ArchiveImportValidator::new(policy).expect("valid policy");

        let report = validator
            .validate(&manifest(Vec::new()))
            .expect("validation");

        assert!(report.is_accepted());
    }

    #[test]
    fn rejects_hidden_entries_when_configured() {
        let policy = ArchiveImportPolicy {
            reject_hidden_entries: true,
            ..Default::default()
        };

        let validator =
            ArchiveImportValidator::new(policy).expect("valid policy");

        let report = validator
            .validate(&manifest(vec![entry(".secret", 10, false)]))
            .expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "HIDDEN_ENTRY"
        }));
    }

    #[test]
    fn rejects_unsupported_schema() {
        let mut value = manifest(vec![entry("data.bin", 10, false)]);
        value.schema_version = 99;

        assert_eq!(
            validator().validate(&value),
            Err(ArchiveImportError::UnsupportedSchema(99))
        );
    }

    #[test]
    fn manifest_digest_is_deterministic() {
        let value = manifest(vec![
            entry("a.bin", 10, false),
            entry("b.bin", 20, false),
        ]);

        let first = calculate_manifest_digest(&value).unwrap();
        let second = calculate_manifest_digest(&value).unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn rejects_invalid_policy() {
        let policy = ArchiveImportPolicy {
            maximum_archive_size: 0,
            ..Default::default()
        };

        assert_eq!(
            ArchiveImportValidator::new(policy).err(),
            Some(ArchiveImportError::InvalidPolicy)
        );
    }
}
