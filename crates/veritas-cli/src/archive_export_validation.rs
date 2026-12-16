use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const EXPORT_DOMAIN: &[u8] = b"VERITAS-RS-ARCHIVE-EXPORT-VALIDATION-V1\0";
const MAX_ARCHIVE_ID_LENGTH: usize = 256;
const MAX_ENTRIES: usize = 100_000;
const MAX_PATH_LENGTH: usize = 4_096;
const MAX_METADATA_FIELDS: usize = 256;
const MAX_METADATA_VALUE_LENGTH: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveExportEntry {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub is_directory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveExportManifest {
    pub schema_version: u32,
    pub archive_id: String,
    pub created_at: u64,
    pub declared_total_size: u64,
    pub entries: Vec<ArchiveExportEntry>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveExportPolicy {
    pub maximum_archive_size: u64,
    pub maximum_entry_size: u64,
    pub maximum_entries: usize,
    pub require_sha256: bool,
    pub require_sorted_entries: bool,
    pub reject_hidden_entries: bool,
    pub reject_empty_archives: bool,
}

impl Default for ArchiveExportPolicy {
    fn default() -> Self {
        Self {
            maximum_archive_size: 2 * 1024 * 1024 * 1024,
            maximum_entry_size: 512 * 1024 * 1024,
            maximum_entries: 50_000,
            require_sha256: true,
            require_sorted_entries: true,
            reject_hidden_entries: false,
            reject_empty_archives: true,
        }
    }
}

impl ArchiveExportPolicy {
    pub fn validate(&self) -> Result<(), ArchiveExportError> {
        if self.maximum_archive_size == 0
            || self.maximum_entry_size == 0
            || self.maximum_entries == 0
            || self.maximum_entries > MAX_ENTRIES
            || self.maximum_entry_size > self.maximum_archive_size
        {
            return Err(ArchiveExportError::InvalidPolicy);
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveExportStatus {
    Ready,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveExportFinding {
    pub code: String,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveExportReport {
    pub schema_version: u32,
    pub archive_id: String,
    pub status: ArchiveExportStatus,
    pub entry_count: usize,
    pub declared_total_size: u64,
    pub findings: Vec<ArchiveExportFinding>,
    pub manifest_digest: String,
}

impl ArchiveExportReport {
    pub fn is_ready(&self) -> bool {
        self.status == ArchiveExportStatus::Ready
    }
}

pub struct ArchiveExportValidator {
    policy: ArchiveExportPolicy,
}

impl ArchiveExportValidator {
    pub fn new(
        policy: ArchiveExportPolicy,
    ) -> Result<Self, ArchiveExportError> {
        policy.validate()?;
        Ok(Self { policy })
    }

    pub fn policy(&self) -> &ArchiveExportPolicy {
        &self.policy
    }

    pub fn validate(
        &self,
        manifest: &ArchiveExportManifest,
    ) -> Result<ArchiveExportReport, ArchiveExportError> {
        validate_manifest_shape(manifest)?;

        let mut findings = Vec::new();

        if manifest.entries.is_empty() && self.policy.reject_empty_archives {
            findings.push(finding(
                "EMPTY_EXPORT",
                None,
                "Empty archive exports are not permitted",
            ));
        }

        if manifest.entries.len() > self.policy.maximum_entries {
            findings.push(finding(
                "ENTRY_COUNT_LIMIT",
                None,
                "Export contains too many entries",
            ));
        }

        if manifest.declared_total_size > self.policy.maximum_archive_size {
            findings.push(finding(
                "ARCHIVE_SIZE_LIMIT",
                None,
                "Declared export size exceeds the configured limit",
            ));
        }

        let mut seen = BTreeSet::new();
        let mut previous_path: Option<&str> = None;
        let mut calculated_total = 0u64;

        for entry in &manifest.entries {
            if !seen.insert(entry.path.as_str()) {
                findings.push(finding(
                    "DUPLICATE_PATH",
                    Some(&entry.path),
                    "Export contains a duplicate entry path",
                ));
            }

            if let Err(error) = validate_path(&entry.path) {
                findings.push(finding(
                    "UNSAFE_PATH",
                    Some(&entry.path),
                    &error.to_string(),
                ));
            }

            if self.policy.require_sorted_entries
                && previous_path.is_some_and(|previous| previous >= entry.path.as_str())
            {
                findings.push(finding(
                    "UNSORTED_ENTRIES",
                    Some(&entry.path),
                    "Entries must be in strictly ascending path order",
                ));
            }

            previous_path = Some(&entry.path);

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
                    "INVALID_DIGEST",
                    Some(&entry.path),
                    "Entry requires a 64-character hexadecimal SHA-256 digest",
                ));
            }

            if self.policy.reject_hidden_entries
                && entry.path.split('/').any(|part| part.starts_with('.'))
            {
                findings.push(finding(
                    "HIDDEN_ENTRY",
                    Some(&entry.path),
                    "Hidden entries are not permitted",
                ));
            }

            calculated_total = calculated_total
                .checked_add(entry.size_bytes)
                .ok_or(ArchiveExportError::SizeOverflow)?;
        }

        if calculated_total != manifest.declared_total_size {
            findings.push(finding(
                "TOTAL_SIZE_MISMATCH",
                None,
                "Declared total size differs from the sum of entry sizes",
            ));
        }

        let manifest_digest = calculate_manifest_digest(manifest)?;

        let status = if findings.is_empty() {
            ArchiveExportStatus::Ready
        } else {
            ArchiveExportStatus::Rejected
        };

        Ok(ArchiveExportReport {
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
    manifest: &ArchiveExportManifest,
) -> Result<(), ArchiveExportError> {
    if manifest.schema_version != 1 {
        return Err(ArchiveExportError::UnsupportedSchema(
            manifest.schema_version,
        ));
    }

    if manifest.archive_id.trim().is_empty()
        || manifest.archive_id.len() > MAX_ARCHIVE_ID_LENGTH
        || manifest.archive_id.chars().any(char::is_control)
    {
        return Err(ArchiveExportError::InvalidArchiveId);
    }

    if manifest.created_at == 0 {
        return Err(ArchiveExportError::InvalidTimestamp);
    }

    if manifest.entries.len() > MAX_ENTRIES {
        return Err(ArchiveExportError::TooManyEntries);
    }

    if manifest.metadata.len() > MAX_METADATA_FIELDS {
        return Err(ArchiveExportError::MetadataLimit);
    }

    for (key, value) in &manifest.metadata {
        if key.trim().is_empty()
            || key.len() > 256
            || key.chars().any(char::is_control)
            || value.len() > MAX_METADATA_VALUE_LENGTH
            || value.chars().any(char::is_control)
        {
            return Err(ArchiveExportError::InvalidMetadata);
        }
    }

    Ok(())
}

fn validate_path(path: &str) -> Result<(), ArchiveExportError> {
    if path.is_empty() || path.len() > MAX_PATH_LENGTH {
        return Err(ArchiveExportError::UnsafePath);
    }

    if path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
    {
        return Err(ArchiveExportError::UnsafePath);
    }

    if path.split('/').any(|part| {
        part.is_empty() || part == "." || part == ".."
    }) {
        return Err(ArchiveExportError::UnsafePath);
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
) -> ArchiveExportFinding {
    ArchiveExportFinding {
        code: code.to_string(),
        path: path.map(str::to_string),
        message: message.to_string(),
    }
}

fn calculate_manifest_digest(
    manifest: &ArchiveExportManifest,
) -> Result<String, ArchiveExportError> {
    let mut hasher = Sha256::new();

    hasher.update(EXPORT_DOMAIN);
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
pub enum ArchiveExportError {
    #[error("invalid archive export policy")]
    InvalidPolicy,

    #[error("unsupported archive manifest schema: {0}")]
    UnsupportedSchema(u32),

    #[error("invalid archive identifier")]
    InvalidArchiveId,

    #[error("invalid archive creation timestamp")]
    InvalidTimestamp,

    #[error("too many archive entries")]
    TooManyEntries,

    #[error("metadata limit exceeded")]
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

    fn digest() -> String {
        "b".repeat(64)
    }

    fn entry(path: &str, size: u64) -> ArchiveExportEntry {
        ArchiveExportEntry {
            path: path.to_string(),
            size_bytes: size,
            sha256: digest(),
            is_directory: false,
        }
    }

    fn manifest(entries: Vec<ArchiveExportEntry>) -> ArchiveExportManifest {
        let declared_total_size =
            entries.iter().map(|entry| entry.size_bytes).sum();

        ArchiveExportManifest {
            schema_version: 1,
            archive_id: "export-001".to_string(),
            created_at: 100,
            declared_total_size,
            entries,
            metadata: BTreeMap::new(),
        }
    }

    fn validator() -> ArchiveExportValidator {
        ArchiveExportValidator::new(ArchiveExportPolicy::default())
            .expect("valid policy")
    }

    #[test]
    fn accepts_valid_sorted_export() {
        let value = manifest(vec![
            entry("data/a.bin", 10),
            entry("data/b.bin", 20),
        ]);

        let report = validator().validate(&value).expect("validation");

        assert!(report.is_ready());
        assert_eq!(report.entry_count, 2);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn rejects_unsorted_entries() {
        let value = manifest(vec![
            entry("data/b.bin", 10),
            entry("data/a.bin", 20),
        ]);

        let report = validator().validate(&value).expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "UNSORTED_ENTRIES"
        }));
    }

    #[test]
    fn permits_unsorted_entries_when_policy_allows_it() {
        let policy = ArchiveExportPolicy {
            require_sorted_entries: false,
            ..Default::default()
        };

        let validator =
            ArchiveExportValidator::new(policy).expect("valid policy");

        let report = validator
            .validate(&manifest(vec![
                entry("data/b.bin", 10),
                entry("data/a.bin", 20),
            ]))
            .expect("validation");

        assert!(report.is_ready());
    }

    #[test]
    fn rejects_duplicate_paths() {
        let value = manifest(vec![
            entry("data.bin", 10),
            entry("data.bin", 10),
        ]);

        let report = validator().validate(&value).expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "DUPLICATE_PATH"
        }));
    }

    #[test]
    fn rejects_path_traversal() {
        let value = manifest(vec![entry("../outside.bin", 10)]);

        let report = validator().validate(&value).expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "UNSAFE_PATH"
        }));
    }

    #[test]
    fn rejects_invalid_digest() {
        let mut item = entry("data.bin", 10);
        item.sha256 = "not-a-digest".to_string();

        let report = validator()
            .validate(&manifest(vec![item]))
            .expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "INVALID_DIGEST"
        }));
    }

    #[test]
    fn rejects_size_mismatch() {
        let mut value = manifest(vec![entry("data.bin", 10)]);
        value.declared_total_size = 11;

        let report = validator().validate(&value).expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "TOTAL_SIZE_MISMATCH"
        }));
    }

    #[test]
    fn rejects_empty_export_by_default() {
        let report = validator()
            .validate(&manifest(Vec::new()))
            .expect("validation");

        assert!(!report.is_ready());
    }

    #[test]
    fn permits_empty_export_when_configured() {
        let policy = ArchiveExportPolicy {
            reject_empty_archives: false,
            ..Default::default()
        };

        let validator =
            ArchiveExportValidator::new(policy).expect("valid policy");

        let report = validator
            .validate(&manifest(Vec::new()))
            .expect("validation");

        assert!(report.is_ready());
    }

    #[test]
    fn rejects_hidden_entries_when_configured() {
        let policy = ArchiveExportPolicy {
            reject_hidden_entries: true,
            ..Default::default()
        };

        let validator =
            ArchiveExportValidator::new(policy).expect("valid policy");

        let report = validator
            .validate(&manifest(vec![entry(".hidden", 10)]))
            .expect("validation");

        assert!(report.findings.iter().any(|finding| {
            finding.code == "HIDDEN_ENTRY"
        }));
    }

    #[test]
    fn rejects_unsupported_schema() {
        let mut value = manifest(vec![entry("data.bin", 10)]);
        value.schema_version = 2;

        assert_eq!(
            validator().validate(&value),
            Err(ArchiveExportError::UnsupportedSchema(2))
        );
    }

    #[test]
    fn digest_is_deterministic() {
        let value = manifest(vec![
            entry("a.bin", 10),
            entry("b.bin", 20),
        ]);

        assert_eq!(
            calculate_manifest_digest(&value).unwrap(),
            calculate_manifest_digest(&value).unwrap()
        );
    }

    #[test]
    fn rejects_invalid_policy() {
        let policy = ArchiveExportPolicy {
            maximum_entries: 0,
            ..Default::default()
        };

        assert_eq!(
            ArchiveExportValidator::new(policy).err(),
            Some(ArchiveExportError::InvalidPolicy)
        );
    }
}
