#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Registry for evaluation export archive manifests.

use std::collections::BTreeMap;

use super::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest::{
    EvaluationExportArchiveManifest,
};

/// Current manifest registry format version.
pub const EVALUATION_EXPORT_ARCHIVE_MANIFEST_REGISTRY_VERSION: u32 = 1;

/// A registry containing manifests indexed by archive identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationExportArchiveManifestRegistry {
    /// Registry format version.
    pub version: u32,

    /// Monotonically increasing registry revision.
    pub revision: u64,

    /// Registered manifests, ordered by archive identifier.
    manifests: BTreeMap<String, EvaluationExportArchiveManifest>,
}

/// Errors produced by manifest registry operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationExportArchiveManifestRegistryError {
    /// The registry format version is unsupported.
    UnsupportedVersion(u32),

    /// An archive identifier is empty.
    EmptyArchiveId,

    /// A manifest with this identifier is already registered.
    DuplicateArchiveId(String),

    /// No manifest exists for the requested identifier.
    ManifestNotFound(String),

    /// The registry revision cannot be incremented.
    RevisionOverflow,

    /// A manifest's map key does not match its archive identifier.
    KeyMismatch(String),
}

impl EvaluationExportArchiveManifestRegistry {
    /// Creates an empty manifest registry.
    pub fn new() -> Self {
        Self {
            version: EVALUATION_EXPORT_ARCHIVE_MANIFEST_REGISTRY_VERSION,
            revision: 0,
            manifests: BTreeMap::new(),
        }
    }

    /// Returns the number of registered manifests.
    pub fn len(&self) -> usize {
        self.manifests.len()
    }

    /// Returns whether the registry contains no manifests.
    pub fn is_empty(&self) -> bool {
        self.manifests.is_empty()
    }

    /// Returns an immutable manifest reference.
    pub fn get(
        &self,
        archive_id: &str,
    ) -> Option<&EvaluationExportArchiveManifest> {
        self.manifests.get(archive_id)
    }

    /// Returns all manifests in archive identifier order.
    pub fn entries(
        &self,
    ) -> impl Iterator<Item = (&String, &EvaluationExportArchiveManifest)> {
        self.manifests.iter()
    }

    /// Registers a new manifest.
    ///
    /// Duplicate archive identifiers are rejected.
    pub fn register(
        &mut self,
        manifest: EvaluationExportArchiveManifest,
    ) -> Result<(), EvaluationExportArchiveManifestRegistryError> {
        let archive_id = manifest.archive_id.clone();

        if archive_id.trim().is_empty() {
            return Err(
                EvaluationExportArchiveManifestRegistryError::EmptyArchiveId,
            );
        }

        if self.manifests.contains_key(&archive_id) {
            return Err(
                EvaluationExportArchiveManifestRegistryError::DuplicateArchiveId(
                    archive_id,
                ),
            );
        }

        let next_revision = self.next_revision()?;

        self.manifests.insert(archive_id, manifest);
        self.revision = next_revision;

        Ok(())
    }

    /// Replaces an existing manifest.
    pub fn replace(
        &mut self,
        manifest: EvaluationExportArchiveManifest,
    ) -> Result<
        Option<EvaluationExportArchiveManifest>,
        EvaluationExportArchiveManifestRegistryError,
    > {
        let archive_id = manifest.archive_id.clone();

        if archive_id.trim().is_empty() {
            return Err(
                EvaluationExportArchiveManifestRegistryError::EmptyArchiveId,
            );
        }

        let next_revision = self.next_revision()?;
        let previous = self.manifests.insert(archive_id, manifest);
        self.revision = next_revision;

        Ok(previous)
    }

    /// Removes a manifest by archive identifier.
    pub fn remove(
        &mut self,
        archive_id: &str,
    ) -> Result<
        EvaluationExportArchiveManifest,
        EvaluationExportArchiveManifestRegistryError,
    > {
        let next_revision = self.next_revision()?;

        let manifest = self
            .manifests
            .remove(archive_id)
            .ok_or_else(|| {
                EvaluationExportArchiveManifestRegistryError::ManifestNotFound(
                    archive_id.to_owned(),
                )
            })?;

        self.revision = next_revision;

        Ok(manifest)
    }

    /// Validates registry version and key consistency.
    pub fn validate(
        &self,
    ) -> Result<(), EvaluationExportArchiveManifestRegistryError> {
        if self.version != EVALUATION_EXPORT_ARCHIVE_MANIFEST_REGISTRY_VERSION {
            return Err(
                EvaluationExportArchiveManifestRegistryError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        for (key, manifest) in &self.manifests {
            if key != &manifest.archive_id {
                return Err(
                    EvaluationExportArchiveManifestRegistryError::KeyMismatch(
                        key.clone(),
                    ),
                );
            }

            if key.trim().is_empty() {
                return Err(
                    EvaluationExportArchiveManifestRegistryError::EmptyArchiveId,
                );
            }
        }

        Ok(())
    }

    fn next_revision(
        &self,
    ) -> Result<u64, EvaluationExportArchiveManifestRegistryError> {
        self.revision
            .checked_add(1)
            .ok_or(
                EvaluationExportArchiveManifestRegistryError::RevisionOverflow,
            )
    }
}

impl Default for EvaluationExportArchiveManifestRegistry {
    fn default() -> Self {
        Self::new()
    }
}
