//! Versioned persistence for trusted keys and rotation history.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{
    KeyManagementService,
    KeyRotationLog,
    TrustedKeyRegistry,
};

/// Current key-management snapshot schema version.
pub const KEY_MANAGEMENT_SCHEMA_VERSION: u32 = 1;

/// A complete, versioned snapshot of key-management state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyManagementSnapshot {
    /// Snapshot schema version.
    pub schema_version: u32,

    /// Trusted public-key registry.
    pub registry: TrustedKeyRegistry,

    /// Historical key rotations.
    pub rotation_log: KeyRotationLog,
}

/// Errors produced by snapshot persistence.
#[derive(Debug)]
pub enum KeyManagementStorageError {
    /// Filesystem operation failed.
    Io(std::io::Error),

    /// JSON serialization or deserialization failed.
    Serialization(serde_json::Error),

    /// Snapshot schema is unsupported.
    UnsupportedSchema(u32),

    /// Snapshot contains invalid registry state.
    InvalidRegistry,

    /// Snapshot contains invalid rotation history.
    InvalidRotationLog,

    /// Destination already exists.
    DestinationExists,
}

impl KeyManagementSnapshot {
    /// Creates a snapshot from a key-management service.
    #[must_use]
    pub fn from_service(service: &KeyManagementService) -> Self {
        Self {
            schema_version: KEY_MANAGEMENT_SCHEMA_VERSION,
            registry: service.registry().clone(),
            rotation_log: service.rotation_log().clone(),
        }
    }

    /// Validates the snapshot schema and contained state.
    pub fn validate(&self) -> Result<(), KeyManagementStorageError> {
        if self.schema_version != KEY_MANAGEMENT_SCHEMA_VERSION {
            return Err(
                KeyManagementStorageError::UnsupportedSchema(
                    self.schema_version,
                ),
            );
        }

        self.registry
            .validate()
            .map_err(|_| KeyManagementStorageError::InvalidRegistry)?;

        self.rotation_log
            .validate()
            .map_err(|_| KeyManagementStorageError::InvalidRotationLog)?;

        Ok(())
    }

    /// Restores a key-management service from this snapshot.
    pub fn into_service(
        self,
    ) -> Result<KeyManagementService, KeyManagementStorageError> {
        self.validate()?;

        Ok(KeyManagementService::new(
            self.registry,
            self.rotation_log,
        ))
    }

    /// Writes a new snapshot without overwriting an existing file.
    ///
    /// The temporary file is created in the destination directory,
    /// then renamed into place after its contents have been synced.
    pub fn save_new(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<(), KeyManagementStorageError> {
        self.validate()?;

        let path = path.as_ref();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));

        fs::create_dir_all(parent)
            .map_err(KeyManagementStorageError::Io)?;

        if path.exists() {
            return Err(KeyManagementStorageError::DestinationExists);
        }

        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("key-management");

        let temporary_path = parent.join(format!(
            ".{file_name}.{}.tmp",
            std::process::id()
        ));

        let bytes = serde_json::to_vec_pretty(self)
            .map_err(KeyManagementStorageError::Serialization)?;

        let write_result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary_path)
                .map_err(KeyManagementStorageError::Io)?;

            file.write_all(&bytes)
                .map_err(KeyManagementStorageError::Io)?;

            file.sync_all()
                .map_err(KeyManagementStorageError::Io)?;

            if path.exists() {
                return Err(KeyManagementStorageError::DestinationExists);
            }

            fs::rename(&temporary_path, path)
                .map_err(KeyManagementStorageError::Io)?;

            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }

        write_result
    }

    /// Reads and validates a snapshot from disk.
    pub fn load(
        path: impl AsRef<Path>,
    ) -> Result<Self, KeyManagementStorageError> {
        let mut file = fs::File::open(path)
            .map_err(KeyManagementStorageError::Io)?;

        let mut bytes = Vec::new();

        file.read_to_end(&mut bytes)
            .map_err(KeyManagementStorageError::Io)?;

        let snapshot: Self = serde_json::from_slice(&bytes)
            .map_err(KeyManagementStorageError::Serialization)?;

        snapshot.validate()?;

        Ok(snapshot)
    }
}
