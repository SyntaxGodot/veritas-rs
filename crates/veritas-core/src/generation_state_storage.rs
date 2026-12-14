//! Persistent storage for trusted snapshot generation state.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::GenerationState;

/// Current storage document version.
pub const GENERATION_STATE_STORAGE_VERSION: u32 = 1;

const STORAGE_DOMAIN: &[u8] =
    b"VERITAS-RS:GENERATION-STATE:v1\0";

/// A versioned generation-state storage document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerationStateDocument {
    /// Storage schema version.
    pub schema_version: u32,

    /// Trusted generation state.
    pub state: GenerationState,

    /// BLAKE3 checksum of the serialized state.
    pub checksum: String,
}

/// Errors produced by generation-state storage.
#[derive(Debug)]
pub enum GenerationStateStorageError {
    /// Filesystem operation failed.
    Io(std::io::Error),

    /// Serialization failed.
    Serialization(serde_json::Error),

    /// Unsupported document version.
    UnsupportedVersion(u32),

    /// State is invalid.
    InvalidState,

    /// Checksum is malformed or does not match.
    ChecksumMismatch,

    /// Storage destination already exists.
    AlreadyExists,
}

impl GenerationStateDocument {
    /// Creates a checksummed document from trusted state.
    pub fn new(
        state: GenerationState,
    ) -> Result<Self, GenerationStateStorageError> {
        if state.stream_id.trim().is_empty() {
            return Err(GenerationStateStorageError::InvalidState);
        }

        let checksum = calculate_checksum(&state)?;

        Ok(Self {
            schema_version: GENERATION_STATE_STORAGE_VERSION,
            state,
            checksum,
        })
    }

    /// Validates the document version, state, and checksum.
    pub fn validate(&self) -> Result<(), GenerationStateStorageError> {
        if self.schema_version != GENERATION_STATE_STORAGE_VERSION {
            return Err(
                GenerationStateStorageError::UnsupportedVersion(
                    self.schema_version,
                ),
            );
        }

        if self.state.stream_id.trim().is_empty() {
            return Err(GenerationStateStorageError::InvalidState);
        }

        let expected = calculate_checksum(&self.state)?;

        if !constant_time_equal(
            expected.as_bytes(),
            self.checksum.as_bytes(),
        ) {
            return Err(GenerationStateStorageError::ChecksumMismatch);
        }

        Ok(())
    }

    /// Writes a new state document without replacing an existing file.
    pub fn save_new(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<(), GenerationStateStorageError> {
        self.validate()?;

        let path = path.as_ref();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));

        fs::create_dir_all(parent)
            .map_err(GenerationStateStorageError::Io)?;

        let bytes = serde_json::to_vec_pretty(self)
            .map_err(GenerationStateStorageError::Serialization)?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    GenerationStateStorageError::AlreadyExists
                } else {
                    GenerationStateStorageError::Io(error)
                }
            })?;

        file.write_all(&bytes)
            .map_err(GenerationStateStorageError::Io)?;

        file.sync_all()
            .map_err(GenerationStateStorageError::Io)?;

        Ok(())
    }

    /// Loads and validates a generation-state document.
    pub fn load(
        path: impl AsRef<Path>,
    ) -> Result<Self, GenerationStateStorageError> {
        let mut file = fs::File::open(path)
            .map_err(GenerationStateStorageError::Io)?;

        let mut bytes = Vec::new();

        file.read_to_end(&mut bytes)
            .map_err(GenerationStateStorageError::Io)?;

        let document: Self = serde_json::from_slice(&bytes)
            .map_err(GenerationStateStorageError::Serialization)?;

        document.validate()?;

        Ok(document)
    }
}

fn calculate_checksum(
    state: &GenerationState,
) -> Result<String, GenerationStateStorageError> {
    let bytes = serde_json::to_vec(state)
        .map_err(GenerationStateStorageError::Serialization)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(STORAGE_DOMAIN);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(&bytes);

    Ok(hasher.finalize().to_hex().to_string())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    left.iter()
        .zip(right.iter())
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}
