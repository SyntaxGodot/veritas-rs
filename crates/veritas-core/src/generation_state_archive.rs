//! Immutable, generation-indexed storage for trusted snapshot state.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    GenerationState,
    GenerationStateDocument,
    GenerationStateStorageError,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors produced by the generation archive.
#[derive(Debug)]
pub enum GenerationStateArchiveError {
    /// Underlying storage operation failed.
    Io(std::io::Error),

    /// A record for this generation already exists.
    GenerationAlreadyExists(u64),

    /// No valid generation record exists.
    ArchiveEmpty,

    /// A stored document is invalid.
    InvalidDocument(GenerationStateStorageError),
}

/// Immutable archive of generation-state documents.
#[derive(Debug, Clone)]
pub struct GenerationStateArchive {
    directory: PathBuf,
}

impl GenerationStateArchive {
    /// Opens or creates an archive directory.
    pub fn open(
        directory: impl Into<PathBuf>,
    ) -> Result<Self, GenerationStateArchiveError> {
        let directory = directory.into();

        fs::create_dir_all(&directory)
            .map_err(GenerationStateArchiveError::Io)?;

        Ok(Self { directory })
    }

    /// Returns the archive directory.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Publishes a state as an immutable generation record.
    ///
    /// The final record becomes visible through a hard link after the
    /// temporary file has been written and synchronized.
    pub fn publish(
        &self,
        state: GenerationState,
    ) -> Result<PathBuf, GenerationStateArchiveError> {
        let generation = state.last_accepted_generation;

        let document = GenerationStateDocument::new(state)
            .map_err(GenerationStateArchiveError::InvalidDocument)?;

        let final_path = self.record_path(generation);

        if final_path.exists() {
            return Err(
                GenerationStateArchiveError::GenerationAlreadyExists(
                    generation,
                ),
            );
        }

        let temporary_path = self.temporary_path(generation);

        let result = self.write_and_publish(
            &document,
            &temporary_path,
            &final_path,
            generation,
        );

        let _ = fs::remove_file(&temporary_path);

        result.map(|()| final_path)
    }

    fn write_and_publish(
        &self,
        document: &GenerationStateDocument,
        temporary_path: &Path,
        final_path: &Path,
        generation: u64,
    ) -> Result<(), GenerationStateArchiveError> {
        let bytes = serde_json::to_vec_pretty(document)
            .map_err(|error| {
                GenerationStateArchiveError::Io(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error,
                    ),
                )
            })?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(temporary_path)
            .map_err(GenerationStateArchiveError::Io)?;

        file.write_all(&bytes)
            .map_err(GenerationStateArchiveError::Io)?;

        file.sync_all()
            .map_err(GenerationStateArchiveError::Io)?;

        drop(file);

        match fs::hard_link(temporary_path, final_path) {
            Ok(()) => Ok(()),
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                Err(
                    GenerationStateArchiveError::GenerationAlreadyExists(
                        generation,
                    ),
                )
            }
            Err(error) => Err(GenerationStateArchiveError::Io(error)),
        }
    }

    /// Loads the highest numbered valid generation record.
    pub fn load_latest(
        &self,
    ) -> Result<GenerationState, GenerationStateArchiveError> {
        let mut generations = Vec::new();

        for entry in fs::read_dir(&self.directory)
            .map_err(GenerationStateArchiveError::Io)?
        {
            let entry =
                entry.map_err(GenerationStateArchiveError::Io)?;

            let name = entry.file_name();
            let name = name.to_string_lossy();

            if let Some(number) = parse_record_name(&name) {
                generations.push(number);
            }
        }

        generations.sort_unstable_by(|a, b| b.cmp(a));

        for generation in generations {
            let path = self.record_path(generation);

            match GenerationStateDocument::load(&path) {
                Ok(document) => {
                    if document.state.last_accepted_generation != generation {
                        continue;
                    }

                    return Ok(document.state);
                }
                Err(_) => continue,
            }
        }

        Err(GenerationStateArchiveError::ArchiveEmpty)
    }

    fn record_path(&self, generation: u64) -> PathBuf {
        self.directory.join(format!(
            "generation-{generation:020}.json"
        ))
    }

    fn temporary_path(&self, generation: u64) -> PathBuf {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);

        self.directory.join(format!(
            ".generation-{generation:020}-{}-{counter}.tmp",
            std::process::id()
        ))
    }
}

fn parse_record_name(name: &str) -> Option<u64> {
    let number = name
        .strip_prefix("generation-")?
        .strip_suffix(".json")?;

    if number.len() != 20 || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    number.parse().ok()
}
