//! Consistency auditing for immutable generation archives.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::GenerationStateDocument;

/// Result of auditing a generation archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationArchiveAudit {
    /// Number of generation records discovered.
    pub records_discovered: usize,

    /// Number of records successfully validated.
    pub records_valid: usize,

    /// Number of records that failed validation or could not be read.
    pub records_invalid: usize,

    /// Whether every valid record belongs to one stream.
    pub single_stream: bool,

    /// Stream identifier, if one could be established.
    pub stream_id: Option<String>,

    /// Whether generation numbers contain gaps.
    pub has_generation_gaps: bool,

    /// Lowest valid generation number.
    pub first_generation: Option<u64>,

    /// Highest valid generation number.
    pub latest_generation: Option<u64>,

    /// Valid generation numbers in ascending order.
    pub generations: Vec<u64>,

    /// Human-readable audit findings.
    pub findings: Vec<String>,
}

/// Audits all generation records in a directory.
pub fn audit_generation_archive(
    directory: impl AsRef<Path>,
) -> Result<GenerationArchiveAudit, std::io::Error> {
    let directory = directory.as_ref();

    let mut audit = GenerationArchiveAudit {
        records_discovered: 0,
        records_valid: 0,
        records_invalid: 0,
        single_stream: true,
        stream_id: None,
        has_generation_gaps: false,
        first_generation: None,
        latest_generation: None,
        generations: Vec::new(),
        findings: Vec::new(),
    };

    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();

        let Some(generation) = parse_record_name(&name) else {
            continue;
        };

        audit.records_discovered += 1;

        let document = match GenerationStateDocument::load(entry.path()) {
            Ok(document) => document,
            Err(_) => {
                audit.records_invalid += 1;
                audit.findings.push(format!(
                    "Generation {generation} could not be validated."
                ));
                continue;
            }
        };

        if document.state.last_accepted_generation != generation {
            audit.records_invalid += 1;
            audit.findings.push(format!(
                "Generation filename {generation} does not match document."
            ));
            continue;
        }

        match &audit.stream_id {
            None => audit.stream_id = Some(document.state.stream_id.clone()),
            Some(existing)
                if existing != &document.state.stream_id =>
            {
                audit.single_stream = false;
                audit.findings.push(format!(
                    "Generation {generation} belongs to a different stream."
                ));
            }
            Some(_) => {}
        }

        audit.records_valid += 1;
        audit.generations.push(generation);
    }

    audit.generations.sort_unstable();

    if let Some(first) = audit.generations.first().copied() {
        audit.first_generation = Some(first);
    }

    if let Some(latest) = audit.generations.last().copied() {
        audit.latest_generation = Some(latest);
    }

    for pair in audit.generations.windows(2) {
        if pair[1] > pair[0] + 1 {
            audit.has_generation_gaps = true;
            audit.findings.push(format!(
                "Generation gap detected between {} and {}.",
                pair[0],
                pair[1]
            ));
        }
    }

    if audit.records_discovered == 0 {
        audit.findings.push(
            "No generation records were discovered.".to_owned()
        );
    }

    if audit.records_invalid > 0 {
        audit.findings.push(
            "One or more generation records are invalid.".to_owned()
        );
    }

    if !audit.single_stream {
        audit.findings.push(
            "The archive contains records from multiple streams.".to_owned()
        );
    }

    Ok(audit)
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
