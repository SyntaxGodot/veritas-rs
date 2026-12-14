use std::fs;
use std::path::PathBuf;

use veritas_core::{
    audit_generation_archive,
    GenerationState,
    GenerationStateArchive,
};

fn temporary_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "veritas-rs-audit-{label}-{}",
        std::process::id()
    ))
}

fn clean_directory(path: &PathBuf) {
    let _ = fs::remove_dir_all(path);
}

fn state(stream: &str, generation: u64) -> GenerationState {
    GenerationState {
        stream_id: stream.to_owned(),
        last_accepted_generation: generation,
    }
}

#[test]
fn audits_valid_single_stream_archive() {
    let directory = temporary_directory("valid");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state("stream-a", 1)).expect("publish one");
    archive.publish(state("stream-a", 2)).expect("publish two");
    archive.publish(state("stream-a", 3)).expect("publish three");

    let audit =
        audit_generation_archive(&directory).expect("audit archive");

    assert_eq!(audit.records_discovered, 3);
    assert_eq!(audit.records_valid, 3);
    assert_eq!(audit.records_invalid, 0);
    assert!(audit.single_stream);
    assert!(!audit.has_generation_gaps);
    assert_eq!(audit.first_generation, Some(1));
    assert_eq!(audit.latest_generation, Some(3));

    clean_directory(&directory);
}

#[test]
fn detects_generation_gaps() {
    let directory = temporary_directory("gaps");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state("stream-a", 1)).expect("publish one");
    archive.publish(state("stream-a", 4)).expect("publish four");

    let audit =
        audit_generation_archive(&directory).expect("audit archive");

    assert!(audit.has_generation_gaps);
    assert_eq!(audit.generations, vec![1, 4]);

    clean_directory(&directory);
}

#[test]
fn detects_corrupted_generation_record() {
    let directory = temporary_directory("corrupt");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state("stream-a", 1)).expect("publish one");
    let second = archive.publish(state("stream-a", 2)).expect("publish two");

    fs::write(second, b"invalid document").expect("corrupt record");

    let audit =
        audit_generation_archive(&directory).expect("audit archive");

    assert_eq!(audit.records_discovered, 2);
    assert_eq!(audit.records_valid, 1);
    assert_eq!(audit.records_invalid, 1);

    clean_directory(&directory);
}

#[test]
fn detects_multiple_streams() {
    let directory = temporary_directory("streams");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state("stream-a", 1)).expect("publish one");
    archive.publish(state("stream-b", 2)).expect("publish two");

    let audit =
        audit_generation_archive(&directory).expect("audit archive");

    assert!(!audit.single_stream);
    assert!(audit.findings.iter().any(|finding| {
        finding.contains("different stream")
    }));

    clean_directory(&directory);
}

#[test]
fn empty_archive_has_no_generations() {
    let directory = temporary_directory("empty");
    clean_directory(&directory);

    fs::create_dir_all(&directory).expect("create directory");

    let audit =
        audit_generation_archive(&directory).expect("audit empty archive");

    assert_eq!(audit.records_discovered, 0);
    assert_eq!(audit.records_valid, 0);
    assert!(audit.generations.is_empty());

    clean_directory(&directory);
}
