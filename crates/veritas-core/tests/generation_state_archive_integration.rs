use std::fs;
use std::path::PathBuf;

use veritas_core::{
    GenerationState,
    GenerationStateArchive,
    GenerationStateArchiveError,
};

fn temporary_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "veritas-rs-archive-{label}-{}",
        std::process::id()
    ))
}

fn clean_directory(path: &PathBuf) {
    let _ = fs::remove_dir_all(path);
}

fn state(generation: u64) -> GenerationState {
    GenerationState {
        stream_id: "research-stream-01".to_owned(),
        last_accepted_generation: generation,
    }
}

#[test]
fn publishes_and_restores_generation() {
    let directory = temporary_directory("roundtrip");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state(1)).expect("publish generation one");

    let restored = archive.load_latest().expect("load latest");

    assert_eq!(restored.stream_id, "research-stream-01");
    assert_eq!(restored.last_accepted_generation, 1);

    clean_directory(&directory);
}

#[test]
fn latest_generation_is_selected() {
    let directory = temporary_directory("latest");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state(2)).expect("publish generation two");
    archive.publish(state(5)).expect("publish generation five");
    archive.publish(state(3)).expect("publish generation three");

    let restored = archive.load_latest().expect("load latest");

    assert_eq!(restored.last_accepted_generation, 5);

    clean_directory(&directory);
}

#[test]
fn duplicate_generation_is_rejected() {
    let directory = temporary_directory("duplicate");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state(7)).expect("first publication");

    assert!(matches!(
        archive.publish(state(7)),
        Err(GenerationStateArchiveError::GenerationAlreadyExists(7))
    ));

    clean_directory(&directory);
}

#[test]
fn corrupted_latest_record_falls_back_to_previous_valid_record() {
    let directory = temporary_directory("corruption");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    archive.publish(state(4)).expect("publish generation four");
    let latest = archive.publish(state(8)).expect("publish generation eight");

    fs::write(&latest, b"corrupted")
        .expect("corrupt latest record");

    let restored = archive.load_latest().expect("recover previous record");

    assert_eq!(restored.last_accepted_generation, 4);

    clean_directory(&directory);
}

#[test]
fn empty_archive_returns_archive_empty() {
    let directory = temporary_directory("empty");
    clean_directory(&directory);

    let archive =
        GenerationStateArchive::open(&directory).expect("open archive");

    assert!(matches!(
        archive.load_latest(),
        Err(GenerationStateArchiveError::ArchiveEmpty)
    ));

    clean_directory(&directory);
}
