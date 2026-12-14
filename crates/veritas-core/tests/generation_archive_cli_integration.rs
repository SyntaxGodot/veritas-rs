use std::fs;
use std::path::PathBuf;

use veritas_core::{
    evaluate_from_cli,
    format_cli_report,
    GenerationArchiveCliError,
    GenerationArchiveCliOptions,
    GenerationState,
    GenerationStateArchive,
};

fn temporary_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "veritas-rs-cli-{label}-{}",
        std::process::id()
    ))
}

fn clean_directory(path: &PathBuf) {
    let _ = fs::remove_dir_all(path);
}

fn create_archive(path: &PathBuf) -> GenerationStateArchive {
    GenerationStateArchive::open(path).expect("open archive")
}

fn state(generation: u64) -> GenerationState {
    GenerationState {
        stream_id: "cli-test-stream".to_owned(),
        last_accepted_generation: generation,
    }
}

#[test]
fn evaluates_valid_archive_from_cli_options() {
    let directory = temporary_directory("valid");
    clean_directory(&directory);

    let archive = create_archive(&directory);

    archive.publish(state(1)).expect("publish generation one");
    archive.publish(state(2)).expect("publish generation two");

    let options = GenerationArchiveCliOptions::new(&directory);
    let evaluation =
        evaluate_from_cli(&options).expect("evaluate archive");

    assert!(evaluation.accepted);
    assert_eq!(evaluation.audit.records_valid, 2);
    assert_eq!(evaluation.audit.latest_generation, Some(2));

    clean_directory(&directory);
}

#[test]
fn formats_human_readable_report() {
    let directory = temporary_directory("report");
    clean_directory(&directory);

    let archive = create_archive(&directory);
    archive.publish(state(1)).expect("publish generation");

    let options = GenerationArchiveCliOptions::new(&directory);
    let evaluation =
        evaluate_from_cli(&options).expect("evaluate archive");

    let report = format_cli_report(&evaluation);

    assert!(report.contains("VERITAS-RS Generation Archive Audit"));
    assert!(report.contains("Records discovered: 1"));
    assert!(report.contains("Records valid:      1"));
    assert!(report.contains("Policy accepted:    true"));
    assert!(report.contains("No findings."));

    clean_directory(&directory);
}

#[test]
fn strict_mode_rejects_generation_gaps() {
    let directory = temporary_directory("strict");
    clean_directory(&directory);

    let archive = create_archive(&directory);

    archive.publish(state(1)).expect("publish generation one");
    archive.publish(state(3)).expect("publish generation three");

    let mut options = GenerationArchiveCliOptions::new(&directory);
    options.strict_generation_gaps = true;

    let evaluation =
        evaluate_from_cli(&options).expect("evaluate archive");

    assert!(!evaluation.accepted);

    assert!(evaluation.policy_report.findings.iter().any(|finding| {
        finding.code == "GENERATION_GAP"
    }));

    clean_directory(&directory);
}

#[test]
fn default_mode_allows_generation_gaps_with_warning() {
    let directory = temporary_directory("warning");
    clean_directory(&directory);

    let archive = create_archive(&directory);

    archive.publish(state(1)).expect("publish generation one");
    archive.publish(state(3)).expect("publish generation three");

    let options = GenerationArchiveCliOptions::new(&directory);
    let evaluation =
        evaluate_from_cli(&options).expect("evaluate archive");

    assert!(evaluation.accepted);
    assert!(evaluation.has_warnings());

    clean_directory(&directory);
}

#[test]
fn supports_required_first_generation() {
    let directory = temporary_directory("first-generation");
    clean_directory(&directory);

    let archive = create_archive(&directory);
    archive.publish(state(5)).expect("publish generation five");

    let mut options = GenerationArchiveCliOptions::new(&directory);
    options.required_first_generation = Some(1);

    let evaluation =
        evaluate_from_cli(&options).expect("evaluate archive");

    assert!(!evaluation.accepted);

    clean_directory(&directory);
}

#[test]
fn reports_missing_directory_as_io_error() {
    let directory = temporary_directory("missing");
    clean_directory(&directory);

    let options = GenerationArchiveCliOptions::new(&directory);

    assert!(matches!(
        evaluate_from_cli(&options),
        Err(GenerationArchiveCliError::Io(_))
    ));
}

#[test]
fn builds_default_policy_from_cli_options() {
    let options =
        GenerationArchiveCliOptions::new("./generation-archive");

    let policy = options.build_policy();

    assert!(!policy.reject_generation_gaps);
    assert!(policy.reject_invalid_records);
    assert!(policy.reject_multiple_streams);
    assert!(policy.require_non_empty_archive);
}
