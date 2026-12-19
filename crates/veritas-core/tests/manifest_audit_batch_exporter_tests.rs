use veritas_core::manifest_audit_batch::{
    ManifestAuditBatchProcessor,
    ManifestAuditOutcome,
};
use veritas_core::manifest_audit_batch_exporter::ManifestAuditBatchExporter;
use veritas_core::manifest_audit_batch_serialization::ManifestAuditBatchDocument;

#[test]
fn exports_one_json_record_per_line() {
    let first = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Failed,
    ])
    .unwrap();

    let second = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Passed,
    ])
    .unwrap();

    let output =
        ManifestAuditBatchExporter::export_jsonl([&first, &second]).unwrap();

    let lines: Vec<&str> = output.lines().collect();

    assert_eq!(lines.len(), 2);

    let decoded_first = ManifestAuditBatchDocument::from_json(lines[0])
        .unwrap()
        .into_report()
        .unwrap();

    let decoded_second = ManifestAuditBatchDocument::from_json(lines[1])
        .unwrap()
        .into_report()
        .unwrap();

    assert_eq!(decoded_first, first);
    assert_eq!(decoded_second, second);
}

#[test]
fn preserves_input_order() {
    let first = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
    ])
    .unwrap();

    let second = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Failed,
        ManifestAuditOutcome::Failed,
    ])
    .unwrap();

    let output =
        ManifestAuditBatchExporter::export_jsonl([&first, &second]).unwrap();

    let lines: Vec<&str> = output.lines().collect();

    assert_eq!(lines.len(), 2);

    let first_document =
        ManifestAuditBatchDocument::from_json(lines[0]).unwrap();
    let second_document =
        ManifestAuditBatchDocument::from_json(lines[1]).unwrap();

    assert_eq!(first_document.processed, 1);
    assert_eq!(second_document.processed, 2);
}

#[test]
fn exports_empty_input_as_empty_string() {
    let output =
        ManifestAuditBatchExporter::export_jsonl(
            std::iter::empty::<&veritas_core::manifest_audit_batch::ManifestAuditBatchReport>(),
        )
        .unwrap();

    assert!(output.is_empty());
}

#[test]
fn terminates_each_record_with_newline() {
    let report = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
    ])
    .unwrap();

    let output =
        ManifestAuditBatchExporter::export_jsonl([&report]).unwrap();

    assert!(output.ends_with('\n'));
    assert_eq!(output.lines().count(), 1);
}
