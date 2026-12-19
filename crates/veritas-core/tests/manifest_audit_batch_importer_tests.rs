use veritas_core::manifest_audit_batch::{
    ManifestAuditBatchProcessor,
    ManifestAuditOutcome,
};
use veritas_core::manifest_audit_batch_exporter::ManifestAuditBatchExporter;
use veritas_core::manifest_audit_batch_importer::{
    ManifestAuditBatchImporter,
    ManifestAuditBatchImportError,
};

#[test]
fn exporter_and_importer_round_trip() {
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

    let encoded =
        ManifestAuditBatchExporter::export_jsonl([&first, &second]).unwrap();

    let decoded =
        ManifestAuditBatchImporter::import_jsonl(&encoded).unwrap();

    assert_eq!(decoded, vec![first, second]);
}

#[test]
fn preserves_record_order() {
    let input = concat!(
        "{\"format_version\":1,\"processed\":1,\"passed\":1,\"failed\":0,\"success_ratio\":1.0}\n",
        "{\"format_version\":1,\"processed\":2,\"passed\":0,\"failed\":2,\"success_ratio\":0.0}\n"
    );

    let reports = ManifestAuditBatchImporter::import_jsonl(input).unwrap();

    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].metrics.passed, 1);
    assert_eq!(reports[1].metrics.failed, 2);
}

#[test]
fn ignores_empty_lines() {
    let input = concat!(
        "\n",
        "{\"format_version\":1,\"processed\":1,\"passed\":1,\"failed\":0,\"success_ratio\":1.0}\n",
        "   \n"
    );

    let reports = ManifestAuditBatchImporter::import_jsonl(input).unwrap();

    assert_eq!(reports.len(), 1);
}

#[test]
fn reports_malformed_record_line_number() {
    let input = concat!(
        "{\"format_version\":1,\"processed\":1,\"passed\":1,\"failed\":0,\"success_ratio\":1.0}\n",
        "{invalid}\n"
    );

    let result = ManifestAuditBatchImporter::import_jsonl(input);

    assert!(matches!(
        result,
        Err(ManifestAuditBatchImportError::InvalidRecord {
            line: 2,
            ..
        })
    ));
}

#[test]
fn rejects_inconsistent_record() {
    let input = "{\"format_version\":1,\"processed\":3,\"passed\":2,\"failed\":0,\"success_ratio\":0.6666666666666666}\n";

    assert!(matches!(
        ManifestAuditBatchImporter::import_jsonl(input),
        Err(ManifestAuditBatchImportError::InvalidRecord {
            line: 1,
            ..
        })
    ));
}

#[test]
fn rejects_unsupported_version() {
    let input = "{\"format_version\":9,\"processed\":1,\"passed\":1,\"failed\":0,\"success_ratio\":1.0}\n";

    assert!(matches!(
        ManifestAuditBatchImporter::import_jsonl(input),
        Err(ManifestAuditBatchImportError::InvalidRecord {
            line: 1,
            ..
        })
    ));
}
