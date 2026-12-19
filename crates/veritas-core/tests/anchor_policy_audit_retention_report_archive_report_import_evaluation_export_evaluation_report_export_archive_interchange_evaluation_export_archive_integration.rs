#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive::{
    EvaluationExportArchiveError,
    EvaluationExportRegistrySnapshot,
    RetentionArchiveInterchangeEvaluationExportArchive,
    RETENTION_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_ARCHIVE_VERSION,
};

use serde_json::json;

fn valid_snapshot() -> EvaluationExportRegistrySnapshot {
    serde_json::from_value(json!({
        "version": 1,
        "evaluated_at_unix_ms": 1_800_000_000_000_u64,
        "total_stores": 1,
        "valid_stores": 1,
        "invalid_stores": 0,
        "total_exports": 2,
        "store_evaluations": [
            {
                "registry_name": "primary",
                "revision": 1,
                "export_count": 2,
                "valid": true,
                "error": null
            }
        ]
    }))
    .expect("snapshot fixture should deserialize")
}

#[test]
fn creates_archive_from_valid_snapshot() {
    let archive = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        "archive-001",
        1_800_000_000_100,
        valid_snapshot(),
    )
    .expect("valid snapshot should produce an archive");

    assert_eq!(
        archive.version(),
        RETENTION_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_ARCHIVE_VERSION
    );
    assert_eq!(archive.archive_id(), "archive-001");
    assert_eq!(archive.archived_at_unix_ms(), 1_800_000_000_100);
    assert_eq!(archive.snapshot().total_stores(), 1);
    assert_eq!(archive.snapshot().valid_stores(), 1);
    assert_eq!(archive.snapshot().total_exports(), 2);
    assert!(archive.validate().is_ok());
}

#[test]
fn rejects_empty_archive_identifier() {
    let result = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        " ",
        100,
        valid_snapshot(),
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveError::EmptyArchiveId)
    ));
}

#[test]
fn serializes_archive_to_json() {
    let archive = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        "archive-json",
        200,
        valid_snapshot(),
    )
    .unwrap();

    let json = archive.to_json().expect("JSON serialization should work");

    assert!(json.contains("archive-json"));
    assert!(json.contains("primary"));
}

#[test]
fn serializes_archive_to_pretty_json() {
    let archive = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        "archive-pretty",
        300,
        valid_snapshot(),
    )
    .unwrap();

    let json = archive
        .to_pretty_json()
        .expect("pretty JSON serialization should work");

    assert!(json.contains('\n'));
    assert!(json.contains("archive-pretty"));
}

#[test]
fn deserializes_and_validates_archive_json() {
    let archive = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        "archive-roundtrip",
        400,
        valid_snapshot(),
    )
    .unwrap();

    let json = archive.to_json().unwrap();

    let restored =
        RetentionArchiveInterchangeEvaluationExportArchive::from_json(&json)
            .expect("serialized archive should deserialize");

    assert_eq!(restored, archive);
    assert!(restored.validate().is_ok());
}

#[test]
fn rejects_malformed_json() {
    let result =
        RetentionArchiveInterchangeEvaluationExportArchive::from_json("{ invalid json");

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveError::Serialization(_))
    ));
}

#[test]
fn rejects_inconsistent_snapshot_totals() {
    let snapshot: EvaluationExportRegistrySnapshot = serde_json::from_value(json!({
        "version": 1,
        "evaluated_at_unix_ms": 500,
        "total_stores": 2,
        "valid_stores": 1,
        "invalid_stores": 0,
        "total_exports": 0,
        "store_evaluations": []
    }))
    .unwrap();

    let result = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        "invalid-snapshot",
        500,
        snapshot,
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveError::InconsistentSnapshot)
    ));
}

#[test]
fn rejects_invalid_archived_store_metadata() {
    let snapshot: EvaluationExportRegistrySnapshot = serde_json::from_value(json!({
        "version": 1,
        "evaluated_at_unix_ms": 600,
        "total_stores": 1,
        "valid_stores": 1,
        "invalid_stores": 0,
        "total_exports": 0,
        "store_evaluations": [
            {
                "registry_name": "",
                "revision": 1,
                "export_count": 0,
                "valid": true,
                "error": null
            }
        ]
    }))
    .unwrap();

    let result = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        "invalid-store",
        600,
        snapshot,
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveError::EmptyRegistryName)
    ));
}

#[test]
fn rejects_unsupported_source_snapshot_version() {
    let snapshot: EvaluationExportRegistrySnapshot = serde_json::from_value(json!({
        "version": 0,
        "evaluated_at_unix_ms": 700,
        "total_stores": 0,
        "valid_stores": 0,
        "invalid_stores": 0,
        "total_exports": 0,
        "store_evaluations": []
    }))
    .unwrap();

    let result = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        "unsupported-source",
        700,
        snapshot,
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveError::UnsupportedSourceVersion(0))
    ));
}
