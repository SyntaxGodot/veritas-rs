use veritas_core::anchor_policy_audit_retention::AnchorPolicyAuditRetentionPolicy;
use veritas_core::anchor_policy_audit_retention_evaluator::AnchorPolicyAuditRetentionEvaluator;
use veritas_core::anchor_policy_audit_retention_registry::AnchorPolicyAuditRetentionRegistry;
use veritas_core::anchor_policy_audit_retention_report::AnchorPolicyAuditRetentionReport;
use veritas_core::anchor_policy_audit_retention_report_export::AnchorPolicyAuditRetentionReportExport;
use veritas_core::anchor_policy_audit_retention_report_import::{
    AnchorPolicyAuditRetentionReportImport,
    RetentionReportImportError,
};

fn create_export() -> AnchorPolicyAuditRetentionReportExport {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    let policy = AnchorPolicyAuditRetentionPolicy::new(
        1_000,
        500,
        Some(5_000),
        true,
    )
    .expect("valid policy");

    registry
        .register("standard", policy)
        .expect("policy registration succeeds");

    let record = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "archive-001",
        10_000,
        10_600,
        true,
    )
    .expect("evaluation succeeds");

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    AnchorPolicyAuditRetentionReportExport::create(
        report,
        30_000,
    )
    .expect("export creation succeeds")
}

#[test]
fn imports_valid_export() {
    let export = create_export();

    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &export,
        40_000,
    )
    .expect("import succeeds");

    assert!(imported.validate().is_ok());
    assert_eq!(imported.version(), 1);
}

#[test]
fn preserves_source_integrity_hash() {
    let export = create_export();
    let expected_hash = export.integrity_hash().to_owned();

    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &export,
        40_000,
    )
    .expect("import succeeds");

    assert_eq!(imported.source_integrity_hash(), expected_hash);
}

#[test]
fn preserves_report_metadata() {
    let export = create_export();

    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &export,
        40_000,
    )
    .expect("import succeeds");

    assert_eq!(
        imported.report_generated_at_unix_ms(),
        export.report().generated_at_unix_ms()
    );

    assert_eq!(
        imported.report_record_count(),
        export.report().len()
    );
}

#[test]
fn records_import_timestamp() {
    let export = create_export();

    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &export,
        40_000,
    )
    .expect("import succeeds");

    assert_eq!(imported.imported_at_unix_ms(), 40_000);
}

#[test]
fn generates_import_integrity_hash() {
    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &create_export(),
        40_000,
    )
    .expect("import succeeds");

    assert_eq!(imported.import_hash().len(), 64);
}

#[test]
fn json_round_trip_preserves_import() {
    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &create_export(),
        40_000,
    )
    .expect("import succeeds");

    let json = imported.to_json().expect("serialization succeeds");

    let restored =
        AnchorPolicyAuditRetentionReportImport::from_json(&json)
            .expect("deserialization succeeds");

    assert_eq!(restored, imported);
    assert!(restored.validate().is_ok());
}

#[test]
fn rejects_zero_import_timestamp() {
    let result = AnchorPolicyAuditRetentionReportImport::import(
        &create_export(),
        0,
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportImportError::InvalidTimestamp
    );
}

#[test]
fn rejects_tampered_import_hash() {
    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &create_export(),
        40_000,
    )
    .expect("import succeeds");

    let mut json: serde_json::Value =
        serde_json::from_str(
            &imported.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["import_hash"] = serde_json::json!("tampered");

    let tampered_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        AnchorPolicyAuditRetentionReportImport::from_json(&tampered_json)
            .unwrap_err(),
        RetentionReportImportError::IntegrityMismatch
    );
}

#[test]
fn rejects_modified_import_timestamp() {
    let imported = AnchorPolicyAuditRetentionReportImport::import(
        &create_export(),
        40_000,
    )
    .expect("import succeeds");

    let mut json: serde_json::Value =
        serde_json::from_str(
            &imported.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["imported_at_unix_ms"] = serde_json::json!(50_000);

    let tampered_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        AnchorPolicyAuditRetentionReportImport::from_json(&tampered_json)
            .unwrap_err(),
        RetentionReportImportError::IntegrityMismatch
    );
}

#[test]
fn rejects_invalid_json() {
    let result =
        AnchorPolicyAuditRetentionReportImport::from_json("{ invalid");

    assert!(matches!(
        result,
        Err(RetentionReportImportError::Serialization(_))
    ));
}
