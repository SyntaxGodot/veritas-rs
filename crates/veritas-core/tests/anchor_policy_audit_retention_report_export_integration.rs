use veritas_core::anchor_policy_audit_retention::{
    AnchorPolicyAuditRetentionPolicy,
};
use veritas_core::anchor_policy_audit_retention_evaluator::{
    AnchorPolicyAuditRetentionEvaluator,
};
use veritas_core::anchor_policy_audit_retention_registry::{
    AnchorPolicyAuditRetentionRegistry,
};
use veritas_core::anchor_policy_audit_retention_report::{
    AnchorPolicyAuditRetentionReport,
};
use veritas_core::anchor_policy_audit_retention_report_export::{
    AnchorPolicyAuditRetentionReportExport,
    RetentionReportExportError,
};

fn create_report() -> AnchorPolicyAuditRetentionReport {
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
        .expect("registration succeeds");

    let record = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "archive-001",
        10_000,
        10_600,
        true,
    )
    .expect("evaluation succeeds");

    AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds")
}

#[test]
fn export_creation_preserves_report() {
    let report = create_report();

    let export = AnchorPolicyAuditRetentionReportExport::create(
        report.clone(),
        30_000,
    )
    .expect("export creation succeeds");

    assert_eq!(export.version(), 1);
    assert_eq!(export.exported_at_unix_ms(), 30_000);
    assert_eq!(export.report(), &report);
    assert!(export.validate().is_ok());
}

#[test]
fn export_generates_integrity_hash() {
    let export = AnchorPolicyAuditRetentionReportExport::create(
        create_report(),
        30_000,
    )
    .expect("export creation succeeds");

    assert_eq!(export.integrity_hash().len(), 64);
}

#[test]
fn export_json_round_trip_preserves_data() {
    let export = AnchorPolicyAuditRetentionReportExport::create(
        create_report(),
        30_000,
    )
    .expect("export creation succeeds");

    let json = export.to_json().expect("serialization succeeds");

    let restored = AnchorPolicyAuditRetentionReportExport::from_json(&json)
        .expect("deserialization succeeds");

    assert_eq!(restored, export);
    assert!(restored.validate().is_ok());
}

#[test]
fn zero_export_timestamp_is_rejected() {
    let result = AnchorPolicyAuditRetentionReportExport::create(
        create_report(),
        0,
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportExportError::InvalidTimestamp
    );
}

#[test]
fn modified_export_timestamp_fails_integrity_validation() {
    let export = AnchorPolicyAuditRetentionReportExport::create(
        create_report(),
        30_000,
    )
    .expect("export creation succeeds");

    let mut json: serde_json::Value =
        serde_json::from_str(
            &export.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["exported_at_unix_ms"] = serde_json::json!(40_000);

    let modified_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        AnchorPolicyAuditRetentionReportExport::from_json(&modified_json)
            .unwrap_err(),
        RetentionReportExportError::IntegrityMismatch
    );
}

#[test]
fn modified_export_hash_is_rejected() {
    let export = AnchorPolicyAuditRetentionReportExport::create(
        create_report(),
        30_000,
    )
    .expect("export creation succeeds");

    let mut json: serde_json::Value =
        serde_json::from_str(
            &export.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["integrity_hash"] = serde_json::json!("invalid-hash");

    let modified_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        AnchorPolicyAuditRetentionReportExport::from_json(&modified_json)
            .unwrap_err(),
        RetentionReportExportError::IntegrityMismatch
    );
}

#[test]
fn invalid_json_is_rejected() {
    let result = AnchorPolicyAuditRetentionReportExport::from_json(
        "{ invalid json",
    );

    assert!(matches!(
        result,
        Err(RetentionReportExportError::Serialization(_))
    ));
}

#[test]
fn exported_json_contains_required_fields() {
    let export = AnchorPolicyAuditRetentionReportExport::create(
        create_report(),
        30_000,
    )
    .expect("export creation succeeds");

    let json = export.to_json().expect("serialization succeeds");

    assert!(json.contains("\"version\""));
    assert!(json.contains("\"exported_at_unix_ms\""));
    assert!(json.contains("\"report\""));
    assert!(json.contains("\"integrity_hash\""));
}
