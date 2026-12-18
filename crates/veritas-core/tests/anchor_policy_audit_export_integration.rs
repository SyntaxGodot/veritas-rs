use veritas_core::anchor_policy::AnchorPolicyDecision;
use veritas_core::anchor_policy_audit::{
    AnchorPolicyAuditLog,
    AnchorPolicyAuditOutcome,
};
use veritas_core::anchor_policy_audit_export::{
    AnchorPolicyAuditExport,
    AnchorPolicyAuditExportError,
    AUDIT_EXPORT_VERSION,
};
use veritas_core::anchor_policy_evaluator::AnchorPolicyEvaluation;

fn create_log() -> AnchorPolicyAuditLog {
    let mut log = AnchorPolicyAuditLog::new();

    let first = AnchorPolicyEvaluation::new(
        "production",
        1,
        AnchorPolicyDecision::Accepted,
    );

    let second = AnchorPolicyEvaluation::new(
        "research",
        2,
        AnchorPolicyDecision::Accepted,
    );

    log.append(&first, 1000).unwrap();
    log.append(&second, 2000).unwrap();

    log
}

fn create_export() -> AnchorPolicyAuditExport {
    let log = create_log();

    AnchorPolicyAuditExport::from_events(
        log.events(),
        3000,
    )
    .unwrap()
}

#[test]
fn creates_export_from_audit_events() {
    let export = create_export();

    assert_eq!(export.version(), AUDIT_EXPORT_VERSION);
    assert_eq!(export.len(), 2);
    assert_eq!(export.exported_at_unix_ms(), 3000);
    assert!(export.validate().is_ok());
}

#[test]
fn preserves_event_sequence() {
    let export = create_export();

    assert_eq!(export.events()[0].sequence(), 1);
    assert_eq!(export.events()[1].sequence(), 2);
}

#[test]
fn preserves_policy_metadata() {
    let export = create_export();

    assert_eq!(export.events()[0].policy_name(), "production");
    assert_eq!(export.events()[0].policy_revision(), 1);

    assert_eq!(export.events()[1].policy_name(), "research");
    assert_eq!(export.events()[1].policy_revision(), 2);
}

#[test]
fn preserves_accepted_outcomes() {
    let export = create_export();

    for event in export.events() {
        assert_eq!(
            event.outcome(),
            &AnchorPolicyAuditOutcome::Accepted
        );

        assert!(event.rejection().is_none());
    }
}

#[test]
fn preserves_recorded_timestamps() {
    let export = create_export();

    assert_eq!(
        export.events()[0].recorded_at_unix_ms(),
        1000
    );

    assert_eq!(
        export.events()[1].recorded_at_unix_ms(),
        2000
    );
}

#[test]
fn generates_non_empty_integrity_hash() {
    let export = create_export();

    assert!(!export.integrity_hash().is_empty());
    assert_eq!(export.integrity_hash().len(), 64);
}

#[test]
fn serializes_export_to_json() {
    let export = create_export();

    let json = export.to_json().unwrap();

    assert!(json.contains("\"version\""));
    assert!(json.contains("\"integrity_hash\""));
    assert!(json.contains("\"events\""));
}

#[test]
fn deserializes_valid_json_export() {
    let export = create_export();

    let json = export.to_json().unwrap();

    let restored = AnchorPolicyAuditExport::from_json(&json).unwrap();

    assert_eq!(restored, export);
    assert!(restored.validate().is_ok());
}

#[test]
fn rejects_modified_export_payload() {
    let export = create_export();

    let json = export.to_json().unwrap();

    let modified = json.replace(
        "\"exported_at_unix_ms\": 3000",
        "\"exported_at_unix_ms\": 4000",
    );

    assert_ne!(modified, json);

    let result = AnchorPolicyAuditExport::from_json(&modified);

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditExportError::IntegrityMismatch)
    ));
}

#[test]
fn rejects_modified_integrity_hash() {
    let export = create_export();

    let json = export.to_json().unwrap();

    let modified = json.replace(
        export.integrity_hash(),
        &"0".repeat(64),
    );

    let result = AnchorPolicyAuditExport::from_json(&modified);

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditExportError::IntegrityMismatch)
    ));
}

#[test]
fn rejects_empty_export() {
    let result = AnchorPolicyAuditExport::from_events(
        &[],
        3000,
    );

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditExportError::EmptyExport)
    ));
}

#[test]
fn rejects_invalid_json() {
    let result = AnchorPolicyAuditExport::from_json(
        "{ invalid json }",
    );

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditExportError::Deserialization(_))
    ));
}

#[test]
fn export_is_deterministic_for_identical_input() {
    let log = create_log();

    let first = AnchorPolicyAuditExport::from_events(
        log.events(),
        3000,
    )
    .unwrap();

    let second = AnchorPolicyAuditExport::from_events(
        log.events(),
        3000,
    )
    .unwrap();

    assert_eq!(
        first.integrity_hash(),
        second.integrity_hash()
    );
}
