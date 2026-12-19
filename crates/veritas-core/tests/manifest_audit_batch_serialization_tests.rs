use veritas_core::manifest_audit_batch::{
    ManifestAuditBatchProcessor,
    ManifestAuditOutcome,
};
use veritas_core::manifest_audit_batch_serialization::{
    ManifestAuditBatchDocument,
    ManifestAuditBatchSerializationError,
};

#[test]
fn round_trips_a_batch_report() {
    let report = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Failed,
    ])
    .unwrap();

    let document = ManifestAuditBatchDocument::from_report(&report);
    let json = document.to_json().unwrap();
    let decoded = ManifestAuditBatchDocument::from_json(&json).unwrap();
    let restored = decoded.into_report().unwrap();

    assert_eq!(restored, report);
}

#[test]
fn round_trips_empty_batch() {
    let report = ManifestAuditBatchProcessor::process([]).unwrap();
    let document = ManifestAuditBatchDocument::from_report(&report);

    let restored = ManifestAuditBatchDocument::from_json(
        &document.to_json().unwrap(),
    )
    .unwrap()
    .into_report()
    .unwrap();

    assert_eq!(restored, report);
}

#[test]
fn rejects_malformed_json() {
    let result = ManifestAuditBatchDocument::from_json("{invalid");

    assert!(matches!(
        result,
        Err(ManifestAuditBatchSerializationError::Json(_))
    ));
}

#[test]
fn rejects_unsupported_format_version() {
    let document = ManifestAuditBatchDocument {
        format_version: 99,
        processed: 1,
        passed: 1,
        failed: 0,
        success_ratio: Some(1.0),
    };

    assert_eq!(
        document.into_report(),
        Err(ManifestAuditBatchSerializationError::UnsupportedVersion(99))
    );
}

#[test]
fn rejects_inconsistent_counters() {
    let document = ManifestAuditBatchDocument {
        format_version: 1,
        processed: 4,
        passed: 2,
        failed: 1,
        success_ratio: Some(2.0 / 4.0),
    };

    assert_eq!(
        document.into_report(),
        Err(ManifestAuditBatchSerializationError::InvalidMetrics)
    );
}

#[test]
fn rejects_incorrect_success_ratio() {
    let document = ManifestAuditBatchDocument {
        format_version: 1,
        processed: 4,
        passed: 3,
        failed: 1,
        success_ratio: Some(0.5),
    };

    assert_eq!(
        document.into_report(),
        Err(ManifestAuditBatchSerializationError::InvalidMetrics)
    );
}
