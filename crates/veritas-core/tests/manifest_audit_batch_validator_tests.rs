use veritas_core::manifest_audit_batch::{
    ManifestAuditBatchReport,
    ManifestAuditBatchProcessor,
    ManifestAuditOutcome,
};
use veritas_core::manifest_audit_batch_validator::{
    ManifestAuditBatchValidationError,
    ManifestAuditBatchValidator,
};
use veritas_core::manifest_audit_metrics::ManifestAuditMetrics;

#[test]
fn accepts_valid_batch_report() {
    let report = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Failed,
    ])
    .unwrap();

    assert_eq!(ManifestAuditBatchValidator::validate(&report), Ok(()));
}

#[test]
fn accepts_empty_batch_report() {
    let report = ManifestAuditBatchProcessor::process([]).unwrap();

    assert_eq!(ManifestAuditBatchValidator::validate(&report), Ok(()));
}

#[test]
fn rejects_processed_count_mismatch() {
    let report = ManifestAuditBatchReport {
        processed: 4,
        metrics: ManifestAuditMetrics::new(3, 2, 1).unwrap(),
    };

    assert!(matches!(
        ManifestAuditBatchValidator::validate(&report),
        Err(ManifestAuditBatchValidationError::ProcessedCountMismatch {
            processed: 4,
            total: 3,
        })
    ));
}

#[test]
fn rejects_inconsistent_counters() {
    let report = ManifestAuditBatchReport {
        processed: 5,
        metrics: ManifestAuditMetrics {
            total: 5,
            passed: 3,
            failed: 1,
            success_ratio: Some(0.6),
        },
    };

    assert!(matches!(
        ManifestAuditBatchValidator::validate(&report),
        Err(ManifestAuditBatchValidationError::InconsistentCounters { .. })
    ));
}

#[test]
fn rejects_incorrect_success_ratio() {
    let report = ManifestAuditBatchReport {
        processed: 4,
        metrics: ManifestAuditMetrics {
            total: 4,
            passed: 3,
            failed: 1,
            success_ratio: Some(0.5),
        },
    };

    assert_eq!(
        ManifestAuditBatchValidator::validate(&report),
        Err(ManifestAuditBatchValidationError::SuccessRatioMismatch)
    );
}
