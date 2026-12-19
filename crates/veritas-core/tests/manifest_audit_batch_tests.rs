use veritas_core::manifest_audit_batch::{
    ManifestAuditBatchProcessor,
    ManifestAuditOutcome,
};

#[test]
fn processes_mixed_outcomes() {
    let report = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Failed,
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Passed,
    ])
    .unwrap();

    assert_eq!(report.processed, 4);
    assert_eq!(report.metrics.passed, 3);
    assert_eq!(report.metrics.failed, 1);
    assert_eq!(report.metrics.success_ratio, Some(0.75));
}

#[test]
fn processes_all_successful_outcomes() {
    let report = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Passed,
    ])
    .unwrap();

    assert_eq!(report.processed, 2);
    assert!(report.metrics.is_fully_successful());
}

#[test]
fn processes_all_failed_outcomes() {
    let report = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Failed,
        ManifestAuditOutcome::Failed,
    ])
    .unwrap();

    assert_eq!(report.processed, 2);
    assert_eq!(report.metrics.passed, 0);
    assert_eq!(report.metrics.failed, 2);
    assert_eq!(report.metrics.success_ratio, Some(0.0));
}

#[test]
fn handles_empty_batch() {
    let report =
        ManifestAuditBatchProcessor::process([]).unwrap();

    assert_eq!(report.processed, 0);
    assert!(report.metrics.is_empty());
    assert_eq!(report.metrics.success_ratio, None);
}

#[test]
fn produces_deterministic_results() {
    let outcomes = [
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Failed,
        ManifestAuditOutcome::Passed,
    ];

    let first =
        ManifestAuditBatchProcessor::process(outcomes).unwrap();
    let second =
        ManifestAuditBatchProcessor::process(outcomes).unwrap();

    assert_eq!(first, second);
}
