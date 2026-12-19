use veritas_core::manifest_audit_metrics::{
    ManifestAuditMetrics,
    ManifestAuditMetricsError,
};

#[test]
fn calculates_success_and_failure_ratios() {
    let metrics = ManifestAuditMetrics::new(20, 15, 5).unwrap();

    assert_eq!(metrics.total, 20);
    assert_eq!(metrics.passed, 15);
    assert_eq!(metrics.failed, 5);
    assert_eq!(metrics.success_ratio, Some(0.75));
    assert_eq!(metrics.failure_ratio(), Some(0.25));
}

#[test]
fn represents_empty_audit_without_division_by_zero() {
    let metrics = ManifestAuditMetrics::new(0, 0, 0).unwrap();

    assert!(metrics.is_empty());
    assert_eq!(metrics.success_ratio, None);
    assert_eq!(metrics.failure_ratio(), None);
}

#[test]
fn rejects_counts_that_do_not_match_total() {
    let result = ManifestAuditMetrics::new(10, 6, 3);

    assert!(matches!(
        result,
        Err(ManifestAuditMetricsError::InconsistentCounts {
            total: 10,
            passed: 6,
            failed: 3,
        })
    ));
}

#[test]
fn rejects_counter_overflow() {
    let result = ManifestAuditMetrics::new(usize::MAX, usize::MAX, 1);

    assert!(matches!(
        result,
        Err(ManifestAuditMetricsError::InconsistentCounts { .. })
    ));
}

#[test]
fn recognizes_complete_success() {
    let metrics = ManifestAuditMetrics::new(7, 7, 0).unwrap();

    assert!(metrics.is_fully_successful());
    assert!(!metrics.has_failures());
}

#[test]
fn recognizes_partial_failure() {
    let metrics = ManifestAuditMetrics::new(7, 5, 2).unwrap();

    assert!(!metrics.is_fully_successful());
    assert!(metrics.has_failures());
}
