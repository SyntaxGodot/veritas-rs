use veritas_core::manifest_audit_metrics_collector::{
    ManifestAuditMetricsCollector,
};

#[test]
fn records_successful_and_failed_results() {
    let mut collector = ManifestAuditMetricsCollector::new();

    collector.record_pass().unwrap();
    collector.record_pass().unwrap();
    collector.record_failure().unwrap();

    assert_eq!(collector.passed(), 2);
    assert_eq!(collector.failed(), 1);
    assert_eq!(collector.total().unwrap(), 3);
}

#[test]
fn creates_consistent_metrics_snapshot() {
    let mut collector = ManifestAuditMetricsCollector::new();

    collector.record_pass().unwrap();
    collector.record_pass().unwrap();
    collector.record_failure().unwrap();

    let metrics = collector.snapshot().unwrap();

    assert_eq!(metrics.total, 3);
    assert_eq!(metrics.passed, 2);
    assert_eq!(metrics.failed, 1);
    assert_eq!(metrics.success_ratio, Some(2.0 / 3.0));
}

#[test]
fn empty_collector_produces_empty_metrics() {
    let collector = ManifestAuditMetricsCollector::new();
    let metrics = collector.snapshot().unwrap();

    assert!(metrics.is_empty());
    assert_eq!(metrics.success_ratio, None);
}

#[test]
fn reset_clears_all_counters() {
    let mut collector = ManifestAuditMetricsCollector::new();

    collector.record_pass().unwrap();
    collector.record_failure().unwrap();
    collector.reset();

    assert_eq!(collector.passed(), 0);
    assert_eq!(collector.failed(), 0);
    assert_eq!(collector.total().unwrap(), 0);
    assert!(collector.snapshot().unwrap().is_empty());
}

#[test]
fn can_record_results_after_reset() {
    let mut collector = ManifestAuditMetricsCollector::new();

    collector.record_pass().unwrap();
    collector.reset();
    collector.record_failure().unwrap();

    let metrics = collector.snapshot().unwrap();

    assert_eq!(metrics.total, 1);
    assert_eq!(metrics.passed, 0);
    assert_eq!(metrics.failed, 1);
}
