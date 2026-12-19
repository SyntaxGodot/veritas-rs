use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_audit_report::{
    ArchiveManifestAuditStatus,
    EvaluationExportArchiveManifestAuditReport,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_verifier::{
    ArchiveManifestVerificationReport,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_audit_summary::{
    AuditSummaryError,
    EvaluationExportArchiveManifestAuditSummary,
};

fn verified(id: &str) -> ArchiveManifestVerificationReport {
    ArchiveManifestVerificationReport::verified(id)
}

fn failed(id: &str) -> ArchiveManifestVerificationReport {
    ArchiveManifestVerificationReport::failed(
        id,
        "Test verification failure",
    )
}

fn report(
    revision: u64,
    entries: Vec<ArchiveManifestVerificationReport>,
) -> EvaluationExportArchiveManifestAuditReport {
    EvaluationExportArchiveManifestAuditReport::from_reports(
        revision,
        entries,
    )
}

#[test]
fn summarizes_successful_audit() {
    let audit = report(
        12,
        vec![
            verified("archive-a"),
            verified("archive-b"),
        ],
    );

    let summary = EvaluationExportArchiveManifestAuditSummary::from_report(
        &audit,
    );

    assert_eq!(summary.total_manifests, 2);
    assert_eq!(summary.verified_manifests, 2);
    assert_eq!(summary.failed_manifests, 0);
    assert_eq!(summary.success_ratio, Some(1.0));
    assert_eq!(summary.status, ArchiveManifestAuditStatus::Passed);
    assert!(summary.is_successful());
    assert!(!summary.has_failures());
    assert!(summary.validate().is_ok());
}

#[test]
fn identifies_failed_archive_ids() {
    let audit = report(
        13,
        vec![
            verified("archive-a"),
            failed("archive-b"),
            failed("archive-c"),
        ],
    );

    let summary = EvaluationExportArchiveManifestAuditSummary::from_report(
        &audit,
    );

    assert_eq!(summary.failed_manifests, 2);
    assert_eq!(
        summary.failed_archive_ids,
        vec![
            "archive-b".to_owned(),
            "archive-c".to_owned(),
        ]
    );
    assert!(summary.has_failures());
    assert!(!summary.is_successful());
    assert!(summary.validate().is_ok());
}

#[test]
fn calculates_partial_success_ratio() {
    let audit = report(
        14,
        vec![
            verified("archive-a"),
            verified("archive-b"),
            failed("archive-c"),
            failed("archive-d"),
        ],
    );

    let summary = EvaluationExportArchiveManifestAuditSummary::from_report(
        &audit,
    );

    assert_eq!(summary.success_ratio, Some(0.5));
    assert_eq!(summary.verified_manifests, 2);
    assert_eq!(summary.failed_manifests, 2);
    assert!(summary.validate().is_ok());
}

#[test]
fn represents_empty_audit() {
    let audit = report(15, vec![]);

    let summary = EvaluationExportArchiveManifestAuditSummary::from_report(
        &audit,
    );

    assert_eq!(summary.total_manifests, 0);
    assert_eq!(summary.success_ratio, None);
    assert_eq!(summary.status, ArchiveManifestAuditStatus::Empty);
    assert!(summary.validate().is_ok());
}

#[test]
fn preserves_registry_revision() {
    let audit = report(
        987,
        vec![verified("archive-a")],
    );

    let summary = EvaluationExportArchiveManifestAuditSummary::from_report(
        &audit,
    );

    assert_eq!(summary.registry_revision, 987);
}

#[test]
fn rejects_inconsistent_counters() {
    let mut summary =
        EvaluationExportArchiveManifestAuditSummary::from_report(
            &report(1, vec![verified("archive-a")]),
        );

    summary.verified_manifests = 0;

    assert_eq!(
        summary.validate(),
        Err(AuditSummaryError::InconsistentCounters)
    );
}

#[test]
fn rejects_inconsistent_failure_identifiers() {
    let mut summary =
        EvaluationExportArchiveManifestAuditSummary::from_report(
            &report(1, vec![failed("archive-a")]),
        );

    summary.failed_archive_ids.clear();

    assert_eq!(
        summary.validate(),
        Err(AuditSummaryError::InconsistentFailureIdentifiers)
    );
}

#[test]
fn rejects_inconsistent_status() {
    let mut summary =
        EvaluationExportArchiveManifestAuditSummary::from_report(
            &report(1, vec![verified("archive-a")]),
        );

    summary.status = ArchiveManifestAuditStatus::Failed;

    assert_eq!(
        summary.validate(),
        Err(AuditSummaryError::InconsistentStatus)
    );
}

#[test]
fn rejects_unsupported_summary_version() {
    let mut summary =
        EvaluationExportArchiveManifestAuditSummary::from_report(
            &report(1, vec![verified("archive-a")]),
        );

    summary.version = u32::MAX;

    assert_eq!(
        summary.validate(),
        Err(AuditSummaryError::UnsupportedVersion(u32::MAX))
    );
}

#[test]
fn preserves_summary_format_version() {
    let summary =
        EvaluationExportArchiveManifestAuditSummary::from_report(
            &report(1, vec![]),
        );

    assert_eq!(summary.version, 1);
}
