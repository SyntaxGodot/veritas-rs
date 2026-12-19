use veritas_core::manifest_audit_chain_summary::{
    ManifestAuditChainSummary,
    ManifestAuditChainSummaryBuilder,
    ManifestAuditChainSummaryError,
    MANIFEST_AUDIT_CHAIN_SUMMARY_VERSION,
};
use veritas_core::manifest_audit_chain_verifier::{
    ManifestAuditChainVerificationReport,
};

#[test]
fn summary_is_created_from_verification_report() {
    let report = ManifestAuditChainVerificationReport {
        verified_entries: 12,
        valid: true,
    };

    let summary = ManifestAuditChainSummaryBuilder::build(&report);

    assert_eq!(summary.version, MANIFEST_AUDIT_CHAIN_SUMMARY_VERSION);
    assert_eq!(summary.verified_entries, 12);
    assert!(summary.valid);
    assert!(ManifestAuditChainSummaryBuilder::verify(&summary).is_ok());
}

#[test]
fn identical_reports_produce_identical_summaries() {
    let report = ManifestAuditChainVerificationReport {
        verified_entries: 5,
        valid: true,
    };

    let first = ManifestAuditChainSummaryBuilder::build(&report);
    let second = ManifestAuditChainSummaryBuilder::build(&report);

    assert_eq!(first.digest, second.digest);
}

#[test]
fn modified_summary_is_rejected() {
    let report = ManifestAuditChainVerificationReport {
        verified_entries: 3,
        valid: true,
    };

    let mut summary = ManifestAuditChainSummaryBuilder::build(&report);
    summary.verified_entries = 99;

    assert!(matches!(
        ManifestAuditChainSummaryBuilder::verify(&summary),
        Err(ManifestAuditChainSummaryError::DigestMismatch)
    ));
}

#[test]
fn unsupported_version_is_rejected() {
    let mut summary = ManifestAuditChainSummaryBuilder::build(
        &ManifestAuditChainVerificationReport {
            verified_entries: 1,
            valid: true,
        },
    );

    summary.version = 999;

    assert!(matches!(
        ManifestAuditChainSummaryBuilder::verify(&summary),
        Err(ManifestAuditChainSummaryError::UnsupportedVersion(999))
    ));
}

#[test]
fn invalid_verification_report_is_preserved() {
    let report = ManifestAuditChainVerificationReport {
        verified_entries: 4,
        valid: false,
    };

    let summary = ManifestAuditChainSummaryBuilder::build(&report);

    assert!(!summary.valid);
    assert!(ManifestAuditChainSummaryBuilder::verify(&summary).is_ok());
}

#[test]
fn empty_summary_is_valid() {
    let summary = ManifestAuditChainSummary {
        version: MANIFEST_AUDIT_CHAIN_SUMMARY_VERSION,
        verified_entries: 0,
        valid: true,
        digest: String::new(),
    };

    let rebuilt = ManifestAuditChainSummaryBuilder::build(
        &ManifestAuditChainVerificationReport {
            verified_entries: 0,
            valid: true,
        },
    );

    assert_eq!(summary.verified_entries, rebuilt.verified_entries);
    assert!(ManifestAuditChainSummaryBuilder::verify(&rebuilt).is_ok());
}
