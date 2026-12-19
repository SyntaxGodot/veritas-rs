use veritas_core::manifest_audit_batch::{
    ManifestAuditBatchProcessor,
    ManifestAuditOutcome,
};
use veritas_core::manifest_audit_batch_integrity::{
    ManifestAuditBatchFingerprint,
    ManifestAuditBatchIntegrity,
    ManifestAuditBatchIntegrityError,
    MANIFEST_AUDIT_BATCH_INTEGRITY_VERSION,
};

fn sample_report() -> veritas_core::manifest_audit_batch::ManifestAuditBatchReport {
    ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Failed,
    ])
    .unwrap()
}

#[test]
fn generates_deterministic_fingerprint() {
    let report = sample_report();

    let first = ManifestAuditBatchIntegrity::fingerprint(&report).unwrap();
    let second = ManifestAuditBatchIntegrity::fingerprint(&report).unwrap();

    assert_eq!(first, second);
    assert_eq!(first.sha256.len(), 64);
    assert_eq!(first.version, MANIFEST_AUDIT_BATCH_INTEGRITY_VERSION);
}

#[test]
fn verifies_unchanged_report() {
    let report = sample_report();
    let fingerprint = ManifestAuditBatchIntegrity::fingerprint(&report).unwrap();

    assert_eq!(
        ManifestAuditBatchIntegrity::verify(&report, &fingerprint),
        Ok(true)
    );
}

#[test]
fn detects_modified_report() {
    let report = sample_report();
    let fingerprint = ManifestAuditBatchIntegrity::fingerprint(&report).unwrap();

    let modified = ManifestAuditBatchProcessor::process([
        ManifestAuditOutcome::Passed,
        ManifestAuditOutcome::Failed,
        ManifestAuditOutcome::Failed,
    ])
    .unwrap();

    assert_eq!(
        ManifestAuditBatchIntegrity::verify(&modified, &fingerprint),
        Ok(false)
    );
}

#[test]
fn rejects_invalid_digest() {
    let report = sample_report();

    let fingerprint = ManifestAuditBatchFingerprint {
        version: MANIFEST_AUDIT_BATCH_INTEGRITY_VERSION,
        sha256: "not-a-sha256-digest".to_owned(),
        content_length: 10,
    };

    assert_eq!(
        ManifestAuditBatchIntegrity::verify(&report, &fingerprint),
        Err(ManifestAuditBatchIntegrityError::InvalidDigest)
    );
}

#[test]
fn rejects_unsupported_fingerprint_version() {
    let report = sample_report();

    let fingerprint = ManifestAuditBatchFingerprint {
        version: 99,
        sha256: "a".repeat(64),
        content_length: 10,
    };

    assert_eq!(
        ManifestAuditBatchIntegrity::verify(&report, &fingerprint),
        Ok(false)
    );
}

#[test]
fn detects_content_length_mismatch() {
    let report = sample_report();
    let mut fingerprint =
        ManifestAuditBatchIntegrity::fingerprint(&report).unwrap();

    fingerprint.content_length += 1;

    assert_eq!(
        ManifestAuditBatchIntegrity::verify(&report, &fingerprint),
        Ok(false)
    );
}
