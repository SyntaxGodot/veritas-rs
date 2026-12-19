use veritas_core::manifest_audit_batch::ManifestAuditBatchProcessor;
use veritas_core::manifest_audit_batch_chain::ManifestAuditBatchChain;
use veritas_core::manifest_audit_chain_verifier::{
    ManifestAuditChainVerificationError,
    ManifestAuditChainVerifier,
};

#[test]
fn verifier_accepts_matching_reports() {
    let mut chain = ManifestAuditBatchChain::new();

    let first = ManifestAuditBatchProcessor::process([true, false])
        .expect("processing should succeed");
    let second = ManifestAuditBatchProcessor::process([true, true])
        .expect("processing should succeed");

    chain.append(&first).expect("append should succeed");
    chain.append(&second).expect("append should succeed");

    let reports = vec![first, second];

    let result = ManifestAuditChainVerifier::verify(&chain, &reports)
        .expect("verification should succeed");

    assert!(result.valid);
    assert_eq!(result.verified_entries, 2);
}

#[test]
fn verifier_rejects_modified_report() {
    let mut chain = ManifestAuditBatchChain::new();

    let original = ManifestAuditBatchProcessor::process([true])
        .expect("processing should succeed");
    chain.append(&original).expect("append should succeed");

    let modified = ManifestAuditBatchProcessor::process([false])
        .expect("processing should succeed");

    let result = ManifestAuditChainVerifier::verify(
        &chain,
        &[modified],
    );

    assert!(matches!(
        result,
        Err(ManifestAuditChainVerificationError::ReportMismatch {
            index: 0,
            ..
        })
    ));
}

#[test]
fn verifier_rejects_missing_reports() {
    let mut chain = ManifestAuditBatchChain::new();

    let report = ManifestAuditBatchProcessor::process([true])
        .expect("processing should succeed");
    chain.append(&report).expect("append should succeed");

    let result = ManifestAuditChainVerifier::verify(&chain, &[]);

    assert!(matches!(
        result,
        Err(ManifestAuditChainVerificationError::EntryCountMismatch {
            chain_entries: 1,
            reports: 0
        })
    ));
}

#[test]
fn verifier_accepts_empty_chain_and_reports() {
    let chain = ManifestAuditBatchChain::new();

    let result = ManifestAuditChainVerifier::verify(&chain, &[])
        .expect("empty verification should succeed");

    assert!(result.valid);
    assert_eq!(result.verified_entries, 0);
}
