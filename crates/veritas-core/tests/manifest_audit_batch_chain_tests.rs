use veritas_core::manifest_audit_batch::{
    ManifestAuditBatchProcessor,
    ManifestAuditOutcome,
};
use veritas_core::manifest_audit_batch_chain::{
    ManifestAuditBatchChain,
    ManifestAuditBatchChainError,
};

fn report(passed: bool) -> veritas_core::manifest_audit_batch::ManifestAuditBatchReport {
    let outcome = if passed {
        ManifestAuditOutcome::Passed
    } else {
        ManifestAuditOutcome::Failed
    };

    ManifestAuditBatchProcessor::process([outcome]).unwrap()
}

#[test]
fn appends_entries_in_order() {
    let mut chain = ManifestAuditBatchChain::new();

    chain.append(&report(true)).unwrap();
    chain.append(&report(false)).unwrap();

    assert_eq!(chain.len(), 2);
    assert_eq!(chain.entries()[0].index, 0);
    assert_eq!(chain.entries()[1].index, 1);
    assert!(chain.validate().is_ok());
}

#[test]
fn links_each_entry_to_its_predecessor() {
    let mut chain = ManifestAuditBatchChain::new();

    chain.append(&report(true)).unwrap();
    chain.append(&report(false)).unwrap();

    assert_eq!(chain.entries()[0].previous_digest, None);
    assert_eq!(
        chain.entries()[1].previous_digest.as_deref(),
        Some(chain.entries()[0].chain_digest.as_str())
    );
}

#[test]
fn validates_empty_chain() {
    let chain = ManifestAuditBatchChain::new();

    assert!(chain.is_empty());
    assert!(chain.validate().is_ok());
}

#[test]
fn detects_modified_report_digest() {
    let mut chain = ManifestAuditBatchChain::new();
    chain.append(&report(true)).unwrap();

    chain.entries_mut_for_test()[0].report_digest = "0".repeat(64);

    assert_eq!(
        chain.validate(),
        Err(ManifestAuditBatchChainError::InvalidChain { index: 0 })
    );
}

#[test]
fn detects_modified_chain_digest() {
    let mut chain = ManifestAuditBatchChain::new();
    chain.append(&report(true)).unwrap();

    chain.entries_mut_for_test()[0].chain_digest = "0".repeat(64);

    assert_eq!(
        chain.validate(),
        Err(ManifestAuditBatchChainError::InvalidChain { index: 0 })
    );
}
