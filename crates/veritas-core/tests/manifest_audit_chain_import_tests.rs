use veritas_core::manifest_audit_batch::ManifestAuditBatchProcessor;
use veritas_core::manifest_audit_batch_chain::{
    ManifestAuditBatchChain,
    ManifestAuditBatchChainEntry,
};

#[test]
fn imported_chain_preserves_valid_entries() {
    let mut original = ManifestAuditBatchChain::new();

    let reports = ManifestAuditBatchProcessor::process([
        true, false, true,
    ])
    .expect("batch processing should succeed");

    original.append(&reports).expect("append should succeed");

    let imported =
        ManifestAuditBatchChain::from_entries(original.entries().to_vec());

    assert!(imported.validate().is_ok());
    assert_eq!(imported.len(), original.len());
}

#[test]
fn imported_empty_chain_is_valid() {
    let imported = ManifestAuditBatchChain::from_entries(Vec::new());

    assert!(imported.validate().is_ok());
    assert!(imported.is_empty());
}

#[test]
fn imported_chain_rejects_modified_report_digest() {
    let mut original = ManifestAuditBatchChain::new();

    let report = ManifestAuditBatchProcessor::process([true])
        .expect("batch processing should succeed");

    original.append(&report).expect("append should succeed");

    let mut entries = original.entries().to_vec();
    entries[0].report_digest = "invalid-report-digest".to_string();

    let imported = ManifestAuditBatchChain::from_entries(entries);

    assert!(imported.validate().is_err());
}

#[test]
fn imported_chain_rejects_modified_chain_digest() {
    let mut original = ManifestAuditBatchChain::new();

    let report = ManifestAuditBatchProcessor::process([true])
        .expect("batch processing should succeed");

    original.append(&report).expect("append should succeed");

    let mut entries = original.entries().to_vec();
    entries[0].chain_digest = "invalid-chain-digest".to_string();

    let imported = ManifestAuditBatchChain::from_entries(entries);

    assert!(imported.validate().is_err());
}

#[test]
fn imported_chain_rejects_broken_index_sequence() {
    let entry = ManifestAuditBatchChainEntry {
        index: 7,
        previous_digest: None,
        report_digest: "a".repeat(64),
        chain_digest: "b".repeat(64),
    };

    let imported = ManifestAuditBatchChain::from_entries(vec![entry]);

    assert!(imported.validate().is_err());
}
