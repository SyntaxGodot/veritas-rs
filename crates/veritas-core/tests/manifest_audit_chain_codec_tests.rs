use veritas_core::manifest_audit_batch::ManifestAuditBatchProcessor;
use veritas_core::manifest_audit_batch_chain::ManifestAuditBatchChain;
use veritas_core::manifest_audit_chain_codec::{
    ManifestAuditChainCodec,
    ManifestAuditChainCodecError,
};

#[test]
fn codec_round_trip_preserves_chain() {
    let mut chain = ManifestAuditBatchChain::new();

    let report = ManifestAuditBatchProcessor::process([true, false])
        .expect("processing should succeed");

    chain.append(&report).expect("append should succeed");

    let json = ManifestAuditChainCodec::encode(&chain)
        .expect("encoding should succeed");

    let decoded = ManifestAuditChainCodec::decode(&json)
        .expect("decoding should succeed");

    assert_eq!(decoded.entries(), chain.entries());
    assert!(decoded.validate().is_ok());
}

#[test]
fn codec_round_trips_empty_chain() {
    let chain = ManifestAuditBatchChain::new();

    let json = ManifestAuditChainCodec::encode(&chain)
        .expect("encoding should succeed");

    let decoded = ManifestAuditChainCodec::decode(&json)
        .expect("decoding should succeed");

    assert!(decoded.is_empty());
}

#[test]
fn codec_rejects_malformed_json() {
    let result = ManifestAuditChainCodec::decode("{invalid");

    assert!(matches!(result, Err(ManifestAuditChainCodecError::Json(_))));
}

#[test]
fn codec_rejects_unsupported_version() {
    let json = r#"{"version":999,"entries":[]}"#;

    let result = ManifestAuditChainCodec::decode(json);

    assert!(matches!(
        result,
        Err(ManifestAuditChainCodecError::UnsupportedVersion(999))
    ));
}

#[test]
fn codec_rejects_tampered_chain() {
    let mut chain = ManifestAuditBatchChain::new();

    let report = ManifestAuditBatchProcessor::process([true])
        .expect("processing should succeed");

    chain.append(&report).expect("append should succeed");

    let mut document = ManifestAuditChainCodec::document(&chain);
    document.entries[0].chain_digest = "tampered".to_string();

    let json = serde_json::to_string(&document)
        .expect("serialization should succeed");

    assert!(matches!(
        ManifestAuditChainCodec::decode(&json),
        Err(ManifestAuditChainCodecError::InvalidChain(_))
    ));
}
