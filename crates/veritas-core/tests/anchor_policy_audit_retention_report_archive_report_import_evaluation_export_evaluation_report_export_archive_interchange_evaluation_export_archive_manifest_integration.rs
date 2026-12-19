use serde_json::{json, Value};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive::{
    RetentionArchiveInterchangeEvaluationExportArchive,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest::{
    ArchiveContentDigest,
    EvaluationExportArchiveManifest,
    EvaluationExportArchiveManifestError,
    EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERSION,
};

fn create_archive(
    archive_id: &str,
) -> RetentionArchiveInterchangeEvaluationExportArchive {
    let snapshot_value = json!({
        "version": 1,
        "created_at_unix_ms": 1_800_000_000_000_u64,
        "stores": []
    });

    let snapshot = serde_json::from_value(snapshot_value)
        .expect("snapshot JSON should deserialize");

    RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        archive_id,
        1_800_000_000_100,
        snapshot,
    )
    .expect("archive should be created")
}

fn manifest_json_with_digest(
    archive_id: &str,
    digest: &ArchiveContentDigest,
    content_length: u64,
) -> Value {
    json!({
        "version": EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERSION,
        "archive_id": archive_id,
        "archive_version": 1,
        "created_at_unix_ms": 1_800_000_000_100_u64,
        "content_length": content_length,
        "content_digest": {
            "algorithm": digest.algorithm,
            "value": digest.value
        }
    })
}

#[test]
fn creates_manifest_with_archive_metadata() {
    let archive = create_archive("archive-manifest-001");

    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    assert_eq!(
        manifest.version,
        EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERSION
    );
    assert_eq!(manifest.archive_id, "archive-manifest-001");
    assert_eq!(manifest.archive_version, 1);
    assert_eq!(manifest.created_at_unix_ms, 1_800_000_000_100);
    assert!(manifest.content_length > 0);
    assert_eq!(manifest.content_digest.algorithm, "SHA-256");
    assert_eq!(manifest.content_digest.value.len(), 64);
}

#[test]
fn verifies_original_archive_content() {
    let archive = create_archive("archive-manifest-002");
    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let content = archive.to_json()
        .expect("archive serialization should succeed");

    assert!(manifest.verify_content(content.as_bytes()).is_ok());
}

#[test]
fn rejects_same_length_modified_content() {
    let archive = create_archive("archive-manifest-003");
    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let original = archive.to_json()
        .expect("archive serialization should succeed");

    let modified = original.replace(
        "archive-manifest-003",
        "archive-manifest-004",
    );

    assert_eq!(original.len(), modified.len());

    let result = manifest.verify_content(modified.as_bytes());

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveManifestError::DigestMismatch)
    ));
}

#[test]
fn rejects_content_with_different_length() {
    let archive = create_archive("archive-manifest-005");
    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let original = archive.to_json()
        .expect("archive serialization should succeed");

    let mut modified = original.into_bytes();
    modified.push(b' ');

    let result = manifest.verify_content(&modified);

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveManifestError::ContentLengthMismatch {
            ..
        })
    ));
}

#[test]
fn supports_manifest_json_roundtrip() {
    let archive = create_archive("archive-manifest-006");
    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let serialized = manifest.to_json()
        .expect("manifest serialization should succeed");

    let restored = EvaluationExportArchiveManifest::from_json(&serialized)
        .expect("manifest deserialization should succeed");

    assert_eq!(restored.archive_id, manifest.archive_id);
    assert_eq!(restored.archive_version, manifest.archive_version);
    assert_eq!(restored.content_length, manifest.content_length);
    assert_eq!(
        restored.content_digest.value,
        manifest.content_digest.value
    );
}

#[test]
fn rejects_malformed_manifest_json() {
    let result = EvaluationExportArchiveManifest::from_json(
        r#"{"version": "not-a-number", "archive_id": "#,
    );

    assert!(result.is_err());
}

#[test]
fn rejects_unsupported_manifest_version() {
    let archive = create_archive("archive-manifest-007");
    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let mut value: Value = serde_json::from_str(
        &manifest.to_json().expect("serialization should succeed"),
    )
    .expect("manifest JSON should parse");

    value["version"] = json!(u32::MAX);

    let result = EvaluationExportArchiveManifest::from_json(
        &value.to_string(),
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveManifestError::UnsupportedManifestVersion(_))
    ));
}

#[test]
fn rejects_unsupported_digest_algorithm() {
    let archive = create_archive("archive-manifest-008");
    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let mut value: Value = serde_json::from_str(
        &manifest.to_json().expect("serialization should succeed"),
    )
    .expect("manifest JSON should parse");

    value["content_digest"]["algorithm"] = json!("MD5");

    let result = EvaluationExportArchiveManifest::from_json(
        &value.to_string(),
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveManifestError::UnsupportedDigestAlgorithm(_))
    ));
}

#[test]
fn rejects_invalid_digest_encoding() {
    let archive = create_archive("archive-manifest-009");
    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let mut value: Value = serde_json::from_str(
        &manifest.to_json().expect("serialization should succeed"),
    )
    .expect("manifest JSON should parse");

    value["content_digest"]["value"] = json!("invalid-digest");

    let result = EvaluationExportArchiveManifest::from_json(
        &value.to_string(),
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveManifestError::InvalidDigest)
    ));
}

#[test]
fn detects_archive_metadata_mismatch_after_digest_verification() {
    let first_archive = create_archive("archive-manifest-010");
    let second_archive = create_archive("archive-manifest-011");

    let second_content = second_archive.to_json()
        .expect("archive serialization should succeed");

    let digest = ArchiveContentDigest::sha256(second_content.as_bytes());

    let mismatched_manifest_json = manifest_json_with_digest(
        "archive-manifest-010",
        &digest,
        second_content.len() as u64,
    );

    let manifest: EvaluationExportArchiveManifest =
        serde_json::from_value(mismatched_manifest_json)
            .expect("manifest JSON should deserialize");

    let result = manifest.verify_content(second_content.as_bytes());

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveManifestError::ArchiveMetadataMismatch)
    ));

    // Keep the first archive alive to make the intended ID contrast explicit.
    assert_eq!(first_archive.version, second_archive.version);
}
