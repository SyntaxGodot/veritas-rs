use serde_json::json;

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive::{
    RetentionArchiveInterchangeEvaluationExportArchive,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest::{
    EvaluationExportArchiveManifest,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_registry::{
    EvaluationExportArchiveManifestRegistry,
    EvaluationExportArchiveManifestRegistryError,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_verifier::{
    ArchiveManifestVerificationError,
    ArchiveManifestVerificationStatus,
    EvaluationExportArchiveManifestVerifier,
};

fn create_archive(
    archive_id: &str,
) -> RetentionArchiveInterchangeEvaluationExportArchive {
    let snapshot = serde_json::from_value(json!({
        "version": 1,
        "created_at_unix_ms": 1_800_000_000_000_u64,
        "stores": []
    }))
    .expect("snapshot should deserialize");

    RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        archive_id,
        1_800_000_000_100,
        snapshot,
    )
    .expect("archive should be created")
}

fn create_registered_fixture(
    archive_id: &str,
) -> (
    EvaluationExportArchiveManifestRegistry,
    String,
) {
    let archive = create_archive(archive_id);
    let content = archive.to_json()
        .expect("archive serialization should succeed");

    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    registry.register(manifest)
        .expect("manifest registration should succeed");

    (registry, content)
}

#[test]
fn verifies_registered_archive_content() {
    let (registry, content) =
        create_registered_fixture("verifier-archive-001");

    let verifier = EvaluationExportArchiveManifestVerifier;

    let report = verifier.verify(
        &registry,
        "verifier-archive-001",
        content.as_bytes(),
    )
    .expect("verification should return a report");

    assert!(report.is_verified());
    assert_eq!(
        report.status,
        ArchiveManifestVerificationStatus::Verified
    );
    assert_eq!(report.archive_id, "verifier-archive-001");
}

#[test]
fn reports_tampered_archive_content() {
    let (registry, content) =
        create_registered_fixture("verifier-archive-002");

    let modified = content.replace(
        "verifier-archive-002",
        "verifier-archive-003",
    );

    let verifier = EvaluationExportArchiveManifestVerifier;

    let report = verifier.verify(
        &registry,
        "verifier-archive-002",
        modified.as_bytes(),
    )
    .expect("verification should return a failure report");

    assert_eq!(
        report.status,
        ArchiveManifestVerificationStatus::Failed
    );
    assert!(!report.is_verified());
    assert!(!report.detail.is_empty());
}

#[test]
fn rejects_unknown_archive_identifier() {
    let (registry, content) =
        create_registered_fixture("verifier-archive-004");

    let verifier = EvaluationExportArchiveManifestVerifier;

    let result = verifier.verify(
        &registry,
        "unknown-archive",
        content.as_bytes(),
    );

    assert!(matches!(
        result,
        Err(ArchiveManifestVerificationError::ManifestNotFound(_))
    ));
}

#[test]
fn verifies_manifest_without_registry() {
    let archive = create_archive("verifier-archive-005");

    let content = archive.to_json()
        .expect("archive serialization should succeed");

    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let report =
        EvaluationExportArchiveManifestVerifier::verify_manifest(
            &manifest,
            content.as_bytes(),
        );

    assert!(report.is_verified());
}

#[test]
fn reports_invalid_content_length() {
    let (registry, content) =
        create_registered_fixture("verifier-archive-006");

    let mut modified = content.into_bytes();
    modified.push(b' ');

    let report = EvaluationExportArchiveManifestVerifier
        .verify(
            &registry,
            "verifier-archive-006",
            &modified,
        )
        .expect("verification should return a report");

    assert_eq!(
        report.status,
        ArchiveManifestVerificationStatus::Failed
    );
    assert!(report.detail.contains("length"));
}

#[test]
fn rejects_registry_with_unsupported_version() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    registry.version = u32::MAX;

    let verifier = EvaluationExportArchiveManifestVerifier;

    let result = verifier.verify(
        &registry,
        "missing",
        b"content",
    );

    assert!(matches!(
        result,
        Err(ArchiveManifestVerificationError::InvalidRegistry(
            EvaluationExportArchiveManifestRegistryError::UnsupportedVersion(_)
        ))
    ));
}

#[test]
fn report_version_is_supported() {
    let archive = create_archive("verifier-archive-007");

    let content = archive.to_json()
        .expect("archive serialization should succeed");

    let manifest = EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest creation should succeed");

    let report =
        EvaluationExportArchiveManifestVerifier::verify_manifest(
            &manifest,
            content.as_bytes(),
        );

    assert_eq!(report.version, 1);
}
