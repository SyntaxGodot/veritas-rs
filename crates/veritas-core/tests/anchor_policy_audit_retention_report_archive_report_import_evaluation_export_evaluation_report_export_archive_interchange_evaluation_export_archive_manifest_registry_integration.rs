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

fn create_manifest(archive_id: &str) -> EvaluationExportArchiveManifest {
    let snapshot_value = json!({
        "version": 1,
        "created_at_unix_ms": 1_800_000_000_000_u64,
        "stores": []
    });

    let snapshot = serde_json::from_value(snapshot_value)
        .expect("snapshot JSON should deserialize");

    let archive = RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        archive_id,
        1_800_000_000_100,
        snapshot,
    )
    .expect("archive should be created");

    EvaluationExportArchiveManifest::create(&archive)
        .expect("manifest should be created")
}

#[test]
fn creates_empty_registry() {
    let registry = EvaluationExportArchiveManifestRegistry::new();

    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert_eq!(registry.revision, 0);
    assert!(registry.validate().is_ok());
}

#[test]
fn registers_and_retrieves_manifest() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();
    let manifest = create_manifest("registry-manifest-001");

    registry.register(manifest.clone())
        .expect("registration should succeed");

    assert_eq!(registry.len(), 1);
    assert_eq!(registry.revision, 1);

    let stored = registry.get("registry-manifest-001")
        .expect("manifest should exist");

    assert_eq!(stored.archive_id, manifest.archive_id);
    assert_eq!(stored.content_digest, manifest.content_digest);
}

#[test]
fn rejects_duplicate_archive_identifiers() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    registry.register(create_manifest("registry-manifest-002"))
        .expect("first registration should succeed");

    let result = registry.register(
        create_manifest("registry-manifest-002")
    );

    assert!(matches!(
        result,
        Err(
            EvaluationExportArchiveManifestRegistryError::DuplicateArchiveId(_)
        )
    ));

    assert_eq!(registry.len(), 1);
    assert_eq!(registry.revision, 1);
}

#[test]
fn replaces_existing_manifest() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    let original = create_manifest("registry-manifest-003");

    registry.register(original.clone())
        .expect("registration should succeed");

    let replacement = create_manifest("registry-manifest-003");

    let previous = registry.replace(replacement.clone())
        .expect("replacement should succeed");

    assert!(previous.is_some());
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.revision, 2);

    let stored = registry.get("registry-manifest-003")
        .expect("replacement should exist");

    assert_eq!(stored.archive_id, replacement.archive_id);
}

#[test]
fn replace_can_insert_new_identifier() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    let previous = registry.replace(
        create_manifest("registry-manifest-004")
    )
    .expect("insertion through replace should succeed");

    assert!(previous.is_none());
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.revision, 1);
}

#[test]
fn removes_existing_manifest() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    registry.register(create_manifest("registry-manifest-005"))
        .expect("registration should succeed");

    let removed = registry.remove("registry-manifest-005")
        .expect("removal should succeed");

    assert_eq!(removed.archive_id, "registry-manifest-005");
    assert!(registry.is_empty());
    assert_eq!(registry.revision, 2);
}

#[test]
fn rejects_removal_of_missing_manifest() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    let result = registry.remove("missing-manifest");

    assert!(matches!(
        result,
        Err(
            EvaluationExportArchiveManifestRegistryError::ManifestNotFound(_)
        )
    ));

    assert_eq!(registry.revision, 0);
}

#[test]
fn entries_are_ordered_by_archive_identifier() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    registry.register(create_manifest("registry-manifest-z"))
        .expect("registration should succeed");

    registry.register(create_manifest("registry-manifest-a"))
        .expect("registration should succeed");

    registry.register(create_manifest("registry-manifest-m"))
        .expect("registration should succeed");

    let identifiers: Vec<String> = registry
        .entries()
        .map(|(key, _)| key.clone())
        .collect();

    assert_eq!(
        identifiers,
        vec![
            "registry-manifest-a",
            "registry-manifest-m",
            "registry-manifest-z",
        ]
    );
}

#[test]
fn failed_operations_do_not_increment_revision() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    registry.register(create_manifest("registry-manifest-006"))
        .expect("registration should succeed");

    let revision_before = registry.revision;

    let duplicate_result = registry.register(
        create_manifest("registry-manifest-006")
    );

    assert!(duplicate_result.is_err());
    assert_eq!(registry.revision, revision_before);

    let missing_result = registry.remove("unknown-manifest");

    assert!(missing_result.is_err());
    assert_eq!(registry.revision, revision_before);
}

#[test]
fn validates_registry_after_multiple_operations() {
    let mut registry = EvaluationExportArchiveManifestRegistry::new();

    registry.register(create_manifest("registry-manifest-007"))
        .expect("registration should succeed");

    registry.register(create_manifest("registry-manifest-008"))
        .expect("registration should succeed");

    assert!(registry.validate().is_ok());

    registry.remove("registry-manifest-007")
        .expect("removal should succeed");

    assert!(registry.validate().is_ok());
}
