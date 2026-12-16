#[path = "../src/archive_import_validation.rs"]
mod archive_import_validation;

#[path = "../src/archive_export_validation.rs"]
mod archive_export_validation;

use archive_export_validation::{
    ArchiveExportEntry,
    ArchiveExportManifest,
    ArchiveExportPolicy,
    ArchiveExportStatus,
    ArchiveExportValidator,
};
use archive_import_validation::{
    ArchiveImportEntry,
    ArchiveImportManifest,
    ArchiveImportPolicy,
    ArchiveImportStatus,
    ArchiveImportValidator,
};
use std::collections::BTreeMap;

fn digest(character: char) -> String {
    std::iter::repeat_n(character, 64).collect()
}

fn export_manifest() -> ArchiveExportManifest {
    ArchiveExportManifest {
        schema_version: 1,
        archive_id: "roundtrip-archive-001".to_string(),
        created_at: 1_700_000_000,
        declared_total_size: 300,
        entries: vec![
            ArchiveExportEntry {
                path: "data/model.bin".to_string(),
                size_bytes: 200,
                sha256: digest('a'),
                is_directory: false,
            },
            ArchiveExportEntry {
                path: "metadata/manifest.json".to_string(),
                size_bytes: 100,
                sha256: digest('b'),
                is_directory: false,
            },
        ],
        metadata: BTreeMap::from([
            ("format".to_string(), "veritas-archive".to_string()),
            ("version".to_string(), "1".to_string()),
        ]),
    }
}

fn import_from_export(
    manifest: &ArchiveExportManifest,
) -> ArchiveImportManifest {
    ArchiveImportManifest {
        schema_version: manifest.schema_version,
        archive_id: manifest.archive_id.clone(),
        created_at: manifest.created_at,
        declared_total_size: manifest.declared_total_size,
        entries: manifest
            .entries
            .iter()
            .map(|entry| ArchiveImportEntry {
                path: entry.path.clone(),
                size_bytes: entry.size_bytes,
                sha256: entry.sha256.clone(),
                is_directory: entry.is_directory,
            })
            .collect(),
        metadata: manifest.metadata.clone(),
    }
}

fn export_validator() -> ArchiveExportValidator {
    ArchiveExportValidator::new(ArchiveExportPolicy::default())
        .expect("valid export policy")
}

fn import_validator() -> ArchiveImportValidator {
    ArchiveImportValidator::new(ArchiveImportPolicy::default())
        .expect("valid import policy")
}

#[test]
fn validates_export_manifest_before_roundtrip() {
    let manifest = export_manifest();

    let report = export_validator()
        .validate(&manifest)
        .expect("export validation");

    assert_eq!(report.status, ArchiveExportStatus::Ready);
    assert_eq!(report.entry_count, 2);
    assert_eq!(report.declared_total_size, 300);
    assert!(report.findings.is_empty());
}

#[test]
fn serializes_and_deserializes_export_manifest() {
    let original = export_manifest();

    let encoded = serde_json::to_vec(&original)
        .expect("serialize export manifest");

    let decoded: ArchiveExportManifest =
        serde_json::from_slice(&encoded)
            .expect("deserialize export manifest");

    assert_eq!(decoded, original);
}

#[test]
fn preserves_entry_digests_during_roundtrip() {
    let original = export_manifest();

    let encoded = serde_json::to_vec(&original)
        .expect("serialize manifest");

    let decoded: ArchiveExportManifest =
        serde_json::from_slice(&encoded)
            .expect("deserialize manifest");

    for (before, after) in original.entries.iter().zip(&decoded.entries) {
        assert_eq!(before.path, after.path);
        assert_eq!(before.sha256, after.sha256);
        assert_eq!(before.size_bytes, after.size_bytes);
    }
}

#[test]
fn converts_valid_export_manifest_into_valid_import_manifest() {
    let exported = export_manifest();

    let export_report = export_validator()
        .validate(&exported)
        .expect("export validation");

    assert_eq!(export_report.status, ArchiveExportStatus::Ready);

    let imported = import_from_export(&exported);

    let import_report = import_validator()
        .validate(&imported)
        .expect("import validation");

    assert_eq!(import_report.status, ArchiveImportStatus::Accepted);
    assert_eq!(import_report.archive_id, exported.archive_id);
    assert_eq!(import_report.entry_count, exported.entries.len());
    assert_eq!(
        import_report.declared_total_size,
        exported.declared_total_size
    );
}

#[test]
fn export_and_import_preserve_manifest_content() {
    let exported = export_manifest();
    let imported = import_from_export(&exported);

    assert_eq!(exported.archive_id, imported.archive_id);
    assert_eq!(exported.created_at, imported.created_at);
    assert_eq!(
        exported.declared_total_size,
        imported.declared_total_size
    );
    assert_eq!(exported.metadata, imported.metadata);
    assert_eq!(exported.entries.len(), imported.entries.len());

    for (export_entry, import_entry) in
        exported.entries.iter().zip(&imported.entries)
    {
        assert_eq!(export_entry.path, import_entry.path);
        assert_eq!(export_entry.size_bytes, import_entry.size_bytes);
        assert_eq!(export_entry.sha256, import_entry.sha256);
        assert_eq!(export_entry.is_directory, import_entry.is_directory);
    }
}

#[test]
fn rejects_tampered_export_manifest() {
    let mut manifest = export_manifest();
    manifest.entries[0].sha256 = "invalid".to_string();

    let report = export_validator()
        .validate(&manifest)
        .expect("export validation");

    assert_eq!(report.status, ArchiveExportStatus::Rejected);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "INVALID_DIGEST"
    }));
}

#[test]
fn rejects_tampered_import_manifest() {
    let mut manifest = import_from_export(&export_manifest());
    manifest.entries[0].sha256 = "invalid".to_string();

    let report = import_validator()
        .validate(&manifest)
        .expect("import validation");

    assert_eq!(report.status, ArchiveImportStatus::Rejected);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "INVALID_ENTRY_DIGEST"
    }));
}

#[test]
fn rejects_path_traversal_after_serialization_roundtrip() {
    let mut manifest = export_manifest();
    manifest.entries[0].path = "../outside.bin".to_string();

    let encoded = serde_json::to_vec(&manifest)
        .expect("serialize manifest");

    let decoded: ArchiveExportManifest =
        serde_json::from_slice(&encoded)
            .expect("deserialize manifest");

    let report = export_validator()
        .validate(&decoded)
        .expect("export validation");

    assert_eq!(report.status, ArchiveExportStatus::Rejected);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "UNSAFE_PATH"
    }));
}

#[test]
fn rejects_size_tampering_after_roundtrip() {
    let mut manifest = export_manifest();
    manifest.entries[0].size_bytes = 999;

    let encoded = serde_json::to_vec(&manifest)
        .expect("serialize manifest");

    let decoded: ArchiveExportManifest =
        serde_json::from_slice(&encoded)
            .expect("deserialize manifest");

    let report = export_validator()
        .validate(&decoded)
        .expect("export validation");

    assert_eq!(report.status, ArchiveExportStatus::Rejected);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "TOTAL_SIZE_MISMATCH"
    }));
}

#[test]
fn manifest_fingerprints_are_deterministic() {
    let first = export_manifest();
    let second = export_manifest();

    let first_report = export_validator()
        .validate(&first)
        .expect("first validation");

    let second_report = export_validator()
        .validate(&second)
        .expect("second validation");

    assert_eq!(
        first_report.manifest_digest,
        second_report.manifest_digest
    );
}

#[test]
fn import_and_export_commit_to_different_domains() {
    let exported = export_manifest();
    let imported = import_from_export(&exported);

    let export_report = export_validator()
        .validate(&exported)
        .expect("export validation");

    let import_report = import_validator()
        .validate(&imported)
        .expect("import validation");

    assert_ne!(
        export_report.manifest_digest,
        import_report.manifest_digest,
        "Import and export digests use separate domain separators"
    );
}

#[test]
fn rejects_duplicate_entries_in_both_directions() {
    let mut exported = export_manifest();
    exported.entries.push(exported.entries[0].clone());
    exported.declared_total_size += exported.entries[0].size_bytes;

    let export_report = export_validator()
        .validate(&exported)
        .expect("export validation");

    assert_eq!(export_report.status, ArchiveExportStatus::Rejected);

    let imported = import_from_export(&exported);

    let import_report = import_validator()
        .validate(&imported)
        .expect("import validation");

    assert_eq!(import_report.status, ArchiveImportStatus::Rejected);
}
