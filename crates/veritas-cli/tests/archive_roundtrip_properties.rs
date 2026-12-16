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
use proptest::prelude::*;
use std::collections::BTreeMap;

fn sha256(character: char) -> String {
    std::iter::repeat_n(character, 64).collect()
}

fn export_validator() -> ArchiveExportValidator {
    ArchiveExportValidator::new(ArchiveExportPolicy::default())
        .expect("valid export policy")
}

fn import_validator() -> ArchiveImportValidator {
    ArchiveImportValidator::new(ArchiveImportPolicy::default())
        .expect("valid import policy")
}

fn export_manifest(
    paths_and_sizes: &[(String, u64)],
) -> ArchiveExportManifest {
    let entries: Vec<ArchiveExportEntry> = paths_and_sizes
        .iter()
        .enumerate()
        .map(|(index, (path, size))| ArchiveExportEntry {
            path: path.clone(),
            size_bytes: *size,
            sha256: sha256(char::from(b'a' + (index % 26) as u8)),
            is_directory: false,
        })
        .collect();

    let declared_total_size = entries
        .iter()
        .map(|entry| entry.size_bytes)
        .sum();

    ArchiveExportManifest {
        schema_version: 1,
        archive_id: "property-test-archive".to_string(),
        created_at: 1_700_000_000,
        declared_total_size,
        entries,
        metadata: BTreeMap::from([(
            "origin".to_string(),
            "proptest".to_string(),
        )]),
    }
}

fn to_import(manifest: &ArchiveExportManifest) -> ArchiveImportManifest {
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

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 128,
        max_shrink_iters: 2_000,
        .. ProptestConfig::default()
    })]

    #[test]
    fn valid_generated_manifests_are_accepted(
        sizes in prop::collection::vec(1_u64..10_000, 1..12)
    ) {
        let entries: Vec<(String, u64)> = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| {
                (format!("data/file-{index:03}.bin"), *size)
            })
            .collect();

        let manifest = export_manifest(&entries);
        let report = export_validator()
            .validate(&manifest)
            .expect("export validation");

        prop_assert_eq!(report.status, ArchiveExportStatus::Ready);
        prop_assert_eq!(report.entry_count, sizes.len());
        prop_assert_eq!(
            report.declared_total_size,
            sizes.iter().sum::<u64>()
        );
    }

    #[test]
    fn export_to_import_conversion_preserves_entries(
        sizes in prop::collection::vec(1_u64..5_000, 1..10)
    ) {
        let entries: Vec<(String, u64)> = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| {
                (format!("payload/item-{index:03}.dat"), *size)
            })
            .collect();

        let exported = export_manifest(&entries);
        let imported = to_import(&exported);

        prop_assert_eq!(exported.entries.len(), imported.entries.len());

        for (left, right) in exported.entries.iter().zip(&imported.entries) {
            prop_assert_eq!(&left.path, &right.path);
            prop_assert_eq!(left.size_bytes, right.size_bytes);
            prop_assert_eq!(&left.sha256, &right.sha256);
            prop_assert_eq!(left.is_directory, right.is_directory);
        }

        let report = import_validator()
            .validate(&imported)
            .expect("import validation");

        prop_assert_eq!(report.status, ArchiveImportStatus::Accepted);
    }

    #[test]
    fn repeated_validation_produces_stable_export_digest(
        sizes in prop::collection::vec(1_u64..10_000, 1..12)
    ) {
        let entries: Vec<(String, u64)> = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| {
                (format!("stable/file-{index:03}.bin"), *size)
            })
            .collect();

        let manifest = export_manifest(&entries);

        let first = export_validator()
            .validate(&manifest)
            .expect("first validation");

        let second = export_validator()
            .validate(&manifest)
            .expect("second validation");

        prop_assert_eq!(first.manifest_digest, second.manifest_digest);
    }

    #[test]
    fn tampered_declared_size_is_rejected(
        sizes in prop::collection::vec(1_u64..10_000, 1..10)
    ) {
        let entries: Vec<(String, u64)> = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| {
                (format!("tamper/file-{index:03}.bin"), *size)
            })
            .collect();

        let mut manifest = export_manifest(&entries);
        manifest.declared_total_size =
            manifest.declared_total_size.saturating_add(1);

        let report = export_validator()
            .validate(&manifest)
            .expect("export validation");

        prop_assert_eq!(report.status, ArchiveExportStatus::Rejected);
    }

    #[test]
    fn unsafe_parent_paths_are_rejected(
        name in "[a-zA-Z0-9_-]{1,20}"
    ) {
        let entries = vec![
            (format!("../{name}.bin"), 100_u64)
        ];

        let manifest = export_manifest(&entries);
        let report = export_validator()
            .validate(&manifest)
            .expect("export validation");

        prop_assert_eq!(report.status, ArchiveExportStatus::Rejected);
    }
}
