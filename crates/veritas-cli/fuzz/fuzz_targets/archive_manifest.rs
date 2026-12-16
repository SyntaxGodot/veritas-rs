#![no_main]

use libfuzzer_sys::fuzz_target;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
struct FuzzArchiveManifest {
    schema_version: u32,
    archive_id: String,
    created_at: u64,
    declared_total_size: u64,
    entries: Vec<FuzzArchiveEntry>,
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct FuzzArchiveEntry {
    path: String,
    size_bytes: u64,
    sha256: String,
    is_directory: bool,
}

fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') {
        return false;
    }

    if path.contains('\\') || path.contains('\0') {
        return false;
    }

    if path.as_bytes().get(1) == Some(&b':') {
        return false;
    }

    !path.split('/').any(|component| {
        component.is_empty() || component == "." || component == ".."
    })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
}

fn validate_manifest(manifest: &FuzzArchiveManifest) -> bool {
    if manifest.schema_version != 1 {
        return false;
    }

    if manifest.archive_id.is_empty() {
        return false;
    }

    if manifest.entries.is_empty() {
        return false;
    }

    let mut total_size = 0_u64;
    let mut paths = std::collections::BTreeSet::new();

    for entry in &manifest.entries {
        if !is_safe_relative_path(&entry.path) {
            return false;
        }

        if !paths.insert(&entry.path) {
            return false;
        }

        if !entry.is_directory && !is_sha256_hex(&entry.sha256) {
            return false;
        }

        if entry.is_directory && entry.size_bytes != 0 {
            return false;
        }

        let Some(next_total) = total_size.checked_add(entry.size_bytes) else {
            return false;
        };

        total_size = next_total;
    }

    total_size == manifest.declared_total_size
        && manifest.metadata.len() <= 256
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 1_048_576 {
        return;
    }

    if let Ok(manifest) =
        serde_json::from_slice::<FuzzArchiveManifest>(data)
    {
        let _ = validate_manifest(&manifest);
    }
});
