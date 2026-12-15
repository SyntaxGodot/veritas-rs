use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Serializable representation of an archive audit result.
///
/// This integration-test model deliberately exercises the public JSON
/// workflow without depending on private binary modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestArchive {
    schema_version: String,
    snapshot_id: String,
    created_at: u64,
    records_discovered: u64,
    records_valid: u64,
    records_invalid: u64,
    generation_gaps: u64,
    findings: Vec<TestFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestFinding {
    code: String,
    severity: String,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestFingerprint {
    algorithm: String,
    digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestVerification {
    snapshot_id: String,
    verified: bool,
    checks: BTreeMap<String, bool>,
}

fn sample_archive(
    id: &str,
    records: u64,
    invalid: u64,
    gaps: u64,
) -> TestArchive {
    TestArchive {
        schema_version: "1.0.0".to_owned(),
        snapshot_id: id.to_owned(),
        created_at: 1_700_000_000,
        records_discovered: records,
        records_valid: records - invalid,
        records_invalid: invalid,
        generation_gaps: gaps,
        findings: Vec::new(),
    }
}

/// Deterministic test-only fingerprint.
///
/// This is intentionally not a cryptographic security primitive.
fn test_fingerprint(archive: &TestArchive) -> TestFingerprint {
    let bytes = serde_json::to_vec(archive).unwrap();

    let mut hash = 0xcbf29ce484222325_u64;

    for byte in &bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }

    TestFingerprint {
        algorithm: "fnv1a-64".to_owned(),
        digest: format!("{hash:016x}"),
    }
}

fn verify_archive(
    archive: &TestArchive,
    expected: &TestFingerprint,
) -> TestVerification {
    let current = test_fingerprint(archive);

    let mut checks = BTreeMap::new();

    checks.insert(
        "schema".to_owned(),
        archive.schema_version == "1.0.0",
    );

    checks.insert(
        "record_consistency".to_owned(),
        archive.records_valid + archive.records_invalid
            == archive.records_discovered,
    );

    checks.insert(
        "fingerprint".to_owned(),
        current == *expected,
    );

    let verified = checks.values().all(|passed| *passed);

    TestVerification {
        snapshot_id: archive.snapshot_id.clone(),
        verified,
        checks,
    }
}

fn compare_archives(
    before: &TestArchive,
    after: &TestArchive,
) -> BTreeMap<String, i128> {
    let mut differences = BTreeMap::new();

    differences.insert(
        "records_discovered".to_owned(),
        i128::from(after.records_discovered)
            - i128::from(before.records_discovered),
    );

    differences.insert(
        "records_valid".to_owned(),
        i128::from(after.records_valid)
            - i128::from(before.records_valid),
    );

    differences.insert(
        "records_invalid".to_owned(),
        i128::from(after.records_invalid)
            - i128::from(before.records_invalid),
    );

    differences.insert(
        "generation_gaps".to_owned(),
        i128::from(after.generation_gaps)
            - i128::from(before.generation_gaps),
    );

    differences
}

#[test]
fn end_to_end_snapshot_serialization_and_verification() {
    let archive = sample_archive("snapshot-001", 100, 0, 0);

    let json = serde_json::to_string_pretty(&archive).unwrap();

    let restored: TestArchive =
        serde_json::from_str(&json).unwrap();

    assert_eq!(archive, restored);

    let fingerprint = test_fingerprint(&restored);
    let report = verify_archive(&restored, &fingerprint);

    assert!(report.verified);
    assert_eq!(report.snapshot_id, "snapshot-001");
    assert!(report.checks.values().all(|passed| *passed));
}

#[test]
fn detects_modified_snapshot() {
    let original = sample_archive("snapshot-002", 100, 0, 0);
    let fingerprint = test_fingerprint(&original);

    let mut modified = original.clone();
    modified.records_discovered = 150;

    let report = verify_archive(&modified, &fingerprint);

    assert!(!report.verified);
    assert_eq!(report.checks["fingerprint"], false);
}

#[test]
fn compares_two_archive_generations() {
    let before = sample_archive("snapshot-before", 100, 2, 1);
    let after = sample_archive("snapshot-after", 120, 1, 0);

    let differences = compare_archives(&before, &after);

    assert_eq!(differences["records_discovered"], 20);
    assert_eq!(differences["records_valid"], 21);
    assert_eq!(differences["records_invalid"], -1);
    assert_eq!(differences["generation_gaps"], -1);
}

#[test]
fn rejects_inconsistent_record_statistics() {
    let mut archive = sample_archive("snapshot-003", 100, 0, 0);

    archive.records_valid = 90;

    let fingerprint = test_fingerprint(&archive);
    let report = verify_archive(&archive, &fingerprint);

    assert!(!report.verified);
    assert_eq!(report.checks["record_consistency"], false);
}

#[test]
fn preserves_findings_through_json_roundtrip() {
    let mut archive = sample_archive("snapshot-004", 10, 1, 0);

    archive.findings.push(TestFinding {
        code: "INVALID_RECORD".to_owned(),
        severity: "error".to_owned(),
        message: "Record checksum is invalid".to_owned(),
    });

    let json = serde_json::to_string(&archive).unwrap();

    let restored: TestArchive =
        serde_json::from_str(&json).unwrap();

    assert_eq!(restored.findings.len(), 1);
    assert_eq!(
        restored.findings[0].code,
        "INVALID_RECORD"
    );
}

#[test]
fn supports_deterministic_fingerprints() {
    let archive = sample_archive("snapshot-005", 50, 0, 0);

    let first = test_fingerprint(&archive);
    let second = test_fingerprint(&archive);

    assert_eq!(first, second);
}
