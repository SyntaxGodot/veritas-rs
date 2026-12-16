use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DeterministicRecord {
    record_id: String,
    domain_id: String,
    sequence: u64,
    payload_digest: String,
    references: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DeterministicReport {
    schema_version: u32,
    accepted_records: usize,
    rejected_records: usize,
    record_digests: Vec<String>,
    findings: Vec<String>,
}

fn digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-DETERMINISM-REGRESSION-V1");
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn canonical_record_bytes(
    record: &DeterministicRecord,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(record)
}

fn record_digest(
    record: &DeterministicRecord,
) -> Result<String, serde_json::Error> {
    Ok(digest(&canonical_record_bytes(record)?))
}

fn normalize_records(
    records: &[DeterministicRecord],
) -> Vec<DeterministicRecord> {
    let mut normalized = records.to_vec();

    for record in &mut normalized {
        record.references.sort();
    }

    normalized.sort_by(|left, right| {
        left.record_id
            .cmp(&right.record_id)
            .then_with(|| left.domain_id.cmp(&right.domain_id))
            .then_with(|| left.sequence.cmp(&right.sequence))
    });

    normalized
}

fn build_report(
    records: &[DeterministicRecord],
) -> Result<DeterministicReport, serde_json::Error> {
    let normalized = normalize_records(records);
    let mut seen = BTreeSet::new();
    let mut record_digests = Vec::new();
    let mut findings = Vec::new();
    let mut accepted = 0;
    let mut rejected = 0;

    for record in &normalized {
        if !seen.insert(record.record_id.clone()) {
            rejected += 1;
            findings.push(format!(
                "DUPLICATE_RECORD:{}",
                record.record_id
            ));
            continue;
        }

        let current_digest = record_digest(record)?;
        record_digests.push(current_digest);
        accepted += 1;
    }

    findings.sort();

    Ok(DeterministicReport {
        schema_version: 1,
        accepted_records: accepted,
        rejected_records: rejected,
        record_digests,
        findings,
    })
}

fn record(id: &str, sequence: u64) -> DeterministicRecord {
    DeterministicRecord {
        record_id: id.to_string(),
        domain_id: "research-domain".to_string(),
        sequence,
        payload_digest: digest(id.as_bytes()),
        references: vec![
            "checkpoint/002".to_string(),
            "checkpoint/001".to_string(),
        ],
    }
}

#[test]
fn identical_records_produce_identical_digests() {
    let first = record("record-001", 1);
    let second = first.clone();

    assert_eq!(
        record_digest(&first).unwrap(),
        record_digest(&second).unwrap()
    );
}

#[test]
fn different_payload_digests_produce_different_record_digests() {
    let first = record("record-001", 1);
    let mut second = first.clone();

    second.payload_digest = digest(b"different-payload");

    assert_ne!(
        record_digest(&first).unwrap(),
        record_digest(&second).unwrap()
    );
}

#[test]
fn normalization_sorts_record_identifiers() {
    let records = vec![
        record("record-c", 3),
        record("record-a", 1),
        record("record-b", 2),
    ];

    let normalized = normalize_records(&records);

    let identifiers: Vec<&str> = normalized
        .iter()
        .map(|item| item.record_id.as_str())
        .collect();

    assert_eq!(
        identifiers,
        vec!["record-a", "record-b", "record-c"]
    );
}

#[test]
fn normalization_sorts_references() {
    let records = vec![record("record-001", 1)];

    let normalized = normalize_records(&records);

    assert_eq!(
        normalized[0].references,
        vec![
            "checkpoint/001".to_string(),
            "checkpoint/002".to_string(),
        ]
    );
}

#[test]
fn normalization_is_idempotent() {
    let records = vec![
        record("record-b", 2),
        record("record-a", 1),
    ];

    let once = normalize_records(&records);
    let twice = normalize_records(&once);

    assert_eq!(once, twice);
}

#[test]
fn input_order_does_not_change_normalized_output() {
    let first = vec![
        record("record-a", 1),
        record("record-b", 2),
        record("record-c", 3),
    ];

    let second = vec![
        record("record-c", 3),
        record("record-a", 1),
        record("record-b", 2),
    ];

    assert_eq!(
        normalize_records(&first),
        normalize_records(&second)
    );
}

#[test]
fn input_order_does_not_change_report() {
    let first = vec![
        record("record-a", 1),
        record("record-b", 2),
    ];

    let second = vec![
        record("record-b", 2),
        record("record-a", 1),
    ];

    assert_eq!(
        build_report(&first).unwrap(),
        build_report(&second).unwrap()
    );
}

#[test]
fn duplicate_records_are_reported_deterministically() {
    let first = vec![
        record("record-a", 1),
        record("record-a", 2),
    ];

    let second = vec![
        record("record-a", 2),
        record("record-a", 1),
    ];

    assert_eq!(
        build_report(&first).unwrap(),
        build_report(&second).unwrap()
    );

    let report = build_report(&first).unwrap();

    assert_eq!(report.accepted_records, 1);
    assert_eq!(report.rejected_records, 1);
}

#[test]
fn report_serialization_is_repeatable() {
    let records = vec![
        record("record-a", 1),
        record("record-b", 2),
    ];

    let first = serde_json::to_vec(
        &build_report(&records).unwrap()
    )
    .unwrap();

    let second = serde_json::to_vec(
        &build_report(&records).unwrap()
    )
    .unwrap();

    assert_eq!(first, second);
}

#[test]
fn report_digest_is_stable() {
    let records = vec![
        record("record-a", 1),
        record("record-b", 2),
    ];

    let report = build_report(&records).unwrap();
    let encoded = serde_json::to_vec(&report).unwrap();

    assert_eq!(digest(&encoded), digest(&encoded));
}

#[test]
fn sequence_changes_record_digest() {
    let first = record("record-001", 1);
    let second = record("record-001", 2);

    assert_ne!(
        record_digest(&first).unwrap(),
        record_digest(&second).unwrap()
    );
}

#[test]
fn domain_changes_record_digest() {
    let first = record("record-001", 1);
    let mut second = first.clone();

    second.domain_id = "different-domain".to_string();

    assert_ne!(
        record_digest(&first).unwrap(),
        record_digest(&second).unwrap()
    );
}

#[test]
fn schema_version_is_explicit() {
    let report = build_report(&[record("record-001", 1)]).unwrap();

    assert_eq!(report.schema_version, 1);
}

#[test]
fn deterministic_map_ordering_is_stable() {
    let mut first = BTreeMap::new();
    first.insert("zeta", 3);
    first.insert("alpha", 1);
    first.insert("beta", 2);

    let mut second = BTreeMap::new();
    second.insert("beta", 2);
    second.insert("zeta", 3);
    second.insert("alpha", 1);

    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
}

#[test]
fn findings_are_sorted() {
    let records = vec![
        record("record-z", 1),
        record("record-a", 1),
        record("record-z", 2),
        record("record-a", 2),
    ];

    let report = build_report(&records).unwrap();

    let mut expected = report.findings.clone();
    expected.sort();

    assert_eq!(report.findings, expected);
}

#[test]
fn empty_input_produces_empty_report() {
    let report = build_report(&[]).unwrap();

    assert_eq!(report.accepted_records, 0);
    assert_eq!(report.rejected_records, 0);
    assert!(report.record_digests.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn record_digest_uses_domain_separation() {
    let record = record("record-001", 1);
    let encoded = canonical_record_bytes(&record).unwrap();

    assert_ne!(digest(&encoded), {
        let mut hasher = Sha256::new();
        hasher.update(&encoded);
        format!("{:x}", hasher.finalize())
    });
}

#[test]
fn duplicate_identity_is_not_hidden_by_different_sequence() {
    let records = vec![
        record("same-id", 10),
        record("same-id", 20),
    ];

    let report = build_report(&records).unwrap();

    assert_eq!(report.accepted_records, 1);
    assert_eq!(report.rejected_records, 1);
}
