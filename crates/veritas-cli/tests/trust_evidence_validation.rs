use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum EvidenceKind {
    Signature,
    Checkpoint,
    Revocation,
    Delegation,
    AuditEvent,
    Policy,
    Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustEvidence {
    evidence_id: String,
    kind: EvidenceKind,
    subject_id: String,
    source_id: String,
    content_digest: String,
    observed_at: u64,
    collected_at: u64,
    references: Vec<String>,
    payload_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EvidenceStatus {
    Accepted,
    Rejected,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EvidenceFinding {
    code: String,
    evidence_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EvidenceReport {
    status: EvidenceStatus,
    accepted_count: usize,
    rejected_count: usize,
    findings: Vec<EvidenceFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EvidenceError {
    EmptyEvidenceId,
    EmptySubject,
    EmptySource,
    InvalidDigest,
    InvalidTimestamp,
    CollectionBeforeObservation,
    EmptyReference,
    DuplicateReference,
    EmptyPayload,
}

fn hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-TRUST-EVIDENCE-V1");
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl TrustEvidence {
    fn validate(&self) -> Result<(), EvidenceError> {
        if self.evidence_id.trim().is_empty() {
            return Err(EvidenceError::EmptyEvidenceId);
        }

        if self.subject_id.trim().is_empty() {
            return Err(EvidenceError::EmptySubject);
        }

        if self.source_id.trim().is_empty() {
            return Err(EvidenceError::EmptySource);
        }

        if !valid_digest(&self.content_digest) {
            return Err(EvidenceError::InvalidDigest);
        }

        if self.observed_at == 0 || self.collected_at == 0 {
            return Err(EvidenceError::InvalidTimestamp);
        }

        if self.collected_at < self.observed_at {
            return Err(EvidenceError::CollectionBeforeObservation);
        }

        if self.payload_size == 0 {
            return Err(EvidenceError::EmptyPayload);
        }

        let mut unique_references = BTreeSet::new();

        for reference in &self.references {
            if reference.trim().is_empty() {
                return Err(EvidenceError::EmptyReference);
            }

            if !unique_references.insert(reference) {
                return Err(EvidenceError::DuplicateReference);
            }
        }

        Ok(())
    }
}

fn validate_evidence_set(
    evidence_items: &[TrustEvidence],
) -> EvidenceReport {
    let mut findings = Vec::new();
    let mut accepted_count = 0;
    let mut rejected_count = 0;
    let mut identifiers = BTreeSet::new();

    for item in evidence_items {
        if let Err(error) = item.validate() {
            rejected_count += 1;
            findings.push(EvidenceFinding {
                code: format!("INVALID_EVIDENCE:{error:?}"),
                evidence_id: Some(item.evidence_id.clone()),
            });
            continue;
        }

        if !identifiers.insert(item.evidence_id.as_str()) {
            rejected_count += 1;
            findings.push(EvidenceFinding {
                code: "DUPLICATE_EVIDENCE_ID".to_string(),
                evidence_id: Some(item.evidence_id.clone()),
            });
            continue;
        }

        accepted_count += 1;
    }

    let status = if rejected_count > 0 {
        EvidenceStatus::Rejected
    } else if accepted_count == 0 {
        EvidenceStatus::Incomplete
    } else {
        EvidenceStatus::Accepted
    };

    EvidenceReport {
        status,
        accepted_count,
        rejected_count,
        findings,
    }
}

fn evidence(
    id: &str,
    kind: EvidenceKind,
    content: &[u8],
) -> TrustEvidence {
    TrustEvidence {
        evidence_id: id.to_string(),
        kind,
        subject_id: "trust-store-main".to_string(),
        source_id: "verification-session-001".to_string(),
        content_digest: hash(content),
        observed_at: 100,
        collected_at: 110,
        references: vec!["checkpoint-001".to_string()],
        payload_size: content.len() as u64,
    }
}

#[test]
fn valid_evidence_is_accepted() {
    let item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"checkpoint payload",
    );

    assert_eq!(item.validate(), Ok(()));
}

#[test]
fn empty_evidence_set_is_incomplete() {
    let report = validate_evidence_set(&[]);

    assert_eq!(report.status, EvidenceStatus::Incomplete);
    assert_eq!(report.accepted_count, 0);
}

#[test]
fn valid_evidence_set_is_accepted() {
    let items = vec![
        evidence("evidence-001", EvidenceKind::Checkpoint, b"one"),
        evidence("evidence-002", EvidenceKind::Signature, b"two"),
    ];

    let report = validate_evidence_set(&items);

    assert_eq!(report.status, EvidenceStatus::Accepted);
    assert_eq!(report.accepted_count, 2);
    assert_eq!(report.rejected_count, 0);
}

#[test]
fn empty_evidence_id_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.evidence_id.clear();

    assert_eq!(
        item.validate(),
        Err(EvidenceError::EmptyEvidenceId)
    );
}

#[test]
fn empty_subject_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.subject_id.clear();

    assert_eq!(
        item.validate(),
        Err(EvidenceError::EmptySubject)
    );
}

#[test]
fn empty_source_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.source_id.clear();

    assert_eq!(
        item.validate(),
        Err(EvidenceError::EmptySource)
    );
}

#[test]
fn malformed_content_digest_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.content_digest = "invalid".to_string();

    assert_eq!(
        item.validate(),
        Err(EvidenceError::InvalidDigest)
    );
}

#[test]
fn zero_observation_timestamp_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.observed_at = 0;

    assert_eq!(
        item.validate(),
        Err(EvidenceError::InvalidTimestamp)
    );
}

#[test]
fn collection_before_observation_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.observed_at = 200;
    item.collected_at = 100;

    assert_eq!(
        item.validate(),
        Err(EvidenceError::CollectionBeforeObservation)
    );
}

#[test]
fn empty_reference_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.references.push(" ".to_string());

    assert_eq!(
        item.validate(),
        Err(EvidenceError::EmptyReference)
    );
}

#[test]
fn duplicate_references_are_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.references.push("checkpoint-001".to_string());

    assert_eq!(
        item.validate(),
        Err(EvidenceError::DuplicateReference)
    );
}

#[test]
fn zero_payload_size_is_rejected() {
    let mut item = evidence(
        "evidence-001",
        EvidenceKind::Checkpoint,
        b"payload",
    );

    item.payload_size = 0;

    assert_eq!(
        item.validate(),
        Err(EvidenceError::EmptyPayload)
    );
}

#[test]
fn duplicate_evidence_ids_are_detected() {
    let first = evidence(
        "same-id",
        EvidenceKind::Checkpoint,
        b"first",
    );

    let second = evidence(
        "same-id",
        EvidenceKind::Signature,
        b"second",
    );

    let report = validate_evidence_set(&[first, second]);

    assert_eq!(report.status, EvidenceStatus::Rejected);
    assert_eq!(report.accepted_count, 1);
    assert_eq!(report.rejected_count, 1);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "DUPLICATE_EVIDENCE_ID"
    }));
}

#[test]
fn valid_items_are_counted_even_when_another_item_is_invalid() {
    let valid = evidence(
        "valid-id",
        EvidenceKind::Checkpoint,
        b"valid",
    );

    let mut invalid = evidence(
        "invalid-id",
        EvidenceKind::Signature,
        b"invalid",
    );

    invalid.content_digest = "bad".to_string();

    let report = validate_evidence_set(&[valid, invalid]);

    assert_eq!(report.status, EvidenceStatus::Rejected);
    assert_eq!(report.accepted_count, 1);
    assert_eq!(report.rejected_count, 1);
}

#[test]
fn evidence_serialization_roundtrip_is_stable() {
    let original = evidence(
        "evidence-001",
        EvidenceKind::Provenance,
        b"provenance payload",
    );

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: TrustEvidence =
        serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn evidence_digest_changes_when_payload_changes() {
    assert_ne!(
        hash(b"payload-a"),
        hash(b"payload-b")
    );
}

#[test]
fn evidence_validation_is_deterministic() {
    let items = vec![
        evidence("evidence-001", EvidenceKind::Checkpoint, b"one"),
        evidence("evidence-002", EvidenceKind::Revocation, b"two"),
    ];

    let first = validate_evidence_set(&items);
    let second = validate_evidence_set(&items);

    assert_eq!(first, second);
}
