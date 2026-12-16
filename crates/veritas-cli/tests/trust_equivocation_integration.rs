use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedStatement {
    trust_domain: String,
    signer_fingerprint: String,
    statement_type: String,
    subject_id: String,
    sequence: u64,
    issued_at: u64,
    payload_digest: String,
    signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EquivocationClassification {
    NoEquivocation,
    DirectConflict,
    TemporalConflict,
    InvalidEvidence,
    IncompleteEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EquivocationEvidence {
    first: SignedStatement,
    second: SignedStatement,
    first_signature_valid: bool,
    second_signature_valid: bool,
    signer_identity_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EquivocationReport {
    classification: EquivocationClassification,
    signer_fingerprint: Option<String>,
    subject_id: Option<String>,
    sequence: Option<u64>,
    first_payload_digest: Option<String>,
    second_payload_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValidationError {
    EmptyTrustDomain,
    EmptySignerFingerprint,
    EmptyStatementType,
    EmptySubject,
    InvalidSequence,
    InvalidPayloadDigest,
    MissingSignature,
    DifferentTrustDomains,
    DifferentSigners,
    DifferentSubjects,
    DifferentStatementTypes,
}

fn digest(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VERITAS-EQUIVOCATION-STATEMENT-V1");
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn is_valid_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl SignedStatement {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.trust_domain.trim().is_empty() {
            return Err(ValidationError::EmptyTrustDomain);
        }

        if self.signer_fingerprint.trim().is_empty() {
            return Err(ValidationError::EmptySignerFingerprint);
        }

        if self.statement_type.trim().is_empty() {
            return Err(ValidationError::EmptyStatementType);
        }

        if self.subject_id.trim().is_empty() {
            return Err(ValidationError::EmptySubject);
        }

        if self.sequence == 0 {
            return Err(ValidationError::InvalidSequence);
        }

        if !is_valid_digest(&self.payload_digest) {
            return Err(ValidationError::InvalidPayloadDigest);
        }

        if self.signature.is_empty() {
            return Err(ValidationError::MissingSignature);
        }

        Ok(())
    }
}

impl EquivocationEvidence {
    fn classify(&self) -> Result<EquivocationReport, ValidationError> {
        self.first.validate()?;
        self.second.validate()?;

        if self.first.trust_domain != self.second.trust_domain {
            return Err(ValidationError::DifferentTrustDomains);
        }

        if self.first.signer_fingerprint != self.second.signer_fingerprint {
            return Err(ValidationError::DifferentSigners);
        }

        if self.first.subject_id != self.second.subject_id {
            return Err(ValidationError::DifferentSubjects);
        }

        if self.first.statement_type != self.second.statement_type {
            return Err(ValidationError::DifferentStatementTypes);
        }

        let base_report = |classification| EquivocationReport {
            classification,
            signer_fingerprint: Some(
                self.first.signer_fingerprint.clone()
            ),
            subject_id: Some(self.first.subject_id.clone()),
            sequence: Some(self.first.sequence),
            first_payload_digest: Some(
                self.first.payload_digest.clone()
            ),
            second_payload_digest: Some(
                self.second.payload_digest.clone()
            ),
        };

        if !self.first_signature_valid || !self.second_signature_valid {
            return Ok(base_report(
                EquivocationClassification::InvalidEvidence
            ));
        }

        if !self.signer_identity_verified {
            return Ok(base_report(
                EquivocationClassification::IncompleteEvidence
            ));
        }

        let same_position =
            self.first.sequence == self.second.sequence
                && self.first.issued_at == self.second.issued_at;

        if same_position
            && self.first.payload_digest != self.second.payload_digest
        {
            return Ok(base_report(
                EquivocationClassification::DirectConflict
            ));
        }

        let same_sequence =
            self.first.sequence == self.second.sequence;

        if same_sequence
            && self.first.payload_digest == self.second.payload_digest
        {
            return Ok(base_report(
                EquivocationClassification::NoEquivocation
            ));
        }

        if self.first.issued_at == self.second.issued_at
            && self.first.payload_digest != self.second.payload_digest
        {
            return Ok(base_report(
                EquivocationClassification::TemporalConflict
            ));
        }

        Ok(base_report(
            EquivocationClassification::NoEquivocation
        ))
    }
}

fn statement(
    sequence: u64,
    issued_at: u64,
    payload: &[u8],
) -> SignedStatement {
    SignedStatement {
        trust_domain: "veritas-test-domain".to_string(),
        signer_fingerprint: "signer-fingerprint-001".to_string(),
        statement_type: "trust-checkpoint".to_string(),
        subject_id: "trust-store-main".to_string(),
        sequence,
        issued_at,
        payload_digest: digest(payload),
        signature: vec![1, 2, 3, 4],
    }
}

fn evidence(
    first: SignedStatement,
    second: SignedStatement,
) -> EquivocationEvidence {
    EquivocationEvidence {
        first,
        second,
        first_signature_valid: true,
        second_signature_valid: true,
        signer_identity_verified: true,
    }
}

#[test]
fn identical_statements_are_not_equivocation() {
    let first = statement(10, 1000, b"checkpoint");
    let second = first.clone();

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(
        result.classification,
        EquivocationClassification::NoEquivocation
    );
}

#[test]
fn conflicting_payloads_at_same_position_are_direct_equivocation() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(10, 1000, b"checkpoint-b");

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(
        result.classification,
        EquivocationClassification::DirectConflict
    );
}

#[test]
fn conflicting_payloads_at_same_time_are_temporal_conflicts() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(11, 1000, b"checkpoint-b");

    let result = evidence(first, second).classify().unwrap();

    assert_eq!(
        result.classification,
        EquivocationClassification::TemporalConflict
    );
}

#[test]
fn invalid_first_signature_invalidates_evidence() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(10, 1000, b"checkpoint-b");

    let mut input = evidence(first, second);
    input.first_signature_valid = false;

    let result = input.classify().unwrap();

    assert_eq!(
        result.classification,
        EquivocationClassification::InvalidEvidence
    );
}

#[test]
fn invalid_second_signature_invalidates_evidence() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(10, 1000, b"checkpoint-b");

    let mut input = evidence(first, second);
    input.second_signature_valid = false;

    let result = input.classify().unwrap();

    assert_eq!(
        result.classification,
        EquivocationClassification::InvalidEvidence
    );
}

#[test]
fn unverified_signer_identity_is_incomplete_evidence() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(10, 1000, b"checkpoint-b");

    let mut input = evidence(first, second);
    input.signer_identity_verified = false;

    let result = input.classify().unwrap();

    assert_eq!(
        result.classification,
        EquivocationClassification::IncompleteEvidence
    );
}

#[test]
fn different_signers_cannot_establish_single_signer_equivocation() {
    let first = statement(10, 1000, b"checkpoint-a");
    let mut second = statement(10, 1000, b"checkpoint-b");
    second.signer_fingerprint = "another-signer".to_string();

    assert_eq!(
        evidence(first, second).classify(),
        Err(ValidationError::DifferentSigners)
    );
}

#[test]
fn different_subjects_cannot_be_compared_as_same_statement() {
    let first = statement(10, 1000, b"checkpoint-a");
    let mut second = statement(10, 1000, b"checkpoint-b");
    second.subject_id = "another-store".to_string();

    assert_eq!(
        evidence(first, second).classify(),
        Err(ValidationError::DifferentSubjects)
    );
}

#[test]
fn different_trust_domains_are_rejected() {
    let first = statement(10, 1000, b"checkpoint-a");
    let mut second = statement(10, 1000, b"checkpoint-b");
    second.trust_domain = "other-domain".to_string();

    assert_eq!(
        evidence(first, second).classify(),
        Err(ValidationError::DifferentTrustDomains)
    );
}

#[test]
fn empty_signature_is_rejected() {
    let mut item = statement(10, 1000, b"checkpoint");
    item.signature.clear();

    assert_eq!(
        item.validate(),
        Err(ValidationError::MissingSignature)
    );
}

#[test]
fn malformed_payload_digest_is_rejected() {
    let mut item = statement(10, 1000, b"checkpoint");
    item.payload_digest = "not-a-digest".to_string();

    assert_eq!(
        item.validate(),
        Err(ValidationError::InvalidPayloadDigest)
    );
}

#[test]
fn zero_sequence_is_rejected() {
    let mut item = statement(10, 1000, b"checkpoint");
    item.sequence = 0;

    assert_eq!(
        item.validate(),
        Err(ValidationError::InvalidSequence)
    );
}

#[test]
fn evidence_preserves_both_conflicting_payload_digests() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(10, 1000, b"checkpoint-b");

    let expected_first = first.payload_digest.clone();
    let expected_second = second.payload_digest.clone();

    let report = evidence(first, second).classify().unwrap();

    assert_eq!(
        report.first_payload_digest,
        Some(expected_first)
    );

    assert_eq!(
        report.second_payload_digest,
        Some(expected_second)
    );
}

#[test]
fn statement_serialization_roundtrip_is_stable() {
    let original = statement(10, 1000, b"checkpoint");

    let encoded = serde_json::to_string(&original).unwrap();
    let decoded: SignedStatement =
        serde_json::from_str(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn payload_digest_changes_when_payload_changes() {
    assert_ne!(
        digest(b"checkpoint-a"),
        digest(b"checkpoint-b")
    );
}

#[test]
fn equivocation_classification_is_deterministic() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(10, 1000, b"checkpoint-b");

    let first_result = evidence(first.clone(), second.clone())
        .classify()
        .unwrap();

    let second_result = evidence(first, second)
        .classify()
        .unwrap();

    assert_eq!(first_result, second_result);
}

#[test]
fn report_serialization_roundtrip_is_stable() {
    let first = statement(10, 1000, b"checkpoint-a");
    let second = statement(10, 1000, b"checkpoint-b");

    let report = evidence(first, second).classify().unwrap();

    let encoded = serde_json::to_string(&report).unwrap();
    let decoded: EquivocationReport =
        serde_json::from_str(&encoded).unwrap();

    assert_eq!(report, decoded);
}
