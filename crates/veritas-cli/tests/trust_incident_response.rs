use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum IncidentCategory {
    KeyCompromise,
    TrustStoreTampering,
    CheckpointRollback,
    HistoryFork,
    Equivocation,
    RevocationFailure,
    PolicyTampering,
    DelegationAbuse,
    ReplicaCompromise,
    EvidenceCorruption,
    AuditFailure,
    ResourceAttack,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Severity {
    Sev1,
    Sev2,
    Sev3,
    Sev4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum LifecycleState {
    Detected,
    Triaged,
    Classified,
    Containment,
    Investigation,
    Eradication,
    Recovery,
    Validation,
    Monitoring,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Detection {
    source: String,
    confidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Containment {
    status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Recovery {
    status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IncidentRecord {
    schema_version: String,
    incident_id: String,
    trust_domain_id: String,
    category: Vec<IncidentCategory>,
    severity: Severity,
    lifecycle_state: LifecycleState,
    detection: Detection,
    affected_components: Vec<String>,
    evidence: Vec<String>,
    containment: Containment,
    recovery: Recovery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IncidentValidationError {
    MissingSchemaVersion,
    MissingIncidentId,
    MissingTrustDomain,
    MissingCategories,
    MissingDetectionSource,
    MissingConfidence,
    MissingAffectedComponent,
    InvalidConfidence,
}

impl IncidentRecord {
    fn validate(&self) -> Result<(), IncidentValidationError> {
        if self.schema_version.trim().is_empty() {
            return Err(IncidentValidationError::MissingSchemaVersion);
        }

        if self.incident_id.trim().is_empty() {
            return Err(IncidentValidationError::MissingIncidentId);
        }

        if self.trust_domain_id.trim().is_empty() {
            return Err(IncidentValidationError::MissingTrustDomain);
        }

        if self.category.is_empty() {
            return Err(IncidentValidationError::MissingCategories);
        }

        if self.detection.source.trim().is_empty() {
            return Err(IncidentValidationError::MissingDetectionSource);
        }

        if self.detection.confidence.trim().is_empty() {
            return Err(IncidentValidationError::MissingConfidence);
        }

        if !matches!(
            self.detection.confidence.as_str(),
            "suspected" | "confirmed" | "unresolved"
        ) {
            return Err(IncidentValidationError::InvalidConfidence);
        }

        if self.affected_components.iter().any(|item| item.trim().is_empty()) {
            return Err(IncidentValidationError::MissingAffectedComponent);
        }

        Ok(())
    }

    fn can_close(&self, mandatory_validation_complete: bool) -> bool {
        self.lifecycle_state == LifecycleState::Closed
            && mandatory_validation_complete
    }
}

fn sample_incident() -> IncidentRecord {
    IncidentRecord {
        schema_version: "1.0".to_string(),
        incident_id: "incident-test-001".to_string(),
        trust_domain_id: "trust-domain-test".to_string(),
        category: vec![
            IncidentCategory::KeyCompromise,
            IncidentCategory::RevocationFailure,
        ],
        severity: Severity::Sev2,
        lifecycle_state: LifecycleState::Investigation,
        detection: Detection {
            source: "signature_verification".to_string(),
            confidence: "suspected".to_string(),
        },
        affected_components: vec![
            "trust-store".to_string(),
            "signing-key".to_string(),
        ],
        evidence: vec![
            "evidence-001".to_string(),
            "checkpoint-042".to_string(),
        ],
        containment: Containment {
            status: "active".to_string(),
        },
        recovery: Recovery {
            status: "not_started".to_string(),
        },
    }
}

#[test]
fn valid_incident_record_passes_validation() {
    assert!(sample_incident().validate().is_ok());
}

#[test]
fn incident_record_roundtrips_through_json() {
    let original = sample_incident();

    let encoded = serde_json::to_string(&original)
        .expect("incident record should serialize");

    let decoded: IncidentRecord = serde_json::from_str(&encoded)
        .expect("incident record should deserialize");

    assert_eq!(original, decoded);
}

#[test]
fn missing_incident_identifier_is_rejected() {
    let mut incident = sample_incident();
    incident.incident_id.clear();

    assert_eq!(
        incident.validate(),
        Err(IncidentValidationError::MissingIncidentId)
    );
}

#[test]
fn missing_trust_domain_is_rejected() {
    let mut incident = sample_incident();
    incident.trust_domain_id.clear();

    assert_eq!(
        incident.validate(),
        Err(IncidentValidationError::MissingTrustDomain)
    );
}

#[test]
fn empty_category_list_is_rejected() {
    let mut incident = sample_incident();
    incident.category.clear();

    assert_eq!(
        incident.validate(),
        Err(IncidentValidationError::MissingCategories)
    );
}

#[test]
fn invalid_detection_confidence_is_rejected() {
    let mut incident = sample_incident();
    incident.detection.confidence = "certain".to_string();

    assert_eq!(
        incident.validate(),
        Err(IncidentValidationError::InvalidConfidence)
    );
}

#[test]
fn empty_detection_source_is_rejected() {
    let mut incident = sample_incident();
    incident.detection.source.clear();

    assert_eq!(
        incident.validate(),
        Err(IncidentValidationError::MissingDetectionSource)
    );
}

#[test]
fn empty_affected_component_is_rejected() {
    let mut incident = sample_incident();
    incident.affected_components.push(" ".to_string());

    assert_eq!(
        incident.validate(),
        Err(IncidentValidationError::MissingAffectedComponent)
    );
}

#[test]
fn incident_supports_multiple_categories() {
    let incident = sample_incident();

    assert_eq!(incident.category.len(), 2);
    assert!(incident.category.contains(&IncidentCategory::KeyCompromise));
    assert!(incident.category.contains(&IncidentCategory::RevocationFailure));
}

#[test]
fn severity_is_preserved_during_serialization() {
    let incident = sample_incident();

    let encoded = serde_json::to_string(&incident)
        .expect("incident should serialize");

    assert!(encoded.contains("\"severity\":\"SEV2\""));
}

#[test]
fn lifecycle_state_is_preserved_during_serialization() {
    let incident = sample_incident();

    let encoded = serde_json::to_string(&incident)
        .expect("incident should serialize");

    assert!(encoded.contains("\"lifecycle_state\":\"INVESTIGATION\""));
}

#[test]
fn incident_cannot_close_before_mandatory_validation() {
    let mut incident = sample_incident();
    incident.lifecycle_state = LifecycleState::Closed;

    assert!(!incident.can_close(false));
}

#[test]
fn incident_can_close_after_mandatory_validation() {
    let mut incident = sample_incident();
    incident.lifecycle_state = LifecycleState::Closed;

    assert!(incident.can_close(true));
}

#[test]
fn non_closed_incident_cannot_pass_closure_check() {
    let incident = sample_incident();

    assert!(!incident.can_close(true));
}

#[test]
fn incident_evidence_references_survive_json_roundtrip() {
    let original = sample_incident();

    let encoded = serde_json::to_string(&original)
        .expect("incident should serialize");

    let decoded: IncidentRecord = serde_json::from_str(&encoded)
        .expect("incident should deserialize");

    assert_eq!(original.evidence, decoded.evidence);
}
