use veritas_core::{
    ArchivePolicySeverity,
    GenerationArchiveAudit,
    GenerationArchivePolicy,
    GenerationArchivePolicyEngine,
};

fn valid_audit() -> GenerationArchiveAudit {
    GenerationArchiveAudit {
        records_discovered: 3,
        records_valid: 3,
        records_invalid: 0,
        single_stream: true,
        stream_id: Some("research-stream-01".to_owned()),
        has_generation_gaps: false,
        first_generation: Some(1),
        latest_generation: Some(3),
        generations: vec![1, 2, 3],
        findings: Vec::new(),
    }
}

#[test]
fn accepts_valid_archive() {
    let engine = GenerationArchivePolicyEngine::default();

    let result = engine.evaluate_audit(valid_audit());

    assert!(result.accepted);
    assert!(result.validate());
    assert!(!result.has_failures());
    assert!(!result.has_warnings());
    assert_eq!(result.finding_count(), 0);
}

#[test]
fn rejects_archive_with_invalid_records() {
    let engine = GenerationArchivePolicyEngine::default();
    let mut audit = valid_audit();

    audit.records_invalid = 1;
    audit.records_valid = 2;

    let result = engine.evaluate_audit(audit);

    assert!(!result.accepted);
    assert!(result.has_failures());

    assert!(result.policy_report.findings.iter().any(|finding| {
        finding.code == "INVALID_RECORDS"
            && finding.severity == ArchivePolicySeverity::Failure
    }));
}

#[test]
fn reports_generation_gap_as_warning_by_default() {
    let engine = GenerationArchivePolicyEngine::default();
    let mut audit = valid_audit();

    audit.has_generation_gaps = true;

    let result = engine.evaluate_audit(audit);

    assert!(result.accepted);
    assert!(result.has_warnings());
    assert!(!result.has_failures());
}

#[test]
fn strict_policy_rejects_generation_gaps() {
    let policy = GenerationArchivePolicy {
        reject_generation_gaps: true,
        ..GenerationArchivePolicy::default()
    };

    let engine = GenerationArchivePolicyEngine::new(policy);
    let mut audit = valid_audit();

    audit.has_generation_gaps = true;

    let result = engine.evaluate_audit(audit);

    assert!(!result.accepted);
    assert!(result.has_failures());
}

#[test]
fn rejects_multiple_streams() {
    let engine = GenerationArchivePolicyEngine::default();
    let mut audit = valid_audit();

    audit.single_stream = false;

    let result = engine.evaluate_audit(audit);

    assert!(!result.accepted);
    assert!(result.policy_report.findings.iter().any(|finding| {
        finding.code == "MULTIPLE_STREAMS"
    }));
}

#[test]
fn rejects_empty_archive() {
    let engine = GenerationArchivePolicyEngine::default();
    let mut audit = valid_audit();

    audit.records_discovered = 0;
    audit.records_valid = 0;
    audit.first_generation = None;
    audit.latest_generation = None;
    audit.generations.clear();

    let result = engine.evaluate_audit(audit);

    assert!(!result.accepted);
    assert!(result.has_failures());
}

#[test]
fn supports_custom_required_first_generation() {
    let policy = GenerationArchivePolicy {
        required_first_generation: Some(10),
        ..GenerationArchivePolicy::default()
    };

    let engine = GenerationArchivePolicyEngine::new(policy);

    let result = engine.evaluate_audit(valid_audit());

    assert!(!result.accepted);

    assert!(result.policy_report.findings.iter().any(|finding| {
        finding.code == "UNEXPECTED_FIRST_GENERATION"
    }));
}

#[test]
fn exposes_configured_policy() {
    let policy = GenerationArchivePolicy {
        reject_generation_gaps: true,
        ..GenerationArchivePolicy::default()
    };

    let engine = GenerationArchivePolicyEngine::new(policy);

    assert!(engine.policy().reject_generation_gaps);
}
