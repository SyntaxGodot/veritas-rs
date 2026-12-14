use veritas_core::{
    ArchivePolicySeverity,
    GenerationArchiveAudit,
    GenerationArchivePolicy,
};

fn audit_fixture() -> GenerationArchiveAudit {
    GenerationArchiveAudit {
        records_discovered: 3,
        records_valid: 3,
        records_invalid: 0,
        single_stream: true,
        stream_id: Some("stream-a".to_owned()),
        has_generation_gaps: false,
        first_generation: Some(1),
        latest_generation: Some(3),
        generations: vec![1, 2, 3],
        findings: Vec::new(),
    }
}

#[test]
fn accepts_valid_archive_with_default_policy() {
    let policy = GenerationArchivePolicy::default();
    let audit = audit_fixture();

    let report = policy.evaluate(&audit);

    assert!(report.accepted);
    assert!(report.findings.is_empty());
}

#[test]
fn rejects_archive_with_invalid_records_by_default() {
    let policy = GenerationArchivePolicy::default();
    let mut audit = audit_fixture();

    audit.records_invalid = 1;
    audit.records_valid = 2;

    let report = policy.evaluate(&audit);

    assert!(!report.accepted);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "INVALID_RECORDS"
            && finding.severity == ArchivePolicySeverity::Failure
    }));
}

#[test]
fn rejects_multiple_streams_by_default() {
    let policy = GenerationArchivePolicy::default();
    let mut audit = audit_fixture();

    audit.single_stream = false;

    let report = policy.evaluate(&audit);

    assert!(!report.accepted);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "MULTIPLE_STREAMS"
    }));
}

#[test]
fn generation_gaps_are_warnings_by_default() {
    let policy = GenerationArchivePolicy::default();
    let mut audit = audit_fixture();

    audit.has_generation_gaps = true;

    let report = policy.evaluate(&audit);

    assert!(report.accepted);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "GENERATION_GAP"
            && finding.severity == ArchivePolicySeverity::Warning
    }));
}

#[test]
fn strict_policy_rejects_generation_gaps() {
    let policy = GenerationArchivePolicy {
        reject_generation_gaps: true,
        ..GenerationArchivePolicy::default()
    };

    let mut audit = audit_fixture();
    audit.has_generation_gaps = true;

    let report = policy.evaluate(&audit);

    assert!(!report.accepted);
}

#[test]
fn rejects_empty_archive_by_default() {
    let policy = GenerationArchivePolicy::default();

    let mut audit = audit_fixture();
    audit.records_discovered = 0;
    audit.records_valid = 0;
    audit.first_generation = None;
    audit.latest_generation = None;
    audit.generations.clear();

    let report = policy.evaluate(&audit);

    assert!(!report.accepted);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "ARCHIVE_EMPTY"
    }));
}

#[test]
fn enforces_required_first_generation() {
    let policy = GenerationArchivePolicy {
        required_first_generation: Some(10),
        ..GenerationArchivePolicy::default()
    };

    let audit = audit_fixture();

    let report = policy.evaluate(&audit);

    assert!(!report.accepted);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "UNEXPECTED_FIRST_GENERATION"
    }));
}

#[test]
fn permits_invalid_records_when_configured_as_warning() {
    let policy = GenerationArchivePolicy {
        reject_invalid_records: false,
        ..GenerationArchivePolicy::default()
    };

    let mut audit = audit_fixture();
    audit.records_invalid = 1;

    let report = policy.evaluate(&audit);

    assert!(report.accepted);
    assert!(report.findings.iter().any(|finding| {
        finding.code == "INVALID_RECORDS"
            && finding.severity == ArchivePolicySeverity::Warning
    }));
}
