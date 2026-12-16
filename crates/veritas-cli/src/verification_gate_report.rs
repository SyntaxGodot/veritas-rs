use crate::verification_gate::{
    FindingSeverity,
    GateStatus,
    VerificationFinding,
    VerificationGateReport,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const REPORT_DOMAIN: &[u8] = b"VERITAS-RS-GATE-REPORT-V1\0";
const MAX_FINDINGS: usize = 10_000;
const MAX_IDENTIFIER_LENGTH: usize = 256;
const MAX_MESSAGE_LENGTH: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Json,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportConclusion {
    Accepted,
    Rejected,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeveritySummary {
    pub informational: usize,
    pub warnings: usize,
    pub errors: usize,
    pub critical: usize,
}

impl SeveritySummary {
    pub fn from_findings(findings: &[VerificationFinding]) -> Self {
        let mut summary = Self {
            informational: 0,
            warnings: 0,
            errors: 0,
            critical: 0,
        };

        for finding in findings {
            match finding.severity {
                FindingSeverity::Info => summary.informational += 1,
                FindingSeverity::Warning => summary.warnings += 1,
                FindingSeverity::Error => summary.errors += 1,
                FindingSeverity::Critical => summary.critical += 1,
            }
        }

        summary
    }

    pub fn blocking_count(&self) -> usize {
        self.errors + self.critical
    }

    pub fn total_count(&self) -> usize {
        self.informational + self.warnings + self.errors + self.critical
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationGateReportDocument {
    pub schema_version: u32,
    pub execution_id: String,
    pub evaluated_at: u64,
    pub conclusion: ReportConclusion,
    pub gate_digest: String,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub skipped_checks: usize,
    pub not_applicable_checks: usize,
    pub required_checks: usize,
    pub severity: SeveritySummary,
    pub findings: Vec<VerificationFinding>,
    pub document_digest: String,
}

impl VerificationGateReportDocument {
    pub fn from_gate_report(
        report: &VerificationGateReport,
    ) -> Result<Self, VerificationGateReportError> {
        report
            .validate_digest()
            .map_err(|_| VerificationGateReportError::InvalidGateDigest)?;

        validate_gate_report(report)?;

        let conclusion = match report.status {
            GateStatus::Accepted => ReportConclusion::Accepted,
            GateStatus::Rejected => ReportConclusion::Rejected,
            GateStatus::Incomplete => ReportConclusion::Incomplete,
        };

        let severity = SeveritySummary::from_findings(&report.findings);

        let mut document = Self {
            schema_version: 1,
            execution_id: report.execution_id.clone(),
            evaluated_at: report.evaluated_at,
            conclusion,
            gate_digest: report.report_digest.clone(),
            total_checks: report.total_checks,
            passed_checks: report.passed_checks,
            failed_checks: report.failed_checks,
            skipped_checks: report.skipped_checks,
            not_applicable_checks: report.not_applicable_checks,
            required_checks: report.required_checks,
            severity,
            findings: report.findings.clone(),
            document_digest: String::new(),
        };

        document.document_digest = calculate_document_digest(&document)?;

        Ok(document)
    }

    pub fn validate(&self) -> Result<(), VerificationGateReportError> {
        if self.schema_version != 1 {
            return Err(VerificationGateReportError::UnsupportedSchema(
                self.schema_version,
            ));
        }

        validate_identifier(&self.execution_id, "execution_id")?;
        validate_digest(&self.gate_digest, "gate_digest")?;
        validate_digest(&self.document_digest, "document_digest")?;

        if self.evaluated_at == 0 {
            return Err(VerificationGateReportError::InvalidTimestamp);
        }

        if self.findings.len() > MAX_FINDINGS {
            return Err(VerificationGateReportError::LimitExceeded);
        }

        if self.passed_checks
            + self.failed_checks
            + self.skipped_checks
            + self.not_applicable_checks
            != self.total_checks
        {
            return Err(VerificationGateReportError::InconsistentCheckCounts);
        }

        if self.required_checks > self.total_checks {
            return Err(VerificationGateReportError::InconsistentCheckCounts);
        }

        for finding in &self.findings {
            validate_identifier(&finding.code, "finding code")?;

            if finding.message.len() > MAX_MESSAGE_LENGTH {
                return Err(VerificationGateReportError::InvalidFinding);
            }

            if let Some(check_id) = &finding.check_id {
                validate_identifier(check_id, "finding check_id")?;
            }
        }

        let calculated_severity = SeveritySummary::from_findings(&self.findings);

        if calculated_severity != self.severity {
            return Err(VerificationGateReportError::InconsistentSeverityCounts);
        }

        if self.severity.blocking_count() != 0
            && self.conclusion != ReportConclusion::Rejected
        {
            return Err(VerificationGateReportError::InconsistentConclusion);
        }

        let expected_digest = calculate_document_digest(self)?;

        if expected_digest != self.document_digest {
            return Err(VerificationGateReportError::DigestMismatch);
        }

        Ok(())
    }

    pub fn is_accepted(&self) -> bool {
        self.conclusion == ReportConclusion::Accepted
    }

    pub fn blocking_findings(&self) -> Vec<&VerificationFinding> {
        self.findings
            .iter()
            .filter(|finding| finding.severity.is_blocking())
            .collect()
    }

    pub fn warnings(&self) -> Vec<&VerificationFinding> {
        self.findings
            .iter()
            .filter(|finding| finding.severity == FindingSeverity::Warning)
            .collect()
    }

    pub fn to_json(&self) -> Result<String, VerificationGateReportError> {
        self.validate()?;

        serde_json::to_string_pretty(self)
            .map_err(|error| {
                VerificationGateReportError::Serialization(error.to_string())
            })
    }

    pub fn to_text(&self) -> Result<String, VerificationGateReportError> {
        self.validate()?;

        let mut output = String::new();

        output.push_str("VERITAS-RS Verification Report\n");
        output.push_str("==============================\n");
        output.push_str(&format!("Execution: {}\n", self.execution_id));
        output.push_str(&format!("Evaluated at: {}\n", self.evaluated_at));
        output.push_str(&format!("Conclusion: {:?}\n", self.conclusion));
        output.push_str(&format!("Gate digest: {}\n", self.gate_digest));
        output.push_str(&format!(
            "Checks: total={}, passed={}, failed={}, skipped={}, not_applicable={}\n",
            self.total_checks,
            self.passed_checks,
            self.failed_checks,
            self.skipped_checks,
            self.not_applicable_checks
        ));
        output.push_str(&format!(
            "Findings: info={}, warnings={}, errors={}, critical={}\n",
            self.severity.informational,
            self.severity.warnings,
            self.severity.errors,
            self.severity.critical
        ));

        if self.findings.is_empty() {
            output.push_str("\nNo findings.\n");
        } else {
            output.push_str("\nFindings:\n");

            for finding in &self.findings {
                output.push_str(&format!(
                    "- [{:?}] {}: {}\n",
                    finding.severity,
                    finding.code,
                    finding.message
                ));
            }
        }

        output.push_str(&format!(
            "\nDocument digest: {}\n",
            self.document_digest
        ));

        Ok(output)
    }

    pub fn digest_hex(&self) -> &str {
        &self.document_digest
    }
}

#[derive(Debug, Clone)]
pub struct VerificationGateReportBuilder {
    report: VerificationGateReport,
}

impl VerificationGateReportBuilder {
    pub fn new(report: VerificationGateReport) -> Self {
        Self { report }
    }

    pub fn build(
        &self,
    ) -> Result<VerificationGateReportDocument, VerificationGateReportError> {
        VerificationGateReportDocument::from_gate_report(&self.report)
    }

    pub fn render(
        &self,
        format: ReportFormat,
    ) -> Result<String, VerificationGateReportError> {
        let document = self.build()?;

        match format {
            ReportFormat::Json => document.to_json(),
            ReportFormat::Text => document.to_text(),
        }
    }
}

fn validate_gate_report(
    report: &VerificationGateReport,
) -> Result<(), VerificationGateReportError> {
    if report.schema_version != 1 {
        return Err(VerificationGateReportError::UnsupportedSchema(
            report.schema_version,
        ));
    }

    validate_identifier(&report.execution_id, "execution_id")?;

    if report.evaluated_at == 0 {
        return Err(VerificationGateReportError::InvalidTimestamp);
    }

    if report.findings.len() > MAX_FINDINGS {
        return Err(VerificationGateReportError::LimitExceeded);
    }

    if report.passed_checks
        + report.failed_checks
        + report.skipped_checks
        + report.not_applicable_checks
        != report.total_checks
    {
        return Err(VerificationGateReportError::InconsistentCheckCounts);
    }

    if report.required_checks > report.total_checks {
        return Err(VerificationGateReportError::InconsistentCheckCounts);
    }

    let severity = SeveritySummary::from_findings(&report.findings);

    if severity.blocking_count() != report.blocking_findings {
        return Err(VerificationGateReportError::InconsistentSeverityCounts);
    }

    if severity.warnings != report.warning_findings {
        return Err(VerificationGateReportError::InconsistentSeverityCounts);
    }

    Ok(())
}

fn validate_identifier(
    value: &str,
    field: &str,
) -> Result<(), VerificationGateReportError> {
    if value.trim().is_empty() || value.len() > MAX_IDENTIFIER_LENGTH {
        return Err(VerificationGateReportError::InvalidIdentifier(
            field.to_string(),
        ));
    }

    if value.chars().any(char::is_control) {
        return Err(VerificationGateReportError::InvalidIdentifier(
            field.to_string(),
        ));
    }

    Ok(())
}

fn validate_digest(
    value: &str,
    field: &str,
) -> Result<(), VerificationGateReportError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(VerificationGateReportError::InvalidDigest(
            field.to_string(),
        ));
    }

    Ok(())
}

fn calculate_document_digest(
    document: &VerificationGateReportDocument,
) -> Result<String, VerificationGateReportError> {
    let mut hasher = Sha256::new();

    hasher.update(REPORT_DOMAIN);
    hasher.update(document.schema_version.to_be_bytes());
    update_string(&mut hasher, &document.execution_id);
    hasher.update(document.evaluated_at.to_be_bytes());
    hasher.update([document.conclusion as u8]);

    update_string(&mut hasher, &document.gate_digest);

    hasher.update((document.total_checks as u64).to_be_bytes());
    hasher.update((document.passed_checks as u64).to_be_bytes());
    hasher.update((document.failed_checks as u64).to_be_bytes());
    hasher.update((document.skipped_checks as u64).to_be_bytes());
    hasher.update((document.not_applicable_checks as u64).to_be_bytes());
    hasher.update((document.required_checks as u64).to_be_bytes());

    hasher.update((document.severity.informational as u64).to_be_bytes());
    hasher.update((document.severity.warnings as u64).to_be_bytes());
    hasher.update((document.severity.errors as u64).to_be_bytes());
    hasher.update((document.severity.critical as u64).to_be_bytes());

    hasher.update((document.findings.len() as u64).to_be_bytes());

    for finding in &document.findings {
        update_string(&mut hasher, &finding.code);
        hasher.update([finding.severity as u8]);
        update_string(&mut hasher, &finding.message);

        match &finding.check_id {
            Some(check_id) => {
                hasher.update([1]);
                update_string(&mut hasher, check_id);
            }
            None => hasher.update([0]),
        };
    }

    let digest = hasher.finalize();

    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn update_string(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerificationGateReportError {
    #[error("unsupported report schema version: {0}")]
    UnsupportedSchema(u32),

    #[error("invalid identifier: {0}")]
    InvalidIdentifier(String),

    #[error("invalid digest: {0}")]
    InvalidDigest(String),

    #[error("invalid report timestamp")]
    InvalidTimestamp,

    #[error("report contains too many findings")]
    LimitExceeded,

    #[error("verification gate report check counts are inconsistent")]
    InconsistentCheckCounts,

    #[error("verification gate report severity counts are inconsistent")]
    InconsistentSeverityCounts,

    #[error("verification gate report conclusion is inconsistent")]
    InconsistentConclusion,

    #[error("verification gate report digest mismatch")]
    DigestMismatch,

    #[error("underlying verification gate digest is invalid")]
    InvalidGateDigest,

    #[error("invalid finding")]
    InvalidFinding,

    #[error("report serialization failed: {0}")]
    Serialization(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verification_gate::{
        FindingSeverity,
        GateStatus,
        VerificationCheck,
        VerificationFinding,
        VerificationGate,
        VerificationGateInput,
        VerificationGatePolicy,
        VerificationStatus,
    };

    fn sample_gate_report() -> VerificationGateReport {
        let gate = VerificationGate::new(
            VerificationGatePolicy::default(),
        )
        .expect("valid policy");

        let input = VerificationGateInput {
            execution_id: "execution-report-001".to_string(),
            evaluated_at: 500,
            checks: vec![
                VerificationCheck {
                    check_id: "archive".to_string(),
                    description: "Archive integrity".to_string(),
                    status: VerificationStatus::Passed,
                    required: true,
                    severity: FindingSeverity::Error,
                },
                VerificationCheck {
                    check_id: "provenance".to_string(),
                    description: "Provenance verification".to_string(),
                    status: VerificationStatus::Passed,
                    required: true,
                    severity: FindingSeverity::Error,
                },
            ],
            findings: vec![
                VerificationFinding {
                    code: "MINOR_NOTICE".to_string(),
                    severity: FindingSeverity::Info,
                    message: "Optional metadata was not supplied".to_string(),
                    check_id: None,
                },
            ],
        };

        gate.evaluate(&input).expect("gate evaluation")
    }

    #[test]
    fn builds_report_document() {
        let report = sample_gate_report();

        let document =
            VerificationGateReportDocument::from_gate_report(&report)
                .expect("report document");

        assert_eq!(document.conclusion, ReportConclusion::Accepted);
        assert_eq!(document.total_checks, 2);
        assert_eq!(document.severity.informational, 1);
        assert!(document.validate().is_ok());
    }

    #[test]
    fn report_document_digest_is_deterministic() {
        let report = sample_gate_report();

        let first =
            VerificationGateReportDocument::from_gate_report(&report)
                .expect("first document");

        let second =
            VerificationGateReportDocument::from_gate_report(&report)
                .expect("second document");

        assert_eq!(first.document_digest, second.document_digest);
    }

    #[test]
    fn rejects_modified_document() {
        let report = sample_gate_report();

        let mut document =
            VerificationGateReportDocument::from_gate_report(&report)
                .expect("report document");

        document.execution_id = "tampered".to_string();

        assert_eq!(
            document.validate(),
            Err(VerificationGateReportError::DigestMismatch)
        );
    }

    #[test]
    fn computes_severity_summary() {
        let findings = vec![
            VerificationFinding {
                code: "I".to_string(),
                severity: FindingSeverity::Info,
                message: "Information".to_string(),
                check_id: None,
            },
            VerificationFinding {
                code: "W".to_string(),
                severity: FindingSeverity::Warning,
                message: "Warning".to_string(),
                check_id: None,
            },
            VerificationFinding {
                code: "E".to_string(),
                severity: FindingSeverity::Error,
                message: "Error".to_string(),
                check_id: None,
            },
            VerificationFinding {
                code: "C".to_string(),
                severity: FindingSeverity::Critical,
                message: "Critical".to_string(),
                check_id: None,
            },
        ];

        let summary = SeveritySummary::from_findings(&findings);

        assert_eq!(summary.total_count(), 4);
        assert_eq!(summary.blocking_count(), 2);
        assert_eq!(summary.informational, 1);
        assert_eq!(summary.warnings, 1);
    }

    #[test]
    fn renders_json_report() {
        let report = sample_gate_report();
        let builder = VerificationGateReportBuilder::new(report);

        let output = builder
            .render(ReportFormat::Json)
            .expect("JSON rendering");

        assert!(output.contains("execution-report-001"));
        assert!(output.contains("accepted"));
    }

    #[test]
    fn renders_text_report() {
        let report = sample_gate_report();
        let builder = VerificationGateReportBuilder::new(report);

        let output = builder
            .render(ReportFormat::Text)
            .expect("text rendering");

        assert!(output.contains("VERITAS-RS Verification Report"));
        assert!(output.contains("Conclusion: Accepted"));
        assert!(output.contains("Archive"));
    }

    #[test]
    fn rejects_inconsistent_gate_counts() {
        let mut report = sample_gate_report();
        report.total_checks = 99;

        let result =
            VerificationGateReportDocument::from_gate_report(&report);

        assert_eq!(
            result,
            Err(VerificationGateReportError::InvalidGateDigest)
        );
    }

    #[test]
    fn identifies_blocking_findings() {
        let gate = VerificationGate::new(
            VerificationGatePolicy::default(),
        )
        .expect("valid policy");

        let input = VerificationGateInput {
            execution_id: "execution-rejected".to_string(),
            evaluated_at: 501,
            checks: vec![
                VerificationCheck {
                    check_id: "signature".to_string(),
                    description: "Signature verification".to_string(),
                    status: VerificationStatus::Failed,
                    required: true,
                    severity: FindingSeverity::Critical,
                },
            ],
            findings: Vec::new(),
        };

        let report = gate.evaluate(&input).expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Rejected);

        let document =
            VerificationGateReportDocument::from_gate_report(&report)
                .expect("report document");

        assert_eq!(document.conclusion, ReportConclusion::Rejected);
        assert_eq!(document.blocking_findings().len(), 1);
    }

    #[test]
    fn report_builder_supports_json_and_text() {
        let builder =
            VerificationGateReportBuilder::new(sample_gate_report());

        assert!(
            builder.render(ReportFormat::Json).is_ok()
        );
        assert!(
            builder.render(ReportFormat::Text).is_ok()
        );
    }
}
