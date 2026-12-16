use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

const GATE_DOMAIN: &[u8] = b"VERITAS-RS-VERIFICATION-GATE-V1\0";
const MAX_FINDINGS: usize = 10_000;
const MAX_IDENTIFIER_LENGTH: usize = 256;
const MAX_MESSAGE_LENGTH: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Passed,
    Failed,
    Skipped,
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

impl FindingSeverity {
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::Error | Self::Critical)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStatus {
    Accepted,
    Rejected,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub check_id: String,
    pub description: String,
    pub status: VerificationStatus,
    pub required: bool,
    pub severity: FindingSeverity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationFinding {
    pub code: String,
    pub severity: FindingSeverity,
    pub message: String,
    pub check_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationGatePolicy {
    pub require_all_checks: bool,
    pub reject_warnings: bool,
    pub reject_skipped_checks: bool,
    pub minimum_required_checks: usize,
}

impl Default for VerificationGatePolicy {
    fn default() -> Self {
        Self {
            require_all_checks: true,
            reject_warnings: false,
            reject_skipped_checks: true,
            minimum_required_checks: 1,
        }
    }
}

impl VerificationGatePolicy {
    pub fn validate(&self) -> Result<(), VerificationGateError> {
        if self.minimum_required_checks > MAX_FINDINGS {
            return Err(VerificationGateError::InvalidPolicy(
                "minimum_required_checks exceeds the supported limit".to_string(),
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationGateInput {
    pub execution_id: String,
    pub evaluated_at: u64,
    pub checks: Vec<VerificationCheck>,
    pub findings: Vec<VerificationFinding>,
}

impl VerificationGateInput {
    pub fn validate(&self) -> Result<(), VerificationGateError> {
        validate_identifier(&self.execution_id, "execution_id")?;

        if self.evaluated_at == 0 {
            return Err(VerificationGateError::InvalidInput(
                "evaluated_at must be greater than zero".to_string(),
            ));
        }

        if self.checks.len() > MAX_FINDINGS {
            return Err(VerificationGateError::LimitExceeded(
                "too many verification checks".to_string(),
            ));
        }

        if self.findings.len() > MAX_FINDINGS {
            return Err(VerificationGateError::LimitExceeded(
                "too many verification findings".to_string(),
            ));
        }

        let mut check_ids = BTreeSet::new();

        for check in &self.checks {
            validate_identifier(&check.check_id, "check_id")?;

            if check.description.len() > MAX_MESSAGE_LENGTH {
                return Err(VerificationGateError::InvalidInput(
                    "check description exceeds the supported length".to_string(),
                ));
            }

            if !check_ids.insert(check.check_id.as_str()) {
                return Err(VerificationGateError::DuplicateCheck(
                    check.check_id.clone(),
                ));
            }
        }

        for finding in &self.findings {
            validate_identifier(&finding.code, "finding code")?;

            if finding.message.len() > MAX_MESSAGE_LENGTH {
                return Err(VerificationGateError::InvalidInput(
                    "finding message exceeds the supported length".to_string(),
                ));
            }

            if let Some(check_id) = &finding.check_id {
                validate_identifier(check_id, "finding check_id")?;

                if !check_ids.contains(check_id.as_str()) {
                    return Err(VerificationGateError::UnknownCheck(
                        check_id.clone(),
                    ));
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationGateReport {
    pub schema_version: u32,
    pub execution_id: String,
    pub evaluated_at: u64,
    pub status: GateStatus,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub skipped_checks: usize,
    pub not_applicable_checks: usize,
    pub required_checks: usize,
    pub blocking_findings: usize,
    pub warning_findings: usize,
    pub findings: Vec<VerificationFinding>,
    pub report_digest: String,
}

impl VerificationGateReport {
    pub fn is_accepted(&self) -> bool {
        self.status == GateStatus::Accepted
    }

    pub fn has_blocking_findings(&self) -> bool {
        self.blocking_findings > 0
    }

    pub fn validate_digest(&self) -> Result<(), VerificationGateError> {
        let expected = calculate_report_digest(self)?;

        if expected != self.report_digest {
            return Err(VerificationGateError::DigestMismatch);
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct VerificationGate {
    policy: VerificationGatePolicy,
}

impl VerificationGate {
    pub fn new(
        policy: VerificationGatePolicy,
    ) -> Result<Self, VerificationGateError> {
        policy.validate()?;

        Ok(Self { policy })
    }

    pub fn policy(&self) -> &VerificationGatePolicy {
        &self.policy
    }

    pub fn evaluate(
        &self,
        input: &VerificationGateInput,
    ) -> Result<VerificationGateReport, VerificationGateError> {
        input.validate()?;

        let mut findings = input.findings.clone();

        let total_checks = input.checks.len();
        let mut passed_checks = 0usize;
        let mut failed_checks = 0usize;
        let mut skipped_checks = 0usize;
        let mut not_applicable_checks = 0usize;
        let mut required_checks = 0usize;

        for check in &input.checks {
            if check.required {
                required_checks += 1;
            }

            match check.status {
                VerificationStatus::Passed => {
                    passed_checks += 1;
                }
                VerificationStatus::Failed => {
                    failed_checks += 1;

                    if check.required || self.policy.require_all_checks {
                        findings.push(VerificationFinding {
                            code: "CHECK_FAILED".to_string(),
                            severity: check.severity,
                            message: format!(
                                "Verification check '{}' failed",
                                check.check_id
                            ),
                            check_id: Some(check.check_id.clone()),
                        });
                    }
                }
                VerificationStatus::Skipped => {
                    skipped_checks += 1;

                    if check.required || self.policy.reject_skipped_checks {
                        findings.push(VerificationFinding {
                            code: "CHECK_SKIPPED".to_string(),
                            severity: FindingSeverity::Error,
                            message: format!(
                                "Verification check '{}' was skipped",
                                check.check_id
                            ),
                            check_id: Some(check.check_id.clone()),
                        });
                    }
                }
                VerificationStatus::NotApplicable => {
                    not_applicable_checks += 1;
                }
            }
        }

        if required_checks < self.policy.minimum_required_checks {
            findings.push(VerificationFinding {
                code: "INSUFFICIENT_REQUIRED_CHECKS".to_string(),
                severity: FindingSeverity::Error,
                message: format!(
                    "Required checks: {}; minimum configured: {}",
                    required_checks,
                    self.policy.minimum_required_checks
                ),
                check_id: None,
            });
        }

        if self.policy.reject_warnings {
            for finding in &mut findings {
                if finding.severity == FindingSeverity::Warning {
                    finding.severity = FindingSeverity::Error;
                }
            }
        }

        let blocking_findings = findings
            .iter()
            .filter(|finding| finding.severity.is_blocking())
            .count();

        let warning_findings = findings
            .iter()
            .filter(|finding| finding.severity == FindingSeverity::Warning)
            .count();

        let status = if blocking_findings > 0 {
            GateStatus::Rejected
        } else if skipped_checks > 0 || not_applicable_checks > 0 {
            GateStatus::Incomplete
        } else if total_checks == 0 || passed_checks == 0 {
            GateStatus::Incomplete
        } else {
            GateStatus::Accepted
        };

        let mut report = VerificationGateReport {
            schema_version: 1,
            execution_id: input.execution_id.clone(),
            evaluated_at: input.evaluated_at,
            status,
            total_checks,
            passed_checks,
            failed_checks,
            skipped_checks,
            not_applicable_checks,
            required_checks,
            blocking_findings,
            warning_findings,
            findings,
            report_digest: String::new(),
        };

        report.report_digest = calculate_report_digest(&report)?;

        Ok(report)
    }
}

fn validate_identifier(
    value: &str,
    field: &str,
) -> Result<(), VerificationGateError> {
    if value.trim().is_empty() || value.len() > MAX_IDENTIFIER_LENGTH {
        return Err(VerificationGateError::InvalidInput(format!(
            "{field} must be non-empty and within the supported length"
        )));
    }

    if value.chars().any(char::is_control) {
        return Err(VerificationGateError::InvalidInput(format!(
            "{field} must not contain control characters"
        )));
    }

    Ok(())
}

fn calculate_report_digest(
    report: &VerificationGateReport,
) -> Result<String, VerificationGateError> {
    let mut hasher = Sha256::new();

    hasher.update(GATE_DOMAIN);
    hasher.update(report.schema_version.to_be_bytes());
    update_string(&mut hasher, &report.execution_id);
    hasher.update(report.evaluated_at.to_be_bytes());
    hasher.update([report.status as u8]);

    hasher.update((report.total_checks as u64).to_be_bytes());
    hasher.update((report.passed_checks as u64).to_be_bytes());
    hasher.update((report.failed_checks as u64).to_be_bytes());
    hasher.update((report.skipped_checks as u64).to_be_bytes());
    hasher.update((report.not_applicable_checks as u64).to_be_bytes());
    hasher.update((report.required_checks as u64).to_be_bytes());
    hasher.update((report.blocking_findings as u64).to_be_bytes());
    hasher.update((report.warning_findings as u64).to_be_bytes());

    hasher.update((report.findings.len() as u64).to_be_bytes());

    for finding in &report.findings {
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
pub enum VerificationGateError {
    #[error("invalid verification policy: {0}")]
    InvalidPolicy(String),

    #[error("invalid verification input: {0}")]
    InvalidInput(String),

    #[error("duplicate verification check: {0}")]
    DuplicateCheck(String),

    #[error("finding references an unknown check: {0}")]
    UnknownCheck(String),

    #[error("verification input limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("verification report digest mismatch")]
    DigestMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(
        id: &str,
        status: VerificationStatus,
        required: bool,
    ) -> VerificationCheck {
        VerificationCheck {
            check_id: id.to_string(),
            description: format!("Check {id}"),
            status,
            required,
            severity: FindingSeverity::Error,
        }
    }

    fn input(checks: Vec<VerificationCheck>) -> VerificationGateInput {
        VerificationGateInput {
            execution_id: "execution-001".to_string(),
            evaluated_at: 100,
            checks,
            findings: Vec::new(),
        }
    }

    fn gate() -> VerificationGate {
        VerificationGate::new(VerificationGatePolicy::default())
            .expect("valid gate policy")
    }

    #[test]
    fn accepts_all_successful_required_checks() {
        let report = gate()
            .evaluate(&input(vec![
                check("archive", VerificationStatus::Passed, true),
                check("provenance", VerificationStatus::Passed, true),
            ]))
            .expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Accepted);
        assert_eq!(report.passed_checks, 2);
        assert!(report.is_accepted());
        assert!(report.validate_digest().is_ok());
    }

    #[test]
    fn rejects_failed_required_check() {
        let report = gate()
            .evaluate(&input(vec![
                check("archive", VerificationStatus::Failed, true),
            ]))
            .expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Rejected);
        assert!(report.has_blocking_findings());
    }

    #[test]
    fn rejects_skipped_required_check() {
        let report = gate()
            .evaluate(&input(vec![
                check("signature", VerificationStatus::Skipped, true),
            ]))
            .expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Rejected);
    }

    #[test]
    fn reports_optional_failure_without_rejection_when_policy_allows_it() {
        let policy = VerificationGatePolicy {
            require_all_checks: false,
            ..Default::default()
        };

        let gate = VerificationGate::new(policy).expect("valid policy");

        let report = gate
            .evaluate(&input(vec![
                check("required", VerificationStatus::Passed, true),
                check("optional", VerificationStatus::Failed, false),
            ]))
            .expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Accepted);
        assert_eq!(report.failed_checks, 1);
        assert_eq!(report.blocking_findings, 0);
    }

    #[test]
    fn rejects_empty_check_set() {
        let report = gate()
            .evaluate(&input(Vec::new()))
            .expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Rejected);
    }

    #[test]
    fn marks_not_applicable_checks_as_incomplete() {
        let report = gate()
            .evaluate(&input(vec![
                check("archive", VerificationStatus::Passed, true),
                check("hardware", VerificationStatus::NotApplicable, false),
            ]))
            .expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Incomplete);
    }

    #[test]
    fn rejects_insufficient_required_checks() {
        let policy = VerificationGatePolicy {
            minimum_required_checks: 2,
            ..Default::default()
        };

        let gate = VerificationGate::new(policy).expect("valid policy");

        let report = gate
            .evaluate(&input(vec![
                check("archive", VerificationStatus::Passed, true),
            ]))
            .expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Rejected);
    }

    #[test]
    fn rejects_duplicate_check_identifiers() {
        let result = input(vec![
            check("archive", VerificationStatus::Passed, true),
            check("archive", VerificationStatus::Passed, true),
        ])
        .validate();

        assert_eq!(
            result,
            Err(VerificationGateError::DuplicateCheck(
                "archive".to_string()
            ))
        );
    }

    #[test]
    fn rejects_findings_for_unknown_checks() {
        let mut value = input(vec![
            check("archive", VerificationStatus::Passed, true),
        ]);

        value.findings.push(VerificationFinding {
            code: "INVALID_REFERENCE".to_string(),
            severity: FindingSeverity::Error,
            message: "Unknown check reference".to_string(),
            check_id: Some("missing".to_string()),
        });

        assert_eq!(
            value.validate(),
            Err(VerificationGateError::UnknownCheck(
                "missing".to_string()
            ))
        );
    }

    #[test]
    fn warning_rejection_policy_promotes_warnings() {
        let policy = VerificationGatePolicy {
            reject_warnings: true,
            ..Default::default()
        };

        let gate = VerificationGate::new(policy).expect("valid policy");

        let mut value = input(vec![
            check("archive", VerificationStatus::Passed, true),
        ]);

        value.findings.push(VerificationFinding {
            code: "WEAK_CONFIGURATION".to_string(),
            severity: FindingSeverity::Warning,
            message: "Configuration is not optimal".to_string(),
            check_id: Some("archive".to_string()),
        });

        let report = gate.evaluate(&value).expect("gate evaluation");

        assert_eq!(report.status, GateStatus::Rejected);
        assert_eq!(report.blocking_findings, 1);
        assert_eq!(report.warning_findings, 0);
    }

    #[test]
    fn detects_report_tampering() {
        let mut report = gate()
            .evaluate(&input(vec![
                check("archive", VerificationStatus::Passed, true),
            ]))
            .expect("gate evaluation");

        report.execution_id = "modified-execution".to_string();

        assert_eq!(
            report.validate_digest(),
            Err(VerificationGateError::DigestMismatch)
        );
    }

    #[test]
    fn rejects_zero_evaluation_timestamp() {
        let mut value = input(vec![
            check("archive", VerificationStatus::Passed, true),
        ]);

        value.evaluated_at = 0;

        assert!(matches!(
            value.validate(),
            Err(VerificationGateError::InvalidInput(_))
        ));
    }

    #[test]
    fn deterministic_evaluation_produces_same_digest() {
        let value = input(vec![
            check("archive", VerificationStatus::Passed, true),
            check("provenance", VerificationStatus::Passed, true),
        ]);

        let first = gate().evaluate(&value).expect("first evaluation");
        let second = gate().evaluate(&value).expect("second evaluation");

        assert_eq!(first.report_digest, second.report_digest);
    }
}
