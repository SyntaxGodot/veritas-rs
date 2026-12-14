
use std::collections::BTreeSet;

use crate::{
    ReliabilityDimension,
    ReliabilityReport,
    VerificationResult,
    VerificationStatus,
    VeritasError,
    VeritasResult,
};

/// Validates an individual verification result.
pub fn validate_result(result: &VerificationResult) -> VeritasResult<()> {
    if result.checks_passed > result.checks_performed {
        return Err(VeritasError::InvalidInput(
            "Passed checks cannot exceed performed checks.".to_owned(),
        ));
    }

    if result.checks_failed > result.checks_performed {
        return Err(VeritasError::InvalidInput(
            "Failed checks cannot exceed performed checks.".to_owned(),
        ));
    }

    if result.checks_passed + result.checks_failed > result.checks_performed {
        return Err(VeritasError::InvalidInput(
            "Passed and failed checks cannot exceed performed checks.".to_owned(),
        ));
    }

    if let Some(metric) = result.metric {
        if !metric.is_finite() {
            return Err(VeritasError::InvalidInput(
                "Verification metrics must be finite.".to_owned(),
            ));
        }
    }

    if result.status == VerificationStatus::Passed
        && result.checks_failed > 0
    {
        return Err(VeritasError::InvalidInput(
            "A passed result cannot contain failed checks.".to_owned(),
        ));
    }

    if result.status == VerificationStatus::Failed
        && result.checks_failed == 0
    {
        return Err(VeritasError::InvalidInput(
            "A failed result must contain at least one failed check.".to_owned(),
        ));
    }

    Ok(())
}

/// Validates a complete reliability report.
pub fn validate_report(report: &ReliabilityReport) -> VeritasResult<()> {
    if report.run_id.trim().is_empty() {
        return Err(VeritasError::InvalidInput(
            "Report run identifier cannot be empty.".to_owned(),
        ));
    }

    let mut dimensions = BTreeSet::<ReliabilityDimension>::new();

    for result in &report.results {
        validate_result(result)?;

        if !dimensions.insert(result.dimension) {
            return Err(VeritasError::InvalidInput(
                "A report cannot contain duplicate reliability dimensions."
                    .to_owned(),
            ));
        }
    }

    let expected_findings: usize = report
        .results
        .iter()
        .map(|result| result.findings.len())
        .sum();

    if report.findings.len() != expected_findings {
        return Err(VeritasError::InvalidInput(
            "Report findings do not match aggregated result findings."
                .to_owned(),
        ));
    }

    let expected_status = aggregate_status(&report.results);

    if report.status != expected_status {
        return Err(VeritasError::InvalidInput(
            "Report status does not match its verification results."
                .to_owned(),
        ));
    }

    Ok(())
}

/// Calculates report status using conservative failure propagation.
pub fn aggregate_status(results: &[VerificationResult]) -> VerificationStatus {
    if results.iter().any(|result| {
        matches!(
            result.status,
            VerificationStatus::Failed | VerificationStatus::Error
        )
    }) {
        return VerificationStatus::Failed;
    }

    if results
        .iter()
        .any(|result| result.status == VerificationStatus::Warning)
    {
        return VerificationStatus::Warning;
    }

    if results
        .iter()
        .any(|result| result.status == VerificationStatus::Passed)
    {
        return VerificationStatus::Passed;
    }

    VerificationStatus::Skipped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_result_passes_validation() {
        let mut result =
            VerificationResult::new(ReliabilityDimension::DataIntegrity);

        result.status = VerificationStatus::Passed;
        result.checks_performed = 5;
        result.checks_passed = 5;

        assert!(validate_result(&result).is_ok());
    }

    #[test]
    fn invalid_counters_are_rejected() {
        let mut result =
            VerificationResult::new(ReliabilityDimension::DataIntegrity);

        result.checks_performed = 2;
        result.checks_passed = 3;

        assert!(validate_result(&result).is_err());
    }

    #[test]
    fn non_finite_metrics_are_rejected() {
        let mut result =
            VerificationResult::new(ReliabilityDimension::NumericalReliability);

        result.metric = Some(f64::NAN);

        assert!(validate_result(&result).is_err());
    }

    #[test]
    fn failed_status_requires_failed_checks() {
        let mut result =
            VerificationResult::new(ReliabilityDimension::DataIntegrity);

        result.status = VerificationStatus::Failed;
        result.checks_performed = 3;
        result.checks_passed = 3;

        assert!(validate_result(&result).is_err());
    }

    #[test]
    fn aggregate_status_propagates_failure() {
        let mut passed =
            VerificationResult::new(ReliabilityDimension::DataIntegrity);
        passed.status = VerificationStatus::Passed;

        let mut failed =
            VerificationResult::new(ReliabilityDimension::NumericalReliability);
        failed.status = VerificationStatus::Failed;
        failed.checks_performed = 1;
        failed.checks_failed = 1;

        assert_eq!(
            aggregate_status(&[passed, failed]),
            VerificationStatus::Failed
        );
    }

    #[test]
    fn duplicate_dimensions_are_rejected() {
        let mut report = ReliabilityReport::new("validation-test");

        let first =
            VerificationResult::new(ReliabilityDimension::DataIntegrity);
        let second =
            VerificationResult::new(ReliabilityDimension::DataIntegrity);

        report.add_result(first);
        report.add_result(second);

        assert!(validate_report(&report).is_err());
    }
}
