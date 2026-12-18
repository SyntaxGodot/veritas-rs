use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report::{
    AnchorPolicyAuditRetentionReport,
};

pub trait AnchorPolicyAuditRetentionReportStore {
    fn insert(
        &mut self,
        report_id: String,
        report: AnchorPolicyAuditRetentionReport,
    ) -> Result<(), RetentionReportStoreError>;

    fn get(
        &self,
        report_id: &str,
    ) -> Result<&AnchorPolicyAuditRetentionReport, RetentionReportStoreError>;

    fn remove(
        &mut self,
        report_id: &str,
    ) -> Result<AnchorPolicyAuditRetentionReport, RetentionReportStoreError>;

    fn len(&self) -> usize;

    fn is_empty(&self) -> bool;

    fn report_ids(&self) -> Vec<&str>;
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetentionReportStoreError {
    #[error("report identifier cannot be empty")]
    EmptyReportId,

    #[error("report identifier is too long")]
    ReportIdTooLong,

    #[error("report already exists: {0}")]
    DuplicateReport(String),

    #[error("report not found: {0}")]
    ReportNotFound(String),

    #[error("report validation failed: {0}")]
    InvalidReport(String),
}

#[derive(Debug, Default)]
pub struct InMemoryAnchorPolicyAuditRetentionReportStore {
    reports: BTreeMap<String, AnchorPolicyAuditRetentionReport>,
}

impl InMemoryAnchorPolicyAuditRetentionReportStore {
    pub fn new() -> Self {
        Self {
            reports: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<(), RetentionReportStoreError> {
        for (report_id, report) in &self.reports {
            validate_report_id(report_id)?;

            report.validate().map_err(|error| {
                RetentionReportStoreError::InvalidReport(error.to_string())
            })?;
        }

        Ok(())
    }
}

impl AnchorPolicyAuditRetentionReportStore
    for InMemoryAnchorPolicyAuditRetentionReportStore
{
    fn insert(
        &mut self,
        report_id: String,
        report: AnchorPolicyAuditRetentionReport,
    ) -> Result<(), RetentionReportStoreError> {
        validate_report_id(&report_id)?;

        report.validate().map_err(|error| {
            RetentionReportStoreError::InvalidReport(error.to_string())
        })?;

        if self.reports.contains_key(&report_id) {
            return Err(
                RetentionReportStoreError::DuplicateReport(report_id),
            );
        }

        self.reports.insert(report_id, report);

        Ok(())
    }

    fn get(
        &self,
        report_id: &str,
    ) -> Result<&AnchorPolicyAuditRetentionReport, RetentionReportStoreError> {
        self.reports
            .get(report_id)
            .ok_or_else(|| RetentionReportStoreError::ReportNotFound(
                report_id.to_owned(),
            ))
    }

    fn remove(
        &mut self,
        report_id: &str,
    ) -> Result<AnchorPolicyAuditRetentionReport, RetentionReportStoreError> {
        self.reports
            .remove(report_id)
            .ok_or_else(|| RetentionReportStoreError::ReportNotFound(
                report_id.to_owned(),
            ))
    }

    fn len(&self) -> usize {
        self.reports.len()
    }

    fn is_empty(&self) -> bool {
        self.reports.is_empty()
    }

    fn report_ids(&self) -> Vec<&str> {
        self.reports.keys().map(String::as_str).collect()
    }
}

fn validate_report_id(
    report_id: &str,
) -> Result<(), RetentionReportStoreError> {
    if report_id.trim().is_empty() {
        return Err(RetentionReportStoreError::EmptyReportId);
    }

    if report_id.len() > 128 {
        return Err(RetentionReportStoreError::ReportIdTooLong);
    }

    Ok(())
}
