use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
    RetentionArchiveEvaluationReportError,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationReportStoreError {
    #[error("report identifier cannot be empty")]
    EmptyIdentifier,

    #[error("report already exists: {0}")]
    DuplicateIdentifier(String),

    #[error("report not found: {0}")]
    NotFound(String),

    #[error("invalid report: {0}")]
    InvalidReport(String),
}

impl From<RetentionArchiveEvaluationReportError>
    for RetentionArchiveEvaluationReportStoreError
{
    fn from(error: RetentionArchiveEvaluationReportError) -> Self {
        Self::InvalidReport(error.to_string())
    }
}

pub trait RetentionArchiveEvaluationReportStore {
    fn insert(
        &mut self,
        report_id: String,
        report: RetentionArchiveEvaluationReport,
    ) -> Result<(), RetentionArchiveEvaluationReportStoreError>;

    fn get(
        &self,
        report_id: &str,
    ) -> Option<&RetentionArchiveEvaluationReport>;

    fn remove(
        &mut self,
        report_id: &str,
    ) -> Result<
        RetentionArchiveEvaluationReport,
        RetentionArchiveEvaluationReportStoreError,
    >;

    fn len(&self) -> usize;

    fn is_empty(&self) -> bool;

    fn report_ids(&self) -> Vec<&str>;

    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportStoreError>;
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryRetentionArchiveEvaluationReportStore {
    reports: BTreeMap<String, RetentionArchiveEvaluationReport>,
}

impl InMemoryRetentionArchiveEvaluationReportStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, report_id: &str) -> bool {
        self.reports.contains_key(report_id)
    }

    pub fn get_mut(
        &mut self,
        report_id: &str,
    ) -> Option<&mut RetentionArchiveEvaluationReport> {
        self.reports.get_mut(report_id)
    }

    pub fn clear(&mut self) {
        self.reports.clear();
    }

    pub fn iter(
        &self,
    ) -> impl Iterator<Item = (&str, &RetentionArchiveEvaluationReport)> {
        self.reports
            .iter()
            .map(|(id, report)| (id.as_str(), report))
    }

    pub fn from_reports<I>(
        reports: I,
    ) -> Result<Self, RetentionArchiveEvaluationReportStoreError>
    where
        I: IntoIterator<Item = (String, RetentionArchiveEvaluationReport)>,
    {
        let mut store = Self::new();

        for (report_id, report) in reports {
            store.insert(report_id, report)?;
        }

        store.validate()?;
        Ok(store)
    }
}

impl RetentionArchiveEvaluationReportStore
    for InMemoryRetentionArchiveEvaluationReportStore
{
    fn insert(
        &mut self,
        report_id: String,
        report: RetentionArchiveEvaluationReport,
    ) -> Result<(), RetentionArchiveEvaluationReportStoreError> {
        if report_id.trim().is_empty() {
            return Err(
                RetentionArchiveEvaluationReportStoreError::EmptyIdentifier,
            );
        }

        report.validate()?;

        if self.reports.contains_key(&report_id) {
            return Err(
                RetentionArchiveEvaluationReportStoreError::DuplicateIdentifier(
                    report_id,
                ),
            );
        }

        self.reports.insert(report_id, report);
        Ok(())
    }

    fn get(
        &self,
        report_id: &str,
    ) -> Option<&RetentionArchiveEvaluationReport> {
        self.reports.get(report_id)
    }

    fn remove(
        &mut self,
        report_id: &str,
    ) -> Result<
        RetentionArchiveEvaluationReport,
        RetentionArchiveEvaluationReportStoreError,
    > {
        self.reports
            .remove(report_id)
            .ok_or_else(|| {
                RetentionArchiveEvaluationReportStoreError::NotFound(
                    report_id.to_owned(),
                )
            })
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

    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportStoreError> {
        for (report_id, report) in &self.reports {
            if report_id.trim().is_empty() {
                return Err(
                    RetentionArchiveEvaluationReportStoreError::EmptyIdentifier,
                );
            }

            report.validate()?;
        }

        Ok(())
    }
}
