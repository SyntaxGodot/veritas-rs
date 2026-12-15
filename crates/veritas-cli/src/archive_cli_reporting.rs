use crate::archive_output::{
    ArchiveFinding,
    ArchiveOutput,
    ArchiveStatus,
    FindingSeverity,
};

/// Options controlling human-readable report generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReportOptions {
    pub include_metadata: bool,
    pub include_findings: bool,
    pub maximum_findings: usize,
    pub show_record_ids: bool,
}

impl Default for ArchiveReportOptions {
    fn default() -> Self {
        Self {
            include_metadata: true,
            include_findings: true,
            maximum_findings: 10_000,
            show_record_ids: true,
        }
    }
}

/// Generate a complete human-readable archive report.
pub fn render_report(output: &ArchiveOutput) -> String {
    render_report_with_options(output, &ArchiveReportOptions::default())
}

/// Generate a report with explicit formatting options.
pub fn render_report_with_options(
    output: &ArchiveOutput,
    options: &ArchiveReportOptions,
) -> String {
    let mut report = String::new();

    report.push_str("VERITAS-RS ARCHIVE AUDIT\n");
    report.push_str("=======================\n\n");

    report.push_str(&format!("Operation: {}\n", output.operation));
    report.push_str(&format!(
        "Schema version: {}\n",
        output.schema_version
    ));
    report.push_str(&format!(
        "Status: {}\n",
        status_label(output.status)
    ));

    report.push_str("\nSUMMARY\n");
    report.push_str("-------\n");

    report.push_str(&format!(
        "Records discovered: {}\n",
        output.summary.records_discovered
    ));
    report.push_str(&format!(
        "Records valid:      {}\n",
        output.summary.records_valid
    ));
    report.push_str(&format!(
        "Records invalid:    {}\n",
        output.summary.records_invalid
    ));
    report.push_str(&format!(
        "Generations found:  {}\n",
        output.summary.generations_discovered
    ));
    report.push_str(&format!(
        "Generation gaps:    {}\n",
        output.summary.generation_gaps
    ));
    report.push_str(&format!(
        "Findings:           {}\n",
        output.finding_count()
    ));

    if options.include_findings {
        report.push_str("\nFINDINGS\n");
        report.push_str("--------\n");

        if output.findings.is_empty() {
            report.push_str("No findings.\n");
        } else {
            let displayed = output
                .findings
                .iter()
                .take(options.maximum_findings);

            for (index, finding) in displayed.enumerate() {
                report.push_str(&format!(
                    "{}. [{}] {}: {}\n",
                    index + 1,
                    severity_label(finding.severity),
                    finding.code,
                    finding.message
                ));

                append_finding_context(
                    &mut report,
                    finding,
                    options.show_record_ids,
                );
            }

            if output.findings.len() > options.maximum_findings {
                report.push_str(&format!(
                    "... {} additional finding(s) omitted.\n",
                    output.findings.len() - options.maximum_findings
                ));
            }
        }
    }

    if options.include_metadata {
        report.push_str("\nMETADATA\n");
        report.push_str("--------\n");

        append_optional(
            &mut report,
            "Tool version",
            output.metadata.tool_version.as_deref(),
        );

        append_optional(
            &mut report,
            "Archive fingerprint",
            output.metadata.archive_fingerprint.as_deref(),
        );

        append_optional(
            &mut report,
            "Execution ID",
            output.metadata.execution_id.as_deref(),
        );
    }

    report.push_str("\nEND OF REPORT\n");

    report
}

fn append_finding_context(
    report: &mut String,
    finding: &ArchiveFinding,
    show_record_ids: bool,
) {
    if show_record_ids {
        if let Some(record_id) = &finding.record_id {
            report.push_str(&format!("   Record: {record_id}\n"));
        }
    }

    if let Some(generation) = finding.generation {
        report.push_str(&format!("   Generation: {generation}\n"));
    }
}

fn append_optional(
    report: &mut String,
    label: &str,
    value: Option<&str>,
) {
    if let Some(value) = value {
        report.push_str(&format!("{label}: {value}\n"));
    }
}

fn status_label(status: ArchiveStatus) -> &'static str {
    match status {
        ArchiveStatus::Passed => "PASSED",
        ArchiveStatus::PassedWithWarnings => "PASSED WITH WARNINGS",
        ArchiveStatus::Failed => "FAILED",
    }
}

fn severity_label(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Info => "INFO",
        FindingSeverity::Warning => "WARNING",
        FindingSeverity::Error => "ERROR",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_output::{
        ArchiveFinding,
        ArchiveMetadata,
        ArchiveSummary,
    };

    fn sample_output() -> ArchiveOutput {
        ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::PassedWithWarnings,
            ArchiveSummary {
                records_discovered: 100,
                records_valid: 98,
                records_invalid: 2,
                generations_discovered: 10,
                generation_gaps: 1,
            },
            vec![
                ArchiveFinding::new(
                    "GENERATION_GAP",
                    FindingSeverity::Warning,
                    "Generation 7 is missing",
                )
                .for_generation(7),
                ArchiveFinding::new(
                    "INVALID_RECORD",
                    FindingSeverity::Error,
                    "Record checksum mismatch",
                )
                .for_record("record-42"),
            ],
        )
        .with_metadata(ArchiveMetadata {
            tool_version: Some("1.0.0".to_owned()),
            archive_fingerprint: Some("abc123".to_owned()),
            execution_id: Some("audit-001".to_owned()),
        })
    }

    #[test]
    fn report_contains_heading_and_status() {
        let report = render_report(&sample_output());

        assert!(report.contains("VERITAS-RS ARCHIVE AUDIT"));
        assert!(report.contains("PASSED WITH WARNINGS"));
    }

    #[test]
    fn report_contains_summary_statistics() {
        let report = render_report(&sample_output());

        assert!(report.contains("Records discovered: 100"));
        assert!(report.contains("Records valid:      98"));
        assert!(report.contains("Generation gaps:    1"));
    }

    #[test]
    fn report_contains_finding_details() {
        let report = render_report(&sample_output());

        assert!(report.contains("GENERATION_GAP"));
        assert!(report.contains("INVALID_RECORD"));
        assert!(report.contains("record-42"));
    }

    #[test]
    fn report_contains_metadata() {
        let report = render_report(&sample_output());

        assert!(report.contains("Tool version: 1.0.0"));
        assert!(report.contains("Archive fingerprint: abc123"));
    }

    #[test]
    fn report_can_omit_metadata() {
        let options = ArchiveReportOptions {
            include_metadata: false,
            ..ArchiveReportOptions::default()
        };

        let report =
            render_report_with_options(&sample_output(), &options);

        assert!(!report.contains("METADATA"));
        assert!(!report.contains("abc123"));
    }

    #[test]
    fn report_can_omit_findings() {
        let options = ArchiveReportOptions {
            include_findings: false,
            ..ArchiveReportOptions::default()
        };

        let report =
            render_report_with_options(&sample_output(), &options);

        assert!(!report.contains("FINDINGS"));
        assert!(report.contains("Records discovered: 100"));
    }

    #[test]
    fn report_respects_maximum_findings() {
        let options = ArchiveReportOptions {
            maximum_findings: 1,
            ..ArchiveReportOptions::default()
        };

        let report =
            render_report_with_options(&sample_output(), &options);

        assert!(report.contains("GENERATION_GAP"));
        assert!(!report.contains("INVALID_RECORD"));
        assert!(report.contains("1 additional finding(s) omitted"));
    }

    #[test]
    fn report_can_hide_record_identifiers() {
        let options = ArchiveReportOptions {
            show_record_ids: false,
            ..ArchiveReportOptions::default()
        };

        let report =
            render_report_with_options(&sample_output(), &options);

        assert!(!report.contains("record-42"));
    }

    #[test]
    fn empty_findings_are_reported() {
        let output = ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::Passed,
            ArchiveSummary::default(),
            Vec::new(),
        );

        let report = render_report(&output);

        assert!(report.contains("No findings."));
    }
}
