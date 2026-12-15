use crate::archive_cli_snapshot::ArchiveSnapshot;
use crate::archive_output::{ArchiveFinding, ArchiveStatus, FindingSeverity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Difference between two unsigned counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterDiff {
    pub before: u64,
    pub after: u64,
    pub delta: i128,
}

impl CounterDiff {
    pub fn new(before: u64, after: u64) -> Self {
        Self {
            before,
            after,
            delta: i128::from(after) - i128::from(before),
        }
    }

    pub fn increased(&self) -> bool {
        self.delta > 0
    }

    pub fn decreased(&self) -> bool {
        self.delta < 0
    }

    pub fn unchanged(&self) -> bool {
        self.delta == 0
    }
}

/// Changes in archive summary counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSummaryDiff {
    pub records_discovered: CounterDiff,
    pub records_valid: CounterDiff,
    pub records_invalid: CounterDiff,
    pub generations_discovered: CounterDiff,
    pub generation_gaps: CounterDiff,
}

/// Summary of differences between two archive snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSnapshotDiff {
    pub before_snapshot_id: String,
    pub after_snapshot_id: String,
    pub status_changed: bool,
    pub before_status: ArchiveStatus,
    pub after_status: ArchiveStatus,
    pub summary: ArchiveSummaryDiff,
    pub added_findings: Vec<ArchiveFinding>,
    pub removed_findings: Vec<ArchiveFinding>,
    pub new_error_count: usize,
    pub new_warning_count: usize,
}

impl ArchiveSnapshotDiff {
    pub fn has_changes(&self) -> bool {
        self.status_changed
            || !self.summary.records_discovered.unchanged()
            || !self.summary.records_valid.unchanged()
            || !self.summary.records_invalid.unchanged()
            || !self.summary.generations_discovered.unchanged()
            || !self.summary.generation_gaps.unchanged()
            || !self.added_findings.is_empty()
            || !self.removed_findings.is_empty()
    }

    pub fn has_regressions(&self) -> bool {
        self.summary.records_invalid.increased()
            || self.summary.generation_gaps.increased()
            || self.new_error_count > 0
            || (self.after_status == ArchiveStatus::Failed
                && self.before_status != ArchiveStatus::Failed)
    }
}

/// Compare two snapshots without mutating either input.
pub fn compare_snapshots(
    before: &ArchiveSnapshot,
    after: &ArchiveSnapshot,
) -> ArchiveSnapshotDiff {
    let before_findings = finding_counts(&before.output.findings);
    let after_findings = finding_counts(&after.output.findings);

    let mut added_findings = Vec::new();
    let mut removed_findings = Vec::new();

    for (key, after_count) in &after_findings {
        let before_count = before_findings.get(key).copied().unwrap_or(0);

        if *after_count > before_count {
            let difference = after_count - before_count;

            for _ in 0..difference {
                if let Some(finding) = after
                    .output
                    .findings
                    .iter()
                    .find(|candidate| finding_key(candidate) == *key)
                {
                    added_findings.push(finding.clone());
                }
            }
        }
    }

    for (key, before_count) in &before_findings {
        let after_count = after_findings.get(key).copied().unwrap_or(0);

        if *before_count > after_count {
            let difference = before_count - after_count;

            for _ in 0..difference {
                if let Some(finding) = before
                    .output
                    .findings
                    .iter()
                    .find(|candidate| finding_key(candidate) == *key)
                {
                    removed_findings.push(finding.clone());
                }
            }
        }
    }

    let new_error_count = added_findings
        .iter()
        .filter(|finding| finding.severity == FindingSeverity::Error)
        .count();

    let new_warning_count = added_findings
        .iter()
        .filter(|finding| finding.severity == FindingSeverity::Warning)
        .count();

    let before_summary = &before.output.summary;
    let after_summary = &after.output.summary;

    ArchiveSnapshotDiff {
        before_snapshot_id: before.snapshot_id.clone(),
        after_snapshot_id: after.snapshot_id.clone(),
        status_changed: before.output.status != after.output.status,
        before_status: before.output.status,
        after_status: after.output.status,
        summary: ArchiveSummaryDiff {
            records_discovered: CounterDiff::new(
                before_summary.records_discovered,
                after_summary.records_discovered,
            ),
            records_valid: CounterDiff::new(
                before_summary.records_valid,
                after_summary.records_valid,
            ),
            records_invalid: CounterDiff::new(
                before_summary.records_invalid,
                after_summary.records_invalid,
            ),
            generations_discovered: CounterDiff::new(
                before_summary.generations_discovered,
                after_summary.generations_discovered,
            ),
            generation_gaps: CounterDiff::new(
                before_summary.generation_gaps,
                after_summary.generation_gaps,
            ),
        },
        added_findings,
        removed_findings,
        new_error_count,
        new_warning_count,
    }
}

fn finding_key(finding: &ArchiveFinding) -> String {
    format!(
        "{}|{:?}|{}|{}|{}",
        finding.code,
        finding.severity,
        finding.message,
        finding.record_id.as_deref().unwrap_or(""),
        finding
            .generation
            .map(|value| value.to_string())
            .unwrap_or_default()
    )
}

fn finding_counts(findings: &[ArchiveFinding]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();

    for finding in findings {
        *counts.entry(finding_key(finding)).or_insert(0) += 1;
    }

    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_output::{
        ArchiveFinding,
        ArchiveStatus,
        ArchiveSummary,
    };
    use crate::archive_cli_snapshot::ArchiveSnapshot;

    fn snapshot(
        id: &str,
        records: u64,
        invalid: u64,
        gaps: u64,
        status: ArchiveStatus,
        findings: Vec<ArchiveFinding>,
    ) -> ArchiveSnapshot {
        let output = crate::archive_output::ArchiveOutput::new(
            "archive_audit",
            status,
            ArchiveSummary {
                records_discovered: records,
                records_valid: records - invalid,
                records_invalid: invalid,
                generations_discovered: records,
                generation_gaps: gaps,
            },
            findings,
        );

        ArchiveSnapshot::capture_at(id, 1_700_000_000, output).unwrap()
    }

    #[test]
    fn calculates_positive_and_negative_deltas() {
        let increase = CounterDiff::new(10, 15);
        let decrease = CounterDiff::new(15, 10);

        assert_eq!(increase.delta, 5);
        assert!(increase.increased());
        assert_eq!(decrease.delta, -5);
        assert!(decrease.decreased());
    }

    #[test]
    fn identifies_unchanged_counter() {
        let diff = CounterDiff::new(10, 10);

        assert!(diff.unchanged());
        assert_eq!(diff.delta, 0);
    }

    #[test]
    fn compares_archive_statistics() {
        let before = snapshot(
            "before",
            100,
            1,
            0,
            ArchiveStatus::Passed,
            Vec::new(),
        );

        let after = snapshot(
            "after",
            120,
            3,
            2,
            ArchiveStatus::Failed,
            Vec::new(),
        );

        let diff = compare_snapshots(&before, &after);

        assert_eq!(diff.summary.records_discovered.delta, 20);
        assert_eq!(diff.summary.records_invalid.delta, 2);
        assert_eq!(diff.summary.generation_gaps.delta, 2);
        assert!(diff.status_changed);
        assert!(diff.has_regressions());
        assert!(diff.has_changes());
    }

    #[test]
    fn identifies_added_findings() {
        let finding = ArchiveFinding::new(
            "INVALID_RECORD",
            FindingSeverity::Error,
            "Invalid checksum",
        );

        let before = snapshot(
            "before",
            10,
            0,
            0,
            ArchiveStatus::Passed,
            Vec::new(),
        );

        let after = snapshot(
            "after",
            10,
            1,
            0,
            ArchiveStatus::Failed,
            vec![finding],
        );

        let diff = compare_snapshots(&before, &after);

        assert_eq!(diff.added_findings.len(), 1);
        assert_eq!(diff.new_error_count, 1);
        assert!(diff.has_regressions());
    }

    #[test]
    fn identifies_removed_findings() {
        let finding = ArchiveFinding::new(
            "GENERATION_GAP",
            FindingSeverity::Warning,
            "Missing generation",
        );

        let before = snapshot(
            "before",
            10,
            0,
            1,
            ArchiveStatus::PassedWithWarnings,
            vec![finding],
        );

        let after = snapshot(
            "after",
            10,
            0,
            0,
            ArchiveStatus::Passed,
            Vec::new(),
        );

        let diff = compare_snapshots(&before, &after);

        assert_eq!(diff.removed_findings.len(), 1);
        assert_eq!(diff.new_warning_count, 0);
        assert!(!diff.has_regressions());
    }

    #[test]
    fn identical_snapshots_have_no_changes() {
        let before = snapshot(
            "before",
            10,
            0,
            0,
            ArchiveStatus::Passed,
            Vec::new(),
        );

        let after = snapshot(
            "after",
            10,
            0,
            0,
            ArchiveStatus::Passed,
            Vec::new(),
        );

        let diff = compare_snapshots(&before, &after);

        assert!(!diff.has_changes());
        assert!(!diff.has_regressions());
    }

    #[test]
    fn duplicate_findings_are_counted_correctly() {
        let finding = ArchiveFinding::new(
            "DUPLICATE",
            FindingSeverity::Warning,
            "Duplicate record",
        );

        let before = snapshot(
            "before",
            10,
            0,
            0,
            ArchiveStatus::Passed,
            vec![finding.clone()],
        );

        let after = snapshot(
            "after",
            10,
            0,
            0,
            ArchiveStatus::PassedWithWarnings,
            vec![finding.clone(), finding],
        );

        let diff = compare_snapshots(&before, &after);

        assert_eq!(diff.added_findings.len(), 1);
        assert_eq!(diff.new_warning_count, 1);
    }

    #[test]
    fn serializes_diff_as_json() {
        let before = snapshot(
            "before",
            10,
            0,
            0,
            ArchiveStatus::Passed,
            Vec::new(),
        );

        let after = snapshot(
            "after",
            12,
            0,
            0,
            ArchiveStatus::Passed,
            Vec::new(),
        );

        let diff = compare_snapshots(&before, &after);
        let json = serde_json::to_string(&diff).unwrap();

        assert!(json.contains("before_snapshot_id"));
        assert!(json.contains("after_snapshot_id"));
    }
}
