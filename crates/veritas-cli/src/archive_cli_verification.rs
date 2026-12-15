use crate::archive_cli_fingerprint::{
    FingerprintError,
    SnapshotFingerprint,
};
use crate::archive_cli_schema::{
    validate_output_schema,
    SchemaVersion,
};
use crate::archive_cli_snapshot::ArchiveSnapshot;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Overall result of snapshot verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    Verified,
    Failed,
}

/// Individual verification check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub name: String,
    pub passed: bool,
    pub message: String,
}

/// Complete verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotVerificationReport {
    pub snapshot_id: String,
    pub status: VerificationStatus,
    pub checks: Vec<VerificationCheck>,
}

impl SnapshotVerificationReport {
    fn new(snapshot_id: String) -> Self {
        Self {
            snapshot_id,
            status: VerificationStatus::Verified,
            checks: Vec::new(),
        }
    }

    fn add_check(
        &mut self,
        name: impl Into<String>,
        passed: bool,
        message: impl Into<String>,
    ) {
        if !passed {
            self.status = VerificationStatus::Failed;
        }

        self.checks.push(VerificationCheck {
            name: name.into(),
            passed,
            message: message.into(),
        });
    }

    pub fn is_verified(&self) -> bool {
        self.status == VerificationStatus::Verified
    }

    pub fn failed_checks(&self) -> usize {
        self.checks.iter().filter(|check| !check.passed).count()
    }

    pub fn passed_checks(&self) -> usize {
        self.checks.iter().filter(|check| check.passed).count()
    }
}

/// Errors encountered while performing verification.
#[derive(Debug)]
pub enum VerificationError {
    Fingerprint(FingerprintError),
}

impl fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fingerprint(error) => {
                write!(formatter, "fingerprint verification error: {error}")
            }
        }
    }
}

impl std::error::Error for VerificationError {}

/// Verify a snapshot against an expected fingerprint.
///
/// A failed check is represented in the report. An unsupported fingerprint
/// algorithm or serialization failure is returned as an operational error.
pub fn verify_snapshot(
    snapshot: &ArchiveSnapshot,
    expected_fingerprint: &SnapshotFingerprint,
) -> Result<SnapshotVerificationReport, VerificationError> {
    let mut report =
        SnapshotVerificationReport::new(snapshot.snapshot_id.clone());

    let snapshot_valid = snapshot.validate().is_ok();

    report.add_check(
        "snapshot_structure",
        snapshot_valid,
        if snapshot_valid {
            "Snapshot structure is valid"
        } else {
            "Snapshot structure validation failed"
        },
    );

    let schema_valid = validate_output_schema(
        &snapshot.output,
        &SchemaVersion::parse("1.0.0").expect("valid static schema version"),
    )
    .is_ok();

    report.add_check(
        "schema_compatibility",
        schema_valid,
        if schema_valid {
            "Snapshot schema is compatible"
        } else {
            "Snapshot schema is incompatible"
        },
    );

    let fingerprint_valid = expected_fingerprint
        .verify(snapshot)
        .map_err(VerificationError::Fingerprint)?;

    report.add_check(
        "fingerprint_integrity",
        fingerprint_valid,
        if fingerprint_valid {
            "Snapshot fingerprint matches"
        } else {
            "Snapshot fingerprint does not match"
        },
    );

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_cli_fingerprint::SnapshotFingerprint;
    use crate::archive_output::{
        ArchiveOutput,
        ArchiveStatus,
        ArchiveSummary,
    };
    use crate::archive_cli_snapshot::ArchiveSnapshot;

    fn sample_snapshot(id: &str, records: u64) -> ArchiveSnapshot {
        let output = ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::Passed,
            ArchiveSummary {
                records_discovered: records,
                records_valid: records,
                records_invalid: 0,
                generations_discovered: records,
                generation_gaps: 0,
            },
            Vec::new(),
        );

        ArchiveSnapshot::capture_at(id, 1_700_000_000, output).unwrap()
    }

    #[test]
    fn verifies_valid_snapshot() {
        let snapshot = sample_snapshot("snapshot-1", 10);
        let fingerprint =
            SnapshotFingerprint::calculate(&snapshot).unwrap();

        let report = verify_snapshot(&snapshot, &fingerprint).unwrap();

        assert!(report.is_verified());
        assert_eq!(report.failed_checks(), 0);
        assert_eq!(report.passed_checks(), 3);
    }

    #[test]
    fn detects_fingerprint_mismatch() {
        let original = sample_snapshot("snapshot-1", 10);
        let changed = sample_snapshot("snapshot-1", 20);

        let fingerprint =
            SnapshotFingerprint::calculate(&original).unwrap();

        let report = verify_snapshot(&changed, &fingerprint).unwrap();

        assert!(!report.is_verified());
        assert!(report.failed_checks() > 0);
    }

    #[test]
    fn report_is_serializable() {
        let snapshot = sample_snapshot("snapshot-1", 10);
        let fingerprint =
            SnapshotFingerprint::calculate(&snapshot).unwrap();

        let report = verify_snapshot(&snapshot, &fingerprint).unwrap();

        let json = serde_json::to_string(&report).unwrap();
        let decoded: SnapshotVerificationReport =
            serde_json::from_str(&json).unwrap();

        assert_eq!(report, decoded);
    }

    #[test]
    fn counts_passed_and_failed_checks() {
        let mut report =
            SnapshotVerificationReport::new("snapshot-1".to_owned());

        report.add_check("first", true, "passed");
        report.add_check("second", false, "failed");

        assert_eq!(report.passed_checks(), 1);
        assert_eq!(report.failed_checks(), 1);
        assert_eq!(report.status, VerificationStatus::Failed);
    }
}
