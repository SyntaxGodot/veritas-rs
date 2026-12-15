use crate::archive_output::{ArchiveOutput, ArchiveStatus};
use std::process::ExitCode;

/// Stable process exit codes for VERITAS-RS archive commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ArchiveExitCode {
    Success = 0,
    Warning = 2,
    AuditFailure = 1,
    InternalError = 3,
}

impl ArchiveExitCode {
    /// Return the numeric process exit code.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Convert the value into a process ExitCode.
    pub const fn into_process_code(self) -> ExitCode {
        ExitCode::from(self.as_u8())
    }

    /// Determine an exit code from an archive result.
    pub fn from_output(output: &ArchiveOutput) -> Self {
        if output.has_errors() || output.status == ArchiveStatus::Failed {
            return Self::AuditFailure;
        }

        if output.has_warnings()
            || output.status == ArchiveStatus::PassedWithWarnings
        {
            return Self::Warning;
        }

        Self::Success
    }

    /// Determine an exit code from an operation result.
    pub fn from_result<T, E>(result: &Result<T, E>) -> Self {
        match result {
            Ok(_) => Self::Success,
            Err(_) => Self::InternalError,
        }
    }
}

impl From<ArchiveExitCode> for ExitCode {
    fn from(code: ArchiveExitCode) -> Self {
        code.into_process_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_output::{
        ArchiveFinding, ArchiveSummary, FindingSeverity,
    };

    fn output(status: ArchiveStatus) -> ArchiveOutput {
        ArchiveOutput::new(
            "archive_audit",
            status,
            ArchiveSummary::default(),
            Vec::new(),
        )
    }

    #[test]
    fn success_has_exit_code_zero() {
        assert_eq!(
            ArchiveExitCode::from_output(&output(ArchiveStatus::Passed)),
            ArchiveExitCode::Success
        );
        assert_eq!(ArchiveExitCode::Success.as_u8(), 0);
    }

    #[test]
    fn warnings_have_exit_code_two() {
        assert_eq!(
            ArchiveExitCode::from_output(
                &output(ArchiveStatus::PassedWithWarnings)
            ),
            ArchiveExitCode::Warning
        );
        assert_eq!(ArchiveExitCode::Warning.as_u8(), 2);
    }

    #[test]
    fn failures_have_exit_code_one() {
        assert_eq!(
            ArchiveExitCode::from_output(&output(ArchiveStatus::Failed)),
            ArchiveExitCode::AuditFailure
        );
        assert_eq!(ArchiveExitCode::AuditFailure.as_u8(), 1);
    }

    #[test]
    fn internal_errors_have_exit_code_three() {
        let result: Result<(), &str> = Err("internal error");

        assert_eq!(
            ArchiveExitCode::from_result(&result),
            ArchiveExitCode::InternalError
        );
        assert_eq!(ArchiveExitCode::InternalError.as_u8(), 3);
    }

    #[test]
    fn error_finding_overrides_passed_status() {
        let mut result = output(ArchiveStatus::Passed);

        result.findings.push(ArchiveFinding::new(
            "INVALID_RECORD",
            FindingSeverity::Error,
            "Invalid record",
        ));

        assert_eq!(
            ArchiveExitCode::from_output(&result),
            ArchiveExitCode::AuditFailure
        );
    }

    #[test]
    fn warning_finding_changes_success_to_warning() {
        let mut result = output(ArchiveStatus::Passed);

        result.findings.push(ArchiveFinding::new(
            "GENERATION_GAP",
            FindingSeverity::Warning,
            "Generation gap detected",
        ));

        assert_eq!(
            ArchiveExitCode::from_output(&result),
            ArchiveExitCode::Warning
        );
    }

    #[test]
    fn errors_take_precedence_over_warnings() {
        let mut result = output(ArchiveStatus::PassedWithWarnings);

        result.findings.push(ArchiveFinding::new(
            "INVALID_RECORD",
            FindingSeverity::Error,
            "Invalid record",
        ));

        assert_eq!(
            ArchiveExitCode::from_output(&result),
            ArchiveExitCode::AuditFailure
        );
    }
}
