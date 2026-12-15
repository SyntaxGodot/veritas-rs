use serde::{Deserialize, Serialize};
use std::fmt;

/// Stable identifiers for archive CLI errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArchiveCliErrorCode {
    InvalidArguments,
    InvalidConfiguration,
    ArchiveNotFound,
    ArchiveAccessDenied,
    ArchiveReadFailed,
    ArchiveFormatInvalid,
    SerializationFailed,
    VerificationFailed,
    InternalError,
}

/// Classification of an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveCliErrorKind {
    UserInput,
    Configuration,
    Filesystem,
    DataIntegrity,
    Serialization,
    Internal,
}

/// Structured error returned by archive CLI operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveCliError {
    pub code: ArchiveCliErrorCode,
    pub kind: ArchiveCliErrorKind,
    pub message: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl ArchiveCliError {
    pub fn new(
        code: ArchiveCliErrorCode,
        kind: ArchiveCliErrorKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            kind,
            message: message.into(),
            context: None,
            remediation: None,
        }
    }

    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }

    pub fn with_remediation(
        mut self,
        remediation: impl Into<String>,
    ) -> Self {
        self.remediation = Some(remediation.into());
        self
    }

    pub fn invalid_arguments(message: impl Into<String>) -> Self {
        Self::new(
            ArchiveCliErrorCode::InvalidArguments,
            ArchiveCliErrorKind::UserInput,
            message,
        )
        .with_remediation("Review the command help and supplied arguments.")
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            ArchiveCliErrorCode::InternalError,
            ArchiveCliErrorKind::Internal,
            message,
        )
    }

    pub fn code_str(&self) -> &'static str {
        match self.code {
            ArchiveCliErrorCode::InvalidArguments => "INVALID_ARGUMENTS",
            ArchiveCliErrorCode::InvalidConfiguration => "INVALID_CONFIGURATION",
            ArchiveCliErrorCode::ArchiveNotFound => "ARCHIVE_NOT_FOUND",
            ArchiveCliErrorCode::ArchiveAccessDenied => "ARCHIVE_ACCESS_DENIED",
            ArchiveCliErrorCode::ArchiveReadFailed => "ARCHIVE_READ_FAILED",
            ArchiveCliErrorCode::ArchiveFormatInvalid => "ARCHIVE_FORMAT_INVALID",
            ArchiveCliErrorCode::SerializationFailed => "SERIALIZATION_FAILED",
            ArchiveCliErrorCode::VerificationFailed => "VERIFICATION_FAILED",
            ArchiveCliErrorCode::InternalError => "INTERNAL_ERROR",
        }
    }
}

impl fmt::Display for ArchiveCliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code_str(), self.message)?;

        if let Some(context) = &self.context {
            write!(f, "\nContext: {context}")?;
        }

        if let Some(remediation) = &self.remediation {
            write!(f, "\nSuggested action: {remediation}")?;
        }

        Ok(())
    }
}

impl std::error::Error for ArchiveCliError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_structured_error() {
        let error = ArchiveCliError::invalid_arguments(
            "Missing archive directory",
        );

        assert_eq!(
            error.code,
            ArchiveCliErrorCode::InvalidArguments
        );

        assert_eq!(
            error.kind,
            ArchiveCliErrorKind::UserInput
        );

        assert!(error.remediation.is_some());
    }

    #[test]
    fn supports_context_and_remediation() {
        let error = ArchiveCliError::new(
            ArchiveCliErrorCode::ArchiveReadFailed,
            ArchiveCliErrorKind::Filesystem,
            "Unable to read archive",
        )
        .with_context("archives/production")
        .with_remediation("Check filesystem permissions.");

        assert_eq!(
            error.context.as_deref(),
            Some("archives/production")
        );

        assert!(error.to_string().contains("Suggested action"));
    }

    #[test]
    fn displays_stable_error_code() {
        let error = ArchiveCliError::internal("Unexpected failure");

        let displayed = error.to_string();

        assert!(displayed.contains("[INTERNAL_ERROR]"));
        assert!(displayed.contains("Unexpected failure"));
    }

    #[test]
    fn serializes_error_to_json() {
        let error = ArchiveCliError::invalid_arguments("Invalid path");

        let json = serde_json::to_string(&error)
            .expect("serialize error");

        assert!(json.contains("INVALID_ARGUMENTS"));
        assert!(json.contains("user_input"));
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(
            ArchiveCliError::new(
                ArchiveCliErrorCode::ArchiveNotFound,
                ArchiveCliErrorKind::Filesystem,
                "Not found",
            )
            .code_str(),
            "ARCHIVE_NOT_FOUND"
        );
    }
}
