use crate::archive_cli_errors::{
    ArchiveCliError,
    ArchiveCliErrorCode,
    ArchiveCliErrorKind,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Supported archive output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveOutputFormat {
    Text,
    Json,
}

impl ArchiveOutputFormat {
    pub fn parse(value: &str) -> Result<Self, ArchiveCliError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err(ArchiveCliError::new(
                ArchiveCliErrorCode::InvalidConfiguration,
                ArchiveCliErrorKind::Configuration,
                format!("Unsupported output format: {value}"),
            )
            .with_remediation("Choose either 'text' or 'json'.")),
        }
    }
}

/// Configuration for archive audit commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveCliConfig {
    pub archive_directory: PathBuf,
    pub output_format: ArchiveOutputFormat,
    pub strict_gaps: bool,
    pub fail_on_warning: bool,
    pub verify_integrity: bool,
    pub include_metadata: bool,
    pub max_findings: usize,
}

impl Default for ArchiveCliConfig {
    fn default() -> Self {
        Self {
            archive_directory: PathBuf::from("."),
            output_format: ArchiveOutputFormat::Text,
            strict_gaps: false,
            fail_on_warning: false,
            verify_integrity: true,
            include_metadata: true,
            max_findings: 10_000,
        }
    }
}

impl ArchiveCliConfig {
    pub fn new(archive_directory: impl Into<PathBuf>) -> Self {
        Self {
            archive_directory: archive_directory.into(),
            ..Self::default()
        }
    }

    pub fn with_format(mut self, format: ArchiveOutputFormat) -> Self {
        self.output_format = format;
        self
    }

    pub fn with_strict_gaps(mut self, enabled: bool) -> Self {
        self.strict_gaps = enabled;
        self
    }

    pub fn with_fail_on_warning(mut self, enabled: bool) -> Self {
        self.fail_on_warning = enabled;
        self
    }

    pub fn with_integrity_verification(
        mut self,
        enabled: bool,
    ) -> Self {
        self.verify_integrity = enabled;
        self
    }

    pub fn with_max_findings(
        mut self,
        maximum: usize,
    ) -> Result<Self, ArchiveCliError> {
        if maximum == 0 {
            return Err(ArchiveCliError::new(
                ArchiveCliErrorCode::InvalidConfiguration,
                ArchiveCliErrorKind::Configuration,
                "Maximum findings must be greater than zero",
            ));
        }

        self.max_findings = maximum;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), ArchiveCliError> {
        if self.archive_directory.as_os_str().is_empty() {
            return Err(ArchiveCliError::new(
                ArchiveCliErrorCode::InvalidConfiguration,
                ArchiveCliErrorKind::Configuration,
                "Archive directory cannot be empty",
            ));
        }

        if self.max_findings == 0 {
            return Err(ArchiveCliError::new(
                ArchiveCliErrorCode::InvalidConfiguration,
                ArchiveCliErrorKind::Configuration,
                "Maximum findings must be greater than zero",
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_predictable() {
        let config = ArchiveCliConfig::default();

        assert_eq!(config.archive_directory, PathBuf::from("."));
        assert_eq!(config.output_format, ArchiveOutputFormat::Text);
        assert!(!config.strict_gaps);
        assert!(!config.fail_on_warning);
        assert!(config.verify_integrity);
        assert_eq!(config.max_findings, 10_000);
    }

    #[test]
    fn accepts_json_format() {
        assert_eq!(
            ArchiveOutputFormat::parse("json").unwrap(),
            ArchiveOutputFormat::Json
        );
    }

    #[test]
    fn format_parsing_is_case_insensitive() {
        assert_eq!(
            ArchiveOutputFormat::parse("JSON").unwrap(),
            ArchiveOutputFormat::Json
        );
    }

    #[test]
    fn rejects_unknown_format() {
        assert!(ArchiveOutputFormat::parse("xml").is_err());
    }

    #[test]
    fn builder_updates_configuration() {
        let config = ArchiveCliConfig::new("archives")
            .with_format(ArchiveOutputFormat::Json)
            .with_strict_gaps(true)
            .with_fail_on_warning(true)
            .with_integrity_verification(false);

        assert_eq!(
            config.archive_directory,
            PathBuf::from("archives")
        );
        assert_eq!(config.output_format, ArchiveOutputFormat::Json);
        assert!(config.strict_gaps);
        assert!(config.fail_on_warning);
        assert!(!config.verify_integrity);
    }

    #[test]
    fn rejects_zero_maximum_findings() {
        let result = ArchiveCliConfig::default()
            .with_max_findings(0);

        assert!(result.is_err());
    }

    #[test]
    fn validates_default_configuration() {
        assert!(ArchiveCliConfig::default().validate().is_ok());
    }

    #[test]
    fn rejects_empty_directory() {
        let config = ArchiveCliConfig {
            archive_directory: PathBuf::new(),
            ..ArchiveCliConfig::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn configuration_round_trips_through_json() {
        let original = ArchiveCliConfig::new("archives")
            .with_format(ArchiveOutputFormat::Json)
            .with_strict_gaps(true);

        let json = serde_json::to_string(&original).unwrap();
        let decoded: ArchiveCliConfig =
            serde_json::from_str(&json).unwrap();

        assert_eq!(decoded, original);
    }
}
