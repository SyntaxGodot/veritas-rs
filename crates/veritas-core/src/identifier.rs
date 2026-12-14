
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::{VeritasError, VeritasResult};

/// Supported identifier categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentifierKind {
    /// Research experiment.
    Experiment,
    /// Verification execution.
    Verification,
    /// Stored artifact.
    Artifact,
    /// Evidence record.
    Evidence,
}

/// A validated, typed VERITAS-RS identifier.
///
/// Format: `prefix_<identifier>`
///
/// Examples:
/// - `exp_001`
— `ver_001`
/// - `art_001`
/// - `evd_001`
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VeritasId {
    kind: IdentifierKind,
    value: String,
}

impl VeritasId {
    /// Creates a new validated identifier.
    pub fn new(
        kind: IdentifierKind,
        value: impl Into<String>,
    ) -> VeritasResult<Self> {
        let value = value.into();

        if value.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Identifier cannot be empty.".to_owned(),
            ));
        }

        if value.len() > 128 {
            return Err(VeritasError::InvalidInput(
                "Identifier cannot exceed 128 bytes.".to_owned(),
            ));
        }

        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(VeritasError::InvalidInput(
                "Identifier may contain only ASCII letters, digits, underscores, and hyphens."
                    .to_owned(),
            ));
        }

        if !value.starts_with(kind.prefix()) {
            return Err(VeritasError::InvalidInput(
                "Identifier prefix does not match its category.".to_owned(),
            ));
        }

        Ok(Self { kind, value })
    }

    /// Returns the identifier category.
    #[must_use]
    pub fn kind(&self) -> IdentifierKind {
        self.kind
    }

    /// Returns the identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Returns the category prefix.
    #[must_use]
    pub fn prefix(&self) -> &'static str {
        self.kind.prefix()
    }
}

impl IdentifierKind {
    /// Returns the canonical prefix for this identifier category.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Experiment => "exp_",
            Self::Verification => "ver_",
            Self::Artifact => "art_",
            Self::Evidence => "evd_",
        }
    }
}

impl fmt::Display for VeritasId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.value)
    }
}

impl FromStr for VeritasId {
    type Err = VeritasError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let kind = if value.starts_with("exp_") {
            IdentifierKind::Experiment
        } else if value.starts_with("ver_") {
            IdentifierKind::Verification
        } else if value.starts_with("art_") {
            IdentifierKind::Artifact
        } else if value.starts_with("evd_") {
            IdentifierKind::Evidence
        } else {
            return Err(VeritasError::InvalidInput(
                "Unknown identifier prefix.".to_owned(),
            ));
        };

        Self::new(kind, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_experiment_identifier() {
        let id = VeritasId::new(
            IdentifierKind::Experiment,
            "exp_001",
        )
        .unwrap();

        assert_eq!(id.as_str(), "exp_001");
        assert_eq!(id.kind(), IdentifierKind::Experiment);
    }

    #[test]
    fn creates_all_identifier_categories() {
        let cases = [
            (IdentifierKind::Experiment, "exp_001"),
            (IdentifierKind::Verification, "ver_001"),
            (IdentifierKind::Artifact, "art_001"),
            (IdentifierKind::Evidence, "evd_001"),
        ];

        for (kind, value) in cases {
            let id = VeritasId::new(kind, value).unwrap();
            assert_eq!(id.kind(), kind);
        }
    }

    #[test]
    fn rejects_empty_identifier() {
        assert!(
            VeritasId::new(IdentifierKind::Experiment, "").is_err()
        );
    }

    #[test]
    fn rejects_wrong_prefix() {
        assert!(
            VeritasId::new(
                IdentifierKind::Experiment,
                "ver_001"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_characters() {
        assert!(
            VeritasId::new(
                IdentifierKind::Experiment,
                "exp_001/../../secret"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_identifier_longer_than_limit() {
        let value = format!("exp_{}", "a".repeat(125));

        assert!(
            VeritasId::new(
                IdentifierKind::Experiment,
                value
            )
            .is_err()
        );
    }

    #[test]
    fn parses_identifier_from_string() {
        let id: VeritasId = "ver_2026_001".parse().unwrap();

        assert_eq!(id.kind(), IdentifierKind::Verification);
        assert_eq!(id.as_str(), "ver_2026_001");
    }

    #[test]
    fn rejects_unknown_prefix() {
        assert!("unknown_001".parse::<VeritasId>().is_err());
    }

    #[test]
    fn displays_identifier() {
        let id = VeritasId::new(
            IdentifierKind::Artifact,
            "art_model_001",
        )
        .unwrap();

        assert_eq!(id.to_string(), "art_model_001");
    }

    #[test]
    fn serializes_and_deserializes_identifier() {
        let id = VeritasId::new(
            IdentifierKind::Evidence,
            "evd_001",
        )
        .unwrap();

        let json = serde_json::to_string(&id).unwrap();
        let restored: VeritasId =
            serde_json::from_str(&json).unwrap();

        assert_eq!(id, restored);
    }
}
