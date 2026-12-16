use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] = b"VERITAS-RS-POLICY-RULE-V1\0";
const MAX_RULE_ID_LENGTH: usize = 128;
const MAX_DESCRIPTION_LENGTH: usize = 2048;
const MAX_PARAMETERS: usize = 128;
const MAX_PARAMETER_LENGTH: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PolicyCategory {
    ArtifactIntegrity,
    DependencyIntegrity,
    ExecutionIntegrity,
    Reproducibility,
    Environment,
    Security,
    Provenance,
    DataQuality,
    NumericalReliability,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicySeverity {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyRuleStatus {
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyOperator {
    Equals,
    NotEquals,
    GreaterThan,
    GreaterThanOrEqual,
    LessThan,
    LessThanOrEqual,
    Exists,
    NotExists,
    Contains,
    NotContains,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub schema_version: u32,
    pub rule_id: String,
    pub name: String,
    pub description: String,
    pub category: PolicyCategory,
    pub severity: PolicySeverity,
    pub status: PolicyRuleStatus,
    pub field: String,
    pub operator: PolicyOperator,
    pub expected_value: Option<String>,
    pub parameters: BTreeMap<String, String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub rule_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyRuleError {
    #[error("rule identifier is invalid")]
    InvalidRuleId,

    #[error("rule name is invalid")]
    InvalidName,

    #[error("rule description exceeds the permitted length")]
    InvalidDescription,

    #[error("rule field is invalid")]
    InvalidField,

    #[error("rule operator and expected value are inconsistent")]
    InvalidOperatorConfiguration,

    #[error("rule parameters exceed configured limits")]
    InvalidParameters,

    #[error("rule timestamps are invalid")]
    InvalidTimestamps,

    #[error("rule digest does not match its contents")]
    DigestMismatch,

    #[error("unsupported policy rule schema version")]
    UnsupportedVersion,
}

impl PolicyRule {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn create(
        rule_id: String,
        name: String,
        description: String,
        category: PolicyCategory,
        severity: PolicySeverity,
        status: PolicyRuleStatus,
        field: String,
        operator: PolicyOperator,
        expected_value: Option<String>,
        parameters: BTreeMap<String, String>,
        created_at: u64,
        updated_at: u64,
    ) -> Result<Self, PolicyRuleError> {
        let mut rule = Self {
            schema_version: Self::CURRENT_VERSION,
            rule_id,
            name,
            description,
            category,
            severity,
            status,
            field,
            operator,
            expected_value,
            parameters,
            created_at,
            updated_at,
            rule_digest: [0u8; 32],
        };

        rule.validate_fields()?;
        rule.rule_digest = rule.calculate_digest();

        Ok(rule)
    }

    pub fn validate(&self) -> Result<(), PolicyRuleError> {
        if self.schema_version != Self::CURRENT_VERSION {
            return Err(PolicyRuleError::UnsupportedVersion);
        }

        self.validate_fields()?;

        if self.rule_digest != self.calculate_digest() {
            return Err(PolicyRuleError::DigestMismatch);
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), PolicyRuleError> {
        if self.rule_id.trim().is_empty()
            || self.rule_id.len() > MAX_RULE_ID_LENGTH
            || self.rule_id.trim() != self.rule_id
        {
            return Err(PolicyRuleError::InvalidRuleId);
        }

        if self.name.trim().is_empty()
            || self.name.len() > MAX_RULE_ID_LENGTH
            || self.name.trim() != self.name
        {
            return Err(PolicyRuleError::InvalidName);
        }

        if self.description.len() > MAX_DESCRIPTION_LENGTH {
            return Err(PolicyRuleError::InvalidDescription);
        }

        if self.field.trim().is_empty()
            || self.field.len() > MAX_RULE_ID_LENGTH
            || self.field.trim() != self.field
        {
            return Err(PolicyRuleError::InvalidField);
        }

        let value_required = !matches!(
            self.operator,
            PolicyOperator::Exists | PolicyOperator::NotExists
        );

        if value_required != self.expected_value.is_some() {
            return Err(
                PolicyRuleError::InvalidOperatorConfiguration,
            );
        }

        if self.expected_value.as_ref().is_some_and(|value| {
            value.len() > MAX_PARAMETER_LENGTH
        }) {
            return Err(PolicyRuleError::InvalidParameters);
        }

        if self.parameters.len() > MAX_PARAMETERS
            || self.parameters.iter().any(|(key, value)| {
                key.trim().is_empty()
                    || key.len() > MAX_RULE_ID_LENGTH
                    || value.len() > MAX_PARAMETER_LENGTH
            })
        {
            return Err(PolicyRuleError::InvalidParameters);
        }

        if self.created_at == 0
            || self.updated_at < self.created_at
        {
            return Err(PolicyRuleError::InvalidTimestamps);
        }

        Ok(())
    }

    fn calculate_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();

        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(self.schema_version.to_be_bytes());

        Self::update_string(&mut hasher, &self.rule_id);
        Self::update_string(&mut hasher, &self.name);
        Self::update_string(&mut hasher, &self.description);
        Self::update_string(&mut hasher, &self.field);

        hasher.update([self.category.clone() as u8]);
        hasher.update([self.severity.clone() as u8]);
        hasher.update([self.status.clone() as u8]);
        hasher.update([self.operator.clone() as u8]);

        match &self.expected_value {
            Some(value) => {
                hasher.update([1u8]);
                Self::update_string(&mut hasher, value);
            }
            None => hasher.update([0u8]),
        }

        hasher.update((self.parameters.len() as u64).to_be_bytes());

        for (key, value) in &self.parameters {
            Self::update_string(&mut hasher, key);
            Self::update_string(&mut hasher, value);
        }

        hasher.update(self.created_at.to_be_bytes());
        hasher.update(self.updated_at.to_be_bytes());

        hasher.finalize().into()
    }

    fn update_string(hasher: &mut Sha256, value: &str) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }

    pub fn digest_hex(&self) -> String {
        self.rule_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn is_enabled(&self) -> bool {
        self.status == PolicyRuleStatus::Enabled
    }

    pub fn is_blocking(&self) -> bool {
        self.is_enabled()
            && matches!(
                self.severity,
                PolicySeverity::Error | PolicySeverity::Critical
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PolicyRule {
        PolicyRule::create(
            "artifact-sha256-required".to_string(),
            "Artifact digest required".to_string(),
            "Every verified artifact must have a SHA-256 digest.".to_string(),
            PolicyCategory::ArtifactIntegrity,
            PolicySeverity::Critical,
            PolicyRuleStatus::Enabled,
            "artifact.digest".to_string(),
            PolicyOperator::Exists,
            None,
            BTreeMap::new(),
            100,
            100,
        )
        .expect("valid rule")
    }

    #[test]
    fn creates_valid_rule() {
        assert!(sample().validate().is_ok());
    }

    #[test]
    fn calculates_deterministic_digest() {
        assert_eq!(sample().rule_digest, sample().rule_digest);
    }

    #[test]
    fn detects_modified_rule() {
        let mut rule = sample();
        rule.description = "Modified description".to_string();

        assert_eq!(
            rule.validate(),
            Err(PolicyRuleError::DigestMismatch)
        );
    }

    #[test]
    fn rejects_missing_expected_value() {
        let result = PolicyRule::create(
            "rule-1".to_string(),
            "Rule".to_string(),
            String::new(),
            PolicyCategory::Security,
            PolicySeverity::Warning,
            PolicyRuleStatus::Enabled,
            "security.level".to_string(),
            PolicyOperator::Equals,
            None,
            BTreeMap::new(),
            100,
            100,
        );

        assert_eq!(
            result,
            Err(PolicyRuleError::InvalidOperatorConfiguration)
        );
    }

    #[test]
    fn rejects_unexpected_expected_value() {
        let result = PolicyRule::create(
            "rule-1".to_string(),
            "Rule".to_string(),
            String::new(),
            PolicyCategory::Security,
            PolicySeverity::Warning,
            PolicyRuleStatus::Enabled,
            "security.level".to_string(),
            PolicyOperator::Exists,
            Some("strict".to_string()),
            BTreeMap::new(),
            100,
            100,
        );

        assert_eq!(
            result,
            Err(PolicyRuleError::InvalidOperatorConfiguration)
        );
    }

    #[test]
    fn rejects_invalid_timestamp_order() {
        let mut rule = sample();
        rule.updated_at = 50;

        assert_eq!(
            rule.validate(),
            Err(PolicyRuleError::InvalidTimestamps)
        );
    }

    #[test]
    fn identifies_blocking_rule() {
        assert!(sample().is_blocking());
    }

    #[test]
    fn disabled_rule_is_not_blocking() {
        let mut rule = sample();

        let replacement = PolicyRule::create(
            rule.rule_id.clone(),
            rule.name.clone(),
            rule.description.clone(),
            rule.category.clone(),
            rule.severity.clone(),
            PolicyRuleStatus::Disabled,
            rule.field.clone(),
            rule.operator.clone(),
            rule.expected_value.clone(),
            rule.parameters.clone(),
            rule.created_at,
            rule.updated_at,
        )
        .expect("valid disabled rule");

        rule = replacement;

        assert!(!rule.is_blocking());
    }
}
