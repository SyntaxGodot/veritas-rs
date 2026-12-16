use crate::policy_rule::PolicyRule;
use crate::policy_rule_validation::{
    PolicyRuleValidationConfig,
    PolicyRuleValidationReport,
    PolicyRuleValidationStatus,
    PolicyRuleValidator,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] =
    b"VERITAS-RS-POLICY-BUNDLE-V1\0";

const MAX_BUNDLE_ID_LENGTH: usize = 128;
const MAX_BUNDLE_NAME_LENGTH: usize = 256;
const MAX_DESCRIPTION_LENGTH: usize = 4096;
const MAX_BUNDLE_RULES: usize = 10_000;
const MAX_METADATA_ENTRIES: usize = 128;
const MAX_METADATA_VALUE_LENGTH: usize = 2048;
const MAX_TIMESTAMP: u64 = 253_402_300_799;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub schema_version: u32,
    pub bundle_id: String,
    pub name: String,
    pub description: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub rules: Vec<PolicyRule>,
    pub metadata: BTreeMap<String, String>,
    pub bundle_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundleSummary {
    pub bundle_id: String,
    pub name: String,
    pub rule_count: usize,
    pub enabled_rule_count: usize,
    pub disabled_rule_count: usize,
    pub digest_hex: String,
    pub validation_status: PolicyRuleValidationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyBundleError {
    #[error("bundle identifier is invalid")]
    InvalidBundleId,

    #[error("bundle name is invalid")]
    InvalidName,

    #[error("bundle description is too long")]
    InvalidDescription,

    #[error("bundle timestamps are invalid")]
    InvalidTimestamps,

    #[error("bundle contains too many rules")]
    TooManyRules,

    #[error("bundle metadata is invalid")]
    InvalidMetadata,

    #[error("one or more rules are invalid")]
    InvalidRules,

    #[error("bundle digest does not match its contents")]
    DigestMismatch,

    #[error("unsupported policy bundle schema version")]
    UnsupportedVersion,
}

impl PolicyBundle {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn create(
        bundle_id: String,
        name: String,
        description: String,
        created_at: u64,
        updated_at: u64,
        mut rules: Vec<PolicyRule>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, PolicyBundleError> {
        if rules.len() > MAX_BUNDLE_RULES {
            return Err(PolicyBundleError::TooManyRules);
        }

        for rule in &rules {
            rule.validate()
                .map_err(|_| PolicyBundleError::InvalidRules)?;
        }

        rules.sort_by(|left, right| {
            left.rule_id.cmp(&right.rule_id)
        });

        let mut bundle = Self {
            schema_version: Self::CURRENT_VERSION,
            bundle_id,
            name,
            description,
            created_at,
            updated_at,
            rules,
            metadata,
            bundle_digest: [0u8; 32],
        };

        bundle.validate_fields()?;
        bundle.bundle_digest = bundle.calculate_digest();

        Ok(bundle)
    }

    pub fn validate(&self) -> Result<(), PolicyBundleError> {
        if self.schema_version != Self::CURRENT_VERSION {
            return Err(PolicyBundleError::UnsupportedVersion);
        }

        self.validate_fields()?;

        for rule in &self.rules {
            rule.validate()
                .map_err(|_| PolicyBundleError::InvalidRules)?;
        }

        if self.bundle_digest != self.calculate_digest() {
            return Err(PolicyBundleError::DigestMismatch);
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), PolicyBundleError> {
        if self.bundle_id.trim().is_empty()
            || self.bundle_id.len() > MAX_BUNDLE_ID_LENGTH
            || self.bundle_id.trim() != self.bundle_id
        {
            return Err(PolicyBundleError::InvalidBundleId);
        }

        if self.name.trim().is_empty()
            || self.name.len() > MAX_BUNDLE_NAME_LENGTH
            || self.name.trim() != self.name
        {
            return Err(PolicyBundleError::InvalidName);
        }

        if self.description.len() > MAX_DESCRIPTION_LENGTH {
            return Err(PolicyBundleError::InvalidDescription);
        }

        if self.created_at == 0
            || self.updated_at < self.created_at
            || self.updated_at > MAX_TIMESTAMP
            || self.created_at > MAX_TIMESTAMP
        {
            return Err(PolicyBundleError::InvalidTimestamps);
        }

        if self.rules.len() > MAX_BUNDLE_RULES {
            return Err(PolicyBundleError::TooManyRules);
        }

        if self.metadata.len() > MAX_METADATA_ENTRIES
            || self.metadata.iter().any(|(key, value)| {
                key.trim().is_empty()
                    || key.len() > 128
                    || value.len() > MAX_METADATA_VALUE_LENGTH
            })
        {
            return Err(PolicyBundleError::InvalidMetadata);
        }

        if self.rules.windows(2).any(|pair| {
            pair[0].rule_id >= pair[1].rule_id
        }) {
            return Err(PolicyBundleError::InvalidRules);
        }

        Ok(())
    }

    fn calculate_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();

        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(self.schema_version.to_be_bytes());

        Self::update_string(&mut hasher, &self.bundle_id);
        Self::update_string(&mut hasher, &self.name);
        Self::update_string(&mut hasher, &self.description);

        hasher.update(self.created_at.to_be_bytes());
        hasher.update(self.updated_at.to_be_bytes());

        hasher.update((self.rules.len() as u64).to_be_bytes());

        for rule in &self.rules {
            Self::update_string(&mut hasher, &rule.rule_id);
            hasher.update(rule.rule_digest);
        }

        hasher.update((self.metadata.len() as u64).to_be_bytes());

        for (key, value) in &self.metadata {
            Self::update_string(&mut hasher, key);
            Self::update_string(&mut hasher, value);
        }

        hasher.finalize().into()
    }

    fn update_string(hasher: &mut Sha256, value: &str) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }

    pub fn digest_hex(&self) -> String {
        self.bundle_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn enabled_rule_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|rule| rule.is_enabled())
            .count()
    }

    pub fn find_rule(&self, rule_id: &str) -> Option<&PolicyRule> {
        self.rules
            .binary_search_by(|rule| {
                rule.rule_id.as_str().cmp(rule_id)
            })
            .ok()
            .map(|index| &self.rules[index])
    }

    pub fn validate_rules(
        &self,
        config: &PolicyRuleValidationConfig,
    ) -> Result<PolicyRuleValidationReport, PolicyBundleError> {
        self.validate()?;

        let report = PolicyRuleValidator::validate_rule_set(
            &self.rules,
            config,
        )
        .map_err(|_| PolicyBundleError::InvalidRules)?;

        Ok(report)
    }

    pub fn summary(
        &self,
        config: &PolicyRuleValidationConfig,
    ) -> Result<PolicyBundleSummary, PolicyBundleError> {
        let report = self.validate_rules(config)?;

        Ok(PolicyBundleSummary {
            bundle_id: self.bundle_id.clone(),
            name: self.name.clone(),
            rule_count: self.rule_count(),
            enabled_rule_count: report.enabled_rules,
            disabled_rule_count: report.disabled_rules,
            digest_hex: self.digest_hex(),
            validation_status: report.status,
        })
    }

    pub fn is_acceptable(
        &self,
        config: &PolicyRuleValidationConfig,
    ) -> bool {
        self.validate_rules(config)
            .is_ok_and(|report| {
                report.status == PolicyRuleValidationStatus::Valid
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_rule::{
        PolicyCategory,
        PolicyOperator,
        PolicyRuleStatus,
        PolicySeverity,
    };

    fn make_rule(id: &str) -> PolicyRule {
        PolicyRule::create(
            id.to_string(),
            format!("Rule {id}"),
            "Test policy rule".to_string(),
            PolicyCategory::Security,
            PolicySeverity::Critical,
            PolicyRuleStatus::Enabled,
            "security.enabled".to_string(),
            PolicyOperator::Exists,
            None,
            BTreeMap::new(),
            100,
            100,
        )
        .expect("valid rule")
    }

    fn sample() -> PolicyBundle {
        PolicyBundle::create(
            "bundle-001".to_string(),
            "Research security policy".to_string(),
            "Policy bundle for reproducible research.".to_string(),
            100,
            110,
            vec![
                make_rule("rule-b"),
                make_rule("rule-a"),
            ],
            BTreeMap::from([
                ("owner".to_string(), "veritas".to_string()),
            ]),
        )
        .expect("valid bundle")
    }

    #[test]
    fn creates_valid_bundle() {
        let bundle = sample();

        assert!(bundle.validate().is_ok());
        assert_eq!(bundle.rule_count(), 2);
    }

    #[test]
    fn sorts_rules_deterministically() {
        let bundle = sample();

        assert_eq!(bundle.rules[0].rule_id, "rule-a");
        assert_eq!(bundle.rules[1].rule_id, "rule-b");
    }

    #[test]
    fn calculates_deterministic_digest() {
        let first = sample();
        let second = sample();

        assert_eq!(first.bundle_digest, second.bundle_digest);
    }

    #[test]
    fn detects_modified_bundle_metadata() {
        let mut bundle = sample();
        bundle.name = "Modified policy".to_string();

        assert_eq!(
            bundle.validate(),
            Err(PolicyBundleError::DigestMismatch)
        );
    }

    #[test]
    fn detects_modified_rule() {
        let mut bundle = sample();
        bundle.rules[0].description = "Modified rule".to_string();

        assert_eq!(
            bundle.validate(),
            Err(PolicyBundleError::InvalidRules)
        );
    }

    #[test]
    fn finds_rule_by_identifier() {
        let bundle = sample();

        assert!(bundle.find_rule("rule-a").is_some());
        assert!(bundle.find_rule("unknown").is_none());
    }

    #[test]
    fn generates_bundle_summary() {
        let bundle = sample();

        let summary = bundle
            .summary(&PolicyRuleValidationConfig::default())
            .expect("bundle summary");

        assert_eq!(summary.rule_count, 2);
        assert_eq!(summary.enabled_rule_count, 2);
        assert_eq!(
            summary.validation_status,
            PolicyRuleValidationStatus::Valid
        );
    }

    #[test]
    fn accepts_valid_bundle() {
        assert!(
            sample().is_acceptable(
                &PolicyRuleValidationConfig::default()
            )
        );
    }

    #[test]
    fn rejects_invalid_bundle_timestamps() {
        let result = PolicyBundle::create(
            "bundle".to_string(),
            "Policy".to_string(),
            String::new(),
            200,
            100,
            vec![],
            BTreeMap::new(),
        );

        assert_eq!(
            result,
            Err(PolicyBundleError::InvalidTimestamps)
        );
    }
}
