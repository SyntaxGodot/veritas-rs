use crate::policy_rule::{
    PolicyRule,
    PolicyRuleStatus,
    PolicySeverity,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_RULES: usize = 10_000;
const MAX_FINDINGS: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleValidationConfig {
    pub require_at_least_one_enabled_rule: bool,
    pub reject_disabled_rules: bool,
    pub reject_duplicate_definitions: bool,
    pub maximum_rules: usize,
}

impl Default for PolicyRuleValidationConfig {
    fn default() -> Self {
        Self {
            require_at_least_one_enabled_rule: true,
            reject_disabled_rules: false,
            reject_duplicate_definitions: true,
            maximum_rules: MAX_RULES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyRuleFindingCode {
    InvalidRule,
    DuplicateRuleId,
    DuplicateDefinition,
    DisabledRule,
    NoEnabledRules,
    EmptyRuleSet,
    RuleLimitExceeded,
    BlockingRuleDisabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyRuleFindingSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleFinding {
    pub code: PolicyRuleFindingCode,
    pub severity: PolicyRuleFindingSeverity,
    pub rule_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyRuleValidationStatus {
    Valid,
    ValidWithWarnings,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleValidationReport {
    pub schema_version: u32,
    pub status: PolicyRuleValidationStatus,
    pub total_rules: usize,
    pub enabled_rules: usize,
    pub disabled_rules: usize,
    pub blocking_rules: usize,
    pub findings: Vec<PolicyRuleFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyRuleValidationError {
    #[error("maximum rule count must be between 1 and {MAX_RULES}")]
    InvalidMaximumRules,

    #[error("rule collection exceeds the configured limit")]
    RuleLimitExceeded,

    #[error("too many validation findings")]
    TooManyFindings,
}

pub struct PolicyRuleValidator;

impl PolicyRuleValidator {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn validate_rule(
        rule: &PolicyRule,
    ) -> Result<(), crate::policy_rule::PolicyRuleError> {
        rule.validate()
    }

    pub fn validate_rule_set(
        rules: &[PolicyRule],
        config: &PolicyRuleValidationConfig,
    ) -> Result<PolicyRuleValidationReport, PolicyRuleValidationError> {
        if config.maximum_rules == 0
            || config.maximum_rules > MAX_RULES
        {
            return Err(
                PolicyRuleValidationError::InvalidMaximumRules,
            );
        }

        if rules.len() > config.maximum_rules {
            return Err(
                PolicyRuleValidationError::RuleLimitExceeded,
            );
        }

        let mut findings = Vec::new();
        let mut identifiers = BTreeSet::new();
        let mut definitions = BTreeMap::<String, String>::new();

        let mut enabled_rules = 0usize;
        let mut disabled_rules = 0usize;
        let mut blocking_rules = 0usize;

        for rule in rules {
            if rule.validate().is_err() {
                Self::push_finding(
                    &mut findings,
                    PolicyRuleFindingCode::InvalidRule,
                    PolicyRuleFindingSeverity::Error,
                    Some(rule.rule_id.clone()),
                    "Policy rule failed structural or digest validation.",
                )?;
            }

            if !identifiers.insert(rule.rule_id.clone()) {
                Self::push_finding(
                    &mut findings,
                    PolicyRuleFindingCode::DuplicateRuleId,
                    PolicyRuleFindingSeverity::Error,
                    Some(rule.rule_id.clone()),
                    "Multiple policy rules share the same identifier.",
                )?;
            }

            if config.reject_duplicate_definitions {
                let digest = rule.digest_hex();

                if let Some(existing_id) = definitions.get(&digest) {
                    if existing_id != &rule.rule_id {
                        Self::push_finding(
                            &mut findings,
                            PolicyRuleFindingCode::DuplicateDefinition,
                            PolicyRuleFindingSeverity::Warning,
                            Some(rule.rule_id.clone()),
                            "A rule duplicates the definition of another rule.",
                        )?;
                    }
                } else {
                    definitions.insert(
                        digest,
                        rule.rule_id.clone(),
                    );
                }
            }

            match rule.status {
                PolicyRuleStatus::Enabled => {
                    enabled_rules += 1;

                    if matches!(
                        rule.severity,
                        PolicySeverity::Error | PolicySeverity::Critical
                    ) {
                        blocking_rules += 1;
                    }
                }
                PolicyRuleStatus::Disabled => {
                    disabled_rules += 1;

                    if config.reject_disabled_rules {
                        Self::push_finding(
                            &mut findings,
                            PolicyRuleFindingCode::DisabledRule,
                            PolicyRuleFindingSeverity::Error,
                            Some(rule.rule_id.clone()),
                            "Disabled rules are not permitted by this policy.",
                        )?;
                    } else {
                        Self::push_finding(
                            &mut findings,
                            PolicyRuleFindingCode::DisabledRule,
                            PolicyRuleFindingSeverity::Warning,
                            Some(rule.rule_id.clone()),
                            "This policy rule is disabled.",
                        )?;
                    }

                    if matches!(
                        rule.severity,
                        PolicySeverity::Error | PolicySeverity::Critical
                    ) {
                        Self::push_finding(
                            &mut findings,
                            PolicyRuleFindingCode::BlockingRuleDisabled,
                            PolicyRuleFindingSeverity::Warning,
                            Some(rule.rule_id.clone()),
                            "A potentially blocking rule is disabled.",
                        )?;
                    }
                }
            }
        }

        if rules.is_empty() {
            Self::push_finding(
                &mut findings,
                PolicyRuleFindingCode::EmptyRuleSet,
                PolicyRuleFindingSeverity::Error,
                None,
                "The policy rule collection is empty.",
            )?;
        }

        if config.require_at_least_one_enabled_rule
            && enabled_rules == 0
        {
            Self::push_finding(
                &mut findings,
                PolicyRuleFindingCode::NoEnabledRules,
                PolicyRuleFindingSeverity::Error,
                None,
                "At least one enabled policy rule is required.",
            )?;
        }

        let has_errors = findings.iter().any(|finding| {
            finding.severity == PolicyRuleFindingSeverity::Error
        });

        let has_warnings = findings.iter().any(|finding| {
            finding.severity == PolicyRuleFindingSeverity::Warning
        });

        let status = if has_errors {
            PolicyRuleValidationStatus::Rejected
        } else if has_warnings {
            PolicyRuleValidationStatus::ValidWithWarnings
        } else {
            PolicyRuleValidationStatus::Valid
        };

        Ok(PolicyRuleValidationReport {
            schema_version: Self::CURRENT_VERSION,
            status,
            total_rules: rules.len(),
            enabled_rules,
            disabled_rules,
            blocking_rules,
            findings,
        })
    }

    fn push_finding(
        findings: &mut Vec<PolicyRuleFinding>,
        code: PolicyRuleFindingCode,
        severity: PolicyRuleFindingSeverity,
        rule_id: Option<String>,
        message: &str,
    ) -> Result<(), PolicyRuleValidationError> {
        if findings.len() >= MAX_FINDINGS {
            return Err(
                PolicyRuleValidationError::TooManyFindings,
            );
        }

        findings.push(PolicyRuleFinding {
            code,
            severity,
            rule_id,
            message: message.to_string(),
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_rule::{
        PolicyCategory,
        PolicyOperator,
        PolicyRule,
        PolicyRuleStatus,
        PolicySeverity,
    };
    use std::collections::BTreeMap;

    fn rule(
        id: &str,
        status: PolicyRuleStatus,
        severity: PolicySeverity,
    ) -> PolicyRule {
        PolicyRule::create(
            id.to_string(),
            format!("Rule {id}"),
            "Validation test rule".to_string(),
            PolicyCategory::Security,
            severity,
            status,
            "security.enabled".to_string(),
            PolicyOperator::Exists,
            None,
            BTreeMap::new(),
            100,
            100,
        )
        .expect("valid rule")
    }

    #[test]
    fn accepts_valid_rule_set() {
        let rules = vec![
            rule(
                "security-001",
                PolicyRuleStatus::Enabled,
                PolicySeverity::Critical,
            ),
            rule(
                "security-002",
                PolicyRuleStatus::Enabled,
                PolicySeverity::Warning,
            ),
        ];

        let report = PolicyRuleValidator::validate_rule_set(
            &rules,
            &PolicyRuleValidationConfig::default(),
        )
        .expect("validation report");

        assert_eq!(
            report.status,
            PolicyRuleValidationStatus::Valid
        );
        assert_eq!(report.total_rules, 2);
        assert_eq!(report.enabled_rules, 2);
        assert_eq!(report.blocking_rules, 1);
    }

    #[test]
    fn rejects_duplicate_rule_identifiers() {
        let rules = vec![
            rule(
                "duplicate",
                PolicyRuleStatus::Enabled,
                PolicySeverity::Error,
            ),
            rule(
                "duplicate",
                PolicyRuleStatus::Enabled,
                PolicySeverity::Warning,
            ),
        ];

        let report = PolicyRuleValidator::validate_rule_set(
            &rules,
            &PolicyRuleValidationConfig::default(),
        )
        .expect("validation report");

        assert_eq!(
            report.status,
            PolicyRuleValidationStatus::Rejected
        );

        assert!(report.findings.iter().any(|finding| {
            finding.code == PolicyRuleFindingCode::DuplicateRuleId
        }));
    }

    #[test]
    fn warns_about_disabled_rules() {
        let rules = vec![
            rule(
                "disabled-001",
                PolicyRuleStatus::Disabled,
                PolicySeverity::Warning,
            ),
            rule(
                "enabled-001",
                PolicyRuleStatus::Enabled,
                PolicySeverity::Info,
            ),
        ];

        let report = PolicyRuleValidator::validate_rule_set(
            &rules,
            &PolicyRuleValidationConfig::default(),
        )
        .expect("validation report");

        assert_eq!(
            report.status,
            PolicyRuleValidationStatus::ValidWithWarnings
        );

        assert_eq!(report.disabled_rules, 1);
    }

    #[test]
    fn rejects_disabled_rules_when_configured() {
        let rules = vec![
            rule(
                "disabled-001",
                PolicyRuleStatus::Disabled,
                PolicySeverity::Warning,
            ),
        ];

        let config = PolicyRuleValidationConfig {
            reject_disabled_rules: true,
            require_at_least_one_enabled_rule: false,
            ..Default::default()
        };

        let report = PolicyRuleValidator::validate_rule_set(
            &rules,
            &config,
        )
        .expect("validation report");

        assert_eq!(
            report.status,
            PolicyRuleValidationStatus::Rejected
        );
    }

    #[test]
    fn rejects_empty_rule_set() {
        let report = PolicyRuleValidator::validate_rule_set(
            &[],
            &PolicyRuleValidationConfig::default(),
        )
        .expect("validation report");

        assert_eq!(
            report.status,
            PolicyRuleValidationStatus::Rejected
        );

        assert!(report.findings.iter().any(|finding| {
            finding.code == PolicyRuleFindingCode::EmptyRuleSet
        }));
    }

    #[test]
    fn rejects_rule_limit_configuration() {
        let config = PolicyRuleValidationConfig {
            maximum_rules: MAX_RULES + 1,
            ..Default::default()
        };

        assert_eq!(
            PolicyRuleValidator::validate_rule_set(&[], &config),
            Err(PolicyRuleValidationError::InvalidMaximumRules)
        );
    }

    #[test]
    fn detects_tampered_rule() {
        let mut tampered = rule(
            "tampered",
            PolicyRuleStatus::Enabled,
            PolicySeverity::Critical,
        );

        tampered.description = "Modified after creation".to_string();

        let report = PolicyRuleValidator::validate_rule_set(
            &[tampered],
            &PolicyRuleValidationConfig::default(),
        )
        .expect("validation report");

        assert_eq!(
            report.status,
            PolicyRuleValidationStatus::Rejected
        );

        assert!(report.findings.iter().any(|finding| {
            finding.code == PolicyRuleFindingCode::InvalidRule
        }));
    }

    #[test]
    fn validates_single_rule() {
        let valid = rule(
            "single",
            PolicyRuleStatus::Enabled,
            PolicySeverity::Error,
        );

        assert!(
            PolicyRuleValidator::validate_rule(&valid).is_ok()
        );
    }
}
