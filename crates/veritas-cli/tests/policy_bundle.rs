#[path = "../src/policy_rule.rs"]
mod policy_rule;

#[path = "../src/policy_rule_validation.rs"]
mod policy_rule_validation;

#[path = "../src/policy_bundle.rs"]
mod policy_bundle;

use policy_bundle::{
    PolicyBundle,
    PolicyBundleError,
};
use policy_rule::{
    PolicyCategory,
    PolicyOperator,
    PolicyRule,
    PolicyRuleStatus,
    PolicySeverity,
};
use policy_rule_validation::{
    PolicyRuleValidationConfig,
    PolicyRuleValidationStatus,
};
use std::collections::BTreeMap;

fn make_rule(
    id: &str,
    severity: PolicySeverity,
    status: PolicyRuleStatus,
) -> PolicyRule {
    PolicyRule::create(
        id.to_string(),
        format!("Rule {id}"),
        "Integration test policy rule".to_string(),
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
    .expect("valid policy rule")
}

fn make_bundle(rules: Vec<PolicyRule>) -> PolicyBundle {
    PolicyBundle::create(
        "integration-bundle-001".to_string(),
        "Integration test bundle".to_string(),
        "Policy bundle integration tests".to_string(),
        100,
        110,
        rules,
        BTreeMap::from([
            ("owner".to_string(), "veritas-tests".to_string()),
            ("purpose".to_string(), "integration".to_string()),
        ]),
    )
    .expect("valid policy bundle")
}

fn valid_rules() -> Vec<PolicyRule> {
    vec![
        make_rule(
            "artifact-integrity",
            PolicySeverity::Critical,
            PolicyRuleStatus::Enabled,
        ),
        make_rule(
            "environment-check",
            PolicySeverity::Warning,
            PolicyRuleStatus::Enabled,
        ),
        make_rule(
            "reproducibility-check",
            PolicySeverity::Error,
            PolicyRuleStatus::Enabled,
        ),
    ]
}

#[test]
fn creates_and_validates_bundle() {
    let bundle = make_bundle(valid_rules());

    assert!(bundle.validate().is_ok());
    assert_eq!(bundle.rule_count(), 3);
    assert_eq!(bundle.enabled_rule_count(), 3);
}

#[test]
fn bundle_digest_is_deterministic() {
    let first = make_bundle(valid_rules());
    let second = make_bundle(valid_rules());

    assert_eq!(first.bundle_digest, second.bundle_digest);
    assert_eq!(first.digest_hex(), second.digest_hex());
}

#[test]
fn rule_order_does_not_change_bundle_digest() {
    let first = make_bundle(vec![
        make_rule(
            "alpha",
            PolicySeverity::Critical,
            PolicyRuleStatus::Enabled,
        ),
        make_rule(
            "beta",
            PolicySeverity::Warning,
            PolicyRuleStatus::Enabled,
        ),
    ]);

    let second = make_bundle(vec![
        make_rule(
            "beta",
            PolicySeverity::Warning,
            PolicyRuleStatus::Enabled,
        ),
        make_rule(
            "alpha",
            PolicySeverity::Critical,
            PolicyRuleStatus::Enabled,
        ),
    ]);

    assert_eq!(first.bundle_digest, second.bundle_digest);
}

#[test]
fn rejects_tampered_bundle_name() {
    let mut bundle = make_bundle(valid_rules());
    bundle.name = "Tampered bundle".to_string();

    assert_eq!(
        bundle.validate(),
        Err(PolicyBundleError::DigestMismatch)
    );
}

#[test]
fn rejects_tampered_bundle_metadata() {
    let mut bundle = make_bundle(valid_rules());

    bundle.metadata.insert(
        "owner".to_string(),
        "unauthorized".to_string(),
    );

    assert_eq!(
        bundle.validate(),
        Err(PolicyBundleError::DigestMismatch)
    );
}

#[test]
fn rejects_tampered_rule_content() {
    let mut bundle = make_bundle(valid_rules());
    bundle.rules[0].description =
        "Modified rule description".to_string();

    assert_eq!(
        bundle.validate(),
        Err(PolicyBundleError::InvalidRules)
    );
}

#[test]
fn finds_existing_rule() {
    let bundle = make_bundle(valid_rules());

    let rule = bundle.find_rule("environment-check");

    assert!(rule.is_some());
    assert_eq!(
        rule.expect("rule exists").name,
        "Rule environment-check"
    );
}

#[test]
fn returns_none_for_unknown_rule() {
    let bundle = make_bundle(valid_rules());

    assert!(bundle.find_rule("unknown-rule").is_none());
}

#[test]
fn validates_bundle_rule_collection() {
    let bundle = make_bundle(valid_rules());

    let report = bundle
        .validate_rules(&PolicyRuleValidationConfig::default())
        .expect("rule validation report");

    assert_eq!(
        report.status,
        PolicyRuleValidationStatus::Valid
    );
    assert_eq!(report.total_rules, 3);
    assert_eq!(report.enabled_rules, 3);
    assert_eq!(report.blocking_rules, 2);
}

#[test]
fn reports_disabled_rules() {
    let bundle = make_bundle(vec![
        make_rule(
            "active-rule",
            PolicySeverity::Critical,
            PolicyRuleStatus::Enabled,
        ),
        make_rule(
            "inactive-rule",
            PolicySeverity::Warning,
            PolicyRuleStatus::Disabled,
        ),
    ]);

    let report = bundle
        .validate_rules(&PolicyRuleValidationConfig::default())
        .expect("rule validation report");

    assert_eq!(
        report.status,
        PolicyRuleValidationStatus::ValidWithWarnings
    );
    assert_eq!(report.enabled_rules, 1);
    assert_eq!(report.disabled_rules, 1);
}

#[test]
fn summary_contains_expected_counts() {
    let bundle = make_bundle(valid_rules());

    let summary = bundle
        .summary(&PolicyRuleValidationConfig::default())
        .expect("bundle summary");

    assert_eq!(summary.bundle_id, "integration-bundle-001");
    assert_eq!(summary.rule_count, 3);
    assert_eq!(summary.enabled_rule_count, 3);
    assert_eq!(summary.disabled_rule_count, 0);
    assert!(!summary.digest_hex.is_empty());
}

#[test]
fn rejects_invalid_bundle_timestamps() {
    let result = PolicyBundle::create(
        "invalid-bundle".to_string(),
        "Invalid bundle".to_string(),
        String::new(),
        200,
        100,
        valid_rules(),
        BTreeMap::new(),
    );

    assert_eq!(
        result,
        Err(PolicyBundleError::InvalidTimestamps)
    );
}

#[test]
fn rejects_invalid_rule_before_bundle_creation() {
    let mut invalid_rule = make_rule(
        "invalid-rule",
        PolicySeverity::Critical,
        PolicyRuleStatus::Enabled,
    );

    invalid_rule.description = "Tampered".to_string();

    let result = PolicyBundle::create(
        "bundle-invalid-rule".to_string(),
        "Invalid rule bundle".to_string(),
        String::new(),
        100,
        100,
        vec![invalid_rule],
        BTreeMap::new(),
    );

    assert_eq!(
        result,
        Err(PolicyBundleError::InvalidRules)
    );
}

#[test]
fn bundle_acceptance_requires_valid_policy_rules() {
    let bundle = make_bundle(valid_rules());

    assert!(
        bundle.is_acceptable(
            &PolicyRuleValidationConfig::default()
        )
    );

    let strict_config = PolicyRuleValidationConfig {
        reject_disabled_rules: true,
        ..Default::default()
    };

    assert!(
        bundle.is_acceptable(&strict_config)
    );
}
