use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum RuleMode {
    Mandatory,
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum RuleOutcome {
    Pass,
    Fail,
    Unknown,
    NotEvaluated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum PolicyDecision {
    Accept,
    Reject,
    Indeterminate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PolicyRule {
    rule_id: String,
    mode: RuleMode,
    enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RuleResult {
    rule_id: String,
    outcome: RuleOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PolicyReport {
    decision: PolicyDecision,
    evaluated_rules: usize,
    passed_rules: usize,
    failed_rules: usize,
    unknown_rules: usize,
    report_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PolicyError {
    EmptyPolicy,
    EmptyRuleId,
    DuplicateRuleId,
    InvalidRuleId,
    DuplicateResult,
    UnknownResultRule,
    MissingMandatoryResult,
}

fn valid_rule_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.')
        })
}

fn validate_policy(rules: &[PolicyRule]) -> Result<(), PolicyError> {
    if rules.is_empty() {
        return Err(PolicyError::EmptyPolicy);
    }

    let mut identifiers = BTreeSet::new();

    for rule in rules {
        if rule.rule_id.is_empty() {
            return Err(PolicyError::EmptyRuleId);
        }

        if !valid_rule_id(&rule.rule_id) {
            return Err(PolicyError::InvalidRuleId);
        }

        if !identifiers.insert(rule.rule_id.as_str()) {
            return Err(PolicyError::DuplicateRuleId);
        }
    }

    Ok(())
}

fn validate_results(
    rules: &[PolicyRule],
    results: &[RuleResult],
) -> Result<(), PolicyError> {
    let known: BTreeSet<&str> =
        rules.iter().map(|rule| rule.rule_id.as_str()).collect();

    let mut observed = BTreeSet::new();

    for result in results {
        if !known.contains(result.rule_id.as_str()) {
            return Err(PolicyError::UnknownResultRule);
        }

        if !observed.insert(result.rule_id.as_str()) {
            return Err(PolicyError::DuplicateResult);
        }
    }

    for rule in rules {
        if !rule.enabled {
            continue;
        }

        if rule.mode == RuleMode::Mandatory
            && !observed.contains(rule.rule_id.as_str())
        {
            return Err(PolicyError::MissingMandatoryResult);
        }
    }

    Ok(())
}

fn calculate_report_digest(
    decision: PolicyDecision,
    evaluated: usize,
    passed: usize,
    failed: usize,
    unknown: usize,
) -> String {
    let mut hasher = Sha256::new();

    hasher.update(b"VERITAS-TRUST-POLICY-REPORT-V1");
    hasher.update(format!("{decision:?}").as_bytes());
    hasher.update((evaluated as u64).to_be_bytes());
    hasher.update((passed as u64).to_be_bytes());
    hasher.update((failed as u64).to_be_bytes());
    hasher.update((unknown as u64).to_be_bytes());

    format!("{:x}", hasher.finalize())
}

fn evaluate_policy(
    rules: &[PolicyRule],
    results: &[RuleResult],
) -> Result<PolicyReport, PolicyError> {
    validate_policy(rules)?;
    validate_results(rules, results)?;

    let result_map: std::collections::BTreeMap<&str, RuleOutcome> =
        results
            .iter()
            .map(|result| {
                (result.rule_id.as_str(), result.outcome)
            })
            .collect();

    let mut evaluated = 0;
    let mut passed = 0;
    let mut failed = 0;
    let mut unknown = 0;
    let mut mandatory_failure = false;
    let mut mandatory_unknown = false;

    for rule in rules {
        if !rule.enabled {
            continue;
        }

        let Some(outcome) = result_map.get(rule.rule_id.as_str()) else {
            continue;
        };

        evaluated += 1;

        match outcome {
            RuleOutcome::Pass => passed += 1,
            RuleOutcome::Fail => {
                failed += 1;

                if rule.mode == RuleMode::Mandatory {
                    mandatory_failure = true;
                }
            }
            RuleOutcome::Unknown
            | RuleOutcome::NotEvaluated => {
                unknown += 1;

                if rule.mode == RuleMode::Mandatory {
                    mandatory_unknown = true;
                }
            }
        }
    }

    let decision = if mandatory_failure {
        PolicyDecision::Reject
    } else if mandatory_unknown || evaluated == 0 {
        PolicyDecision::Indeterminate
    } else {
        PolicyDecision::Accept
    };

    let report_digest = calculate_report_digest(
        decision,
        evaluated,
        passed,
        failed,
        unknown,
    );

    Ok(PolicyReport {
        decision,
        evaluated_rules: evaluated,
        passed_rules: passed,
        failed_rules: failed,
        unknown_rules: unknown,
        report_digest,
    })
}

fn rule(id: &str, mode: RuleMode) -> PolicyRule {
    PolicyRule {
        rule_id: id.to_string(),
        mode,
        enabled: true,
    }
}

fn result(id: &str, outcome: RuleOutcome) -> RuleResult {
    RuleResult {
        rule_id: id.to_string(),
        outcome,
    }
}

#[test]
fn mandatory_pass_accepts_policy() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];
    let results = vec![result("signature", RuleOutcome::Pass)];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Accept);
}

#[test]
fn mandatory_failure_rejects_policy() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];
    let results = vec![result("signature", RuleOutcome::Fail)];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Reject);
}

#[test]
fn mandatory_unknown_is_indeterminate() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];
    let results = vec![result("signature", RuleOutcome::Unknown)];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Indeterminate);
}

#[test]
fn mandatory_not_evaluated_is_indeterminate() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];
    let results = vec![result("signature", RuleOutcome::NotEvaluated)];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Indeterminate);
}

#[test]
fn optional_failure_does_not_override_mandatory_pass() {
    let rules = vec![
        rule("signature", RuleMode::Mandatory),
        rule("metadata", RuleMode::Optional),
    ];

    let results = vec![
        result("signature", RuleOutcome::Pass),
        result("metadata", RuleOutcome::Fail),
    ];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Accept);
    assert_eq!(report.failed_rules, 1);
}

#[test]
fn optional_unknown_does_not_override_mandatory_pass() {
    let rules = vec![
        rule("signature", RuleMode::Mandatory),
        rule("metadata", RuleMode::Optional),
    ];

    let results = vec![
        result("signature", RuleOutcome::Pass),
        result("metadata", RuleOutcome::Unknown),
    ];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Accept);
}

#[test]
fn mandatory_failure_takes_precedence_over_unknown() {
    let rules = vec![
        rule("signature", RuleMode::Mandatory),
        rule("revocation", RuleMode::Mandatory),
    ];

    let results = vec![
        result("signature", RuleOutcome::Unknown),
        result("revocation", RuleOutcome::Fail),
    ];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Reject);
}

#[test]
fn empty_policy_is_rejected() {
    assert_eq!(
        validate_policy(&[]),
        Err(PolicyError::EmptyPolicy)
    );
}

#[test]
fn empty_rule_identifier_is_rejected() {
    let rules = vec![rule("", RuleMode::Mandatory)];

    assert_eq!(
        validate_policy(&rules),
        Err(PolicyError::EmptyRuleId)
    );
}

#[test]
fn duplicate_rule_identifiers_are_rejected() {
    let rules = vec![
        rule("signature", RuleMode::Mandatory),
        rule("signature", RuleMode::Optional),
    ];

    assert_eq!(
        validate_policy(&rules),
        Err(PolicyError::DuplicateRuleId)
    );
}

#[test]
fn invalid_rule_identifier_is_rejected() {
    let rules = vec![rule("../signature", RuleMode::Mandatory)];

    assert_eq!(
        validate_policy(&rules),
        Err(PolicyError::InvalidRuleId)
    );
}

#[test]
fn unknown_result_identifier_is_rejected() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];
    let results = vec![result("unknown-rule", RuleOutcome::Pass)];

    assert_eq!(
        validate_results(&rules, &results),
        Err(PolicyError::UnknownResultRule)
    );
}

#[test]
fn duplicate_results_are_rejected() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];

    let results = vec![
        result("signature", RuleOutcome::Pass),
        result("signature", RuleOutcome::Fail),
    ];

    assert_eq!(
        validate_results(&rules, &results),
        Err(PolicyError::DuplicateResult)
    );
}

#[test]
fn missing_mandatory_result_is_rejected() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];

    assert_eq!(
        validate_results(&rules, &[]),
        Err(PolicyError::MissingMandatoryResult)
    );
}

#[test]
fn disabled_mandatory_rule_does_not_require_result() {
    let mut disabled = rule("signature", RuleMode::Mandatory);
    disabled.enabled = false;

    assert_eq!(
        validate_results(&[disabled], &[]),
        Ok(())
    );
}

#[test]
fn disabled_rule_is_not_evaluated() {
    let mut disabled = rule("metadata", RuleMode::Optional);
    disabled.enabled = false;

    let report = evaluate_policy(
        &[disabled],
        &[result("metadata", RuleOutcome::Pass)],
    )
    .unwrap();

    assert_eq!(report.evaluated_rules, 0);
    assert_eq!(report.decision, PolicyDecision::Indeterminate);
}

#[test]
fn all_mandatory_rules_must_pass() {
    let rules = vec![
        rule("signature", RuleMode::Mandatory),
        rule("revocation", RuleMode::Mandatory),
        rule("identity", RuleMode::Mandatory),
    ];

    let results = vec![
        result("signature", RuleOutcome::Pass),
        result("revocation", RuleOutcome::Pass),
        result("identity", RuleOutcome::Pass),
    ];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.decision, PolicyDecision::Accept);
    assert_eq!(report.passed_rules, 3);
}

#[test]
fn policy_order_does_not_change_decision() {
    let first_rules = vec![
        rule("signature", RuleMode::Mandatory),
        rule("metadata", RuleMode::Optional),
    ];

    let second_rules = vec![
        rule("metadata", RuleMode::Optional),
        rule("signature", RuleMode::Mandatory),
    ];

    let results = vec![
        result("metadata", RuleOutcome::Fail),
        result("signature", RuleOutcome::Pass),
    ];

    let first = evaluate_policy(&first_rules, &results).unwrap();
    let second = evaluate_policy(&second_rules, &results).unwrap();

    assert_eq!(first.decision, second.decision);
    assert_eq!(first.report_digest, second.report_digest);
}

#[test]
fn report_counts_match_results() {
    let rules = vec![
        rule("a", RuleMode::Mandatory),
        rule("b", RuleMode::Optional),
        rule("c", RuleMode::Optional),
    ];

    let results = vec![
        result("a", RuleOutcome::Pass),
        result("b", RuleOutcome::Fail),
        result("c", RuleOutcome::Unknown),
    ];

    let report = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(report.evaluated_rules, 3);
    assert_eq!(report.passed_rules, 1);
    assert_eq!(report.failed_rules, 1);
    assert_eq!(report.unknown_rules, 1);
}

#[test]
fn report_digest_is_repeatable() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];
    let results = vec![result("signature", RuleOutcome::Pass)];

    let first = evaluate_policy(&rules, &results).unwrap();
    let second = evaluate_policy(&rules, &results).unwrap();

    assert_eq!(first.report_digest, second.report_digest);
}

#[test]
fn report_serialization_roundtrip_is_stable() {
    let rules = vec![rule("signature", RuleMode::Mandatory)];
    let results = vec![result("signature", RuleOutcome::Pass)];

    let report = evaluate_policy(&rules, &results).unwrap();

    let encoded = serde_json::to_vec(&report).unwrap();
    let decoded: PolicyReport =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(report, decoded);
}
