use crate::anchor_policy::{
    AnchorPolicyDecision,
    AnchorPolicyRejection,
};
use crate::anchor_policy_registry::{
    AnchorPolicyRegistry,
    AnchorPolicyRegistryError,
};
use crate::anchor_verification::AnchorVerificationReport;
use crate::audit_anchor::AuditAnchor;

pub const ANCHOR_POLICY_EVALUATOR_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorPolicyEvaluation {
    evaluator_version: u32,
    policy_name: String,
    policy_revision: u64,
    decision: AnchorPolicyDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPolicyEvaluationError {
    Registry(AnchorPolicyRegistryError),
    InvalidPolicy(AnchorPolicyRejection),
}

impl std::fmt::Display for AnchorPolicyEvaluationError {
    fn fmt(
        &self,
        formatter: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::Registry(error) => {
                write!(formatter, "policy registry error: {error}")
            }
            Self::InvalidPolicy(error) => {
                write!(formatter, "policy evaluation error: {error}")
            }
        }
    }
}

impl std::error::Error for AnchorPolicyEvaluationError {}

impl From<AnchorPolicyRegistryError> for AnchorPolicyEvaluationError {
    fn from(error: AnchorPolicyRegistryError) -> Self {
        Self::Registry(error)
    }
}

impl AnchorPolicyEvaluation {
    pub fn new(
        policy_name: impl Into<String>,
        policy_revision: u64,
        decision: AnchorPolicyDecision,
    ) -> Self {
        Self {
            evaluator_version: ANCHOR_POLICY_EVALUATOR_VERSION,
            policy_name: policy_name.into(),
            policy_revision,
            decision,
        }
    }

    pub fn evaluator_version(&self) -> u32 {
        self.evaluator_version
    }

    pub fn policy_name(&self) -> &str {
        &self.policy_name
    }

    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    pub fn decision(&self) -> &AnchorPolicyDecision {
        &self.decision
    }

    pub fn is_accepted(&self) -> bool {
        matches!(
            self.decision,
            AnchorPolicyDecision::Accepted
                | AnchorPolicyDecision::AcceptedWithWarnings(_)
        )
    }

    pub fn is_rejected(&self) -> bool {
        matches!(
            self.decision,
            AnchorPolicyDecision::Rejected(_)
        )
    }
}

pub struct AnchorPolicyEvaluator;

impl AnchorPolicyEvaluator {
    pub fn evaluate_named(
        registry: &AnchorPolicyRegistry,
        policy_name: &str,
        anchor: &AuditAnchor,
        report: &AnchorVerificationReport,
        anchor_count: usize,
    ) -> Result<AnchorPolicyEvaluation, AnchorPolicyEvaluationError> {
        registry
            .validate()
            .map_err(AnchorPolicyEvaluationError::Registry)?;

        let registered = registry.get(policy_name)?;

        registered
            .policy()
            .validate()
            .map_err(AnchorPolicyEvaluationError::InvalidPolicy)?;

        let decision = registered
            .policy()
            .evaluate(anchor, report, anchor_count);

        Ok(AnchorPolicyEvaluation::new(
            registered.name(),
            registered.revision(),
            decision,
        ))
    }

    pub fn evaluate(
        registry: &AnchorPolicyRegistry,
        policy_name: &str,
        anchor: &AuditAnchor,
        report: &AnchorVerificationReport,
        anchor_count: usize,
    ) -> Result<AnchorPolicyDecision, AnchorPolicyEvaluationError> {
        let evaluation = Self::evaluate_named(
            registry,
            policy_name,
            anchor,
            report,
            anchor_count,
        )?;

        Ok(evaluation.decision().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluation_result_records_policy_identity() {
        let evaluation = AnchorPolicyEvaluation::new(
            "production",
            3,
            AnchorPolicyDecision::Accepted,
        );

        assert_eq!(evaluation.policy_name(), "production");
        assert_eq!(evaluation.policy_revision(), 3);
        assert_eq!(evaluation.evaluator_version(), 1);
    }

    #[test]
    fn accepted_decision_is_recognized() {
        let evaluation = AnchorPolicyEvaluation::new(
            "production",
            1,
            AnchorPolicyDecision::Accepted,
        );

        assert!(evaluation.is_accepted());
        assert!(!evaluation.is_rejected());
    }

    #[test]
    fn accepted_decision_with_warnings_is_recognized() {
        let evaluation = AnchorPolicyEvaluation::new(
            "research",
            2,
            AnchorPolicyDecision::AcceptedWithWarnings(vec![]),
        );

        assert!(evaluation.is_accepted());
        assert!(!evaluation.is_rejected());
    }

    #[test]
    fn rejected_decision_is_recognized() {
        let evaluation = AnchorPolicyEvaluation::new(
            "production",
            1,
            AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::SignatureNotVerified,
            ),
        );

        assert!(!evaluation.is_accepted());
        assert!(evaluation.is_rejected());
    }

    #[test]
    fn evaluator_has_stable_version() {
        assert_eq!(
            ANCHOR_POLICY_EVALUATOR_VERSION,
            1
        );
    }
}
