use crate::key_fingerprint::KeyFingerprint;
use crate::trust_policy::{
    TrustEvaluation, TrustRejectionReason, TrustWarning,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptographicStatus {
    Valid,
    Invalid,
    NotChecked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverallDecision {
    Accepted,
    AcceptedWithWarning,
    Rejected,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDecision {
    fingerprint: KeyFingerprint,
    cryptographic_status: CryptographicStatus,
    trust_evaluation: TrustEvaluation,
    overall: OverallDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustDecisionError {
    CryptographicVerificationFailed,
    CryptographicVerificationNotPerformed,
    SignerNotTrusted(TrustRejectionReason),
}

impl std::fmt::Display for TrustDecisionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CryptographicVerificationFailed => {
                write!(formatter, "cryptographic signature verification failed")
            }
            Self::CryptographicVerificationNotPerformed => {
                write!(formatter, "cryptographic verification was not performed")
            }
            Self::SignerNotTrusted(reason) => {
                write!(formatter, "signer trust policy rejected the signer: {reason:?}")
            }
        }
    }
}

impl std::error::Error for TrustDecisionError {}

impl TrustDecision {
    pub fn evaluate(
        fingerprint: KeyFingerprint,
        cryptographic_status: CryptographicStatus,
        trust_evaluation: TrustEvaluation,
    ) -> Self {
        let overall = match cryptographic_status {
            CryptographicStatus::Invalid => OverallDecision::Rejected,
            CryptographicStatus::NotChecked => OverallDecision::Inconclusive,
            CryptographicStatus::Valid => match trust_evaluation {
                TrustEvaluation::Accepted => OverallDecision::Accepted,
                TrustEvaluation::AcceptedWithWarning(_) => {
                    OverallDecision::AcceptedWithWarning
                }
                TrustEvaluation::Rejected(_) => OverallDecision::Rejected,
            },
        };

        Self {
            fingerprint,
            cryptographic_status,
            trust_evaluation,
            overall,
        }
    }

    pub fn fingerprint(&self) -> &KeyFingerprint {
        &self.fingerprint
    }

    pub fn cryptographic_status(&self) -> CryptographicStatus {
        self.cryptographic_status
    }

    pub fn trust_evaluation(&self) -> TrustEvaluation {
        self.trust_evaluation
    }

    pub fn overall(&self) -> OverallDecision {
        self.overall
    }

    pub fn is_accepted(&self) -> bool {
        matches!(
            self.overall,
            OverallDecision::Accepted
                | OverallDecision::AcceptedWithWarning
        )
    }

    pub fn warning(&self) -> Option<TrustWarning> {
        self.trust_evaluation.warning()
    }

    pub fn ensure_accepted(&self) -> Result<(), TrustDecisionError> {
        match self.cryptographic_status {
            CryptographicStatus::Invalid => {
                return Err(
                    TrustDecisionError::CryptographicVerificationFailed,
                );
            }
            CryptographicStatus::NotChecked => {
                return Err(
                    TrustDecisionError::CryptographicVerificationNotPerformed,
                );
            }
            CryptographicStatus::Valid => {}
        }

        if let Some(reason) = self.trust_evaluation.rejection_reason() {
            return Err(TrustDecisionError::SignerNotTrusted(reason));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_fingerprint::{
        fingerprint_public_key,
        KeyAlgorithm,
    };

    fn fingerprint() -> KeyFingerprint {
        fingerprint_public_key(KeyAlgorithm::Ed25519, &[7; 32])
            .expect("fingerprint creation should succeed")
    }

    #[test]
    fn valid_signature_and_trusted_signer_are_accepted() {
        let decision = TrustDecision::evaluate(
            fingerprint(),
            CryptographicStatus::Valid,
            TrustEvaluation::Accepted,
        );

        assert_eq!(decision.overall(), OverallDecision::Accepted);
        assert!(decision.is_accepted());
        assert!(decision.ensure_accepted().is_ok());
    }

    #[test]
    fn valid_signature_with_unknown_signer_warning_is_accepted_with_warning() {
        let decision = TrustDecision::evaluate(
            fingerprint(),
            CryptographicStatus::Valid,
            TrustEvaluation::AcceptedWithWarning(
                TrustWarning::UnknownSigner,
            ),
        );

        assert_eq!(
            decision.overall(),
            OverallDecision::AcceptedWithWarning
        );
        assert_eq!(decision.warning(), Some(TrustWarning::UnknownSigner));
        assert!(decision.ensure_accepted().is_ok());
    }

    #[test]
    fn invalid_signature_is_rejected_even_if_signer_is_trusted() {
        let decision = TrustDecision::evaluate(
            fingerprint(),
            CryptographicStatus::Invalid,
            TrustEvaluation::Accepted,
        );

        assert_eq!(decision.overall(), OverallDecision::Rejected);
        assert!(!decision.is_accepted());
        assert_eq!(
            decision.ensure_accepted(),
            Err(TrustDecisionError::CryptographicVerificationFailed)
        );
    }

    #[test]
    fn valid_signature_with_rejected_signer_is_rejected() {
        let decision = TrustDecision::evaluate(
            fingerprint(),
            CryptographicStatus::Valid,
            TrustEvaluation::Rejected(
                TrustRejectionReason::RevokedSigner,
            ),
        );

        assert_eq!(decision.overall(), OverallDecision::Rejected);
        assert_eq!(
            decision.ensure_accepted(),
            Err(TrustDecisionError::SignerNotTrusted(
                TrustRejectionReason::RevokedSigner
            ))
        );
    }

    #[test]
    fn unchecked_signature_is_inconclusive() {
        let decision = TrustDecision::evaluate(
            fingerprint(),
            CryptographicStatus::NotChecked,
            TrustEvaluation::Accepted,
        );

        assert_eq!(decision.overall(), OverallDecision::Inconclusive);
        assert!(!decision.is_accepted());
        assert_eq!(
            decision.ensure_accepted(),
            Err(TrustDecisionError::CryptographicVerificationNotPerformed)
        );
    }

    #[test]
    fn invalid_signature_takes_precedence_over_trust_warning() {
        let decision = TrustDecision::evaluate(
            fingerprint(),
            CryptographicStatus::Invalid,
            TrustEvaluation::AcceptedWithWarning(
                TrustWarning::UnknownSigner,
            ),
        );

        assert_eq!(decision.overall(), OverallDecision::Rejected);
        assert!(!decision.is_accepted());
    }

    #[test]
    fn fingerprint_is_preserved() {
        let expected = fingerprint();

        let decision = TrustDecision::evaluate(
            expected.clone(),
            CryptographicStatus::Valid,
            TrustEvaluation::Accepted,
        );

        assert_eq!(decision.fingerprint(), &expected);
    }
}
