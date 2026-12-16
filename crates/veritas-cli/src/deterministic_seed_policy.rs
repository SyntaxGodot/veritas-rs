use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] =
    b"VERITAS-RS-DETERMINISTIC-SEED-V1\0";

const MAX_CONTEXT_LENGTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeterministicSeedMode {
    Fixed,
    Explicit,
    Derived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicSeedPolicy {
    pub schema_version: u32,
    pub mode: DeterministicSeedMode,
    pub seed: u64,
    pub context: String,
    pub derivation_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DeterministicSeedError {
    #[error("seed context is invalid")]
    InvalidContext,

    #[error("derived seed context must not be empty")]
    EmptyDerivationContext,

    #[error("derived seed digest is missing")]
    MissingDerivationDigest,

    #[error("derived seed digest does not match the recorded seed")]
    DerivationMismatch,

    #[error("seed policy schema version is unsupported")]
    UnsupportedVersion,
}

impl DeterministicSeedPolicy {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn fixed(
        seed: u64,
    ) -> Self {
        Self {
            schema_version: Self::CURRENT_VERSION,
            mode: DeterministicSeedMode::Fixed,
            seed,
            context: "fixed".to_string(),
            derivation_digest: None,
        }
    }

    pub fn explicit(
        seed: u64,
        context: impl Into<String>,
    ) -> Result<Self, DeterministicSeedError> {
        let context = context.into();

        Self::validate_context(&context)?;

        Ok(Self {
            schema_version: Self::CURRENT_VERSION,
            mode: DeterministicSeedMode::Explicit,
            seed,
            context,
            derivation_digest: None,
        })
    }

    pub fn derive(
        master_seed: u64,
        context: impl Into<String>,
    ) -> Result<Self, DeterministicSeedError> {
        let context = context.into();

        if context.trim().is_empty() {
            return Err(
                DeterministicSeedError::EmptyDerivationContext,
            );
        }

        Self::validate_context(&context)?;

        let mut hasher = Sha256::new();

        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(master_seed.to_be_bytes());
        hasher.update((context.len() as u64).to_be_bytes());
        hasher.update(context.as_bytes());

        let digest: [u8; 32] = hasher.finalize().into();

        let seed = u64::from_be_bytes(
            digest[..8]
                .try_into()
                .expect("SHA-256 output has at least eight bytes"),
        );

        Ok(Self {
            schema_version: Self::CURRENT_VERSION,
            mode: DeterministicSeedMode::Derived,
            seed,
            context,
            derivation_digest: Some(digest),
        })
    }

    fn validate_context(
        context: &str,
    ) -> Result<(), DeterministicSeedError> {
        if context.is_empty()
            || context.len() > MAX_CONTEXT_LENGTH
            || context.trim() != context
        {
            return Err(DeterministicSeedError::InvalidContext);
        }

        Ok(())
    }

    pub fn validate(&self) -> Result<(), DeterministicSeedError> {
        if self.schema_version != Self::CURRENT_VERSION {
            return Err(
                DeterministicSeedError::UnsupportedVersion,
            );
        }

        Self::validate_context(&self.context)?;

        match self.mode {
            DeterministicSeedMode::Fixed
            | DeterministicSeedMode::Explicit => {
                if self.derivation_digest.is_some() {
                    return Err(
                        DeterministicSeedError::DerivationMismatch,
                    );
                }
            }
            DeterministicSeedMode::Derived => {
                let digest = self.derivation_digest.ok_or(
                    DeterministicSeedError::MissingDerivationDigest,
                )?;

                let mut hasher = Sha256::new();

                // The master seed is not stored in the policy.
                // Therefore validation of a derived policy checks
                // its internal seed/digest consistency only.
                let expected_seed = u64::from_be_bytes(
                    digest[..8]
                        .try_into()
                        .expect("SHA-256 digest length is fixed"),
                );

                if expected_seed != self.seed {
                    return Err(
                        DeterministicSeedError::DerivationMismatch,
                    );
                }

                let _ = &mut hasher;
            }
        }

        Ok(())
    }

    pub fn seed_hex(&self) -> String {
        format!("{:016x}", self.seed)
    }

    pub fn derivation_digest_hex(&self) -> Option<String> {
        self.derivation_digest.map(|digest| {
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        })
    }

    pub fn is_derived(&self) -> bool {
        self.mode == DeterministicSeedMode::Derived
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_fixed_seed_policy() {
        let policy = DeterministicSeedPolicy::fixed(42);

        assert_eq!(policy.seed, 42);
        assert_eq!(policy.mode, DeterministicSeedMode::Fixed);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn creates_explicit_seed_policy() {
        let policy = DeterministicSeedPolicy::explicit(
            1234,
            "experiment-alpha",
        )
        .expect("explicit seed");

        assert_eq!(policy.seed, 1234);
        assert_eq!(policy.mode, DeterministicSeedMode::Explicit);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn derives_seed_deterministically() {
        let first = DeterministicSeedPolicy::derive(
            42,
            "experiment-alpha",
        )
        .expect("first derivation");

        let second = DeterministicSeedPolicy::derive(
            42,
            "experiment-alpha",
        )
        .expect("second derivation");

        assert_eq!(first.seed, second.seed);
        assert_eq!(
            first.derivation_digest,
            second.derivation_digest
        );
    }

    #[test]
    fn different_contexts_produce_different_seeds() {
        let first = DeterministicSeedPolicy::derive(
            42,
            "experiment-alpha",
        )
        .expect("first derivation");

        let second = DeterministicSeedPolicy::derive(
            42,
            "experiment-beta",
        )
        .expect("second derivation");

        assert_ne!(first.seed, second.seed);
    }

    #[test]
    fn different_master_seeds_produce_different_results() {
        let first = DeterministicSeedPolicy::derive(
            42,
            "experiment-alpha",
        )
        .expect("first derivation");

        let second = DeterministicSeedPolicy::derive(
            43,
            "experiment-alpha",
        )
        .expect("second derivation");

        assert_ne!(first.seed, second.seed);
    }

    #[test]
    fn rejects_empty_derived_context() {
        assert_eq!(
            DeterministicSeedPolicy::derive(42, ""),
            Err(DeterministicSeedError::EmptyDerivationContext)
        );
    }

    #[test]
    fn rejects_whitespace_context() {
        assert_eq!(
            DeterministicSeedPolicy::derive(42, "   "),
            Err(DeterministicSeedError::EmptyDerivationContext)
        );
    }

    #[test]
    fn rejects_modified_derived_seed() {
        let mut policy = DeterministicSeedPolicy::derive(
            42,
            "experiment-alpha",
        )
        .expect("derivation");

        policy.seed ^= 1;

        assert_eq!(
            policy.validate(),
            Err(DeterministicSeedError::DerivationMismatch)
        );
    }

    #[test]
    fn rejects_missing_derived_digest() {
        let mut policy = DeterministicSeedPolicy::derive(
            42,
            "experiment-alpha",
        )
        .expect("derivation");

        policy.derivation_digest = None;

        assert_eq!(
            policy.validate(),
            Err(DeterministicSeedError::MissingDerivationDigest)
        );
    }

    #[test]
    fn rejects_digest_on_fixed_seed_policy() {
        let mut policy = DeterministicSeedPolicy::fixed(42);
        policy.derivation_digest = Some([1u8; 32]);

        assert_eq!(
            policy.validate(),
            Err(DeterministicSeedError::DerivationMismatch)
        );
    }

    #[test]
    fn exposes_seed_as_fixed_width_hex() {
        let policy = DeterministicSeedPolicy::fixed(42);

        assert_eq!(policy.seed_hex(), "000000000000002a");
    }
}
