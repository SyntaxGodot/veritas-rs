//! Unified verification API for signed event checkpoints.

use crate::{
    checkpoint_signing_payload,
    CheckpointVerifier,
    RegistryCheckpointVerifier,
    RegistryVerificationError,
    SignedCheckpointError,
    SignedEventCheckpoint,
    TrustedKeyRegistry,
};

/// Result of successful signed-checkpoint verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointVerificationReport {
    /// Identifier of the experiment covered by the checkpoint.
    pub experiment_id: String,

    /// Identifier of the trusted signer.
    pub signer_id: String,

    /// Number of events represented by the checkpoint.
    pub event_count: u64,

    /// Sequence number of the last event.
    pub last_sequence: u64,

    /// Indicates that checkpoint metadata and signature were verified.
    pub signature_verified: bool,
}

/// Errors from unified checkpoint verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointVerificationError {
    /// Invalid checkpoint or signed-checkpoint metadata.
    InvalidCheckpoint(SignedCheckpointError),

    /// Signature verification failed.
    SignatureVerification(RegistryVerificationError),
}

/// Verifies a signed checkpoint against a trusted-key registry.
///
/// This operation verifies the signed checkpoint metadata and signature.
/// It does not independently prove that the checkpoint corresponds to
/// an externally trusted event history.
pub fn verify_signed_checkpoint(
    signed: &SignedEventCheckpoint,
    registry: &TrustedKeyRegistry,
) -> Result<CheckpointVerificationReport, CheckpointVerificationError> {
    let payload = checkpoint_signing_payload(&signed.checkpoint)
        .map_err(CheckpointVerificationError::InvalidCheckpoint)?;

    let verifier = RegistryCheckpointVerifier::new(registry);

    verifier
        .verify_signature(
            &signed.signer_id,
            &payload,
            &signed.signature,
        )
        .map_err(CheckpointVerificationError::SignatureVerification)?;

    Ok(CheckpointVerificationReport {
        experiment_id: signed.checkpoint.experiment_id.clone(),
        signer_id: signed.signer_id.clone(),
        event_count: signed.checkpoint.event_count,
        last_sequence: signed.checkpoint.last_sequence,
        signature_verified: true,
    })
}
