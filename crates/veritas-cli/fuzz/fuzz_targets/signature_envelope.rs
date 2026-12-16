#![no_main]

use libfuzzer_sys::fuzz_target;
use serde::Deserialize;

const MAX_INPUT_BYTES: usize = 1_048_576;
const MAX_KEY_ID_BYTES: usize = 256;
const MAX_SIGNATURE_BYTES: usize = 16_384;

#[derive(Debug, Deserialize)]
struct FuzzSignatureEnvelope {
    schema_version: u32,
    key_id: String,
    algorithm: String,
    signature: String,
    signed_payload_digest: String,
}

#[derive(Debug, PartialEq, Eq)]
enum EnvelopeError {
    UnsupportedVersion,
    EmptyKeyId,
    KeyIdTooLong,
    UnsupportedAlgorithm,
    EmptySignature,
    SignatureTooLarge,
    InvalidDigest,
}

fn validate_envelope(
    envelope: &FuzzSignatureEnvelope,
) -> Result<(), EnvelopeError> {
    if envelope.schema_version != 1 {
        return Err(EnvelopeError::UnsupportedVersion);
    }

    if envelope.key_id.trim().is_empty() {
        return Err(EnvelopeError::EmptyKeyId);
    }

    if envelope.key_id.len() > MAX_KEY_ID_BYTES {
        return Err(EnvelopeError::KeyIdTooLong);
    }

    if !matches!(
        envelope.algorithm.as_str(),
        "Ed25519" | "ECDSA-P256-SHA256"
    ) {
        return Err(EnvelopeError::UnsupportedAlgorithm);
    }

    if envelope.signature.is_empty() {
        return Err(EnvelopeError::EmptySignature);
    }

    if envelope.signature.len() > MAX_SIGNATURE_BYTES {
        return Err(EnvelopeError::SignatureTooLarge);
    }

    let digest = envelope.signed_payload_digest.as_bytes();

    if digest.len() != 64
        || !digest.iter().all(u8::is_ascii_hexdigit)
    {
        return Err(EnvelopeError::InvalidDigest);
    }

    Ok(())
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }

    if let Ok(envelope) =
        serde_json::from_slice::<FuzzSignatureEnvelope>(data)
    {
        let _ = validate_envelope(&envelope);
    }
});
