use ed25519_dalek::{Signer, SigningKey};

use veritas_core::signature_verification::{
    verify_ed25519_signature,
    SignatureVerificationError,
};

#[test]
fn verifies_valid_signature() {
    let signing_key = SigningKey::from_bytes(&[17u8; 32]);
    let message = b"VERITAS-RS signed artifact";
    let signature = signing_key.sign(message);

    let result = verify_ed25519_signature(
        signing_key.verifying_key().as_bytes(),
        message,
        &signature.to_bytes(),
    );

    assert!(result.is_ok());
}

#[test]
fn rejects_tampered_message() {
    let signing_key = SigningKey::from_bytes(&[18u8; 32]);
    let signature = signing_key.sign(b"original");

    let result = verify_ed25519_signature(
        signing_key.verifying_key().as_bytes(),
        b"tampered",
        &signature.to_bytes(),
    );

    assert_eq!(
        result,
        Err(SignatureVerificationError::VerificationFailed)
    );
}

#[test]
fn rejects_signature_from_wrong_signing_key() {
    let signer = SigningKey::from_bytes(&[19u8; 32]);
    let unrelated_key = SigningKey::from_bytes(&[20u8; 32]);

    let message = b"authenticated research artifact";
    let signature = signer.sign(message);

    let result = verify_ed25519_signature(
        unrelated_key.verifying_key().as_bytes(),
        message,
        &signature.to_bytes(),
    );

    assert_eq!(
        result,
        Err(SignatureVerificationError::VerificationFailed)
    );
}

#[test]
fn rejects_short_signature() {
    let signing_key = SigningKey::from_bytes(&[21u8; 32]);

    let result = verify_ed25519_signature(
        signing_key.verifying_key().as_bytes(),
        b"message",
        &[0u8; 32],
    );

    assert!(matches!(
        result,
        Err(SignatureVerificationError::InvalidSignatureLength {
            expected: 64,
            actual: 32
        })
    ));
}

#[test]
fn rejects_long_signature() {
    let signing_key = SigningKey::from_bytes(&[22u8; 32]);

    let result = verify_ed25519_signature(
        signing_key.verifying_key().as_bytes(),
        b"message",
        &[0u8; 65],
    );

    assert!(matches!(
        result,
        Err(SignatureVerificationError::InvalidSignatureLength {
            expected: 64,
            actual: 65
        })
    ));
}

#[test]
fn rejects_invalid_public_key_length() {
    let result = verify_ed25519_signature(
        &[0u8; 31],
        b"message",
        &[0u8; 64],
    );

    assert!(matches!(
        result,
        Err(SignatureVerificationError::InvalidPublicKey(_))
    ));
}

#[test]
fn verification_is_deterministic() {
    let signing_key = SigningKey::from_bytes(&[23u8; 32]);
    let message = b"deterministic verification";
    let signature = signing_key.sign(message);

    for _ in 0..10 {
        assert!(verify_ed25519_signature(
            signing_key.verifying_key().as_bytes(),
            message,
            &signature.to_bytes(),
        )
        .is_ok());
    }
}
