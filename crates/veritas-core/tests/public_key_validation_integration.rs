use ed25519_dalek::SigningKey;
use veritas_core::public_key_validation::{
    validate_ed25519_public_key,
    PublicKeyValidationError,
};

#[test]
fn validates_a_real_ed25519_public_key() {
    let signing_key = SigningKey::from_bytes(&[11u8; 32]);
    let public_key = signing_key.verifying_key();

    let result = validate_ed25519_public_key(public_key.as_bytes());

    assert!(result.is_ok());

    let validated = result.unwrap();
    assert_eq!(validated.as_bytes(), public_key.as_bytes());
}

#[test]
fn rejects_keys_shorter_than_32_bytes() {
    for length in 0..32 {
        let bytes = vec![0u8; length];

        let result = validate_ed25519_public_key(&bytes);

        assert!(matches!(
            result,
            Err(PublicKeyValidationError::InvalidLength {
                expected: 32,
                actual
            }) if actual == length
        ));
    }
}

#[test]
fn rejects_keys_longer_than_32_bytes() {
    for length in 33..65 {
        let bytes = vec![0u8; length];

        let result = validate_ed25519_public_key(&bytes);

        assert!(matches!(
            result,
            Err(PublicKeyValidationError::InvalidLength {
                expected: 32,
                actual
            }) if actual == length
        ));
    }
}

#[test]
fn validated_key_retains_its_fingerprint() {
    let signing_key = SigningKey::from_bytes(&[23u8; 32]);
    let public_key = signing_key.verifying_key();

    let validated =
        validate_ed25519_public_key(public_key.as_bytes()).unwrap();

    assert!(!validated.fingerprint().to_string().is_empty());
}

#[test]
fn different_public_keys_have_different_fingerprints() {
    let first_signing_key = SigningKey::from_bytes(&[31u8; 32]);
    let second_signing_key = SigningKey::from_bytes(&[32u8; 32]);

    let first = validate_ed25519_public_key(
        first_signing_key.verifying_key().as_bytes(),
    )
    .unwrap();

    let second = validate_ed25519_public_key(
        second_signing_key.verifying_key().as_bytes(),
    )
    .unwrap();

    assert_ne!(first.fingerprint(), second.fingerprint());
}

#[test]
fn repeated_validation_is_deterministic() {
    let signing_key = SigningKey::from_bytes(&[51u8; 32]);
    let public_key = signing_key.verifying_key();

    let first =
        validate_ed25519_public_key(public_key.as_bytes()).unwrap();
    let second =
        validate_ed25519_public_key(public_key.as_bytes()).unwrap();

    assert_eq!(first, second);
}
