use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ID_LENGTH: usize = 256;
const MAX_ALIAS_COUNT: usize = 32;
const FINGERPRINT_DOMAIN: &[u8] = b"VERITAS-RS:TRUST-IDENTITY:FINGERPRINT:V1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustIdentity {
    key_id: String,
    fingerprint: String,
    algorithm: String,
    public_key: Vec<u8>,
    aliases: Vec<String>,
    enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityStatus {
    Active,
    Disabled,
    Unknown,
    Ambiguous,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdentityResolution {
    status: IdentityStatus,
    key_id: Option<String>,
    fingerprint: Option<String>,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_LENGTH
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.' | b':')
        })
}

fn valid_fingerprint(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };

    hex.len() == 64
        && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        && hex.bytes().all(|byte| !byte.is_ascii_uppercase())
}

fn calculate_fingerprint(public_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update((public_key.len() as u64).to_be_bytes());
    hasher.update(public_key);

    format!("sha256:{:x}", hasher.finalize())
}

fn validate_identity(identity: &TrustIdentity) -> Result<(), String> {
    if !valid_identifier(&identity.key_id) {
        return Err("invalid key identifier".to_string());
    }

    if !valid_identifier(&identity.algorithm) {
        return Err("invalid algorithm identifier".to_string());
    }

    if identity.public_key.is_empty() {
        return Err("empty public key".to_string());
    }

    if !valid_fingerprint(&identity.fingerprint) {
        return Err("invalid fingerprint format".to_string());
    }

    if calculate_fingerprint(&identity.public_key) != identity.fingerprint {
        return Err("fingerprint mismatch".to_string());
    }

    if identity.aliases.len() > MAX_ALIAS_COUNT {
        return Err("too many aliases".to_string());
    }

    let mut aliases = BTreeSet::new();

    for alias in &identity.aliases {
        if !valid_identifier(alias) {
            return Err("invalid alias".to_string());
        }

        if alias == &identity.key_id {
            return Err("alias duplicates key identifier".to_string());
        }

        if !aliases.insert(alias) {
            return Err("duplicate alias".to_string());
        }
    }

    Ok(())
}

fn resolve_identity(
    identities: &[TrustIdentity],
    identifier: &str,
) -> IdentityResolution {
    if !valid_identifier(identifier) {
        return IdentityResolution {
            status: IdentityStatus::Invalid,
            key_id: None,
            fingerprint: None,
        };
    }

    let mut matches = identities.iter().filter(|identity| {
        identity.key_id == identifier
            || identity.aliases.iter().any(|alias| alias == identifier)
    });

    let Some(first) = matches.next() else {
        return IdentityResolution {
            status: IdentityStatus::Unknown,
            key_id: None,
            fingerprint: None,
        };
    };

    if matches.next().is_some() {
        return IdentityResolution {
            status: IdentityStatus::Ambiguous,
            key_id: None,
            fingerprint: None,
        };
    }

    if validate_identity(first).is_err() {
        return IdentityResolution {
            status: IdentityStatus::Invalid,
            key_id: None,
            fingerprint: None,
        };
    }

    IdentityResolution {
        status: if first.enabled {
            IdentityStatus::Active
        } else {
            IdentityStatus::Disabled
        },
        key_id: Some(first.key_id.clone()),
        fingerprint: Some(first.fingerprint.clone()),
    }
}

fn identity(
    key_id: &str,
    public_key: &[u8],
    aliases: Vec<&str>,
) -> TrustIdentity {
    TrustIdentity {
        key_id: key_id.to_string(),
        fingerprint: calculate_fingerprint(public_key),
        algorithm: "ed25519".to_string(),
        public_key: public_key.to_vec(),
        aliases: aliases.into_iter().map(str::to_string).collect(),
        enabled: true,
    }
}

#[test]
fn valid_identity_is_accepted() {
    let record = identity("key-001", b"public-key-one", vec!["researcher"]);

    assert_eq!(validate_identity(&record), Ok(()));
}

#[test]
fn fingerprint_is_deterministic() {
    let first = calculate_fingerprint(b"public-key-one");
    let second = calculate_fingerprint(b"public-key-one");

    assert_eq!(first, second);
}

#[test]
fn different_public_keys_have_different_fingerprints() {
    assert_ne!(
        calculate_fingerprint(b"public-key-one"),
        calculate_fingerprint(b"public-key-two")
    );
}

#[test]
fn fingerprint_changes_when_public_key_changes() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.public_key = b"modified-public-key".to_vec();

    assert_eq!(
        validate_identity(&record),
        Err("fingerprint mismatch".to_string())
    );
}

#[test]
fn malformed_fingerprint_is_rejected() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.fingerprint = "sha256:invalid".to_string();

    assert_eq!(
        validate_identity(&record),
        Err("invalid fingerprint format".to_string())
    );
}

#[test]
fn uppercase_fingerprint_is_rejected() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.fingerprint = record.fingerprint.to_uppercase();

    assert_eq!(
        validate_identity(&record),
        Err("invalid fingerprint format".to_string())
    );
}

#[test]
fn empty_public_key_is_rejected() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.public_key.clear();
    record.fingerprint = calculate_fingerprint(&record.public_key);

    assert_eq!(
        validate_identity(&record),
        Err("empty public key".to_string())
    );
}

#[test]
fn empty_key_identifier_is_rejected() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.key_id.clear();

    assert_eq!(
        validate_identity(&record),
        Err("invalid key identifier".to_string())
    );
}

#[test]
fn path_like_key_identifier_is_rejected() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.key_id = "../private".to_string();

    assert_eq!(
        validate_identity(&record),
        Err("invalid key identifier".to_string())
    );
}

#[test]
fn duplicate_aliases_are_rejected() {
    let record = identity(
        "key-001",
        b"public-key-one",
        vec!["lab", "lab"],
    );

    assert_eq!(
        validate_identity(&record),
        Err("duplicate alias".to_string())
    );
}

#[test]
fn alias_cannot_equal_key_identifier() {
    let record = identity(
        "key-001",
        b"public-key-one",
        vec!["key-001"],
    );

    assert_eq!(
        validate_identity(&record),
        Err("alias duplicates key identifier".to_string())
    );
}

#[test]
fn excessive_alias_count_is_rejected() {
    let aliases: Vec<String> = (0..=MAX_ALIAS_COUNT)
        .map(|index| format!("alias-{index}"))
        .collect();

    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.aliases = aliases;

    assert_eq!(
        validate_identity(&record),
        Err("too many aliases".to_string())
    );
}

#[test]
fn key_identifier_resolves() {
    let record = identity("key-001", b"public-key-one", vec!["researcher"]);

    let result = resolve_identity(&[record], "key-001");

    assert_eq!(result.status, IdentityStatus::Active);
    assert_eq!(result.key_id.as_deref(), Some("key-001"));
}

#[test]
fn alias_resolves_to_canonical_key_identifier() {
    let record = identity("key-001", b"public-key-one", vec!["researcher"]);

    let result = resolve_identity(&[record], "researcher");

    assert_eq!(result.status, IdentityStatus::Active);
    assert_eq!(result.key_id.as_deref(), Some("key-001"));
}

#[test]
fn unknown_identity_is_not_trusted() {
    let record = identity("key-001", b"public-key-one", vec![]);

    let result = resolve_identity(&[record], "unknown-key");

    assert_eq!(result.status, IdentityStatus::Unknown);
    assert!(result.key_id.is_none());
}

#[test]
fn disabled_identity_does_not_resolve_as_active() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.enabled = false;

    let result = resolve_identity(&[record], "key-001");

    assert_eq!(result.status, IdentityStatus::Disabled);
}

#[test]
fn alias_collision_is_ambiguous() {
    let first = identity("key-001", b"public-key-one", vec!["shared"]);
    let second = identity("key-002", b"public-key-two", vec!["shared"]);

    let result = resolve_identity(&[first, second], "shared");

    assert_eq!(result.status, IdentityStatus::Ambiguous);
    assert!(result.key_id.is_none());
}

#[test]
fn key_identifier_collision_is_ambiguous() {
    let first = identity("key-001", b"public-key-one", vec![]);
    let second = identity("key-002", b"public-key-two", vec!["key-001"]);

    let result = resolve_identity(&[first, second], "key-001");

    assert_eq!(result.status, IdentityStatus::Ambiguous);
}

#[test]
fn malformed_record_fails_closed_during_resolution() {
    let mut record = identity("key-001", b"public-key-one", vec![]);
    record.fingerprint = "sha256:bad".to_string();

    let result = resolve_identity(&[record], "key-001");

    assert_eq!(result.status, IdentityStatus::Invalid);
    assert!(result.key_id.is_none());
}

#[test]
fn invalid_lookup_identifier_is_rejected() {
    let record = identity("key-001", b"public-key-one", vec![]);

    let result = resolve_identity(&[record], "../key");

    assert_eq!(result.status, IdentityStatus::Invalid);
}

#[test]
fn serialization_roundtrip_preserves_identity() {
    let original = identity(
        "key-001",
        b"public-key-one",
        vec!["researcher", "laboratory"],
    );

    let encoded = serde_json::to_vec(&original).unwrap();
    let decoded: TrustIdentity =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn fingerprint_has_domain_separation() {
    let raw_hash = format!("{:x}", Sha256::digest(b"public-key-one"));
    let domain_hash = calculate_fingerprint(b"public-key-one");

    assert_ne!(domain_hash, format!("sha256:{raw_hash}"));
}

#[test]
fn deterministic_resolution_is_independent_of_input_order() {
    let first = identity("key-001", b"public-key-one", vec![]);
    let second = identity("key-002", b"public-key-two", vec![]);

    let forward = resolve_identity(
        &[first.clone(), second.clone()],
        "key-001",
    );

    let reverse = resolve_identity(
        &[second, first],
        "key-001",
    );

    assert_eq!(forward, reverse);
}

#[test]
fn registry_can_detect_duplicate_canonical_identifiers() {
    let records = vec![
        identity("key-001", b"public-key-one", vec![]),
        identity("key-001", b"public-key-two", vec![]),
    ];

    let mut identifiers = BTreeMap::new();

    for record in records {
        let previous = identifiers.insert(
            record.key_id.clone(),
            record.fingerprint.clone(),
        );

        assert!(previous.is_none());
    }
}
