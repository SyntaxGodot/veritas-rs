use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const STORE_SCHEMA_VERSION: u32 = 1;
const MAX_RECORDS: usize = 10_000;
const MAX_METADATA_BYTES: usize = 64 * 1024;
const STORE_DOMAIN: &[u8] = b"VERITAS-RS:TRUST-STORE:V1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustStoreRecord {
    key_id: String,
    fingerprint: String,
    algorithm: String,
    public_key: Vec<u8>,
    enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrustStore {
    schema_version: u32,
    store_id: String,
    version: u64,
    updated_at: u64,
    records: Vec<TrustStoreRecord>,
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StoreError {
    UnsupportedSchema,
    InvalidStoreId,
    InvalidVersion,
    InvalidTimestamp,
    TooManyRecords,
    InvalidMetadata,
    DuplicateKeyId,
    DuplicateFingerprint,
    InvalidRecord,
    FingerprintMismatch,
    VersionRollback,
    VersionConflict,
    StoreIdentityMismatch,
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.' | b':')
        })
}

fn fingerprint(public_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(STORE_DOMAIN);
    hasher.update((public_key.len() as u64).to_be_bytes());
    hasher.update(public_key);
    format!("sha256:{:x}", hasher.finalize())
}

fn valid_fingerprint(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };

    hex.len() == 64
        && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        && hex.bytes().all(|byte| !byte.is_ascii_uppercase())
}

fn validate_record(
    record: &TrustStoreRecord,
) -> Result<(), StoreError> {
    if !valid_token(&record.key_id)
        || !valid_token(&record.algorithm)
        || record.public_key.is_empty()
        || !valid_fingerprint(&record.fingerprint)
    {
        return Err(StoreError::InvalidRecord);
    }

    if fingerprint(&record.public_key) != record.fingerprint {
        return Err(StoreError::FingerprintMismatch);
    }

    Ok(())
}

fn validate_store(store: &TrustStore) -> Result<(), StoreError> {
    if store.schema_version != STORE_SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchema);
    }

    if !valid_token(&store.store_id) {
        return Err(StoreError::InvalidStoreId);
    }

    if store.version == 0 {
        return Err(StoreError::InvalidVersion);
    }

    if store.updated_at == 0 {
        return Err(StoreError::InvalidTimestamp);
    }

    if store.records.len() > MAX_RECORDS {
        return Err(StoreError::TooManyRecords);
    }

    let metadata_size = store.metadata.iter().try_fold(
        0usize,
        |total, (key, value)| {
            total
                .checked_add(key.len())?
                .checked_add(value.len())
        },
    );

    if metadata_size.is_none_or(|size| size > MAX_METADATA_BYTES) {
        return Err(StoreError::InvalidMetadata);
    }

    let mut key_ids = BTreeSet::new();
    let mut fingerprints = BTreeSet::new();

    for record in &store.records {
        validate_record(record)?;

        if !key_ids.insert(record.key_id.as_str()) {
            return Err(StoreError::DuplicateKeyId);
        }

        if !fingerprints.insert(record.fingerprint.as_str()) {
            return Err(StoreError::DuplicateFingerprint);
        }
    }

    Ok(())
}

fn validate_update(
    current: &TrustStore,
    candidate: &TrustStore,
) -> Result<(), StoreError> {
    validate_store(current)?;
    validate_store(candidate)?;

    if current.store_id != candidate.store_id {
        return Err(StoreError::StoreIdentityMismatch);
    }

    if candidate.version < current.version {
        return Err(StoreError::VersionRollback);
    }

    if candidate.version == current.version {
        if candidate == current {
            return Ok(());
        }

        return Err(StoreError::VersionConflict);
    }

    if candidate.updated_at < current.updated_at {
        return Err(StoreError::InvalidTimestamp);
    }

    Ok(())
}

fn canonical_record_order(store: &mut TrustStore) {
    store.records.sort_by(|left, right| {
        left.key_id
            .cmp(&right.key_id)
            .then_with(|| left.fingerprint.cmp(&right.fingerprint))
    });
}

fn store_digest(store: &TrustStore) -> Result<String, serde_json::Error> {
    let mut normalized = store.clone();
    canonical_record_order(&mut normalized);

    let bytes = serde_json::to_vec(&normalized)?;
    let mut hasher = Sha256::new();
    hasher.update(STORE_DOMAIN);
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);

    Ok(format!("sha256:{:x}", hasher.finalize()))
}

fn record(key_id: &str, public_key: &[u8]) -> TrustStoreRecord {
    TrustStoreRecord {
        key_id: key_id.to_string(),
        fingerprint: fingerprint(public_key),
        algorithm: "ed25519".to_string(),
        public_key: public_key.to_vec(),
        enabled: true,
    }
}

fn sample_store() -> TrustStore {
    TrustStore {
        schema_version: STORE_SCHEMA_VERSION,
        store_id: "research-trust-store".to_string(),
        version: 1,
        updated_at: 100,
        records: vec![
            record("key-001", b"public-key-one"),
            record("key-002", b"public-key-two"),
        ],
        metadata: BTreeMap::new(),
    }
}

#[test]
fn valid_store_is_accepted() {
    assert_eq!(validate_store(&sample_store()), Ok(()));
}

#[test]
fn unsupported_schema_is_rejected() {
    let mut store = sample_store();
    store.schema_version = 99;

    assert_eq!(
        validate_store(&store),
        Err(StoreError::UnsupportedSchema)
    );
}

#[test]
fn empty_store_identifier_is_rejected() {
    let mut store = sample_store();
    store.store_id.clear();

    assert_eq!(
        validate_store(&store),
        Err(StoreError::InvalidStoreId)
    );
}

#[test]
fn zero_version_is_rejected() {
    let mut store = sample_store();
    store.version = 0;

    assert_eq!(
        validate_store(&store),
        Err(StoreError::InvalidVersion)
    );
}

#[test]
fn zero_timestamp_is_rejected() {
    let mut store = sample_store();
    store.updated_at = 0;

    assert_eq!(
        validate_store(&store),
        Err(StoreError::InvalidTimestamp)
    );
}

#[test]
fn duplicate_key_ids_are_rejected() {
    let mut store = sample_store();
    store.records.push(record("key-001", b"another-public-key"));

    assert_eq!(
        validate_store(&store),
        Err(StoreError::DuplicateKeyId)
    );
}

#[test]
fn duplicate_fingerprints_are_rejected() {
    let mut store = sample_store();
    store.records.push(record("key-003", b"public-key-one"));

    assert_eq!(
        validate_store(&store),
        Err(StoreError::DuplicateFingerprint)
    );
}

#[test]
fn mismatched_fingerprint_is_rejected() {
    let mut store = sample_store();
    store.records[0].public_key = b"modified-key".to_vec();

    assert_eq!(
        validate_store(&store),
        Err(StoreError::FingerprintMismatch)
    );
}

#[test]
fn malformed_record_is_rejected() {
    let mut store = sample_store();
    store.records[0].key_id = "../invalid".to_string();

    assert_eq!(
        validate_store(&store),
        Err(StoreError::InvalidRecord)
    );
}

#[test]
fn empty_public_key_is_rejected() {
    let mut store = sample_store();
    store.records[0].public_key.clear();

    assert_eq!(
        validate_store(&store),
        Err(StoreError::InvalidRecord)
    );
}

#[test]
fn excessive_record_count_is_rejected() {
    let mut store = sample_store();
    store.records = (0..=MAX_RECORDS)
        .map(|index| {
            let key = format!("key-{index}");
            let bytes = key.as_bytes().to_vec();
            record(&key, &bytes)
        })
        .collect();

    assert_eq!(
        validate_store(&store),
        Err(StoreError::TooManyRecords)
    );
}

#[test]
fn excessive_metadata_is_rejected() {
    let mut store = sample_store();
    store.metadata.insert(
        "large".to_string(),
        "x".repeat(MAX_METADATA_BYTES + 1),
    );

    assert_eq!(
        validate_store(&store),
        Err(StoreError::InvalidMetadata)
    );
}

#[test]
fn valid_version_increment_is_accepted() {
    let current = sample_store();
    let mut candidate = current.clone();
    candidate.version = 2;
    candidate.updated_at = 200;

    assert_eq!(validate_update(&current, &candidate), Ok(()));
}

#[test]
fn version_rollback_is_rejected() {
    let mut current = sample_store();
    current.version = 5;

    let mut candidate = current.clone();
    candidate.version = 4;

    assert_eq!(
        validate_update(&current, &candidate),
        Err(StoreError::VersionRollback)
    );
}

#[test]
fn same_version_with_different_content_is_rejected() {
    let current = sample_store();
    let mut candidate = current.clone();
    candidate.records.pop();

    assert_eq!(
        validate_update(&current, &candidate),
        Err(StoreError::VersionConflict)
    );
}

#[test]
fn identical_same_version_update_is_idempotent() {
    let current = sample_store();

    assert_eq!(
        validate_update(&current, &current),
        Ok(())
    );
}

#[test]
fn different_store_identity_is_rejected() {
    let current = sample_store();
    let mut candidate = current.clone();
    candidate.store_id = "other-store".to_string();
    candidate.version = 2;

    assert_eq!(
        validate_update(&current, &candidate),
        Err(StoreError::StoreIdentityMismatch)
    );
}

#[test]
fn update_timestamp_cannot_move_backwards() {
    let current = sample_store();
    let mut candidate = current.clone();
    candidate.version = 2;
    candidate.updated_at = 99;

    assert_eq!(
        validate_update(&current, &candidate),
        Err(StoreError::InvalidTimestamp)
    );
}

#[test]
fn record_order_does_not_change_normalized_digest() {
    let first = sample_store();
    let mut second = first.clone();
    second.records.reverse();

    assert_eq!(
        store_digest(&first).unwrap(),
        store_digest(&second).unwrap()
    );
}

#[test]
fn content_change_changes_store_digest() {
    let first = sample_store();
    let mut second = first.clone();
    second.records[0].enabled = false;

    assert_ne!(
        store_digest(&first).unwrap(),
        store_digest(&second).unwrap()
    );
}

#[test]
fn serialization_roundtrip_preserves_store() {
    let original = sample_store();

    let encoded = serde_json::to_vec(&original).unwrap();
    let decoded: TrustStore =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(original, decoded);
    assert_eq!(validate_store(&decoded), Ok(()));
}

#[test]
fn digest_is_deterministic() {
    let store = sample_store();

    assert_eq!(
        store_digest(&store).unwrap(),
        store_digest(&store).unwrap()
    );
}

#[test]
fn digest_uses_domain_separation() {
    let store = sample_store();
    let normalized = serde_json::to_vec(&store).unwrap();
    let raw = format!("{:x}", Sha256::digest(&normalized));

    assert_ne!(
        store_digest(&store).unwrap(),
        format!("sha256:{raw}")
    );
}

#[test]
fn disabled_record_remains_structurally_valid() {
    let mut store = sample_store();
    store.records[0].enabled = false;

    assert_eq!(validate_store(&store), Ok(()));
}

#[test]
fn metadata_order_is_deterministic() {
    let mut first = sample_store();
    first.metadata.insert("zeta".to_string(), "2".to_string());
    first.metadata.insert("alpha".to_string(), "1".to_string());

    let mut second = sample_store();
    second.metadata.insert("alpha".to_string(), "1".to_string());
    second.metadata.insert("zeta".to_string(), "2".to_string());

    assert_eq!(
        store_digest(&first).unwrap(),
        store_digest(&second).unwrap()
    );
}
