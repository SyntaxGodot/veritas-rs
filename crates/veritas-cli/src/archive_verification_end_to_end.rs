//! End-to-end regression tests for the archive verification substrate.
//!
//! These tests exercise the canonical serialization and SHA-256 primitives
//! together. They verify that equivalent JSON documents produce identical
//! verification fingerprints and that content changes are detectable.
//!
//! This module is intentionally test-only. It does not claim that a digest
//! alone proves authenticity: signature verification and trusted external
//! anchoring are separate requirements.

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::archive_canonical::canonical_serialize_to_string;
    use crate::archive_sha256::{encode_hex, sha256_bytes};

    fn fingerprint(value: &serde_json::Value) -> String {
        let canonical = canonical_serialize_to_string(value)
            .expect("test JSON should be canonically serializable");

        let digest = sha256_bytes(canonical.as_bytes());
        encode_hex(&digest)
    }

    #[test]
    fn equivalent_objects_have_identical_fingerprints() {
        let first = json!({
            "artifact": "veritas-rs",
            "version": 1,
            "metadata": {
                "creator": "research",
                "format": "archive"
            }
        });

        let second = json!({
            "metadata": {
                "format": "archive",
                "creator": "research"
            },
            "version": 1,
            "artifact": "veritas-rs"
        });

        assert_eq!(fingerprint(&first), fingerprint(&second));
    }

    #[test]
    fn changed_content_produces_a_different_fingerprint() {
        let original = json!({
            "artifact": "veritas-rs",
            "revision": 1
        });

        let modified = json!({
            "artifact": "veritas-rs",
            "revision": 2
        });

        assert_ne!(fingerprint(&original), fingerprint(&modified));
    }

    #[test]
    fn canonical_serialization_is_stable_across_repeated_calls() {
        let document = json!({
            "zeta": [3, 2, 1],
            "alpha": {
                "enabled": true,
                "name": "verification"
            },
            "middle": "stable"
        });

        let first = canonical_serialize_to_string(&document)
            .expect("first serialization should succeed");

        let second = canonical_serialize_to_string(&document)
            .expect("second serialization should succeed");

        assert_eq!(first, second);
        assert_eq!(fingerprint(&document), fingerprint(&document));
    }

    #[test]
    fn array_order_is_preserved_and_affects_the_fingerprint() {
        let first = json!({
            "files": ["manifest.json", "payload.bin", "metadata.json"]
        });

        let reordered = json!({
            "files": ["metadata.json", "payload.bin", "manifest.json"]
        });

        assert_ne!(fingerprint(&first), fingerprint(&reordered));
    }

    #[test]
    fn sha256_encoding_has_expected_length_and_hexadecimal_characters() {
        let document = json!({
            "artifact_id": "veritas-test-artifact"
        });

        let digest = fingerprint(&document);

        assert_eq!(digest.len(), 64);
        assert!(digest
            .chars()
            .all(|character| character.is_ascii_hexdigit()));
        assert_eq!(digest, digest.to_ascii_lowercase());
    }

    #[test]
    fn sha256_primitive_matches_the_standard_empty_input_vector() {
        let digest = sha256_bytes(b"");
        let encoded = encode_hex(&digest);

        assert_eq!(
            encoded,
            "e3b0c44298fc1c149afbf4c8996fb924\
             27ae41e4649b934ca495991b7852b855"
                .replace(' ', "")
                .replace('\n', "")
        );
    }

    #[test]
    fn sha256_primitive_matches_the_standard_abc_vector() {
        let digest = sha256_bytes(b"abc");
        let encoded = encode_hex(&digest);

        assert_eq!(
            encoded,
            "ba7816bf8f01cfea414140de5dae2223\
             b00361a396177a9cb410ff61f20015ad"
                .replace(' ', "")
                .replace('\n', "")
        );
    }

    #[test]
    fn tampering_with_a_serialized_archive_payload_is_detectable() {
        let original = json!({
            "artifact_id": "veritas-release",
            "files": [
                {
                    "path": "model/config.json",
                    "size_bytes": 512
                }
            ]
        });

        let tampered = json!({
            "artifact_id": "veritas-release",
            "files": [
                {
                    "path": "model/config.json",
                    "size_bytes": 513
                }
            ]
        });

        let trusted_fingerprint = fingerprint(&original);
        let observed_fingerprint = fingerprint(&tampered);

        assert_ne!(trusted_fingerprint, observed_fingerprint);
    }

    #[test]
    fn canonical_json_can_be_parsed_back_without_changing_its_fingerprint() {
        let original = json!({
            "schema_version": 1,
            "artifact_id": "roundtrip-test",
            "metadata": {
                "purpose": "verification",
                "deterministic": true
            }
        });

        let canonical = canonical_serialize_to_string(&original)
            .expect("canonical serialization should succeed");

        let restored: serde_json::Value =
            serde_json::from_str(&canonical).expect("canonical JSON should parse");

        assert_eq!(fingerprint(&original), fingerprint(&restored));
    }
}
