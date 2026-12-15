//! Security regression tests for VERITAS archive verification.
//!
//! These tests exercise policy decisions using explicit verification
//! evidence. They do not replace cryptographic verification of archive
//! contents, signatures, manifests, provenance, or audit chains.

#[cfg(test)]
mod tests {
    use crate::archive_verification_policy::{
        evaluate_policy,
        ArchiveVerificationPolicy,
        PolicySeverity,
        VerificationEvidence,
    };

    fn complete_evidence() -> VerificationEvidence {
        VerificationEvidence {
            archive_digest_valid: Some(true),
            signature_present: true,
            signature_valid: Some(true),
            signing_key_trusted: Some(true),
            provenance_present: true,
            provenance_valid: Some(true),
            manifest_present: true,
            manifest_valid: Some(true),
            audit_chain_present: true,
            audit_chain_valid: Some(true),
            reproducibility_metadata_present: true,
            unknown_manifest_files_present: false,
        }
    }

    fn strict_policy() -> ArchiveVerificationPolicy {
        ArchiveVerificationPolicy::strict("security-regression-v1")
    }

    #[test]
    fn regression_valid_evidence_passes_strict_policy() {
        let result = evaluate_policy(
            &strict_policy(),
            &complete_evidence(),
        )
        .unwrap();

        assert!(result.passed);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn regression_modified_archive_digest_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.archive_digest_valid = Some(false);

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "ARCHIVE_DIGEST_INVALID"
                && finding.severity == PolicySeverity::Error
        }));
    }

    #[test]
    fn regression_missing_digest_evidence_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.archive_digest_valid = None;

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "ARCHIVE_DIGEST_MISSING"
        }));
    }

    #[test]
    fn regression_invalid_signature_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.signature_valid = Some(false);

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "SIGNATURE_INVALID"
        }));
    }

    #[test]
    fn regression_missing_signature_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.signature_present = false;
        evidence.signature_valid = None;

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "SIGNATURE_MISSING"
        }));
    }

    #[test]
    fn regression_untrusted_signing_key_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.signing_key_trusted = Some(false);

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "SIGNING_KEY_UNTRUSTED"
        }));
    }

    #[test]
    fn regression_unknown_key_trust_is_not_assumed_trusted() {
        let mut evidence = complete_evidence();
        evidence.signing_key_trusted = None;

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "SIGNING_KEY_TRUST_UNKNOWN"
        }));
    }

    #[test]
    fn regression_invalid_provenance_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.provenance_valid = Some(false);

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "PROVENANCE_INVALID"
        }));
    }

    #[test]
    fn regression_invalid_manifest_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.manifest_valid = Some(false);

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "MANIFEST_INVALID"
        }));
    }

    #[test]
    fn regression_invalid_audit_chain_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.audit_chain_valid = Some(false);

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "AUDIT_CHAIN_INVALID"
        }));
    }

    #[test]
    fn regression_missing_reproducibility_metadata_is_rejected() {
        let mut evidence = complete_evidence();
        evidence.reproducibility_metadata_present = false;

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "REPRODUCIBILITY_METADATA_MISSING"
        }));
    }

    #[test]
    fn regression_unknown_manifest_files_are_rejected() {
        let mut evidence = complete_evidence();
        evidence.unknown_manifest_files_present = true;

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "UNKNOWN_MANIFEST_FILES"
        }));
    }

    #[test]
    fn regression_multiple_security_failures_are_all_reported() {
        let mut evidence = complete_evidence();

        evidence.archive_digest_valid = Some(false);
        evidence.signature_valid = Some(false);
        evidence.signing_key_trusted = Some(false);
        evidence.provenance_valid = Some(false);
        evidence.manifest_valid = Some(false);
        evidence.audit_chain_valid = Some(false);
        evidence.reproducibility_metadata_present = false;
        evidence.unknown_manifest_files_present = true;

        let result = evaluate_policy(&strict_policy(), &evidence).unwrap();

        assert!(!result.passed);
        assert_eq!(result.error_count(), 8);
    }

    #[test]
    fn regression_permissive_policy_does_not_claim_digest_is_valid() {
        let policy = ArchiveVerificationPolicy::permissive("inspection-v1");

        let mut evidence = complete_evidence();
        evidence.archive_digest_valid = Some(false);

        let result = evaluate_policy(&policy, &evidence).unwrap();

        assert!(result.passed);
        assert_eq!(result.warning_count(), 1);
        assert_eq!(result.error_count(), 0);

        assert!(result.findings.iter().any(|finding| {
            finding.code == "ARCHIVE_DIGEST_INVALID"
                && finding.severity == PolicySeverity::Warning
        }));
    }

    #[test]
    fn regression_invalid_evidence_never_becomes_a_successful_strict_result() {
        let policy = strict_policy();

        for mutate in 0..8 {
            let mut evidence = complete_evidence();

            match mutate {
                0 => evidence.archive_digest_valid = Some(false),
                1 => evidence.signature_valid = Some(false),
                2 => evidence.signing_key_trusted = Some(false),
                3 => evidence.provenance_valid = Some(false),
                4 => evidence.manifest_valid = Some(false),
                5 => evidence.audit_chain_valid = Some(false),
                6 => evidence.reproducibility_metadata_present = false,
                7 => evidence.unknown_manifest_files_present = true,
                _ => unreachable!(),
            }

            let result = evaluate_policy(&policy, &evidence).unwrap();

            assert!(
                !result.passed,
                "strict verification unexpectedly passed mutation {mutate}"
            );
        }
    }
}
