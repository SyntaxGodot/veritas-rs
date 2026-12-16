use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// Security-related command-line options shared by VERITAS commands.
#[derive(Debug, Clone, Args)]
pub struct CliSecurityOptions {
    /// Require a valid cryptographic signature.
    #[arg(long, default_value_t = false)]
    pub require_signature: bool,

    /// Require a trusted signing key.
    #[arg(long, default_value_t = false)]
    pub require_trusted_signer: bool,

    /// Path to a file containing trusted signing-key metadata.
    #[arg(long, value_name = "PATH")]
    pub trusted_keys: Option<PathBuf>,

    /// Path to a file containing revoked key identifiers.
    #[arg(long, value_name = "PATH")]
    pub revoked_keys: Option<PathBuf>,

    /// Reject archives containing hidden entries.
    #[arg(long, default_value_t = false)]
    pub reject_hidden_entries: bool,

    /// Reject archives containing entries with unsafe paths.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub reject_unsafe_paths: bool,

    /// Reject archives with duplicate entry paths.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub reject_duplicate_entries: bool,

    /// Maximum accepted archive size in bytes.
    #[arg(long, value_name = "BYTES")]
    pub max_archive_size: Option<u64>,

    /// Maximum accepted individual entry size in bytes.
    #[arg(long, value_name = "BYTES")]
    pub max_entry_size: Option<u64>,

    /// Select the security validation profile.
    #[arg(long, value_enum, default_value_t = SecurityProfile::Standard)]
    pub security_profile: SecurityProfile,

    /// Treat warnings as validation failures.
    #[arg(long, default_value_t = false)]
    pub deny_warnings: bool,

    /// Continue validation and report all discovered security findings.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub collect_all_findings: bool,
}

impl Default for CliSecurityOptions {
    fn default() -> Self {
        Self {
            require_signature: false,
            require_trusted_signer: false,
            trusted_keys: None,
            revoked_keys: None,
            reject_hidden_entries: false,
            reject_unsafe_paths: true,
            reject_duplicate_entries: true,
            max_archive_size: None,
            max_entry_size: None,
            security_profile: SecurityProfile::Standard,
            deny_warnings: false,
            collect_all_findings: true,
        }
    }
}

/// Named security profiles for CLI operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SecurityProfile {
    /// Apply standard archive validation checks.
    Standard,

    /// Require stronger validation and trusted signatures.
    Strict,

    /// Apply the strongest available validation requirements.
    Paranoid,
}

/// A normalized security configuration used by command implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSecurityOptions {
    pub require_signature: bool,
    pub require_trusted_signer: bool,
    pub reject_hidden_entries: bool,
    pub reject_unsafe_paths: bool,
    pub reject_duplicate_entries: bool,
    pub max_archive_size: Option<u64>,
    pub max_entry_size: Option<u64>,
    pub deny_warnings: bool,
    pub collect_all_findings: bool,
}

impl CliSecurityOptions {
    /// Validate the supplied options and produce a normalized configuration.
    pub fn resolve(&self) -> Result<ResolvedSecurityOptions, SecurityOptionsError> {
        if self.require_trusted_signer && !self.require_signature {
            return Err(SecurityOptionsError::TrustedSignerRequiresSignature);
        }

        if self.require_trusted_signer && self.trusted_keys.is_none() {
            return Err(SecurityOptionsError::TrustedKeysRequired);
        }

        if self.max_archive_size == Some(0) {
            return Err(SecurityOptionsError::ZeroArchiveSizeLimit);
        }

        if self.max_entry_size == Some(0) {
            return Err(SecurityOptionsError::ZeroEntrySizeLimit);
        }

        if let (Some(entry), Some(archive)) =
            (self.max_entry_size, self.max_archive_size)
        {
            if entry > archive {
                return Err(SecurityOptionsError::EntryLimitExceedsArchiveLimit);
            }
        }

        let mut resolved = ResolvedSecurityOptions {
            require_signature: self.require_signature,
            require_trusted_signer: self.require_trusted_signer,
            reject_hidden_entries: self.reject_hidden_entries,
            reject_unsafe_paths: self.reject_unsafe_paths,
            reject_duplicate_entries: self.reject_duplicate_entries,
            max_archive_size: self.max_archive_size,
            max_entry_size: self.max_entry_size,
            deny_warnings: self.deny_warnings,
            collect_all_findings: self.collect_all_findings,
        };

        match self.security_profile {
            SecurityProfile::Standard => {}

            SecurityProfile::Strict => {
                resolved.require_signature = true;
                resolved.reject_hidden_entries = true;
                resolved.reject_unsafe_paths = true;
                resolved.reject_duplicate_entries = true;
                resolved.deny_warnings = true;
            }

            SecurityProfile::Paranoid => {
                resolved.require_signature = true;
                resolved.require_trusted_signer = true;
                resolved.reject_hidden_entries = true;
                resolved.reject_unsafe_paths = true;
                resolved.reject_duplicate_entries = true;
                resolved.deny_warnings = true;
                resolved.collect_all_findings = true;
            }
        }

        if resolved.require_trusted_signer && self.trusted_keys.is_none() {
            return Err(SecurityOptionsError::TrustedKeysRequired);
        }

        Ok(resolved)
    }
}

/// Errors produced while validating CLI security options.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecurityOptionsError {
    #[error("trusted signer enforcement requires signature verification")]
    TrustedSignerRequiresSignature,

    #[error("trusted signer enforcement requires a trusted-key file")]
    TrustedKeysRequired,

    #[error("maximum archive size must be greater than zero")]
    ZeroArchiveSizeLimit,

    #[error("maximum entry size must be greater than zero")]
    ZeroEntrySizeLimit,

    #[error("maximum entry size cannot exceed maximum archive size")]
    EntryLimitExceedsArchiveLimit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_resolve_to_standard_configuration() {
        let resolved = CliSecurityOptions::default()
            .resolve()
            .expect("default options should be valid");

        assert!(!resolved.require_signature);
        assert!(!resolved.require_trusted_signer);
        assert!(resolved.reject_unsafe_paths);
        assert!(resolved.reject_duplicate_entries);
    }

    #[test]
    fn rejects_trusted_signer_without_signature_requirement() {
        let options = CliSecurityOptions {
            require_trusted_signer: true,
            trusted_keys: Some(PathBuf::from("trusted-keys.json")),
            ..Default::default()
        };

        assert_eq!(
            options.resolve(),
            Err(SecurityOptionsError::TrustedSignerRequiresSignature)
        );
    }

    #[test]
    fn rejects_missing_trusted_key_file() {
        let options = CliSecurityOptions {
            require_signature: true,
            require_trusted_signer: true,
            ..Default::default()
        };

        assert_eq!(
            options.resolve(),
            Err(SecurityOptionsError::TrustedKeysRequired)
        );
    }

    #[test]
    fn rejects_zero_size_limits() {
        let options = CliSecurityOptions {
            max_archive_size: Some(0),
            ..Default::default()
        };

        assert_eq!(
            options.resolve(),
            Err(SecurityOptionsError::ZeroArchiveSizeLimit)
        );
    }

    #[test]
    fn rejects_entry_limit_larger_than_archive_limit() {
        let options = CliSecurityOptions {
            max_archive_size: Some(100),
            max_entry_size: Some(101),
            ..Default::default()
        };

        assert_eq!(
            options.resolve(),
            Err(SecurityOptionsError::EntryLimitExceedsArchiveLimit)
        );
    }

    #[test]
    fn strict_profile_enables_strict_checks() {
        let options = CliSecurityOptions {
            security_profile: SecurityProfile::Strict,
            ..Default::default()
        };

        let resolved = options.resolve().expect("strict profile");

        assert!(resolved.require_signature);
        assert!(resolved.reject_hidden_entries);
        assert!(resolved.reject_unsafe_paths);
        assert!(resolved.reject_duplicate_entries);
        assert!(resolved.deny_warnings);
    }

    #[test]
    fn paranoid_profile_requires_trusted_keys() {
        let options = CliSecurityOptions {
            security_profile: SecurityProfile::Paranoid,
            ..Default::default()
        };

        assert_eq!(
            options.resolve(),
            Err(SecurityOptionsError::TrustedKeysRequired)
        );
    }

    #[test]
    fn paranoid_profile_accepts_trusted_key_configuration() {
        let options = CliSecurityOptions {
            security_profile: SecurityProfile::Paranoid,
            trusted_keys: Some(PathBuf::from("trusted-keys.json")),
            ..Default::default()
        };

        let resolved = options.resolve().expect("paranoid profile");

        assert!(resolved.require_signature);
        assert!(resolved.require_trusted_signer);
        assert!(resolved.deny_warnings);
        assert!(resolved.collect_all_findings);
    }
}
