use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] =
    b"VERITAS-RS-CARGO-LOCK-AUDIT-V1\0";

const MAX_LOCKFILE_SIZE: usize = 16 * 1024 * 1024;
const MAX_PACKAGES: usize = 100_000;
const MAX_STRING_LENGTH: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyLockAudit {
    pub schema_version: u32,
    pub lockfile_version: u32,
    pub package_count: usize,
    pub packages: Vec<LockedPackage>,
    pub lockfile_digest: [u8; 32],
    pub packages_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DependencyLockAuditError {
    #[error("lockfile exceeds the maximum allowed size")]
    LockfileTooLarge,

    #[error("lockfile parsing failed: {0}")]
    Parse(String),

    #[error("unsupported Cargo lockfile version: {0}")]
    UnsupportedLockfileVersion(u32),

    #[error("package count exceeds the configured limit")]
    TooManyPackages,

    #[error("package name or version is invalid")]
    InvalidPackageIdentity,

    #[error("package source or checksum exceeds the maximum length")]
    InvalidPackageMetadata,

    #[error("duplicate package identity: {0}")]
    DuplicatePackage(String),

    #[error("package checksum is malformed")]
    InvalidChecksum,
}

#[derive(Debug, Deserialize)]
struct CargoLockfile {
    version: u32,
    #[serde(default)]
    package: Vec<CargoLockPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
}

impl DependencyLockAudit {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn audit(
        lockfile_bytes: &[u8],
    ) -> Result<Self, DependencyLockAuditError> {
        if lockfile_bytes.len() > MAX_LOCKFILE_SIZE {
            return Err(
                DependencyLockAuditError::LockfileTooLarge,
            );
        }

        let parsed: CargoLockfile =
            toml::from_slice(lockfile_bytes).map_err(
                |error| {
                    DependencyLockAuditError::Parse(
                        error.to_string(),
                    )
                },
            )?;

        if parsed.version != 3 {
            return Err(
                DependencyLockAuditError::UnsupportedLockfileVersion(
                    parsed.version,
                ),
            );
        }

        if parsed.package.len() > MAX_PACKAGES {
            return Err(
                DependencyLockAuditError::TooManyPackages,
            );
        }

        let mut packages = Vec::with_capacity(parsed.package.len());
        let mut identities = BTreeSet::new();

        for package in parsed.package {
            Self::validate_package(&package)?;

            let identity = format!(
                "{}@{}#{}",
                package.name,
                package.version,
                package.source.as_deref().unwrap_or("local")
            );

            if !identities.insert(identity.clone()) {
                return Err(
                    DependencyLockAuditError::DuplicatePackage(
                        identity,
                    ),
                );
            }

            packages.push(LockedPackage {
                name: package.name,
                version: package.version,
                source: package.source,
                checksum: package.checksum,
            });
        }

        packages.sort_by(|a, b| {
            (&a.name, &a.version, &a.source)
                .cmp(&(&b.name, &b.version, &b.source))
        });

        let packages_digest = Self::calculate_packages_digest(&packages);
        let lockfile_digest: [u8; 32] =
            Sha256::digest(lockfile_bytes).into();

        Ok(Self {
            schema_version: Self::CURRENT_VERSION,
            lockfile_version: parsed.version,
            package_count: packages.len(),
            packages,
            lockfile_digest,
            packages_digest,
        })
    }

    fn validate_package(
        package: &CargoLockPackage,
    ) -> Result<(), DependencyLockAuditError> {
        if package.name.trim().is_empty()
            || package.version.trim().is_empty()
            || package.name.len() > MAX_STRING_LENGTH
            || package.version.len() > MAX_STRING_LENGTH
            || package.name.trim() != package.name
            || package.version.trim() != package.version
        {
            return Err(
                DependencyLockAuditError::InvalidPackageIdentity,
            );
        }

        if package.source.as_ref().is_some_and(
            |source| {
                source.is_empty()
                    || source.len() > MAX_STRING_LENGTH
            },
        ) {
            return Err(
                DependencyLockAuditError::InvalidPackageMetadata,
            );
        }

        if let Some(checksum) = &package.checksum {
            if checksum.len() != 64
                || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(
                    DependencyLockAuditError::InvalidChecksum,
                );
            }
        }

        Ok(())
    }

    fn calculate_packages_digest(
        packages: &[LockedPackage],
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();

        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(Self::CURRENT_VERSION.to_be_bytes());
        hasher.update((packages.len() as u64).to_be_bytes());

        for package in packages {
            Self::update_string(&mut hasher, &package.name);
            Self::update_string(&mut hasher, &package.version);

            match &package.source {
                Some(source) => {
                    hasher.update([1u8]);
                    Self::update_string(&mut hasher, source);
                }
                None => hasher.update([0u8]),
            }

            match &package.checksum {
                Some(checksum) => {
                    hasher.update([1u8]);
                    Self::update_string(&mut hasher, checksum);
                }
                None => hasher.update([0u8]),
            }
        }

        hasher.finalize().into()
    }

    fn update_string(hasher: &mut Sha256, value: &str) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }

    pub fn lockfile_digest_hex(&self) -> String {
        Self::hex(&self.lockfile_digest)
    }

    pub fn packages_digest_hex(&self) -> String {
        Self::hex(&self.packages_digest)
    }

    fn hex(value: &[u8]) -> String {
        value
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn contains_package(
        &self,
        name: &str,
    ) -> bool {
        self.packages.iter().any(|package| package.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_lockfile() -> &'static [u8] {
        br#"
version = 3

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "sha2"
version = "0.10.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
"#
    }

    #[test]
    fn audits_valid_lockfile() {
        let report = DependencyLockAudit::audit(valid_lockfile())
            .expect("lockfile audit");

        assert_eq!(report.package_count, 2);
        assert_eq!(report.lockfile_version, 3);
        assert!(report.contains_package("serde"));
    }

    #[test]
    fn package_digest_is_deterministic() {
        let first = DependencyLockAudit::audit(valid_lockfile())
            .expect("first audit");

        let second = DependencyLockAudit::audit(valid_lockfile())
            .expect("second audit");

        assert_eq!(first.packages_digest, second.packages_digest);
    }

    #[test]
    fn detects_modified_lockfile() {
        let first = DependencyLockAudit::audit(valid_lockfile())
            .expect("first audit");

        let changed = br#"
version = 3

[[package]]
name = "serde"
version = "1.0.201"
"#;

        let second = DependencyLockAudit::audit(changed)
            .expect("second audit");

        assert_ne!(first.lockfile_digest, second.lockfile_digest);
    }

    #[test]
    fn rejects_unsupported_lockfile_version() {
        let input = br#"
version = 99
"#;

        assert!(matches!(
            DependencyLockAudit::audit(input),
            Err(
                DependencyLockAuditError::UnsupportedLockfileVersion(99)
            )
        ));
    }

    #[test]
    fn rejects_malformed_checksum() {
        let input = br#"
version = 3

[[package]]
name = "serde"
version = "1.0.200"
checksum = "not-a-valid-checksum"
"#;

        assert_eq!(
            DependencyLockAudit::audit(input),
            Err(DependencyLockAuditError::InvalidChecksum)
        );
    }

    #[test]
    fn rejects_empty_lockfile_content() {
        assert!(matches!(
            DependencyLockAudit::audit(b""),
            Err(DependencyLockAuditError::Parse(_))
        ));
    }

    #[test]
    fn package_inventory_is_sorted() {
        let input = br#"
version = 3

[[package]]
name = "zeta"
version = "1.0.0"

[[package]]
name = "alpha"
version = "1.0.0"
"#;

        let report = DependencyLockAudit::audit(input)
            .expect("lockfile audit");

        assert_eq!(report.packages[0].name, "alpha");
        assert_eq!(report.packages[1].name, "zeta");
    }
}
