# VERITAS-RS Archive CLI Hardening Roadmap

Version: 1.0.0
Phase: Production Readiness
Scope: Archive integrity, authenticity, provenance, and reproducibility

## 1. Objectives

This phase strengthens the archive verification subsystem.

The implementation must provide:

- Deterministic archive serialization.
- Cryptographic content fingerprints.
- Authenticity verification through digital signatures.
- Explicit public-key trust policies.
- Verifiable archive provenance.
- Tamper-evident audit histories.
- Reproducible execution metadata.
- Machine-readable verification reports.
- Automated security and regression tests.

## 2. Security Principles

### 2.1 Integrity

Archive content must be fingerprinted using a cryptographic
hash algorithm.

The implementation must not treat a non-cryptographic hash
as evidence of archive authenticity.

### 2.2 Authenticity

A fingerprint alone does not prove who produced an archive.

Authenticity requires a digital signature verified against
an explicitly trusted public key.

### 2.3 Canonical serialization

Equivalent logical archive data must have a deterministic
representation before cryptographic hashing or signing.

Serialization rules must be versioned and tested.

### 2.4 Key management

Private signing keys must never be embedded in source code,
committed to the repository, or included in archive manifests.

Public-key trust must be explicit and auditable.

### 2.5 Auditability

Security-sensitive operations should produce structured
audit events.

Audit-chain verification must detect modification,
reordering, and deletion of chained events.

### 2.6 Reproducibility

Verification reports must identify the relevant software
version, schema version, policy version, and execution context.

## 3. Implementation Sequence

| File | Deliverable |
|---|---|
| 121 | Archive CLI hardening roadmap |
| 122 | Canonical serialization |
| 123 | SHA-256 fingerprints |
| 124 | Cryptographic digest abstraction |
| 125 | Archive signature model |
| 126 | Ed25519 signing |
| 127 | Ed25519 verification |
| 128 | Key management policy |
| 129 | Trusted public-key registry |
| 130 | Signature verification reports |
| 131 | Archive provenance model |
| 132 | Provenance validation |
| 133 | Audit event model |
| 134 | Tamper-evident audit chain |
| 135 | Audit chain verification |
| 136 | Archive manifest |
| 137 | Manifest validation |
| 138 | Metadata validation |
| 139 | Reproducibility configuration |
| 140 | Deterministic execution context |
| 141 | Verification policy engine |
| 142 | Policy evaluation reports |
| 143 | Security regression tests |
| 144 | Reproducibility integration tests |
| 145 | End-to-end verification tests |

## 4. Engineering Requirements

All implementation code must:

1. Use safe Rust by default.
2. Avoid hard-coded secrets.
3. Validate untrusted input.
4. Use explicit error types.
5. Avoid silently accepting unsupported algorithms.
6. Document security assumptions.
7. Include unit tests for critical behavior.
8. Preserve backward compatibility where possible.
9. Use versioned serialization formats.
10. Provide deterministic tests.

## 5. Cryptographic Requirements

The archive integrity subsystem should use:

- SHA-256 for cryptographic content digests.
- Ed25519 for digital signatures.
- Explicit trusted-key identification.
- Domain separation for signed payloads.
- Versioned signature metadata.

The implementation must distinguish:

- Content integrity.
- Signature validity.
- Signer identity.
- Trust authorization.

These properties are related but are not interchangeable.

## 6. Validation Strategy

The phase is complete only after:

- Workspace compilation succeeds.
- Unit tests pass.
- Integration tests pass.
- Invalid signatures are rejected.
- Modified archives fail integrity verification.
- Unknown keys are rejected by default.
- Unsupported algorithms fail explicitly.
- Reproducibility tests produce deterministic results.

## 7. Security Limitations

A valid signature establishes that the signed bytes
match a signature produced by the corresponding private key.

It does not independently prove that the signer is trustworthy,
that the source data is scientifically correct, or that the
signing key was never compromised.

Trust policy and provenance validation remain necessary.

## 8. Completion Criteria

Files 121–145 establish the foundation for a more robust
archive verification subsystem.

No production security claim should be made until the
implementation and its tests have been reviewed and executed.
