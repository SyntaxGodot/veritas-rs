# VERITAS-RS Key Lifecycle Specification

**Specification ID:** VERITAS-KEY-LIFECYCLE
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Signing-key lifecycle and historical verification

## 1. Purpose

This specification defines the lifecycle of cryptographic keys used
by VERITAS-RS.

It covers:

- Key generation.
- Key registration.
- Key validation.
- Key activation.
- Key usage.
- Key rotation.
- Key expiration.
- Key revocation.
- Key retirement.
- Key archival.
- Historical signature verification.

The lifecycle model is intended to prevent unauthorized key use,
identity confusion, and silent trust changes.

This document specifies intended behavior. It does not claim that all
lifecycle operations are currently implemented.

## 2. Design principles

A conforming lifecycle implementation should:

1. Preserve stable key identity.
2. Keep private key material protected.
3. Separate key registration from trust approval.
4. Make activation and revocation explicit.
5. Prevent unauthorized lifecycle transitions.
6. Record lifecycle changes in an auditable manner.
7. Preserve historical public-key information.
8. Define expiration and revocation semantics.
9. Prevent retired identifiers from being silently reused.
10. Support independently verifiable lifecycle evidence.

## 3. Key lifecycle states

The proposed states are:

| State | Meaning |
|---|---|
| Pending | Key has been generated or submitted but is not approved |
| Active | Key is approved for permitted operations |
| Expired | Key has passed its authorized validity period |
| Revoked | Key has been explicitly invalidated |
| Retired | Key is no longer used for new signing operations |
| Archived | Key record is preserved for historical verification |
| Compromised | Key is known or suspected to have been compromised |
| Unknown | Lifecycle state cannot be established |

A lifecycle state must be supported by validated metadata or
authenticated lifecycle evidence.

A caller-supplied state string is not sufficient proof of key status.

## 4. Lifecycle transitions

The proposed transitions are:

- Pending -> Active
- Pending -> Revoked
- Active -> Expired
- Active -> Revoked
- Active -> Retired
- Active -> Compromised
- Expired -> Archived
- Revoked -> Archived
- Retired -> Archived
- Compromised -> Revoked
- Compromised -> Archived

A transition must be authorized by the applicable lifecycle policy.

A revoked key must never return to Active under the same key identity.

A replacement key must receive a new key identifier and fingerprint.

## 5. Key generation

Key generation must use an approved cryptographic library and a
cryptographically secure random number generator.

The implementation must:

- Validate the selected algorithm.
- Apply approved algorithm parameters.
- Generate private material securely.
- Derive the corresponding public key.
- Validate the public key.
- Calculate the public-key fingerprint.
- Assign a unique key identifier.
- Protect the private key immediately.

The system must not generate cryptographic keys using ordinary
application randomness or predictable seeds.

Private key material must not be written to logs, terminal output,
reports, or public metadata.

## 6. Private-key protection

Private keys should be stored using an appropriate secure mechanism.

Possible storage mechanisms include:

- Operating-system credential facilities.
- Hardware security modules.
- Dedicated cryptographic token devices.
- Encrypted key stores.
- Restricted-access secret-management systems.

The appropriate mechanism depends on the deployment environment.

If software-based encrypted storage is used, its design must define:

- Encryption algorithm.
- Key derivation function.
- Salt generation.
- Nonce or initialization vector requirements.
- Authentication mechanism.
- Password handling.
- Memory protection.
- Backup and recovery procedures.

A password alone must not be treated as a cryptographic storage
mechanism.

Private-key exports should be disabled by default in high-assurance
profiles.

## 7. Key registration

Registration creates a lifecycle record for a key.

A registration record should contain:

- Key identifier.
- Public-key fingerprint.
- Algorithm.
- Public-key encoding.
- Creation timestamp.
- Requested validity period.
- Intended usage.
- Registration authority.
- Registration evidence.
- Initial lifecycle state.

Registration does not automatically authorize signing.

New keys should enter the Pending state until the required approval
and validation procedures are completed.

## 8. Key approval and activation

Activation authorizes a key for specified operations.

Before activation, the implementation should verify:

1. Public-key validity.
2. Fingerprint correctness.
3. Key identifier uniqueness.
4. Algorithm approval.
5. Intended key usage.
6. Validity period.
7. Required administrative authorization.
8. Applicable trust policy.

Activation should create an auditable lifecycle event.

A key must not become Active merely because its public-key record
was successfully parsed.

## 9. Key usage restrictions

A key record should define permitted operations.

Examples include:

- `SignArchiveManifest`
- `SignVerificationReport`
- `SignPolicy`
- `SignProvenance`
- `VerifySignature`

A key must not be used for an operation outside its authorized scope.

Signing and verification permissions should be represented separately
where applicable.

The same key should not be reused across unrelated security domains
without explicit policy approval.

## 10. Key validity period

A key may have:

- `not_before`
- `not_after`

Both timestamps should use RFC 3339 with an explicit UTC offset.

The validity period must satisfy:

- `not_before` precedes `not_after`.
- Activation occurs within the authorized period.
- Signing is prohibited outside the authorized period.
- Expiration is evaluated against an explicitly identified time source.

An absent expiration timestamp must not automatically imply
unlimited validity in a policy requiring bounded lifetimes.

## 11. Expiration

Expiration occurs when a key reaches the end of its authorized
validity period.

An expired key must not be used for new signing operations when
policy prohibits expired keys.

Expiration does not invalidate the mathematical signature operation
that was previously performed.

Historical verification must consider:

- Claimed signing time.
- Trusted timestamp evidence, if available.
- Key validity period.
- Revocation history.
- Applicable historical trust policy.

An envelope timestamp alone does not prove that a signature was
created before expiration.

## 12. Key rotation

Rotation replaces an existing signing key with a new key.

The rotation procedure should:

1. Generate a replacement key.
2. Validate its public-key material.
3. Register its new identifier.
4. Calculate its fingerprint.
5. Obtain required approval.
6. Activate the replacement key.
7. Publish authenticated rotation evidence.
8. Transition the previous key to Retired.
9. Preserve historical public-key information.

Rotation must not change the fingerprint or identity of the previous key.

A rotation event should reference both keys and define the effective
transition time.

## 13. Rotation authorization

A rotation record should contain:

- Rotation identifier.
- Previous key identifier.
- Previous key fingerprint.
- Replacement key identifier.
- Replacement key fingerprint.
- Creation timestamp.
- Effective timestamp.
- Authorization reference.
- Reason.
- Approval status.

Where practical, rotation evidence should be authenticated by an
authorized administrative key or another trusted mechanism.

A self-asserted rotation record must not automatically establish
trust in a replacement key.

## 14. Revocation

Revocation permanently invalidates a key for operations requiring
an active key.

Reasons may include:

- Suspected compromise.
- Confirmed compromise.
- Unauthorized use.
- Loss of private-key control.
- Administrative invalidation.
- Cryptographic algorithm deprecation.

A revocation record should contain:

- Key identifier.
- Public-key fingerprint.
- Revocation timestamp.
- Reason code.
- Revocation authority.
- Evidence reference.
- Publication status.

Revocation records should be authenticated and protected against
unauthorized modification.

## 15. Compromise handling

A suspected or confirmed compromise requires explicit handling.

The response should:

1. Prevent new signing operations with the affected key.
2. Preserve relevant lifecycle evidence.
3. Record the compromise assessment.
4. Revoke the key where authorized.
5. Identify affected signatures.
6. Evaluate dependent artifacts.
7. Generate and approve replacement keys.
8. Notify relevant trust consumers where required.

The system should distinguish suspected compromise from confirmed
compromise.

A compromise timestamp should not be fabricated when the actual
time is unknown.

Historical signatures created with a compromised key may require
additional evidence before being trusted.

## 16. Retirement

Retirement indicates that a key is no longer authorized for new
signing operations.

Retirement differs from revocation:

- Retirement is a planned lifecycle transition.
- Revocation is an invalidation event.
- Expiration is a validity-period condition.

Retired keys may remain available for historical verification,
subject to trust policy.

A retired key must not silently return to active signing status.

## 17. Archival

Archival preserves the information required for historical verification.

An archived key record should preserve:

- Public-key material.
- Canonical fingerprint.
- Key identifier.
- Algorithm identifier.
- Historical validity period.
- Lifecycle events.
- Rotation records.
- Revocation evidence.
- Trust references.

Private-key material should not be retained merely because a public
key is archived.

Archived records should be protected against unauthorized alteration.

## 18. Historical signature verification

Historical verification evaluates a signature using the key and trust
information relevant to the verification question.

The implementation should distinguish:

1. Mathematical signature validity.
2. Key validity at a claimed time.
3. Key validity at an authenticated time.
4. Revocation status.
5. Historical trust status.
6. Current trust status.

If trusted timestamp evidence is unavailable, the verifier must
not treat an untrusted envelope timestamp as authoritative.

Historical verification results should identify the evaluation time
and trust information used.

## 19. Revocation distribution

Revocation information may be distributed through:

- Signed lifecycle records.
- Authenticated trust-store updates.
- Organization-managed registries.
- Other explicitly trusted distribution mechanisms.

Revocation information should include an update version or equivalent
monotonic identifier.

Implementations should detect stale or rolled-back revocation data.

Unavailable revocation information must be reported as unknown.

## 20. Lifecycle audit events

Lifecycle operations should generate auditable events.

Recommended event types:

- `KeyGenerated`
- `KeyRegistered`
- `KeyApproved`
- `KeyActivated`
- `KeyRotated`
- `KeyExpired`
- `KeyRevoked`
- `KeyCompromised`
- `KeyRetired`
- `KeyArchived`

An event should contain:

- Event identifier.
- Key identifier.
- Fingerprint.
- Event type.
- Event timestamp.
- Authorized actor reference.
- Reason code.
- Evidence references.
- Previous lifecycle state.
- New lifecycle state.

Audit events should not include private key material.

## 21. JSON representation

Illustrative public lifecycle record:

```json
{
  "key_id": "veritas-key:research:signing-001",
  "fingerprint": "sha256:FULL_FINGERPRINT_PLACEHOLDER",
  "algorithm": "ed25519",
  "status": "Active",
  "usage": [
    "SignArchiveManifest",
    "VerifySignature"
  ],
  "not_before": "2026-01-01T00:00:00Z",
  "not_after": "2027-01-01T00:00:00Z"
}