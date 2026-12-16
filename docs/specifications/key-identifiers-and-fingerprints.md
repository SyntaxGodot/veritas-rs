# Key Identifiers and Fingerprints Specification

**Specification ID:** VERITAS-KEY-IDENTIFIERS-FINGERPRINTS
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Public-key identity, fingerprints, and key resolution

## 1. Purpose

This specification defines how VERITAS-RS identifies public keys and
calculates cryptographic fingerprints.

It establishes a consistent model for:

- Identifying public keys.
- Calculating key fingerprints.
- Detecting key substitution.
- Resolving key references.
- Detecting ambiguous identifiers.
- Associating keys with signatures.
- Maintaining stable key identity across metadata changes.

A key identifier and a key fingerprint serve different purposes.
A key identifier is a reference. A fingerprint is a cryptographic
identifier derived from public-key material.

This specification describes a proposed contract and does not claim
that all features are implemented.

## 2. Terminology

- **Public-key material:** Encoded mathematical key parameters required
  for public-key verification.
- **Key identifier:** A human-readable or machine-readable reference.
- **Fingerprint:** A digest derived from a canonical public-key
  representation.
- **Key record:** Metadata and public-key material associated with a key.
- **Key alias:** An additional name referring to an existing key.
- **Key rotation:** Replacement of one key with another.
- **Key substitution:** Replacement of expected public-key material
  with different material.

## 3. Design principles

The key identity system must:

1. Derive fingerprints from actual public-key material.
2. Never trust caller-supplied fingerprints without recalculation.
3. Distinguish key identifiers from fingerprints.
4. Detect identifier collisions and ambiguous resolution.
5. Define canonical public-key representations.
6. Bind signature verification to the resolved public key.
7. Keep private key material outside public-key records.
8. Support explicit key rotation and revocation.
9. Avoid relying on mutable descriptive metadata for identity.
10. Use maintained cryptographic libraries.

## 4. Key identifier

A key identifier is a stable reference assigned to a key record.

Recommended format:

`veritas-key:<namespace>:<identifier>`

Example:

`veritas-key:research:signing-001`

The namespace should identify the administrative or organizational
scope.

The identifier component should:

- Be non-empty.
- Use a documented character set.
- Have a maximum length.
- Avoid control characters.
- Be unique within its namespace.

A key identifier is not a cryptographic proof of identity.

Two different public keys must not silently resolve through the same
key identifier.

## 5. Key identifier stability

Once assigned, a key identifier should not be reassigned to unrelated
public-key material.

If a key is retired, its identifier should remain reserved in the
relevant registry.

If a key is replaced, the replacement should receive a new identifier.

Aliases may be used for migration, but each alias must resolve to one
unambiguous key record.

## 6. Canonical public-key representation

Fingerprint calculation requires a canonical representation.

The initial supported key types are proposed as:

- Ed25519.
- ECDSA P-256.

Each key type must define:

- Algorithm identifier.
- Public-key parameter validation.
- Canonical encoding.
- Encoding version.
- Fingerprint input bytes.

For Ed25519, the public-key byte representation must use the exact
validated public-key encoding defined by the selected cryptographic
library and applicable standard.

For ECDSA P-256, the canonical representation must identify the curve
and use validated public-key coordinates in a defined fixed-width
encoding.

Non-canonical or invalid key encodings must be rejected before
fingerprint calculation.

## 7. Fingerprint format

The recommended textual fingerprint format is:

`<algorithm>:<lowercase-hex-digest>`

Examples:

- `sha256:0123456789abcdef...`
- `sha256:abcdef0123456789...`

The displayed digest must contain the complete digest output.
Truncated fingerprints may be used for human-readable display only,
never as the authoritative key identity.

The fingerprint algorithm must be explicitly identified.

The initial recommended fingerprint algorithm is SHA-256.

The fingerprint must be derived from a domain-separated,
canonical representation of the public key.

## 8. Fingerprint construction

The proposed conceptual construction is:

1. Validate the public key.
2. Identify its algorithm and parameters.
3. Encode its public-key material canonically.
4. Construct a domain-separated fingerprint input.
5. Calculate SHA-256 over that input.
6. Encode the complete digest in lowercase hexadecimal.

The domain identifier should be:

`VERITAS-RS-PUBLIC-KEY-FINGERPRINT-V1`

The exact binary framing must be specified in the implementation
using unambiguous length-prefixed fields.

Conceptually, the fingerprint input binds:

- Domain identifier.
- Public-key algorithm identifier.
- Parameter or curve identifier.
- Canonical public-key bytes.

Variable-length fields must not be concatenated ambiguously.

## 9. Fingerprint validation

A verifier must recalculate the fingerprint from the resolved
public-key material.

It must compare the recalculated value against the declared value.

A mismatch must produce an explicit validation failure.

A syntactically valid fingerprint is not necessarily correct.

A fingerprint supplied by an untrusted envelope must not be used as
the sole basis for selecting or trusting a key.

## 10. Key record

A public-key record should contain:

| Field | Type | Required | Description |
|---|---|---|---|
| key_id | string | Yes | Stable key identifier |
| algorithm | string | Yes | Public-key algorithm |
| public_key | string | Yes | Encoded public-key material |
| encoding | string | Yes | Public-key encoding |
| fingerprint | string | Yes | Calculated fingerprint |
| created_at | string | No | Registration timestamp |
| expires_at | string | No | Expiration timestamp |
| status | string | Yes | Key lifecycle state |
| aliases | array | No | Additional identifiers |
| metadata | object | No | Descriptive information |

Private-key material must never be included.

Descriptive metadata must not override cryptographic identity.

## 11. Key resolution

Key resolution should follow this sequence:

1. Parse the supplied key identifier.
2. Resolve it through the configured trusted key source.
3. Retrieve public-key material.
4. Validate the public-key encoding.
5. Recalculate the fingerprint.
6. Compare against any required expected fingerprint.
7. Check key lifecycle status.
8. Return a resolved key record or explicit error.

If multiple different public keys resolve to the same identifier,
resolution must fail.

If the key cannot be resolved, the result must be `Unknown`, not
implicitly trusted.

## 12. Key substitution protection

Implementations must detect:

- Identifier reuse.
- Fingerprint mismatch.
- Public-key replacement.
- Algorithm mismatch.
- Curve or parameter mismatch.
- Ambiguous aliases.
- Stale trust-store records.

A signature envelope's key identifier must not override an externally
configured expected fingerprint.

When an expected fingerprint is available from a trusted source,
the resolved public key must match it.

## 13. Aliases

Aliases may provide alternative references to a key.

Each alias must resolve to exactly one key record.

Aliases must not change the underlying fingerprint.

Alias reassignment must be controlled and auditable.

A verifier should preserve both the original identifier and the
resolved canonical key identifier in its verification evidence.

## 14. Key rotation

Key rotation replaces an active key with a new key.

The rotation record should identify:

- Previous key identifier.
- New key identifier.
- Previous fingerprint.
- New fingerprint.
- Rotation timestamp.
- Authorization evidence.
- Effective transition time.
- Reason for rotation.

The new key must receive a new fingerprint.

Historical signatures must remain associated with the public key
that originally verified them.

A rotation record does not automatically establish trust in the
replacement key. Trust must be evaluated independently.

## 15. Key revocation

Revocation information should identify:

- Key identifier.
- Public-key fingerprint.
- Revocation status.
- Revocation timestamp.
- Reason code.
- Revocation authority.
- Evidence reference.

A revoked key must not satisfy a policy requiring an active trusted key.

If revocation evidence is unavailable, the verifier must report
that uncertainty explicitly.

Historical verification must define whether revocation is evaluated
against current or authenticated historical information.

## 16. Key lifecycle states

The proposed lifecycle states are:

- `Pending`
- `Active`
- `Expired`
- `Revoked`
- `Retired`
- `Unknown`

A key's lifecycle state must be derived from validated key metadata
and trusted lifecycle evidence.

Caller-supplied status labels must not be sufficient to establish
the state.

## 17. Multiple public-key formats

Implementations may encounter different encodings of the same
mathematical public key.

Where multiple encodings are supported, the implementation must
normalize them into the defined canonical representation before
fingerprint calculation.

It must not assume that arbitrary textual encodings are equivalent.

Unsupported key encodings must produce an explicit error.

## 18. Registry design

A key registry may store:

- Key identifiers.
- Public-key records.
- Fingerprints.
- Aliases.
- Lifecycle states.
- Trust references.
- Rotation records.
- Revocation records.

The registry should enforce uniqueness constraints.

Registry updates should be auditable.

A local key registry must not automatically be treated as trusted
merely because it is stored locally.

## 19. JSON representation

Example:

```json
{
  "key_id": "veritas-key:research:signing-001",
  "algorithm": "ed25519",
  "encoding": "raw-public-key",
  "public_key": "BASE64URL_PUBLIC_KEY_PLACEHOLDER",
  "fingerprint": "sha256:FULL_FINGERPRINT_PLACEHOLDER",
  "status": "Active",
  "aliases": [
    "research-primary-signer"
  ]
}