# VERITAS-RS Signature Format Specification

**Specification ID:** VERITAS-SIGNATURE-FORMAT
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Digital signature envelope and signed-content representation

## 1. Purpose

This specification defines a versioned digital signature envelope for
VERITAS-RS artifacts.

The envelope identifies:

- The signature format version.
- The signed object and its type.
- The signature algorithm.
- The public-key identifier.
- The signed representation.
- The signature value.
- Optional signer and creation metadata.

The format is designed to support archive manifests, verification
reports, policy documents, provenance records, and other explicitly
supported VERITAS-RS artifacts.

This specification describes a proposed format. It does not assert
that every listed algorithm or envelope feature is implemented.

## 2. Security objectives

A conforming implementation should provide:

1. Unambiguous identification of signed content.
2. Cryptographic binding between content and signature.
3. Explicit algorithm identification.
4. Domain separation between signed object types.
5. Versioned and extensible envelope structure.
6. Independent cryptographic verification and signer trust evaluation.
7. Safe parsing of untrusted signature envelopes.
8. Deterministic signed-content serialization.

A signature must not authenticate content different from the content
that the verifier evaluates.

## 3. Terminology

- **Envelope:** Structured metadata and signature value.
- **Signed object:** The artifact or canonical representation being signed.
- **Signer:** Entity controlling the private signing key.
- **Public key:** Verification key corresponding to the signing key.
- **Key identifier:** Reference identifying a public key.
- **Fingerprint:** Digest-derived identifier of public-key material.
- **Domain separation:** Explicit context binding preventing a signature
  from being reused across unrelated object types.
- **Trust decision:** Evaluation of whether a signer or key is trusted.

## 4. Envelope structure

The proposed envelope contains:

| Field | Type | Required | Description |
|---|---|---|---|
| format | string | Yes | Signature envelope identifier |
| version | string | Yes | Envelope version |
| signature_id | string | Yes | Unique signature identifier |
| object_type | string | Yes | Type of signed object |
| object_id | string | Yes | Identifier of signed object |
| content_digest | string | Yes | Digest of signed representation |
| content_digest_algorithm | string | Yes | Digest algorithm identifier |
| signature_algorithm | string | Yes | Signature algorithm identifier |
| key_id | string | Yes | Public-key identifier |
| public_key_fingerprint | string | Conditional | Public-key fingerprint |
| domain | string | Yes | Signature domain identifier |
| created_at | string | No | Claimed signature creation time |
| signature_value | string | Yes | Encoded signature bytes |
| metadata | object | No | Non-security-critical metadata |

The envelope must not contain private key material.

Unknown security-critical fields or values must not be silently ignored.

## 5. Format identifier and versioning

The initial format identifier is:

`veritas.signature-envelope`

The initial proposed version is:

`1.0.0`

Readers must reject unsupported major versions.

Minor and patch version compatibility must be defined by the
implementation's schema rules.

A version change must not silently alter the meaning of an existing
signature algorithm identifier or signed-content representation.

## 6. Object types

The object type identifies the semantic class of the signed content.

Initial proposed object types include:

- `archive-manifest`
- `verification-report`
- `verification-policy`
- `provenance-record`
- `audit-checkpoint`

Object identifiers must be stable within the relevant artifact domain.

A verifier must ensure that the supplied object type and object
identifier match the object being evaluated.

## 7. Signed-content representation

The signature must cover a precisely defined byte sequence.

The recommended construction is:

1. Validate the signed object schema.
2. Canonicalize the object using the specified canonicalization version.
3. Calculate the declared content digest.
4. Construct a domain-separated signing message.
5. Sign that message using the selected signature algorithm.

The canonicalization version must be identifiable.

The signature must not be calculated over an ambiguous or
implementation-dependent JSON serialization.

## 8. Domain separation

The signed message must bind the signature to VERITAS-RS and the
intended object type.

The proposed conceptual framing is:

`VERITAS-RS-SIGNATURE-V1`

followed by unambiguous length-prefixed fields containing:

- Envelope format identifier.
- Object type.
- Object identifier.
- Digest algorithm identifier.
- Content digest.

All framing rules must be precisely specified in the implementation
before the format is considered interoperable.

Concatenating variable-length fields without lengths or another
unambiguous encoding is prohibited.

A signature created for one object type must not be accepted as a
signature for another object type.

## 9. Digest algorithm identifiers

The initial candidate content digest algorithms are:

- `sha256`
- `blake3`

The effective verification policy determines which algorithms are
permitted.

Digest syntax must follow `digest-format.md`.

A digest algorithm identifier must be validated against the supported
algorithm registry.

Unknown algorithms must produce an explicit unsupported-algorithm
result.

## 10. Signature algorithm identifiers

The initial candidate signature algorithms are:

- `ed25519`
- `ecdsa-p256-sha256`

Algorithm identifiers must be exact and unambiguous.

The verifier must not infer an algorithm from signature length alone.

For ECDSA, the signature encoding must be explicitly defined. If DER
encoding is selected, strict DER parsing and scalar-range validation
are required. If fixed-width encoding is selected, its exact width and
integer representation must be specified.

Non-canonical or malformed signature encodings must be rejected.

Implementations must not silently substitute one algorithm for another.

Algorithm availability does not imply policy approval.

## 11. Public-key identification

A signature envelope should identify the verification key through:

- A key identifier.
- A public-key fingerprint.

The fingerprint must be recalculated from the actual public-key
material using the defined fingerprint procedure.

A supplied fingerprint string must not be trusted without comparison.

A key identifier is a lookup hint, not proof of key identity.

If the key identifier resolves to multiple different public keys,
verification must fail with an explicit ambiguity result.

## 12. Signature value encoding

The signature value should use Base64url encoding without padding.

Decoders must:

- Reject invalid alphabet characters.
- Reject malformed encodings.
- Enforce maximum decoded size.
- Reject unexpected trailing data.
- Validate algorithm-specific signature lengths and structures.

The exact encoding must be consistent across all conforming
implementations.

## 13. Signature creation timestamp

The optional `created_at` field records a claimed creation time.

It is not independently trustworthy.

A verifier must not conclude that a signature was created at the
claimed time solely because the envelope contains a timestamp.

Trusted timestamping requires a separately authenticated timestamp
mechanism.

Timestamps should use RFC 3339 with an explicit UTC offset.

## 14. Cryptographic verification

Verification must establish that:

1. The envelope is structurally valid.
2. The format version is supported.
3. The object type is expected.
4. The object identifier matches.
5. The signed object is canonicalized correctly.
6. The content digest is recomputed.
7. The declared digest matches the computed digest.
8. The signature algorithm is supported and permitted.
9. The public key is structurally valid.
10. The domain-separated signing message is reconstructed exactly.
11. The signature verifies against the public key.

A failure at any required stage must prevent a successful cryptographic
verification result.

## 15. Cryptographic validity versus trust

Signature verification and signer trust are separate operations.

Possible cryptographic results:

- `Valid`
- `Invalid`
- `Unsupported`
- `Malformed`
- `NotChecked`
- `Incomplete`

Possible trust results:

- `Trusted`
- `Untrusted`
- `Unknown`
- `Revoked`
- `Expired`
- `NotEvaluated`

A valid signature from an untrusted key remains cryptographically valid
but does not satisfy a policy requiring a trusted signer.

The final decision must be based on the effective verification policy.

## 16. Key lifecycle

Key lifecycle management is defined separately from signature encoding.

A key may have:

- An activation time.
- An expiration time.
- A revocation state.
- A rotation history.
- A trust classification.

The verifier must distinguish unavailable lifecycle evidence from
evidence that the key is valid.

A revoked key must not satisfy a policy requiring non-revoked keys.

Historical verification may require a documented trust evaluation
time and authenticated historical revocation evidence.

## 17. Multiple signatures

An artifact may contain multiple signature envelopes.

The containing format must define how envelopes are associated with
the signed artifact.

Policy must determine whether:

- At least one valid trusted signature is required.
- Every supplied signature must be valid.
- A threshold number of trusted signatures is required.
- Signatures from distinct trust domains are required.

Duplicate signature identifiers should be rejected.

Multiple signatures must not create ambiguous object bindings.

## 18. JSON representation

JSON is the recommended initial envelope serialization.

Example:

```json
{
  "format": "veritas.signature-envelope",
  "version": "1.0.0",
  "signature_id": "signature-example-001",
  "object_type": "archive-manifest",
  "object_id": "archive-example-001",
  "content_digest": "sha256:0123456789abcdef",
  "content_digest_algorithm": "sha256",
  "signature_algorithm": "ed25519",
  "key_id": "research-key-001",
  "public_key_fingerprint": "sha256:abcdef0123456789",
  "domain": "VERITAS-RS-SIGNATURE-V1",
  "created_at": "2026-01-01T12:00:00Z",
  "signature_value": "BASE64URL_SIGNATURE_PLACEHOLDER"
}