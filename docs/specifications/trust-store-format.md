
# VERITAS-RS Trust Store Format

**Specification ID:** VERITAS-TRUST-STORE-1  
**Status:** Proposed  
**Version:** 1.0.0  
**Last updated:** 2026-12-16

## 1. Purpose

This document specifies a machine-readable format for storing public keys,
trust assertions, trust constraints, revocation information, and the
provenance of trust decisions.

The trust store is intended to support:

- Archive signature verification.
- Signer identity resolution.
- Trusted organization and service identities.
- Key rotation and historical verification.
- Revocation and compromise handling.
- Reproducible trust evaluation.
- Auditable changes to trust configuration.

The format separates three distinct questions:

1. Is the signature cryptographically valid?
2. Is the public key valid for the relevant time and purpose?
3. Does the applicable trust policy accept that key for this object?

A positive answer to one question does not imply positive answers to the
others.

## 2. Scope and conformance

This document defines a logical data model and serialization profile.

It does not claim that a complete trust-store parser, signature validator,
revocation service, or trust engine has been implemented.

A conforming implementation MUST:

- Validate the schema version.
- Reject duplicate identifiers.
- Validate public-key fingerprints against the actual public key.
- Distinguish unknown, expired, revoked, and untrusted keys.
- Preserve trust assertion provenance.
- Apply trust constraints before accepting a signer.
- Reject invalid or ambiguous trust records.
- Avoid treating missing information as positive evidence.
- Apply freshness and anti-rollback rules where configured.
- Produce deterministic canonical bytes before calculating a store digest.

An implementation SHOULD preserve unknown extension fields when safely
possible, but MUST NOT silently interpret unknown security-critical fields.

## 3. Normative terminology

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

A trust assertion is a statement about whether a key or identity is trusted
within a defined scope.

A trust anchor is an explicitly configured starting point for establishing
trust.

A delegated key is a key whose authority derives from another trust anchor
or an independently authenticated delegation.

A trust store is a versioned collection of keys, assertions, constraints,
sources, revocations, and metadata.

## 4. Design principles

### 4.1 Separation of cryptography and trust

Cryptographic verification MUST be performed independently from trust
evaluation.

A mathematically valid signature proves that the corresponding private key
produced the signature under the selected algorithm. It does not prove the
identity, authorization, or trustworthiness of the signer.

### 4.2 Explicit scope

Trust MUST be scoped to relevant dimensions, including where applicable:

- Object type.
- Artifact namespace.
- Organization.
- Repository.
- Signing purpose.
- Algorithm.
- Validity interval.

An unrestricted trust assertion MUST be explicit.

### 4.3 No implicit trust

A key MUST NOT become trusted solely because:

- It appears in a signature envelope.
- Its fingerprint is syntactically valid.
- Its claimed signer name matches a trusted name.
- Its public-key algorithm is supported.
- It was previously accepted by another implementation.

### 4.4 Fail closed

When mandatory trust information is missing, malformed, stale, or
contradictory, the evaluator MUST NOT silently accept the signer.

## 5. Top-level structure

A trust store contains the following logical sections:

| Field | Required | Description |
|---|---:|---|
| `schema` | Yes | Format identifier |
| `version` | Yes | Schema version |
| `store_id` | Yes | Stable store identifier |
| `revision` | Yes | Monotonic revision number |
| `created_at` | Yes | Creation timestamp |
| `updated_at` | Yes | Last update timestamp |
| `parent_digest` | No | Previous store digest |
| `keys` | Yes | Public-key records |
| `identities` | Yes | Identity records |
| `trust_anchors` | Yes | Explicit trust anchors |
| `assertions` | Yes | Trust assertions |
| `delegations` | Yes | Delegated authority records |
| `revocations` | Yes | Revocation records |
| `sources` | Yes | Trust source metadata |
| `constraints` | Yes | Global trust constraints |
| `extensions` | No | Non-critical extensions |
| `integrity` | No | Store digest and optional signature |

Empty collections MUST be serialized explicitly when required by the
canonical serialization profile.

## 6. Store identity and versioning

### 6.1 Store identifier

`store_id` MUST be a stable, unique identifier.

It SHOULD use a UUID or another documented collision-resistant identifier.

Changing the store identifier creates a distinct trust-store identity.

### 6.2 Revision

`revision` MUST be a positive integer.

Each accepted update MUST increase the revision monotonically.

An implementation MUST reject a lower revision when a higher revision for
the same store has already been authenticated and retained.

### 6.3 Parent digest

`parent_digest` SHOULD identify the preceding accepted store version.

It enables detection of unexpected history discontinuities.

A missing parent digest MAY be permitted for an initial store or an
explicitly documented checkpoint.

### 6.4 Timestamps

Timestamps MUST use UTC RFC 3339 representation.

For example:

`2026-12-16T12:00:00Z`

Implementations MUST validate timestamp syntax and temporal consistency.

A store with an update timestamp earlier than its creation timestamp MUST
be rejected.

## 7. Public-key records

Each key record MUST include:

| Field | Required | Description |
|---|---:|---|
| `key_id` | Yes | Stable key identifier |
| `fingerprint` | Yes | Fingerprint of canonical public-key bytes |
| `algorithm` | Yes | Cryptographic algorithm identifier |
| `public_key` | Yes | Encoded public key |
| `state` | Yes | Lifecycle state |
| `valid_from` | No | Start of validity |
| `valid_until` | No | End of validity |
| `usages` | Yes | Permitted signing purposes |
| `aliases` | No | Human-readable aliases |
| `identity_id` | No | Associated identity |
| `source_ids` | No | Supporting trust sources |
| `metadata` | No | Non-authoritative descriptive metadata |

### 7.1 Key identifiers

Key identifiers MUST be unique within the store.

They MUST NOT be treated as cryptographic proof of key identity.

The fingerprint MUST be recomputed from the decoded public key using the
specified canonical public-key representation.

A mismatch MUST cause record rejection.

### 7.2 Fingerprints

Fingerprints MUST include an explicit algorithm identifier.

Example:

`sha256:0123456789abcdef...`

The complete fingerprint MUST use the exact length and encoding defined by
the key fingerprint specification.

Implementations MUST compare the complete fingerprint rather than relying
on a shortened display form.

### 7.3 Public-key encoding

Public keys MUST use an explicitly defined encoding for their algorithm.

The store MUST NOT accept ambiguous encodings or silently normalize
different byte sequences into the same identity without a specified rule.

### 7.4 Lifecycle state

The following states are recognized:

- `pending`
- `active`
- `expired`
- `revoked`
- `retired`
- `archived`
- `compromised`
- `unknown`

Lifecycle state and trust decision are separate concepts.

An active key is not automatically trusted.

A revoked or compromised key MUST NOT be accepted for new signatures.
Historical verification MAY be possible when reliable evidence establishes
that the signature predates the relevant compromise or revocation event.

### 7.5 Validity intervals

Validity intervals MUST be interpreted using UTC timestamps.

When both endpoints are present:

`valid_from < valid_until`

An implementation MUST evaluate validity against the relevant verification
time and the applicable policy.

Missing validity endpoints MUST NOT be interpreted as proof of indefinite
trust.

## 8. Identity records

An identity record represents an organization, person, service, or other
signing principal.

Each identity SHOULD include:

- `identity_id`
- `identity_type`
- `display_name`
- `organization`
- `namespace`
- `metadata`
- `source_ids`

Names and descriptive attributes are not cryptographic identifiers.

Identity matching MUST rely on authenticated bindings, not display-name
equality alone.

A key-to-identity binding MUST identify:

1. The key fingerprint.
2. The identity identifier.
3. The authority making the assertion.
4. The assertion scope.
5. The assertion validity interval.
6. The evidence supporting the binding.

An identity record MUST NOT automatically confer trust on every key that
claims the same identity.

## 9. Trust anchors

A trust anchor explicitly establishes a starting point for trust evaluation.

Each anchor SHOULD contain:

- `anchor_id`
- `key_id`
- `fingerprint`
- `authority`
- `scope`
- `valid_from`
- `valid_until`
- `source_id`
- `created_at`

A trust anchor MUST be established through an authenticated administrative
or policy-controlled process.

An anchor MUST identify the exact public-key fingerprint.

Trust anchors MUST NOT be selected solely by an unverified name or alias.

Removing an anchor MUST be represented as an auditable store update.

## 10. Trust assertions

A trust assertion records a decision about a key, identity, or delegated
authority.

Recognized decisions are:

- `trusted`
- `untrusted`
- `unknown`
- `revoked`
- `expired`
- `constrained`
- `pending`

Each assertion MUST include:

- `assertion_id`
- `subject_type`
- `subject_id`
- `decision`
- `scope`
- `issued_at`
- `issuer`
- `source_id`

It SHOULD include:

- `valid_from`
- `valid_until`
- `reason`
- `evidence_refs`
- `supersedes`
- `sequence`

### 10.1 Decision semantics

`trusted` means that the subject is accepted within the stated scope,
provided all other verification requirements pass.

`untrusted` means that the subject is explicitly denied within the stated
scope.

`unknown` means that no sufficiently authoritative decision is available.

`revoked` means that trust has been withdrawn according to an authenticated
revocation record.

`expired` means that the applicable validity interval has ended.

`constrained` means that trust exists only under additional restrictions.

`pending` means that the assertion has not completed its approval process.

An absent assertion MUST be treated as unknown, not trusted.

### 10.2 Conflicting assertions

Implementations MUST NOT resolve conflicting assertions by selecting the
most permissive decision.

Revocation and explicit denial MUST take precedence over a positive
assertion unless an authenticated, later correction explicitly supersedes
the earlier record under a documented policy.

The evaluator MUST preserve the evidence and explain the conflict.

### 10.3 Assertion scope

A scope MAY specify:

- `object_types`
- `namespaces`
- `repositories`
- `organizations`
- `purposes`
- `algorithms`

An omitted scope field MUST have explicitly defined semantics.

An implementation MUST NOT silently interpret an omitted restriction as
universal authorization unless the assertion explicitly grants that scope.

## 11. Delegated keys

A delegation grants limited authority from an established authority to
another key or identity.

Each delegation MUST include:

- `delegation_id`
- `issuer_key_id`
- `subject_key_id`
- `scope`
- `issued_at`
- `valid_from`
- `valid_until`
- `source_id`
- `evidence_refs`

A delegation MUST be authenticated by its issuer or by an independently
authenticated mechanism defined by policy.

Delegated authority MUST NOT exceed the authority of its issuer.

Implementations MUST reject:

- Expired delegations.
- Revoked issuer keys.
- Invalid delegation signatures.
- Delegations with ambiguous subjects.
- Cyclic delegation chains.
- Delegations exceeding configured depth limits.
- Delegations outside the issuer's permitted scope.

A delegation MUST NOT automatically make its subject a global trust
anchor.

## 12. Trust sources

Trust sources describe where trust information originated.

Each source SHOULD include:

- `source_id`
- `source_type`
- `description`
- `authentication_method`
- `authenticated_identity`
- `source_revision`
- `retrieved_at`
- `issued_at`
- `expires_at`
- `content_digest`
- `endpoint` where appropriate

Supported source types MAY include:

- Local administrative configuration.
- Signed organizational trust list.
- Authenticated key registry.
- Certificate authority.
- Offline trust bundle.
- Delegation record.
- Verified revocation feed.

A source MUST NOT be trusted merely because its metadata claims an
authenticated origin.

Source authentication MUST be independently verified.

The store SHOULD record the source revision and content digest so that
trust decisions can be reproduced.

## 13. Revocation records

Each revocation record MUST include:

- `revocation_id`
- `key_id`
- `fingerprint`
- `reason_code`
- `effective_at`
- `issued_at`
- `sequence`
- `source_id`

It SHOULD include:

- `evidence_refs`
- `issuer`
- `supersedes`
- `signature_reference`

Recognized reason codes include:

- `key_compromise`
- `authority_compromise`
- `superseded`
- `cessation_of_operation`
- `administrative`
- `unknown`

A revocation MUST be bound to the exact key fingerprint.

A revocation record with an inconsistent key identifier and fingerprint
MUST be rejected.

### 13.1 Monotonic sequence

Revocation sequence values MUST increase within their defined authority
and source scope.

An implementation MUST detect rollback to an older authenticated
revocation state.

A missing or unavailable revocation source MUST NOT be interpreted as
evidence that no revocation exists.

### 13.2 Effective time

`effective_at` identifies when the revocation takes effect.

`issued_at` identifies when the revocation information was published.

These timestamps MUST remain distinct.

Historical signature acceptance MAY depend on trusted timestamp evidence,
policy, and the reason for revocation.

## 14. Trust constraints

Constraints limit the circumstances in which a key may be accepted.

The store MAY define:

- Allowed algorithms.
- Minimum key strength.
- Permitted object types.
- Permitted signing purposes.
- Maximum signature age.
- Maximum delegation depth.
- Required identity bindings.
- Required revocation freshness.
- Required trust-source authentication.
- Required signature timestamp evidence.

Constraints MUST be explicit and versioned.

An implementation MUST NOT weaken a stronger constraint through an
untrusted record or a lower-authority source.

A key that violates a mandatory constraint MUST be rejected.

## 15. Freshness and unavailable information

Trust information is time-dependent.

Implementations SHOULD define maximum acceptable ages for:

- Trust-source snapshots.
- Revocation information.
- Delegation records.
- Identity bindings.
- Administrative approvals.

The following conditions MUST be distinguishable:

- Fresh and authenticated information.
- Stale but authenticated information.
- Unavailable information.
- Malformed information.
- Information with failed authentication.
- Information known to be superseded.

A policy MAY permit limited use of stale information for offline
verification, but the resulting report MUST identify that condition.

A missing revocation response MUST NOT be reported as a successful
revocation check.

## 16. Canonical serialization and integrity

The logical data model MUST be serialized using a deterministic profile.

The proposed profile is VERITAS-CJSON-1, subject to the canonicalization
specification.

Canonicalization MUST define:

- Object member ordering.
- String encoding.
- Number representation.
- Duplicate-key rejection.
- Array ordering semantics.
- Null and absent-field semantics.
- Unicode handling.

Arrays whose order has no semantic meaning SHOULD be sorted by stable
identifiers before canonical serialization.

Arrays whose order is semantically meaningful MUST preserve their order.

### 16.1 Store digest

The store digest MUST be calculated over the canonical store payload
excluding the `integrity` field.

The digest input MUST use a domain-separated framing defined by the digest
format specification.

The digest MUST identify its algorithm explicitly.

### 16.2 Optional store signature

A store MAY be signed by an administrative signing key.

The signature MUST cover the canonical payload and store digest using a
defined signature envelope.

The signature MUST NOT be included in the bytes from which its own digest
is calculated.

A valid store signature proves integrity and possession of the signing
key. It does not independently establish that the signing key is trusted.

## 17. Example JSON document

The following is an illustrative structural example. Placeholder key
material and fingerprints are not valid cryptographic credentials.

```json
{
  "schema": "VERITAS-TRUST-STORE-1",
  "version": "1.0.0",
  "store_id": "trust-store-example-001",
  "revision": 4,
  "created_at": "2026-12-01T10:00:00Z",
  "updated_at": "2026-12-16T12:00:00Z",
  "parent_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "keys": [
    {
      "key_id": "research-signing-key-01",
      "fingerprint": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "algorithm": "ed25519",
      "public_key": "BASE64_ENCODED_PUBLIC_KEY",
      "state": "active",
      "valid_from": "2026-12-01T00:00:00Z",
      "valid_until": "2027-12-01T00:00:00Z",
      "usages": [
        "artifact-signing",
        "archive-signing"
      ],
      "aliases": [
        "research-release-key"
      ],
      "identity_id": "identity-research-lab",
      "source_ids": [
        "source-admin-01"
      ],
      "metadata": {
        "environment": "production"
      }
    }
  ],
  "identities": [
    {
      "identity_id": "identity-research-lab",
      "identity_type": "organization",
      "display_name": "Example Research Laboratory",
      "organization": "Example Research Laboratory",
      "namespace": "research.example"
    }
  ],
  "trust_anchors": [
    {
      "anchor_id": "anchor-research-01",
      "key_id": "research-signing-key-01",
      "fingerprint": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "authority": "local-administrator",
      "scope": {
        "object_types": [
          "research-artifact",
          "archive"
        ],
        "purposes": [
          "artifact-signing",
          "archive-signing"
        ]
      },
      "valid_from": "2026-12-01T00:00:00Z",
      "valid_until": "2027-12-01T00:00:00Z",
      "source_id": "source-admin-01",
      "created_at": "2026-12-01T10:00:00Z"
    }
  ],
  "assertions": [
    {
      "assertion_id": "assertion-001",
      "subject_type": "key",
      "subject_id": "research-signing-key-01",
      "decision": "trusted",
      "scope": {
        "object_types": [
          "research-artifact",
          "archive"
        ],
        "purposes": [
          "artifact-signing",
          "archive-signing"
        ]
      },
      "issued_at": "2026-12-01T10:00:00Z",
      "issuer": "local-administrator",
      "source_id": "source-admin-01",
      "reason": "Approved research release signer"
    }
  ],
  "delegations": [],
  "revocations": [],
  "sources": [
    {
      "source_id": "source-admin-01",
      "source_type": "local-administration",
      "description": "Authenticated local trust configuration",
      "authentication_method": "administrative-approval",
      "authenticated_identity": "local-administrator",
      "source_revision": "4",
      "retrieved_at": "2026-12-16T12:00:00Z",
      "issued_at": "2026-12-16T11:55:00Z",
      "content_digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    }
  ],
  "constraints": {
    "allowed_algorithms": [
      "ed25519"
    ],
    "minimum_key_strength_bits": 128,
    "maximum_delegation_depth": 3,
    "require_authenticated_sources": true,
    "require_fresh_revocation_data": true
  },
  "extensions": {},
  "integrity": {
    "digest_algorithm": "sha256",
    "digest": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
    "signature_reference": null
  }
}