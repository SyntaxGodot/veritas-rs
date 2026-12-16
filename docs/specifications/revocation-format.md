# VERITAS-RS Revocation Format

**Specification ID:** VERITAS-REVOCATION-1  
**Status:** Proposed  
**Version:** 1.0.0  
**Last updated:** 2026-12-16

## 1. Purpose

This document specifies a machine-readable format for recording,
authenticating, distributing, validating, and evaluating cryptographic
key-revocation information.

It defines:

- Revocation record structure.
- Key and fingerprint binding.
- Revocation reasons.
- Issuer authentication.
- Effective and publication timestamps.
- Monotonic sequencing.
- Revocation evidence.
- Supersession and correction.
- Historical verification considerations.
- Anti-rollback requirements.
- Validation and test requirements.

The objective is to ensure that VERITAS-RS can distinguish a key that has
never been reported revoked from a key whose revocation status is unknown
because the relevant information is missing or unavailable.

## 2. Scope and status

This document defines a proposed logical format.

It does not claim that VERITAS-RS currently implements a revocation
authority, online revocation service, signed revocation feed, or persistent
anti-rollback database.

A conforming implementation MUST:

- Bind every revocation to a complete public-key fingerprint.
- Authenticate the revocation issuer.
- Validate record structure and timestamps.
- Enforce sequence and rollback rules.
- Preserve revocation evidence and provenance.
- Distinguish revocation from expiration and retirement.
- Fail safely when mandatory revocation information is unavailable.
- Preserve historical records instead of silently erasing them.

## 3. Terminology

**Revocation:** An authenticated withdrawal of authorization associated
with a particular key.

**Issuer:** The authority responsible for publishing a revocation.

**Effective time:** The time at which the revocation is considered active.

**Publication time:** The time at which the revocation record was issued.

**Sequence number:** A monotonic counter within a defined issuer scope.

**Revocation snapshot:** An authenticated collection of revocation records
at a particular revision.

**Checkpoint:** A retained authenticated state used to detect rollback.

**Supersession:** An explicit authenticated replacement or correction of
an earlier record.

## 4. Revocation semantics

Revocation is distinct from:

- Expiration.
- Retirement.
- Archival.
- Administrative suspension.
- Temporary unavailability.
- Loss of trust in an issuer.

A revoked key MUST NOT be authorized for new signing operations.

A verification implementation MAY accept a historical signature only when
the applicable policy permits it and sufficient evidence establishes the
relevant historical conditions.

A revocation record MUST NOT be interpreted as proof that every signature
ever produced by the key was invalid.

## 5. Record structure

A revocation record MUST contain:

| Field | Required | Description |
|---|---:|---|
| `schema` | Yes | Record schema identifier |
| `revocation_id` | Yes | Unique record identifier |
| `issuer_id` | Yes | Revocation authority identifier |
| `issuer_key_fingerprint` | Yes | Issuer public-key fingerprint |
| `subject_key_id` | Yes | Referenced key identifier |
| `subject_fingerprint` | Yes | Revoked key fingerprint |
| `reason_code` | Yes | Revocation reason |
| `issued_at` | Yes | Publication timestamp |
| `effective_at` | Yes | Effective revocation timestamp |
| `sequence` | Yes | Monotonic issuer sequence |
| `source_revision` | Yes | Issuer snapshot revision |
| `evidence_refs` | Yes | Supporting evidence references |
| `signature` | Yes | Authentication signature |

Optional fields MAY include:

- `supersedes`
- `incident_id`
- `description`
- `extensions`
- `previous_record_digest`
- `valid_until`

Unknown security-critical fields MUST cause rejection.

## 6. Subject identification

The subject MUST be identified by a complete cryptographic fingerprint.

The subject key identifier MAY be included as a lookup hint.

The fingerprint MUST be recomputed from the canonical public-key
representation when the corresponding public key is available.

If the key identifier resolves to a different fingerprint, the record
MUST be rejected.

A shortened fingerprint MUST NOT be used as the sole subject identifier.

## 7. Reason codes

The following reason codes are proposed:

| Code | Meaning |
|---|---|
| `key_compromise` | Private key is known or suspected to be compromised |
| `authority_compromise` | Authority controlling the key is compromised |
| `superseded` | Key replaced by a newer authorized key |
| `cessation_of_operation` | Key is no longer used |
| `administrative` | Administrative withdrawal |
| `invalid_issuance` | Original key issuance was invalid |
| `algorithm_deprecation` | Key or algorithm no longer meets policy |
| `unknown` | Reason cannot be established |

Reason codes MUST be stable identifiers.

Human-readable descriptions MUST NOT replace machine-readable codes.

A reason code MUST NOT be interpreted as proof of an incident without
supporting evidence.

## 8. Time semantics

All timestamps MUST use UTC RFC 3339 representation.

The following timestamps have different meanings:

### 8.1 issued_at

The time at which the issuer published the revocation.

### 8.2 effective_at

The time from which the revocation is considered effective.

### 8.3 valid_until

An optional expiration time for the publication's applicability or
freshness. It MUST NOT automatically restore the revoked key.

### 8.4 Incident time

An incident time MAY be recorded in authenticated evidence.

It MUST NOT be substituted for `effective_at` without an explicit policy
rule.

### 8.5 Timestamp consistency

An implementation MUST validate timestamp syntax.

A future effective time MUST be handled according to explicit policy.

A record MUST NOT be silently treated as effective before its stated
effective time.

A record with publication time earlier than its effective time MAY be
valid when the issuer explicitly schedules future revocation.

## 9. Issuer authentication

Every revocation record MUST be authenticated.

The issuer signature MUST cover the canonical record payload, excluding
the signature field itself.

The signed payload MUST use domain separation.

The issuer key MUST be authorized to publish revocation information for
the subject key or its issuing authority.

A mathematically valid issuer signature is insufficient if the issuer
itself is not trusted for the relevant revocation scope.

An implementation MUST reject:

- Invalid issuer signatures.
- Unknown issuer keys when issuer trust is mandatory.
- Revocation issuers outside their authorized scope.
- Fingerprint mismatches.
- Unsupported signature algorithms.
- Malformed canonical payloads.

## 10. Sequence numbers

Each issuer MUST maintain a monotonically increasing sequence within its
defined publication scope.

A sequence MUST be a positive integer.

For a given issuer and scope:

`new_sequence > previously_accepted_sequence`

An implementation MUST reject rollback to an older sequence.

Duplicate sequence values with different authenticated content MUST be
treated as a conflict.

A repeated identical record MAY be accepted as an idempotent retrieval.

Sequence numbers from different issuers MUST NOT be compared as though
they belong to one global sequence.

## 11. Snapshot format

A revocation snapshot groups records published by one authority.

A snapshot SHOULD contain:

- `schema`
- `issuer_id`
- `issuer_key_fingerprint`
- `snapshot_id`
- `revision`
- `issued_at`
- `expires_at`
- `previous_snapshot_digest`
- `records`
- `digest`
- `signature`

The snapshot signature MUST cover the canonical snapshot payload,
excluding the `signature` field.

The digest MUST cover the canonical snapshot payload excluding the
integrity envelope.

The previous snapshot digest SHOULD link the snapshot to its predecessor.

A first snapshot MAY omit the previous digest if its initial status is
authenticated through a separate trust procedure.

## 12. Evidence references

Each revocation SHOULD identify evidence supporting the decision.

Evidence references MAY include:

- Incident reports.
- Administrative authorization.
- Security advisories.
- Issuer audit events.
- Compromise assessments.
- Replacement-key records.
- Signed external notices.

An evidence reference SHOULD include:

- `evidence_id`
- `evidence_type`
- `content_digest`
- `source_id`
- `issued_at`
- `authentication_status`

Sensitive evidence MAY be stored separately.

The revocation record MUST retain enough authenticated references to
identify the supporting material.

A reference MUST NOT be treated as verified evidence merely because its
identifier is present.

## 13. Corrections and supersession

Revocation records MUST be immutable after publication.

Corrections MUST be published as new authenticated records.

A correction MUST:

- Have a new record identifier.
- Have a higher sequence in the applicable issuer scope.
- Identify the record it supersedes.
- Explain the correction.
- Preserve the original record.
- Be authenticated by an authorized issuer.

Supersession MUST NOT silently erase the original historical event.

A correction that withdraws a prior revocation MUST contain explicit
authenticated authorization.

A key MUST NOT be automatically reactivated merely because a revocation
record disappears from a newer snapshot.

Reinstatement MUST be an explicit lifecycle and trust-policy decision.

## 14. Anti-rollback protection

Implementations MUST maintain a trusted checkpoint for each issuer and
scope where rollback protection is required.

A checkpoint SHOULD contain:

- Issuer identifier.
- Issuer fingerprint.
- Highest accepted sequence.
- Highest accepted snapshot revision.
- Latest accepted snapshot digest.
- Acceptance timestamp.
- Authentication evidence.

On receiving a new snapshot, the implementation MUST:

1. Authenticate the issuer.
2. Validate the snapshot digest.
3. Validate the snapshot signature.
4. Verify issuer and scope consistency.
5. Compare revision and sequence values.
6. Validate predecessor continuity when required.
7. Reject rollback or unexplained conflicts.
8. Persist the new checkpoint atomically.

If persistent checkpoint state is lost, the implementation MUST NOT claim
that rollback protection remains intact.

An offline verification environment SHOULD record that limitation.

## 15. Missing and stale information

Revocation status MUST support at least these states:

- `clear`
- `revoked`
- `unknown`
- `stale`
- `unavailable`
- `invalid`
- `conflict`

`clear` means that applicable authenticated revocation information was
checked successfully within the required freshness interval.

It does not prove that a key has never been compromised.

`revoked` means an applicable authenticated revocation is effective.

`unknown` means no sufficiently authoritative status is established.

`stale` means available information exceeds the configured freshness
limit.

`unavailable` means a required source could not be reached or read.

`invalid` means the available information failed validation.

`conflict` means authenticated records cannot be reconciled safely.

When fresh information is mandatory, `stale`, `unavailable`, `invalid`,
and `conflict` MUST NOT result in acceptance.

An implementation MUST NOT map unavailable status to `clear`.

## 16. Historical verification

Historical verification MAY consider whether a signature was produced
before the effective revocation time.

Such evaluation requires trustworthy evidence of:

- Signature creation time.
- Key identity at signing time.
- Key validity at signing time.
- Applicable trust authorization.
- Revocation effective time.
- Relevant compromise evidence.

A timestamp claimed by the signer without independent authentication
MUST NOT establish historical validity.

For a compromise event, policy MAY reject all signatures from the key
regardless of claimed signing time.

The selected policy and supporting evidence MUST be included in the
verification report.

## 17. Concurrency and distributed publication

Multiple revocation sources MAY publish information about the same key.

Implementations MUST preserve issuer identity and source scope.

A conflict between authenticated issuers MUST NOT be resolved by
selecting the most permissive record.

Policy MUST define the authority hierarchy or return a conflict result.

Concurrent updates from one issuer MUST be reconciled using authenticated
sequence and revision information.

## 18. Canonicalization and digest calculation

Revocation records MUST use deterministic canonical serialization.

The proposed profile is VERITAS-CJSON-1.

The canonical payload MUST exclude the signature envelope.

Digest and signature operations MUST use domain-separated inputs.

The exact byte sequence MUST be reproducible across conforming
implementations.

Duplicate JSON keys and ambiguous encodings MUST be rejected.

## 19. Illustrative JSON record

The following example is structural only. The fingerprints, signature,
and evidence values are placeholders and are not valid credentials.

```json
{
  "schema": "VERITAS-REVOCATION-1",
  "revocation_id": "revocation-example-001",
  "issuer_id": "security-authority-01",
  "issuer_key_fingerprint": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "subject_key_id": "research-signing-key-01",
  "subject_fingerprint": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "reason_code": "key_compromise",
  "issued_at": "2026-12-16T10:00:00Z",
  "effective_at": "2026-12-16T09:30:00Z",
  "sequence": 42,
  "source_revision": "security-feed-42",
  "evidence_refs": [
    {
      "evidence_id": "incident-2026-001",
      "evidence_type": "security-incident",
      "content_digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "source_id": "security-audit-system",
      "issued_at": "2026-12-16T09:45:00Z",
      "authentication_status": "authenticated"
    }
  ],
  "previous_record_digest": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  "signature": {
    "algorithm": "ed25519",
    "key_fingerprint": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "value": "BASE64_ENCODED_SIGNATURE"
  }
}