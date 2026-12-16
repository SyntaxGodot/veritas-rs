# Archive Verification Evidence Specification

**Specification ID:** VERITAS-ARCHIVE-VERIFICATION-EVIDENCE
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Evidence collection, identification, storage, and verification

## 1. Purpose

This specification defines the evidence model used by VERITAS-RS to
support archive verification results.

Evidence provides a traceable basis for:

- Individual verification check outcomes.
- Findings and security warnings.
- Integrity and signature decisions.
- Provenance validation.
- Policy enforcement.
- Resource-limit decisions.
- Audit and reproducibility records.

Evidence must be distinguishable from conclusions derived from it.

A verification report records what the system concluded. Evidence records
the observations, inputs, and verification results supporting those
conclusions.

This document defines a proposed contract. It does not claim that all
evidence collection or storage capabilities are implemented.

## 2. Principles

The evidence model should satisfy these requirements:

1. Traceability: every security-relevant finding should identify its
   supporting evidence where available.
2. Integrity: evidence artifacts should be identifiable by cryptographic
   digests.
3. Provenance: evidence should identify its source and collection context.
4. Minimal disclosure: sensitive information should not be collected
   unnecessarily.
5. Reproducibility: sufficient metadata should be retained to interpret
   evidence later.
6. Separation: observations, measurements, and conclusions must remain
   distinguishable.
7. Bounded collection: evidence collection must obey resource limits.
8. Explicit uncertainty: unavailable or incomplete evidence must be
   represented honestly.
9. Independent verification: evidence references should permit
   verification without trusting the report alone.
10. Determinism: canonical evidence representations should be stable.

## 3. Evidence categories

The initial evidence categories are:

| Category | Description |
|---|---|
| ArchiveStructure | Archive structure and entry metadata |
| Manifest | Manifest parsing and validation results |
| Integrity | Digest calculations and comparisons |
| Signature | Cryptographic signature verification |
| Trust | Trust-store and signer evaluation |
| Provenance | Provenance records and validation results |
| Policy | Effective policy and rule evaluation |
| Resource | Resource measurements and limit events |
| PathSecurity | Archive path validation |
| Audit | Audit records and checkpoint verification |
| Reproducibility | Reproducibility comparison evidence |
| Execution | Verification execution context |

Categories should use stable identifiers.

Implementations may add new categories through versioned schema
extensions.

## 4. Evidence record

An evidence record should contain:

| Field | Type | Required | Description |
|---|---|---|---|
| evidence_id | string | Yes | Unique evidence identifier |
| schema_version | string | Yes | Evidence schema version |
| category | string | Yes | Evidence category |
| evidence_type | string | Yes | Specific evidence type |
| source | object | Yes | Origin of the evidence |
| collected_at | string | Yes | Collection timestamp |
| execution_id | string | Yes | Verification execution identifier |
| subject | object | No | Object to which evidence relates |
| payload_digest | string | Conditional | Digest of evidence payload |
| payload_size | integer | Conditional | Payload size |
| payload_reference | object | No | External evidence location |
| collection_status | string | Yes | Evidence collection status |
| limitations | array | No | Known limitations |

Evidence identifiers must be unique within the report or evidence
collection namespace.

Timestamps should use RFC 3339 with an explicit UTC offset.

## 5. Evidence source

The source object should identify where the evidence originated.

Possible source types include:

- `Archive`
- `Manifest`
- `VerificationEngine`
- `TrustStore`
- `Policy`
- `ExternalReference`
- `ExecutionEnvironment`
- `UserSupplied`

Recommended source fields:

- `source_type`
- `source_id`
- `source_version`
- `source_digest`
- `source_description`

Source metadata must not be interpreted as proof of authenticity.

For example, a source labelled `TrustedStore` is not trustworthy merely
because the label appears in an evidence record. Trust must be established
through authenticated configuration or another verifiable mechanism.

## 6. Evidence payload

An evidence payload contains the information needed to support or
reproduce a verification observation.

Examples include:

- Canonical manifest representations.
- Computed digest values.
- Signature verification metadata.
- Policy evaluation results.
- Path validation results.
- Resource-limit observations.
- Provenance validation summaries.

Payloads should be structured and typed.

Raw archive contents should not normally be copied into evidence records.

Large payloads should be stored as separate artifacts and referenced by
content digest.

Payload serialization should follow the canonicalization rules in
`canonicalization.md` whenever deterministic digesting is required.

## 7. Evidence integrity

Evidence artifacts should be protected against undetected modification.

The recommended integrity mechanism is a cryptographic digest over the
canonical evidence representation or exact stored payload bytes.

The record should identify:

- Digest algorithm.
- Digest value.
- Payload representation.
- Canonicalization version, where applicable.

A digest establishes content identity relative to the calculated value.
It does not independently establish who created the evidence.

Evidence authenticity requires an authenticated source, trusted
signature, or another documented trust mechanism.

Digest algorithms must comply with `digest-format.md`.

## 8. Evidence references

Verification reports should reference evidence by stable identifiers.

A reference should contain:

- `evidence_id`
- `category`
- `evidence_digest`, when available

References must resolve to an evidence record within the report or an
explicitly identified evidence collection.

An unresolved reference must be reported as an evidence consistency
failure.

A reference must not silently resolve to a different artifact merely
because the original artifact is unavailable.

## 9. Check-to-evidence relationships

Each verification check may reference one or more evidence records.

Examples:

| Check | Supporting evidence |
|---|---|
| Manifest validation | Parsed manifest and validation result |
| Content integrity | Declared and computed digests |
| Signature verification | Signature metadata and verifier result |
| Signer trust | Trust-store snapshot and trust decision |
| Path validation | Entry path observations and validation findings |
| Resource enforcement | Configured limit and measured usage |
| Provenance verification | Provenance records and validation results |

A passed check should have enough evidence to explain what was actually
verified.

When evidence collection is optional, a policy may permit a check to
complete without retaining a full payload. The report must still state
what evidence was retained and what was omitted.

## 10. Evidence-to-finding relationships

A finding should reference the evidence supporting its detection.

A finding may have:

- One direct evidence reference.
- Multiple supporting references.
- No evidence reference when the finding describes an execution failure
  for which evidence could not be collected.

A missing evidence reference must not automatically invalidate every
finding. Its meaning depends on the finding type and effective policy.

Findings should preserve stable codes and identifiers.

## 11. Evidence collection status

The proposed collection states are:

- `Collected`
- `PartiallyCollected`
- `Unavailable`
- `Rejected`
- `NotRequested`
- `Failed`

Their meanings are:

| State | Meaning |
|---|---|
| Collected | Required evidence was collected |
| PartiallyCollected | Some evidence was collected, but the collection is incomplete |
| Unavailable | The source or evidence could not be accessed |
| Rejected | Evidence failed validation or trust requirements |
| NotRequested | Policy did not request this evidence |
| Failed | Evidence collection encountered an execution failure |

Collection status is independent of the verification check state.

For example, a signature check may fail while its evidence is
successfully collected.

## 12. Integrity evidence

Integrity evidence should record:

- Archive entry identifier or path.
- Digest algorithm.
- Declared digest.
- Computed digest.
- Comparison outcome.
- Expected digest source.
- Whether the expected value is trusted.

A digest mismatch must be preserved as evidence even when policy
immediately rejects the archive.

A successful comparison does not prove that the expected digest came
from an authentic source.

## 13. Signature evidence

Signature evidence should record:

- Signature identifier.
- Signature algorithm.
- Public-key identifier.
- Public-key fingerprint.
- Signed representation identifier.
- Cryptographic verification result.
- Verification implementation identity.
- Verification timestamp.
- Error or limitation codes.

The evidence model must distinguish:

1. Signature parsing.
2. Cryptographic verification.
3. Public-key identification.
4. Signer trust evaluation.
5. Revocation evaluation.
6. Expiration evaluation.

Private keys and secret signing material must never be retained.

## 14. Trust evidence

Trust evidence should identify the trust information used during
verification.

Possible information includes:

- Trust-store identifier.
- Trust-store version.
- Trusted key fingerprint.
- Trust decision.
- Revocation source.
- Revocation observation time.
- Expiration evaluation.
- Trust-policy identifier.

Trust evidence must not expose private trust-store credentials.

If revocation information is unavailable, the evidence must record
that limitation rather than claiming that the key is not revoked.

## 15. Provenance evidence

Provenance evidence should identify:

- Provenance schema.
- Record identifier.
- Subject artifact.
- Referenced artifact digests.
- Producer identity, where available.
- Record authentication result.
- Chain validation result.
- Missing or unavailable references.

A provenance record's existence does not prove its authenticity.

An authenticated provenance record does not automatically prove that
the underlying scientific result is correct.

## 16. Resource evidence

Resource evidence should distinguish:

- Configured limits.
- Declared archive values.
- Measured execution values.
- Measurement method.
- Measurement availability.
- Limit violation observations.

Examples include input bytes, expanded bytes, entry count, elapsed
time, and measured peak memory.

The source and semantics of each measurement should be documented.

Unavailable measurements must not be represented as zero.

## 17. Evidence storage

Implementations may support:

1. Inline evidence embedded in the verification report.
2. External evidence artifacts.
3. Content-addressed evidence storage.
4. Append-only evidence collections.
5. Authenticated evidence bundles.

Storage design must account for:

- Access control.
- Integrity protection.
- Retention.
- Confidentiality.
- Deletion policy.
- Backup and recovery.
- Storage exhaustion.
- Evidence availability.

External storage references must identify their expected content digest
where practical.

A report must not imply that an external artifact is available merely
because its reference was recorded.

## 18. Evidence ordering and determinism

Evidence records should have deterministic ordering.

Recommended ordering:

1. Category.
2. Evidence type.
3. Evidence identifier.

References should be ordered by evidence identifier.

Payload canonicalization must follow the applicable canonicalization
specification.

Execution-specific timestamps and generated identifiers may differ
between otherwise equivalent executions.

## 19. Evidence confidentiality

Evidence collection must minimize sensitive information.

Implementations must not collect or expose:

- Private cryptographic keys.
- Authentication tokens.
- Passwords.
- Unredacted credentials.
- Unnecessary personal information.
- Unnecessary absolute filesystem paths.
- Unbounded raw archive content.

Environment evidence should use an explicit allowlist.

Sensitive values should be excluded or transformed through a documented
redaction mechanism.

Redaction must not be misrepresented as original source evidence.

## 20. Evidence size and resource controls

Evidence collection itself must be resource-bounded.

Recommended controls include:

- Maximum evidence record count.
- Maximum inline payload size.
- Maximum external artifact size.
- Maximum total evidence bytes.
- Maximum string length.
- Maximum nesting depth.
- Maximum collection duration.

When a limit is reached, collection status must reflect truncation or
partial collection.

A limit violation must not be hidden by silently omitting records.

## 21. Evidence verification

An evidence validator should verify:

1. Required identity fields.
2. Supported schema version.
3. Valid category and evidence type.
4. Valid timestamps.
5. Valid collection status.
6. Valid payload size.
7. Digest syntax and algorithm support.
8. Payload digest consistency.
9. Source metadata structure.
10. Reference resolution.
11. Check and finding relationships.
12. Resource bounds.
13. Canonicalization requirements, where applicable.

Evidence structural validation is separate from source authenticity
verification.

A structurally valid evidence record may still originate from an
untrusted source.

## 22. Evidence lifecycle

The evidence lifecycle should include:

1. Creation.
2. Collection.
3. Validation.
4. Digest calculation.
5. Reference registration.
6. Storage.
7. Retrieval.
8. Independent verification.
9. Retention or archival.
10. Expiration or deletion.

Lifecycle transitions should be auditable where the evidence is used
in a high-assurance workflow.

Changes to stored evidence must create a new content identity rather
than silently replacing previously referenced evidence.

## 23. Testing requirements

The implementation should include tests for:

- Valid evidence records.
- Missing required fields.
- Duplicate evidence identifiers.
- Invalid timestamps.
- Invalid payload digests.
- Payload modification.
- Unresolved references.
- Missing check references.
- Invalid collection states.
- Partial collection.
- Evidence truncation.
- Resource-limit enforcement.
- Sensitive-data redaction.
- Deterministic canonical serialization.
- External evidence unavailability.
- Signature and trust evidence separation.

Property-based tests should generate evidence records with varying
categories, references, and payload sizes.

Fuzz tests should target evidence parsing, canonicalization, and
reference resolution.

## 24. Acceptance criteria

A conforming evidence implementation must:

1. Assign stable identifiers to evidence records.
2. Identify evidence sources and collection context.
3. Support integrity-protected evidence payloads.
4. Link evidence to checks and findings.
5. Distinguish collection status from verification outcome.
6. Distinguish integrity from authenticity.
7. Represent unavailable evidence explicitly.
8. Enforce evidence resource limits.
9. Protect sensitive information.
10. Validate evidence references.
11. Support deterministic evidence serialization.
12. Preserve enough information to audit verification decisions.

## 25. Relationship to other specifications

This document complements:

- `archive-verification-report.md`
- `archive-verification-policy.md`
- `archive-validation-states.md`
- `canonicalization.md`
- `digest-format.md`
- `archive-manifest-schema.md`
- `archive-resource-limits.md`
- `threat-model.md`

The report records verification conclusions, the policy defines
verification requirements, and this specification defines the evidence
supporting the conclusions.

## 26. Implementation status

This specification defines a proposed evidence contract.

Implementation work must separately establish:

- Rust evidence data structures.
- Evidence serialization and validation.
- Content digest calculation.
- Evidence reference resolution.
- Check and finding integration.
- Evidence storage and retrieval.
- Redaction and confidentiality controls.
- Resource-limit enforcement.
- Independent verification tests.

Documentation alone does not establish that evidence is collected,
authenticated, retained, or independently verifiable.
