# Trust Equivocation Evidence

**Specification ID:** VERITAS-TRUST-EQUIVOCATION-001
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Evidence representation and verification for conflicting authenticated trust statements.

## 1. Purpose

This specification defines a structured model for detecting and documenting cryptographic equivocation in VERITAS-RS trust systems.

Equivocation occurs when the same signing authority authenticates incompatible statements for the same logical position, operation, or commitment context.

The specification aims to:

- Define the evidence required to investigate equivocation.
- Distinguish cryptographic proof from suspicion.
- Bind evidence to a signer and trust domain.
- Preserve original signed statements.
- Verify signatures and statement compatibility.
- Support reproducible investigations.
- Prevent unsupported accusations of malicious behavior.
- Produce auditable evidence reports.

This specification defines a proposed evidence model. It does not claim that automated equivocation detection is currently implemented.

## 2. Scope

The specification covers:

- Equivocation terminology.
- Evidence requirements.
- Statement identity.
- Signature verification.
- Conflict comparison.
- Evidence preservation.
- Classification.
- Investigation reports.
- Historical key status.
- Resolution and audit.

It does not define a consensus protocol, legal attribution procedure, or mechanism for determining human intent.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

Implementations MUST document deviations from mandatory requirements.

## 4. Definitions

### 4.1 Statement

A statement is a canonical, authenticated assertion made by an authorized signing identity.

### 4.2 Signer

A signer is the cryptographic key or identity that produced the signature.

### 4.3 Equivocation

Equivocation is the production or presentation of incompatible authenticated statements for the same logical context.

### 4.4 Evidence pair

An evidence pair consists of two independently authenticated statements that are claimed to conflict.

### 4.5 Logical position

A logical position identifies the context in which only one compatible statement is expected.

Examples include a trust-domain sequence number, checkpoint position, or unique update identifier.

### 4.6 Cryptographic proof

Cryptographic proof is validated evidence demonstrating that the same signing key authenticated incompatible statements under the specified verification rules.

### 4.7 Attribution

Attribution is the identification of the entity or process responsible for the signing operation.

A valid signature identifies a signing key; it does not independently establish who controlled that key at signing time.

## 5. Security principles

A conforming implementation SHOULD:

1. Preserve original signed statements.
2. Verify each signature independently.
3. Verify signer identity and key fingerprint.
4. Establish that both statements refer to the same logical context.
5. Establish that their contents are incompatible.
6. Record the applicable signing and authorization context.
7. Distinguish suspected from confirmed equivocation.
8. Preserve historical key-status evidence.
9. Produce deterministic verification results.
10. Avoid unsupported claims about intent.

## 6. Evidence requirements

An evidence pair SHOULD contain:

- First signed statement.
- Second signed statement.
- Canonical statement digests.
- Signature envelopes.
- Public-key fingerprints.
- Signing algorithm identifiers.
- Trust-domain identifier.
- Logical position identifier.
- Statement type.
- Signature verification results.
- Authorization evidence.
- Relevant checkpoint references.
- Observation metadata.

Both original statements MUST be preserved without modification.

A normalized representation MAY be generated for analysis, but MUST NOT replace the original signed bytes.

## 7. Statement identity

Each statement MUST identify its logical context.

The context SHOULD include:

- Statement type.
- Trust-domain identifier.
- Subject identifier.
- Sequence or logical position.
- Protocol version.
- Canonicalization profile.
- Domain-separation identifier.

Two statements MUST NOT be classified as equivocation merely because they have different payloads.

The detector MUST establish that both statements occupy a context in which incompatible values are prohibited.

## 8. Domain separation

Signed statements MUST use domain separation.

The signature input SHOULD bind:

- Protocol identifier.
- Statement type.
- Protocol version.
- Trust-domain identifier.
- Logical position.
- Canonical payload digest.

This prevents signatures created for unrelated protocols or object types from being interpreted as equivalent statements.

The exact signature input MUST be defined by the applicable signature-format specification.

## 9. Signature verification

Each statement MUST be verified independently.

Verification SHOULD establish:

1. The signature envelope is structurally valid.
2. The declared algorithm is supported.
3. The public key is available.
4. The signature matches the canonical signed content.
5. The fingerprint matches the public key.
6. The signature context is valid.
7. The signer was authorized for the statement type.
8. Historical key status can be evaluated.

A failed signature MUST NOT contribute to confirmed cryptographic equivocation.

A statement with an unavailable key or incomplete verification context MUST be classified as incomplete.

## 10. Signer identity matching

Two statements may be attributed to the same signing identity when their validated public keys have the same canonical fingerprint.

Aliases and display names MUST NOT be sufficient to establish signer identity.

Key rotation MUST be considered.

Two different keys controlled by the same organization do not automatically constitute cryptographic equivocation by the same key.

A separate governance or organizational investigation MAY establish broader responsibility.

## 11. Conflict comparison

The detector SHOULD compare statements using:

- Trust-domain identifier.
- Statement type.
- Logical position.
- Subject identifier.
- Signer fingerprint.
- Canonical payload.
- Parent checkpoint reference.
- Declared sequence number.
- Applicable protocol version.

A conflict exists when both statements are validly authenticated but make mutually incompatible assertions within the same logical context.

Compatibility rules MUST be explicitly defined for each statement type.

## 12. Equivocation classifications

A proposed classification is:

| Classification | Meaning |
|---|---|
| NOT_EQUIVOCATION | Statements are compatible or occupy different contexts |
| POSSIBLE_EQUIVOCATION | A conflict is observed but authentication is incomplete |
| SUSPECTED_EQUIVOCATION | Evidence indicates a likely conflict but a required condition remains unverified |
| CONFIRMED_EQUIVOCATION | Both statements are validly authenticated by the same key and are incompatible |
| INVALID_EVIDENCE | Evidence fails required structural or cryptographic validation |
| INCOMPLETE | Required keys, ancestry, or context are unavailable |

The classification MUST include supporting evidence and validation findings.

## 13. Evidence validation procedure

A proposed validation procedure is:

1. Parse both evidence records.
2. Validate their schemas.
3. Enforce resource limits.
4. Preserve the original bytes.
5. Identify the signing keys.
6. Validate public-key fingerprints.
7. Verify both signatures.
8. Validate statement types.
9. Compare trust-domain identifiers.
10. Compare logical positions.
11. Verify authorization context.
12. Evaluate historical key status.
13. Apply statement-specific compatibility rules.
14. Produce the classification.
15. Calculate the report digest.
16. Record an audit event.

A validation failure MUST NOT be silently ignored.

## 14. Historical key status

The detector SHOULD evaluate whether the signing key was:

- Active.
- Expired.
- Revoked.
- Compromised.
- Retired.
- Unknown.

The status MUST be evaluated using the relevant historical evidence and policy.

A key that is currently revoked may still have produced a valid historical signature.

Conversely, a valid mathematical signature does not prove that the signer was authorized at the relevant time.

Historical uncertainty MUST be reflected in the report.

## 15. Compromised keys

A compromised key may be used to generate multiple valid signatures.

The detector SHOULD distinguish:

- Proven use of the same key for incompatible statements.
- Suspected unauthorized use.
- Known key compromise.
- Unknown key-control circumstances.

Confirmed cryptographic equivocation does not independently establish which operator, process, or person produced the statements.

## 16. Timestamp handling

Timestamps MAY support investigation but MUST NOT independently establish statement ordering or intent.

A detector SHOULD distinguish:

- Claimed signing time.
- Trusted timestamp evidence.
- First observation time.
- Verification time.
- Investigation time.

If trusted time evidence is unavailable, the report MUST state that limitation.

## 17. Evidence preservation

Evidence SHOULD be stored using content-addressed identifiers.

The evidence record SHOULD include:

- Original byte length.
- Original content digest.
- Digest algorithm.
- Acquisition source.
- Acquisition time.
- Validation status.
- Retention classification.

Evidence MUST NOT be silently overwritten.

Any redaction MUST produce a separate derived artifact and preserve the original evidence where retention policy requires it.

## 18. Evidence chain

An investigation MAY reference a chain of related evidence.

References SHOULD be immutable and content-addressed.

A derived conclusion MUST identify its source evidence.

An investigation MUST distinguish original statements from:

- Normalized statements.
- Extracted metadata.
- Derived compatibility results.
- Human annotations.
- Resolution decisions.

## 19. Proposed evidence record

A proposed logical record contains:

- Schema version.
- Evidence identifier.
- Investigation identifier.
- Trust-domain identifier.
- Statement type.
- Logical position.
- Signer fingerprint.
- First statement reference.
- Second statement reference.
- Signature validation results.
- Authorization validation results.
- Compatibility result.
- Classification.
- Creation time.
- Evidence references.
- Report digest.

The record MUST NOT include private key material.

## 20. Illustrative JSON example

The following JSON is illustrative and is not a finalized wire format.

    {
      "schema_version": "1.0",
      "evidence_id": "equivocation-evidence-001",
      "investigation_id": "investigation-001",
      "trust_domain_id": "td-example-001",
      "statement_type": "TRUST_CHECKPOINT",
      "logical_position": {
        "sequence": 42
      },
      "signer": {
        "fingerprint": "sha256:example-fingerprint"
      },
      "statements": [
        {
          "statement_id": "statement-a",
          "content_digest": "digest-a",
          "signature_status": "valid"
        },
        {
          "statement_id": "statement-b",
          "content_digest": "digest-b",
          "signature_status": "valid"
        }
      ],
      "compatibility": "incompatible",
      "classification": "CONFIRMED_EQUIVOCATION",
      "evidence_status": "preserved"
    }

Production implementations MUST define canonical encoding and signature coverage for all fields that influence the evidence conclusion.

## 21. Investigation lifecycle

A proposed lifecycle is:

1. DETECTED
2. EVIDENCE_COLLECTED
3. STRUCTURALLY_VALIDATED
4. SIGNATURES_VERIFIED
5. CONTEXT_VERIFIED
6. COMPATIBILITY_EVALUATED
7. CLASSIFIED
8. UNDER_REVIEW
9. RESOLVED
10. ARCHIVED

Every transition SHOULD be auditable.

A resolved investigation MUST remain available for historical review.

## 22. Resolution requirements

A resolution SHOULD identify:

- Investigation identifier.
- Confirmed statements.
- Affected signer fingerprint.
- Affected trust domain.
- Relevant policy.
- Key lifecycle implications.
- Revocation implications.
- Affected checkpoints.
- Authorized resolution authority.
- Resolution rationale.
- Resolution timestamp.
- Follow-up actions.

A resolution MUST NOT alter the original evidence.

Resolution MAY result in:

- Signer suspension.
- Key revocation.
- Trust-anchor removal.
- Checkpoint replacement through an authorized procedure.
- Additional monitoring.
- No action when evidence is insufficient.

These actions require separate authorization and MUST be recorded.

## 23. Interaction with trust evaluation

A trust evaluator SHOULD consider confirmed equivocation affecting a required authority as a security-critical condition.

Depending on policy, the result SHOULD be rejected or indeterminate.

The evaluator MUST NOT treat the absence of an equivocation report as proof that equivocation has never occurred.

A trust decision SHOULD reference the evidence status and investigation identifier when applicable.

## 24. Interaction with fork detection

Fork detection identifies divergent histories.

Equivocation evidence can provide stronger proof that one signing identity authenticated incompatible statements.

A fork MAY exist without proven equivocation.

Equivocation MAY be established before all replicas have discovered the resulting fork.

The two classifications MUST remain distinct.

## 25. Audit requirements

The system SHOULD record:

- Evidence received.
- Original content preserved.
- Signature verification completed.
- Fingerprint validation completed.
- Logical context established.
- Compatibility evaluated.
- Equivocation suspected.
- Equivocation confirmed.
- Investigation classified.
- Resolution approved.
- Key lifecycle action performed.

Audit events SHOULD reference immutable evidence identifiers.

## 26. Privacy and access control

Equivocation evidence may reveal confidential trust relationships and internal system operations.

Access MUST be controlled by policy.

Implementations SHOULD avoid disclosing:

- Private keys.
- Secret credentials.
- Confidential artifact contents.
- Unnecessary personal information.
- Sensitive operational metadata.

Public reports SHOULD use stable pseudonymous identifiers where appropriate.

## 27. Resource limits

Implementations MUST define limits for:

- Evidence record size.
- Number of statements per investigation.
- Signature verification count.
- Maximum public-key size.
- Maximum ancestry depth.
- Evidence retention.
- Concurrent investigations.
- Report size.
- Verification duration.

Exceeding a limit MUST produce an explicit incomplete or rejected result.

## 28. Error categories

Proposed error categories include:

- EQUIVOCATION_INVALID_SCHEMA
- EQUIVOCATION_INVALID_SIGNATURE
- EQUIVOCATION_FINGERPRINT_MISMATCH
- EQUIVOCATION_SIGNER_MISMATCH
- EQUIVOCATION_CONTEXT_MISMATCH
- EQUIVOCATION_POSITION_MISMATCH
- EQUIVOCATION_COMPATIBLE_STATEMENTS
- EQUIVOCATION_AUTHORIZATION_UNKNOWN
- EQUIVOCATION_HISTORICAL_STATUS_UNKNOWN
- EQUIVOCATION_EVIDENCE_MISSING
- EQUIVOCATION_RESOURCE_LIMIT
- EQUIVOCATION_INVALID_REPORT

Errors SHOULD identify the failed verification stage without exposing protected information.

## 29. Testing and acceptance criteria

A conforming implementation SHOULD test:

1. Two identical statements are not classified as equivocation.
2. Compatible statements are not classified as equivocation.
3. Different logical positions are not conflated.
4. Different trust domains are not conflated.
5. Invalid signatures cannot establish confirmed equivocation.
6. Different signer fingerprints cannot establish same-key equivocation.
7. Valid incompatible statements from the same key are detected.
8. Public-key fingerprint mismatches are rejected.
9. Unauthorized statements are distinguished from authorized statements.
10. Historical key uncertainty is represented.
11. Compromised-key context is preserved.
12. Original evidence remains unchanged.
13. Derived reports identify their source evidence.
14. Classification is deterministic for identical validated inputs.
15. Unauthorized resolution is rejected.
16. Resource limits are enforced.
17. Audit records are complete.
18. Fork and equivocation classifications remain distinct.

## 30. Security limitations

This specification does not guarantee:

- Discovery of statements that are never observed.
- Trusted timestamps.
- Identification of the human operator behind a key.
- Proof of malicious intent.
- Protection against all key-compromise scenarios.
- Distributed consensus.
- Global detection across disconnected replicas.

Evidence quality depends on signature validity, key identity, canonicalization, context binding, and preservation.

## 31. Implementation status

This document defines a proposed equivocation evidence model.

It does not claim that VERITAS-RS currently implements:

- Automated equivocation monitoring.
- Cross-replica evidence collection.
- Complete historical key attribution.
- Automatic signer suspension.
- Distributed incident response.

These capabilities MUST be implemented and tested before being advertised as supported.

## 32. Related specifications

- `trust-fork-detection.md`
- `trust-consistency-model.md`
- `trust-replica-synchronization.md`
- `trust-checkpoint-format.md`
- `trust-history-verification.md`
- `trust-evaluation.md`
- `trust-evidence-format.md`
- `trust-policy-format.md`
- `key-identifiers-and-fingerprints.md`
- `key-lifecycle.md`
- `revocation-format.md`
- `signature-format.md`
- `canonicalization.md`
- `digest-format.md`
