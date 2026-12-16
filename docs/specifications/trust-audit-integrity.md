# Trust Audit Integrity

**Specification ID:** VERITAS-TRUST-AUDIT-001
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Integrity, continuity, verification, accountability, and retention of trust-related audit records.

## 1. Purpose

This specification defines a proposed model for trustworthy audit records across VERITAS-RS trust infrastructure.

The objectives are to:

- Preserve an accountable history of trust-related operations.
- Detect unauthorized modification of audit records.
- Detect missing, duplicated, reordered, or conflicting events.
- Bind audit events to relevant trust-state transitions.
- Support independent audit verification.
- Preserve evidence needed for incident investigation.
- Support reproducible reconstruction of security decisions.

This specification does not claim that every described capability is implemented.

## 2. Scope

The specification covers audit events associated with:

- Trust-store creation and modification.
- Key registration, activation, rotation, and revocation.
- Delegation creation and termination.
- Trust-policy updates.
- Checkpoint creation and verification.
- Replica synchronization.
- Fork and equivocation detection.
- Trust evaluation.
- Recovery operations.
- Incident response.
- Administrative authorization.
- Evidence creation and access.

It does not prescribe a complete organizational logging platform.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

Implementations MUST document deviations from mandatory requirements.

## 4. Audit integrity principles

### 4.1 Append-oriented history

Security-relevant audit events SHOULD be append-only.

Corrections SHOULD be represented by additional events rather than silent modification of existing records.

### 4.2 Verifiable ordering

Audit histories MUST provide an explicit ordering mechanism.

Wall-clock timestamps alone MUST NOT establish event order.

### 4.3 Cryptographic integrity

Audit events SHOULD be bound to cryptographic digests.

A digest alone MUST NOT be interpreted as proof of authorship.

### 4.4 Explicit identity

Events SHOULD identify the actor or process responsible for an operation.

Unknown identity MUST be represented explicitly.

### 4.5 Independent verification

A verifier SHOULD be able to validate audit integrity without trusting the storage provider.

### 4.6 Bounded claims

An audit record MUST distinguish observed facts from claims made by an event producer.

## 5. Audit event model

An audit event is a structured record describing an operation, observation, decision, or state transition.

A proposed event contains:

- Schema version.
- Event identifier.
- Trust-domain identifier.
- Sequence number.
- Event type.
- Event timestamp.
- Actor identity.
- Operation identifier.
- Object references.
- Previous-event digest.
- Event payload.
- Event digest.
- Optional authentication evidence.

The exact wire format remains subject to implementation and interoperability testing.

## 6. Event categories

The following categories are proposed:

| Category | Description |
|---|---|
| KEY_LIFECYCLE | Key registration, activation, rotation, expiry, or revocation |
| TRUST_STORE | Trust-store creation, modification, or validation |
| POLICY | Policy creation, modification, activation, or retirement |
| DELEGATION | Delegation issuance, validation, or termination |
| CHECKPOINT | Checkpoint creation, publication, or verification |
| REPLICATION | Replica discovery, synchronization, or conflict |
| EVALUATION | Trust evaluation and resulting decision |
| RECOVERY | Trust-state reconstruction and restoration |
| INCIDENT | Incident detection, classification, and response |
| EVIDENCE | Evidence creation, verification, or access |
| ADMINISTRATION | Authorized administrative operations |

Implementations MAY introduce additional categories.

## 7. Event identifiers

Each event MUST have a unique identifier within its declared namespace.

Event identifiers SHOULD be collision-resistant.

An event identifier MUST NOT be used as a substitute for event integrity verification.

Duplicate identifiers with different event content MUST be treated as a security-relevant conflict.

## 8. Sequence and ordering

Each audit stream MUST define a monotonically increasing sequence number.

The sequence number MUST be scoped to a documented stream identity.

A verifier MUST detect:

- Duplicate sequence numbers.
- Unexpected sequence gaps.
- Reordered events.
- Conflicting events at the same position.
- Invalid predecessor references.

A missing event MAY be explainable by an explicitly documented retention or export policy.

Such an explanation MUST NOT silently convert an unverifiable history into a fully verified history.

## 9. Timestamp semantics

Timestamps SHOULD use UTC and an unambiguous machine-readable representation.

An event SHOULD include:

- Event creation time.
- Observation time, when different.
- Timestamp source.
- Clock uncertainty, when available.

A timestamp MUST NOT be treated as cryptographic proof of when an event occurred.

Clock skew, delayed delivery, and offline operation MUST be considered.

Logical sequence information MUST remain independently verifiable.

## 10. Canonical event representation

Audit event digests MUST be calculated from a defined canonical representation.

Canonicalization MUST define:

- Character encoding.
- Object-member ordering.
- Number representation.
- String escaping.
- Null handling.
- Duplicate-key behavior.
- Schema versioning.
- Domain separation.

Implementations MUST reject ambiguous representations.

The canonicalization profile SHOULD be aligned with the project's canonicalization specification.

## 11. Event digest

The event digest SHOULD bind:

- Domain identifier.
- Schema version.
- Stream identifier.
- Sequence number.
- Event identifier.
- Previous-event digest.
- Canonical event payload.

The digest construction MUST be domain-separated.

A digest MUST NOT be considered an authentication mechanism.

The selected digest algorithm MUST be recorded or unambiguously determined by the applicable profile.

## 12. Hash-chain construction

An audit stream MAY use a hash chain.

A conceptual construction is:

    H_0 = H(domain || stream_id || initial_state)

    H_i = H(
        domain
        || stream_id
        || sequence_i
        || H_(i-1)
        || canonical_event_i
    )

The actual byte encoding MUST be unambiguous and length-delimited.

An implementation MUST define genesis-state semantics.

A valid hash chain demonstrates consistency relative to its starting state and cryptographic assumptions.

It does not independently prove that all real-world operations were recorded.

## 13. Event authentication

Where stronger attribution is required, events SHOULD be authenticated.

Authentication MAY use:

- Digital signatures.
- Authenticated service identities.
- Hardware-backed signing.
- Independently verifiable authorization records.

Authentication evidence SHOULD identify:

- Signing key identifier.
- Key fingerprint.
- Signature algorithm.
- Signed event digest.
- Applicable trust policy.
- Verification result.

A valid signature proves control of a signing key under the cryptographic assumptions.

It does not automatically prove the identity or intent of a human operator.

## 14. Actor identity

An actor SHOULD be represented by a stable identity reference.

Possible actor classes include:

- Human operator.
- Automated service.
- Replica.
- Administrative authority.
- External verifier.
- Unknown actor.

Human identity SHOULD NOT be inferred from a service credential alone.

Impersonation and delegated authorization MUST be considered during investigation.

## 15. Authorization evidence

For privileged operations, audit events SHOULD reference the authorization decision.

Authorization evidence SHOULD include:

- Policy identifier.
- Policy version or digest.
- Principal identity.
- Requested operation.
- Target object.
- Decision.
- Relevant constraints.
- Authorization time.
- Evidence reference.

Sensitive authorization data MUST be protected.

## 16. State-transition binding

A security-sensitive state transition SHOULD be bound to an audit event.

The record SHOULD identify:

- Previous state digest.
- Resulting state digest.
- Operation identifier.
- Authorization evidence.
- Affected object identifiers.
- Validation outcome.

Where an operation changes a trust store, its audit record SHOULD be committed consistently with the corresponding state transition.

An implementation MUST define behavior for interrupted or partially committed operations.

## 17. Checkpoints

Audit streams SHOULD support signed or otherwise authenticated checkpoints.

A checkpoint SHOULD contain:

- Stream identifier.
- Sequence number.
- Current chain digest.
- Previous checkpoint reference.
- Creation time.
- Authentication evidence.

Checkpoints SHOULD be distributed independently where the threat model requires resistance to storage rollback.

A checkpoint MUST NOT be treated as proof that all preceding events were truthful or complete.

## 18. Checkpoint verification

Verification SHOULD validate:

1. Checkpoint structure.
2. Stream identity.
3. Sequence semantics.
4. Digest format.
5. Signature validity, when required.
6. Signer authorization.
7. Previous checkpoint linkage.
8. Consistency with available events.
9. Rollback and fork indicators.

A checkpoint with insufficient history evidence MUST be classified as incomplete rather than automatically accepted.

## 19. Audit verification states

A proposed verification result model is:

| State | Meaning |
|---|---|
| VERIFIED | Available evidence satisfies the required verification policy |
| INVALID | A mandatory integrity or authenticity check failed |
| INCOMPLETE | Required events or evidence are unavailable |
| CONFLICTED | Incompatible histories or statements exist |
| STALE | Evidence does not satisfy freshness requirements |
| NOT_EVALUATED | Verification has not been performed |

Implementations SHOULD preserve individual check results.

## 20. Missing and conflicting events

A verifier MUST distinguish:

- A missing event.
- A delayed event.
- A deliberately removed event.
- An unavailable storage segment.
- A conflicting event.
- An event excluded by a documented retention rule.

A sequence gap MUST NOT be silently repaired by inventing an event.

Conflicting events MUST be preserved as separate evidence.

## 21. Replica audit streams

Replicas MAY maintain independent audit streams.

A synchronization operation SHOULD record:

- Local stream identity.
- Remote stream identity.
- Advertised checkpoint.
- Received checkpoint.
- Verified history range.
- Conflict findings.
- Synchronization result.
- Authorization evidence.

Replica synchronization MUST NOT silently overwrite conflicting audit history.

Independent streams MAY be related through explicit synchronization events.

## 22. Audit retention

Retention policy SHOULD define:

- Retention period.
- Storage class.
- Integrity verification frequency.
- Export requirements.
- Deletion authorization.
- Privacy classification.
- Legal or contractual retention constraints.

Deletion MUST be distinguishable from an integrity failure when retention policy permits deletion.

Retention policy MUST NOT be used to conceal a known security incident.

## 23. Evidence preservation

Audit records relevant to an incident SHOULD be preserved independently from the affected trust component.

Preserved evidence SHOULD include:

- Original event bytes.
- Canonical event representation.
- Event digest.
- Signature material.
- Checkpoints.
- Verification results.
- Acquisition metadata.
- Chain-of-custody records.

Evidence preservation SHOULD avoid modifying the original event.

Derived analysis MUST be stored separately.

## 24. Privacy and data minimization

Audit records MUST NOT unnecessarily contain:

- Private keys.
- Authentication secrets.
- Passwords.
- Session tokens.
- Unnecessary personal data.
- Unredacted confidential payloads.

Sensitive data SHOULD be represented by controlled references where possible.

Redaction MUST preserve the ability to distinguish the original record from a redacted derivative.

Access to sensitive audit data SHOULD be authorized and logged.

## 25. Audit storage security

Audit storage SHOULD provide:

- Access control.
- Integrity verification.
- Durable writes.
- Backup and recovery.
- Separation of administrative privileges.
- Monitoring of deletion and modification attempts.

Storage administrators SHOULD NOT possess unrestricted authority to alter both audit records and their independent verification anchors.

## 26. Failure behavior

If mandatory audit persistence fails during a security-sensitive operation, the implementation MUST follow an explicit policy.

Possible policies include:

- Fail closed.
- Suspend the operation.
- Enter a restricted state.
- Record a separately protected emergency event.

Emergency behavior MUST NOT silently claim complete audit coverage.

## 27. Incident-response integration

Audit events SHOULD support the incident-response lifecycle.

An incident-related audit event SHOULD reference:

- Incident identifier.
- Response action.
- Responsible actor.
- Authorization.
- Evidence references.
- Outcome.
- Related trust-state transition.

Incident response MUST NOT rewrite the historical audit stream to remove inconvenient evidence.

## 28. Interoperability

Interoperable audit records require explicit definitions for:

- Schema version.
- Canonicalization profile.
- Digest algorithm.
- Domain separation.
- Event identity.
- Stream identity.
- Sequence semantics.
- Timestamp format.
- Signature envelope.
- Error classification.

Unknown mandatory fields or unsupported schema versions MUST NOT be silently ignored.

## 29. Resource limits

Implementations SHOULD enforce configurable limits on:

- Event size.
- Event count.
- Stream length.
- Checkpoint count.
- Evidence references per event.
- Verification depth.
- Signature verification work.
- Storage consumption.
- Import and export size.

Limit exhaustion MUST produce an explicit verification or operational result.

Resource exhaustion MUST NOT be reported as successful verification.

## 30. Testing requirements

A conforming implementation SHOULD test:

1. Valid event-chain verification.
2. Event payload modification.
3. Event deletion.
4. Event insertion.
5. Event reordering.
6. Duplicate sequence numbers.
7. Duplicate identifiers.
8. Invalid predecessor references.
9. Checkpoint rollback.
10. Checkpoint signature failure.
11. Conflicting replica histories.
12. Incomplete history.
13. Invalid canonical encoding.
14. Timestamp uncertainty.
15. Interrupted event persistence.
16. Unauthorized audit modification.
17. Retention-policy behavior.
18. Evidence preservation.
19. Privacy redaction.
20. Resource-limit enforcement.

Tests SHOULD include property-based and adversarial cases.

## 31. Acceptance criteria

An implementation MAY claim conformance to a defined profile only when:

- Its event schema is documented.
- Canonicalization is deterministic.
- Event integrity is independently verifiable.
- Ordering and gap detection are implemented.
- Checkpoint semantics are defined.
- Authentication requirements are enforced.
- Incomplete histories are distinguishable.
- Conflicts are preserved.
- Retention and privacy behavior are documented.
- Relevant adversarial tests pass.

Conformance claims MUST identify the tested profile and software version.

## 32. Limitations

Cryptographic audit integrity does not prove that every real-world operation was recorded.

A compromised event producer may generate misleading events.

A compromised signing key may produce authentic signatures for unauthorized actions.

A single storage provider may conceal data loss unless independent evidence exists.

A hash chain alone does not prevent an attacker from replacing the entire chain and its unprotected checkpoints.

Audit completeness therefore depends on independent checkpoints, access controls, event-source integrity, and operational governance.

## 33. Implementation status

This document defines a proposed specification.

It does not claim that VERITAS-RS currently implements:

- A complete immutable audit database.
- Distributed audit consensus.
- Hardware-backed event signing.
- Independent checkpoint witnesses.
- Automated retention enforcement.
- Complete event-source coverage.
- A production-grade audit administration interface.

These capabilities require implementation, security review, and independent testing.

## 34. Related specifications

- `trust-incident-response.md`
- `trust-recovery-protocol.md`
- `trust-checkpoint-format.md`
- `trust-history-verification.md`
- `trust-consistency-model.md`
- `trust-replica-synchronization.md`
- `trust-fork-detection.md`
- `trust-equivocation-evidence.md`
- `trust-evidence-format.md`
- `trust-store-update-protocol.md`
- `trust-evaluation.md`
- `key-lifecycle.md`
- `revocation-format.md`
- `canonicalization.md`
- `digest-format.md`
- `archive-verification-evidence.md`
