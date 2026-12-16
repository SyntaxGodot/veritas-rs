# VERITAS-RS Trust Store Update Protocol

**Specification ID:** VERITAS-TRUST-UPDATE-001  
**Status:** Proposed  
**Version:** 1.0.0  
**Category:** Trust management and security

## 1. Purpose

This specification defines a secure protocol for applying updates to a
VERITAS-RS trust store.

The protocol aims to provide:

- Authenticated update authorization.
- Integrity-protected update packages.
- Deterministic update processing.
- Atomic application of changes.
- Version and rollback protection.
- Conflict detection.
- Auditable update history.
- Safe recovery after interrupted operations.

A trust store update can change which keys, identities, authorities,
delegations, or revocation records are accepted. Therefore, update
processing is a security-sensitive operation.

## 2. Scope

This specification defines:

1. Update package structure.
2. Update operation types.
3. Authorization requirements.
4. Base-version and sequence checks.
5. Validation and conflict handling.
6. Atomic commit semantics.
7. Rollback protection.
8. Recovery and audit requirements.
9. Distribution and synchronization considerations.
10. Testing and acceptance criteria.

It does not define a network distribution service or a complete trust-store
storage implementation.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are normative.

An implementation claiming conformance MUST document its storage,
authorization, persistence, and rollback-protection guarantees.

## 4. Security principles

A trust-store update MUST satisfy all applicable requirements before
changing active trust state.

The protocol MUST distinguish:

- Package integrity.
- Package authenticity.
- Update authorization.
- Semantic validity.
- Compatibility with the current store.
- Successful durable persistence.

A valid package signature MUST NOT automatically authorize every
operation contained in the package.

An update MUST NOT become active if mandatory validation fails.

## 5. Update package

A logical update package contains:

| Field | Required | Description |
|---|---|---|
| schema_version | Yes | Update package schema version |
| update_id | Yes | Stable update identifier |
| store_id | Yes | Target trust store identifier |
| base_version | Yes | Expected current store version |
| target_version | Yes | Resulting store version |
| sequence_number | Yes | Monotonic update sequence |
| created_at | Yes | Package creation time |
| issued_by | Yes | Claimed update issuer |
| operations | Yes | Ordered update operations |
| content_digest | Yes | Digest of canonical package content |
| signatures | Conditional | Authentication signatures |
| policy_reference | No | Update authorization policy |
| metadata | No | Bounded extension metadata |

The package MUST identify its target store and expected base version.

An update intended for one store MUST NOT be applied to another store
unless an explicit migration procedure authorizes that operation.

## 6. Version semantics

The trust store MUST maintain a version identifier and a monotonic sequence
number.

The base version identifies the exact state against which the update was
constructed.

The target version identifies the state expected after successful
application.

The sequence number MUST increase according to the store's configured
versioning policy.

A receiver MUST reject an update when:

- The store identifier does not match.
- The base version does not match the active version.
- The target version is invalid.
- The sequence number is stale.
- The update violates rollback protection.
- The package schema is unsupported.

An implementation MAY support explicit migration updates, but migration
MUST NOT silently bypass normal authorization or validation.

## 7. Update operation types

The initial operation vocabulary is:

| Operation | Meaning |
|---|---|
| ADD_KEY | Add a key record |
| UPDATE_KEY | Modify permitted key metadata or state |
| RETIRE_KEY | Retire a key |
| REVOKE_KEY | Record key revocation |
| ADD_TRUST_ANCHOR | Add a trust anchor |
| REMOVE_TRUST_ANCHOR | Remove a trust anchor |
| ADD_DELEGATION | Add a delegation record |
| REVOKE_DELEGATION | Revoke a delegation |
| ADD_IDENTITY_BINDING | Add an identity assertion |
| WITHDRAW_IDENTITY_BINDING | Withdraw an identity assertion |
| ADD_EVIDENCE | Add a trust evidence record |
| SUPERSEDE_EVIDENCE | Supersede an existing evidence record |
| UPDATE_POLICY | Change trust policy |
| UPDATE_METADATA | Change non-security store metadata |

Each operation MUST contain:

- A stable operation identifier.
- An operation type.
- A target object identifier.
- The expected previous state or version, where applicable.
- The proposed new state or value.
- Supporting evidence references.
- Required authorization information.

Operations MUST be deterministic and independently validated.

## 8. Authorization model

An update package MUST be authenticated according to the active update
policy.

The authorization policy MUST define:

- Authorized update issuers.
- Required signer identities.
- Required signature algorithms.
- Required signature thresholds, if any.
- Permitted operation types.
- Permitted target namespaces.
- Scope restrictions.
- Required supporting evidence.
- Emergency update rules.

Authorization MUST be evaluated against the current trusted state, not
against uncommitted changes in the incoming package.

An update that adds a new trust anchor MUST NOT use that same newly added
anchor to authorize itself unless an explicitly defined bootstrap or
cross-signing procedure permits it.

High-impact operations SHOULD require stronger authorization than
ordinary metadata updates.

Examples of high-impact operations include:

- Adding or removing trust anchors.
- Revoking an active signing key.
- Changing update authorization policy.
- Replacing the root trust configuration.

## 9. Signature requirements

Signatures MUST bind the complete canonical update package, excluding
only signature fields that are explicitly excluded by the signature
envelope definition.

The signed content MUST include:

- Store identifier.
- Base version.
- Target version.
- Sequence number.
- Creation timestamp.
- Issuer.
- Every update operation.
- Supporting evidence references.
- Content digest.

Signatures MUST use domain separation.

The verifier MUST validate the signature, signer identity, key status,
and signer authorization independently.

Multiple signatures MAY be required by policy.

The system MUST NOT treat a syntactically valid signature as sufficient
proof of update authority.

## 10. Update processing phases

The proposed update state machine is:

1. RECEIVED
2. PARSED
3. INTEGRITY_VERIFIED
4. AUTHENTICATED
5. AUTHORIZED
6. SEMANTICALLY_VALIDATED
7. PREPARED
8. COMMITTED
9. REJECTED
10. INTERRUPTED

The receiver MUST record the state reached and the reason for rejection
or interruption.

A rejected update MUST NOT modify the active trust store.

An interrupted update MUST NOT leave an ambiguous partially committed
active state.

## 11. Validation pipeline

The receiver SHOULD perform the following checks in order:

### 11.1 Structural validation

- Validate schema version.
- Validate mandatory fields.
- Validate identifier syntax.
- Validate operation count and sizes.
- Reject duplicate operation identifiers.
- Reject malformed references.

### 11.2 Integrity validation

- Canonicalize the package.
- Recompute its content digest.
- Compare the computed and declared digests.
- Reject digest mismatches.

### 11.3 Authentication validation

- Verify required signatures.
- Resolve signer keys.
- Check key validity at the applicable evaluation time.
- Check revocation and compromise status.
- Validate signer identity assertions.

### 11.4 Authorization validation

- Resolve the applicable update policy.
- Check signer authority.
- Check operation permissions.
- Check scope restrictions.
- Check signature thresholds.
- Verify required supporting evidence.

### 11.5 Version validation

- Compare store identifiers.
- Compare base versions.
- Validate target version.
- Enforce monotonic sequence numbers.
- Detect replayed packages.

### 11.6 Semantic validation

- Validate every operation against the current state.
- Detect duplicate targets.
- Detect invalid state transitions.
- Detect broken references.
- Detect prohibited trust cycles.
- Evaluate policy consistency after the proposed update.

All mandatory checks MUST succeed before preparation.

## 12. Conflict handling

An update conflict occurs when an operation cannot be applied safely
against the expected base state.

Examples include:

- A target object has changed.
- A key has already been revoked.
- A referenced authority no longer exists.
- A policy update conflicts with mandatory local constraints.
- Two operations modify the same field incompatibly.
- A delegation would create a prohibited cycle.

Conflicts MUST be explicit.

The receiver MUST NOT silently overwrite conflicting security state.

An implementation MAY support an authorized conflict-resolution process,
but the resolution MUST create an auditable record and produce a new
validated update.

## 13. Atomic commit

The update MUST be applied atomically from the perspective of trust
evaluators.

The proposed commit procedure is:

1. Acquire an update lock or equivalent concurrency control.
2. Reconfirm the active base version.
3. Build the candidate trust store in isolated staging.
4. Apply operations to the candidate.
5. Validate the complete candidate state.
6. Persist the candidate durably.
7. Atomically activate the new state.
8. Record the committed version and audit event.
9. Release the update lock.

The active store MUST remain unchanged if preparation or validation fails.

Implementations SHOULD use transactional storage or an equivalent
crash-safe replacement mechanism.

The commit operation MUST define its durability boundary.

A successful in-memory replacement alone MUST NOT be reported as a
durable commit when persistence has not succeeded.

## 14. Rollback and replay protection

The receiver MUST prevent unauthorized rollback to an earlier trust state.

Rollback protection SHOULD use:

- Monotonic sequence numbers.
- Persisted version history.
- Authenticated update identifiers.
- Previous-state digests.
- Protected checkpoints.
- Trusted external monotonic state where available.

Replaying an already committed update MUST be detected.

A package with an old sequence number MUST be rejected unless an explicit
recovery or historical reconstruction procedure authorizes its use.

Historical verification MAY inspect older trust-store versions without
making them active.

## 15. Emergency updates

An implementation MAY support emergency updates for compromise response.

Emergency procedures MUST be explicitly configured.

They SHOULD define:

- Authorized emergency issuers.
- Required signer threshold.
- Permitted operation types.
- Expiration of emergency authority.
- Evidence requirements.
- Audit requirements.
- Post-event review procedures.

Emergency mode MUST NOT become a general mechanism for bypassing
authorization.

Every emergency update MUST be distinguishable in audit records.

## 16. Update audit records

Every update attempt SHOULD produce an audit event.

The event SHOULD include:

- Update identifier.
- Store identifier.
- Base and target versions.
- Sequence number.
- Package digest.
- Claimed issuer.
- Authenticated signers.
- Authorization result.
- Validation result.
- Commit result.
- Timestamp.
- Failure reason, if applicable.

Audit events SHOULD be tamper-evident and linked to the store's audit chain.

Sensitive payloads and private credentials MUST NOT be copied into audit
records.

## 17. Recovery

After a process crash or interrupted update, recovery MUST determine
whether the candidate was committed.

The implementation MUST NOT infer successful commitment merely because
staging files exist.

Recovery SHOULD:

1. Inspect the durable commit marker or transaction journal.
2. Verify the active store version and digest.
3. Determine whether activation completed.
4. Restore the last valid committed state when required.
5. Record the recovery operation.
6. Reject ambiguous or corrupted state.

If the active store cannot be authenticated, trust evaluation SHOULD
return an unavailable or indeterminate result.

## 18. Concurrent updates

Concurrent update attempts MUST be serialized or resolved through
explicit optimistic concurrency control.

Every update MUST be checked against the current base version immediately
before commit.

Two updates constructed from the same base version MUST NOT both commit
as though each were based on the other's changes.

A conflict MUST result in rejection, rebase, or a newly authorized update.

## 19. Distribution and synchronization

Update packages MAY be distributed through:

- Local files.
- Authenticated repositories.
- Signed release channels.
- Replicated trust services.
- Controlled offline transfer.

Transport security MUST NOT replace package-level authentication.

Receivers MUST validate packages independently even when retrieved over
an authenticated connection.

A distribution service MUST NOT be able to silently alter the trust
semantics of a signed update.

Implementations SHOULD support offline verification of update packages.

## 20. Resource limits

Implementations MUST enforce configurable limits for:

- Package size.
- Number of operations.
- Number of signatures.
- Number of evidence references.
- Maximum metadata size.
- Maximum nesting depth.
- Maximum validation duration.
- Maximum staging storage.
- Maximum concurrent update attempts.

Resource-limit failures MUST leave the active trust store unchanged.

## 21. Illustrative update package

The following example is conceptual and is not a validated production
package.

```json
{
  "schema_version": "1.0",
  "update_id": "update:research-lab:000042",
  "store_id": "trust-store:research-lab",
  "base_version": "version:41",
  "target_version": "version:42",
  "sequence_number": 42,
  "created_at": "2026-12-16T10:00:00Z",
  "issued_by": "authority:research-lab",
  "operations": [
    {
      "operation_id": "operation:0001",
      "type": "ADD_EVIDENCE",
      "target_id": "evidence:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "expected_previous_version": null,
      "value": {
        "evidence_reference": "evidence:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      }
    }
  ],
  "content_digest": {
    "algorithm": "sha256",
    "value": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "signatures": [],
  "metadata": {
    "reason": "scheduled_trust_store_maintenance"
  }
}

The empty signatures array is illustrative only. A real package MUST satisfy
its configured authentication requirements.
22. Testing requirements
A conforming implementation SHOULD test:
22.1 Package validation
- Valid package.
- Missing required fields.
- Unsupported version.
- Malformed digest.
- Duplicate operations.
- Unknown operation type.
- Invalid references.
22.2 Authorization
- Valid authorized signer.
- Valid but unauthorized signer.
- Invalid signature.
- Insufficient signature threshold.
- Expired signer key.
- Revoked signer key.
- Unauthorized trust-anchor addition.
- Unauthorized policy modification.
22.3 Version and replay protection
- Correct base version.
- Stale base version.
- Replayed update.
- Decreasing sequence number.
- Conflicting concurrent updates.
- Unauthorized rollback.
22.4 Atomicity and recovery
- Validation failure before staging.
- Failure during candidate construction.
- Failure before activation.
- Crash during activation.
- Crash after durable commit.
- Corrupted staging state.
- Recovery from the last valid version.
22.5 Adversarial behavior
- Oversized package.
- Excessive operation count.
- Deeply nested metadata.
- Malicious external references.
- Conflicting operations.
- Trust cycles.
- Malformed signature collections.
23. Acceptance criteria
An implementation claiming conformance MUST demonstrate:
1. Deterministic package validation.
2. Independent integrity and authenticity checks.
3. Explicit update authorization.
4. Strict base-version validation.
5. Replay and rollback protection.
6. Semantic validation of all operations.
7. Atomic active-state transition.
8. Crash-safe recovery.
9. Auditable update decisions.
10. Bounded resource consumption.
11. Concurrency safety.
12. Reproducible validation results.
24. Implementation status
This document defines a proposed update protocol.

It does not claim that VERITAS-RS currently provides:
- A complete trust-store transaction engine.
- Durable rollback-resistant storage.
- Distributed update synchronization.
- Emergency update infrastructure.
- Crash-safe atomic activation.
- Independent interoperability testing.
These capabilities MUST be demonstrated by implementation, automated
testing, and documented security review before being described as supported.
25. References
Relevant technical references include:
- RFC 8785: JSON Canonicalization Scheme.
- RFC 8032: Edwards-Curve Digital Signature Algorithm.
- RFC 5280: Internet X.509 Public Key Infrastructure.
- RFC 6962: Certificate Transparency.
- NIST SP 800-57: Recommendation for Key Management.
- NIST SP 800-92: Guide to Computer Security Log Management.
- The VERITAS-RS trust-store format specification.
- The VERITAS-RS trust-evidence format specification.
- The VERITAS-RS trust evaluation specification.
