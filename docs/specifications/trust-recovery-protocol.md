# Trust Recovery Protocol

**Specification ID:** VERITAS-TRUST-RECOVERY-001
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Recovery of trust state after corruption, rollback, divergence, interrupted updates, or compromise.

## 1. Purpose

This specification defines a controlled recovery process for VERITAS-RS trust state.

Recovery must preserve security evidence, prevent unauthorized state replacement, and restore a verifiable trust configuration.

The protocol addresses:

- Corrupted trust stores.
- Invalid or missing checkpoints.
- Interrupted synchronization.
- Replica divergence.
- Detected rollback.
- Conflicting trust histories.
- Compromised signing keys.
- Invalid policy transitions.
- Missing evidence dependencies.
- Failed or incomplete state commits.

This is a proposed protocol. It does not claim that automated trust recovery is currently implemented.

## 2. Scope

The protocol covers:

1. Recovery initiation.
2. Recovery authorization.
3. Incident classification.
4. Evidence preservation.
5. Recovery-point selection.
6. State reconstruction.
7. Trust-material replacement.
8. Validation.
9. Atomic restoration.
10. Post-recovery monitoring.
11. Audit and closure.

It does not define backup infrastructure, hardware security modules, distributed consensus, or external incident-response governance.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

Implementations MUST document deviations from mandatory requirements.

## 4. Recovery principles

### 4.1 Preserve evidence

Recovery MUST NOT destroy evidence of the incident.

### 4.2 Verify before restoring

A backup or remote replica MUST NOT be trusted merely because it is available.

### 4.3 Explicit authorization

Recovery actions that change trust anchors, policies, revocation state, or accepted history MUST be authorized.

### 4.4 Atomic transition

A recovery operation MUST NOT expose a partially restored trust state as committed.

### 4.5 No silent rollback

Recovery MUST NOT silently replace a newer accepted state with an older state.

### 4.6 Reproducibility

The recovery process SHOULD record sufficient information to reproduce and audit the restoration decision.

## 5. Recovery triggers

A recovery operation MAY be initiated when one or more of the following conditions occur:

- Trust-store integrity failure.
- Checkpoint signature failure.
- Checkpoint ancestry failure.
- Unexpected sequence regression.
- State-digest mismatch.
- History-digest mismatch.
- Replica fork detection.
- Confirmed equivocation.
- Interrupted atomic update.
- Storage corruption.
- Accidental deletion of required trust material.
- Unauthorized policy modification.
- Signing-key compromise.
- Invalid revocation state.
- Missing required evidence.

A trigger MUST be recorded before destructive recovery actions are performed.

## 6. Recovery classifications

A proposed classification is:

| Classification | Description |
|---|---|
| LOCAL_CORRUPTION | Local state is damaged or inconsistent |
| CHECKPOINT_FAILURE | Required checkpoint cannot be validated |
| ROLLBACK_INCIDENT | Previously accepted state appears to have been replaced by older state |
| REPLICA_DIVERGENCE | Replicas have incompatible histories |
| KEY_COMPROMISE | A trust-relevant signing key is compromised or suspected compromised |
| POLICY_CORRUPTION | Policy state is invalid or unauthorized |
| EVIDENCE_LOSS | Required evidence is unavailable |
| INTERRUPTED_UPDATE | A state transition did not complete |
| UNKNOWN | Available evidence cannot establish the incident type |

Classification MUST be supported by recorded findings.

## 7. Recovery roles

A recovery deployment SHOULD define:

- Recovery initiator.
- Recovery operator.
- Recovery authorizer.
- Trust-domain administrator.
- Independent reviewer, where required.

The same identity SHOULD NOT perform every recovery role for high-impact trust changes.

Authorization MUST be evaluated against the applicable recovery policy.

## 8. Recovery session

Every recovery operation MUST have a unique recovery identifier.

The session record SHOULD include:

- Recovery identifier.
- Trust-domain identifier.
- Initiating replica.
- Initiating identity.
- Incident classification.
- Recovery policy version.
- Start time.
- Evidence references.
- Proposed recovery point.
- Final outcome.

A recovery identifier MUST NOT be reused intentionally.

## 9. Recovery authorization

Before changing committed trust state, the implementation MUST verify that the operator is authorized.

Authorization SHOULD cover:

- Trust-domain scope.
- Recovery type.
- Target checkpoint.
- Trust-anchor changes.
- Key replacement.
- Revocation changes.
- Policy replacement.
- History reconstruction.
- Required approval count or authority.

The authorization evidence MUST be preserved.

A valid administrator login MUST NOT automatically authorize every recovery operation.

## 10. Immediate containment

When a security incident is suspected, the implementation SHOULD:

1. Preserve the current state.
2. Prevent unauthorized updates.
3. Mark affected trust components as suspect.
4. Suspend affected synchronization sessions.
5. Record the incident.
6. Preserve available checkpoints and evidence.
7. Restrict affected trust decisions according to policy.

Containment MUST NOT silently erase or rewrite the original state.

## 11. Evidence collection

The recovery process SHOULD collect:

- Current trust-store bytes.
- Last known valid checkpoint.
- Checkpoint ancestry.
- Update history.
- Audit events.
- Key fingerprints.
- Signature envelopes.
- Revocation records.
- Delegation records.
- Policy versions.
- Replica advertisements.
- Fork reports.
- Equivocation evidence.
- Storage integrity findings.
- Recovery authorization evidence.

Evidence SHOULD be content-addressed and protected against modification.

Missing evidence MUST be recorded explicitly.

## 12. Recovery-point selection

A recovery point is a previously accepted state proposed as the basis for reconstruction.

A recovery point SHOULD identify:

- Trust-domain identifier.
- Sequence number.
- State digest.
- History digest.
- Checkpoint identifier.
- Parent checkpoint.
- Signature evidence.
- Signer identity.
- Historical policy.
- Relevant revocation state.

A recovery point MUST be validated before use.

The newest available checkpoint MUST NOT automatically be selected if its ancestry or authenticity is invalid.

The oldest valid checkpoint MUST NOT automatically be selected if a newer accepted checkpoint exists.

## 13. Recovery-point validation

The recovery engine SHOULD verify:

1. Checkpoint structure.
2. Trust-domain identity.
3. Signature validity.
4. Signer authorization.
5. Key fingerprint.
6. Historical key status.
7. Parent checkpoint references.
8. Sequence progression.
9. State digest.
10. History digest.
11. Policy compatibility.
12. Revocation consistency.
13. Evidence availability.
14. Canonicalization profile.

A failed mandatory validation MUST prevent restoration from that recovery point.

## 14. Recovery modes

### 14.1 Local reconstruction

Local reconstruction rebuilds state from verified local history.

It SHOULD be preferred when the local history is complete and valid.

### 14.2 Verified replica restoration

A replica MAY provide recovery data when its checkpoint and complete required ancestry have been independently verified.

Replica availability alone MUST NOT establish trustworthiness.

### 14.3 Backup restoration

A backup MAY be used when its integrity, provenance, and checkpoint relationship can be established.

A backup MUST NOT override a newer accepted checkpoint without explicit rollback-recovery authorization.

### 14.4 Trust-anchor re-establishment

When existing trust anchors are compromised or unavailable, re-establishment requires an independently authorized procedure.

A compromised authority MUST NOT be allowed to authorize its own replacement without an independent recovery rule.

### 14.5 Manual recovery

Manual recovery MAY be required when automated evidence is incomplete.

Every manual decision MUST be recorded with its author, rationale, scope, and approval evidence.

## 15. History reconstruction

A recovery implementation SHOULD reconstruct state by applying verified updates in their required order.

Each update MUST be checked for:

- Integrity.
- Authenticity.
- Authorization.
- Parent relationship.
- Sequence consistency.
- Replay.
- Revocation impact.
- Policy compatibility.

The resulting state digest MUST be recomputed.

A reconstructed state MUST NOT be accepted merely because its serialized contents resemble a previously known state.

## 16. Fork-aware recovery

When multiple valid histories exist, recovery MUST treat them as separate candidate branches.

The recovery process SHOULD:

1. Identify the common ancestor.
2. Preserve all known branches.
3. Validate each branch.
4. Identify conflicting updates.
5. Evaluate signer authorization.
6. Evaluate revocation and policy history.
7. Obtain authorized resolution.
8. Create a new checkpoint referencing the resolution.

A branch MUST NOT be discarded solely because it has fewer replicas.

## 17. Key compromise recovery

When a signing key is compromised or suspected compromised, the recovery process SHOULD:

- Record the affected fingerprint.
- Determine the known or suspected compromise interval.
- Evaluate affected signatures.
- Evaluate delegations issued by the key.
- Evaluate trust anchors depending on the key.
- Publish an authenticated revocation record.
- Establish replacement key material through an independent authorization path.
- Reassess dependent checkpoints and artifacts.
- Preserve the original key identity and evidence.

A replacement key MUST receive a new fingerprint.

A replacement key MUST NOT reuse the compromised key's identity as if it were the same cryptographic key.

## 18. Revocation recovery

Revocation recovery MUST preserve the distinction between:

- A key never known to be revoked.
- A key confirmed revoked.
- A key with unknown revocation status.
- A key whose revocation evidence is stale.
- A key whose revocation history is conflicted.

Missing revocation data MUST NOT be interpreted as a clear status.

A restored trust store MUST include the revocation information required by the selected recovery policy.

## 19. Policy recovery

Policy restoration MUST identify the exact policy version and digest.

The recovery process SHOULD validate:

- Policy provenance.
- Policy signature.
- Policy authorization.
- Policy history.
- Rule identifiers.
- Policy dependencies.
- Effective time semantics.
- Applicable exceptions.

A policy MUST NOT be restored from an unverified source.

Emergency policy changes MUST be explicitly marked and audited.

## 20. Staging and validation

Recovery SHOULD construct the proposed state in an isolated staging area.

Before commitment, the implementation MUST:

1. Validate the complete proposed state.
2. Validate every required trust dependency.
3. Verify checkpoint ancestry.
4. Verify revocation freshness.
5. Verify policy compatibility.
6. Recompute state and history digests.
7. Verify recovery authorization.
8. Generate a recovery report.
9. Ensure the target state is internally consistent.

A failed mandatory check MUST block commitment.

## 21. Atomic restoration

Restoration MUST be atomic.

The implementation SHOULD use transactional storage or an equivalent mechanism.

The previous committed state SHOULD remain available until the replacement state has been fully validated and committed.

The commit operation SHOULD include:

- Recovery identifier.
- Previous checkpoint.
- Target checkpoint.
- Resulting state digest.
- Resulting history digest.
- Recovery authorization reference.
- Commit timestamp.

A failed commit MUST leave the previous committed state recoverable.

## 22. Rollback and anti-rollback

Recovery may legitimately restore an older state when a later state is proven invalid.

Such restoration MUST be explicitly authorized and represented as a new recovery event.

The implementation MUST NOT erase the evidence that a newer checkpoint was previously accepted.

The recovered state SHOULD include a reference to:

- The superseded checkpoint.
- The reason for recovery.
- The authorization.
- The evidence supporting the decision.

A new recovery checkpoint SHOULD establish a monotonic recovery history even when its reconstructed content originates from an earlier state.

## 23. Interrupted recovery

If recovery is interrupted:

- The previous committed state MUST remain identifiable.
- The staging state MUST remain uncommitted.
- The recovery session MUST be marked incomplete.
- Temporary data MUST be protected from unauthorized modification.
- Recovery MAY resume only after revalidating staged evidence.
- A new authorization MAY be required if the original authorization has expired.

An interrupted recovery MUST NOT be reported as successful.

## 24. Post-recovery verification

After restoration, the implementation SHOULD perform:

- Trust-store integrity verification.
- Checkpoint verification.
- History verification.
- Signature verification.
- Key fingerprint validation.
- Revocation validation.
- Delegation validation.
- Policy validation.
- Evidence-reference validation.
- Audit-chain validation.
- Replica consistency checks.

Post-recovery validation MUST identify any remaining limitations.

## 25. Post-recovery monitoring

Following recovery, the system SHOULD monitor:

- New rollback indicators.
- Unexpected checkpoint changes.
- Conflicting peer advertisements.
- Revocation changes.
- Repeated synchronization failures.
- Key misuse indicators.
- Invalid authorization attempts.
- Evidence integrity failures.

Monitoring duration SHOULD be defined by recovery policy.

## 26. Recovery report

A proposed recovery report contains:

- Schema version.
- Recovery identifier.
- Trust-domain identifier.
- Incident classification.
- Recovery mode.
- Previous checkpoint.
- Selected recovery point.
- Reconstructed checkpoint.
- Authorization evidence.
- Preserved evidence references.
- Validation results.
- Unresolved findings.
- Commit result.
- Post-recovery status.
- Report digest.

The report MUST distinguish completed recovery from partial reconstruction.

## 27. Illustrative JSON example

The following JSON is illustrative and is not a finalized wire format.

    {
      "schema_version": "1.0",
      "recovery_id": "recovery-example-001",
      "trust_domain_id": "td-example-001",
      "incident": {
        "classification": "LOCAL_CORRUPTION",
        "status": "contained"
      },
      "recovery_point": {
        "checkpoint_id": "checkpoint-41",
        "sequence": 41,
        "validation_status": "valid"
      },
      "authorization": {
        "status": "approved",
        "evidence_ref": "evidence-authorization-001"
      },
      "restoration": {
        "status": "committed",
        "state_digest": "example-state-digest",
        "history_digest": "example-history-digest"
      },
      "post_recovery": {
        "status": "verified",
        "unresolved_findings": 0
      }
    }

Production implementations MUST use the canonical encoding and integrity rules defined by the applicable specifications.

## 28. Recovery outcomes

Proposed outcomes include:

- RECOVERY_COMPLETED
- RECOVERY_COMPLETED_WITH_WARNINGS
- RECOVERY_REJECTED
- RECOVERY_INCOMPLETE
- RECOVERY_ABORTED
- RECOVERY_REQUIRES_REVIEW
- RECOVERY_CONFLICTED
- RECOVERY_VALIDATION_FAILED

An outcome MUST include the relevant validation findings.

## 29. Audit requirements

Recovery events SHOULD include:

- Recovery initiated.
- Incident classified.
- Containment activated.
- Evidence preserved.
- Recovery point selected.
- Authorization validated.
- State reconstruction completed.
- Validation completed.
- Restoration committed.
- Restoration rejected.
- Recovery interrupted.
- Post-recovery verification completed.
- Recovery closed.

Audit records MUST preserve the relationship between the original incident and resulting recovery state.

## 30. Privacy and retention

Recovery evidence may contain sensitive security information.

Implementations SHOULD:

- Restrict evidence access.
- Encrypt sensitive recovery data at rest.
- Avoid recording secret key material.
- Apply explicit retention policies.
- Preserve integrity during archival.
- Separate public reports from restricted evidence.

Evidence deletion MUST follow documented retention and legal requirements.

## 31. Resource limits

Implementations MUST define limits for:

- Recovery data size.
- History reconstruction depth.
- Number of updates replayed.
- Number of candidate checkpoints.
- Evidence size.
- Signature verifications.
- Staging storage.
- Recovery duration.
- Concurrent recovery sessions.
- Report size.

Resource exhaustion MUST prevent unsafe commitment and produce an explicit failure or incomplete result.

## 32. Error categories

Proposed error categories include:

- RECOVERY_INVALID_REQUEST
- RECOVERY_UNAUTHORIZED
- RECOVERY_EVIDENCE_MISSING
- RECOVERY_CHECKPOINT_INVALID
- RECOVERY_HISTORY_INVALID
- RECOVERY_ROLLBACK_UNAUTHORIZED
- RECOVERY_FORK_UNRESOLVED
- RECOVERY_KEY_COMPROMISED
- RECOVERY_REVOCATION_INCOMPLETE
- RECOVERY_POLICY_INVALID
- RECOVERY_VALIDATION_FAILED
- RECOVERY_COMMIT_FAILED
- RECOVERY_STORAGE_FAILURE
- RECOVERY_RESOURCE_LIMIT
- RECOVERY_INTERRUPTED

Errors SHOULD identify the failed recovery stage without exposing protected information.

## 33. Testing and acceptance criteria

A conforming implementation SHOULD test:

1. Recovery from a corrupted local trust store.
2. Rejection of an invalid recovery checkpoint.
3. Recovery from an interrupted update.
4. Recovery from an interrupted commit.
5. Detection of a rollback incident.
6. Rejection of unauthorized rollback.
7. Recovery using a verified replica.
8. Rejection of an unverified backup.
9. Preservation of fork evidence.
10. Recovery after signing-key compromise.
11. Replacement-key fingerprint validation.
12. Revocation consistency after recovery.
13. Policy restoration validation.
14. Atomic restoration behavior.
15. Crash-safe recovery.
16. Deterministic history reconstruction.
17. Post-recovery audit verification.
18. Resource exhaustion handling.
19. Recovery authorization expiry.
20. Preservation of the previous committed state.

## 34. Security limitations

This protocol does not guarantee:

- Recovery when all trusted evidence is destroyed.
- Correctness of an untrusted backup.
- Availability of independent recovery authorities.
- Distributed consensus.
- Protection against compromise of every recovery authority.
- Trusted time.
- Automatic identification of malicious operators.
- Recovery from every storage or hardware failure.

Recovery quality depends on evidence retention, authorization design, cryptographic validation, and operational controls.

## 35. Implementation status

This document defines a proposed recovery protocol.

It does not claim that VERITAS-RS currently implements:

- Automated trust-store reconstruction.
- Distributed recovery coordination.
- Automated key replacement.
- Fork resolution.
- Hardware-backed recovery authorization.
- Complete crash-safe recovery.

Each capability MUST be implemented and tested before being described as supported.

## 36. Related specifications

- `trust-consistency-model.md`
- `trust-replica-synchronization.md`
- `trust-fork-detection.md`
- `trust-equivocation-evidence.md`
- `trust-checkpoint-format.md`
- `trust-history-verification.md`
- `trust-store-update-protocol.md`
- `trust-distribution-format.md`
- `trust-evaluation.md`
- `trust-policy-format.md`
- `revocation-format.md`
- `key-lifecycle.md`
- `trust-evidence-format.md`
- `canonicalization.md`
- `digest-format.md`
