# Trust Fork Detection

**Specification ID:** VERITAS-TRUST-FORK-001
**Status:** Proposed
**Version:** 1.0.0
**Scope:** Detection, classification, preservation, and reporting of divergent trust histories.

## 1. Purpose

This specification defines a framework for identifying incompatible histories within a VERITAS-RS trust domain.

A fork can undermine trust decisions when different replicas accept different authenticated histories, when an authority issues conflicting updates, or when checkpoint ancestry cannot be reconciled.

The framework aims to:

- Detect incompatible checkpoints.
- Identify divergent update histories.
- Distinguish forks from ordinary synchronization delays.
- Detect possible or confirmed equivocation.
- Preserve conflicting evidence.
- Prevent silent replacement of accepted security state.
- Produce reproducible fork reports.
- Support authorized recovery and resolution.

This document defines a proposed model. It does not claim that fork detection is currently implemented.

## 2. Scope

The specification covers:

- Checkpoint comparison.
- History ancestry verification.
- Sequence conflicts.
- State-digest conflicts.
- History-digest conflicts.
- Split-view detection.
- Equivocation evidence.
- Fork classification.
- Fork reporting.
- Fork preservation.
- Recovery and resolution requirements.

It does not define a distributed consensus algorithm or guarantee that all participants will discover every fork.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

Implementations MUST document deviations from mandatory requirements.

## 4. Terminology

### 4.1 History

A history is an ordered sequence of authenticated trust-state updates and checkpoints.

### 4.2 Checkpoint

A checkpoint commits to a trust-domain state at a declared sequence position.

### 4.3 Fork

A fork is a divergence in which two or more incompatible histories claim a common logical ancestry or position.

### 4.4 Split view

A split view occurs when participants observe different histories or checkpoints for the same trust domain.

### 4.5 Equivocation

Equivocation occurs when an authority authenticates incompatible statements for the same logical position or operation.

### 4.6 Common ancestor

A common ancestor is a checkpoint that is verified as part of the ancestry of multiple histories.

### 4.7 Fork evidence

Fork evidence is the authenticated material required to establish or investigate a divergence.

## 5. Security objectives

A conforming implementation SHOULD:

1. Detect incompatible checkpoints.
2. Verify checkpoint signatures and identities.
3. Verify checkpoint ancestry.
4. Preserve conflicting branches.
5. Avoid automatic selection based on arrival time.
6. Distinguish proven equivocation from suspected conflict.
7. Prevent rollback to a superseded checkpoint.
8. Produce auditable reports.
9. Support deterministic classification.
10. Enforce bounded resource consumption.

## 6. Trust-domain isolation

Every fork investigation MUST identify one trust domain.

Evidence from different trust domains MUST NOT be combined as if it described one history.

A checkpoint whose trust-domain identifier differs from the investigation target MUST be rejected for that investigation.

Domain migration requires a separately authorized and auditable procedure.

## 7. Checkpoint comparison

Two checkpoints SHOULD be compared using:

- Trust-domain identifier.
- Sequence number.
- Checkpoint identifier.
- State digest.
- History digest.
- Parent checkpoint reference.
- Signing identity.
- Signature validity.
- Canonicalization profile.
- Declared creation time.

A checkpoint MUST be authenticated before it is used as proof of an authority's statement.

## 8. Fork indicators

The following conditions are potential fork indicators:

### 8.1 Same-position state conflict

Two valid checkpoints claim the same trust domain and sequence number but contain different state digests.

### 8.2 Same-position history conflict

Two valid checkpoints claim the same trust domain and sequence number but contain different history digests.

### 8.3 Parent divergence

Two authenticated updates reference the same parent but create incompatible successor states.

### 8.4 Incompatible ancestry

Two histories contain incompatible authenticated checkpoint relationships.

### 8.5 Conflicting authority statements

The same authorized identity authenticates incompatible updates for the same logical position.

### 8.6 Unexpected history replacement

A replica advertises a history that cannot be reconciled with previously accepted checkpoints.

### 8.7 Inconsistent peer observations

Different peers provide incompatible authenticated checkpoint evidence for the same trust-domain position.

An indicator alone MUST NOT be treated as proof of malicious behavior.

## 9. Fork classification

A proposed classification is:

| Classification | Meaning |
|---|---|
| NO_FORK | Available evidence supports one consistent history |
| POSSIBLE_FORK | Conflicting observations exist but are not fully authenticated |
| CONFIRMED_FORK | Authenticated incompatible histories are established |
| SUSPECTED_EQUIVOCATION | Evidence suggests an authority signed conflicting statements |
| CONFIRMED_EQUIVOCATION | Cryptographic evidence establishes incompatible signed statements |
| UNKNOWN_ANCESTRY | Required checkpoint ancestry is unavailable |
| INCOMPLETE | Investigation cannot reach a conclusive result |
| INVALID_EVIDENCE | Required evidence failed structural or cryptographic validation |

A classification MUST include the evidence and validation conditions supporting it.

## 10. Ancestry verification

A fork detector SHOULD reconstruct the parent relationship of each candidate history.

For each checkpoint, it SHOULD validate:

1. Checkpoint structure.
2. Trust-domain identity.
3. Sequence progression.
4. Parent reference.
5. State digest format.
6. History digest format.
7. Signature validity.
8. Signer authorization.
9. Applicable checkpoint policy.
10. Historical revocation status.

An unknown parent MUST NOT be interpreted as a valid common ancestor.

A missing parent SHOULD produce UNKNOWN_ANCESTRY or INCOMPLETE.

## 11. Same-sequence conflict detection

If two authenticated checkpoints claim the same trust domain and sequence number, the detector MUST compare their canonical checkpoint digests.

If the digests differ, the detector MUST create a conflict record.

The conflict record SHOULD preserve:

- Both checkpoint documents.
- Both signatures.
- Both signer identities.
- Both state digests.
- Both history digests.
- Parent references.
- Relevant authorization evidence.
- Observation metadata.

The detector MUST NOT select the checkpoint with the later arrival time.

## 12. History digest analysis

History digests SHOULD commit to the ordered sequence of accepted updates.

A proposed chained construction is:

    H_0 = Hash(domain_separator || trust_domain_id)

    H_n = Hash(
        domain_separator ||
        H_(n-1) ||
        canonical_update_n
    )

The actual algorithm and encoding MUST be defined by a versioned specification.

A mismatch between two history digests at the same logical position is a fork indicator.

Digest equality does not independently prove that every historical update was authorized or correctly validated.

## 13. State digest analysis

State digests commit to canonical trust-state representations.

Two different histories MAY produce the same state digest.

Therefore:

- Equal state digests do not prove equal history.
- Different state digests at the same logical checkpoint position indicate incompatible state.
- A state digest MUST be evaluated together with history and checkpoint evidence.

## 14. Equivocation detection

A detector MAY establish equivocation when it obtains two authenticated statements that:

- Were signed by the same signing identity.
- Refer to the same trust domain.
- Claim the same logical sequence or operation.
- Contain incompatible canonical content.
- Have independently valid signatures.

The implementation MUST distinguish the identity that signed a statement from the individual or system operating that identity.

A compromised key may produce valid conflicting signatures without establishing which human or process caused the compromise.

## 15. Split-view detection

A split-view investigation compares authenticated observations from multiple replicas.

The detector SHOULD record:

- Observing replica.
- Observed checkpoint.
- Observation time.
- Peer identity.
- Evidence source.
- Verification result.

A split view MAY be detected even if no single replica has enough information to prove equivocation.

A report MUST distinguish observed divergence from confirmed signer misconduct.

## 16. Fork evidence preservation

When a fork is detected, implementations SHOULD preserve all relevant evidence.

Preserved evidence SHOULD include:

- Original checkpoint bytes.
- Original update bytes.
- Signature envelopes.
- Public-key fingerprints.
- Authorization records.
- Revocation information.
- Policy versions.
- Parent checkpoint references.
- Validation reports.
- Observation records.

Evidence SHOULD be content-addressed.

Evidence MUST NOT be rewritten in place during an investigation.

Any normalization or derived representation MUST be stored separately from original evidence.

## 17. Fork lifecycle

A proposed lifecycle is:

1. OBSERVED
2. COLLECTING_EVIDENCE
3. VALIDATING
4. CLASSIFIED
5. UNDER_REVIEW
6. RESOLUTION_PROPOSED
7. RESOLVED
8. ARCHIVED

Transitions MUST be recorded.

A resolved fork MUST remain discoverable in historical audit records.

Resolution MUST NOT erase the original fork evidence.

## 18. Automated detection

Implementations MAY perform automatic fork detection when sufficient evidence is available.

Automated detection MUST NOT automatically establish malicious intent.

Automated classification SHOULD be deterministic for identical validated evidence and policy versions.

The detector SHOULD support incremental analysis so that newly received evidence can update an existing investigation.

## 19. Fork resolution

Fork resolution requires explicit authorization.

A resolution procedure SHOULD:

1. Identify all known branches.
2. Validate the evidence for each branch.
3. Determine the applicable authority model.
4. Evaluate signer and key status.
5. Review revocation and policy history.
6. Identify the authorized resolution decision.
7. Preserve rejected branches.
8. Record the resolution rationale.
9. Create a new authorized checkpoint.
10. Publish the resolution evidence.

A resolution MUST NOT be based solely on:

- Highest sequence number.
- Latest timestamp.
- Most recently received update.
- Largest number of replicas supporting a branch.
- Network availability.
- Arbitrary lexical ordering.

A policy MAY define a governance or quorum process, but this specification does not define one.

## 20. Recovery after a fork

A replica recovering from a fork SHOULD:

- Retain its last valid committed checkpoint.
- Preserve conflicting evidence.
- Suspend affected security-sensitive updates.
- Verify the authorized resolution.
- Validate the resulting history.
- Commit the new checkpoint atomically.
- Record the recovery event.

Recovery MUST NOT silently replace a trusted local history with an unverified remote history.

## 21. Interaction with revocation

Revocation conflicts are security-critical.

If conflicting histories disagree about whether a key is revoked, an implementation MUST NOT silently choose the non-revoked result.

The trust decision SHOULD become indeterminate or rejected according to policy until the conflict is resolved.

Historical signature verification MUST consider the relevant historical revocation semantics.

## 22. Interaction with policy updates

Conflicting policy histories can cause replicas to evaluate the same evidence differently.

A fork detector SHOULD identify incompatible policy checkpoints.

A replica MUST identify the exact policy digest used for each fork classification.

A policy change MUST NOT retroactively conceal a previously recorded fork.

## 23. Interaction with delegation

Delegation records MAY depend on parent authorization histories.

A fork affecting a parent authority MUST trigger reassessment of dependent delegations.

Implementations SHOULD identify affected child keys and trust paths.

A delegation MUST NOT remain trusted solely because a previously cached path exists when its required parent authority has become conflicted.

## 24. Trust evaluation during an unresolved fork

When an unresolved fork affects a required trust dependency:

- The affected trust result MUST NOT be represented as fully confirmed.
- The implementation SHOULD return INDETERMINATE or a policy-defined rejection.
- The report MUST identify the fork reference.
- Unaffected trust domains MAY continue operating if isolation is established.

A local-only result MAY be returned when policy permits, but it MUST be labeled as local and identify its checkpoint.

## 25. Proposed fork report

A proposed logical report contains:

- Report schema version.
- Fork investigation identifier.
- Trust-domain identifier.
- Classification.
- Detection time.
- Observing replica.
- Conflicting checkpoint references.
- Conflicting sequence positions.
- Common ancestor, if established.
- Signature validation results.
- Signer identities.
- Evidence references.
- Revocation context.
- Policy context.
- Resource-limit status.
- Resolution status.

The report MUST be integrity-protected according to the applicable evidence and digest specifications.

## 26. Illustrative JSON example

The following example is illustrative and is not a finalized wire format.

    {
      "schema_version": "1.0",
      "investigation_id": "fork-investigation-001",
      "trust_domain_id": "td-example-001",
      "classification": "CONFIRMED_FORK",
      "sequence": 42,
      "common_ancestor": {
        "checkpoint_id": "checkpoint-41",
        "sequence": 41
      },
      "branches": [
        {
          "checkpoint_id": "checkpoint-42-a",
          "state_digest": "digest-a",
          "history_digest": "history-a",
          "signature_status": "valid"
        },
        {
          "checkpoint_id": "checkpoint-42-b",
          "state_digest": "digest-b",
          "history_digest": "history-b",
          "signature_status": "valid"
        }
      ],
      "evidence_status": "preserved",
      "resolution_status": "unresolved"
    }

Production implementations MUST use the canonical serialization, signature, and evidence-reference rules defined by their applicable specifications.

## 27. Audit requirements

Fork detection SHOULD produce audit events for:

- Fork indicator observed.
- Conflicting checkpoint received.
- Signature validation completed.
- Ancestry validation completed.
- Equivocation suspected.
- Equivocation confirmed.
- Evidence preserved.
- Investigation classified.
- Resolution proposed.
- Resolution approved.
- Recovery completed.

Audit records SHOULD include stable identifiers and references to original evidence.

## 28. Privacy and disclosure

Fork reports may reveal trust relationships and internal topology.

Implementations SHOULD control report access according to policy.

Public disclosure SHOULD avoid exposing private key material, credentials, or confidential artifact contents.

Evidence redaction MUST preserve the original evidence separately when retention is required.

## 29. Resource limits

Implementations MUST define limits for:

- Checkpoints examined per investigation.
- Maximum ancestry depth.
- Maximum branch count.
- Maximum evidence size.
- Signature verifications per session.
- Concurrent investigations.
- Investigation duration.
- Stored unresolved evidence.
- Report size.

Resource exhaustion MUST produce an explicit incomplete result.

It MUST NOT cause conflicting evidence to be silently discarded.

## 30. Error categories

Proposed error categories include:

- FORK_INVALID_CHECKPOINT
- FORK_INVALID_SIGNATURE
- FORK_DOMAIN_MISMATCH
- FORK_SEQUENCE_CONFLICT
- FORK_STATE_DIGEST_CONFLICT
- FORK_HISTORY_DIGEST_CONFLICT
- FORK_PARENT_MISSING
- FORK_UNKNOWN_ANCESTRY
- FORK_EQUIVOCATION_SUSPECTED
- FORK_EQUIVOCATION_CONFIRMED
- FORK_EVIDENCE_INCOMPLETE
- FORK_RESOURCE_LIMIT
- FORK_RESOLUTION_UNAUTHORIZED
- FORK_RESOLUTION_INVALID

Errors SHOULD identify the failed validation stage without disclosing protected information.

## 31. Testing and acceptance criteria

A conforming implementation SHOULD test:

1. Identical checkpoints do not produce a false fork.
2. Same-sequence conflicting state digests are detected.
3. Same-sequence conflicting history digests are detected.
4. Invalid checkpoint signatures are rejected.
5. Unknown ancestry is reported as incomplete.
6. Conflicting parent references are detected.
7. Authenticated conflicting statements are classified correctly.
8. Unauthenticated conflicting statements are not treated as proven equivocation.
9. Split views from different peers are preserved.
10. Original evidence remains unchanged.
11. Revocation conflicts prevent unrestricted trust.
12. Policy conflicts are reported.
13. Fork reports are deterministic for identical evidence.
14. Unauthorized resolution is rejected.
15. Resolved forks remain historically auditable.
16. Recovery cannot silently roll back a committed checkpoint.
17. Resource limits are enforced.
18. Unaffected trust domains remain isolated.

## 32. Security limitations

This specification does not guarantee:

- Detection of forks that no participant ever observes.
- Global agreement among disconnected replicas.
- Byzantine fault tolerance.
- Correctness of every signing authority.
- Trusted timestamps.
- Automatic determination of human intent.
- Automatic recovery from every fork.

Detection quality depends on available authenticated evidence, checkpoint retention, peer communication, and deployment assumptions.

## 33. Implementation status

This document defines a proposed fork-detection model.

It does not claim that VERITAS-RS currently implements:

- Distributed fork monitoring.
- Cross-replica comparison.
- Automated equivocation detection.
- Global split-view detection.
- Fork governance.
- Automated fork resolution.

These capabilities MUST be implemented and independently tested before being described as supported.

## 34. Related specifications

- `trust-consistency-model.md`
- `trust-replica-synchronization.md`
- `trust-checkpoint-format.md`
- `trust-history-verification.md`
- `trust-store-update-protocol.md`
- `trust-distribution-format.md`
- `trust-evaluation.md`
- `trust-policy-format.md`
- `trust-evidence-format.md`
- `revocation-format.md`
- `delegation-format.md`
- `canonicalization.md`
- `digest-format.md`
