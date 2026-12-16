# Trust Consistency Model

**Specification ID:** VERITAS-TRUST-CONSISTENCY-001  
**Status:** Proposed  
**Version:** 1.0.0  
**Scope:** Distributed trust-state consistency, replication, synchronization, and conflict detection.

## 1. Purpose

This document defines a consistency model for trust information maintained by independent VERITAS-RS nodes, replicas, and trust-domain participants.

The model aims to ensure that:

- Trust decisions are based on identifiable and verifiable state.
- Replicas can detect stale, incomplete, or conflicting information.
- Trust history cannot silently move backwards.
- Concurrent updates cannot silently overwrite security-critical changes.
- Synchronization is deterministic and auditable.
- Network partitions do not cause stale information to be mistaken for current information.
- Conflicting trust views are represented explicitly.

This specification does not establish a distributed consensus protocol.

## 2. Scope

The model covers consistency of:

1. Trust-store state.
2. Trust history and update ordering.
3. Trust policies.
4. Revocation information.
5. Delegation records.
6. Evidence and provenance.
7. Identity and replica metadata.
8. Checkpoints and synchronization state.

The model does not define a transport protocol, consensus algorithm, distributed database, or production deployment topology.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements and recommendations.

A conforming implementation MUST document deviations from mandatory requirements.

## 4. Design principles

### 4.1 Explicit state

Every replicated trust state MUST have an identifiable version and cryptographic digest.

### 4.2 Monotonic history

Accepted history MUST NOT silently move backwards.

### 4.3 Security over availability

When a security-critical conflict cannot be resolved safely, the affected trust evaluation MUST return an indeterminate result or reject the operation.

### 4.4 Deterministic evaluation

Equivalent validated inputs under the same policy version MUST produce equivalent trust decisions.

### 4.5 No implicit conflict resolution

Security-sensitive records MUST NOT use last-write-wins as an automatic conflict-resolution mechanism.

### 4.6 Auditable synchronization

Synchronization operations SHOULD produce verifiable records describing their inputs, results, and resulting state.

## 5. Consistency dimensions

### 5.1 State consistency

State consistency concerns agreement about the current trust-store contents.

Two replicas are state-consistent when their accepted canonical state digests match for the same trust domain and state version.

### 5.2 History consistency

History consistency concerns the ordered sequence of accepted trust updates.

Two replicas MUST distinguish equal current state from equal history.

Different histories can produce the same current state while preserving materially different security evidence.

### 5.3 Policy consistency

Policy consistency concerns the exact policy version used to evaluate trust.

Every security-sensitive decision SHOULD identify the policy digest and policy version.

### 5.4 Revocation consistency

Revocation information requires stronger freshness controls than ordinary descriptive metadata.

A replica MUST NOT treat missing or stale revocation information as proof that a key is not revoked.

### 5.5 Evidence consistency

Evidence references MUST resolve to content whose digest matches the declared digest.

Missing evidence MUST be represented as unavailable or incomplete, not silently accepted.

### 5.6 Identity consistency

Replica and trust-domain identifiers MUST remain stable within their respective lifecycle.

A replica MUST NOT silently adopt another replica's identity.

## 6. Consistency levels

### 6.1 Strong consistency

Strong consistency means all participants observe a single agreed state before a change is treated as globally committed.

This specification does not provide a mechanism that guarantees strong consistency across independent nodes.

An implementation MUST NOT claim strong distributed consistency merely because it exchanges signed checkpoints.

### 6.2 Eventual consistency

Eventual consistency allows replicas to temporarily hold different states.

If updates stop, communication resumes, and no unresolved conflicts remain, replicas SHOULD converge to the same accepted state.

Eventual convergence MUST NOT be confused with immediate trust agreement.

### 6.3 Causal consistency

Causal consistency preserves known dependency relationships between updates.

An update MUST NOT be applied as if independent when its declared parent or prerequisite is missing.

### 6.4 Local consistency

A replica MAY provide internally consistent local reads from one committed snapshot.

Such reads MUST identify their snapshot version and freshness status.

### 6.5 Security decision consistency

A security decision MUST account for:

- The local trust-state version.
- The trust-state digest.
- The applicable policy digest.
- Revocation freshness.
- Required checkpoint verification.
- Known unresolved conflicts.
- The decision's evaluation time.

A decision MUST NOT be described as globally current when only local state has been checked.

## 7. Trust-domain identity

Every replicated state MUST identify its trust domain.

A trust-domain identifier SHOULD be derived from a stable, explicitly defined identifier rather than a mutable display name.

Replicas MUST reject updates that target a different trust domain unless an explicitly authorized domain migration is being performed.

Domain migration MUST preserve an auditable relationship between the old and new domain identities.

## 8. Replica identity

Each replica SHOULD have:

- A stable replica identifier.
- An associated public-key fingerprint.
- A trust-domain identifier.
- A software and protocol version.
- A creation or registration record.
- A current synchronization checkpoint.

Replica identity MUST NOT be inferred solely from an IP address, hostname, or transport connection.

Authentication of a replica does not automatically authorize its updates.

## 9. State versioning

### 9.1 Version structure

A proposed state version contains:

- Trust-domain identifier.
- Monotonic sequence number.
- State digest.
- History digest.
- Parent checkpoint reference.
- Policy version reference.
- Creation timestamp.
- Canonicalization profile identifier.

### 9.2 Sequence numbers

Sequence numbers MUST increase within a single accepted history.

A replica MUST reject an update that attempts to replace a higher accepted sequence with a lower sequence unless an explicitly authorized recovery procedure establishes a new history.

Sequence numbers alone do not establish authenticity or prevent equivocation.

### 9.3 State digest

The state digest MUST be computed from a canonical representation of the complete state covered by the checkpoint.

The digest algorithm and canonicalization profile MUST be identified.

### 9.4 History digest

The history digest SHOULD commit to the ordered update history.

A proposed construction is:

    H_n = Hash(
        domain_separator ||
        H_(n-1) ||
        canonical_update_n
    )

The exact encoding and hash algorithm MUST be versioned.

A history digest is a tamper-evidence mechanism, not a substitute for authenticated checkpoints.

## 10. Checkpoint relationships

A checkpoint MUST identify:

- Its trust domain.
- Its sequence number.
- Its state digest.
- Its history digest.
- Its predecessor reference, where applicable.
- Its creation time.
- Its signing identity or authentication evidence.

A checkpoint MUST be validated against the applicable checkpoint and signature specifications.

A checkpoint with an unknown predecessor MUST be treated as incomplete until its ancestry can be established or an authorized bootstrap procedure applies.

## 11. Synchronization protocol

Synchronization SHOULD use the following logical stages.

### Stage 1: Peer authentication

The participants authenticate each other according to the configured peer-authentication policy.

### Stage 2: Domain verification

Both participants verify that the synchronization request targets the intended trust domain.

### Stage 3: State advertisement

Each participant advertises:

- Current sequence number.
- State digest.
- History digest.
- Latest checkpoint reference.
- Policy version.
- Revocation freshness metadata.
- Known conflict indicators.

### Stage 4: Compatibility checks

Participants verify protocol compatibility, canonicalization support, algorithm support, and resource limits.

### Stage 5: Missing-history discovery

Participants identify missing updates and checkpoint ancestry.

### Stage 6: Update transfer

Updates are transferred with their original authentication and integrity evidence.

A receiving replica MUST NOT trust an update merely because it arrived over an authenticated connection.

### Stage 7: Validation

The receiver validates:

- Update structure.
- Trust-domain identity.
- Parent references.
- Sequence progression.
- Signatures and authorization.
- Policy compatibility.
- Revocation implications.
- Evidence references.
- Resource limits.

### Stage 8: Conflict analysis

The receiver identifies divergent histories, duplicate identifiers, incompatible policies, and conflicting security records.

### Stage 9: Atomic state transition

Validated updates are applied atomically.

A partially applied security update MUST NOT be exposed as a committed state.

### Stage 10: Checkpoint publication

The receiver records the resulting state and checkpoint.

### Stage 11: Audit recording

The synchronization outcome SHOULD be recorded in the audit history.

## 12. Conflict detection

### 12.1 Sequence conflict

Two different updates claiming the same trust-domain sequence number indicate a possible fork.

The receiver MUST NOT choose one solely because it arrived later.

### 12.2 Parent conflict

An update referencing an unexpected parent checkpoint MUST trigger history validation.

### 12.3 State-digest conflict

Two checkpoints claiming the same domain and sequence but different state digests MUST be treated as conflicting.

### 12.4 History-digest conflict

Two checkpoints with incompatible history digests MUST trigger fork investigation.

### 12.5 Policy conflict

Concurrent changes to security policies MUST NOT be silently merged when their combined meaning is ambiguous.

### 12.6 Revocation conflict

A conflict involving revocation MUST be treated as security-critical.

A replica MUST NOT resolve a revocation conflict by selecting the less restrictive result.

### 12.7 Identity conflict

Conflicting identity or key-binding records MUST remain unresolved until authenticated evidence establishes the correct relationship.

## 13. Forks and split views

A fork occurs when one trust domain develops multiple incompatible histories.

A split view occurs when different participants receive or observe different authenticated histories.

Implementations SHOULD preserve both conflicting branches for investigation.

An implementation MUST NOT silently discard a branch that contains valid authenticated evidence of equivocation.

A fork report SHOULD include:

- Trust-domain identifier.
- Conflicting sequence numbers.
- Conflicting checkpoint digests.
- Parent references.
- Available signatures.
- Observation time.
- Reporting replica identity.
- Validation outcome.

A fork MUST NOT be resolved using wall-clock timestamps alone.

## 14. Equivocation

Equivocation occurs when an authorized signer or update authority authenticates incompatible statements for the same logical position or operation.

Detection SHOULD preserve the signed statements and the evidence needed to compare them.

An implementation MUST distinguish:

- Proven equivocation.
- Suspected equivocation.
- Inconsistent but unauthenticated data.
- Incomplete evidence.

A finding of equivocation SHOULD trigger an auditable security incident.

## 15. Conflict-resolution rules

The following rules apply to security-critical state:

1. Preserve all valid conflicting evidence.
2. Reject silent last-write-wins behavior.
3. Require explicit authorization for conflict resolution.
4. Preserve the original conflicting history.
5. Record the resolution decision and supporting evidence.
6. Publish a new checkpoint after resolution.
7. Ensure that the resulting history references the resolution event.

Non-security descriptive metadata MAY use a deterministic merge rule if the applicable policy explicitly permits it.

## 16. Freshness and staleness

### 16.1 Freshness metadata

Replicated security state SHOULD include:

- Last successful synchronization time.
- Latest accepted checkpoint time.
- Revocation data update time.
- Policy update time.
- Maximum permitted staleness.
- Last observed peer checkpoint.

### 16.2 Staleness categories

A proposed classification is:

- Fresh: within the configured freshness window.
- Stale: beyond the preferred freshness window.
- Expired: beyond the maximum permitted age.
- Unknown: freshness cannot be established.
- Conflicted: incompatible authenticated states are known.

### 16.3 Security behavior

A policy MAY define different freshness windows for different data classes.

Revocation data SHOULD have stricter freshness requirements than descriptive metadata.

When required freshness cannot be established, the trust result MUST NOT be promoted to trusted solely on the basis of cached data.

The result SHOULD be indeterminate or rejected according to policy.

## 17. Offline and partition behavior

A replica MAY continue offline operations using its last accepted local snapshot.

Offline decisions MUST identify the snapshot and its freshness limitations.

During a network partition:

- Local history MAY continue only under an explicitly defined authority model.
- Independent branches MUST remain distinguishable.
- A replica MUST NOT claim global agreement.
- Revocation freshness MUST continue to be evaluated.
- Security-critical operations MAY be denied when freshness requirements cannot be met.

After connectivity is restored, replicas MUST perform conflict detection before convergence.

## 18. Anti-rollback and anti-replay

A replica SHOULD persist its highest accepted checkpoint sequence and digest.

It MUST reject replayed updates that have already been accepted unless replay is part of an explicitly idempotent recovery operation.

A lower sequence MUST NOT replace a higher accepted sequence without authorized recovery.

An implementation SHOULD use authenticated monotonic storage where the deployment environment supports it.

The model does not guarantee rollback resistance if an attacker can replace all local state and trusted checkpoint material.

## 19. Deterministic application and merge

The application of a validated update MUST be deterministic.

Given the same:

- Starting state.
- Ordered update sequence.
- Policy version.
- Canonicalization profile.
- Validation rules.

A conforming implementation SHOULD produce the same resulting state digest.

Merge operations MUST declare their merge semantics.

Security-critical records MUST use explicit conflict handling rather than implicit field replacement.

## 20. Convergence

Replicas SHOULD converge when:

- They belong to the same trust domain.
- They eventually exchange all required updates.
- Their protocol and canonicalization profiles are compatible.
- Their update histories have no unresolved conflicts.
- The same deterministic merge rules are applied.
- Their authorization policies permit the resulting state.

Convergence MUST NOT be reported while unresolved forks or security-critical conflicts remain.

## 21. Idempotency

Synchronization operations SHOULD be idempotent.

Applying the same validated update more than once MUST NOT create duplicate logical records or change the resulting state unexpectedly.

Update identifiers MUST be stable and collision-resistant within their declared scope.

## 22. Trust evaluation under inconsistent state

A trust evaluation MUST identify the snapshot on which it depends.

If required replicas disagree, the implementation MUST distinguish local trust from globally confirmed trust.

A policy SHOULD define which consistency conditions are required for each operation.

Examples:

- Local artifact inspection MAY use a valid local snapshot.
- New trust-anchor enrollment SHOULD require stronger authorization and consistency checks.
- Revocation-sensitive verification SHOULD require sufficiently fresh revocation information.
- Global trust-policy changes SHOULD require explicit authorization and checkpoint validation.

An implementation MUST NOT silently treat an unavailable peer as agreement.

## 23. Atomicity and crash recovery

A trust-state update SHOULD be committed using a transactional or equivalent atomic mechanism.

The implementation SHOULD ensure that:

- The previous committed state remains recoverable until the new state is committed.
- An incomplete update is not exposed as committed.
- Recovery can identify the last valid checkpoint.
- Audit records distinguish attempted, committed, and aborted operations.

Crash recovery MUST validate persisted digests and checkpoint ancestry.

## 24. Audit requirements

Synchronization and consistency events SHOULD record:

- Operation identifier.
- Trust-domain identifier.
- Replica identity.
- Previous and resulting state versions.
- Previous and resulting state digests.
- Checkpoint references.
- Validation results.
- Conflict findings.
- Resolution decisions.
- Timestamps.
- Policy version.

Sensitive payloads SHOULD NOT be copied into audit records when a secure digest and reference are sufficient.

## 25. Privacy considerations

Replica advertisements SHOULD disclose only the metadata necessary for synchronization.

Implementations SHOULD avoid exposing:

- Private keys.
- Secret credentials.
- Unnecessary personal identity attributes.
- Confidential artifact contents.
- Internal network topology beyond operational need.

Access to synchronization and conflict reports SHOULD be controlled by policy.

## 26. Resource limits

Implementations MUST define limits for:

- Updates per synchronization session.
- Maximum update size.
- Checkpoint ancestry depth.
- Evidence references per update.
- Concurrent synchronization sessions.
- Fork branches retained.
- Conflict-report size.
- Synchronization duration.
- Pending updates.
- History reconstruction memory.

Exceeding a limit MUST produce an explicit incomplete or rejected result.

## 27. Proposed state advertisement example

The following JSON is illustrative and is not a finalized wire format.

    {
      "schema_version": "1.0",
      "trust_domain_id": "td-example-001",
      "replica_id": "replica-a",
      "protocol_version": "1.0",
      "state": {
        "sequence": 42,
        "digest_algorithm": "sha256",
        "state_digest": "0123456789abcdef",
        "history_digest": "abcdef0123456789",
        "checkpoint_id": "checkpoint-42"
      },
      "policy": {
        "version": 7,
        "digest": "policy-digest-example"
      },
      "revocation": {
        "sequence": 18,
        "last_updated": "2026-01-01T12:00:00Z",
        "freshness_status": "fresh"
      },
      "synchronization": {
        "last_successful_sync": "2026-01-01T12:05:00Z",
        "known_conflicts": 0
      }
    }

Production implementations MUST use the canonical serialization and digest rules defined by the applicable specifications.

## 28. Error and decision categories

A proposed consistency evaluation result includes:

- CONSISTENT
- LOCALLY_CONSISTENT
- EVENTUALLY_CONSISTENT
- STALE
- INCOMPLETE
- CONFLICTED
- FORK_DETECTED
- EQUIVOCATION_SUSPECTED
- EQUIVOCATION_CONFIRMED
- ROLLBACK_DETECTED
- REPLAY_DETECTED
- INVALID_CHECKPOINT
- INCOMPATIBLE_POLICY
- UNKNOWN

These categories describe consistency observations and MUST NOT be confused with the final trust decision.

## 29. Testing and acceptance criteria

A conforming implementation SHOULD test:

1. Identical replicas produce identical state digests.
2. Reordered dependent updates are rejected or deferred.
3. Duplicate updates are idempotent.
4. Lower-sequence updates cannot silently roll back state.
5. Conflicting same-sequence checkpoints are detected.
6. Conflicting history digests are detected.
7. Revocation conflicts cannot produce an unrestricted trusted result.
8. Stale revocation information is identified.
9. Missing checkpoint ancestry produces an incomplete result.
10. Network partitions do not produce false global-consistency claims.
11. Concurrent policy changes are not silently merged.
12. Fork evidence is preserved.
13. Equivocation evidence is distinguishable from malformed data.
14. Crash recovery restores the last valid committed state.
15. Resource limits are enforced.
16. Synchronization produces auditable outcomes.
17. Equivalent inputs produce deterministic results.
18. Unauthorized resolution attempts are rejected.

## 30. Security limitations

This model does not itself provide:

- Distributed consensus.
- Byzantine fault tolerance.
- Guaranteed global freshness.
- Guaranteed availability during partitions.
- Trusted time.
- Secure hardware monotonic counters.
- Protection against compromise of every trust anchor.
- Automatic resolution of every conflicting history.

These properties require additional protocols, deployment assumptions, and implementation-specific guarantees.

## 31. Implementation status

This document defines a proposed consistency model.

It does not claim that VERITAS-RS currently implements:

- Distributed trust replication.
- Peer synchronization.
- Consensus.
- Fork resolution.
- Equivocation detection.
- Global freshness guarantees.
- Atomic distributed commits.

Each capability MUST be implemented, tested, documented, and independently evaluated before it is described as supported.

## 32. Related specifications

- `trust-store-format.md`
- `trust-evaluation.md`
- `revocation-format.md`
- `delegation-format.md`
- `trust-policy-format.md`
- `trust-evidence-format.md`
- `trust-store-update-protocol.md`
- `trust-distribution-format.md`
- `trust-checkpoint-format.md`
- `trust-history-verification.md`
- `canonicalization.md`
- `digest-format.md`
