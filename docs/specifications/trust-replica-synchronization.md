# Trust Replica Synchronization Protocol

**Specification ID:** VERITAS-TRUST-REPLICA-SYNC-001  
**Status:** Proposed  
**Version:** 1.0.0  
**Scope:** Synchronization of authenticated trust state between independent replicas.

## 1. Purpose

This specification defines a protocol for exchanging trust-state updates between VERITAS-RS replicas.

Its objectives are to:

- Authenticate synchronization participants.
- Verify trust-domain compatibility.
- Exchange checkpoints and update history.
- Discover missing updates.
- Validate transferred records before application.
- Detect replay, rollback, forks, and equivocation.
- Apply validated updates atomically.
- Preserve audit evidence.
- Recover safely from interrupted synchronization.

This is a proposed protocol. It does not claim that distributed synchronization is currently implemented.

## 2. Scope

The protocol covers:

- Peer identification and authentication.
- Synchronization negotiation.
- State advertisements.
- Checkpoint discovery.
- Update transfer.
- Validation and authorization.
- Conflict detection.
- Atomic application.
- Acknowledgment.
- Recovery and audit.

Transport security, distributed consensus, and peer discovery are outside the scope of this specification.

## 3. Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY express requirements.

Implementations MUST document deviations from mandatory requirements.

## 4. Protocol participants

### 4.1 Initiator

The initiator begins a synchronization session and requests state information from another replica.

### 4.2 Responder

The responder authenticates the initiator and provides the state information authorized by local policy.

### 4.3 Synchronization authority

A synchronization authority is an identity authorized to approve or coordinate a synchronization operation.

It MAY be one of the participating replicas or a separately configured authority.

### 4.4 Trust domain

A trust domain identifies the logical security scope in which the replicated state is valid.

A synchronization session MUST identify exactly one target trust domain.

## 5. Protocol assumptions

The protocol assumes:

- Participants can authenticate peers using an explicitly configured mechanism.
- Cryptographic signatures can be verified against configured trust material.
- Checkpoints have a defined canonical representation.
- Trust updates have stable identifiers.
- Replicas can persist accepted state and synchronization metadata.
- Implementations enforce resource limits.

The protocol does not assume that authenticated peers are honest.

## 6. Synchronization security properties

A conforming implementation SHOULD provide:

1. Peer authentication.
2. Trust-domain isolation.
3. Update authenticity verification.
4. Update integrity verification.
5. Replay detection.
6. Rollback detection.
7. Deterministic update validation.
8. Explicit conflict reporting.
9. Atomic local state transitions.
10. Auditable synchronization outcomes.

A successful transport connection MUST NOT be interpreted as successful trust synchronization.

## 7. Session identity

Every synchronization session MUST have a unique session identifier.

The identifier SHOULD be generated using a cryptographically secure random source.

The session record SHOULD contain:

- Session identifier.
- Initiator replica identifier.
- Responder replica identifier.
- Trust-domain identifier.
- Protocol version.
- Session creation time.
- Negotiated capabilities.
- Session expiration.
- Final outcome.

Session identifiers MUST NOT be reused intentionally.

## 8. Protocol messages

The following logical message types are proposed:

| Message | Purpose |
|---|---|
| SYNC_HELLO | Initiate synchronization |
| SYNC_CHALLENGE | Request peer proof |
| SYNC_AUTH | Submit authentication evidence |
| SYNC_ACCEPT | Accept session negotiation |
| SYNC_REJECT | Reject session negotiation |
| STATE_ADVERTISEMENT | Publish current replica state |
| CHECKPOINT_REQUEST | Request checkpoint information |
| CHECKPOINT_RESPONSE | Return checkpoint information |
| UPDATE_REQUEST | Request missing updates |
| UPDATE_BATCH | Transfer update records |
| VALIDATION_RESULT | Report validation outcomes |
| CONFLICT_REPORT | Report incompatible histories |
| COMMIT_REQUEST | Request local application |
| COMMIT_ACK | Confirm committed state |
| SYNC_ABORT | Terminate an incomplete session |
| SYNC_COMPLETE | Report completed synchronization |

These are logical message names, not finalized wire identifiers.

## 9. Session establishment

### 9.1 Initial request

The initiator sends SYNC_HELLO containing:

- Session identifier.
- Protocol version.
- Initiator identity.
- Target trust-domain identifier.
- Supported capabilities.
- Requested synchronization scope.
- Nonce.

### 9.2 Challenge

The responder MAY issue SYNC_CHALLENGE.

The challenge SHOULD include:

- Session identifier.
- Responder identity.
- Fresh challenge nonce.
- Expiration time.
- Requested authentication method.

### 9.3 Authentication

The initiator provides SYNC_AUTH.

The authentication evidence MUST bind the response to:

- The session identifier.
- Both participant identities.
- The trust-domain identifier.
- The challenge nonce.
- The negotiated protocol version.

### 9.4 Session acceptance

The responder validates the authentication evidence and local authorization policy.

If successful, it returns SYNC_ACCEPT.

Otherwise, it returns SYNC_REJECT with a non-sensitive reason code.

### 9.5 Authentication failure

A failed authentication MUST terminate the session.

A failed peer authentication MUST NOT modify trust state.

## 10. Negotiation

Participants SHOULD negotiate:

- Protocol version.
- Supported digest algorithms.
- Canonicalization profile.
- Checkpoint format version.
- Update format version.
- Maximum batch size.
- Maximum message size.
- Supported synchronization capabilities.
- Compression support, if any.

Negotiation MUST NOT silently weaken mandatory security requirements.

Unsupported mandatory capabilities MUST cause rejection.

## 11. State advertisement

After session acceptance, each participant SHOULD provide a state advertisement.

The advertisement MUST identify:

- Trust-domain identifier.
- Replica identifier.
- Current sequence number.
- State digest.
- History digest.
- Latest checkpoint identifier.
- Policy version and digest.
- Revocation sequence and freshness.
- Canonicalization profile.
- Known conflict status.

Advertisements MUST be authenticated or cryptographically bound to the authenticated session.

## 12. Synchronization planning

The initiator compares the local advertisement with the responder advertisement.

The synchronization plan SHOULD classify the relationship as:

- IDENTICAL_STATE
- REMOTE_AHEAD
- LOCAL_AHEAD
- COMMON_ANCESTOR
- DIVERGENT_HISTORY
- UNKNOWN_ANCESTRY
- INCOMPATIBLE_DOMAIN
- INCOMPATIBLE_PROTOCOL

A synchronization plan MUST NOT assume that the higher sequence number is automatically the correct history.

## 13. Checkpoint discovery

If replicas do not share the same latest checkpoint, they SHOULD identify a common verified ancestor.

The discovery process MAY use:

- Checkpoint identifiers.
- Parent checkpoint references.
- Sequence ranges.
- History digests.
- Authenticated checkpoint indexes.

A missing ancestor MUST produce an incomplete result until the history can be verified.

Implementations MUST limit ancestry traversal depth and total records processed.

## 14. Update selection

The initiator requests updates required to reach the target state.

An update request SHOULD specify:

- Trust-domain identifier.
- Known checkpoint.
- Requested sequence range.
- Known update identifiers.
- Maximum number of records.
- Maximum total transfer size.

The responder MUST verify that the requester is authorized to receive the requested information.

## 15. Update transfer

Updates SHOULD be transferred in bounded batches.

Each update MUST contain or reference:

- Update identifier.
- Trust-domain identifier.
- Sequence number.
- Parent checkpoint reference.
- Update type.
- Canonical payload digest.
- Authorization evidence.
- Creation time.
- Required dependency references.

A receiver MUST validate the digest of every transferred payload.

An update MUST NOT be applied merely because its transfer completed successfully.

## 16. Update ordering

Updates MUST be validated according to their declared dependency relationships.

A receiver MUST NOT apply an update while a mandatory predecessor is missing.

Independent updates MAY be validated concurrently.

Their application order MUST remain deterministic when the resulting state depends on ordering.

## 17. Validation pipeline

Every received update SHOULD pass the following validation stages:

1. Message structure validation.
2. Size and resource validation.
3. Trust-domain validation.
4. Update identifier validation.
5. Digest verification.
6. Signature verification.
7. Signer authorization.
8. Sequence validation.
9. Parent-reference validation.
10. Policy compatibility validation.
11. Revocation consistency validation.
12. Delegation validation.
13. Evidence-reference validation.
14. Conflict detection.
15. Replay detection.

A failed mandatory stage MUST prevent the update from being committed.

Validation findings SHOULD identify the failed stage and a stable error code.

## 18. Authorization

Authentication establishes the identity of a participant.

Authorization establishes which operations that participant may perform.

A replica MUST NOT infer update authority from successful peer authentication.

Authorization MUST consider:

- Trust-domain scope.
- Update type.
- Signer identity.
- Delegation constraints.
- Applicable policy.
- Key status.
- Revocation status.
- Authorization validity period.

## 19. Replay protection

The receiver SHOULD maintain a durable record of accepted update identifiers.

An update identifier already accepted MUST NOT create a second logical update.

An update with an old sequence number MUST be checked against the accepted checkpoint history.

A replay attempt SHOULD produce an auditable finding.

## 20. Rollback protection

The receiver MUST compare incoming checkpoint ancestry against its highest accepted checkpoint.

A lower checkpoint MUST NOT replace a higher accepted checkpoint without an authorized recovery procedure.

Rollback detection MUST consider both sequence number and checkpoint identity.

A sequence number alone is insufficient to establish checkpoint authenticity.

## 21. Conflict detection

The synchronization engine MUST detect at least:

- Different updates at the same sequence.
- Different state digests for the same checkpoint position.
- Incompatible history digests.
- Missing parent references.
- Conflicting revocation records.
- Incompatible policy updates.
- Conflicting key identity bindings.
- Duplicate update identifiers with different payloads.

Security-critical conflicts MUST NOT be automatically resolved through last-write-wins.

## 22. Conflict handling

When a conflict is detected, the receiver SHOULD:

1. Preserve the received evidence.
2. Preserve the current committed state.
3. Stop the affected update chain.
4. Produce a conflict report.
5. Mark the synchronization session as conflicted.
6. Record an audit event.
7. Require an authorized resolution procedure.

The receiver MAY continue processing unrelated trust domains or independent update chains if isolation can be guaranteed.

## 23. Atomic application

Validated updates MUST be applied transactionally or through an equivalent atomic state transition.

The implementation SHOULD:

- Create a staging area.
- Validate the complete proposed transition.
- Compute the resulting state digest.
- Verify the resulting checkpoint.
- Persist the new state.
- Publish the new committed version.
- Record the commit event.

A failed commit MUST leave the previous committed state recoverable.

Partial application MUST NOT be exposed as successful synchronization.

## 24. Commit acknowledgment

After successful local commitment, the receiver SHOULD return COMMIT_ACK.

The acknowledgment SHOULD contain:

- Session identifier.
- Committed checkpoint identifier.
- Sequence number.
- State digest.
- History digest.
- Commit result.
- Acknowledgment time.

An acknowledgment MUST identify the state actually committed.

A transfer acknowledgment MUST NOT be confused with a commit acknowledgment.

## 25. Synchronization completion

SYNC_COMPLETE SHOULD report:

- Session identifier.
- Final synchronization status.
- Initial local checkpoint.
- Final local checkpoint.
- Number of updates received.
- Number of updates accepted.
- Number of updates rejected.
- Number of conflicts.
- Validation summary.
- Audit reference.

Possible outcomes include:

- COMPLETED
- COMPLETED_WITH_WARNINGS
- NO_CHANGES
- REJECTED
- CONFLICTED
- INCOMPLETE
- ABORTED
- TIMED_OUT

A completed session MUST NOT imply global consistency with all replicas.

## 26. Interrupted sessions

If communication is interrupted:

- The previous committed state MUST remain valid.
- Uncommitted staging data MUST NOT be treated as committed.
- The session SHOULD be marked incomplete.
- A retry MAY reuse validated transfer data if integrity is rechecked.
- Expired session credentials MUST NOT be reused.
- A new session MUST perform fresh authentication.

Recovery MUST be idempotent.

## 27. Retry behavior

Retries SHOULD use bounded exponential backoff with jitter.

Implementations MUST limit:

- Retry count.
- Total retry duration.
- Concurrent retries.
- Repeated authentication attempts.
- Repeated transfer of identical invalid data.

Retry exhaustion MUST produce an explicit incomplete or failed result.

## 28. Offline behavior

A replica MAY continue local operations while disconnected.

Its trust decisions MUST identify the local checkpoint and freshness state.

A disconnected replica MUST NOT report synchronization success or global agreement.

After reconnection, it MUST compare checkpoint ancestry before applying remote updates.

## 29. Transport security

The protocol MAY operate over a secure authenticated transport.

Transport encryption protects communication in transit but does not replace update-level authentication.

Implementations SHOULD use mutually authenticated channels where appropriate.

Sensitive synchronization payloads SHOULD be encrypted in transit and protected at rest.

## 30. Resource limits

Implementations MUST define limits for:

- Message size.
- Batch size.
- Total session transfer size.
- Number of updates.
- Checkpoint ancestry depth.
- Concurrent sessions.
- Session lifetime.
- Validation time.
- Staging storage.
- Retry count.
- Conflict report size.

Resource exhaustion MUST NOT cause partially validated data to be committed.

## 31. Privacy

Synchronization SHOULD transfer only the information necessary for the requested trust-state operation.

Implementations SHOULD support authorization-based filtering of sensitive evidence.

Logs SHOULD avoid recording secret key material, credentials, or unnecessary payload contents.

## 32. Audit events

The following events SHOULD be auditable:

- Session initiated.
- Peer authenticated.
- Peer rejected.
- Synchronization negotiated.
- State advertised.
- Checkpoint requested.
- Update transferred.
- Update validated.
- Update rejected.
- Conflict detected.
- Commit requested.
- Commit completed.
- Session interrupted.
- Recovery performed.
- Synchronization completed.

Audit events SHOULD include stable identifiers and checkpoint references.

## 33. Proposed synchronization request example

The following JSON is illustrative and is not a finalized wire format.

    {
      "message_type": "SYNC_HELLO",
      "protocol_version": "1.0",
      "session_id": "session-example-001",
      "initiator": {
        "replica_id": "replica-a"
      },
      "target": {
        "trust_domain_id": "td-example-001",
        "replica_id": "replica-b"
      },
      "capabilities": {
        "checkpoint_format": "1.0",
        "update_format": "1.0",
        "canonicalization": "VERITAS-CJSON-1",
        "digest_algorithms": [
          "sha256"
        ]
      },
      "requested_scope": {
        "include_trust_updates": true,
        "include_revocations": true,
        "include_policy_updates": true,
        "include_evidence": true
      },
      "nonce": "example-fresh-session-nonce"
    }

Production implementations MUST define canonical serialization, authentication, and signature coverage for every message type.

## 34. Error categories

Proposed stable error categories include:

- SYNC_INVALID_MESSAGE
- SYNC_UNSUPPORTED_VERSION
- SYNC_AUTHENTICATION_FAILED
- SYNC_AUTHORIZATION_FAILED
- SYNC_DOMAIN_MISMATCH
- SYNC_CAPABILITY_MISMATCH
- SYNC_CHECKPOINT_MISSING
- SYNC_INVALID_CHECKPOINT
- SYNC_INVALID_UPDATE
- SYNC_INVALID_SIGNATURE
- SYNC_REPLAY_DETECTED
- SYNC_ROLLBACK_DETECTED
- SYNC_CONFLICT_DETECTED
- SYNC_REVOCATION_CONFLICT
- SYNC_POLICY_CONFLICT
- SYNC_RESOURCE_LIMIT
- SYNC_STORAGE_FAILURE
- SYNC_TIMEOUT
- SYNC_INTERRUPTED
- SYNC_INCOMPLETE

Error responses SHOULD avoid disclosing sensitive internal information to unauthorized peers.

## 35. Testing and acceptance criteria

A conforming implementation SHOULD test:

1. Successful mutual peer authentication.
2. Rejection of unauthenticated peers.
3. Rejection of unauthorized update signers.
4. Trust-domain mismatch handling.
5. Protocol capability negotiation.
6. State advertisement verification.
7. Common checkpoint discovery.
8. Missing ancestry detection.
9. Ordered update validation.
10. Duplicate update idempotency.
11. Replay rejection.
12. Rollback rejection.
13. Conflicting sequence detection.
14. Conflicting history digest detection.
15. Revocation conflict handling.
16. Policy conflict handling.
17. Atomic commit behavior.
18. Crash during staging.
19. Crash during commit.
20. Recovery after interrupted synchronization.
21. Resource exhaustion handling.
22. Audit record completeness.
23. Deterministic synchronization outcomes.
24. Rejection of tampered update batches.
25. Safe behavior during network partitions.

## 36. Security limitations

This protocol does not independently guarantee:

- Distributed consensus.
- Byzantine fault tolerance.
- Global freshness.
- Global availability.
- Honest peer behavior.
- Trusted timestamps.
- Secure hardware storage.
- Correctness of every external trust authority.

These properties depend on additional protocols, trust assumptions, and implementation controls.

## 37. Implementation status

This document describes a proposed synchronization protocol.

It does not claim that VERITAS-RS currently provides:

- Network-based replica synchronization.
- Peer authentication for this protocol.
- Distributed update transfer.
- Atomic distributed commits.
- Automatic fork resolution.
- Global consistency guarantees.

Each capability MUST be implemented and tested before being advertised as supported.

## 38. Related specifications

- `trust-consistency-model.md`
- `trust-store-format.md`
- `trust-store-update-protocol.md`
- `trust-distribution-format.md`
- `trust-checkpoint-format.md`
- `trust-history-verification.md`
- `trust-evaluation.md`
- `revocation-format.md`
- `delegation-format.md`
- `trust-policy-format.md`
- `trust-evidence-format.md`
- `canonicalization.md`
- `digest-format.md`
