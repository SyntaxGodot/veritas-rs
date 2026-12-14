# VERITAS-RS Key Management Security Audit

**Audit version:** 1.0  
**Status:** Preliminary engineering review  
**Scope:** Trusted keys, key rotation, event chains, checkpoints,
snapshot serialization, and snapshot integrity.

## 1. Purpose

This document identifies security properties that the key-management
subsystem should satisfy before it is used to protect research artifacts
or production verification records.

This is not an independent penetration test or formal security proof.

## 2. Threat model

The design should consider:

- Accidental snapshot corruption.
- Unauthorized modification of persisted records.
- Replay of obsolete key-management state.
- Use of revoked signing keys.
- Malformed serialized input.
- Incomplete writes and process interruption.
- Compromised signing credentials.
- Concurrent key-management operations.
- Malicious or inconsistent event histories.

Out of scope for the initial implementation:

- Protection against a fully compromised operating system.
- Hardware-backed key isolation.
- Guaranteed availability under denial-of-service attacks.
- Proof that a signed experiment is scientifically correct.

## 3. Preliminary findings

| ID | Finding | Priority |
|---|---|---|
| KM-001 | Snapshot digests are not signatures. | Critical |
| KM-002 | A hash chain can be recomputed if all records are replaceable. | High |
| KM-003 | Snapshot replacement and crash recovery need stronger guarantees. | High |
| KM-004 | Serialized state must be validated after deserialization. | High |
| KM-005 | Key revocation and rotation need explicit lifecycle semantics. | High |
| KM-006 | Concurrent modifications are not coordinated. | Medium |
| KM-007 | Key identifiers need canonical validation. | Medium |
| KM-008 | Audit history needs external anchoring for stronger tamper evidence. | High |

## 4. Required controls

### 4.1 Cryptographic authentication

- Sign canonical snapshot payloads.
- Bind signatures to a domain separator and schema version.
- Include a stable signer identifier.
- Verify signatures against explicitly trusted public keys.
- Reject unknown and revoked signers.
- Never treat a digest as proof of authorship.

### 4.2 Replay protection

- Include monotonically increasing snapshot generations.
- Bind checkpoints to experiment and registry identifiers.
- Retain the last accepted generation outside the replaceable snapshot.
- Reject older generations unless an authorized recovery procedure is used.

### 4.3 Serialization

- Validate all deserialized objects.
- Reject unsupported schema versions.
- Define migration rules explicitly.
- Limit input size before parsing untrusted snapshots.
- Avoid relying on Serde derives as validation.

### 4.4 Persistence

- Use a unique temporary file.
- Flush and synchronize written data.
- Use an atomic replacement strategy appropriate to the operating system.
- Protect against concurrent writers.
- Define recovery behavior for interrupted writes.
- Preserve the last known-good snapshot.

### 4.5 Key lifecycle

- Define registration, activation, rotation, revocation, and retirement.
- Record the reason and effective time for lifecycle changes.
- Prevent revoked keys from signing new records.
- Define how historical signatures are treated after revocation.
- Document emergency key-compromise recovery.

## 5. Verification requirements

The following tests are required:

1. Modified snapshot payload is rejected.
2. Modified signature is rejected.
3. Unknown signer is rejected.
4. Revoked signer is rejected for new signatures.
5. Old snapshot generation is rejected.
6. Unsupported schema version is rejected.
7. Truncated snapshot is rejected safely.
8. Concurrent update attempts cannot silently overwrite each other.
9. Interrupted writes preserve a recoverable previous snapshot.
10. Key rotation either commits completely or leaves state unchanged.

## 6. Research limitations

Cryptographic integrity does not establish scientific validity.

A valid signature proves that the corresponding signing key authorized
a particular payload, assuming the key was not compromised.

It does not prove:

- That the experiment was executed correctly.
- That the dataset was valid.
- That the model was unbiased.
- That the reported metrics are scientifically meaningful.
- That the signer is a legitimate institution.

These properties require separate verification procedures.

## 7. Release gates

Before describing the subsystem as production-ready:

- [ ] All workspace tests pass.
- [ ] Formatting and Clippy checks pass.
- [ ] Deserialization validation is comprehensive.
- [ ] Snapshot signing is implemented and tested.
- [ ] Replay protection is implemented.
- [ ] Persistence recovery is tested.
- [ ] Key lifecycle behavior is documented.
- [ ] Threat-model review is completed.
- [ ] Independent security review is performed.

## 8. Recommended implementation order

1. Correct API and serialization inconsistencies.
2. Add authenticated snapshot envelopes.
3. Add generation-based replay protection.
4. Implement robust persistence and recovery.
5. Add lifecycle and revocation policy tests.
6. Add fuzzing and property-based tests.
7. Publish the threat model and security limitations.
