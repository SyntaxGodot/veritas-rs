# Phase 7 — Production Integration Plan

**Project:** VERITAS-RS  
**Phase:** 7  
**File:** 251  
**Status:** Planned  
**Objective:** Transform documented specifications and reference models into integrated, tested production capabilities.

---

## 1. Mission

Phase 7 moves VERITAS-RS from architectural specification and reference-model development toward a production implementation.

The central engineering principle is:

> A capability is complete only when its production implementation, integration tests, security properties, and operational behavior have been demonstrated.

A specification or standalone test is not sufficient evidence of implementation.

## 2. Engineering priorities

| Priority | Workstream | Expected result |
|---|---|---|
| P0 | Workspace reliability | Reproducible successful build |
| P0 | Cryptographic foundations | Real signature and key verification |
| P0 | Canonicalization | Deterministic canonical bytes |
| P0 | Trust engine | Integrated trust decisions |
| P1 | Trust store | Authenticated updates and persistence |
| P1 | Archive engine | Safe archive processing |
| P1 | Provenance | Content-bound evidence |
| P1 | Audit | Verifiable event history |
| P2 | Distributed trust | Replica consistency and recovery |
| P2 | Research evaluation | Reproducible experiments |

## 3. Implementation rules

1. Inspect existing production code before modifying it.
2. Reuse established workspace dependencies where possible.
3. Avoid duplicate implementations of existing functionality.
4. Keep security-sensitive operations behind explicit APIs.
5. Reject malformed and ambiguous input.
6. Prefer typed errors over string-only errors.
7. Avoid panics on untrusted input.
8. Use checked arithmetic for resource accounting.
9. Define serialization and versioning rules.
10. Test production modules rather than reproducing their logic in test files.
11. Document every security assumption.
12. Never claim cryptographic verification without actual cryptographic verification.

## 4. Workstream A — Workspace reliability

Tasks:

- Verify the Rust compiler and Cargo versions.
- Verify the workspace manifest.
- Inspect every crate manifest.
- Resolve missing workspace dependencies.
- Resolve missing lint inheritance.
- Run formatting checks.
- Run compilation checks.
- Run unit and integration tests.
- Configure Windows and Linux CI.
- Record reproducible build instructions.

Acceptance criteria:

- Clean workspace compilation.
- Reproducible test execution.
- No unexplained build failures.
- Documented compiler requirements.

## 5. Workstream B — Cryptographic foundations

Tasks:

- Parse supported public-key formats.
- Validate key parameters.
- Derive fingerprints from actual public keys.
- Verify Ed25519 signatures.
- Implement additional algorithms only when required.
- Define signing-message domain separation.
- Reject unsupported algorithms.
- Add official test vectors.
- Add adversarial malformed-key tests.

Acceptance criteria:

- Valid signatures pass.
- Invalid signatures fail.
- Modified messages fail verification.
- Unsupported algorithms fail closed.
- Key metadata cannot override parsed key properties.

## 6. Workstream C — Canonicalization

Tasks:

- Implement the selected canonicalization profile.
- Reject duplicate object keys.
- Define Unicode behavior.
- Define number handling.
- Define string escaping.
- Produce deterministic byte sequences.
- Add conformance vectors.
- Verify behavior across supported platforms.

Acceptance criteria:

- Equivalent supported inputs produce identical canonical bytes.
- Ambiguous inputs are rejected.
- Digests are calculated over defined canonical bytes.

## 7. Workstream D — Integrated trust engine

Tasks:

- Implement trust anchors.
- Implement identity resolution.
- Validate delegation chains.
- Intersect delegation scopes.
- Enforce delegation depth.
- Integrate revocation.
- Implement deterministic policy evaluation.
- Produce evidence-backed decisions.
- Support historical trust evaluation.

Acceptance criteria:

- Trust decisions are deterministic.
- Trust paths are authenticated.
- Revocation and expiration are enforced.
- Unknown and indeterminate states remain explicit.

## 8. Workstream E — Trust-store persistence

Tasks:

- Define the production trust-store model.
- Validate all records before updates.
- Authenticate update authorization.
- Prevent rollback.
- Detect version conflicts.
- Implement atomic persistence.
- Handle interrupted writes.
- Preserve audit evidence.
- Add recovery tests.

Acceptance criteria:

- Unauthorized updates are rejected.
- Failed updates do not partially modify committed state.
- Rollbacks are detected.
- Recovery behavior is tested.

## 9. Workstream F — Archive processing

Tasks:

- Implement archive format detection.
- Parse archive entries safely.
- Enforce path security.
- Reject unsupported entry types.
- Enforce streaming resource limits.
- Verify content digests.
- Implement safe extraction.
- Handle interrupted processing.
- Generate structured verification reports.

Acceptance criteria:

- Malformed archives are rejected safely.
- Traversal and unsafe entry types are rejected.
- Resource limits are enforced during processing.
- Actual extracted content is verified.

## 10. Workstream G — Provenance and audit

Tasks:

- Bind provenance to content digests.
- Authenticate execution attestations.
- Validate environment and dependency evidence.
- Implement canonical audit events.
- Verify audit chains.
- Authenticate checkpoints.
- Detect missing and altered history.
- Document privacy and retention controls.

Acceptance criteria:

- Evidence can be independently verified.
- Audit history has explicit authentication guarantees.
- Provenance claims distinguish asserted metadata from verified facts.

## 11. Workstream H — Distributed trust

Tasks:

- Authenticate replicas.
- Exchange signed state advertisements.
- Validate checkpoints.
- Transfer updates safely.
- Detect conflicting histories.
- Preserve equivocation evidence.
- Recover from interrupted synchronization.
- Define consistency guarantees.

Acceptance criteria:

- Invalid updates are rejected.
- Conflicting histories are identified.
- Recovery does not silently discard evidence.
- The system makes no unsupported consensus claims.

## 12. Testing strategy

Every production capability should have:

- Unit tests.
- Integration tests.
- Negative tests.
- Property-based tests where appropriate.
- Fuzz tests for untrusted parsers.
- Resource-limit tests.
- Determinism tests.
- Regression tests.
- Cross-platform tests where applicable.

Tests must call production APIs.

## 13. Security review

For every security-sensitive component, record:

- Protected assets.
- Attacker capabilities.
- Trust assumptions.
- Attack surfaces.
- Security invariants.
- Failure behavior.
- Resource constraints.
- Evidence required for verification.
- Known limitations.

## 14. Research requirements

The implementation must preserve the ability to:

- Reproduce experiments.
- Compare baseline systems.
- Measure verification overhead.
- Measure memory consumption.
- Evaluate false acceptance and rejection behavior.
- Evaluate adversarial input handling.
- Publish reproducible artifacts.

Research claims must be supported by measured results.

## 15. Phase 7 milestones

| Milestone | Description |
|---|---|
| M7.1 | Workspace builds and tests reliably |
| M7.2 | Cryptographic verification is integrated |
| M7.3 | Canonicalization is implemented |
| M7.4 | Trust engine is integrated |
| M7.5 | Trust-store persistence is secure |
| M7.6 | Archive processing is integrated |
| M7.7 | Provenance and audit are integrated |
| M7.8 | Distributed trust is validated |
| M7.9 | Research evaluation is reproducible |

## 16. Definition of completion

Phase 7 is complete only when the implemented capabilities have production-level integration tests, documented security assumptions, reproducible build evidence, and independently reviewable verification results.

The existence of planned files or passing standalone reference-model tests does not satisfy this requirement.
