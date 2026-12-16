# VERITAS-RS Implementation Gap Analysis

**Document status:** Research planning document  
**Phase:** 6 — Research-grade integration and validation  
**Version:** 1.0.0  
**Date:** 2026-12-16

---

## 1. Purpose

This document identifies the implementation and evidence gaps between:

1. The proposed VERITAS-RS architecture and specifications.
2. Existing Rust modules and command-line functionality.
3. Standalone regression models and integration tests.
4. Independently verified production behavior.
5. Claims that could eventually be supported in a scientific publication.

The existence of a specification, test fixture, or reference model does not establish that the corresponding production capability exists.

This distinction is essential for security, reproducibility, and scientific integrity.

## 2. Evidence classifications

Every capability must be assigned an explicit evidence classification.

| Classification | Meaning |
|---|---|
| Specified | A documented design or protocol exists. |
| Modeled | A standalone reference implementation exists. |
| Implemented | Production source code implements the capability. |
| Tested | Automated tests exercise the production implementation. |
| Independently verified | Independent evidence supports the implementation claim. |
| Published | A scientific publication presents the methodology and results. |

A capability must not be promoted to a stronger classification without corresponding evidence.

## 3. Gap categories

### 3.1 Cryptographic correctness

Required capabilities:

- Public-key parsing and validation.
- Actual signature generation and verification.
- Public-key fingerprint derivation.
- Algorithm and parameter validation.
- Domain-separated signing messages.
- Canonical serialization before signing.
- Constant-time comparison where appropriate.
- Cryptographic test vectors.
- Negative and malformed-input tests.
- Key lifecycle and compromise handling.

Known risks requiring verification:

- Metadata must never substitute for cryptographic key properties.
- A correctly formatted fingerprint is not proof of key identity.
- A signature-valid result does not imply that the signer is trusted.
- Algorithm identifiers must be bound to the actual cryptographic implementation.
- Signature verification must reject unsupported or ambiguous encodings.

### 3.2 Canonicalization

Required capabilities:

- A precise canonicalization implementation.
- Duplicate JSON key rejection.
- Deterministic object-key ordering.
- Defined number handling.
- Defined string escaping.
- Explicit Unicode handling.
- Stable byte-level test vectors.
- Cross-platform conformance tests.

The proposed canonicalization specification must not be treated as implemented merely because JSON serialization is deterministic in a local test.

### 3.3 Trust evaluation

Required capabilities:

- Authenticated trust anchors.
- Key identity verification.
- Delegation chain construction.
- Scope intersection.
- Delegation depth limits.
- Expiration validation.
- Revocation validation.
- Historical trust evaluation.
- Policy composition.
- Deterministic trust decisions.
- Evidence-backed explanations.

The trust engine must distinguish:

- Trusted.
- Untrusted.
- Unknown.
- Indeterminate.

Unknown or incomplete trust evidence must not silently become trusted.

### 3.4 Trust-store security

Required capabilities:

- Authenticated trust-store updates.
- Anti-rollback protection.
- Version conflict detection.
- Atomic persistence.
- Crash recovery.
- Concurrent update handling.
- Signed checkpoints.
- Historical reconstruction.
- Replica consistency verification.
- Fork and equivocation detection.

A digest of a serialized store is not proof that an authorized party produced that store.

### 3.5 Archive security

Required capabilities:

- Actual archive parsing.
- Archive format identification.
- Entry type inspection.
- Path traversal protection.
- Symlink and hardlink policy enforcement.
- Duplicate path detection.
- Case collision handling.
- Unicode collision handling.
- Resource limits enforced during streaming.
- Safe extraction.
- Content digest verification.
- Interrupted operation recovery.

Metadata-only validation does not establish the safety of archive extraction.

### 3.6 Provenance and reproducibility

Required capabilities:

- Authenticated provenance records.
- Environment capture.
- Dependency and lockfile inspection.
- Execution attestations.
- Input and output content binding.
- Reproducibility comparison.
- Explicit nondeterminism reporting.
- Independent reproduction experiments.

A matching fingerprint does not prove that an experiment was executed under the claimed conditions.

### 3.7 Auditability

Required capabilities:

- Append-only event records.
- Authenticated event origins.
- Canonical event serialization.
- Hash-chain validation.
- Signed checkpoints.
- Missing-event detection.
- Rollback detection.
- Retention and privacy policy.
- Independent audit verification.

A hash chain alone cannot prevent an attacker with control of the entire log from constructing an alternative history.

## 4. Current evidence review

The following files in the Phase 6 sequence are primarily reference models, specifications, or research documentation.

| Area | Evidence delivered | Additional production evidence required |
|---|---|---|
| Trust fork detection | Regression model | Authenticated checkpoint ancestry |
| Equivocation | Regression model | Real signature and identity verification |
| Checkpoints | Structural validation model | Signed checkpoint verification |
| Trust consistency | Snapshot comparison model | Authenticated replica state |
| Trust history | Update-chain model | Canonical and authenticated history |
| Trust evidence | Metadata validation model | Payload integrity and source authentication |
| Trust security | Input regression model | Production security integration |
| Input fuzzing | Structural JSON model | Fuzzing production parsers |
| Resource limits | Metadata limit model | Measured streaming resource enforcement |
| Determinism | Serialization regression model | Canonical cross-platform conformance |
| Policy | Standalone policy model | Production policy engine integration |
| Revocation | Metadata regression model | Signed revocation and authenticated history |
| Delegation | Standalone chain model | Cryptographic delegation verification |
| Identity | Fingerprint reference model | Actual public-key parsing and identity authentication |
| Trust store | Store reference model | Signed updates and atomic persistence |

These tests should be interpreted as design-level regression assets until they exercise production modules directly.

## 5. Priority matrix

Priority levels:

- P0: Required before security claims.
- P1: Required before a credible integrated prototype.
- P2: Required before broad research evaluation.
- P3: Important for production maturity.

| Priority | Workstream | Required outcome |
|---|---|---|
| P0 | Build and workspace | Reproducible successful workspace build |
| P0 | Cryptography | Verified real signatures and key parsing |
| P0 | Canonicalization | Stable canonical byte representation |
| P0 | Trust evaluation | Authenticated fail-closed trust decisions |
| P0 | Archive security | Safe parsing and extraction |
| P1 | Trust-store updates | Authorized, atomic updates |
| P1 | Revocation | Authenticated revocation history |
| P1 | Delegation | Cryptographically verified chains |
| P1 | Audit | Authenticated event and checkpoint verification |
| P1 | Provenance | Content-bound execution records |
| P2 | Replication | Consistency and fork detection across replicas |
| P2 | Reproducibility | Independent experimental reproduction |
| P2 | Benchmarking | Controlled comparative evaluation |
| P3 | Operational security | Monitoring, incident response, and recovery |
| P3 | Ecosystem | Interoperability and external adoption |

## 6. Implementation sequence

### Stage A — Build reliability

Objectives:

1. Install and verify the Rust toolchain.
2. Configure the Windows C++ build tools.
3. Run formatting checks.
4. Run workspace compilation.
5. Resolve dependency and feature inconsistencies.
6. Establish continuous integration.
7. Record the exact compiler and dependency versions.

Exit criteria:

- Successful clean workspace build.
- Successful test execution.
- No unexplained compiler warnings.
- Reproducible CI results.

### Stage B — Cryptographic foundations

Objectives:

1. Implement public-key parsing.
2. Implement real Ed25519 verification.
3. Implement supported ECDSA verification if required.
4. Validate fingerprints from parsed keys.
5. Define canonical signing messages.
6. Add official test vectors.
7. Add malformed-input and adversarial tests.

Exit criteria:

- Positive and negative cryptographic test vectors pass.
- Unsupported algorithms fail closed.
- Metadata cannot override cryptographic validation.

### Stage C — Canonical data model

Objectives:

1. Implement the selected canonical JSON profile.
2. Reject duplicate keys.
3. Define numeric and Unicode rules.
4. Add cross-platform test vectors.
5. Bind digests to domain-separated canonical bytes.

Exit criteria:

- Independent implementations produce identical canonical bytes.
- Invalid or ambiguous inputs are rejected.

### Stage D — Integrated trust engine

Objectives:

1. Implement trust anchors.
2. Integrate identity resolution.
3. Implement delegation validation.
4. Integrate revocation.
5. Implement policy evaluation.
6. Produce structured evidence.
7. Support historical evaluation.

Exit criteria:

- Every trust decision is reproducible.
- Trust paths are authenticated.
- Unknown and incomplete states are explicit.

### Stage E — Secure archives and provenance

Objectives:

1. Implement streaming archive inspection.
2. Enforce resource limits during processing.
3. Prevent unsafe extraction.
4. Verify actual content digests.
5. Bind archive contents to provenance.
6. Integrate verification reports.

Exit criteria:

- Malformed and adversarial archives are safely rejected.
- Resource limits are measured and enforced.
- Reports identify exactly what was verified.

### Stage F — Distributed trust and audit

Objectives:

1. Implement authenticated checkpoints.
2. Implement update authorization.
3. Implement atomic trust-store persistence.
4. Add replica synchronization.
5. Detect forks and equivocation.
6. Implement audit history verification.
7. Test recovery from interrupted operations.

Exit criteria:

- Unauthorized updates are rejected.
- Rollbacks are detected.
- Replica conflicts produce explicit evidence.
- Recovery preserves auditability.

### Stage G — Scientific evaluation

Objectives:

1. Finalize research questions and hypotheses.
2. Construct representative and adversarial datasets.
3. Implement baseline systems.
4. Run controlled benchmarks.
5. Evaluate security and usability.
6. Repeat experiments independently.
7. Publish datasets and reproducibility artifacts.

Exit criteria:

- Results are reproducible.
- Limitations are documented.
- Claims are supported by measurements.
- Research artifacts can be independently verified.

## 7. Required CI checks

The continuous integration pipeline should eventually include:

- Formatting validation.
- Workspace compilation.
- Unit tests.
- Integration tests.
- Documentation tests.
- Clippy.
- Dependency auditing.
- Static security analysis.
- Fuzzing.
- Property-based testing.
- Cross-platform testing.
- Benchmark compilation.
- Canonicalization conformance tests.

CI must distinguish mandatory failures from informational warnings.

## 8. Security claim requirements

The project must not claim:

- Cryptographic authenticity based only on metadata.
- Trustworthiness based only on a valid digest.
- Secure archive extraction based only on manifest validation.
- Tamper-proof audit history based only on an unauthenticated hash chain.
- Reproducibility based only on matching configuration fingerprints.
- Distributed consensus based only on replica synchronization.
- Formal verification without a corresponding formal proof.

Security claims must identify:

1. The precise property.
2. The adversary model.
3. The assumptions.
4. The implementation.
5. The verification procedure.
6. The test evidence.
7. Known limitations.

## 9. Research publication readiness

Before submitting a scientific paper, the project should have:

- A clearly stated research contribution.
- A precise threat model.
- Formal definitions for relevant properties.
- An implemented reference system.
- A documented experimental methodology.
- Reproducible datasets.
- Baseline comparisons.
- Statistical analysis.
- Ablation studies where appropriate.
- Security evaluation.
- Limitations and validity threats.
- Public research artifacts.

The paper must report measured results rather than planned targets.

## 10. Final assessment

The Phase 6 deliverables establish a substantial specification and regression-testing foundation.

They do not, by themselves, demonstrate that every proposed capability is implemented, integrated, secure, or independently verified.

The next engineering objective is therefore not simply to add more test files. It is to connect the reference models to production modules, establish successful builds, and generate evidence that supports each security and research claim.

**Recommended immediate milestone:** establish a clean, reproducible workspace build and a CI pipeline before extending the architecture further.

---

## Appendix A — Evidence tracking template

Use this template for each capability:

| Field | Required information |
|---|---|
| Capability | Name of the security or research property |
| Specification | Document and version |
| Production module | Source files implementing the property |
| Tests | Unit, integration, property, and fuzz tests |
| Threat model | Relevant attacker capabilities |
| Assumptions | Required trust and environment assumptions |
| Evidence | Test output, benchmark, or independent review |
| Status | Specified, Modeled, Implemented, Tested, Verified |
| Limitations | Known unresolved gaps |
| Owner | Responsible maintainer |
| Review date | Last evidence review |

## Appendix B — Release gate

A release candidate must not be considered research-grade solely because all planned files exist.

The release gate must require:

1. Successful clean build.
2. Successful relevant test suite.
3. No unresolved critical security findings.
4. Documented threat model.
5. Reproducible benchmark procedure.
6. Explicit capability and limitation statements.
7. Versioned release artifacts.
8. Independent verification evidence for claims presented as verified.

